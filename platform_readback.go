package main

// Signature Platform step 3: after a step 2 proposal is approved, read back
// what the running WAF enforces, and after the existing console rollback is
// approved, prove the rule is gone. Two independent checks each time:
//
//  1. The running site's rule snapshot, read from Policy Review with the
//     operator's console session, is exactly the approved candidate (or,
//     after rollback, exactly the previous rules).
//  2. The package's test requests are sent to the test site, each with a
//     unique marker, and the site's recent matches show the rule firing for
//     MATCH cases only (or, after rollback, never).
//
// This command changes nothing: approval and rollback stay in the console.

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	platformReadbackSchema  = "waf-platform-readback/1"
	platformAdminSessionEnv = "WAF_ADMIN_SESSION"
	platformPhaseApproved   = "approved"
	platformPhaseRolledBack = "rolled-back"
	platformReadbackMarker  = "waf-platform-readback"
)

type platformReadbackCase struct {
	Name     string `json:"name"`
	Expected string `json:"expected"`
	Observed string `json:"observed"`
	Status   int    `json:"http_status,omitempty"`
	Result   string `json:"result"`
	Note     string `json:"note,omitempty"`
}

type platformReadback struct {
	Schema            string                 `json:"schema"`
	Phase             string                 `json:"phase"`
	Site              string                 `json:"site"`
	SignatureID       string                 `json:"signature_id"`
	Version           int64                  `json:"signature_version"`
	ExportSHA         string                 `json:"export_sha256"`
	RuleID            int                    `json:"rule_id"`
	HandoffSHA        string                 `json:"handoff_sha256"`
	WantRulesSHA      string                 `json:"expected_rules_sha256"`
	RunningRulesSHA   string                 `json:"running_rules_sha256"`
	RuleVersionAction string                 `json:"running_rule_version_action"`
	SnapshotResult    string                 `json:"snapshot_result"`
	TrafficResult     string                 `json:"traffic_result"`
	Cases             []platformReadbackCase `json:"cases"`
	Result            string                 `json:"result"`
	// Rolled-back phase only: PASS needs a passing approved readback of the
	// same handoff and a passing readback now.
	ApprovedReadbackSHA  string `json:"approved_readback_sha256,omitempty"`
	RollbackVerification string `json:"rollback_verification,omitempty"`
	At                   string `json:"checked_at"`
	RunID                string `json:"readback_run_id"`
}

type platformAdminClient struct {
	base, session string
	admin, target *http.Client
	targetBase    string
}

func platformHTTPClient(caFile, what string) (*http.Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		b, e := os.ReadFile(caFile)
		pool := x509.NewCertPool()
		if e != nil || !pool.AppendCertsFromPEM(b) {
			return nil, errors.New(what + " CA file cannot be used")
		}
		tlsConfig.RootCAs = pool
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		// No Proxy: connections go straight to this host's WAF.
		Transport:     &http.Transport{TLSClientConfig: tlsConfig, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// platformOrigin accepts a plain origin; plain HTTP only to a loopback IP
// unless allowHTTP (the data-plane listener of a test site may be HTTP).
func platformOrigin(raw, what string, allowHTTP bool) (string, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New(what + " address must be a plain origin such as https://127.0.0.1:9443")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && (allowHTTP || ip != nil && ip.IsLoopback())) {
		return "", errors.New(what + " address must use https (http is allowed only to a loopback address)")
	}
	return u.Scheme + "://" + u.Host, nil
}

func (c *platformAdminClient) get(path string, dst any) error {
	req, e := http.NewRequest(http.MethodGet, c.base+path, nil)
	if e != nil {
		return errors.New("console request refused")
	}
	req.Header.Set("Authorization", "Bearer "+c.session)
	req.Header.Set("Accept", "application/json")
	resp, e := c.admin.Do(req)
	if e != nil {
		return fmt.Errorf("console is not reachable: %w", e)
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 64<<20+1))
	if e != nil || len(raw) > 64<<20 {
		return errors.New("console response could not be read or is too large")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("console refused %s: HTTP %d (Policy Review needs a named global reviewer session over TLS)", path, resp.StatusCode)
	}
	if e := json.Unmarshal(raw, dst); e != nil {
		return fmt.Errorf("console response for %s is not the expected JSON", path)
	}
	return nil
}

type platformRunningRules struct {
	SHA, Action, Current, Previous, Context string
}

// platformRunning reads the running site's rule snapshot and rule version.
func (c *platformAdminClient) platformRunning(site string) (platformRunningRules, error) {
	var v struct {
		Bases map[string]struct {
			Snapshot ruleSnapshot `json:"snapshot"`
			Context  string       `json:"context_sha256"`
		} `json:"rule_version_bases"`
		Active struct {
			Sites []struct {
				Name    string           `json:"name"`
				Version *siteRuleVersion `json:"rule_version"`
			} `json:"sites"`
		} `json:"active"`
	}
	var out platformRunningRules
	if e := c.get("/api/policy-review", &v); e != nil {
		return out, e
	}
	base, ok := v.Bases[site]
	if !ok || !validReviewDigest(base.Snapshot.SHA) || reviewHash([]byte(base.Snapshot.Text)) != base.Snapshot.SHA {
		return out, errors.New("the running WAF reports no valid rule snapshot for this site")
	}
	out.SHA, out.Context = base.Snapshot.SHA, base.Context
	for _, s := range v.Active.Sites {
		if s.Name == site && s.Version != nil {
			out.Action, out.Current, out.Previous = s.Version.Action, s.Version.Current.SHA, s.Version.Previous.SHA
		}
	}
	return out, nil
}

type platformReadbackSample struct {
	Name   string `json:"name"`
	Method string `json:"method"`
	URI    string `json:"uri"`
	Host   string `json:"host"`
}

// platformSend sends one test request with a unique marker in the query
// string (the rule reads the path only, so the marker cannot change a match).
func (c *platformAdminClient) platformSend(s platformReadbackSample, marker string) (int, time.Time, error) {
	sep := "?"
	if strings.Contains(s.URI, "?") {
		sep = "&"
	}
	req, e := http.NewRequest(s.Method, c.targetBase+s.URI+sep+platformReadbackMarker+"="+marker, nil)
	if e != nil {
		return 0, time.Time{}, errors.New("test request cannot be sent as valid HTTP")
	}
	req.Host = s.Host
	req.Header.Set("User-Agent", "waf-platform-readback")
	sent := time.Now().UTC()
	resp, e := c.target.Do(req)
	if e != nil {
		return 0, sent, fmt.Errorf("test site is not reachable: %w", e)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	return resp.StatusCode, sent, nil
}

// platformObserve looks for the marked request in the recent matches. The
// console keeps only the latest records: if every record is newer than the
// request, the request may have been pushed out, so the answer is unknown.
func (c *platformAdminClient) platformObserve(site, marker string, ruleID int, sent time.Time) (seen, anyMatch bool, known bool, err error) {
	var recs []matchRec
	if err = c.get("/api/matches?limit=100000", &recs); err != nil {
		return
	}
	oldest := time.Time{}
	for _, r := range recs {
		at, e := time.Parse(time.RFC3339Nano, r.OccurredAt)
		if e == nil && (oldest.IsZero() || at.Before(oldest)) {
			oldest = at
		}
		if r.Site != site || !strings.Contains(r.URI, platformReadbackMarker+"="+marker) {
			continue
		}
		anyMatch = true
		if r.RuleID == ruleID {
			seen = true
		}
	}
	known = seen || anyMatch || len(recs) == 0 || oldest.IsZero() || !oldest.After(sent)
	return
}

func platformReadSamples(path string) ([]platformReadbackSample, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	var out []platformReadbackSample
	sc := bufio.NewScanner(io.LimitReader(f, 16<<20))
	sc.Buffer(make([]byte, 64<<10), 2<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var s platformReadbackSample
		if e := json.Unmarshal(sc.Bytes(), &s); e != nil {
			return nil, errors.New("corpus line is not valid JSON")
		}
		if _, _, why := platformRequestLine(map[string]any{"method": s.Method, "path": s.URI}); why != "" || s.Name == "" || strings.ContainsAny(s.Host, " /\r\n\t") {
			return nil, errors.New("corpus sample cannot be sent: " + s.Name)
		}
		out = append(out, s)
	}
	if sc.Err() != nil || len(out) == 0 {
		return nil, errors.New("corpus is empty or unreadable")
	}
	return out, nil
}

// platformLoadHandoff reads a step 2 directory and checks every file against
// the SHA-256 recorded when it was written.
func platformLoadHandoff(dir string) (*platformReviewHandoff, string, error) {
	raw, e := os.ReadFile(filepath.Join(dir, platformReviewHandoffFn))
	if e != nil {
		return nil, "", errors.New("-dir must be a directory written by -review-out")
	}
	var h platformReviewHandoff
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&h) != nil || h.Schema != platformReviewSchema || !platformSigID.MatchString(h.SignatureID) || h.RuleID < platformRuleIDBase || h.RuleID >= platformRuleIDBase+platformRuleIDSpan {
		return nil, "", errors.New("handoff.json is not a valid step 2 handoff")
	}
	if len(h.Expected) == 0 {
		return nil, "", errors.New("handoff.json has no expected results; prepare it again with this version")
	}
	for _, name := range []string{platformReviewBaseline, platformReviewCandidate, platformReviewCorpusFn} {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil || !validReviewDigest(h.Files[name]) || reviewHash(b) != h.Files[name] {
			return nil, "", fmt.Errorf("%s is missing or changed since it was prepared", name)
		}
	}
	return &h, reviewHash(raw), nil
}

func platformReadbackCheck(c *platformAdminClient, h *platformReviewHandoff, handoffSHA, dir, phase string) (*platformReadback, error) {
	samples, e := platformReadSamples(filepath.Join(dir, platformReviewCorpusFn))
	if e != nil {
		return nil, e
	}
	nonce := make([]byte, 8)
	if _, e := rand.Read(nonce); e != nil {
		return nil, e
	}
	rb := &platformReadback{Schema: platformReadbackSchema, Phase: phase, Site: h.Site, SignatureID: h.SignatureID, Version: h.Version, ExportSHA: h.ExportSHA,
		RuleID: h.RuleID, HandoffSHA: handoffSHA, At: time.Now().UTC().Format(time.RFC3339), RunID: "rb-" + hex.EncodeToString(nonce), Cases: []platformReadbackCase{}}
	base, cand := h.Files[platformReviewBaseline], h.Files[platformReviewCandidate]

	// 1. Running snapshot.
	running, e := c.platformRunning(h.Site)
	if e != nil {
		return nil, e
	}
	rb.RunningRulesSHA, rb.RuleVersionAction = running.SHA, running.Action
	rb.SnapshotResult = platformFail
	if phase == platformPhaseApproved {
		rb.WantRulesSHA = cand
		if running.SHA == cand && running.Action == "update" && running.Current == cand && running.Previous == base && running.Context == h.ContextSHA {
			rb.SnapshotResult = platformPass
		}
	} else {
		rb.WantRulesSHA = base
		if running.SHA == base && running.Action == "rollback" && running.Current == base && running.Previous == cand && running.Context == h.ContextSHA {
			rb.SnapshotResult = platformPass
		}
	}

	// 2. Test traffic.
	rb.TrafficResult = platformPass
	for i, s := range samples {
		want := h.Expected[s.Name]
		if want != "MATCH" && want != "NO_MATCH" {
			return nil, fmt.Errorf("no expected result for corpus sample %q", s.Name)
		}
		if phase == platformPhaseRolledBack {
			want = "NO_MATCH"
		}
		rc := platformReadbackCase{Name: s.Name, Expected: want, Observed: platformNotRun}
		marker := fmt.Sprintf("%s-%d", hex.EncodeToString(nonce), i+1)
		status, sent, err := c.platformSend(s, marker)
		if err != nil {
			return nil, err
		}
		rc.Status = status
		seen, _, known, err := c.platformObserve(h.Site, marker, h.RuleID, sent)
		if err != nil {
			return nil, err
		}
		switch {
		case !known:
			rc.Result, rc.Note = platformInconclusive, "the console's recent matches no longer reach back to this request"
		case seen:
			rc.Observed = "MATCH"
		case want == "MATCH" && status == http.StatusForbidden:
			rc.Result, rc.Note = platformInconclusive, "the site refused the request; its own rules may have ended inspection before the new rule"
		default:
			rc.Observed = "NO_MATCH"
		}
		if rc.Result == "" {
			rc.Result = platformFail
			if rc.Observed == want {
				rc.Result = platformPass
			}
		}
		rb.TrafficResult = platformWorst(rb.TrafficResult, rc.Result)
		rb.Cases = append(rb.Cases, rc)
	}
	rb.Result = platformWorst(rb.SnapshotResult, rb.TrafficResult)

	if phase == platformPhaseRolledBack {
		rb.RollbackVerification = platformNotRun
		prev, err := os.ReadFile(filepath.Join(dir, "readback-"+platformPhaseApproved+".json"))
		var approved platformReadback
		if err == nil && json.Unmarshal(prev, &approved) == nil && approved.Schema == platformReadbackSchema && approved.Phase == platformPhaseApproved && approved.HandoffSHA == handoffSHA {
			rb.ApprovedReadbackSHA = reviewHash(prev)
			rb.RollbackVerification = platformWorst(approved.Result, rb.Result)
		}
	}
	return rb, nil
}

// platformWriteReplace writes a result file atomically; a new run replaces it.
func platformWriteReplace(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	if e := platformWriteNew(tmp, append(b, '\n')); e != nil {
		return e
	}
	return os.Rename(tmp, path)
}

func runPlatformReadback(args []string) error {
	fs := flag.NewFlagSet("platform-readback", flag.ContinueOnError)
	var (
		dir      = fs.String("dir", "", "directory written by platform-content -review-out")
		phase    = fs.String("phase", "", "approved (after the proposal was approved) or rolled-back (after the console rollback was approved)")
		admin    = fs.String("admin", "", "console address, for example https://127.0.0.1:9443")
		adminCA  = fs.String("admin-ca", "", "PEM file with the CA for the console certificate")
		target   = fs.String("target", "", "the test site's listener, for example http://127.0.0.1:8080")
		targetCA = fs.String("target-ca", "", "PEM file with the CA for the test site certificate")
	)
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 || *dir == "" || (*phase != platformPhaseApproved && *phase != platformPhaseRolledBack) {
		return errors.New("-dir and -phase approved|rolled-back are required")
	}
	session := os.Getenv(platformAdminSessionEnv)
	if len(session) == 0 || len(session) > 4096 || !platformToken.MatchString(session) {
		return errors.New("set a console session token in " + platformAdminSessionEnv)
	}
	adminBase, e := platformOrigin(*admin, "console", false)
	if e != nil {
		return e
	}
	targetBase, e := platformOrigin(*target, "test site", true)
	if e != nil {
		return e
	}
	ac, e := platformHTTPClient(*adminCA, "console")
	if e != nil {
		return e
	}
	tc, e := platformHTTPClient(*targetCA, "test site")
	if e != nil {
		return e
	}
	h, handoffSHA, e := platformLoadHandoff(*dir)
	if e != nil {
		return e
	}
	c := &platformAdminClient{base: adminBase, session: session, admin: ac, target: tc, targetBase: targetBase}
	rb, e := platformReadbackCheck(c, h, handoffSHA, *dir, *phase)
	if e != nil {
		if strings.Contains(e.Error(), session) {
			return errors.New("readback failed")
		}
		return e
	}
	if e := platformWriteReplace(filepath.Join(*dir, "readback-"+*phase+".json"), rb); e != nil {
		return e
	}
	out := json.NewEncoder(os.Stdout)
	out.SetEscapeHTML(false)
	out.SetIndent("", "  ")
	return out.Encode(rb)
}

// platformRollbackEvidence reads a finished rolled-back readback for this
// exact package and rule, so a normal run can report ROLLBACK_VERIFICATION.
func platformRollbackEvidence(dir, site string, p *platformPackage, rule string) (string, error) {
	h, handoffSHA, e := platformLoadHandoff(dir)
	if e != nil {
		return "", e
	}
	read := func(phase string) (*platformReadback, []byte, error) {
		raw, e := os.ReadFile(filepath.Join(dir, "readback-"+phase+".json"))
		if e != nil {
			return nil, nil, fmt.Errorf("no %s readback in %s; run platform-readback first", phase, dir)
		}
		var rb platformReadback
		if json.Unmarshal(raw, &rb) != nil || rb.Schema != platformReadbackSchema || rb.Phase != phase || rb.HandoffSHA != handoffSHA {
			return nil, nil, fmt.Errorf("the %s readback does not belong to this handoff", phase)
		}
		return &rb, raw, nil
	}
	rb, _, e := read(platformPhaseRolledBack)
	if e != nil {
		return "", e
	}
	_, approvedRaw, e := read(platformPhaseApproved)
	if e != nil {
		return "", e
	}
	if h.Site != site || h.ExportSHA != p.ExportSHA || h.SignatureID != p.SignatureID || h.Version != p.SignatureVersion || h.RuleID != platformRuleID(rule) ||
		rb.ExportSHA != p.ExportSHA || rb.RuleID != h.RuleID || rb.ApprovedReadbackSHA != reviewHash(approvedRaw) {
		return "", errors.New("the readback is for a different site, package, rule or approved readback")
	}
	switch rb.RollbackVerification {
	case platformPass, platformFail, platformInconclusive, platformNotRun:
		return rb.RollbackVerification, nil
	}
	return "", errors.New("the readback has no rollback verification result")
}

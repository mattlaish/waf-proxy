//go:build linux

// waffleet is an opt-in operator workstation tool. It has no listener or
// daemon, does not enroll nodes, and never changes package or data-plane code.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const inventoryPath = "/api/fleet/inventory"
const decisionPath = "/api/policy-review/decision"
const stagePath = "/api/policy-review"
const preparePath = "/api/fleet/policy-prepare"
const responseLimit = 40 << 20 // existing review reply may include policy projection; never persist it
var hex32 = regexp.MustCompile(`^[a-f0-9]{32}$`)
var hex64 = regexp.MustCompile(`^[a-f0-9]{64}$`)
var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
var credential = regexp.MustCompile(`^[a-zA-Z0-9_+/=.~-]{16,512}$`)
var hostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

type proposal struct {
	Version string `json:"version"`
	Base    string `json:"base_sha256"`
	Target  string `json:"target_sha256"`
}
type node struct {
	ID              string     `json:"id"`
	Origin          string     `json:"origin"`
	Cert            string     `json:"leaf_sha256"`
	TokenFile       string     `json:"token_file"`
	ExpectedVersion string     `json:"expected_version"`
	ExpectedCommit  string     `json:"expected_commit"`
	ExpectedConfig  string     `json:"expected_config_sha256"`
	ExpectedPolicy  string     `json:"expected_policy_sha256"`
	Proposal        *proposal  `json:"proposal,omitempty"`
	Stage           *stageSpec `json:"stage,omitempty"`
}
type plan struct {
	Schema    string `json:"schema"`
	BatchSize int    `json:"batch_size"`
	Nodes     []node `json:"nodes"`
}
type review struct {
	Version   string `json:"version"`
	Base      string `json:"base_sha256"`
	Target    string `json:"target_sha256"`
	State     string `json:"state"`
	Pending   bool   `json:"pending"`
	Own       bool   `json:"own"`
	Emergency bool   `json:"emergency"`
	CanApply  bool   `json:"can_apply"`
}
type inventory struct {
	Schema          string `json:"schema"`
	Version         string `json:"version"`
	Commit          string `json:"commit"`
	Config          string `json:"config_sha256"`
	Policy          string `json:"policy_sha256"`
	Health          string `json:"health"`
	HealthQualified bool   `json:"health_qualified"`
	Audit           string `json:"audit_state"`
	HA              bool   `json:"ha_enabled"`
	Review          review `json:"review"`
	Package         string `json:"package_lifecycle"`
	Central         bool   `json:"central_dependency"`
}
type result struct {
	Node         string    `json:"node"`
	State        string    `json:"state"`
	Version      string    `json:"version,omitempty"`
	Commit       string    `json:"commit,omitempty"`
	Policy       string    `json:"policy_sha256,omitempty"`
	Config       string    `json:"config_sha256,omitempty"`
	Health       string    `json:"health,omitempty"`
	VersionDrift *bool     `json:"version_drift,omitempty"`
	PolicyDrift  *bool     `json:"policy_drift,omitempty"`
	ConfigDrift  *bool     `json:"config_drift,omitempty"`
	Audit        string    `json:"audit_state,omitempty"`
	HA           *bool     `json:"ha_enabled,omitempty"`
	Review       *review   `json:"observed_review,omitempty"`
	Observed     bool      `json:"observed"`
	Proposal     *proposal `json:"proposal,omitempty"`
	At           string    `json:"at_utc"`
}

func hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func now() string          { return time.Now().UTC().Format(time.RFC3339Nano) }

// Limit and reject aliases/duplicate keys before a strict typed plan decode.
func jsonTree(d *json.Decoder, depth int) error {
	if depth > 12 {
		return errors.New("depth")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return e
			}
			key, ok := k.(string)
			if !ok || key != strings.ToLower(key) || seen[key] {
				return errors.New("key")
			}
			seen[key] = true
			if e = jsonTree(d, depth+1); e != nil {
				return e
			}
		}
		t, err = d.Token()
		if err != nil || t != json.Delim('}') {
			return errors.New("object")
		}
	case json.Delim('['):
		for d.More() {
			if e := jsonTree(d, depth+1); e != nil {
				return e
			}
		}
		t, err = d.Token()
		if err != nil || t != json.Delim(']') {
			return errors.New("array")
		}
	case json.Delim('}'), json.Delim(']'):
		return errors.New("delimiter")
	}
	return nil
}
func strict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if jsonTree(d, 0) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid JSON")
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid schema")
	}
	return nil
}

// The caller's workstation and parent directories are trusted. Reject final
// symlinks, nonregular files, other owners, and group/world-accessible files.
func privateRead(path string, max int64) ([]byte, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		return nil, errors.New("private file required")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != uint32(os.Geteuid()) || sys.Nlink != 1 {
		return nil, errors.New("file ownership")
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, errors.New("file size")
	}
	return b, nil
}
func loadPlan(path string, apply bool) (plan, string, error) {
	var p plan
	b, e := privateRead(path, 128<<10)
	if e != nil || strict(b, &p) != nil {
		return p, "", errors.New("invalid private plan")
	}
	if p.Schema != "waf.fleet.plan.v1" || p.BatchSize < 1 || p.BatchSize > 4 || len(p.Nodes) < 1 || len(p.Nodes) > 16 {
		return p, "", errors.New("plan bounds")
	}
	ids, origins, pins, files := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, n := range p.Nodes {
		u, e := url.Parse(n.Origin)
		if !identifier.MatchString(n.ID) || e != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || n.Origin != "https://"+u.Host || !hostname.MatchString(u.Hostname()) || strings.Contains(u.Hostname(), "..") || !hex64.MatchString(n.Cert) || !filepath.IsAbs(n.TokenFile) || filepath.Clean(n.TokenFile) != n.TokenFile || len(n.ExpectedVersion) == 0 || len(n.ExpectedVersion) > 128 || len(n.ExpectedCommit) == 0 || len(n.ExpectedCommit) > 128 || !hex64.MatchString(n.ExpectedConfig) || !hex64.MatchString(n.ExpectedPolicy) {
			return p, "", errors.New("node contract")
		}
		if ids[strings.ToLower(n.ID)] || origins[n.Origin] || pins[n.Cert] || files[n.TokenFile] {
			return p, "", errors.New("duplicate node identity")
		}
		ids[strings.ToLower(n.ID)] = true
		origins[n.Origin] = true
		pins[n.Cert] = true
		files[n.TokenFile] = true
		if n.Stage != nil && (apply || n.Proposal != nil || !validStageSpec(n)) {
			return p, "", errors.New("invalid or mixed stage contract")
		}
		if (apply && n.Proposal == nil) || (n.Proposal != nil && (!hex32.MatchString(n.Proposal.Version) || !hex64.MatchString(n.Proposal.Base) || !hex64.MatchString(n.Proposal.Target) || n.Proposal.Base == n.Proposal.Target || n.Proposal.Base != n.ExpectedConfig)) {
			return p, "", errors.New("exact proposal required")
		}
	}
	return p, hash(b), nil
}
func tokens(p plan) (map[string]string, error) {
	out := map[string]string{}
	seen := map[string]bool{}
	for _, n := range p.Nodes {
		b, e := privateRead(n.TokenFile, 514)
		t := strings.TrimSuffix(string(b), "\n")
		if e != nil || !credential.MatchString(t) || seen[hash([]byte(t))] {
			return nil, errors.New("distinct private node credentials required")
		}
		seen[hash([]byte(t))] = true
		out[n.ID] = t
	}
	return out, nil
}

// Standard TLS chain/name validation plus per-node leaf DER pin. No proxy,
// redirects, retries, or arbitrary URL/method dispatch. Transport is one-shot.
func request(n node, token, method, path string, body []byte) ([]byte, error) {
	if !(method == http.MethodGet && path == inventoryPath || method == http.MethodPost && (path == decisionPath || path == stagePath || path == preparePath)) {
		return nil, errors.New("unsupported operation")
	}
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, VerifyConnection: func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 || hash(s.PeerCertificates[0].Raw) != n.Cert {
			return errors.New("node identity mismatch")
		}
		return nil
	}}, MaxResponseHeaderBytes: 32 << 10, DisableCompression: true}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, method, n.Origin+path, bytes.NewReader(body))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.GetBody = nil
	}
	res, e := c.Do(req)
	if e != nil {
		return nil, errors.New("request failed or uncertain")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, errors.New("node rejected or uncertain")
	}
	if res.Header.Get("Content-Encoding") != "" {
		return nil, errors.New("unexpected encoding")
	}
	limit := int64(32 << 10)
	if method == http.MethodPost {
		limit = responseLimit
	}
	if path == preparePath {
		limit = 4 << 20
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || int64(len(b)) > limit {
		return nil, errors.New("response unavailable")
	}
	return b, nil
}
func observe(n node, token string) (inventory, error) {
	var v inventory
	b, e := request(n, token, http.MethodGet, inventoryPath, nil)
	if e != nil || strict(b, &v) != nil || v.Schema != "waf.fleet.inventory.v1" || v.Central || v.HealthQualified || !hex64.MatchString(v.Policy) || !hex64.MatchString(v.Config) || len(v.Version) == 0 || len(v.Version) > 128 || len(v.Commit) > 128 || v.Package != "LOCAL_GUARDED_ONLY" {
		return v, errors.New("inventory unavailable")
	}
	switch v.Health {
	case "ALL_REPORTED_UP_NOT_QUALIFIED", "REPORTED_DOWN", "UNKNOWN":
	default:
		return v, errors.New("health unavailable")
	}
	return v, nil
}
func boolPtr(v bool) *bool { return &v }
func summary(n node, v inventory, state string) result {
	return result{Node: n.ID, State: state, Version: v.Version, Commit: v.Commit, Policy: v.Policy, Config: v.Config, Health: v.Health, VersionDrift: boolPtr(v.Version != n.ExpectedVersion || v.Commit != n.ExpectedCommit), PolicyDrift: boolPtr(v.Policy != n.ExpectedPolicy), ConfigDrift: boolPtr(v.Config != n.ExpectedConfig), Audit: v.Audit, HA: boolPtr(v.HA), Review: &v.Review, Observed: true, Proposal: n.Proposal, At: now()}
}
func preflight(n node, v inventory) bool {
	p := n.Proposal
	r := v.Review
	return p != nil && !v.HA && v.Audit == "ready" && v.Health == "ALL_REPORTED_UP_NOT_QUALIFIED" && v.Version == n.ExpectedVersion && v.Commit == n.ExpectedCommit && v.Policy == n.ExpectedPolicy && v.Config == p.Base && r.Pending && r.Own && r.CanApply && !r.Emergency && r.State == "pending" && r.Version == p.Version && r.Base == p.Base && r.Target == p.Target
}
func postflight(n node, v inventory) bool {
	p := n.Proposal
	r := v.Review
	return p != nil && !v.HA && v.Audit == "ready" && v.Health == "ALL_REPORTED_UP_NOT_QUALIFIED" && v.Version == n.ExpectedVersion && v.Commit == n.ExpectedCommit && v.Config == p.Target && r.Own && !r.Emergency && r.State == "applied" && r.Version == p.Version && r.Base == p.Base && r.Target == p.Target
}
func dispatch(n node, token string) error {
	b, _ := json.Marshal(map[string]string{"version": n.Proposal.Version, "target_sha256": n.Proposal.Target, "action": "apply"})
	raw, e := request(n, token, http.MethodPost, decisionPath, b)
	if e != nil {
		return e
	}
	// Existing response includes policy content. Consume only fixed metadata;
	// never persist or print the raw response. Fresh GET is separately needed.
	var v struct {
		Version string `json:"version"`
		Target  string `json:"target_sha256"`
		State   string `json:"state"`
	}
	if json.Unmarshal(raw, &v) != nil || v.Version != n.Proposal.Version || v.Target != n.Proposal.Target || v.State != "applied" {
		return errors.New("apply result uncertain")
	}
	return nil
}
func syncDir(path string) error {
	d, e := os.Open(path)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func record(dir, name string, value any) error {
	b, e := json.MarshalIndent(value, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(append(b, '\n'))
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return syncDir(dir)
}
func runDir(root, digest string) (string, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !hex64.MatchString(digest) {
		return "", errors.New("private absolute journal required")
	}
	st, e := os.Lstat(root)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return "", errors.New("private journal directory required")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid != uint32(os.Geteuid()) {
		return "", errors.New("journal ownership")
	}
	d := filepath.Join(root, digest)
	if e = os.Mkdir(d, 0700); e != nil {
		return "", errors.New("plan already attempted or journal unavailable; reconcile offline")
	}
	if e = syncDir(root); e != nil {
		return "", e
	}
	return d, nil
}

// Every batch is fully preflighted before its first mutation. Reobserve each
// node immediately before dispatch. Stop on any refusal, ambiguity or evidence
// failure. No automatic rollback, retry, restart resume or package action.
func applyPlan(p plan, digest, root string, ts map[string]string) error {
	return applyPlanWith(p, digest, root, ts, observe, dispatch)
}
func applyPlanWith(p plan, digest, root string, ts map[string]string, read func(node, string) (inventory, error), send func(node, string) error) (err error) {
	d, e := runDir(root, digest)
	if e != nil {
		return e
	}
	completed := 0
	defer func() {
		if err != nil {
			_ = record(d, "paused.json", map[string]any{"state": "PAUSED_RECONCILE_OFFLINE", "completed_readbacks": completed, "selected": len(p.Nodes), "at_utc": now()})
		}
	}()
	selected := make([]map[string]any, 0, len(p.Nodes))
	for i, n := range p.Nodes {
		selected = append(selected, map[string]any{"index": i, "batch": i / p.BatchSize, "node": n.ID, "origin": n.Origin, "leaf_sha256": n.Cert, "expected_version": n.ExpectedVersion, "expected_commit": n.ExpectedCommit, "expected_policy_sha256": n.ExpectedPolicy, "expected_config_sha256": n.ExpectedConfig, "proposal": n.Proposal})
	}
	if e = record(d, "plan.json", map[string]any{"plan_sha256": digest, "batch_size": p.BatchSize, "nodes": selected, "at_utc": now()}); e != nil {
		return e
	}
	for start := 0; start < len(p.Nodes); start += p.BatchSize {
		end := min(start+p.BatchSize, len(p.Nodes))
		for i := start; i < end; i++ {
			n := p.Nodes[i]
			v, e := read(n, ts[n.ID])
			if e != nil || !preflight(n, v) {
				_ = record(d, fmt.Sprintf("%02d-preflight-refused.json", i), result{Node: n.ID, State: "PREFLIGHT_REFUSED", Proposal: n.Proposal, At: now()})
				return errors.New("batch paused before dispatch; reconcile")
			}
		}
		for i := start; i < end; i++ {
			n := p.Nodes[i]
			v, e := read(n, ts[n.ID])
			if e != nil || !preflight(n, v) {
				_ = record(d, fmt.Sprintf("%02d-preflight-refused.json", i), result{Node: n.ID, State: "PREFLIGHT_REFUSED", Proposal: n.Proposal, At: now()})
				return errors.New("batch paused before dispatch; reconcile")
			}
			if e = record(d, fmt.Sprintf("%02d-intent.json", i), summary(n, v, "DISPATCH_INTENT")); e != nil {
				return errors.New("journal unavailable; paused")
			}
			if e = send(n, ts[n.ID]); e != nil {
				_ = record(d, fmt.Sprintf("%02d-outcome.json", i), result{Node: n.ID, State: "DISPATCH_UNCERTAIN", Proposal: n.Proposal, At: now()})
				return errors.New("dispatch uncertain; paused; do not retry")
			}
			after, e := read(n, ts[n.ID])
			if e != nil || !postflight(n, after) {
				_ = record(d, fmt.Sprintf("%02d-outcome.json", i), result{Node: n.ID, State: "APPLIED_READBACK_UNVERIFIED", Proposal: n.Proposal, At: now()})
				return errors.New("readback unverified; paused; do not retry")
			}
			if e = record(d, fmt.Sprintf("%02d-outcome.json", i), summary(n, after, "NODE_APPLIED_READBACK_MATCHED")); e != nil {
				return errors.New("outcome journal unavailable; paused; do not retry")
			}
			completed++
		}
	}
	// Not an atomic fleet commit or health qualification. Only all selected
	// nodes individually returned applied and matching fresh metadata.
	return record(d, "completion.json", map[string]any{"state": "ALL_SELECTED_NODE_READBACKS_MATCHED", "completed": completed, "selected": len(p.Nodes), "health_qualified": false, "fleet_atomic": false, "at_utc": now()})
}

// Shared inventory path for CLI and the local operator UI. No mutation.
func inventoryRows(p plan, ts map[string]string) ([]result, int) {
	out := []result{}
	unknown := 0
	for _, n := range p.Nodes {
		v, e := observe(n, ts[n.ID])
		if e != nil {
			unknown++
			out = append(out, result{Node: n.ID, State: "UNKNOWN_UNREACHABLE_OR_UNAUTHORIZED", At: now()})
			continue
		}
		out = append(out, summary(n, v, "OBSERVED_NOT_QUALIFIED"))
	}
	return out, unknown
}
func run() error {
	if len(os.Args) < 2 {
		return errors.New("use inventory, stage, apply or ui")
	}
	mode := os.Args[1]
	if mode == "ui" {
		return runUI(os.Args[2:])
	}
	if mode != "inventory" && mode != "apply" && mode != "stage" {
		return errors.New("unsupported command")
	}
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	planPath := fs.String("plan", "", "private plan")
	approval := fs.String("approve-sha256", "", "exact plan SHA-256")
	journal := fs.String("journal", "", "private journal directory")
	if fs.Parse(os.Args[2:]) != nil || fs.NArg() != 0 {
		return errors.New("invalid arguments")
	}
	p, d, e := loadPlan(*planPath, mode == "apply")
	if e != nil {
		return e
	}
	if (mode == "apply" || mode == "stage") && (*approval != d || *journal == "") {
		return errors.New("exact plan approval and journal required")
	}
	ts, e := tokens(p)
	if e != nil {
		return e
	}
	if mode == "apply" {
		return applyPlan(p, d, *journal, ts)
	}
	if mode == "stage" {
		policies, err := loadStagePolicies(p)
		if err != nil {
			return err
		}
		return stagePlan(p, d, *journal, ts, policies, observe, submitStage)
	}
	out, unknown := inventoryRows(p, ts)
	if e := json.NewEncoder(os.Stdout).Encode(map[string]any{"plan_sha256": d, "observations": out, "selected": len(p.Nodes), "observed": len(p.Nodes) - unknown, "unknown": unknown, "fleet_health_qualified": false}); e != nil {
		return errors.New("inventory output unavailable")
	}
	if unknown > 0 {
		return errors.New("inventory incomplete")
	}
	return nil
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "waffleet:", e)
		os.Exit(1)
	}
}

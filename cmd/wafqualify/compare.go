package main

// E01.2: explicit offline comparison. This is not a policy apply command.
import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"waf-proxy/internal/rulebundle"

	"github.com/corazawaf/coraza/v3"
)

const compareRuleLimit = 64 << 20
const compareCorpusLimit = 16 << 20
const compareSampleLimit = 2000
const compareMatchLimit = 4096
const compareTotalMatchLimit = 500000

type replayObservation struct {
	RuleIDs     []int  `json:"rule_ids"`
	Interrupted bool   `json:"interrupted"`
	Phase       string `json:"interruption_phase,omitempty"`
}
type replayDelta struct {
	Sample    int               `json:"sample"`
	Baseline  replayObservation `json:"baseline"`
	Candidate replayObservation `json:"candidate"`
	Added     []int             `json:"added_rule_ids"`
	Removed   []int             `json:"removed_rule_ids"`
}
type replayReport struct {
	Schema              string        `json:"schema"`
	BaselineSHA         string        `json:"baseline_sha256"`
	CandidateSHA        string        `json:"candidate_sha256"`
	CorpusSHA           string        `json:"corpus_sha256"`
	PolicySHA           string        `json:"policy_directives_sha256,omitempty"`
	GeneratedAt         string        `json:"generated_at"`
	Status              string        `json:"status"`
	Samples             int           `json:"samples"`
	Changed             int           `json:"changed_samples"`
	NewlyInterrupted    int           `json:"newly_interrupted"`
	NoLongerInterrupted int           `json:"no_longer_interrupted"`
	Details             []replayDelta `json:"details"`
}

// Exact input bytes are read once. Independently supplied pins are required;
// no live config, source replacement, or generated approval is involved.
func replayInput(path, expected string, limit int64) ([]byte, error) {
	if len(expected) != 64 || strings.ToLower(expected) != expected {
		return nil, errors.New("invalid independent SHA-256 pin")
	}
	if _, err := hex.DecodeString(expected); err != nil {
		return nil, errors.New("invalid independent SHA-256 pin")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, errors.New("input must be a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || !actual.Mode().IsRegular() {
		return nil, errors.New("input identity changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit || int64(len(b)) != info.Size() {
		return nil, errors.New("input size changed or exceeded")
	}
	h := sha256.Sum256(b)
	if hex.EncodeToString(h[:]) != expected {
		return nil, errors.New("input digest mismatch")
	}
	return b, nil
}

// This is intentionally limited to independently reviewed, flattened SecLang
// snapshots, not a general sandbox or arbitrary rule import. External operator
// data files and directives are outside the exact byte identity: use only
// isolated trusted input and no production mounts/credentials.
func replayWAF(b []byte, policy ...string) (coraza.WAF, error) {
	if rulebundle.Is(string(b)) {
		if len(policy) != 1 || policy[0] == "" {
			return nil, errors.New("effective site directives required")
		}
		bundle, e := rulebundle.Decode(string(b))
		if e != nil {
			return nil, e
		}
		root := bundle.FS()
		w, e := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(root).WithDirectivesFromFile(bundle.Entry).WithDirectives(policy[0]).WithDirectives("\nSecAuditEngine Off\n"))
		if e != nil {
			return nil, e
		}
		if e = root.Check(); e != nil {
			if closer, ok := w.(io.Closer); ok {
				_ = closer.Close()
			}
			return nil, e
		}
		return w, nil
	}
	if len(policy) > 0 {
		return nil, errors.New("effective replay requires two CRS bundles")
	}

	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if strings.EqualFold(fields[0], "include") || strings.EqualFold(fields[0], "includeoptional") {
			return nil, errors.New("flattened rules required; Include unsupported")
		}
	}
	cfg := coraza.NewWAFConfig().WithDirectives(string(b)).WithDirectives("\nSecAuditEngine Off\nSecRuleEngine On\n")
	return coraza.NewWAF(cfg)
}

func replaySamples(raw []byte) ([]sample, error) {
	s := bufio.NewScanner(bytes.NewReader(raw))
	s.Buffer(make([]byte, 64<<10), 2<<20)
	var out []sample
	seen := map[string]bool{}
	for s.Scan() {
		if len(bytes.TrimSpace(s.Bytes())) == 0 {
			continue
		}
		if len(out) >= compareSampleLimit {
			return nil, errors.New("sample limit exceeded")
		}
		var v sample
		d := json.NewDecoder(bytes.NewReader(s.Bytes()))
		d.DisallowUnknownFields()
		if err := d.Decode(&v); err != nil {
			return nil, errors.New("invalid sample JSON")
		}
		var extra any
		if d.Decode(&extra) != io.EOF {
			return nil, errors.New("trailing sample JSON")
		}
		if v.Name == "" || len(v.Name) > 128 || seen[v.Name] || len(v.URI) > 8192 || !strings.HasPrefix(v.URI, "/") || strings.HasPrefix(v.URI, "//") || len(v.Body) > 1<<20 || len(v.Headers) > 64 || len(v.ContentType) > 256 {
			return nil, errors.New("invalid sample bounds or duplicate identity")
		}
		seen[v.Name] = true
		v.Method = strings.ToUpper(strings.TrimSpace(v.Method))
		if v.Method == "" {
			v.Method = http.MethodGet
		}
		if len(v.Method) > 32 || strings.ContainsAny(v.URI, "\r\n\x00") {
			return nil, errors.New("invalid request metadata")
		}
		keys := map[string]bool{}
		for k, val := range v.Headers {
			lk := strings.ToLower(k)
			if len(k) == 0 || len(k) > 128 || len(val) > 8192 || strings.ContainsAny(k+val, "\r\n\x00") || keys[lk] || lk == "host" || lk == "content-length" || lk == "transfer-encoding" || lk == "x-waf-vector-skip" || (lk == "content-type" && v.ContentType != "") {
				return nil, errors.New("ambiguous or invalid replay header")
			}
			keys[lk] = true
		}
		if v.Host != "" && (len(v.Host) > 253 || strings.ContainsAny(v.Host, "\r\n\x00 /\t")) {
			return nil, errors.New("invalid sample host")
		}
		if v.Response != nil {
			r := v.Response
			if r.Status < 200 || r.Status > 599 || len(r.Body) > 1<<20 || len(r.Headers) > 64 {
				return nil, errors.New("invalid response sample")
			}
			seen := map[string]bool{}
			for k, val := range r.Headers {
				lk := strings.ToLower(k)
				if len(k) == 0 || len(k) > 128 || len(val) > 8192 || strings.ContainsAny(k+val, "\r\n\x00") || seen[lk] || lk == "content-length" || lk == "transfer-encoding" {
					return nil, errors.New("invalid response headers")
				}
				seen[lk] = true
			}
		}
		if _, err := sampleRequest(v); err != nil {
			return nil, errors.New("invalid replay request")
		}
		out = append(out, v)
	}
	if s.Err() != nil || len(out) == 0 {
		return nil, errors.New("empty or invalid corpus")
	}
	return out, nil
}

func replayOne(waf coraza.WAF, sc sample) (replayObservation, error) {
	out := replayObservation{RuleIDs: []int{}}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.10", 54321, "192.0.2.20", 443)
	tx.ProcessURI(sc.URI, sc.Method, "HTTP/1.1")
	host := sc.Host
	if host == "" {
		host = "qualification.local"
	}
	tx.AddRequestHeader("Host", host)
	tx.SetServerName(host)
	// Pinned Coraza v3.8.1 ProcessURI already extracts ordered GET arguments.
	// Do not add them again (would distort argument limits and rule matching).
	// Make the map-backed header representation deterministic across both engines.
	keys := make([]string, 0, len(sc.Headers))
	for k := range sc.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		tx.AddRequestHeader(k, sc.Headers[k])
	}
	if sc.ContentType != "" {
		tx.AddRequestHeader("Content-Type", sc.ContentType)
	}
	if sc.Body != "" {
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(sc.Body)))
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		out.Interrupted = true
		out.Phase = "request_headers"
	} else {
		if sc.Body != "" {
			if !tx.IsRequestBodyAccessible() {
				return out, errors.New("body inspection unavailable")
			}
			it, n, err := tx.WriteRequestBody([]byte(sc.Body))
			if err != nil {
				return out, errors.New("body processing error")
			}
			if it != nil {
				out.Interrupted = true
				out.Phase = "request_body_write"
			} else if int64(n) != int64(len(sc.Body)) {
				return out, errors.New("partial body replay refused")
			}
		}
		if !out.Interrupted {
			it, err := tx.ProcessRequestBody()
			if err != nil {
				return out, errors.New("request processing error")
			}
			if it != nil {
				out.Interrupted = true
				out.Phase = "request_body"
			}
		}
	}
	if !out.Interrupted && sc.Response != nil {
		r := sc.Response
		keys := make([]string, 0, len(r.Headers))
		for k := range r.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			tx.AddResponseHeader(k, r.Headers[k])
		}
		tx.AddResponseHeader("Content-Length", strconv.Itoa(len(r.Body)))
		if it := tx.ProcessResponseHeaders(r.Status, "HTTP/1.1"); it != nil {
			out.Interrupted = true
			out.Phase = "response_headers"
		} else {
			if r.Body != "" {
				// Refuse to report complete response replay if the effective policy
				// does not inspect this supplied body or only consumes a prefix.
				if !tx.IsResponseBodyAccessible() || !tx.IsResponseBodyProcessable() {
					return out, errors.New("response inspection unavailable")
				}
				it, n, e := tx.WriteResponseBody([]byte(r.Body))
				if e != nil {
					return out, e
				}
				if it != nil {
					out.Interrupted = true
					out.Phase = "response_body_write"
				} else if n != len(r.Body) {
					return out, errors.New("partial response body replay")
				}
			}
			if !out.Interrupted {
				it, e := tx.ProcessResponseBody()
				if e != nil {
					return out, e
				}
				if it != nil {
					out.Interrupted = true
					out.Phase = "response_body"
				}
			}
		}
	}
	tx.ProcessLogging()
	seen := map[int]bool{}
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if !seen[id] {
			if len(seen) >= compareMatchLimit {
				return out, errors.New("matched-rule limit exceeded")
			}
			seen[id] = true
			out.RuleIDs = append(out.RuleIDs, id)
		}
	}
	sort.Ints(out.RuleIDs)
	return out, nil
}

func compareReplays(old, new []byte, samples []sample, policy ...string) (replayReport, error) {
	rep := replayReport{Schema: "waf-e012-request-replay-v1", Status: "COMPARED_NOT_APPROVED", Details: []replayDelta{}}
	if len(policy) == 1 {
		rep.Schema = "waf-e012-effective-replay-v2"
		h := sha256.Sum256([]byte(policy[0]))
		rep.PolicySHA = hex.EncodeToString(h[:])
		for _, s := range samples {
			if s.Response == nil {
				return rep, errors.New("effective replay requires a response sample")
			}
		}
	} else {
		for _, s := range samples {
			if s.Response != nil {
				return rep, errors.New("response samples require effective replay mode")
			}
		}
	}
	a, err := replayWAF(old, policy...)
	if err != nil {
		return rep, errors.New("baseline rule compilation refused")
	}
	if c, ok := a.(io.Closer); ok {
		defer c.Close()
	}
	b, err := replayWAF(new, policy...)
	if err != nil {
		return rep, errors.New("candidate rule compilation refused")
	}
	if c, ok := b.(io.Closer); ok {
		defer c.Close()
	}
	totalMatches := 0
	for i, s := range samples {
		x, e := replayOne(a, s)
		if e != nil {
			return rep, fmt.Errorf("baseline sample %d incomplete", i+1)
		}
		y, e := replayOne(b, s)
		if e != nil {
			return rep, fmt.Errorf("candidate sample %d incomplete", i+1)
		}
		totalMatches += len(x.RuleIDs) + len(y.RuleIDs)
		if totalMatches > compareTotalMatchLimit {
			return rep, errors.New("aggregate matched-rule limit exceeded")
		}
		d := replayDelta{Sample: i + 1, Baseline: x, Candidate: y, Added: missing(x.RuleIDs, y.RuleIDs), Removed: missing(y.RuleIDs, x.RuleIDs)}
		if len(d.Added)+len(d.Removed) > 0 || x.Interrupted != y.Interrupted || x.Phase != y.Phase {
			rep.Changed++
		}
		if !x.Interrupted && y.Interrupted {
			rep.NewlyInterrupted++
		}
		if x.Interrupted && !y.Interrupted {
			rep.NoLongerInterrupted++
		}
		rep.Details = append(rep.Details, d)
	}
	rep.Samples = len(samples)
	return rep, nil
}

func runCompare(args []string) error {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	old := fs.String("baseline", "", "trusted flattened baseline rule file")
	oldPin := fs.String("baseline-sha256", "", "independently approved baseline digest")
	new := fs.String("candidate", "", "trusted flattened candidate rule file")
	newPin := fs.String("candidate-sha256", "", "independently approved candidate digest")
	corpus := fs.String("corpus", "", "trusted JSONL request corpus")
	corpusPin := fs.String("corpus-sha256", "", "independently approved corpus digest")
	out := fs.String("output", "", "new private report file")
	policyPath := fs.String("policy-directives", "", "exact effective site directives exported by Policy Review")
	policyPin := fs.String("policy-directives-sha256", "", "independently reviewed effective directives SHA-256")
	ack := fs.Bool("isolated-trusted-inputs", false, "confirm offline trusted snapshots, no live mounts or credentials")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*ack || *out == "" || fs.NArg() != 0 {
		return errors.New("explicit isolated trusted input acknowledgement and new output required")
	}
	a, err := replayInput(*old, *oldPin, compareRuleLimit)
	if err != nil {
		return errors.New("baseline input refused")
	}
	b, err := replayInput(*new, *newPin, compareRuleLimit)
	if err != nil {
		return errors.New("candidate input refused")
	}
	c, err := replayInput(*corpus, *corpusPin, compareCorpusLimit)
	if err != nil {
		return errors.New("corpus input refused")
	}
	samples, err := replaySamples(c)
	if err != nil {
		return err
	}
	var policy []string
	if rulebundle.Is(string(a)) || rulebundle.Is(string(b)) {
		if !rulebundle.Is(string(a)) || !rulebundle.Is(string(b)) {
			return errors.New("both snapshots must be CRS bundles")
		}
		p, e := replayInput(*policyPath, *policyPin, 1<<20)
		if e != nil {
			return errors.New("effective site policy refused")
		}
		policy = []string{string(p)}
	} else if *policyPath != "" || *policyPin != "" {
		return errors.New("effective replay requires CRS bundles")
	}
	rep, err := compareReplays(a, b, samples, policy...)
	if err != nil {
		return err
	}
	rep.BaselineSHA = *oldPin
	rep.CandidateSHA = *newPin
	rep.CorpusSHA = *corpusPin
	rep.GeneratedAt = time.Now().UTC().Format(time.RFC3339Nano)
	payload, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if len(payload)+1 > 2<<20 {
		return errors.New("report size limit exceeded")
	}
	if err := publishPrivate(*out, append(payload, '\n')); err != nil {
		return err
	}
	fmt.Println("COMPARED_NOT_APPROVED")
	return nil
}
func publishPrivate(out string, payload []byte) error {
	f, err := os.CreateTemp(filepath.Dir(out), ".waf-replay-*")
	if err != nil {
		return err
	}
	// Publish complete synced bytes atomically, without replacing any existing path.
	defer os.Remove(f.Name())
	_, err = f.Write(payload)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return errors.New("report write failed")
	}
	if err = os.Link(f.Name(), out); err != nil {
		return errors.New("report publication refused")
	}
	return nil
}

func runCaptureRules(args []string) error {
	flags := flag.NewFlagSet("capture-rules", flag.ContinueOnError)
	dir := flags.String("source-dir", "", "isolated directory containing the rule entry and CRS dependencies")
	entry := flags.String("logical-entry", "", "original absolute rules_path, e.g. /etc/waf/coraza.conf")
	out := flags.String("output", "", "new private bundle file")
	ack := flags.Bool("isolated-trusted-inputs", false, "reviewed isolated input, no live credentials or mounts")
	if e := flags.Parse(args); e != nil {
		return e
	}
	if !*ack || *dir == "" || *entry == "" || *out == "" || flags.NArg() != 0 {
		return errors.New("explicit isolated trusted input acknowledgement required")
	}
	b, e := rulebundle.Capture(*dir, *entry)
	if e != nil {
		return errors.New("native dependency capture refused")
	}
	text, e := rulebundle.Encode(b)
	if e != nil {
		return e
	}
	if e = publishPrivate(*out, []byte(text)); e != nil {
		return e
	}
	h := sha256.Sum256([]byte(text))
	fmt.Printf("CAPTURED_NOT_APPROVED sha256=%x\n", h)
	return nil
}

package main

// Signature Platform step 2: hand a verified, replayed rule to the existing
// policy review. This writes input files only. The comparison report comes
// from the existing `wafqualify compare`, and the change goes through the
// existing console rule-version panel, proposal and second-person approval.
// Nothing here submits, approves or changes the WAF.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"waf-proxy/internal/rulebundle"
)

const (
	platformReviewSchema = "waf-platform-review-handoff/1"
	platformReviewBegin  = "# BEGIN Signature Platform "
	platformReviewEnd    = "# END Signature Platform "

	platformReviewBaseline   = "active-rules.snapshot"
	platformReviewCandidate  = "candidate-rules.snapshot"
	platformReviewDirectives = "effective-site.conf"
	platformReviewCorpusFn   = "corpus.jsonl"
	platformReviewHandoffFn  = "handoff.json"
	platformReviewReport     = "replay-report.json" // written by wafqualify compare
)

type platformReviewHandoff struct {
	Schema        string            `json:"schema"`
	Status        string            `json:"status"`
	Directory     string            `json:"directory"`
	Site          string            `json:"site"`
	SignatureID   string            `json:"signature_id"`
	Version       int64             `json:"signature_version"`
	ExportSHA     string            `json:"export_sha256"`
	Signer        string            `json:"signer_fingerprint"`
	CorpusID      string            `json:"corpus_id"`
	RuleID        int               `json:"rule_id"`
	Replaces      bool              `json:"replaces_earlier_version"`
	ContextSHA    string            `json:"context_sha256"`
	Files         map[string]string `json:"files_sha256"`
	CorpusSamples int               `json:"corpus_samples"`
	// Expected: MATCH or NO_MATCH per corpus sample name, for the readback.
	Expected map[string]string `json:"expected_results"`
	Skipped  []string          `json:"corpus_skipped,omitempty"`
	Compare  string            `json:"compare_command"`
	Next     []string          `json:"next_steps"`
}

// platformReviewReady: only a change whose replay fully passed is handed on.
func platformReviewReady(results map[string]string) error {
	for _, k := range []string{"COMPILE", "POSITIVE_REPLAY", "NEGATIVE_REPLAY"} {
		if results[k] != platformPass {
			return fmt.Errorf("not handed to review: %s is %s, not PASS", k, results[k])
		}
	}
	if r := results["EVASION_REPLAY"]; r != platformPass && r != platformNotRun {
		return fmt.Errorf("not handed to review: EVASION_REPLAY is %s", r)
	}
	return nil
}

func platformRuleIDUse(id int) *regexp.Regexp {
	return regexp.MustCompile(`(^|[^A-Za-z0-9_])id:` + strconv.Itoa(id) + `([^0-9]|$)`)
}

// platformCandidateBundle returns the site's current bundle with one marked
// block for this signature at the end of the entry file: after all of the
// site's own rules, where step 1 replayed it. An earlier block for the same
// signature is replaced; any other use of the rule id is refused.
func platformCandidateBundle(current string, p *platformPackage, rule string) (string, bool, error) {
	if !rulebundle.Is(current) {
		return "", false, errors.New("not handed to review: the site's rules use the old single-file format; step 2 needs a captured rule bundle (see INSTALL.md, reviewed rule versions)")
	}
	b, e := rulebundle.Decode(current)
	if e != nil {
		return "", false, errors.New("the site's current rule bundle cannot be read")
	}
	if !platformSigID.MatchString(p.SignatureID) || strings.ContainsAny(p.Signer+p.ExportSHA, "\r\n") {
		return "", false, errors.New("package identity cannot be written into the rules")
	}
	begin, end := platformReviewBegin+p.SignatureID+" ", platformReviewEnd+p.SignatureID
	var kept []string
	inBlock, replaced := false, false
	for _, line := range strings.SplitAfter(string(b.Files[b.Entry]), "\n") {
		trimmed := strings.TrimRight(line, "\r\n")
		switch {
		case !inBlock && strings.HasPrefix(trimmed, begin):
			if replaced {
				return "", false, errors.New("the site's rules contain this signature twice; fix them before review")
			}
			inBlock, replaced = true, true
		case inBlock && trimmed == end:
			inBlock = false
		case !inBlock:
			kept = append(kept, line)
		}
	}
	if inBlock {
		return "", false, errors.New("the site's rules contain an unterminated Signature Platform block")
	}
	entry := strings.Join(kept, "")
	id := platformRuleID(rule)
	use := platformRuleIDUse(id)
	names := make([]string, 0, len(b.Files))
	for name := range b.Files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		text := string(b.Files[name])
		if name == b.Entry {
			text = entry
		}
		if use.MatchString(text) {
			return "", false, fmt.Errorf("rule id %d is already used in %s outside this signature's block", id, name)
		}
	}
	if entry != "" && !strings.HasSuffix(entry, "\n") {
		entry += "\n"
	}
	entry += fmt.Sprintf("%s%sversion %d\n# export sha256 %s, signer %s. Log only. Prepared by waf-proxy platform-content for policy review.\n%s%s\n",
		platformReviewBegin, p.SignatureID+" ", p.SignatureVersion, p.ExportSHA, p.Signer, rule, end)
	b.Files[b.Entry] = []byte(entry)
	out, e := rulebundle.Encode(b)
	if e != nil {
		return "", false, fmt.Errorf("candidate rule bundle refused: %w", e)
	}
	if out == current {
		return "", false, errors.New("the site already has exactly this signature version")
	}
	return out, replaced, nil
}

// platformReviewCorpus turns the package's test requests into the JSONL
// corpus `wafqualify compare` reads. Effective (v2) comparison needs a
// response per sample; the rule is request-only, so a plain 200 with no body
// stands in, and the handoff says so.
func platformReviewCorpus(fixtures []platformFixture, host string) ([]byte, []string, error) {
	b, skipped, _, e := platformReviewCorpusExpected(fixtures, host)
	return b, skipped, e
}

func platformReviewCorpusExpected(fixtures []platformFixture, host string) ([]byte, []string, map[string]string, error) {
	type response struct {
		Status int `json:"status"`
	}
	type sample struct {
		Name     string   `json:"name"`
		Method   string   `json:"method"`
		URI      string   `json:"uri"`
		Host     string   `json:"host,omitempty"`
		Response response `json:"response"`
	}
	var out []byte
	var skipped []string
	seen, expected := map[string]bool{}, map[string]string{}
	for i, f := range fixtures {
		method, target, why := platformRequestLine(f.Request)
		if why == "" && f.Expected != "MATCH" && f.Expected != "NO_MATCH" {
			why = "unknown expected result"
		}
		if why != "" {
			skipped = append(skipped, fmt.Sprintf("%.128s: %s", f.ID, why))
			continue
		}
		name := f.ID
		if name == "" || len(name) > 128 || seen[name] || strings.ContainsAny(name, "\r\n\x00") {
			name = fmt.Sprintf("fixture-%d", i+1)
		}
		seen[name], expected[name] = true, f.Expected
		line, e := json.Marshal(sample{Name: name, Method: method, URI: target, Host: host, Response: response{Status: 200}})
		if e != nil {
			return nil, nil, nil, e
		}
		out = append(append(out, line...), '\n')
	}
	if len(out) == 0 {
		return nil, skipped, nil, errors.New("not handed to review: no test request can be replayed by wafqualify compare")
	}
	return out, skipped, expected, nil
}

func platformWriteNew(path string, data []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if e != nil {
		return e
	}
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	return e
}

// platformPrepareReview writes the review inputs into dir, which must not exist.
func platformPrepareReview(dir string, site *platformSite, siteName string, p *platformPackage, corpus *platformCorpus, rule string, results map[string]string) (*platformReviewHandoff, error) {
	if err := platformReviewReady(results); err != nil {
		return nil, err
	}
	candidate, replaced, err := platformCandidateBundle(site.Rules, p, rule)
	if err != nil {
		return nil, err
	}
	samples, skipped, expected, err := platformReviewCorpusExpected(corpus.Fixtures, site.Host)
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{
		platformReviewBaseline:   []byte(site.Rules),
		platformReviewCandidate:  []byte(candidate),
		platformReviewDirectives: []byte(site.Directives),
		platformReviewCorpusFn:   samples,
	}
	h := &platformReviewHandoff{Schema: platformReviewSchema, Status: "PREPARED_NOT_SUBMITTED", Directory: abs, Site: siteName, SignatureID: p.SignatureID,
		Version: p.SignatureVersion, ExportSHA: p.ExportSHA, Signer: p.Signer, CorpusID: corpus.ID, RuleID: platformRuleID(rule), Replaces: replaced,
		ContextSHA: site.Context, Files: map[string]string{}, CorpusSamples: strings.Count(string(samples), "\n"), Skipped: skipped, Expected: expected}
	for name, data := range files {
		h.Files[name] = reviewHash(data)
	}
	q := func(name string) string { return shellQuote(filepath.Join(abs, name)) }
	h.Compare = strings.Join([]string{"wafqualify compare",
		"--baseline " + q(platformReviewBaseline), "--baseline-sha256 " + h.Files[platformReviewBaseline],
		"--candidate " + q(platformReviewCandidate), "--candidate-sha256 " + h.Files[platformReviewCandidate],
		"--policy-directives " + q(platformReviewDirectives), "--policy-directives-sha256 " + h.Files[platformReviewDirectives],
		"--corpus " + q(platformReviewCorpusFn), "--corpus-sha256 " + h.Files[platformReviewCorpusFn],
		"--output " + q(platformReviewReport), "--isolated-trusted-inputs"}, " ")
	h.Next = []string{
		"Check in Policy Review that the site's active snapshot SHA-256 is " + h.Files[platformReviewBaseline] + " and its context SHA-256 is " + site.Context + "; if not, the running WAF differs from the saved configuration and the proposal will be refused.",
		"Run compare_command and note the SHA-256 of " + platformReviewReport + ".",
		"In Policy Review, Rule version: select site " + siteName + ", choose " + platformReviewCandidate + " with pin " + h.Files[platformReviewCandidate] + " and " + platformReviewReport + " with its pin, prepare, then submit the proposal.",
		"A second named reviewer approves or rejects it in the console. Nothing is enforced until then; the rule is log only.",
	}
	if err := os.Mkdir(abs, 0o700); err != nil {
		return nil, fmt.Errorf("-review-out must name a new directory: %w", err)
	}
	handoff, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return nil, err
	}
	files[platformReviewHandoffFn] = append(handoff, '\n')
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := platformWriteNew(filepath.Join(abs, name), files[name]); err != nil {
			return nil, fmt.Errorf("review files incomplete in %s: %w", abs, err)
		}
	}
	return h, nil
}

func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:@") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

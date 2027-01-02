package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"waf-proxy/internal/rulebundle"
)

// platformBundleSite writes a site whose rules capture as a bundle.
func platformBundleSite(t *testing.T, dir, extra string) string {
	t.Helper()
	for name, text := range map[string]string{
		"main.conf":  "SecRuleEngine On\nInclude extra.conf\n",
		"extra.conf": "SecRule ARGS \"@contains evil\" \"id:1001,phase:2,deny,status:403,log\"\n" + extra,
	} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); e != nil {
			t.Fatal(e)
		}
	}
	snap := captureEffectiveRules(filepath.Join(dir, "main.conf"))
	if snap == nil || !rulebundle.Is(snap.Text) {
		t.Fatal("expected a captured bundle")
	}
	return snap.Text
}

func platformTestPackage(version int64) *platformPackage {
	return &platformPackage{SignatureID: "SIG-1", SignatureVersion: version, ExportSHA: strings.Repeat("a", 64), Signer: strings.Repeat("b", 64), Rule: platformRule{Method: "GET", Literal: "/A.action"}}
}

func TestPlatformReviewCandidateBundle(t *testing.T) {
	current := platformBundleSite(t, t.TempDir(), "")
	p1 := platformTestPackage(1)
	rule := platformMustCompile(t, p1)
	cand, replaced, err := platformCandidateBundle(current, p1, rule)
	if err != nil || replaced {
		t.Fatal(err, replaced)
	}
	a, b := ruleSnapshot{SHA: reviewHash([]byte(current)), Text: current}, ruleSnapshot{SHA: reviewHash([]byte(cand)), Text: cand}
	// The review admits it: valid bundle, same non-rule settings, rule once, at the end.
	if !validRuleSnapshot(b) || !sameRuleSettings(b, a) {
		t.Fatal("candidate would be refused by rule-version review")
	}
	bundle, _ := rulebundle.Decode(cand)
	entry := string(bundle.Files[bundle.Entry])
	if strings.Count(entry, "id:"+itoa(platformRuleID(rule))) != 1 || !strings.HasSuffix(entry, rule+platformReviewEnd+"SIG-1\n") || !strings.Contains(entry, "export sha256 "+p1.ExportSHA) {
		t.Fatalf("candidate entry:\n%s", entry)
	}
	// A new version replaces the block; the other files are untouched.
	p2 := platformTestPackage(2)
	cand2, replaced, err := platformCandidateBundle(cand, p2, platformMustCompile(t, p2))
	old, _ := rulebundle.Decode(current)
	next, _ := rulebundle.Decode(cand2)
	entry2 := string(next.Files[next.Entry])
	if err != nil || !replaced || strings.Count(entry2, platformReviewBegin) != 1 || !strings.Contains(entry2, "SIG-1 version 2\n") || strings.Contains(entry2, "version 1\n") || strings.Count(entry2, "id:"+itoa(platformRuleID(rule))) != 1 {
		t.Fatal(err, replaced, entry2)
	}
	for name := range old.Files {
		if name != old.Entry && string(old.Files[name]) != string(next.Files[name]) {
			t.Fatalf("%s changed", name)
		}
	}
	if _, _, err := platformCandidateBundle(cand, p1, rule); err == nil {
		t.Fatal("same version accepted as a change")
	}
	// Refusals: id used elsewhere, old single-file format, broken block.
	clash := platformBundleSite(t, t.TempDir(), "SecAction \"id:"+itoa(platformRuleID(rule))+",phase:1,pass,nolog\"\n")
	if _, _, err := platformCandidateBundle(clash, p1, rule); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("id clash: %v", err)
	}
	if _, _, err := platformCandidateBundle("SecRule ARGS \"@contains x\" \"id:1,phase:2,deny,log\"\n", p1, rule); err == nil {
		t.Fatal("single-file format accepted")
	}
	broken := strings.Replace(string(next.Files[next.Entry]), platformReviewEnd+"SIG-1\n", "", 1)
	next.Files[next.Entry] = []byte(broken)
	if text, e := rulebundle.Encode(next); e != nil {
		t.Fatal(e)
	} else if _, _, err := platformCandidateBundle(text, p1, rule); err == nil {
		t.Fatal("unterminated block accepted")
	}
}


func TestPlatformReviewOnlyPassingReplays(t *testing.T) {
	ok := map[string]string{"COMPILE": platformPass, "POSITIVE_REPLAY": platformPass, "NEGATIVE_REPLAY": platformPass, "EVASION_REPLAY": platformNotRun}
	if platformReviewReady(ok) != nil {
		t.Fatal("passing replay refused")
	}
	for k, v := range map[string]string{"COMPILE": platformFail, "POSITIVE_REPLAY": platformInconclusive, "NEGATIVE_REPLAY": platformUnsupported, "EVASION_REPLAY": platformFail} {
		bad := map[string]string{}
		for a, b := range ok {
			bad[a] = b
		}
		bad[k] = v
		if platformReviewReady(bad) == nil {
			t.Errorf("%s=%s handed to review", k, v)
		}
	}
	corpus, skipped, err := platformReviewCorpus(platformCases([3]string{"POSITIVE", "MATCH", "GET /a?x=1"}), "a.example")
	if err != nil || len(skipped) != 0 || !strings.Contains(string(corpus), `"response":{"status":200}`) {
		t.Fatal(string(corpus), skipped, err)
	}
	cases := platformCases([3]string{"POSITIVE", "MATCH", "GET /a"})
	cases[0].Request["header"] = "x"
	if _, skipped, err := platformReviewCorpus(cases, "a.example"); err == nil || len(skipped) != 1 {
		t.Fatal("unreplayable corpus accepted", skipped, err)
	}
}

// End to end: the command's files, the existing wafqualify compare, and the
// existing rule-version review checks, with nothing changed on disk.
func TestPlatformReviewHandoffEndToEnd(t *testing.T) {
	version, e := platformEngineVersion()
	if e != nil {
		t.Fatal(e)
	}
	f := newPlatformForge()
	f.engine = version
	pkg, sha := f.export(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(405)
			return
		}
		var out any = pkg
		if strings.HasSuffix(r.URL.Path, "/corpora") {
			out = f.corpora(sha)
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()
	dir := t.TempDir()
	platformBundleSite(t, dir, "")
	conf := filepath.Join(dir, "config.json")
	cfgRaw, _ := json.Marshal(map[string]any{"engine_mode": "On", "policies": []any{map[string]any{"name": "p", "rules_path": filepath.Join(dir, "main.conf"), "paranoia_level": 1}},
		"sites": []any{map[string]any{"name": "s", "listen": ":1", "hostnames": []string{"a.example"}, "policy": "p"}}})
	if e := os.WriteFile(conf, cfgRaw, 0o600); e != nil {
		t.Fatal(e)
	}
	t.Setenv(platformTokenEnv, "secret-token")
	out := filepath.Join(t.TempDir(), "review")
	run := func(extra ...string) (map[string]any, error) {
		r, w, _ := os.Pipe()
		old := os.Stdout
		os.Stdout = w
		err := runPlatformContent(append([]string{"-config", conf, "-site", "s", "-platform", srv.URL, "-tenant", "t1", "-instance", "waf-1", "-signer", f.pin(), "-export", sha}, extra...))
		os.Stdout = old
		_ = w.Close()
		b, _ := io.ReadAll(r)
		var rep map[string]any
		_ = json.Unmarshal(b, &rep)
		return rep, err
	}
	rep, err := run("-review-out", out)
	if err != nil {
		t.Fatal(err)
	}
	var h platformReviewHandoff
	hb, _ := os.ReadFile(filepath.Join(out, platformReviewHandoffFn))
	if json.Unmarshal(hb, &h) != nil || h.Status != "PREPARED_NOT_SUBMITTED" || h.CorpusSamples != 2 || rep["review_handoff"] == nil || rep["submitted"] != false {
		t.Fatalf("handoff %+v report %v", h, rep["review_handoff"])
	}
	for name, want := range h.Files {
		b, e := os.ReadFile(filepath.Join(out, name))
		if st, _ := os.Stat(filepath.Join(out, name)); e != nil || reviewHash(b) != want || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v", name, e)
		}
	}
	if _, err := run("-review-out", out); err == nil {
		t.Fatal("existing review directory reused")
	}

	// Run the printed compare command with the real wafqualify.
	bin := filepath.Join(t.TempDir(), "wafqualify")
	gobin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if b, e := exec.Command(gobin, "build", "-o", bin, "./cmd/wafqualify").CombinedOutput(); e != nil {
		t.Fatalf("build wafqualify: %v\n%s", e, b)
	}
	cmd := exec.Command("sh", "-c", strings.Replace(h.Compare, "wafqualify ", bin+" ", 1))
	if b, e := cmd.CombinedOutput(); e != nil || strings.TrimSpace(string(b)) != "COMPARED_NOT_APPROVED" {
		t.Fatalf("compare: %v\n%s", e, b)
	}
	report, _ := os.ReadFile(filepath.Join(out, platformReviewReport))

	// What the console panel would build, checked by the server's review rules.
	cfg, e := loadConfig(conf)
	if e != nil {
		t.Fatal(e)
	}
	base, _ := os.ReadFile(filepath.Join(out, platformReviewBaseline))
	cand, _ := os.ReadFile(filepath.Join(out, platformReviewCandidate))
	live := ruleSnapshot{SHA: reviewHash(base), Text: string(base)}
	if now := captureEffectiveRules(cfg.Policies[0].RulesPath); now == nil || *now != live {
		t.Fatal("baseline differs from what the running WAF would pin")
	}
	if h.ContextSHA != ruleContext(cfg, cfg.Sites[0]) {
		t.Fatal("context mismatch")
	}
	rt := &runtimeState{cfg: cfg, ruleSnapshots: map[string]ruleSnapshot{"s": live}}
	next, _ := cloneConfig(cfg)
	v := siteRuleVersion{Current: ruleSnapshot{SHA: reviewHash(cand), Text: string(cand)}, Previous: live, ContextSHA: h.ContextSHA, ReportSHA: reviewHash(report), Report: string(report), Action: "update"}
	next.Sites[0].RuleVersion = &v
	if !validRuleVersion(&v) {
		t.Fatal("rule version refused")
	}
	if err := reviewRuleChanges(rt, next); err != nil {
		t.Fatal(err)
	}
	var cmp ruleReplayEvidence
	_ = json.Unmarshal(report, &cmp)
	rid := platformRuleID(platformMustCompile(t, &platformPackage{SignatureID: "SIG-1", SignatureVersion: 2, Rule: platformRule{Method: "GET", Literal: "/A.action"}}))
	if cmp.Samples != 2 || cmp.Newly != 0 || len(cmp.Details[0].Added) != 1 || cmp.Details[0].Added[0] != rid || len(cmp.Details[1].Added) != 0 {
		t.Fatalf("comparison: %+v", cmp)
	}
	if after, _ := os.ReadFile(conf); string(after) != string(cfgRaw) {
		t.Fatal("configuration changed")
	}
	// A failing replay writes nothing.
	f.fixtures[1]["e"] = "MATCH"
	r2 := filepath.Join(t.TempDir(), "r2")
	if _, err := run("-review-out", r2); err == nil || !strings.Contains(err.Error(), "NEGATIVE_REPLAY") {
		t.Fatalf("failing replay handed on: %v", err)
	}
	if _, e := os.Stat(r2); !os.IsNotExist(e) {
		t.Fatal("refused run created review files")
	}
}

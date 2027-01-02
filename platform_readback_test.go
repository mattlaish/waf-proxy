package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"waf-proxy/internal/rulebundle"

	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
)

// readbackLab is a test site running the real engine on a rule snapshot and
// a console answering /api/policy-review and /api/matches as the real ones.
type readbackLab struct {
	t        *testing.T
	mu       sync.Mutex
	cfg      Config
	snap     ruleSnapshot // what the console reports
	engine   http.Handler // what the site enforces
	matches  []matchRec
	flood    bool // console returns only newer records (ring overflow)
	console  *httptest.Server
	site     *httptest.Server
	siteName string
}

func (l *readbackLab) enforce(text string) {
	l.t.Helper()
	b, e := rulebundle.Decode(text)
	if e != nil {
		l.t.Fatal(e)
	}
	directives := ruleEffectiveDirectives(l.cfg, l.cfg.Sites[0])
	waf, e := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(b.FS()).WithDirectivesFromFile(b.Entry).WithDirectives(directives + "\nSecAuditEngine Off\n").
		WithErrorCallback(func(m types.MatchedRule) {
			l.mu.Lock()
			l.matches = append(l.matches, matchRec{OccurredAt: time.Now().UTC().Format(time.RFC3339Nano), Site: l.siteName, RuleID: m.Rule().ID(), URI: m.URI()})
			l.mu.Unlock()
		}))
	if e != nil {
		l.t.Fatal(e)
	}
	l.mu.Lock()
	l.engine = txhttp.WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	l.mu.Unlock()
}

func newReadbackLab(t *testing.T, cfg Config) *readbackLab {
	l := &readbackLab{t: t, cfg: cfg, siteName: cfg.Sites[0].Name}
	l.console = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer console-session" {
			http.Error(w, "no", 403)
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		switch r.URL.Path {
		case "/api/policy-review":
			rt := &runtimeState{cfg: l.cfg, ruleSnapshots: map[string]ruleSnapshot{l.siteName: l.snap}}
			writeJSON(w, map[string]any{"rule_version_bases": policyReviewRuleBases(rt), "active": policyProjection(l.cfg)})
		case "/api/matches":
			out := make([]matchRec, 0, len(l.matches))
			for i := len(l.matches) - 1; i >= 0; i-- {
				out = append(out, l.matches[i])
			}
			if l.flood {
				out = []matchRec{{OccurredAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano), Site: l.siteName, RuleID: 1, URI: "/other"}}
			}
			writeJSON(w, out)
		default:
			http.NotFound(w, r)
		}
	}))
	l.site = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		h := l.engine
		l.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(func() { l.console.Close(); l.site.Close() })
	return l
}

func (l *readbackLab) client() *platformAdminClient {
	return &platformAdminClient{base: l.console.URL, session: "console-session", admin: l.console.Client(), target: l.site.Client(), targetBase: l.site.URL}
}

func TestPlatformReadbackApprovedAndRolledBack(t *testing.T) {
	dir := t.TempDir()
	platformBundleSite(t, dir, "")
	cfg := Config{EngineMode: "On", Policies: []PolicyConfig{{Name: "p", RulesPath: filepath.Join(dir, "main.conf"), ParanoiaLevel: 1}}, Sites: []SiteConfig{{Name: "s", Policy: "p", Hostnames: []string{"a.example"}}}}
	raw, _ := json.Marshal(cfg)
	conf := filepath.Join(dir, "config.json")
	if e := os.WriteFile(conf, raw, 0o600); e != nil {
		t.Fatal(e)
	}
	version, _ := platformEngineVersion()
	site, e := platformLoadSite(conf, "s", version)
	if e != nil {
		t.Fatal(e)
	}
	p := platformTestPackage(2)
	rule := platformMustCompile(t, p)
	fixtures := platformCases([3]string{"POSITIVE", "MATCH", "GET /x/a.action"}, [3]string{"NEGATIVE", "NO_MATCH", "GET /"})
	results := map[string]string{"COMPILE": platformPass, "POSITIVE_REPLAY": platformPass, "NEGATIVE_REPLAY": platformPass, "EVASION_REPLAY": platformNotRun}
	out := filepath.Join(t.TempDir(), "review")
	h, e := platformPrepareReview(out, site, "s", p, &platformCorpus{ID: "TC-1", Fixtures: fixtures}, rule, results)
	if e != nil {
		t.Fatal(e)
	}
	handoff, handoffSHA, e := platformLoadHandoff(out)
	if e != nil {
		t.Fatal(e)
	}
	candText, _ := os.ReadFile(filepath.Join(out, platformReviewCandidate))
	base := ruleSnapshot{SHA: site.RulesSHA, Text: site.Rules}
	cand := ruleSnapshot{SHA: reviewHash(candText), Text: string(candText)}

	lab := newReadbackLab(t, cfg)
	check := func(phase string) *platformReadback {
		t.Helper()
		rb, e := platformReadbackCheck(lab.client(), handoff, handoffSHA, out, phase)
		if e != nil {
			t.Fatal(e)
		}
		if e := platformWriteReplace(filepath.Join(out, "readback-"+phase+".json"), rb); e != nil {
			t.Fatal(e)
		}
		return rb
	}

	// Approved in the console but not yet running: both checks fail.
	lab.snap = base
	lab.enforce(base.Text)
	if rb := check(platformPhaseApproved); rb.SnapshotResult != platformFail || rb.TrafficResult != platformFail || rb.Result != platformFail {
		t.Fatalf("not applied: %+v", rb)
	}

	// Approved and running.
	lab.cfg.Sites[0].RuleVersion = &siteRuleVersion{Current: cand, Previous: base, ContextSHA: h.ContextSHA, Action: "update"}
	lab.snap = cand
	lab.enforce(cand.Text)
	rb := check(platformPhaseApproved)
	if rb.Result != platformPass || rb.Cases[0].Observed != "MATCH" || rb.Cases[1].Observed != "NO_MATCH" {
		t.Fatalf("approved: %+v", rb)
	}

	// Rolled back in the console, but the site still enforces the rule.
	lab.cfg.Sites[0].RuleVersion = &siteRuleVersion{Current: base, Previous: cand, ContextSHA: h.ContextSHA, Action: "rollback"}
	lab.snap = base
	if rb := check(platformPhaseRolledBack); rb.SnapshotResult != platformPass || rb.TrafficResult != platformFail || rb.RollbackVerification != platformFail {
		t.Fatalf("stale engine: %+v", rb)
	}

	// Old rules back by another route (no console rollback recorded): not proven.
	lab.cfg.Sites[0].RuleVersion = nil
	lab.enforce(base.Text)
	if rb := check(platformPhaseRolledBack); rb.SnapshotResult != platformFail || rb.RollbackVerification != platformFail {
		t.Fatalf("no rollback recorded: %+v", rb)
	}
	lab.cfg.Sites[0].RuleVersion = &siteRuleVersion{Current: base, Previous: cand, ContextSHA: h.ContextSHA, Action: "rollback"}
	lab.enforce(cand.Text)

	// Matches pushed out of the console's recent list: unknown, not "no match".
	lab.enforce(base.Text)
	lab.flood = true
	if rb := check(platformPhaseRolledBack); rb.TrafficResult != platformInconclusive || rb.RollbackVerification != platformInconclusive {
		t.Fatalf("overflow: %+v", rb)
	}
	lab.flood = false

	// Without a passing approved readback, rollback is not verified.
	saved, _ := os.ReadFile(filepath.Join(out, "readback-approved.json"))
	_ = os.Remove(filepath.Join(out, "readback-approved.json"))
	if rb := check(platformPhaseRolledBack); rb.Result != platformPass || rb.RollbackVerification != platformNotRun {
		t.Fatalf("no approved readback: %+v", rb)
	}
	if e := os.WriteFile(filepath.Join(out, "readback-approved.json"), saved, 0o600); e != nil {
		t.Fatal(e)
	}

	// Rolled back and running: rollback verified.
	rb = check(platformPhaseRolledBack)
	if rb.Result != platformPass || rb.RollbackVerification != platformPass || rb.ApprovedReadbackSHA == "" {
		t.Fatalf("rolled back: %+v", rb)
	}
	if v, e := platformRollbackEvidence(out, "s", p, rule); e != nil || v != platformPass {
		t.Fatalf("rollback evidence: %v %v", v, e)
	}
	other := platformTestPackage(3)
	if _, e := platformRollbackEvidence(out, "s", other, platformMustCompile(t, other)); e == nil {
		t.Fatal("evidence accepted for another package version")
	}
	if _, e := platformRollbackEvidence(out, "other", p, rule); e == nil {
		t.Fatal("evidence accepted for another site")
	}

	// A wrong session is refused and never printed.
	c := lab.client()
	c.session = "wrong-session"
	if _, e := platformReadbackCheck(c, handoff, handoffSHA, out, platformPhaseApproved); e == nil || strings.Contains(e.Error(), "wrong-session") {
		t.Fatalf("wrong session: %v", e)
	}
	// Changed handoff files are refused.
	if e := os.WriteFile(filepath.Join(out, platformReviewCandidate), []byte("x"), 0o600); e != nil {
		t.Fatal(e)
	}
	if _, _, e := platformLoadHandoff(out); e == nil {
		t.Fatal("changed candidate accepted")
	}
}

func TestPlatformReadbackCommandArguments(t *testing.T) {
	t.Setenv(platformAdminSessionEnv, "")
	for name, args := range map[string][]string{
		"no phase":          {"-dir", t.TempDir()},
		"bad phase":         {"-dir", t.TempDir(), "-phase", "active"},
		"no session":        {"-dir", t.TempDir(), "-phase", "approved", "-admin", "https://127.0.0.1:1", "-target", "http://127.0.0.1:2"},
		"unexpected extras": {"-dir", t.TempDir(), "-phase", "approved", "x"},
	} {
		if e := runPlatformReadback(args); e == nil {
			t.Errorf("%s accepted", name)
		}
	}
	t.Setenv(platformAdminSessionEnv, "s")
	for _, admin := range []string{"http://10.0.0.1:9443", "https://u:p@127.0.0.1", "https://127.0.0.1/x"} {
		if e := runPlatformReadback([]string{"-dir", t.TempDir(), "-phase", "approved", "-admin", admin, "-target", "http://127.0.0.1:2"}); e == nil || !strings.Contains(e.Error(), "console") {
			t.Errorf("console address %q: %v", admin, e)
		}
	}
	if e := runPlatformReadback([]string{"-dir", t.TempDir(), "-phase", "approved", "-admin", "https://127.0.0.1:1", "-target", "http://127.0.0.1:2"}); e == nil || !strings.Contains(e.Error(), "review-out") {
		t.Errorf("missing handoff: %v", e)
	}
}

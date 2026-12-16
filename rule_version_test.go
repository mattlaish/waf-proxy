package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Deferred E01.2 cases: authored during Implementation First, NOT_RUN.
func e012VersionSnapshot(text string) ruleSnapshot {
	return ruleSnapshot{SHA: reviewHash([]byte(text)), Text: text}
}
func e012VersionEvidence(a, b ruleSnapshot) string {
	rep := ruleReplayEvidence{Schema: "waf-e012-request-replay-v1", Status: "COMPARED_NOT_APPROVED", Baseline: a.SHA, Candidate: b.SHA, Corpus: strings.Repeat("a", 64), Generated: time.Now().UTC().Format(time.RFC3339Nano), Samples: 1, Details: []ruleReplayDelta{{Sample: 1, Baseline: ruleReplayObservation{IDs: []int{}}, Candidate: ruleReplayObservation{IDs: []int{}}}}}
	raw, _ := json.Marshal(rep)
	return string(raw)
}
func TestE012VersionSnapshotAndEvidence(t *testing.T) {
	a := e012VersionSnapshot("SecRuleEngine On\nSecRule REQUEST_URI \"@contains old\" \"id:123,phase:1,deny,log\"\n")
	b := e012VersionSnapshot(strings.ReplaceAll(a.Text, "old", "new"))
	raw := e012VersionEvidence(a, b)
	v := siteRuleVersion{Current: b, Previous: a, ContextSHA: strings.Repeat("b", 64), ReportSHA: reviewHash([]byte(raw)), Report: raw, Action: "update"}
	if !validRuleVersion(&v) {
		t.Fatal("supported version refused")
	}
	for _, bad := range []string{a.Text + "Include /tmp/external.conf\n", strings.ReplaceAll(a.Text, "@contains old", "@pmFromFile words.txt"), strings.ReplaceAll(a.Text, "deny,log", "deny,ctl:ruleEngine=Off"), a.Text + "SecRule REQUEST_URI \"@contains x\" \"id:123,phase:1,deny,log\"\n"} {
		if validRuleSnapshot(e012VersionSnapshot(bad)) {
			t.Fatal("unsafe snapshot accepted")
		}
	}
	v.ReportSHA = strings.Repeat("c", 64)
	if validRuleVersion(&v) {
		t.Fatal("report tamper accepted")
	}
	b = e012VersionSnapshot(strings.ReplaceAll(b.Text, "SecRuleEngine On", "SecRuleEngine Off"))
	raw = e012VersionEvidence(a, b)
	v.Current = b
	v.Report = raw
	v.ReportSHA = reviewHash([]byte(raw))
	if validRuleVersion(&v) {
		t.Fatal("inspection directive changed")
	}
}
func TestE012OneSiteVersionAndExactRollback(t *testing.T) {
	a := e012VersionSnapshot("SecRule REQUEST_URI \"@contains old\" \"id:123,phase:1,deny,log\"\n")
	b := e012VersionSnapshot(strings.ReplaceAll(a.Text, "old", "new"))
	file := filepath.Join(t.TempDir(), "legacy.conf")
	if err := os.WriteFile(file, []byte(a.Text), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Config{EngineMode: "On", Policies: []PolicyConfig{{Name: "p", RulesPath: file}}, Sites: []SiteConfig{{Name: "a", Policy: "p"}, {Name: "b", Policy: "p"}}}
	rt := &runtimeState{cfg: cfg, ruleSnapshots: map[string]ruleSnapshot{"a": a, "b": a}}
	next, _ := cloneConfig(cfg)
	raw := e012VersionEvidence(a, b)
	v := siteRuleVersion{Current: b, Previous: a, ContextSHA: ruleContext(cfg, cfg.Sites[0]), ReportSHA: reviewHash([]byte(raw)), Report: raw, Action: "update"}
	next.Sites[0].RuleVersion = &v
	if err := reviewRuleChanges(rt, next); err != nil {
		t.Fatal(err)
	}
	next.Sites[1].RuleVersion = &v
	if reviewRuleChanges(rt, next) == nil {
		t.Fatal("two-site review accepted")
	}
	next.Sites[1].RuleVersion = nil
	delete(rt.ruleSnapshots, "b")
	if reviewRuleChanges(rt, next) == nil {
		t.Fatal("unknown other site accepted")
	}
	rt.ruleSnapshots["b"] = a
	if err := os.WriteFile(file, []byte(b.Text), 0600); err != nil {
		t.Fatal(err)
	}
	if reviewRuleChanges(rt, next) == nil {
		t.Fatal("changed legacy source accepted")
	}
	if err := os.WriteFile(file, []byte(a.Text), 0600); err != nil {
		t.Fatal(err)
	}
	live := &runtimeState{cfg: next, ruleSnapshots: map[string]ruleSnapshot{"a": b, "b": a}}
	undo, _ := cloneConfig(next)
	u := *undo.Sites[0].RuleVersion
	u.Current, u.Previous = u.Previous, u.Current
	u.Action = "rollback"
	undo.Sites[0].RuleVersion = &u
	if err := reviewRuleChanges(live, undo); err != nil {
		t.Fatal(err)
	}
	u.ContextSHA = strings.Repeat("f", 64)
	if reviewRuleChanges(live, undo) == nil {
		t.Fatal("wrong rollback context accepted")
	}
}

// The candidate cannot reuse request-only evidence for a CRS bundle. Both
// exact snapshots and the effective policy digest are required by v2.
func TestE012EffectiveReplayContract(t *testing.T) {
	a := e012VersionSnapshot("SecRule REQUEST_URI \"@contains old\" \"id:123,phase:1,deny,log\"\n")
	b := e012VersionSnapshot(strings.ReplaceAll(a.Text, "old", "new"))
	var rep ruleReplayEvidence
	if json.Unmarshal([]byte(e012VersionEvidence(a, b)), &rep) != nil {
		t.Fatal("fixture")
	}
	rep.Schema = "waf-e012-effective-replay-v2"
	rep.PolicySHA = strings.Repeat("c", 64)
	raw, _ := json.Marshal(rep)
	if _, ok := parseRuleReplay(string(raw)); !ok {
		t.Fatal("v2 evidence refused")
	}
	rep.PolicySHA = ""
	raw, _ = json.Marshal(rep)
	if _, ok := parseRuleReplay(string(raw)); ok {
		t.Fatal("unbound effective policy evidence")
	}
}

//go:build linux

package main

import (
	"os"
	"strings"
	"testing"
)

func TestAuthorPrivateStageOnlyExportDeferred(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	a, b := sampleNode("a"), sampleNode("b")
	a.Proposal = nil
	b.Proposal = nil
	selected := plan{Schema: "waf.fleet.plan.v1", BatchSize: 1, Nodes: []node{a, b}}
	draft, e := authorPolicy([]byte(`{"engine_mode":"On","policies":[],"sites":[]}`))
	if e != nil {
		t.Fatal(e)
	}
	drafts := map[string][]byte{"a": draft, "b": draft}
	targets := map[string]preparation{}
	for _, n := range selected.Nodes {
		targets[n.ID] = preparation{BaseConfig: n.ExpectedConfig, BasePolicy: n.ExpectedPolicy, TargetConfig: hash([]byte("new-config-" + n.ID)), TargetPolicy: hash([]byte("new-policy-" + n.ID))}
	}
	p, e := buildAuthorPlan(selected, hash([]byte("source")), root, drafts, targets)
	if e != nil {
		t.Fatal(e)
	}
	again, e := buildAuthorPlan(selected, hash([]byte("source")), root, drafts, targets)
	if e != nil || again.Digest != p.Digest {
		t.Fatal("nondeterministic preparation", e)
	}
	path, e := exportAuthorPlan(root, p)
	if e != nil {
		t.Fatal(e)
	}
	got, digest, e := loadPlan(path, false)
	if e != nil || digest != p.Digest {
		t.Fatal("export digest", e)
	}
	if _, e = loadStagePolicies(got); e != nil {
		t.Fatal("stage input", e)
	}
	for _, n := range got.Nodes {
		if n.Proposal != nil || !n.Stage.Prepared {
			t.Fatal("not stage-only")
		}
	}
	if _, _, e = loadPlan(path, true); e == nil {
		t.Fatal("apply accepted stage plan")
	}
	if _, e = exportAuthorPlan(root, p); e == nil {
		t.Fatal("overwrite/replay")
	}
	stale := targets["a"]
	stale.BaseConfig = strings.Repeat("a", 64)
	targets["a"] = stale
	if _, e = buildAuthorPlan(selected, hash([]byte("source")), root, drafts, targets); e == nil {
		t.Fatal("stale target accepted")
	}
}
func TestAuthorDraftBoundaryDeferred(t *testing.T) {
	for _, s := range []string{`{"engine_mode":"On","policies":[],"sites":[],"topology":{}}`, `{"engine_mode":"On","Engine_mode":"On","policies":[],"sites":[]}`, `{"engine_mode":"On","policies":[],"sites":[],"sites":[]}`} {
		if _, e := authorPolicy([]byte(s)); e == nil {
			t.Fatal("invalid projection accepted")
		}
	}
	before := []byte(`{"engine_mode":"On","policies":[{"name":"p","paranoia_level":1}],"sites":[]}`)
	after := []byte(`{"engine_mode":"On","policies":[{"name":"p","paranoia_level":2}],"sites":[]}`)
	changes := authorChanges(before, after)
	if len(changes) != 1 || changes[0] != "policies[0].paranoia_level" {
		t.Fatal("missing field difference", changes)
	}
}

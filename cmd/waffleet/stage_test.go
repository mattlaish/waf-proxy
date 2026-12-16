//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stageFixture(id string) (node, []byte, proposal) {
	n := sampleNode(id)
	pr := *n.Proposal
	n.Proposal = nil
	b := []byte(`{"engine_mode":"detect","policies":[],"sites":[]}`)
	n.Stage = &stageSpec{PolicyFile: "/private/policy-" + id, PolicySHA: hash(b), TargetPolicy: hash(b), TargetConfig: pr.Target}
	return n, b, pr
}
func stageObservation(n node, p *proposal) inventory {
	probe := n
	probe.Proposal = &proposal{Version: strings.Repeat("a", 32), Base: n.ExpectedConfig, Target: n.Stage.TargetConfig}
	v := sampleObservation(probe, false)
	v.Review = review{}
	if p != nil {
		v.Review = review{Version: p.Version, Base: p.Base, Target: p.Target, State: "pending", Pending: true, Own: true, CanApply: true}
	}
	return v
}
func TestStagePinnedPolicyAndTarget(t *testing.T) {
	n, b, pr := stageFixture("a")
	d := t.TempDir()
	n.Stage.PolicyFile = filepath.Join(d, "policy.json")
	if e := os.WriteFile(n.Stage.PolicyFile, b, 0600); e != nil {
		t.Fatal(e)
	}
	p := plan{BatchSize: 1, Nodes: []node{n}}
	if _, e := loadStagePolicies(p); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(n.Stage.PolicyFile, append(b, ' '), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := loadStagePolicies(p); e == nil {
		t.Fatal("changed bytes")
	}
	raw, e := json.Marshal(map[string]any{"version": pr.Version, "base_sha256": pr.Base, "target_sha256": pr.Target, "author": "fixture", "expires_at": "2026-12-10T00:00:00Z", "state": "pending", "before": json.RawMessage(`{}`), "after": json.RawMessage(b)})
	if e != nil {
		t.Fatal(e)
	}
	if got, e := parseStageResponse(n, raw); e != nil || got != pr {
		t.Fatal("exact target", e)
	}
	n.Stage.TargetPolicy = hash([]byte("other"))
	if _, e := parseStageResponse(n, raw); e == nil {
		t.Fatal("target policy mismatch")
	}
}
func TestStageBatchPauseAndNoApply(t *testing.T) {
	a, ab, ap := stageFixture("a")
	b, bb, bp := stageFixture("b")
	p := plan{BatchSize: 1, Nodes: []node{a, b}}
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	staged := map[string]*proposal{}
	calls := 0
	read := func(n node, _ string) (inventory, error) { return stageObservation(n, staged[n.ID]), nil }
	send := func(n node, _ string, _ []byte) (proposal, error) {
		calls++
		if n.ID == "b" {
			return bp, errors.New("uncertain")
		}
		staged[n.ID] = &ap
		return ap, nil
	}
	digest := hash([]byte("stage-plan"))
	policies := map[string][]byte{"a": ab, "b": bb}
	if e := stagePlan(p, digest, root, nil, policies, read, send); e == nil || calls != 2 {
		t.Fatal("pause")
	}
	rd := filepath.Join(root, digest)
	for _, f := range []string{"00-intent.json", "00-outcome.json", "01-intent.json", "01-outcome.json", "paused.json"} {
		if _, e := os.Stat(filepath.Join(rd, f)); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := os.Stat(filepath.Join(rd, "completion.json")); !os.IsNotExist(e) {
		t.Fatal("unexpected completion")
	}
	if e := stagePlan(p, digest, root, nil, policies, read, send); e == nil || calls != 2 {
		t.Fatal("replay")
	}
	v := stageObservation(a, &ap)
	if stagePreflight(a, v) {
		t.Fatal("pending replacement")
	}
	if !stageReadback(a, v, ap) {
		t.Fatal("readback")
	}
	v.Config = ap.Target
	if stageReadback(a, v, ap) {
		t.Fatal("active base changed")
	}
}

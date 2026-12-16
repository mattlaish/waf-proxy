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

func sampleNode(id string) node {
	return node{ID: id, Origin: "https://" + id + ".example.test", Cert: hash([]byte(id)), TokenFile: "/private/" + id, ExpectedVersion: "v1", ExpectedCommit: "commit1", ExpectedPolicy: hash([]byte("policy-" + id)), ExpectedConfig: hash([]byte("base-" + id)), Proposal: &proposal{Version: strings.Repeat("a", 32), Base: hash([]byte("base-" + id)), Target: hash([]byte("target-" + id))}}
}
func sampleObservation(n node, applied bool) inventory {
	v := inventory{Schema: "waf.fleet.inventory.v1", Version: n.ExpectedVersion, Commit: n.ExpectedCommit, Config: n.ExpectedConfig, Policy: n.ExpectedPolicy, Health: "ALL_REPORTED_UP_NOT_QUALIFIED", Audit: "ready", Package: "LOCAL_GUARDED_ONLY", Review: review{Version: n.Proposal.Version, Base: n.Proposal.Base, Target: n.Proposal.Target, State: "pending", Pending: true, Own: true, CanApply: true}}
	if applied {
		v.Config = n.Proposal.Target
		v.Review.State = "applied"
		v.Review.Pending = false
		v.Review.CanApply = false
	}
	return v
}
func TestFleetPlanStrictPrivateDistinct(t *testing.T) {
	d := t.TempDir()
	p := plan{Schema: "waf.fleet.plan.v1", BatchSize: 1, Nodes: []node{sampleNode("a"), sampleNode("b")}}
	path := filepath.Join(d, "plan.json")
	put := func(p plan) {
		b, _ := json.Marshal(p)
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	put(p)
	if _, _, e := loadPlan(path, true); e != nil {
		t.Fatal(e)
	}
	p.Nodes[1].Cert = p.Nodes[0].Cert
	put(p)
	if _, _, e := loadPlan(path, true); e == nil {
		t.Fatal("duplicate pin")
	}
	if e := os.WriteFile(path, []byte(`{"schema":"x","schema":"y"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e := loadPlan(path, false); e == nil {
		t.Fatal("duplicate key")
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := privateRead(path, 1000); e == nil {
		t.Fatal("public plan")
	}
}
func TestFleetDistinctTokenFiles(t *testing.T) {
	p := plan{Nodes: []node{sampleNode("a"), sampleNode("b")}}
	d := t.TempDir()
	for i := range p.Nodes {
		p.Nodes[i].TokenFile = filepath.Join(d, p.Nodes[i].ID)
		if e := os.WriteFile(p.Nodes[i].TokenFile, []byte(strings.Repeat("a", 43)), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := tokens(p); e == nil {
		t.Fatal("shared credential")
	}
	if e := os.WriteFile(p.Nodes[1].TokenFile, []byte(strings.Repeat("b", 43)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := tokens(p); e != nil {
		t.Fatal(e)
	}
}
func TestFleetPreflightPostflight(t *testing.T) {
	n := sampleNode("a")
	v := sampleObservation(n, false)
	if !preflight(n, v) {
		t.Fatal("exact pending")
	}
	v.HA = true
	if preflight(n, v) {
		t.Fatal("HA")
	}
	v = sampleObservation(n, false)
	v.Review.Own = false
	if preflight(n, v) {
		t.Fatal("author")
	}
	v = sampleObservation(n, false)
	v.Health = "UNKNOWN"
	if preflight(n, v) {
		t.Fatal("unknown health")
	}
	v = sampleObservation(n, true)
	if !postflight(n, v) {
		t.Fatal("readback")
	}
	v.Config = n.ExpectedConfig
	if postflight(n, v) {
		t.Fatal("wrong target")
	}
}
func TestFleetPauseAndJournalNoReplay(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	p := plan{BatchSize: 1, Nodes: []node{sampleNode("a"), sampleNode("b"), sampleNode("c")}}
	applied := map[string]bool{}
	sent := []string{}
	digest := hash([]byte("plan"))
	read := func(n node, _ string) (inventory, error) { return sampleObservation(n, applied[n.ID]), nil }
	send := func(n node, _ string) error {
		sent = append(sent, n.ID)
		if n.ID == "b" {
			return errors.New("uncertain")
		}
		applied[n.ID] = true
		return nil
	}
	if e := applyPlanWith(p, digest, d, nil, read, send); e == nil {
		t.Fatal("expected pause")
	}
	if strings.Join(sent, ",") != "a,b" {
		t.Fatal(sent)
	}
	rd := filepath.Join(d, digest)
	for _, f := range []string{"plan.json", "00-intent.json", "00-outcome.json", "01-intent.json", "01-outcome.json", "paused.json"} {
		if _, e := os.Stat(filepath.Join(rd, f)); e != nil {
			t.Fatal(e)
		}
	}
	for _, f := range []string{"02-intent.json", "completion.json"} {
		if _, e := os.Stat(filepath.Join(rd, f)); !os.IsNotExist(e) {
			t.Fatal("unexpected", f)
		}
	}
	if e := applyPlanWith(p, digest, d, nil, read, send); e == nil || len(sent) != 2 {
		t.Fatal("replay")
	}
}
func TestFleetBatchPreflightBeforeMutation(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	p := plan{BatchSize: 2, Nodes: []node{sampleNode("a"), sampleNode("b")}}
	calls := 0
	read := func(n node, _ string) (inventory, error) {
		v := sampleObservation(n, false)
		if n.ID == "b" {
			v.Health = "REPORTED_DOWN"
		}
		return v, nil
	}
	send := func(node, string) error { calls++; return nil }
	if e := applyPlanWith(p, hash([]byte("batch")), d, nil, read, send); e == nil || calls != 0 {
		t.Fatal("partial preflight mutation")
	}
}
func TestFleetCompletionRequiresEveryReadback(t *testing.T) {
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	p := plan{BatchSize: 2, Nodes: []node{sampleNode("a"), sampleNode("b")}}
	applied := map[string]bool{}
	digest := hash([]byte("success"))
	read := func(n node, _ string) (inventory, error) { return sampleObservation(n, applied[n.ID]), nil }
	send := func(n node, _ string) error { applied[n.ID] = true; return nil }
	if e := applyPlanWith(p, digest, d, nil, read, send); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(filepath.Join(d, digest, "completion.json"))
	if e != nil || !strings.Contains(string(b), "ALL_SELECTED_NODE_READBACKS_MATCHED") {
		t.Fatal("completion")
	}
}

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoreTopologyNodePoolAuthoring(t *testing.T) {
	c := defaultConfig()
	c.Nodes = []NodeConfig{{Name: "old", Host: "192.0.2.10"}}
	c.Pools = []PoolConfig{{Name: "pool", Scheme: "http", LBMethod: "round_robin", Members: []MemberConfig{{Node: "old", Port: 80, Weight: 1}}}}
	c.Sites = []SiteConfig{{Name: "app", Pool: "pool"}}
	p := policyProjection(c)
	p.Topology.Nodes = append(append([]NodeConfig(nil), p.Topology.Nodes...), NodeConfig{Name: "new", Host: "192.0.2.20"})
	target, _ := cloneConfig(c)
	changed, e := applyReviewedTopology(c, &target, p)
	if e != nil || !changed || len(target.Nodes) != 2 || len(c.Nodes) != 1 {
		t.Fatal("node add refused")
	}
	c = target
	p = policyProjection(c)
	p.Topology.Pools = append([]PoolConfig(nil), p.Topology.Pools...)
	p.Topology.Pools[0].Members = []MemberConfig{{Node: "new", Port: 80, Weight: 1}}
	target, _ = cloneConfig(c)
	changed, e = applyReviewedTopology(c, &target, p)
	if e != nil || !changed || target.Pools[0].Members[0].Node != "new" {
		t.Fatal("member edit refused")
	}
	p = policyProjection(c)
	p.Topology.Nodes = []NodeConfig{{Name: "new", Host: "192.0.2.20"}}
	target, _ = cloneConfig(c)
	if _, e = applyReviewedTopology(c, &target, p); e == nil {
		t.Fatal("referenced node deletion admitted")
	}
}
func TestCoreContractPreparedEmptyStoreRestart(t *testing.T) {
	s := newContractStore()
	v := s.snapshotLocked()
	v.Pending = &contractImportPending{Kind: "import", Phase: "prepared", Actor: e052User("b"), IntentID: strings.Repeat("a", 32), BaseSHA: contractStateDigest(v), InputSHA: strings.Repeat("b", 64), ResultSHA: strings.Repeat("c", 64), VersionID: strings.Repeat("d", 16)}
	dir := t.TempDir()
	p := filepath.Join(dir, "api-contracts.json")
	if e := atomicWriteJSONMode(p, v, true, packageAPIStateMax); e != nil {
		t.Fatal(e)
	}
	if verifyPackageAPIStateDir(dir) == nil || verifyAPIStateDir(dir, true) != nil {
		t.Fatal("prepared image admission")
	}
	again := newContractStore()
	if e := again.load(filepath.Join(dir, "config.json")); e != nil || again.importReady() || again.pending == nil {
		t.Fatal("empty prepared marker lost")
	}
}
func TestCoreContractDerivedSiteSelection(t *testing.T) {
	s := newContractStore()
	q := coreContractRequest{Name: "fixture", Application: "sample", Document: `{"openapi":"3.0.3","info":{"title":"sample","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}`}
	base, ver, e := s.prepareImportLocked(q)
	if e != nil {
		t.Fatal(e)
	}
	op := apiOperation{Site: "sample", Method: "GET", Path: "/a", Fingerprint: operationFingerprint("GET", "/a")}
	op.ID = apiOperationID(op.Site, op.Method, op.Path)
	other := op
	other.Site = "other"
	other.ID = apiOperationID(other.Site, other.Method, other.Path)
	v, _, rows, e := prepareContractDerived(base, ver.ContractID, "match", contractDerivedRequest{Site: "sample"}, []apiOperation{op, other})
	if e != nil {
		t.Fatal(e)
	}
	got := rows.([]OperationBinding)
	if len(got) != 1 || got[0].Status != "MATCHED" || got[0].APIOperationID != op.ID || len(base.Bindings) != 0 || validateContractV3State(v) != nil {
		t.Fatal("wrong binding or base mutated")
	}
}
func TestCoreScopedFrozenRequestPhase(t *testing.T) {
	rules := "SecRuleEngine On\nSecRequestBodyAccess On\nSecRule REQUEST_URI \"@streq /fixture\" \"id:1001,phase:1,deny,status:403,nolog\"\n"
	snap := ruleSnapshot{SHA: reviewHash([]byte(rules)), Text: rules}
	out, e := runScopedFrozenRuleTest(snap, "", scopedRuleTestRequest{Host: "example.test", Path: "/fixture", Method: "GET"})
	if e != nil || !out.Interrupted || out.Status != 403 || len(out.RuleIDs) != 1 {
		t.Fatal("frozen rule execution refused")
	}
}
func TestCoreRuleDependencyClosureMissingInclude(t *testing.T) {
	d := t.TempDir()
	if e := os.WriteFile(filepath.Join(d, "config.json"), []byte(`{"rules":"rules.conf"}`), 0600); e != nil {
		t.Fatal(e)
	}
	rules := "Include /etc/waf/child.conf\n"
	if e := os.WriteFile(filepath.Join(d, "rules.conf"), []byte(rules), 0600); e != nil {
		t.Fatal(e)
	}
	if verifyPackageRuleDependencies(d) == nil {
		t.Fatal("missing dependency accepted")
	}
	if e := os.WriteFile(filepath.Join(d, "child.conf"), []byte("SecRuleEngine On\nSecRule REQUEST_URI \"@streq /fixture\" \"id:1001,phase:1,deny,status:403,nolog\"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := verifyPackageRuleDependencies(d); e != nil {
		t.Fatal(e)
	}
}

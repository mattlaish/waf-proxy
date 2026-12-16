package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCoreReviewedRoutingIsolation(t *testing.T) {
	c := defaultConfig()
	c.Pools = []PoolConfig{{Name: "a", Scheme: "http", LBMethod: "round_robin", Members: []MemberConfig{{Node: "n", Port: 80, Weight: 1}}}, {Name: "b", Scheme: "http", LBMethod: "round_robin", Members: []MemberConfig{{Node: "n", Port: 80, Weight: 2}}}}
	c.Sites = []SiteConfig{{Name: "site", Pool: "a"}}
	p := policyProjection(c)
	p.Routing.Sites[0].Pool = "b"
	target, e := cloneConfig(c)
	if e != nil {
		t.Fatal(e)
	}
	if e = applyReviewedRouting(c, &target, p); e != nil || target.Sites[0].Pool != "b" || c.Sites[0].Pool != "a" {
		t.Fatal(e)
	}
	c.Pools[1].Members[0].Port = 81
	target, _ = cloneConfig(c)
	if applyReviewedRouting(c, &target, p) == nil {
		t.Fatal("changed endpoint admitted")
	}
	p = policyProjection(c)
	p.Routing.Pools[0].Weights[0] = 3
	target, _ = cloneConfig(c)
	if e = applyReviewedRouting(c, &target, p); e != nil || target.Pools[0].Members[0].Weight != 3 || c.Pools[0].Members[0].Weight != 1 {
		t.Fatal(e)
	}
	p.EngineMode = "Off"
	if applyReviewedRouting(c, &target, p) == nil {
		t.Fatal("mixed change")
	}
}
func TestCoreContractImportPendingCompatibility(t *testing.T) {
	s := newContractStore()
	q := coreContractRequest{Name: "fixture", Application: "sample", Document: `{"openapi":"3.0.3","info":{"title":"sample","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}`}
	v, version, e := s.prepareImportLocked(q)
	if e != nil || len(s.versions) != 0 {
		t.Fatal(e)
	}
	p := contractImportPending{Kind: "import", Phase: "published", Actor: e052User("b"), IntentID: strings.Repeat("a", 32), BaseSHA: contractStateDigest(s.snapshotLocked()), InputSHA: q.inputDigest(), ResultSHA: contractStateDigest(v), VersionID: version.ID}
	v.Pending = &p
	dir := t.TempDir()
	path := filepath.Join(dir, "api-contracts.json")
	if e = atomicWriteJSONMode(path, v, true, packageAPIStateMax); e != nil {
		t.Fatal(e)
	}
	if verifyPackageAPIStateDir(dir) == nil || verifyAPIStateDir(dir, true) != nil {
		t.Fatal("pending offline/live distinction")
	}
	again := newContractStore()
	if e = again.load(filepath.Join(dir, "config.json")); e != nil || again.importReady() {
		t.Fatal(e)
	}
	if e = confirmPublishedCoreState(path, func(raw []byte) bool {
		var disk contractStateFile
		return json.Unmarshal(raw, &disk) == nil && disk.Pending != nil && *disk.Pending == p
	}); e != nil {
		t.Fatal(e)
	}
	v.Pending.ResultSHA = strings.Repeat("f", 64)
	if validateContractImportPending(v) == nil {
		t.Fatal("tampered result")
	}
}
func TestCorePublishedRecoveryRequiresUniqueIntent(t *testing.T) {
	dir := t.TempDir()
	a := newAuditLog()
	if e := a.configurePersistence(filepath.Join(dir, "audit.jsonl"), e061Log()); e != nil {
		t.Fatal(e)
	}
	defer a.persistLock.Close()
	actor := e052User("b")
	intent := a.addEntry(actor, "api_schema_review.intent", "candidate=fixture")
	if !intent.Durable {
		t.Fatal("intent unavailable")
	}
	detail := "intent=" + intent.EventID + " result=" + strings.Repeat("a", 64) + " observation=published_state_terminal_missing"
	call := func() (bool, error) {
		return exactPublishedCoreAudit(context.Background(), a, actor, intent.EventID, "api_schema_review.intent", "candidate=fixture", "api_schema_review.committed", "candidate=fixture intent="+intent.EventID, "api_schema_review.published_state_recovered", detail)
	}
	if prior, e := call(); e != nil || prior {
		t.Fatal(e)
	}
	if !a.add(actor, "api_schema_review.published_state_recovered", detail) {
		t.Fatal("recovery unavailable")
	}
	if prior, e := call(); e != nil || !prior {
		t.Fatal(e)
	}
	if !a.add(actor, "api_schema_review.committed", "candidate=fixture intent="+intent.EventID+" conflicting=true") {
		t.Fatal("terminal unavailable")
	}
	if _, e := call(); e == nil {
		t.Fatal("conflicting terminal accepted")
	}
}
func TestCoreStrictOutboxSnapshot(t *testing.T) {
	now := time.Now().UTC()
	s := outboxState{Version: 1, Records: []outboxRecord{{EventID: strings.Repeat("a", 32), Policy: strings.Repeat("b", 64), Created: now, Next: now}}}
	raw, e := encodeOutbox(s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = decodeOutbox(raw); e != nil {
		t.Fatal(e)
	}
	if strictOutboxJSON([]byte(`{"version":1,"Version":2}`), &s) == nil {
		t.Fatal("alias admitted")
	}
	if strictOutboxJSON([]byte(`{"version":1,"unknown":true}`), &s) == nil {
		t.Fatal("unknown admitted")
	}
}
func TestCoreScopedRoutePreviewAndOrphanRequireAuthority(t *testing.T) {
	rows := []PagePolicy{{Path: "/a", Match: "exact"}, {Path: "/a", Match: "prefix"}, {Path: "/b", Match: "prefix"}}
	if len(scopedLiteralMatches(rows, "/abc")) != 1 {
		t.Fatal("literal projection")
	}
	a := &adminServer{srv: &server{}}
	w := httptest.NewRecorder()
	a.handleScopedRoutePreview(w, httptest.NewRequest("POST", "https://admin.invalid/api/scoped/pagepolicy/preview", nil))
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	w = httptest.NewRecorder()
	a.handleCoreOrphanDiagnostics(w, httptest.NewRequest("GET", "https://admin.invalid/api/security/core-recovery/orphan", nil))
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}

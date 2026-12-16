package main

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCoreSiteGenerationRetirement(t *testing.T) {
	c := defaultConfig()
	c.EngineMode = "On"
	c.Sites[0].Hostnames = []string{"old.example.invalid"}
	p := policyProjection(c)
	entry := p.SiteInventory.Sites[0]
	entry.Name = "__new_site__"
	entry.Hostnames = []string{"new.example.invalid"}
	p.SiteInventory.Sites = append(p.SiteInventory.Sites, entry)
	if err := materializeSiteGeneration(c, &p); err != nil {
		t.Fatal(err)
	}
	name := p.SiteInventory.Sites[1].Name
	if !generatedSiteName(name) {
		t.Fatal("generation not minted")
	}
	next, err := reviewCandidate(c, p)
	if err != nil || !exactSiteLifecycleDelta(c, next) {
		t.Fatal(err)
	}
	_, oldBinding, ok := siteScopeBinding(next, c.Sites[0].Name)
	_, newBinding, ok2 := siteScopeBinding(next, name)
	if !ok || !ok2 || oldBinding == newBinding {
		t.Fatal("generation bindings")
	}
	del := policyProjection(next)
	del.SiteInventory.Sites = del.SiteInventory.Sites[:1]
	last, err := reviewCandidate(next, del)
	if err != nil || len(last.RetiredSiteNames) != 1 || last.RetiredSiteNames[0] != name {
		t.Fatal(err)
	}
	if _, _, ok := siteScopeBinding(last, name); ok {
		t.Fatal("retired grant resolved")
	}
	bad := policyProjection(last)
	entry.Name = name
	bad.SiteInventory.Sites = append(bad.SiteInventory.Sites, entry)
	if _, err = reviewCandidate(last, bad); err == nil {
		t.Fatal("retired generation reintroduced")
	}
	entry.Name = "site-" + strings.Repeat("a", 32)
	bad.SiteInventory.Sites[1] = entry
	if materializeSiteGeneration(last, &bad) == nil {
		t.Fatal("caller supplied generation")
	}
}

func TestCoreReviewedCustomProfileInventory(t *testing.T) {
	c := defaultConfig()
	p := policyProjection(c)
	*p.ProfileInventory = append(*p.ProfileInventory, Profile{Name: "custom-test", Label: "Custom", Mode: "On", ParanoiaLevel: 2})
	next, err := reviewCandidate(c, p)
	if err != nil || len(next.Profiles) != 1 {
		t.Fatal(err)
	}
	next.Sites[0].PagePolicies = []PagePolicy{{Path: "/app", Match: "exact", Source: "profile:custom-test"}}
	p = policyProjection(next)
	*p.ProfileInventory = []Profile{}
	target, _ := cloneConfig(next)
	if _, err = applyReviewedProfiles(next, &target, p); err == nil {
		t.Fatal("bound profile deletion")
	}
}

func TestCoreScopedPatchRejectsLegacyAndQuery(t *testing.T) {
	a := &adminServer{}
	for _, path := range []string{"/api/scoped/virtual-patch", "/api/scoped/virtual-patch?x=1"} {
		r := httptest.NewRequest("POST", path, strings.NewReader(`{"site":"a","path":"/x"}`))
		w := httptest.NewRecorder()
		a.handleScopedPatchCommit(w, r)
		if w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
}

func TestCoreSchemaPreparedAuthorizationLoss(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	s := newSchemaStore()
	id := schemaCandidateID("fixture")
	actor := e052User("b")
	row := &SchemaCandidate{ID: id, OperationID: "fixture", Status: "CANDIDATE", Version: 1}
	s.candidates[id] = row
	calls := 0
	_, err := s.commitExactSchemaReview(cfg, id, investigationHash(cloneSchemaCandidate(row)), "approve", actor, coreFakeInvestigationAudit(actor, true), func() bool { calls++; return calls == 1 })
	if !errors.Is(err, errInvestigationUncertain) || s.pending == nil || s.pending.Phase != "reserved" || s.candidates[id].Status != "CANDIDATE" {
		t.Fatal(err)
	}
	if verifyPackageAPIStateDir(dir) == nil || verifyAPIStateDir(dir, true) != nil {
		t.Fatal("prepared admission")
	}
	again := newSchemaStore()
	if err = again.load(cfg); err != nil || again.pending == nil || again.pending.Phase != "reserved" {
		t.Fatal(err)
	}
}

func TestCoreSynchronousHistoryAdmission(t *testing.T) {
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	h.syncIngress.Store(true)
	h.offer(r9Batch(time.Now().UTC(), strings.Repeat("c", 32)))
	if h.syncCommitted.Load() != 1 || len(h.queue) != 0 {
		t.Fatal("synchronous admission not committed")
	}
	h.mu.Lock()
	n := len(h.rows)
	h.mu.Unlock()
	if n != 1 {
		t.Fatal(n)
	}
	var old reviewRuntimeSettings
	if err := json.Unmarshal([]byte(`{"read_timeout_sec":15,"idle_timeout_sec":60,"backend_timeout_sec":30,"passive_discovery_enabled":true,"durable_notification_ingress":false}`), &old); err != nil || old.DurableSecurityHistoryIngress != nil {
		t.Fatal(err)
	}
	c := defaultConfig()
	c.DurableSecurityHistoryIngress = true
	p := policyProjection(c)
	p.RuntimeSettings = &old
	next, err := reviewCandidate(c, p)
	if err != nil || !next.DurableSecurityHistoryIngress {
		t.Fatal("legacy projection disabled history", err)
	}
}

//go:build e053component

package main

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Exercises the shipping mux/auth/handlers with a temporary durable audit.
// The component runner substitutes only Config validation and runtime apply.
func TestE053HTTPReview(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := e052Config()
	cfg.EngineMode = "DetectionOnly"
	s := &server{configPath: filepath.Join(t.TempDir(), "config.json")}
	s.rt.Store(&runtimeState{cfg: cfg})
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), haPeerToken: strings.Repeat("h", 40), haPeerTokenPinned: true, sessions: newSessionStore(), audit: newAuditLog(), log: log, scopeRequired: true, scopePolicy: &adminScopePolicy{GlobalOIDC: []string{e052User("a"), e052User("d")}}, oidc: &adminOIDC{host: "admin.invalid"}}
	if err := a.audit.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), log); err != nil {
		t.Fatal(err)
	}
	defer a.audit.persistLock.Close()
	author, _ := a.sessions.createOIDC(e052User("a"), roleOperator, time.Now().Add(time.Minute))
	reviewer, _ := a.sessions.createOIDC(e052User("d"), roleReviewer, time.Now().Add(time.Minute))
	otherOperator, _ := a.sessions.createOIDC(e052User("d"), roleOperator, time.Now().Add(time.Minute))
	h := a.handler()
	req := func(method, path, token string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "https://admin.invalid"+path, strings.NewReader(string(b)))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-WAF-HA-Sync", "v2")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, p := range []string{"/api/reload", "/api/pagepolicy/upsert", "/api/security/graphql/policies", "/api/ha/sync"} {
		if w := req("POST", p, a.token, nil); w.Code != 403 {
			t.Fatalf("direct %s: %d", p, w.Code)
		}
	}
	if w := req("PUT", "/api/config", a.token, nil); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := req("PUT", "/api/ha/peer-config", a.haPeerToken, nil); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := req("GET", "/api/policy-review", a.token, nil); w.Code != 403 {
		t.Fatal(w.Code)
	}
	w0 := req("GET", "/api/policy-review", author, nil)
	var status struct {
		Mandatory         bool   `json:"mandatory"`
		AuthorizationMode string `json:"authorization_mode"`
	}
	if w0.Code != 200 || json.Unmarshal(w0.Body.Bytes(), &status) != nil || status.Mandatory || status.AuthorizationMode != "single_actor" {
		t.Fatalf("owner mode %d %s", w0.Code, w0.Body)
	}
	base, _ := json.Marshal(cfg)
	projection := policyProjection(cfg)
	projection.EngineMode = "On"
	projection.Sites[0].PagePolicies = append(projection.Sites[0].PagePolicies, PagePolicy{Path: "/operator-page", Match: "exact", Mode: "On", Source: "manual"})
	submission := map[string]any{"base_sha256": reviewHash(base), "policy": projection}
	w := req("POST", "/api/policy-review", author, submission)
	if w.Code != 200 {
		t.Fatalf("submit %d %s", w.Code, w.Body)
	}
	var p policyReview
	if json.Unmarshal(w.Body.Bytes(), &p) != nil {
		t.Fatal("decode")
	}
	decision := map[string]string{"version": p.Version, "target_sha256": p.Target, "action": "approve"}
	if w = req("POST", "/api/policy-review/decision", author, decision); w.Code != 409 {
		t.Fatalf("self %d", w.Code)
	}
	// A different actor may not use the single-actor action.
	decision["action"] = "apply"
	if w = req("POST", "/api/policy-review/decision", reviewer, decision); w.Code != 403 {
		t.Fatalf("non-operator apply %d", w.Code)
	}
	if w = req("POST", "/api/policy-review/decision", otherOperator, decision); w.Code != 409 {
		t.Fatalf("different operator apply %d", w.Code)
	}
	if w = req("POST", "/api/policy-review/decision", a.token, decision); w.Code != 403 {
		t.Fatalf("master apply %d", w.Code)
	}
	// Simultaneous single-actor applies must admit exactly one transaction.
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- req("POST", "/api/policy-review/decision", author, decision).Code }()
	}
	wg.Wait()
	close(codes)
	counts := map[int]int{}
	for c := range codes {
		counts[c]++
	}
	if counts[200] != 1 || counts[409] != 1 {
		t.Fatalf("concurrency %v", counts)
	}
	var history struct {
		Snapshot reviewHistoryEntry `json:"snapshot"`
	}
	if w = req("GET", "/api/policy-review/history?version="+p.Version, author, nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &history) != nil || history.Snapshot.Authorization != "single_actor" || history.Snapshot.Actor != p.Author || history.Snapshot.State != "applied" {
		t.Fatalf("single actor history %d %s", w.Code, w.Body)
	}
	if s.rt.Load().cfg.EngineMode != "On" || len(s.rt.Load().cfg.Sites[0].PagePolicies) == 0 || s.rt.Load().cfg.Sites[0].PagePolicies[len(s.rt.Load().cfg.Sites[0].PagePolicies)-1].Path != "/operator-page" {
		t.Fatal("adapter not applied")
	}
	if w = req("POST", "/api/policy-review/decision", author, decision); w.Code != 409 {
		t.Fatal("replay", w.Code)
	}
	// A real handler failure (adapter injects an apply error) leaves an on-disk
	// intent without a terminal outcome. Reset only memory to model reopening.
	base, _ = json.Marshal(s.rt.Load().cfg)
	projection = policyProjection(s.rt.Load().cfg)
	projection.EngineMode = "DetectionOnly"
	submission = map[string]any{"base_sha256": reviewHash(base), "policy": projection}
	w = req("POST", "/api/policy-review", author, submission)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &p) != nil {
		t.Fatalf("second submit %d %s", w.Code, w.Body)
	}
	decision = map[string]string{"version": p.Version, "target_sha256": p.Target, "action": "apply"}
	s.reviewApplyErr = errors.New("injected runtime failure")
	if w = req("POST", "/api/policy-review/decision", author, decision); w.Code != 503 {
		t.Fatalf("apply failure %d", w.Code)
	}
	if s.reviewApplyCalls != 2 || s.rt.Load().cfg.EngineMode != "On" {
		t.Fatal("unexpected adapter dispatch")
	}
	s.reviewApplyErr = nil
	// The same approval cannot be retried, and a fresh in-memory admin state
	// cannot submit a new review while the unresolved disk intent survives.
	if w = req("POST", "/api/policy-review/decision", author, decision); w.Code != 409 {
		t.Fatalf("failed replay %d", w.Code)
	}
	a.review = policyReview{}
	if w = req("POST", "/api/policy-review", author, submission); w.Code != 503 {
		t.Fatalf("restart fence %d", w.Code)
	}
	// Even a synthetic pending proposal cannot bypass the disk check in approve.
	a.review = p
	if w = req("POST", "/api/policy-review/decision", author, decision); w.Code != 503 {
		t.Fatalf("approval fence %d", w.Code)
	}
	if s.reviewApplyCalls != 2 {
		t.Fatal("redispatched unresolved attempt")
	}

}

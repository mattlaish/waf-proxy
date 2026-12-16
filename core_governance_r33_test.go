package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func r33LocalGovernanceFixture(t *testing.T) (*adminServer, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := defaultConfig()
	cfg.EngineMode = "DetectionOnly"
	cfg.Sites = []SiteConfig{{Name: "site-a", Listen: "127.0.0.1:0", Policy: "default", EngineMode: "DetectionOnly"}}
	hash, err := hashPassword("StrongPass#2026")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Users = []UserConfig{
		{AccountID: "acct_op_1", Username: "alice", PasswordHash: hash, Role: roleOperator},
		{AccountID: "acct_rev_1", Username: "bob", PasswordHash: hash, Role: roleReviewer},
		{AccountID: "acct_adm_1", Username: "carol", PasswordHash: hash, Role: roleAdmin},
	}
	if err := saveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	srv := &server{configPath: cfgPath, ha: newHAEngine(nil, nil)}
	srv.rt.Store(&runtimeState{cfg: cfg})
	a := &adminServer{srv: srv, token: "break-glass-admin-token-0123456789abcdef", sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog()}
	auditPath := filepath.Join(dir, "admin-audit.jsonl")
	_ = a.audit.configurePersistenceWithExpansion(auditPath, nil, "")
	return a, cfgPath
}

func TestR33StandaloneLocalNamedAccountGovernance(t *testing.T) {
	a, _ := r33LocalGovernanceFixture(t)
	h := a.handler()

	// Login as standalone named operator -> receives session bound to AccountID.
	loginBody, _ := json.Marshal(map[string]string{"username": "alice", "password": "StrongPass#2026"})
	req := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(loginBody))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body)
	}
	var loginResp struct {
		Token     string `json:"token"`
		User      string `json:"user"`
		AccountID string `json:"account_id"`
		Role      string `json:"role"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil || loginResp.Token == "" || loginResp.AccountID != "acct_op_1" {
		t.Fatalf("unexpected login response: %+v err=%v", loginResp, err)
	}

	// Whoami confirms password auth_method (never labeled oidc_mfa).
	req = httptest.NewRequest(http.MethodGet, "/api/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+loginResp.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("whoami failed: %d", rec.Code)
	}
	var whoResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &whoResp)
	if whoResp["auth_method"] != "password" || whoResp["mfa_provider_asserted"] != false {
		t.Fatalf("local user mislabeled: %+v", whoResp)
	}

	// Break-glass token is refused by namedAuditIdentity on policy-review.
	req = httptest.NewRequest(http.MethodGet, "/api/policy-review", nil)
	req.Header.Set("Authorization", "Bearer "+a.token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("break-glass must not satisfy namedAuditIdentity: got %d", rec.Code)
	}

	// Standalone named operator can access policy-review.
	req = httptest.NewRequest(http.MethodGet, "/api/policy-review", nil)
	req.Header.Set("Authorization", "Bearer "+loginResp.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("standalone named operator blocked from policy-review: %d %s", rec.Code, rec.Body)
	}

	// Delete + recreate with same username gets a new AccountID and invalidates old session.
	delBody, _ := json.Marshal(map[string]string{"username": "alice"})
	req = httptest.NewRequest(http.MethodPost, "/api/users/delete", bytes.NewReader(delBody))
	req.Header.Set("Authorization", "Bearer "+a.token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("user delete failed: %d %s", rec.Code, rec.Body)
	}
	createBody, _ := json.Marshal(map[string]string{"username": "alice", "password": "NewStrongPass#2026", "role": roleOperator})
	req = httptest.NewRequest(http.MethodPost, "/api/users/create", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+a.token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("user recreate failed: %d %s", rec.Code, rec.Body)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+loginResp.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("old session survived delete+recreate: %d", rec.Code)
	}
}

func TestR33ReviewerPagePolicyBoundary(t *testing.T) {
	a, _ := r33LocalGovernanceFixture(t)
	h := a.handler()

	tok, err := a.sessions.createLocalWithError("bob", "acct_rev_1", roleReviewer)
	if err != nil {
		t.Fatal(err)
	}

	// Reviewer can upsert a page policy through the reviewed transaction executor.
	ppBody, _ := json.Marshal(map[string]any{
		"site":   "site-a",
		"policy": PagePolicy{Path: "/login", Match: "prefix", Mode: "On", Source: "manual"},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/pagepolicy/upsert", bytes.NewReader(ppBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reviewer pagepolicy upsert failed: %d %s", rec.Code, rec.Body)
	}

	// Reviewer cannot submit a non-page-policy change (e.g. engine_mode) via /api/policy-review.
	req = httptest.NewRequest(http.MethodGet, "/api/policy-review", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reviewer GET policy-review failed: %d", rec.Code)
	}
	var pr struct {
		Base   string          `json:"base_sha256"`
		Active reviewPolicySet `json:"active"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pr)
	pr.Active.EngineMode = "On"
	subBody, _ := json.Marshal(map[string]any{"base_sha256": pr.Base, "policy": pr.Active})
	req = httptest.NewRequest(http.MethodPost, "/api/policy-review", bytes.NewReader(subBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reviewer allowed to submit global engine_mode change: %d %s", rec.Code, rec.Body)
	}
}

func TestR33EnterprisePreflightAndCompatibilityRoutes(t *testing.T) {
	a, _ := r33LocalGovernanceFixture(t)
	h := a.handler()

	tok, err := a.sessions.createLocalWithError("carol", "acct_adm_1", roleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/admin/enterprise/preflight", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("preflight failed: %d", rec.Code)
	}
	var pf enterprisePreflightResult
	_ = json.Unmarshal(rec.Body.Bytes(), &pf)
	if pf.Ready || pf.Mode != "standalone_local" || len(pf.Blockers) == 0 {
		t.Fatalf("unexpected preflight result: %+v", pf)
	}
}

func TestR33PositiveSchemaEnforceLifecycle(t *testing.T) {
	now := time.Now().UTC()
	base := positiveSchemaStateFile{
		Version: corePositiveVersion,
		Profiles: map[string]PositiveSchemaProfileVersion{
			"prof_v1": {ID: "prof_v1", OperationID: "POST /v1/orders", Fields: []PositiveSchemaField{{Location: "body", Path: "id"}}},
			"prof_v2": {ID: "prof_v2", OperationID: "POST /v1/orders", Fields: []PositiveSchemaField{{Location: "body", Path: "id"}}},
		},
		VersionsByOperation: map[string][]string{"POST /v1/orders": {"prof_v1", "prof_v2"}},
		Deployments: map[string]PositiveSchemaDeployment{
			"POST /v1/orders": {
				OperationID:      "POST /v1/orders",
				ProfileVersionID: "prof_v1",
				Mode:             positiveSchemaModeEnforce,
				BlockStatus:      400,
			},
		},
		Exceptions: map[string]PositiveSchemaException{},
	}
	next, _, err := corePositiveLifecycleCandidate(base, corePositiveLifecycleRequest{
		ProfileVersionID: "prof_v2",
		Reason:           "promote newer approved schema profile",
	}, "activate", "POST /v1/orders", "", "alice", now)
	if err != nil {
		t.Fatalf("ENFORCE activate to newer approved profile failed: %v", err)
	}
	if next.Deployments["POST /v1/orders"].ProfileVersionID != "prof_v2" {
		t.Fatalf("profile not updated: %+v", next.Deployments["POST /v1/orders"])
	}

	// Enabled exception blocks ENFORCE profile activate.
	exp := now.Add(time.Hour)
	base.Exceptions["ex1"] = PositiveSchemaException{
		ID:               "ex1",
		OperationID:      "POST /v1/orders",
		ProfileVersionID: "prof_v1",
		ViolationType:    "TYPE_MISMATCH",
		Field:            "body|id",
		Enabled:          true,
		ExpiresAt:        &exp,
		CreatedBy:        "alice",
	}
	if _, _, err := corePositiveLifecycleCandidate(base, corePositiveLifecycleRequest{
		ProfileVersionID: "prof_v2",
		Reason:           "should block with active exception",
	}, "activate", "POST /v1/orders", "", "alice", now); err == nil {
		t.Fatal("ENFORCE activate succeeded despite enabled exception")
	}
	_ = os.RemoveAll
}

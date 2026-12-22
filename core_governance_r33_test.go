package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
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
	// Start from the valid default site so account candidates validate.
	cfg.Sites[0].Name = "site-a"
	cfg.Sites[0].EngineMode = "DetectionOnly"
	rules := filepath.Join(dir, "local.rules")
	if err := os.WriteFile(rules, []byte("SecRule REQUEST_URI \"@contains r33\" \"id:9100,phase:1,deny,log\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Policies[0].RulesPath = rules
	hash, err := hashPassword("StrongPass#2026")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Users = []UserConfig{
		{AccountID: "acct_0000000000000000000000000000a001", Username: "alice", PasswordHash: hash, Role: roleOperator},
		{AccountID: "acct_0000000000000000000000000000a002", Username: "bob", PasswordHash: hash, Role: roleReviewer},
		{AccountID: "acct_0000000000000000000000000000a003", Username: "carol", PasswordHash: hash, Role: roleAdmin},
	}
	if err := saveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Pools[0].Monitor.Type = "none"
	cfg.Sites[0].AIMode = "off"
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := newNotifierBase(log)
	srv := &server{log: log, configPath: cfgPath, notify: n, ha: newHAEngine(log, n), metrics: newMetrics(), access: newAccessRing(32), matches: newMatchRing(32), syslog: newSyslogEngine(log), ai: &aiEngine{}}
	// Build a real runtime via the startup path (config already saved) so
	// reviewed applies can rebuild it; direct persisted apply is fenced.
	if err := srv.apply(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.rt.Load().close() })
	// Persist the normalized runtime image so the review predecessor matches.
	if err := saveConfig(cfgPath, srv.rt.Load().cfg); err != nil {
		t.Fatal(err)
	}
	a := &adminServer{srv: srv, token: "break-glass-admin-token-0123456789abcdef", sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog()}
	auditPath := filepath.Join(dir, "admin-audit.jsonl")
	_ = a.audit.configurePersistenceWithExpansion(auditPath, nil, "")
	return a, cfgPath
}

func TestR33StandaloneLocalNamedAccountGovernance(t *testing.T) {
	a, _ := r33LocalGovernanceFixture(t)
	h := withTestTLS(a.handler())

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
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil || loginResp.Token == "" || loginResp.AccountID != "acct_0000000000000000000000000000a001" {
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

	// Delete + recreate with same username gets a new AccountID and invalidates
	// old session. Account changes are prepared, then explicitly applied by a
	// named admin through the review journal; break-glass is not an author.
	admin, err := a.sessions.createLocalWithError("carol", "acct_0000000000000000000000000000a003", roleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	r33AccountChange(t, h, admin, "/api/users/delete", map[string]any{"username": "alice", "account_id": "acct_0000000000000000000000000000a001"})
	newID := r33AccountChange(t, h, admin, "/api/users/create", map[string]any{"username": "alice", "password": "NewStrongPass#2026", "role": roleOperator})
	if newID == "" || newID == "acct_0000000000000000000000000000a001" {
		t.Fatalf("recreated account reused identity: %q", newID)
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
	h := withTestTLS(a.handler())

	tok, err := a.sessions.createLocalWithError("bob", "acct_0000000000000000000000000000a002", roleReviewer)
	if err != nil {
		t.Fatal(err)
	}

	// The legacy direct page-policy upsert route is fenced: page policy changes
	// must go through the reviewed /api/policy-review transaction.
	ppBody, _ := json.Marshal(map[string]any{
		"site":   "site-a",
		"policy": PagePolicy{Path: "/login", Match: "prefix", Mode: "On", Source: "manual"},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/pagepolicy/upsert", bytes.NewReader(ppBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("legacy pagepolicy upsert not fenced: %d %s", rec.Code, rec.Body)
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
	h := withTestTLS(a.handler())

	tok, err := a.sessions.createLocalWithError("carol", "acct_0000000000000000000000000000a003", roleAdmin)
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
	base, op := coreLifecycleFixture()
	req := corePositiveLifecycleRequest{ProfileVersionID: positiveSchemaProfileID(op, 2), Reason: "promote newer approved schema profile"}
	// A live ENFORCE deployment cannot swap its enforced profile in place; the
	// operator must first step the mode down (fail closed).
	d := base.Deployments[op]
	d.Mode = positiveSchemaModeEnforce
	base.Deployments[op] = d
	if _, _, err := corePositiveLifecycleCandidate(base, req, "activate", op, "", "alice", now); err == nil {
		t.Fatal("ENFORCE profile swapped in place")
	}
	d.Mode = positiveSchemaModeDetect
	base.Deployments[op] = d
	next, _, err := corePositiveLifecycleCandidate(base, req, "activate", op, "", "alice", now)
	if err != nil || next.Deployments[op].ProfileVersionID != req.ProfileVersionID {
		t.Fatalf("DETECT activate to newer approved profile failed: %v", err)
	}
	// An enabled exception bound to the target profile blocks activation so
	// it cannot silently regain effect.
	exp := now.Add(time.Hour)
	base.Exceptions["ex1"] = PositiveSchemaException{ID: "ex1", OperationID: op, ProfileVersionID: req.ProfileVersionID, ViolationType: "ENUM_MISMATCH", Field: "body|currency", Enabled: true, ExpiresAt: &exp, CreatedBy: "alice"}
	if _, _, err := corePositiveLifecycleCandidate(base, req, "activate", op, "", "alice", now); err == nil {
		t.Fatal("activate succeeded despite enabled exception for target profile")
	}
}

// r33AccountChange prepares one account change and applies it, returning the
// resulting account identity from the prepared change.
func r33AccountChange(t *testing.T, h http.Handler, token, path string, body map[string]any) string {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s prepare failed: %d %s", path, rec.Code, rec.Body)
	}
	var prep struct {
		Version string `json:"version"`
		Target  string `json:"target_sha256"`
		Change  struct {
			After *struct {
				AccountID string `json:"account_id"`
			} `json:"after"`
			Before *struct {
				AccountID string `json:"account_id"`
			} `json:"before"`
		} `json:"account_change"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &prep); err != nil {
		t.Fatal(err)
	}
	dec, _ := json.Marshal(map[string]string{"version": prep.Version, "target_sha256": prep.Target, "action": "apply"})
	req = httptest.NewRequest(http.MethodPost, "/api/users/decision", bytes.NewReader(dec))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s apply failed: %d %s", path, rec.Code, rec.Body)
	}
	if prep.Change.After != nil {
		return prep.Change.After.AccountID
	}
	return ""
}

package main

import (
	"bytes"
	"crypto/tls"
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

func TestConsoleDiscardDraftPreservesActiveConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	live := []byte("{\"engine_mode\":\"DetectionOnly\",\"marker\":\"live-secret\"}\n")
	if err := os.WriteFile(path, live, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(draftConfigPath(path), []byte("saved draft"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &server{configPath: path}
	rt := &runtimeState{cfg: defaultConfig()}
	srv.rt.Store(rt)
	a := &adminServer{srv: srv, token: "test-admin", sessions: newSessionStore(), audit: newAuditLog()}
	handler := a.handler()
	for _, target := range []string{"/api/config", "/api/config?draft=0"} {
		req := httptest.NewRequest(http.MethodDelete, target, nil)
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Authorization", "Bearer test-admin")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		// The route-level policy-review fence now refuses non-draft DELETE
		// before the handler runs; either refusal keeps active config intact.
		if rec.Code != http.StatusBadRequest && rec.Code != http.StatusForbidden {
			t.Fatalf("active config DELETE must fail: %s status=%d body=%s", target, rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(draftConfigPath(path)); err != nil {
			t.Fatalf("invalid discard removed draft: %v", err)
		}
	}
	operator := testLiveSession(a, "discard-operator", roleOperator)
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodDelete, "/api/config?draft=1", nil)
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Authorization", "Bearer "+operator)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("discard must be durable/idempotent: status=%d body=%s", rec.Code, rec.Body)
		}
		if _, err := os.Stat(draftConfigPath(path)); !os.IsNotExist(err) {
			t.Fatalf("draft still present: %v", err)
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, live) || srv.rt.Load() != rt {
			t.Fatalf("discard changed active config/runtime: err=%v", err)
		}
	}
}

func TestConsoleDiscardDraftRequiresOperator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(draftConfigPath(path), []byte("saved work"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &adminServer{srv: &server{configPath: path}, token: "test-admin", sessions: newSessionStore(), audit: newAuditLog()}
	handler := a.handler()
	for _, role := range []string{"", roleViewer, roleReviewer} {
		token := ""
		want := http.StatusUnauthorized
		if role != "" {
			token = testLiveSession(a, "test-"+role, role)
			want = http.StatusForbidden
		}
		req := httptest.NewRequest(http.MethodDelete, "/api/config?draft=1", nil)
		req.TLS = &tls.ConnectionState{}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("role %q: status=%d want=%d", role, rec.Code, want)
		}
		if _, err := os.Stat(draftConfigPath(path)); err != nil {
			t.Fatalf("denied operation changed draft: %v", err)
		}
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/config?draft=1", nil)
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Authorization", "Bearer "+testLiveSession(a, "operator-user", roleOperator))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator must be able to discard a draft: status=%d body=%s", rec.Code, rec.Body)
	}
}

func TestConsoleDiscardDraftFailureIsNotSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	draftPath := draftConfigPath(path)
	if err := os.Mkdir(draftPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(draftPath, "do-not-delete"), []byte("work"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &adminServer{srv: &server{configPath: path}, token: "test-admin", sessions: newSessionStore(), audit: newAuditLog()}
	// Draft authority requires a live named operator session over TLS;
	// the break-glass token is not a draft identity.
	operator := testLiveSession(a, "discard-operator", roleOperator)
	req := httptest.NewRequest(http.MethodDelete, "/api/config?draft=1", nil)
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Authorization", "Bearer "+operator)
	rec := httptest.NewRecorder()
	a.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("failed discard must not claim success: status=%d body=%s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(filepath.Join(draftPath, "do-not-delete")); err != nil {
		t.Fatalf("failure changed draft contents: %v", err)
	}
}

func TestConsoleDiscardDraftRejectsMissingStorage(t *testing.T) {
	for _, srv := range []*server{nil, {}} {
		a := &adminServer{srv: srv}
		req := httptest.NewRequest(http.MethodDelete, "/api/config?draft=1", nil)
		req.TLS = &tls.ConnectionState{}
		rec := httptest.NewRecorder()
		a.handleDiscardConfigDraft(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("missing storage must not resolve to a relative draft: status=%d", rec.Code)
		}
	}
}

// R33 merge contract: use a real loopback HTTPS server with shipping routes.
// The named local sessions are seeded for authorization coverage, not a login,
// account migration, MFA or native-service qualification.
func r33ConfigHTTPFixture(t *testing.T) (*adminServer, *runtimeState, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := defaultConfig()
	cfg.EngineMode = "DetectionOnly"
	if err := saveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-3 * time.Second)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	live, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{configPath: path}
	rt := &runtimeState{cfg: cfg}
	srv.rt.Store(rt)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := &adminServer{srv: srv, sessions: newSessionStore(), audit: newAuditLog(), log: log}
	if err := a.audit.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), log); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.audit.persistLock.Close() })
	return a, rt, live
}

func r33ConfigHTTP(t *testing.T, ts *httptest.Server, method, path, token string, body []byte) (int, []byte, http.Header) {
	t.Helper()
	r, err := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: ts.Client().Transport, Timeout: 5 * time.Second}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b, resp.Header
}

func r33AssertLiveUnchanged(t *testing.T, a *adminServer, rt *runtimeState, live []byte) {
	t.Helper()
	got, err := os.ReadFile(a.srv.configPath)
	if err != nil || !bytes.Equal(got, live) || a.srv.rt.Load() != rt || rt.cfg.EngineMode != "DetectionOnly" {
		t.Fatalf("draft/unconfirmed operation changed active file or runtime: %v", err)
	}
	var expected Config
	if err := json.Unmarshal(live, &expected); err != nil {
		t.Fatal(err)
	}
	expectedJSON, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	actualJSON, err := json.Marshal(rt.cfg)
	if err != nil || !bytes.Equal(actualJSON, expectedJSON) {
		t.Fatalf("draft/unconfirmed operation changed runtime config: %v", err)
	}
}

func TestR33DraftHTTPContract(t *testing.T) {
	a, rt, live := r33ConfigHTTPFixture(t)
	ts := httptest.NewTLSServer(a.handler())
	defer ts.Close()
	operator, err := testLiveSession(a, "draft-operator", roleOperator), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	reviewer, err := testLiveSession(a, "draft-reviewer", roleReviewer), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	// The live session users are part of the active config; persist them so
	// the on-disk active image matches the runtime before draft operations.
	live = r33PersistLive(t, a, rt)
	draft := defaultConfig()
	draft.EngineMode = "On"
	body, err := json.Marshal(draft)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		token string
		want  int
	}{{"", http.StatusUnauthorized}, {reviewer, http.StatusForbidden}} {
		code, _, _ := r33ConfigHTTP(t, ts, http.MethodPut, "/api/config?draft=1", tc.token, body)
		if code != tc.want {
			t.Errorf("draft save authorization: status=%d want=%d", code, tc.want)
		}
		if _, err := os.Stat(draftConfigPath(a.srv.configPath)); !os.IsNotExist(err) {
			t.Fatal("denied save created draft")
		}
		r33AssertLiveUnchanged(t, a, rt, live)
	}
	// A real authorized draft save must succeed. The current product fence is
	// not an acceptable substitute for the intended draft-only workflow.
	code, b, _ := r33ConfigHTTP(t, ts, http.MethodPut, "/api/config?draft=1", operator, body)
	if code != http.StatusOK {
		t.Fatalf("authorized draft save unavailable: status=%d body=%s", code, b)
	}
	r33AssertLiveUnchanged(t, a, rt, live)
	saved, ok, err := loadDraftConfig(a.srv.configPath)
	if err != nil || !ok || saved.EngineMode != "On" {
		t.Fatalf("draft not independently resumable from disk: ok=%t err=%v", ok, err)
	}
	for _, tc := range []struct{ path, mode, source string }{
		{"/api/config", "DetectionOnly", ""},
		{"/api/config?draft=1", "On", "draft"},
	} {
		code, b, headers := r33ConfigHTTP(t, ts, http.MethodGet, tc.path, operator, nil)
		var observed Config
		if code != http.StatusOK || json.Unmarshal(b, &observed) != nil || observed.EngineMode != tc.mode ||
			(tc.source != "" && headers.Get("X-WAF-Config-Source") != tc.source) {
			t.Fatalf("read %s did not return intended authority: status=%d body=%s", tc.path, code, b)
		}
	}
	invalid := draft
	invalid.EngineMode = "invalid-test-mode"
	bad, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _ = r33ConfigHTTP(t, ts, http.MethodPut, "/api/config?draft=1", operator, bad)
	if code < 400 || code >= 500 {
		t.Errorf("invalid draft not rejected as client error: %d", code)
	}
	saved, ok, err = loadDraftConfig(a.srv.configPath)
	if err != nil || !ok || saved.EngineMode != "On" {
		t.Fatal("invalid draft changed previously saved work")
	}
	for i := 0; i < 2; i++ {
		code, b, _ := r33ConfigHTTP(t, ts, http.MethodDelete, "/api/config?draft=1", operator, nil)
		if code != http.StatusOK {
			t.Fatalf("authorized idempotent discard unavailable: %d %s", code, b)
		}
		if _, err := os.Stat(draftConfigPath(a.srv.configPath)); !os.IsNotExist(err) {
			t.Fatal("discard did not remove saved draft")
		}
		r33AssertLiveUnchanged(t, a, rt, live)
	}
	code, b, headers := r33ConfigHTTP(t, ts, http.MethodGet, "/api/config?draft=1", operator, nil)
	var observed Config
	if code != http.StatusOK || json.Unmarshal(b, &observed) != nil || observed.EngineMode != "DetectionOnly" || headers.Get("X-WAF-Config-Source") != "live" {
		t.Fatalf("discard did not resume active authority: %d %s", code, b)
	}
}

func TestR33UnconfirmedConfigDoesNotPublish(t *testing.T) {
	a, rt, live := r33ConfigHTTPFixture(t)
	ts := httptest.NewTLSServer(a.handler())
	defer ts.Close()
	operator, err := testLiveSession(a, "apply-operator", roleOperator), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	live = r33PersistLive(t, a, rt)
	cfg := defaultConfig()
	cfg.EngineMode = "On"
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// No confirmation or exact transaction authorization is supplied. A future
	// compatibility route may prepare a proposal, but may not publish runtime.
	// Until its response contract is authorized, do not report Apply success.
	code, _, _ := r33ConfigHTTP(t, ts, http.MethodPut, "/api/config", operator, body)
	if code == http.StatusOK || code == http.StatusNoContent {
		t.Errorf("unconfirmed direct Apply reported completion: %d", code)
	}
	r33AssertLiveUnchanged(t, a, rt, live)
}

func r33PersistLive(t *testing.T, a *adminServer, rt *runtimeState) []byte {
	t.Helper()
	b, err := json.MarshalIndent(rt.cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.srv.configPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return b
}

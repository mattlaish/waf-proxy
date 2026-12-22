package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func e113Gate(t *testing.T, p uploadFailurePolicy, engine scannerFixture, durable bool) *uploadScanGate {
	t.Helper()
	a, err := newScannerAdapter(engine, "fixture", scannerMaxBytes, time.Second, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	g, err := newUploadPolicyGate("site", a, p)
	if err != nil {
		t.Fatal(err)
	}
	if durable {
		audit := newAuditLog()
		if err = audit.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
			t.Fatal(err)
		}
		g.failure.audit.Store(audit)
		t.Cleanup(func() {
			q := g.failure
			q.mu.Lock()
			for id, item := range q.items {
				q.removeLocked(id, item)
			}
			q.mu.Unlock()
			g.failure.audit.Store(nil)
			_ = audit.persistLock.Close()
		})
	}
	return g
}
func e113Engine(ready bool, verdict scannerVerdict) scannerFixture {
	h := scannerFixtureHealth()
	h.Ready = ready
	return scannerFixture{healthFn: func(context.Context) (scannerEngineHealth, error) { return h, nil }, scanFn: func(_ context.Context, b []byte) (scannerEngineResult, error) {
		return scannerEngineResult{verdict, true, len(b), h}, nil
	}}
}
func e113Request(t *testing.T, g *uploadScanGate, data []byte, typ string, status int, outcome string) {
	t.Helper()
	calls := 0
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		b, e := io.ReadAll(r.Body)
		if e != nil || !bytes.Equal(b, data) || r.Header.Get(uploadOutcomeHeader) != "" {
			t.Error("backend entity or reserved request header mismatch")
		}
		w.Header().Set(uploadOutcomeHeader, "forged")
		w.WriteHeader(204)
	})
	r := uploadRequest(data, typ)
	r.Header.Set(uploadOutcomeHeader, "forged client")
	w := httptest.NewRecorder()
	g.capture(g.forward(backend)).ServeHTTP(w, r)
	if w.Code != status || w.Header().Get(uploadOutcomeHeader) != outcome || ((status == 204) != (calls == 1)) {
		t.Fatalf("status=%d outcome=%q calls=%d", w.Code, w.Header().Get(uploadOutcomeHeader), calls)
	}
}
func TestE113DefaultClosedAndNoAuditNoAdmission(t *testing.T) {
	for _, tc := range []struct {
		ready   bool
		v       scannerVerdict
		durable bool
		status  int
		outcome string
	}{{false, scannerClean, true, 503, uploadBlocked}, {true, scannerInfected, true, 403, uploadBlocked}, {true, scannerClean, false, 503, uploadBlocked}, {true, scannerClean, true, 204, uploadScanned}} {
		g := e113Gate(t, uploadFailurePolicy{}, e113Engine(tc.ready, tc.v), tc.durable)
		if g.failure.policy.mode != uploadBlock || g.failure.policy.quarantine || len(g.quarantineList()) != 0 {
			t.Fatal("unsafe default")
		}
		e113Request(t, g, []byte("synthetic"), "application/octet-stream", tc.status, tc.outcome)
		if len(g.quarantineList()) != 0 {
			t.Fatal("unexpected quarantine")
		}
	}
}
func TestE113ExplicitUnavailableNeverClean(t *testing.T) {
	p := uploadFailurePolicy{mode: uploadAllowUnavailable}
	disconnected := e113Engine(true, scannerClean)
	disconnected.healthFn = func(context.Context) (scannerEngineHealth, error) {
		return scannerEngineHealth{}, errors.New("private engine diagnostic")
	}
	g := e113Gate(t, p, disconnected, true)
	data := []byte("synthetic private payload")
	if v, out := g.inspection(context.Background(), "application/octet-stream", data); v != scannerUnknown || out != uploadUnscanned {
		t.Fatalf("%s %s", v, out)
	}
	e113Request(t, g, data, "application/octet-stream", 204, uploadUnscanned)
	e113Request(t, g, data, "application/json", 503, uploadBlocked)
	e113Request(t, g, uploadZIP(t, "bomb.bin", bytes.Repeat([]byte("a"), 8192), zip.Deflate), "application/octet-stream", 503, uploadBlocked)
	e113Request(t, g, make([]byte, scannerMaxBytes+1), "application/octet-stream", 413, uploadBlocked)
	for _, reason := range []string{"PARTIAL_SCAN", "REFUSED", "INVALID_COVERAGE", "INVALID_ENGINE_METADATA", "ENGINE_ERROR", "TIMEOUT", "CANCELED", "ENGINE_METADATA_CHANGED_OR_UNAVAILABLE", "ENGINE_UNKNOWN"} {
		if g.maySkipScan(scannerResult{scannerUnknown, reason}) || g.maySkipScan(scannerResult{scannerError, reason}) {
			t.Fatal("unexpected downgrade", reason)
		}
	}
	for _, event := range g.failure.audit.Load().list(0) {
		if strings.Contains(event.Detail, "synthetic private payload") || strings.Contains(event.Detail, "private engine diagnostic") {
			t.Fatal("payload or raw error in audit")
		}
	}
	g.failure.audit.Store(nil)
	e113Request(t, g, data, "application/octet-stream", 503, uploadBlocked)
}
func TestE113SkippedRawThenInfectedMemberAndMalformedMultipart(t *testing.T) {
	h := scannerFixtureHealth()
	calls := 0
	engine := scannerFixture{healthFn: func(context.Context) (scannerEngineHealth, error) {
		calls++
		if calls == 1 {
			return scannerEngineHealth{}, errors.New("unavailable")
		}
		return h, nil
	}, scanFn: func(_ context.Context, b []byte) (scannerEngineResult, error) {
		return scannerEngineResult{scannerInfected, true, len(b), h}, nil
	}}
	g := e113Gate(t, uploadFailurePolicy{mode: uploadAllowUnavailable}, engine, true)
	b, typ := uploadMultipart(t, 1, []byte("synthetic member"))
	e113Request(t, g, b, typ, 403, uploadBlocked)
	g = e113Gate(t, uploadFailurePolicy{mode: uploadAllowUnavailable}, e113Engine(false, scannerClean), true)
	e113Request(t, g, b, typ, 204, uploadUnscanned)
	e113Request(t, g, append(append([]byte(nil), b...), []byte("epilogue")...), typ, 503, uploadBlocked)
	// Even with a valid degraded admission, the inherited exact-byte gate refuses mutation.
	w := httptest.NewRecorder()
	g.capture(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploadSetBody(r, []byte("different"))
		g.forward(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("mutated body forwarded") })).ServeHTTP(w, r)
	})).ServeHTTP(w, uploadRequest([]byte("synthetic"), "application/octet-stream"))
	if w.Code != 503 || w.Header().Get(uploadOutcomeHeader) != uploadBlocked {
		t.Fatal("mutation not refused")
	}
}
func TestE113QuarantineMetadataDeletionAndCapacity(t *testing.T) {
	g := e113Gate(t, uploadFailurePolicy{quarantine: true, ttl: time.Hour}, e113Engine(true, scannerInfected), true)
	data := []byte("synthetic private quarantine payload")
	e113Request(t, g, data, "application/octet-stream", 403, uploadBlocked)
	entries := g.quarantineList()
	if len(entries) != 1 || entries[0].Bytes != len(data) {
		t.Fatal("missing metadata")
	}
	id := entries[0].ID
	item := g.failure.items[id]
	owned := item.body
	data[0] ^= 1
	if bytes.Equal(owned, data) {
		t.Fatal("custody aliases source")
	}
	b, _ := json.Marshal(entries)
	if bytes.Contains(b, []byte("private quarantine")) {
		t.Fatal("metadata leaked payload")
	}
	audit := g.failure.audit.Load()
	g.failure.audit.Store(nil)
	if g.deleteQuarantine("admin", id) != 503 || len(g.quarantineList()) != 1 {
		t.Fatal("unaudited deletion")
	}
	g.failure.audit.Store(audit)
	if g.deleteQuarantine("admin", id) != 204 || len(g.quarantineList()) != 0 || !bytes.Equal(owned, make([]byte, len(owned))) {
		t.Fatal("delete or zeroing")
	}
	for i := 0; i < quarantineMaxItems+1; i++ {
		g.quarantine([]byte("fixture"))
	}
	if len(g.quarantineList()) != quarantineMaxItems {
		t.Fatal("item cap")
	}
	for _, event := range audit.list(0) {
		if strings.Contains(event.Detail, "private quarantine") {
			t.Fatal("audit payload leak")
		}
	}
}
func TestE113ExpiryWithoutAudit(t *testing.T) {
	g := e113Gate(t, uploadFailurePolicy{quarantine: true, ttl: 100 * time.Millisecond}, e113Engine(true, scannerInfected), true)
	g.quarantine([]byte("fixture"))
	g.failure.audit.Store(nil)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		g.failure.mu.Lock()
		n := len(g.failure.items)
		size := g.failure.bytes
		g.failure.mu.Unlock()
		if n == 0 && size == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("TTL did not clear custody")
}
func TestE113NamedMFAQuarantineRoutes(t *testing.T) {
	g := e113Gate(t, uploadFailurePolicy{quarantine: true, ttl: time.Hour}, e113Engine(true, scannerInfected), true)
	g.quarantine([]byte("secret fixture"))
	id := g.quarantineList()[0].ID
	reviewerID := oidcUserPrefix + strings.Repeat("a", 64)
	adminID := oidcUserPrefix + strings.Repeat("b", 64)
	a := &adminServer{srv: &server{uploadGate: g}, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: g.failure.audit.Load(), scopeRequired: true, scopePolicy: &adminScopePolicy{GlobalOIDC: []string{reviewerID, adminID}}, oidc: &adminOIDC{host: "admin.invalid"}}
	reviewer, err := a.sessions.createOIDC(reviewerID, roleReviewer, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	admin, err := a.sessions.createOIDC(adminID, roleAdmin, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	// The listing reports per-site policy state from the live runtime.
	a.srv.rt.Store(&runtimeState{cfg: defaultConfig()})
	mux := a.handler()
	request := func(method, path, token, body string, want int) {
		r := httptest.NewRequest(method, "https://admin.invalid"+path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), "secret fixture") {
			t.Fatalf("%s %d", path, w.Code)
		}
	}
	path := "/api/security/upload-quarantine"
	body := `{"id":"` + id + `"}`
	request("GET", path, "", "", 401)
	request("GET", path, a.token, "", 403)
	request("GET", path, reviewer, "", 200)
	request("POST", path+"/delete", reviewer, body, 403)
	request("POST", path+"/delete", a.token, body, 403)
	request("POST", path+"/delete", admin, `{"id":"../escape"}`, 400)
	request("POST", path+"/delete", admin, body, 204)
	request("POST", path+"/delete", admin, body, 404)
}

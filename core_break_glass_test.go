package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func r33BreakGlassFixture(t *testing.T) (*adminServer, *httptest.Server, string) {
	t.Helper()
	a, rt, _ := r33ConfigHTTPFixture(t)
	a.token = strings.Repeat("m", 40)
	a.loginLimiter = newLoginAttemptLimiter()
	a.srv.adminTLS = true
	id, err := newLocalAccountID()
	if err != nil {
		t.Fatal(err)
	}
	password := "fixture-only-recovery-password"
	hash, err := hashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	rt.cfg.Users = []UserConfig{{AccountID: id, Username: "fixture-recovery", Role: roleAdmin, PasswordHash: hash}}
	t.Setenv("WAF_BREAK_GLASS_ACCOUNT_ID", id)
	ts := httptest.NewTLSServer(a.handler())
	t.Cleanup(ts.Close)
	a.configureBreakGlass(true, true, ts.Listener.Addr().String())
	t.Cleanup(func() {
		a.srv.applyMu.Lock()
		defer a.srv.applyMu.Unlock()
		if g := a.breakGlassGrant; g != nil {
			a.clearBreakGlassLocked(g, "revoked")
		}
	})
	return a, ts, password
}

func TestR33BreakGlassHTTPGrantIsolation(t *testing.T) {
	a, ts, password := r33BreakGlassFixture(t)
	body, _ := json.Marshal(map[string]string{"password": password, "reason": "session_incident", "ticket": "fixture-1"})
	path := "/api/admin/break-glass/"
	code, _, _ := r33ConfigHTTP(t, ts, http.MethodPost, path+"activate", "", body)
	if code != http.StatusForbidden {
		t.Fatalf("activation without master: %d", code)
	}
	// The selected recovery identity cannot use the routine password lane.
	login, _ := json.Marshal(map[string]string{"username": "fixture-recovery", "password": password})
	code, _, _ = r33ConfigHTTP(t, ts, http.MethodPost, "/api/login", "", login)
	if code != http.StatusUnauthorized {
		t.Fatalf("reserved routine login: %d", code)
	}
	code, raw, _ := r33ConfigHTTP(t, ts, http.MethodPost, path+"activate", a.token, body)
	var grant struct {
		Token     string    `json:"token"`
		Expires   time.Time `json:"expires_at"`
		Renewable bool      `json:"renewable"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &grant) != nil || !strings.HasPrefix(grant.Token, "wafbg_") || grant.Renewable || !grant.Expires.After(time.Now()) || grant.Expires.After(time.Now().Add(breakGlassMaxTTL)) {
		t.Fatalf("invalid emergency grant response: status=%d", code)
	}
	code, _, _ = r33ConfigHTTP(t, ts, http.MethodPost, path+"activate", a.token, body)
	if code != http.StatusConflict {
		t.Fatalf("active grant renewal admitted: %d", code)
	}
	code, _, _ = r33ConfigHTTP(t, ts, http.MethodGet, "/api/status", grant.Token, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("grant gained routine authority: %d", code)
	}
	code, _, _ = r33ConfigHTTP(t, ts, http.MethodGet, path+"status", grant.Token, nil)
	if code != http.StatusOK {
		t.Fatalf("emergency status unavailable: %d", code)
	}
	target := oidcUserPrefix + strings.Repeat("a", 64)
	session, err := a.sessions.createOIDC(target, roleViewer, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	revoke, _ := json.Marshal(map[string]string{"user": target})
	code, _, _ = r33ConfigHTTP(t, ts, http.MethodPost, path+"revoke-session", grant.Token, revoke)
	if code != http.StatusOK {
		t.Fatalf("protective revocation unavailable: %d", code)
	}
	if _, ok := a.sessions.lookup(session); ok {
		t.Fatal("revocation left local session active")
	}
	code, _, _ = r33ConfigHTTP(t, ts, http.MethodPost, path+"revoke", grant.Token, nil)
	if code != http.StatusOK {
		t.Fatalf("grant revocation unavailable: %d", code)
	}
	code, _, _ = r33ConfigHTTP(t, ts, http.MethodGet, path+"status", grant.Token, nil)
	if code != http.StatusForbidden {
		t.Fatalf("revoked grant retained authority: %d", code)
	}
}

func TestR33BreakGlassHTTPExpiryAndForwarding(t *testing.T) {
	a, ts, password := r33BreakGlassFixture(t)
	body, _ := json.Marshal(map[string]string{"password": password, "reason": "idp_unavailable", "ticket": "fixture-2"})
	code, raw, _ := r33ConfigHTTP(t, ts, http.MethodPost, "/api/admin/break-glass/activate", a.token, body)
	var grant struct {
		Token string `json:"token"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &grant) != nil || grant.Token == "" {
		t.Fatalf("grant unavailable: %d", code)
	}
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/admin/break-glass/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+grant.Token)
	req.Header.Set("X-Forwarded-For", "192.0.2.1")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forwarded emergency route admitted: %d", resp.StatusCode)
	}
	a.srv.applyMu.Lock()
	if a.breakGlassGrant == nil {
		a.srv.applyMu.Unlock()
		t.Fatal("grant missing")
	}
	// Deterministic expiry fixture, not a wall-clock soak or process restart.
	a.breakGlassGrant.expires = time.Now().Add(-time.Second)
	a.srv.applyMu.Unlock()
	code, _, _ = r33ConfigHTTP(t, ts, http.MethodGet, "/api/admin/break-glass/status", grant.Token, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expired emergency grant admitted: %d", code)
	}
}

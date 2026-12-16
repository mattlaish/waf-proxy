package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type e051Fixture struct {
	mu                            sync.Mutex
	a                             *adminServer
	admin, provider               *httptest.Server
	browser                       *http.Client
	key                           *rsa.PrivateKey
	state, nonce, challenge, code string
	mode                          string
	tokenCalls, jwksCalls         int
}

func e051New(t *testing.T, key *rsa.PrivateKey) *e051Fixture {
	t.Helper()
	f := &e051Fixture{key: key, code: "fixture-code"}
	f.provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/authorize":
			q := r.URL.Query()
			if q.Get("response_type") != "code" || q.Get("response_mode") != "query" || q.Get("client_id") != "management-client" || q.Get("scope") != "openid" || q.Get("code_challenge_method") != "S256" || q.Get("max_age") != "300" || q.Get("acr_values") != "urn:fixture:mfa" || q.Get("redirect_uri") != f.admin.URL+oidcCallbackPath {
				http.Error(w, "bad authorization", 400)
				return
			}
			f.state = q.Get("state")
			f.nonce = q.Get("nonce")
			f.challenge = q.Get("code_challenge")
			http.Redirect(w, r, f.admin.URL+oidcCallbackPath+"?"+url.Values{"state": {f.state}, "code": {f.code}, "iss": {f.provider.URL}}.Encode(), 303)
		case "/token":
			f.tokenCalls++
			u, p, ok := r.BasicAuth()
			if !ok || u != "management-client" || p != "fixture-secret" || r.Method != "POST" || r.ParseForm() != nil || r.Form.Get("code") != f.code || r.Form.Get("redirect_uri") != f.admin.URL+oidcCallbackPath || r.Form.Get("grant_type") != "authorization_code" {
				http.Error(w, "bad token request", 400)
				return
			}
			h := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(h[:]) != f.challenge {
				http.Error(w, "bad PKCE", 400)
				return
			}
			if f.mode == "token-down" {
				http.Error(w, "unavailable", 503)
				return
			}
			if f.mode == "token-redirect" {
				http.Redirect(w, r, "/jwks", 307)
				return
			}
			claims := map[string]any{"iss": f.provider.URL, "aud": "management-client", "sub": "stable-subject", "nonce": f.nonce, "acr": "urn:fixture:mfa", "amr": []string{"pwd", "mfa"}, "groups": []string{"reviewers"}, "iat": time.Now().Unix(), "auth_time": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "at_hash": oidcTokenHash("fixture-access")}
			switch f.mode {
			case "nonce":
				claims["nonce"] = "wrong"
			case "issuer":
				claims["iss"] = "https://other.invalid"
			case "audience":
				claims["aud"] = "api-client"
			case "multi-audience":
				claims["aud"] = []string{"management-client", "api-client"}
			case "azp":
				claims["azp"] = "other"
			case "acr":
				claims["acr"] = "pwd"
			case "amr":
				claims["amr"] = []string{"pwd"}
			case "auth-time":
				claims["auth_time"] = time.Now().Add(-10 * time.Minute).Unix()
			case "expired":
				claims["exp"] = time.Now().Add(-time.Second).Unix()
			case "future-iat":
				claims["iat"] = time.Now().Add(10 * time.Minute).Unix()
			case "future-nbf":
				claims["nbf"] = time.Now().Add(time.Minute).Unix()
			case "unknown-group":
				claims["groups"] = []string{"unknown"}
			case "conflict-group":
				claims["groups"] = []string{"reviewers", "admins"}
			case "invalid-group":
				claims["groups"] = []any{"reviewers", 123}
			case "access-hash":
				claims["at_hash"] = "wrong"
			case "admin":
				claims["groups"] = []string{"admins"}
			case "missing-auth-time":
				delete(claims, "auth_time")
			}
			header := map[string]any{"alg": "RS256", "kid": "fixture-key", "typ": "JWT"}
			if f.mode == "wrong-alg" {
				header["alg"] = "HS256"
			}
			if f.mode == "key-url" {
				header["jku"] = "https://other.invalid/jwks"
			}
			if f.mode == "kid" {
				header["kid"] = "missing"
			}
			b, _ := json.Marshal(header)
			c, _ := json.Marshal(claims)
			if f.mode == "duplicate-claim" {
				c = append([]byte(`{"sub":"duplicate",`), c[1:]...)
			}
			signed := base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(c)
			digest := sha256.Sum256([]byte(signed))
			sig, e := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
			if e != nil {
				http.Error(w, "fixture sign failure", 500)
				return
			}
			if f.mode == "bad-signature" {
				sig[0] ^= 1
			}
			token := signed + "." + base64.RawURLEncoding.EncodeToString(sig)
			if f.mode == "duplicate-response" {
				fmt.Fprintf(w, `{"id_token":%q,"id_token":%q}`, token, token)
				return
			}
			writeJSON(w, map[string]any{"id_token": token, "access_token": "fixture-access", "refresh_token": "fixture-refresh", "token_type": "Bearer"})
		case "/jwks":
			f.jwksCalls++
			if f.mode == "jwks-down" {
				http.Error(w, "down", 503)
				return
			}
			if f.mode == "jwks-redirect" {
				http.Redirect(w, r, "/token", 302)
				return
			}
			j := map[string]any{"kty": "RSA", "kid": "fixture-key", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(f.key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.E)).Bytes())}
			keys := []any{j}
			if f.mode == "ambiguous-key" {
				keys = append(keys, j)
			}
			if f.mode == "ambiguous-jwk-field" {
				j["KID"] = "other"
			}
			writeJSON(w, map[string]any{"keys": keys})
		default:
			http.NotFound(w, r)
		}
	}))
	// The current revoke handler serializes with server.applyMu. Use a real
	// server fixture even though this focused TLS mux does not start Runtime.
	srv := &server{}
	srv.rt.Store(&runtimeState{cfg: Config{}})
	a := &adminServer{srv: srv, token: strings.Repeat("e", 40), sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), oidcRequired: true}
	f.a = a
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/oidc/start", a.handleOIDCStart)
	mux.HandleFunc("GET "+oidcCallbackPath, a.handleOIDCCallback)
	mux.HandleFunc("GET /api/admin/oidc/status", a.handleOIDCStatus)
	mux.HandleFunc("GET /api/whoami", a.auth(a.handleWhoami))
	mux.HandleFunc("POST /api/logout", a.auth(a.handleLogout))
	mux.HandleFunc("POST /api/login", a.handleLogin)
	mux.HandleFunc("POST /api/admin/oidc/revoke", a.authRole(roleAdmin, a.handleOIDCRevoke))
	mux.HandleFunc("GET /operator", a.authRole(roleOperator, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	f.admin = httptest.NewTLSServer(mux)
	f.browser = f.admin.Client()
	f.browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	config := adminOIDCConfig{Issuer: f.provider.URL, AuthorizationEndpoint: f.provider.URL + "/authorize", TokenEndpoint: f.provider.URL + "/token", JWKSURI: f.provider.URL + "/jwks", RedirectURI: f.admin.URL + oidcCallbackPath, ClientID: "management-client", RequiredACR: "urn:fixture:mfa", GroupRoles: map[string]string{"reviewers": roleReviewer, "admins": roleAdmin}}
	raw, _ := json.Marshal(config)
	o, e := newAdminOIDC(string(raw), "fixture-secret")
	if e != nil {
		t.Fatal(e)
	}
	// Only test trust roots change; production HTTP client redirect/time limits remain.
	tr := o.client.Transport.(*http.Transport)
	tr.TLSClientConfig = f.provider.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	a.oidc = o
	t.Cleanup(func() { o.client.CloseIdleConnections(); f.admin.Close(); f.provider.Close() })
	return f
}
func e051Read(t *testing.T, r *http.Response) (int, string) {
	t.Helper()
	defer r.Body.Close()
	b, e := io.ReadAll(r.Body)
	if e != nil {
		t.Fatal(e)
	}
	return r.StatusCode, string(b)
}
func (f *e051Fixture) req(t *testing.T, method, path, bearer, origin, body string, cookie *http.Cookie) *http.Response {
	t.Helper()
	r, e := http.NewRequest(method, f.admin.URL+path, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	if bearer != "" {
		r.Header.Set("Authorization", bearer)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	resp, e := f.browser.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	return resp
}
func (f *e051Fixture) begin(t *testing.T) (string, *http.Cookie) {
	t.Helper()
	resp := f.req(t, "POST", "/auth/oidc/start", "", f.admin.URL, "", nil)
	if resp.StatusCode != 303 {
		t.Fatalf("start: %v", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" || cookies[0].Domain != "" {
		t.Fatal("unsafe state cookie")
	}
	loc := resp.Header.Get("Location")
	resp.Body.Close()
	c := f.provider.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	p, e := c.Get(loc)
	if e != nil {
		t.Fatal(e)
	}
	defer p.Body.Close()
	if p.StatusCode != 303 {
		t.Fatalf("authorize: %v", p.StatusCode)
	}
	return strings.TrimPrefix(p.Header.Get("Location"), f.admin.URL), cookies[0]
}
func (f *e051Fixture) callback(t *testing.T, path string, cookie *http.Cookie) (int, string) {
	t.Helper()
	resp := f.req(t, "GET", path, "", "", "", cookie)
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("callback privacy headers")
	}
	return e051Read(t, resp)
}
func e051SessionToken(t *testing.T, html string) string {
	t.Helper()
	m := regexp.MustCompile(`sessionStorage\.setItem\('waf_token',"([A-Za-z0-9_-]+)"\)`).FindStringSubmatch(html)
	if len(m) != 2 {
		t.Fatal("no local session handoff")
	}
	if strings.Contains(html, "fixture-access") || strings.Contains(html, "fixture-refresh") || strings.Contains(html, "fixture-secret") || strings.Contains(html, "fixture-code") {
		t.Fatal("provider secret exposed")
	}
	return m[1]
}
func TestE051OIDCActualHTTPS(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	t.Run("MFA reviewer login RBAC logout and revoke", func(t *testing.T) {
		f := e051New(t, key)
		path, cookie := f.begin(t)
		status, html := f.callback(t, path, cookie)
		if status != 200 {
			t.Fatalf("callback=%d %s", status, html)
		}
		tok := e051SessionToken(t, html)
		sess, ok := f.a.sessions.lookup(tok)
		if !ok || sess.role != roleReviewer || sess.method != "oidc_mfa" || !strings.HasPrefix(sess.user, oidcUserPrefix) || time.Until(sess.expires) > oidcSessionTTL {
			t.Fatal("session invalid")
		}
		bearer := "Bearer " + tok
		status, body := e051Read(t, f.req(t, "GET", "/api/whoami", bearer, "", "", nil))
		if status != 200 || !strings.Contains(body, `"mfa_provider_asserted":true`) {
			t.Fatal(status, body)
		}
		status, _ = e051Read(t, f.req(t, "GET", "/operator", bearer, "", "", nil))
		if status != 403 {
			t.Fatal("RBAC escalation", status)
		}
		payload, _ := json.Marshal(map[string]string{"user": sess.user})
		status, _ = e051Read(t, f.req(t, "POST", "/api/admin/oidc/revoke", bearer, "", string(payload), nil))
		if status != 403 {
			t.Fatal("reviewer revoke", status)
		}
		status, _ = e051Read(t, f.req(t, "POST", "/api/logout", bearer, "", "", nil))
		if status != 200 {
			t.Fatal(status)
		}
		status, _ = e051Read(t, f.req(t, "GET", "/api/whoami", bearer, "", "", nil))
		if status != 401 {
			t.Fatal("logout did not revoke")
		}
		path, cookie = f.begin(t)
		status, html = f.callback(t, path, cookie)
		if status != 200 {
			t.Fatal(status)
		}
		tok = e051SessionToken(t, html)
		// This fixture intentionally has a memory-only audit. Local revocation still
		// happens, but cannot be acknowledged as durably audited.
		status, _ = e051Read(t, f.req(t, "POST", "/api/admin/oidc/revoke", "Bearer "+f.a.token, "", string(payload), nil))
		if status != 503 {
			t.Fatal(status)
		}
		if _, ok = f.a.sessions.lookup(tok); ok {
			t.Fatal("admin revocation failed")
		}
		status, _ = f.callback(t, path, cookie)
		if status != 401 {
			t.Fatal("callback replay")
		}
		status, _ = e051Read(t, f.req(t, "GET", "/api/whoami", "Bearer "+f.a.token, "", "", nil))
		if status != 200 {
			t.Fatal("break glass unavailable")
		}
		status, _ = e051Read(t, f.req(t, "GET", "/api/whoami", f.a.token, "", "", nil))
		if status != 401 {
			t.Fatal("missing bearer scheme accepted")
		}
		status, _ = e051Read(t, f.req(t, "POST", "/api/login", "", "", `{"username":"local","password":"test"}`, nil))
		if status != 403 {
			t.Fatal("password bypass")
		}
	})
	t.Run("admin group maps existing RBAC", func(t *testing.T) {
		f := e051New(t, key)
		f.mu.Lock()
		f.mode = "admin"
		f.mu.Unlock()
		p, c := f.begin(t)
		s, h := f.callback(t, p, c)
		if s != 200 {
			t.Fatal(s)
		}
		tok := e051SessionToken(t, h)
		s, _ = e051Read(t, f.req(t, "GET", "/operator", "Bearer "+tok, "", "", nil))
		if s != 204 {
			t.Fatal(s)
		}
	})
	for _, mode := range []string{"nonce", "issuer", "audience", "multi-audience", "azp", "acr", "amr", "auth-time", "missing-auth-time", "expired", "future-iat", "future-nbf", "unknown-group", "conflict-group", "invalid-group", "access-hash", "wrong-alg", "key-url", "kid", "bad-signature", "duplicate-claim", "duplicate-response", "token-down", "token-redirect", "jwks-down", "jwks-redirect", "ambiguous-key", "ambiguous-jwk-field"} {
		t.Run(mode, func(t *testing.T) {
			f := e051New(t, key)
			f.mu.Lock()
			f.mode = mode
			f.mu.Unlock()
			p, c := f.begin(t)
			s, h := f.callback(t, p, c)
			if s != 401 || strings.Contains(h, "sessionStorage") || len(f.a.sessions.byID) != 0 {
				t.Fatalf("unexpected authentication %d %s", s, h)
			}
		})
	}
	t.Run("fresh JWKS after key rotation and provider token not accepted", func(t *testing.T) {
		f := e051New(t, key)
		p, c := f.begin(t)
		status, h := f.callback(t, p, c)
		if status != 200 {
			t.Fatal(status)
		}
		_ = e051SessionToken(t, h)
		rotated, e := rsa.GenerateKey(rand.Reader, 2048)
		if e != nil {
			t.Fatal(e)
		}
		f.mu.Lock()
		f.key = rotated
		f.mu.Unlock()
		p, c = f.begin(t)
		status, h = f.callback(t, p, c)
		if status != 200 {
			t.Fatal(status)
		}
		_ = e051SessionToken(t, h)
		f.mu.Lock()
		n := f.jwksCalls
		f.mu.Unlock()
		if n != 2 {
			t.Fatal("expected fresh JWKS for each login", n)
		}
		status, _ = e051Read(t, f.req(t, "GET", "/api/whoami", "Bearer fixture-access", "", "", nil))
		if status != 401 {
			t.Fatal("provider access token used as session")
		}
		for _, rec := range f.a.audit.list(100) {
			if strings.Contains(rec.Detail, "fixture-secret") || strings.Contains(rec.Detail, "fixture-access") || strings.Contains(rec.Detail, "fixture-code") {
				t.Fatal("provider credential in audit")
			}
		}
	})
	t.Run("untrusted IdP CA rejected", func(t *testing.T) {
		f := e051New(t, key)
		f.a.oidc.client.Transport.(*http.Transport).TLSClientConfig = nil
		p, c := f.begin(t)
		status, _ := f.callback(t, p, c)
		if status != 401 {
			t.Fatal(status)
		}
	})
	t.Run("old password session and wrong origin rejected", func(t *testing.T) {
		f := e051New(t, key)
		tok, e := f.a.sessions.createWithError("local", roleAdmin)
		if e != nil {
			t.Fatal(e)
		}
		status, _ := e051Read(t, f.req(t, "GET", "/api/whoami", "Bearer "+tok, "", "", nil))
		if status != 401 {
			t.Fatal(status)
		}
		p, c := f.begin(t)
		r := httptest.NewRequest("GET", f.admin.URL+p, nil)
		r.Host = "wrong.invalid"
		r.AddCookie(c)
		w := httptest.NewRecorder()
		f.a.handleOIDCCallback(w, r)
		if w.Code != 401 {
			t.Fatal(w.Code)
		}
		status, _ = e051Read(t, f.req(t, "HEAD", p, "", "", "", c))
		if status != 405 {
			t.Fatal(status)
		}
		status, _ = f.callback(t, p, c)
		if status != 200 {
			t.Fatal(status)
		}
	})
	t.Run("CSRF browser binding state replay and callback query", func(t *testing.T) {
		f := e051New(t, key)
		s, _ := e051Read(t, f.req(t, "POST", "/auth/oidc/start", "", "https://other.invalid", "", nil))
		if s != 403 {
			t.Fatal(s)
		}
		p, c := f.begin(t)
		bad := *c
		bad.Value = "other-browser"
		s, _ = f.callback(t, p, &bad)
		if s != 401 {
			t.Fatal(s)
		}
		s, _ = f.callback(t, p, nil)
		if s != 401 {
			t.Fatal(s)
		}
		s, _ = f.callback(t, p+"&state=duplicate", c)
		if s != 401 {
			t.Fatal(s)
		}
		s, _ = f.callback(t, p, c)
		if s != 200 {
			t.Fatal(s)
		}
		s, _ = f.callback(t, p, c)
		if s != 401 {
			t.Fatal(s)
		}
	})
}
func TestE051AdmissionAndConfiguration(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	f := e051New(t, key)
	o := f.a.oidc
	now := time.Now()
	raw, _ := json.Marshal(o.cfg)
	for _, tc := range []struct{ name, raw, secret string }{{"missing-secret", string(raw), ""}, {"duplicate-config", strings.Replace(string(raw), `"issuer":`, `"issuer":"https://other.invalid","issuer":`, 1), "x"}, {"insecure-endpoint", strings.Replace(string(raw), "https://", "http://", 1), "x"}, {"bad-callback", strings.Replace(string(raw), oidcCallbackPath, "/other", 1), "x"}, {"unknown-field", strings.Replace(string(raw), "{", `{"extra":true,`, 1), "x"}} {
		t.Run(tc.name, func(t *testing.T) {
			if _, e := newAdminOIDC(tc.raw, tc.secret); e == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
	t.Run("bounded pending state and expiry", func(t *testing.T) {
		for i := 0; i < oidcMaxPending; i++ {
			if _, _, e := o.begin(now); e != nil {
				t.Fatal(e)
			}
		}
		if _, _, e := o.begin(now); e == nil {
			t.Fatal("unbounded pending")
		}
		loc, b, e := o.begin(now.Add(oidcLoginTTL))
		if e != nil {
			t.Fatal(e)
		}
		u, _ := url.Parse(loc)
		if _, e = o.consume(u.Query().Get("state"), b, now.Add(2*oidcLoginTTL)); e == nil {
			t.Fatal("expired state accepted")
		}
	})
	t.Run("bounded OIDC sessions and expiration", func(t *testing.T) {
		s := newSessionStore()
		u := oidcUserPrefix + strings.Repeat("a", 64)
		for i := 0; i < 256; i++ {
			if _, e := s.createOIDC(u, roleViewer, now.Add(time.Minute)); e != nil {
				t.Fatal(e)
			}
		}
		if _, e := s.createOIDC(u, roleViewer, now.Add(time.Minute)); e == nil {
			t.Fatal("unbounded sessions")
		}
		s.revokeOIDC(u)
		if len(s.byID) != 0 {
			t.Fatal("not revoked")
		}
		if _, e := s.createOIDC(u, roleViewer, now.Add(-time.Second)); e == nil {
			t.Fatal("expired session accepted")
		}
	})
	t.Run("misconfiguration fails closed without losing emergency access", func(t *testing.T) {
		t.Setenv("WAF_ADMIN_OIDC_CONFIG", "invalid")
		t.Setenv("WAF_ADMIN_OIDC_CLIENT_SECRET", "fixture")
		a := &adminServer{token: strings.Repeat("t", 40), log: f.a.log}
		a.configureOIDC(true, true)
		if !a.oidcRequired || a.oidc != nil {
			t.Fatal("invalid setup did not fail closed")
		}
	})
}

func TestE051DisabledPreservesLocalLogin(t *testing.T) {
	hash, err := hashPassword("fixture-local-password")
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{}
	srv.rt.Store(&runtimeState{cfg: Config{Users: []UserConfig{{Username: "local-reviewer", PasswordHash: hash, Role: roleReviewer}}}})
	a := &adminServer{srv: srv, token: strings.Repeat("e", 40), sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "https://admin.invalid/api/login", strings.NewReader(`{"username":"local-reviewer","password":"fixture-local-password"}`))
	a.handleLogin(w, r)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var response map[string]string
	if json.Unmarshal(w.Body.Bytes(), &response) != nil || response["token"] == "" {
		t.Fatal("missing password session")
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest("GET", "https://admin.invalid/api/whoami", nil)
	r.Header.Set("Authorization", "Bearer "+response["token"])
	a.auth(a.handleWhoami)(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"auth_method":"password"`) || !strings.Contains(w.Body.String(), `"mfa_provider_asserted":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	a.handleOIDCStatus(w, r)
	if !strings.Contains(w.Body.String(), `"local_password":true`) {
		t.Fatal(w.Body.String())
	}
}

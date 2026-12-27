package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func solvePoWForTest(nonce string, bits int) string {
	for i := 0; ; i++ {
		sol := strconv.Itoa(i)
		sum := sha256.Sum256([]byte(nonce + ":" + sol))
		if hasLeadingZeroBits(sum, bits) {
			return sol
		}
	}
}

func TestCaptchaValidationAndProviders(t *testing.T) {
	if err := validateLoginCaptcha(nil); err != nil {
		t.Fatal(err)
	}
	if err := validateLoginCaptcha(&loginCaptchaConfig{Enabled: true, Provider: "unknown"}); err == nil {
		t.Fatal("unknown provider accepted")
	}
	if err := validateLoginCaptcha(&loginCaptchaConfig{Enabled: true, Provider: "self", SecretKey: "short"}); err == nil {
		t.Fatal("short self secret accepted")
	}
	if err := validateLoginCaptcha(&loginCaptchaConfig{Enabled: true, Provider: "google", SiteKey: "k"}); err == nil {
		t.Fatal("google missing secret_key accepted")
	}
	if err := validateSiteCaptchas(Config{Sites: []SiteConfig{{Name: "s", LoginCaptcha: &loginCaptchaConfig{
		Enabled: true, Provider: "self", SecretKey: "0123456789abcdef0123456789abcdef", Paths: []string{"no-slash"},
	}}}}); err == nil {
		t.Fatal("path without leading slash accepted")
	}
	if err := validateSiteCaptchas(Config{Sites: []SiteConfig{{Name: "s", LoginCaptcha: &loginCaptchaConfig{
		Enabled: true, Provider: "self", SecretKey: "0123456789abcdef0123456789abcdef", ChallengeEndpoint: challengePath,
	}}}}); err == nil {
		t.Fatal("conflicting observation challenge endpoint accepted")
	}
	if err := validateSiteCaptchas(Config{Sites: []SiteConfig{{Name: "s", LoginCaptcha: &loginCaptchaConfig{
		Enabled: true, Provider: "self", SecretKey: "0123456789abcdef0123456789abcdef", TriggerWindowSeconds: 9999,
	}}}}); err == nil {
		t.Fatal("out-of-range trigger_window_seconds accepted")
	}
	if err := validateSiteCaptchas(Config{Sites: []SiteConfig{{Name: "s", LoginCaptcha: &loginCaptchaConfig{
		Enabled: true, Provider: "self", SecretKey: "0123456789abcdef0123456789abcdef", PassCookieTTLSeconds: 10,
	}}}}); err == nil {
		t.Fatal("out-of-range pass_cookie_ttl_seconds accepted")
	}

	// Self-hosted built-in PoW CAPTCHA.
	selfV, err := newCaptchaVerifier(loginCaptchaConfig{
		Enabled:        true,
		Provider:       captchaProviderSelf,
		SecretKey:      "0123456789abcdef0123456789abcdef",
		DifficultyBits: 8,
		TTLSeconds:     120,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ch, err := selfV.IssueSelfChallenge(now)
	if err != nil {
		t.Fatal(err)
	}
	sol := solvePoWForTest(ch.Nonce, ch.Difficulty)
	resp := captchaResponse{
		Nonce:      ch.Nonce,
		IssuedAt:   ch.IssuedAt,
		Difficulty: ch.Difficulty,
		Signature:  ch.Signature,
		Solution:   sol,
	}
	// Bad solution refused.
	badResp := resp
	badResp.Signature = "0000"
	if r := selfV.Verify(context.Background(), badResp, "192.0.2.1", now); r.OK {
		t.Fatalf("bad signature accepted: %+v", r)
	}
	// Expired challenge refused.
	if r := selfV.Verify(context.Background(), resp, "192.0.2.1", now.Add(200*time.Second)); r.OK {
		t.Fatalf("expired challenge accepted: %+v", r)
	}
	// Valid solution accepted once.
	if r := selfV.Verify(context.Background(), resp, "192.0.2.1", now); !r.OK || r.Provider != "self" {
		t.Fatalf("valid self challenge refused: %+v", r)
	}
	// Replay refused.
	if r := selfV.Verify(context.Background(), resp, "192.0.2.1", now); r.OK || r.Reason != "replayed_challenge" {
		t.Fatalf("replayed self challenge accepted: %+v", r)
	}

	// Google reCAPTCHA v2/v3 provider with mock siteverify server.
	var mockResp string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(mockResp))
	}))
	defer ts.Close()

	googV, err := newCaptchaVerifier(loginCaptchaConfig{
		Enabled:   true,
		Provider:  captchaProviderGoogle,
		SiteKey:   "test-site-key",
		SecretKey: "test-secret-key",
		MinScore:  0.5,
	})
	if err != nil {
		t.Fatal(err)
	}
	googV.verifyURL = ts.URL

	mockResp = `{"success":true,"score":0.9}`
	if r := googV.Verify(context.Background(), captchaResponse{Token: "ok-tok"}, "192.0.2.1", now); !r.OK || r.Score != 0.9 {
		t.Fatalf("valid google captcha refused: %+v", r)
	}
	mockResp = `{"success":true,"score":0.2}`
	if r := googV.Verify(context.Background(), captchaResponse{Token: "low-tok"}, "192.0.2.1", now); r.OK || r.Reason != "score_below_threshold" {
		t.Fatalf("low-score google captcha accepted: %+v", r)
	}
	mockResp = `{"success":false}`
	if r := googV.Verify(context.Background(), captchaResponse{Token: "bad-tok"}, "192.0.2.1", now); r.OK || r.Reason != "verification_failed" {
		t.Fatalf("failed google captcha accepted: %+v", r)
	}
	if r := googV.Verify(context.Background(), captchaResponse{Token: ""}, "192.0.2.1", now); r.OK || r.Reason != "missing_token" {
		t.Fatalf("missing token accepted: %+v", r)
	}
}

func TestCaptchaWAFMiddlewareSelfAndTrigger(t *testing.T) {
	v, err := newCaptchaVerifier(loginCaptchaConfig{
		Enabled:              true,
		Provider:             captchaProviderSelf,
		SecretKey:            "0123456789abcdef0123456789abcdef",
		DifficultyBits:       6,
		TTLSeconds:           120,
		Paths:                []string{"/login"},
		TriggerAfterRequests: 2,
		TriggerWindowSeconds: 60,
		PassCookieTTLSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Unix(1766700000, 0)
	v.now = func() time.Time { return fixedNow }

	var hits int
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	h := v.wrap("app", backend)

	// Non-protected path bypasses trigger and challenge.
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	r.RemoteAddr = "198.51.100.10:40000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || hits != 1 {
		t.Fatalf("unmatched path should pass, got %d hits=%d", w.Code, hits)
	}

	// First 2 requests to /login pass without challenge.
	for i := 0; i < 2; i++ {
		r = httptest.NewRequest(http.MethodPost, "/login", nil)
		r.RemoteAddr = "198.51.100.10:40000"
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("attempt %d should pass, got %d", i+1, w.Code)
		}
	}

	// 3rd request triggers 429 JSON challenge.
	r = httptest.NewRequest(http.MethodPost, "/login", nil)
	r.RemoteAddr = "198.51.100.10:40000"
	r.Header.Set("Accept", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd attempt should be challenged 429, got %d", w.Code)
	}
	var chResp struct {
		Error     string               `json:"error"`
		Provider  string               `json:"provider"`
		Challenge selfCaptchaChallenge `json:"challenge"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &chResp); err != nil {
		t.Fatalf("bad challenge json: %v", err)
	}
	if chResp.Error != "captcha_required" || chResp.Provider != "self" || chResp.Challenge.Nonce == "" {
		t.Fatalf("unexpected challenge payload: %+v", chResp)
	}

	// GET on /login returns self-contained HTML PoW page.
	r = httptest.NewRequest(http.MethodGet, "/login", nil)
	r.RemoteAddr = "198.51.100.10:40000"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "crypto.subtle.digest") {
		t.Fatalf("expected HTML self PoW page, got %d", w.Code)
	}

	// Solve and verify via POST /.well-known/waf-captcha-verify.
	sol := solvePoWForTest(chResp.Challenge.Nonce, chResp.Challenge.Difficulty)
	verifyBody, _ := json.Marshal(map[string]any{
		"nonce":      chResp.Challenge.Nonce,
		"issued_at":  chResp.Challenge.IssuedAt,
		"difficulty": chResp.Challenge.Difficulty,
		"signature":  chResp.Challenge.Signature,
		"solution":   sol,
	})
	r = httptest.NewRequest(http.MethodPost, captchaDefaultEndpoint, bytes.NewReader(verifyBody))
	r.RemoteAddr = "198.51.100.10:40000"
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("verify should succeed, got %d body=%s", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	var pass *http.Cookie
	for _, c := range cookies {
		if c.Name == captchaPassCookieName {
			pass = c
		}
	}
	if pass == nil || !pass.HttpOnly {
		t.Fatalf("expected HttpOnly pass cookie, got %+v", cookies)
	}

	// Request with valid pass cookie from same IP succeeds.
	r = httptest.NewRequest(http.MethodPost, "/login", nil)
	r.RemoteAddr = "198.51.100.10:40000"
	r.AddCookie(pass)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("request with valid pass cookie should pass, got %d", w.Code)
	}

	// Same pass cookie from another IP does not bypass challenge after trigger.
	v.mu.Lock()
	v.clients["198.51.100.99"] = captchaClientWindow{count: 5, reset: fixedNow.Add(time.Minute)}
	v.mu.Unlock()
	r = httptest.NewRequest(http.MethodPost, "/login", nil)
	r.RemoteAddr = "198.51.100.99:40000"
	r.AddCookie(pass)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("stolen pass cookie from different IP should fail 429, got %d", w.Code)
	}
}

func TestCaptchaWAFMiddlewareGoogle(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"success":true,"score":0.95}`))
	}))
	defer ts.Close()

	v, err := newCaptchaVerifier(loginCaptchaConfig{
		Enabled:   true,
		Provider:  captchaProviderGoogle,
		SiteKey:   "google-site-key",
		SecretKey: "google-secret-key",
		MinScore:  0.5,
	})
	if err != nil {
		t.Fatal(err)
	}
	v.verifyURL = ts.URL

	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := v.wrap("shop", backend)

	// Immediate DDoS mode (TriggerAfterRequests == 0) challenges on first request.
	r := httptest.NewRequest(http.MethodGet, "/?q=1", nil)
	r.RemoteAddr = "203.0.113.5:12345"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "google-site-key") {
		t.Fatalf("expected google HTML challenge, got %d", w.Code)
	}

	// Form POST with g-recaptcha-response and unsafe return_to sanitizes to "/".
	form := url.Values{}
	form.Set("g-recaptcha-response", "valid-tok")
	form.Set("return_to", "//evil.example/phish")
	r = httptest.NewRequest(http.MethodPost, captchaDefaultEndpoint, strings.NewReader(form.Encode()))
	r.RemoteAddr = "203.0.113.5:12345"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("expected 303 to /, got %d loc=%q", w.Code, w.Header().Get("Location"))
	}
	var pass *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == captchaPassCookieName {
			pass = c
		}
	}
	if pass == nil {
		t.Fatal("expected pass cookie after google verify")
	}

	// Subsequent request with pass cookie reaches backend.
	r = httptest.NewRequest(http.MethodGet, "/?q=1", nil)
	r.RemoteAddr = "203.0.113.5:12345"
	r.AddCookie(pass)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid pass cookie, got %d", w.Code)
	}
}

func TestCaptchaAuditAndSecretRedaction(t *testing.T) {
	var auditPtr atomic.Pointer[auditLog]
	al := newAuditLog()
	auditPtr.Store(al)

	v, err := newCaptchaVerifier(loginCaptchaConfig{
		Enabled:        true,
		Provider:       captchaProviderSelf,
		SecretKey:      "super-secret-hmac-key-1234567890",
		DifficultyBits: 4,
		TTLSeconds:     120,
	})
	if err != nil {
		t.Fatal(err)
	}
	v.audit = &auditPtr
	fixedNow := time.Unix(1766700100, 0)
	v.now = func() time.Time { return fixedNow }
	h := v.wrap("portal", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))

	// Trigger captcha.challenged
	r := httptest.NewRequest(http.MethodGet, "/login", nil)
	r.RemoteAddr = "198.51.100.7:1234"
	r.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", w.Code)
	}
	var chResp struct {
		Challenge selfCaptchaChallenge `json:"challenge"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &chResp)

	// Trigger captcha.failed
	badBody, _ := json.Marshal(map[string]any{"nonce": chResp.Challenge.Nonce, "issued_at": chResp.Challenge.IssuedAt, "difficulty": chResp.Challenge.Difficulty, "signature": "bad", "solution": "0"})
	r = httptest.NewRequest(http.MethodPost, captchaDefaultEndpoint, bytes.NewReader(badBody))
	r.RemoteAddr = "198.51.100.7:1234"
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", w.Code)
	}

	// Trigger captcha.verified
	sol := solvePoWForTest(chResp.Challenge.Nonce, chResp.Challenge.Difficulty)
	okBody, _ := json.Marshal(map[string]any{"nonce": chResp.Challenge.Nonce, "issued_at": chResp.Challenge.IssuedAt, "difficulty": chResp.Challenge.Difficulty, "signature": chResp.Challenge.Signature, "solution": sol})
	r = httptest.NewRequest(http.MethodPost, captchaDefaultEndpoint, bytes.NewReader(okBody))
	r.RemoteAddr = "198.51.100.7:1234"
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	// Flood 20 more challenges: admin audit log must coalesce to 1 entry per action per cooldown.
	for i := 0; i < 20; i++ {
		r2 := httptest.NewRequest(http.MethodGet, "/login", nil)
		r2.RemoteAddr = "198.51.100.8:1234"
		r2.Header.Set("Accept", "application/json")
		w2 := httptest.NewRecorder()
		h.ServeHTTP(w2, r2)
	}
	if got := v.challenged.Load(); got != 21 {
		t.Fatalf("expected 21 challenged count, got %d", got)
	}
	entries := al.list(50)
	chalCount := 0
	for _, e := range entries {
		if e.Action == "captcha.challenged" {
			chalCount++
		}
	}
	if chalCount != 1 {
		t.Fatalf("expected coalesced 1 captcha.challenged audit entry, got %d", chalCount)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Action] = true
		if strings.Contains(e.Detail, "super-secret-hmac-key") {
			t.Fatalf("secret leaked into audit detail: %+v", e)
		}
	}
	for _, want := range []string{"captcha.challenged", "captcha.failed", "captcha.verified"} {
		if !seen[want] {
			t.Fatalf("missing audit action %q in %+v", want, entries)
		}
	}

	// Verify handleGetConfig blanks LoginCaptcha.SecretKey without mutating live cfg.
	srv := &server{}
	srv.rt.Store(&runtimeState{cfg: Config{
		Sites: []SiteConfig{{Name: "portal", LoginCaptcha: &loginCaptchaConfig{Enabled: true, Provider: captchaProviderSelf, SecretKey: "super-secret-hmac-key-1234567890"}}},
	}})
	a := &adminServer{srv: srv, sessions: newSessionStore(), audit: al}
	gr := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	gw := httptest.NewRecorder()
	a.handleGetConfig(gw, gr)
	if gw.Code != http.StatusOK || strings.Contains(gw.Body.String(), "super-secret-hmac-key") {
		t.Fatalf("handleGetConfig leaked captcha secret: code=%d body=%s", gw.Code, gw.Body.String())
	}
	if srv.rt.Load().cfg.Sites[0].LoginCaptcha.SecretKey == "" {
		t.Fatal("handleGetConfig mutated live rt.cfg")
	}
}

func TestCaptchaPreserveSecretAndAntiDoS(t *testing.T) {
	// High 1: preserveCaptchaSecrets restores redacted secret on save.
	cur := Config{Sites: []SiteConfig{{Name: "s1", LoginCaptcha: &loginCaptchaConfig{Enabled: true, Provider: captchaProviderSelf, SecretKey: "0123456789abcdef0123456789abcdef"}}}}
	next := Config{Sites: []SiteConfig{{Name: "s1", LoginCaptcha: &loginCaptchaConfig{Enabled: true, Provider: captchaProviderSelf, SecretKey: ""}}}}
	preserveCaptchaSecrets(cur, &next)
	if next.Sites[0].LoginCaptcha.SecretKey != cur.Sites[0].LoginCaptcha.SecretKey {
		t.Fatal("preserveCaptchaSecrets failed to restore blanked secret")
	}
	if err := validateSiteCaptchas(next); err != nil {
		t.Fatalf("restored config should validate: %v", err)
	}

	// High 4: single IP hitting per-IP active nonce limit cannot lock out another IP.
	v, err := newCaptchaVerifier(loginCaptchaConfig{Enabled: true, Provider: captchaProviderSelf, SecretKey: "0123456789abcdef0123456789abcdef", DifficultyBits: 1, TTLSeconds: 120})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1766700500, 0)
	for i := 0; i < captchaMaxNoncesPerIP; i++ {
		ch, _ := v.IssueSelfChallenge(now)
		sol := solvePoWForTest(ch.Nonce, ch.Difficulty)
		if r := v.Verify(context.Background(), captchaResponse{Nonce: ch.Nonce, IssuedAt: ch.IssuedAt, Difficulty: ch.Difficulty, Signature: ch.Signature, Solution: sol}, "198.51.100.1", now); !r.OK {
			t.Fatalf("ip1 nonce %d refused: %+v", i, r)
		}
	}
	ch, _ := v.IssueSelfChallenge(now)
	sol := solvePoWForTest(ch.Nonce, ch.Difficulty)
	if r := v.Verify(context.Background(), captchaResponse{Nonce: ch.Nonce, IssuedAt: ch.IssuedAt, Difficulty: ch.Difficulty, Signature: ch.Signature, Solution: sol}, "198.51.100.1", now); r.OK || r.Reason != "rate_limited" {
		t.Fatalf("expected attacker IP rate_limited, got %+v", r)
	}
	if r := v.Verify(context.Background(), captchaResponse{Nonce: ch.Nonce, IssuedAt: ch.IssuedAt, Difficulty: ch.Difficulty, Signature: ch.Signature, Solution: sol}, "198.51.100.2", now); !r.OK {
		t.Fatalf("legitimate second IP should not be locked out: %+v", r)
	}

	// Medium 3: Google CAPTCHA POST verify rate limiter caps outbound calls per IP.
	var calls int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"success":false}`))
	}))
	defer ts.Close()
	gv, err := newCaptchaVerifier(loginCaptchaConfig{Enabled: true, Provider: captchaProviderGoogle, SiteKey: "k", SecretKey: "s"})
	if err != nil {
		t.Fatal(err)
	}
	gv.verifyURL = ts.URL
	gv.now = func() time.Time { return now }
	gh := gv.wrap("shop", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for i := 0; i < captchaMaxVerifyPerIPMin+5; i++ {
		r := httptest.NewRequest(http.MethodPost, captchaDefaultEndpoint, strings.NewReader(`{"token":"tok"}`))
		r.RemoteAddr = "203.0.113.77:1234"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		gh.ServeHTTP(w, r)
	}
	if calls != captchaMaxVerifyPerIPMin {
		t.Fatalf("expected google siteverify capped at %d calls, got %d", captchaMaxVerifyPerIPMin, calls)
	}
}

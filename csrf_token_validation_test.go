package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const e122Cookie = "opaque-session-1234567890"

func e122Config(t *testing.T) (Config, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &csrfContractConfig{Mode: "ENFORCE", TargetOrigin: "https://app.example.test", Validation: &csrfValidationConfig{SafeMethodsReviewed: true, Keys: []csrfPublicKey{{ID: "current", PublicKey: base64.RawURLEncoding.EncodeToString(pub)}}}, Routes: []csrfRouteContract{
		{Method: "POST", Path: "/profile", Flow: "SPA", Session: "APPLICATION_COOKIE", SessionCookie: "session", AllowedOrigins: []string{"https://app.example.test"}, TokenCarrier: "HEADER", TokenHeader: "X-Csrf-Token"},
		{Method: "POST", Path: "/form", Flow: "SESSION_ACTION", Session: "APPLICATION_COOKIE", SessionCookie: "session", AllowedOrigins: []string{"https://app.example.test"}, TokenCarrier: "FORM", TokenFormField: "csrf"},
	}}
	return Config{Sites: []SiteConfig{{Name: "app", Hostnames: []string{"app.example.test"}, PreserveHost: true, CSRFContract: p}}}, priv
}
func e122Verifier(t *testing.T, c Config) *csrfTokenVerifier {
	t.Helper()
	if err := validateCSRFContracts(c); err != nil {
		t.Fatal(err)
	}
	v, err := newCSRFTokenVerifier(c.Sites[0].Name, c.Sites[0].CSRFContract)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func e122Token(t *testing.T, v *csrfTokenVerifier, priv ed25519.PrivateKey, kid, path, cookie string, iat, exp int64) string {
	t.Helper()
	var n [16]byte
	if _, err := rand.Read(n[:]); err != nil {
		t.Fatal(err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(n[:])
	i, e := strconv.FormatInt(iat, 10), strconv.FormatInt(exp, 10)
	sig := ed25519.Sign(priv, csrfProofMessage(v.site, v.target, v.epoch, "POST", path, cookie, kid, i, e, nonce))
	return strings.Join([]string{kid, i, e, nonce, base64.RawURLEncoding.EncodeToString(sig)}, ".")
}
func e122Request(path, token string, form bool) *http.Request {
	var r *http.Request
	if form {
		r = httptest.NewRequest("POST", path, strings.NewReader(url.Values{"csrf": {token}, "value": {"a+b"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest("POST", path, strings.NewReader("original"))
		r.Header.Set("X-Csrf-Token", token)
	}
	r.Host = "app.example.test"
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Origin", "https://app.example.test")
	r.Header.Set("Cookie", "session="+e122Cookie)
	return r
}
func e122Serve(h http.Handler, r *http.Request) int {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}
func TestE122ValidationOptInAndProjection(t *testing.T) {
	c, _ := e122Config(t)
	_ = e122Verifier(t, c)
	if policyProjection(c).Sites[0].CSRFContract.Validation == nil {
		t.Fatal("lost validation projection")
	}
	for _, mut := range []func(*Config){
		func(c *Config) { c.Sites[0].CSRFContract.Validation = nil }, func(c *Config) { c.Sites[0].CSRFContract.Validation.SafeMethodsReviewed = false }, func(c *Config) { c.HA.Enabled = true }, func(c *Config) { c.Sites[0].AIMode = "advisory" }, func(c *Config) { c.Sites[0].PreserveHost = false }, func(c *Config) { c.Sites[0].CSRFContract.Routes[0].Session = "PRE_SESSION" }, func(c *Config) { c.Sites[0].CSRFContract.Mode = "DETECT" }, func(c *Config) { c.Sites[0].CSRFContract.Routes[1].TokenFormField = "" }, func(c *Config) {
			c.Sites = append(c.Sites, SiteConfig{Name: "alias", Hostnames: []string{"APP.EXAMPLE.TEST."}})
		},
	} {
		d, _ := e122Config(t)
		mut(&d)
		if validateCSRFContracts(d) == nil {
			t.Fatal("accepted invalid enforcement contract")
		}
	}
	if err := validateCSRFContracts(Config{}); err != nil {
		t.Fatal(err)
	}
}
func TestE122HeaderProofAndReplay(t *testing.T) {
	c, k := e122Config(t)
	v := e122Verifier(t, c)
	n := time.Now().Unix()
	token := e122Token(t, v, k, "current", "/profile", e122Cookie, n, n+60)
	var calls atomic.Int32
	h := v.capture(v.forward(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(204) })))
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code := e122Serve(h, e122Request("/profile", token, false))
			if code != 204 && code != 403 {
				t.Errorf("status %d", code)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("forward calls %d", calls.Load())
	}
	if e122Serve(h, e122Request("/profile", token, false)) != 403 {
		t.Fatal("replay admitted")
	}
}
func TestE122WrongSessionActionOriginExpiryAndTransport(t *testing.T) {
	c, k := e122Config(t)
	v := e122Verifier(t, c)
	n := time.Now().Unix()
	h := v.capture(v.forward(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected forward") })))
	valid := func() string { return e122Token(t, v, k, "current", "/profile", e122Cookie, n, n+60) }
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("X-Csrf-Token") }, func(r *http.Request) { r.Header.Set("X-Csrf-Token", valid()+"x") }, func(r *http.Request) { r.Header.Set("Cookie", "session=other-session-12345678") }, func(r *http.Request) { r.Header.Add("Cookie", "session="+e122Cookie) }, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.test") }, func(r *http.Request) { r.Header.Set("Referer", "https://evil.example.test/") }, func(r *http.Request) { r.TLS = nil }, func(r *http.Request) { r.Header.Set("Connection", "Cookie") }, func(r *http.Request) { r.URL.RawQuery = "action=delete"; r.RequestURI += "?action=delete" }, func(r *http.Request) {
			r.Header.Set("X-Csrf-Token", e122Token(t, v, k, "current", "/form", e122Cookie, n, n+60))
		}, func(r *http.Request) {
			r.Header.Set("X-Csrf-Token", e122Token(t, v, k, "current", "/profile", e122Cookie, n-60, n-1))
		}, func(r *http.Request) {
			r.Header.Set("X-Csrf-Token", e122Token(t, v, k, "current", "/profile", e122Cookie, n, n+301))
		},
	} {
		r := e122Request("/profile", valid(), false)
		change(r)
		if e122Serve(h, r) != 403 {
			t.Fatal("invalid proof admitted")
		}
	}
}
func TestE122FormPreservedAndMutationRefused(t *testing.T) {
	c, k := e122Config(t)
	v := e122Verifier(t, c)
	n := time.Now().Unix()
	token := e122Token(t, v, k, "current", "/form", e122Cookie, n, n+60)
	r := e122Request("/form", token, true)
	original, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(strings.NewReader(string(original)))
	h := v.capture(v.forward(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if string(b) != string(original) {
			t.Error("body changed")
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.WriteHeader(204)
	})))
	if e122Serve(h, r) != 204 {
		t.Fatal("form refused")
	}
	token = e122Token(t, v, k, "current", "/form", e122Cookie, n, n+60)
	forward := v.forward(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("mutated form forwarded") }))
	h = v.capture(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s := strings.Replace(string(b), "value=a%2Bb", "value=x%2By", 1)
		r.Body = io.NopCloser(strings.NewReader(s))
		forward.ServeHTTP(w, r)
	}))
	if e122Serve(h, e122Request("/form", token, true)) != 403 {
		t.Fatal("mutation admitted")
	}
}
func TestE122EpochRotationCapacityAndClock(t *testing.T) {
	c, k := e122Config(t)
	v := e122Verifier(t, c)
	n := time.Now().Unix()
	token := e122Token(t, v, k, "current", "/profile", e122Cookie, n, n+60)
	fresh := e122Verifier(t, c)
	if _, ok := fresh.check(e122Request("/profile", token, false), time.Now()); ok {
		t.Fatal("old epoch admitted")
	}
	p, ok := v.check(e122Request("/profile", token, false), time.Now())
	if !ok || !v.reserve(p, n) {
		t.Fatal("valid reservation refused")
	}
	if v.reserve(p, n-1) {
		t.Fatal("rollback admitted")
	}
	for i := 0; i < csrfProofMaxReplay; i++ {
		var nonce [16]byte
		nonce[0] = byte(i)
		nonce[1] = byte(i >> 8)
		v.used[nonce] = n + 60
	}
	p, ok = v.check(e122Request("/profile", e122Token(t, v, k, "current", "/profile", e122Cookie, n, n+60), false), time.Now())
	if !ok || v.reserve(p, n) {
		t.Fatal("full replay cache accepted")
	}
}
func TestE122MissingReceiptAndSafeMethodContract(t *testing.T) {
	c, k := e122Config(t)
	v := e122Verifier(t, c)
	n := time.Now().Unix()
	token := e122Token(t, v, k, "current", "/profile", e122Cookie, n, n+60)
	final := v.forward(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	h := v.capture(final)
	if e122Serve(final, e122Request("/profile", token, false)) != 403 {
		t.Fatal("missing receipt admitted")
	}
	r := httptest.NewRequest("GET", "/read", nil)
	r.Host = v.host
	r.TLS = &tls.ConnectionState{}
	if e122Serve(h, r) != 204 {
		t.Fatal("reviewed safe method denied")
	}
	if e122Serve(h, e122Request("/unlisted", token, false)) != 403 {
		t.Fatal("unlisted unsafe action admitted")
	}
	o := newCSRFObserver(v.site, c.Sites[0].CSRFContract)
	o.verifier = v
	report := o.report()
	if report["full_protection_enabled"] != false || report["session_binding_verified"] != false || report["mode"] != "ENFORCE" {
		t.Fatal("overclaim")
	}
}

func TestE122TwoKeyRotationAndResponseUnchanged(t *testing.T) {
	c, oldKey := e122Config(t)
	pub, newKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := c.Sites[0].CSRFContract
	p.Validation.Keys = append(p.Validation.Keys, csrfPublicKey{ID: "next", PublicKey: base64.RawURLEncoding.EncodeToString(pub)})
	v := e122Verifier(t, c)
	n := time.Now().Unix()
	h := v.capture(v.forward(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"original":true}`))
	})))
	for _, tc := range []struct {
		id  string
		key ed25519.PrivateKey
	}{{"current", oldKey}, {"next", newKey}} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, e122Request("/profile", e122Token(t, v, tc.key, tc.id, "/profile", e122Cookie, n, n+60), false))
		if w.Code != 200 || w.Body.String() != `{"original":true}` || w.Header().Get("Content-Security-Policy") != "default-src 'none'" || w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatal("response changed or key refused")
		}
	}
	p.Validation.Keys = p.Validation.Keys[1:]
	fresh := e122Verifier(t, c)
	if _, ok := fresh.check(e122Request("/profile", e122Token(t, fresh, oldKey, "current", "/profile", e122Cookie, n, n+60), false), time.Now()); ok {
		t.Fatal("withdrawn key admitted")
	}
	if _, ok := fresh.check(e122Request("/profile", e122Token(t, fresh, newKey, "next", "/profile", e122Cookie, n, n+60), false), time.Now()); !ok {
		t.Fatal("current key refused")
	}
}

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func e132Config(t *testing.T, now time.Time) (Config, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := e131Config()
	s := &c.Sites[0]
	s.PreserveHost = true
	p := s.CookieContract
	p.Mode = "ENFORCE"
	p.Cookies[0].Path = "/app"
	side := p.Cookies[0]
	side.Name = "__Secure-app-proof"
	side.Purpose = "INTEGRATION"
	p.Cookies = append(p.Cookies, side)
	p.Integrity = &cookieIntegrityConfig{Cookie: p.Cookies[0].Name, Sidecar: side.Name, IssuerReviewed: true, ScopeReviewed: true, Bootstrap: []cookieBootstrapRoute{{"POST", "/app/login"}}, Keys: []cookieIntegrityKey{{"key1", base64.RawURLEncoding.EncodeToString(pub), now.Unix() - 120, now.Unix() + 7200}}}
	return c, priv
}
func e132Sign(v *cookieIntegrityVerifier, priv ed25519.PrivateKey, value, kid string, iat, exp int64) string {
	a, b := strconv.FormatInt(iat, 10), strconv.FormatInt(exp, 10)
	return strings.Join([]string{kid, a, b, base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, cookieIntegrityMessage(v.site, v.target, v.scope, v.name, v.sidecar, value, kid, a, b)))}, ".")
}
func e132Request(method, path, header string) *http.Request {
	r := httptest.NewRequest(method, "https://app.example.test"+path, nil)
	r.RequestURI = r.URL.RequestURI()
	if header != "" {
		r.Header.Set("Cookie", header)
	}
	return r
}

const e132Value = "opaque-session-value-1234"

func e132Pair(v *cookieIntegrityVerifier, value, proof string) string {
	return v.name + "=" + value + "; " + v.sidecar + "=" + proof
}
func TestE132ConfigAndPurposeSeparation(t *testing.T) {
	now := time.Now()
	c, _ := e132Config(t, now)
	if err := validateCookieContracts(c); err != nil {
		t.Fatal(err)
	}
	if err := validateCookieContracts(e131Config()); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Sites[0].CookieContract.Integrity.IssuerReviewed = false },
		func(c *Config) { c.Sites[0].CookieContract.Cookies[0].Domain = "app.example.test" },
		func(c *Config) { c.Sites[0].CookieContract.Integrity.Bootstrap[0].Path = "/outside" },
		func(c *Config) { c.Sites[0].CookieContract.Cookies[0].Ownership = "CLIENT" },
		func(c *Config) { c.HA.Enabled = true },
		func(c *Config) {
			k := c.Sites[0].CookieContract.Integrity.Keys[0]
			c.Sites[0].CSRFContract = &csrfContractConfig{Validation: &csrfValidationConfig{Keys: []csrfPublicKey{{ID: k.ID, PublicKey: k.PublicKey}}}}
		},
	} {
		c, _ := e132Config(t, now)
		mutate(&c)
		if validateCookieContracts(c) == nil {
			t.Fatal("invalid contract accepted")
		}
	}
}
func TestE132BootstrapAndDeletion(t *testing.T) {
	now := time.Now()
	c, _ := e132Config(t, now)
	v := newCookieIntegrityVerifier("app", c.Sites[0].CookieContract)
	cases := []struct{ method, path, header, want string }{
		{"POST", "/app/login", "", "BOOTSTRAP_ABSENT_PAIR"}, {"GET", "/app/login", "", "REFUSED_PAIR"}, {"POST", "/app/login?x=1", "", "REFUSED_PAIR"}, {"GET", "/app/data", "", "REFUSED_PAIR"}, {"GET", "/application", "", "OUTSIDE_SCOPE"}, {"POST", "/app/login", "app_session=" + e132Value, "REFUSED_PAIR"}, {"GET", "/app/data", "__Secure-app-proof=invalid", "REFUSED_PAIR"},
	}
	for _, x := range cases {
		if got := v.verify(e132Request(x.method, x.path, x.header), now); got != x.want {
			t.Fatalf("%s: %s != %s", x.path, got, x.want)
		}
	}
}
func TestE132TamperScopeAndReplayBoundary(t *testing.T) {
	now := time.Now()
	c, priv := e132Config(t, now)
	v := newCookieIntegrityVerifier("app", c.Sites[0].CookieContract)
	proof := e132Sign(v, priv, e132Value, "key1", now.Unix()-1, now.Unix()+60)
	pair := e132Pair(v, e132Value, proof)
	for i := 0; i < 2; i++ {
		if v.verify(e132Request("GET", "/app/data", pair), now) != "VERIFIED_SIGNATURE" {
			t.Fatal("valid signature or expected within-TTL replay refused")
		}
	}
	for _, r := range []*http.Request{e132Request("GET", "/app/data", e132Pair(v, e132Value+"x", proof)), e132Request("GET", "/app/data", pair+"; APP_SESSION="+e132Value), e132Request("GET", "/other", pair), e132Request("GET", "/app/%64ata", pair)} {
		if v.verify(r, now) == "VERIFIED_SIGNATURE" {
			t.Fatal("tampered or ambiguous request accepted")
		}
	}
	other := newCookieIntegrityVerifier("other", c.Sites[0].CookieContract)
	if other.verify(e132Request("GET", "/app/data", pair), now) == "VERIFIED_SIGNATURE" {
		t.Fatal("cross-site proof accepted")
	}
	p := c.Sites[0].CookieContract
	p.Cookies[0].Path = "/app/data"
	p.Cookies[len(p.Cookies)-1].Path = "/app/data"
	other = newCookieIntegrityVerifier("app", p)
	if other.verify(e132Request("GET", "/app/data", pair), now) == "VERIFIED_SIGNATURE" {
		t.Fatal("cross-scope proof accepted")
	}
	if v.verify(e132Request("GET", "/app/data", pair), now.Add(60*time.Second)) == "VERIFIED_SIGNATURE" {
		t.Fatal("expired proof accepted")
	}
}
func TestE132KeyRotationAndExpiry(t *testing.T) {
	now := time.Now()
	c, priv := e132Config(t, now)
	p := c.Sites[0].CookieContract
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.Integrity.Keys = append(p.Integrity.Keys, cookieIntegrityKey{"key2", base64.RawURLEncoding.EncodeToString(pub2), now.Unix() - 60, now.Unix() + 30})
	if err := validateCookieContracts(c); err != nil {
		t.Fatal(err)
	}
	v := newCookieIntegrityVerifier("app", p)
	a := e132Pair(v, e132Value, e132Sign(v, priv, e132Value, "key1", now.Unix()-1, now.Unix()+60))
	b := e132Pair(v, e132Value, e132Sign(v, priv2, e132Value, "key2", now.Unix()-1, now.Unix()+30))
	for _, x := range []string{a, b} {
		if v.verify(e132Request("GET", "/app", x), now) != "VERIFIED_SIGNATURE" {
			t.Fatal("rotation overlap refused")
		}
	}
	p.Integrity.Keys = p.Integrity.Keys[1:]
	v = newCookieIntegrityVerifier("app", p)
	if v.verify(e132Request("GET", "/app", a), now) == "VERIFIED_SIGNATURE" {
		t.Fatal("removed key accepted")
	}
	if v.verify(e132Request("GET", "/app", b), now.Add(30*time.Second)) == "VERIFIED_SIGNATURE" {
		t.Fatal("expired key accepted")
	}
}
func TestE132ProxyNoRewriteAndRefusal(t *testing.T) {
	now := time.Now()
	c, priv := e132Config(t, now)
	o := newCookieObserver("app", c.Sites[0].CookieContract)
	v := o.verifier
	pair := e132Pair(v, e132Value, e132Sign(v, priv, e132Value, "key1", now.Unix()-1, now.Unix()+60))
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Cookie") != pair {
			t.Error("cookie changed")
		}
		w.Header().Add("Set-Cookie", "pref=blue; Path=/")
		w.WriteHeader(204)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	h := o.bindProxy(httputil.NewSingleHostReverseProxy(u))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, e132Request("GET", "/app/data", pair))
	if w.Code != 204 || calls.Load() != 1 || w.Header().Get("Set-Cookie") != "pref=blue; Path=/" {
		t.Fatal("proxy contract")
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, e132Request("GET", "/app/data", ""))
	if w.Code != 403 || calls.Load() != 1 {
		t.Fatal("refused request dispatched")
	}
	r := e132Request("GET", "/app/data", pair)
	r.Header.Set("Connection", "Cookie")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 || calls.Load() != 1 {
		t.Fatal("hop header accepted")
	}
}

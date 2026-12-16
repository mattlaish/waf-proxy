package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func e091Site() SiteConfig {
	return SiteConfig{Name: "example", Hostnames: []string{"www.example.test"}, TLSCert: "cert", TLSKey: "key", SignalObservation: &signalObservationConfig{FirstPartyCookie: true}}
}
func e091Request(t *testing.T, trusted []string, peer string, headers map[string]string) *http.Request {
	t.Helper()
	r := httptest.NewRequest("GET", "https://www.example.test/", nil)
	r.RemoteAddr = peer + ":1234"
	r.TLS = &tls.ConnectionState{HandshakeComplete: true, ServerName: "www.example.test"}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	resolver, err := newClientIPResolver(trusted)
	if err != nil {
		t.Fatal(err)
	}
	var got *http.Request
	resolver.wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r })).ServeHTTP(httptest.NewRecorder(), r)
	return got
}

// Deferred. Trust is transport provenance, not proof of client/device identity.
func TestE091SignalSources(t *testing.T) {
	direct := e091Request(t, nil, "192.0.2.2", nil)
	if v := classifySignal(direct); v.Source != signalDirectTLS || v.Trust != "OBSERVED_SOCKET_TLS" {
		t.Fatal(v)
	}
	spoof := e091Request(t, nil, "192.0.2.2", map[string]string{"X-Forwarded-For": "192.0.2.3", "X-Forwarded-Proto": "https"})
	if v := classifySignal(spoof); v.Source != signalUnknown || v.Trust != "REJECTED_FORWARDING" {
		t.Fatal(v)
	}
	proxy := e091Request(t, []string{"192.0.2.0/24"}, "192.0.2.2", map[string]string{"X-Forwarded-For": "198.51.100.2"})
	if v := classifySignal(proxy); v.Source != signalTrustedProxy {
		t.Fatal(v)
	}
	ambiguous := e091Request(t, []string{"192.0.2.0/24"}, "192.0.2.2", map[string]string{"X-Forwarded-For": "invalid"})
	if v := classifySignal(ambiguous); v.Source != signalAmbiguousProxy {
		t.Fatal(v)
	}
	front := direct.WithContext(context.WithValue(direct.Context(), originalSchemeContextKey{}, "https"))
	front.TLS = nil
	if v := classifySignal(front); v.Source != signalLocalFrontend {
		t.Fatal(v)
	}
	direct.TLS = nil
	direct.Header.Set("X-Forwarded-Proto", "https")
	if v := classifySignal(direct); v.Source != signalPlainPeer {
		t.Fatal(v)
	}
}

// Deferred. Real reverse proxy fixture and separate app cookie preserved.
func TestE091SignalCookieProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), signalCookie) || r.Header.Get(signalPrivacyHeader) != "" {
			t.Error("reserved observation data forwarded")
		}
		if r.Header.Get("Cookie") != "app=value" {
			t.Error("application cookie modified")
		}
		http.SetCookie(w, &http.Cookie{Name: signalCookie, Value: "fake"})
		http.SetCookie(w, &http.Cookie{Name: "app", Value: "new"})
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("ok"))
	}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	pool := &poolRuntime{name: "test", members: []*memberRuntime{{target: target, weight: 1}}, httpTransport: backend.Client().Transport.(*http.Transport)}
	site := e091Site()
	o := newSignalObserver(site)
	defer o.close()
	handler := o.wrap(buildProxy(pool, site, Config{BackendTimeoutSec: 2}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil))
	send := func(token string, privacy bool) *httptest.ResponseRecorder {
		r := e091Request(t, nil, "192.0.2.2", nil)
		r.Header.Set("Cookie", "app=value")
		if token != "" {
			r.AddCookie(&http.Cookie{Name: signalCookie, Value: token})
		}
		if privacy {
			r.Header.Set("Sec-GPC", "1")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 200 || w.Body.String() != "ok" {
			t.Fatal("proxy modified")
		}
		return w
	}
	first := send("", false)
	var token string
	for _, c := range first.Result().Cookies() {
		if c.Name == signalCookie {
			if !c.Secure || !c.HttpOnly || c.Domain != "" || c.Path != "/" || c.MaxAge <= 0 || c.MaxAge > 900 || c.Value == "fake" {
				t.Fatal(c)
			}
			token = c.Value
		}
	}
	if token == "" || first.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatal("missing private cookie")
	}
	second := send(token, false)
	for _, c := range second.Result().Cookies() {
		if c.Name == signalCookie {
			t.Fatal("renewed token")
		}
	}
	third := send(token, true)
	deleted := false
	for _, c := range third.Result().Cookies() {
		if c.Name == signalCookie && c.MaxAge < 0 {
			deleted = true
		}
	}
	if !deleted {
		t.Fatal("missing deletion")
	}
	report := o.report(time.Now())
	if report.Identities["FIRST_PARTY_SIGNED_HINT"] != 1 || report.Identities["OPT_OUT"] != 1 || report.Deleted != 1 || report.Issued != 1 {
		t.Fatal(report)
	}
	b, _ := json.Marshal(report)
	if strings.Contains(string(b), token) || strings.Contains(string(b), "192.0.2.2") {
		t.Fatal("raw token or address")
	}
}

// Deferred. Fixed expiry, signature/host/site isolation, disable, privacy and
// duplicate rejection without durable identity state.
func TestE091SignalLifecycle(t *testing.T) {
	site := e091Site()
	o := newSignalObserver(site)
	now := time.Now()
	o.refreshLocked(now)
	cookie, ok := o.issueLocked(now)
	if !ok {
		t.Fatal("key unavailable")
	}
	if _, ok := o.verifyLocked(cookie.Value, now); !ok {
		t.Fatal("valid cookie refused")
	}
	raw := []byte(cookie.Value)
	if raw[0] == 'A' {
		raw[0] = 'B'
	} else {
		raw[0] = 'A'
	}
	if _, ok := o.verifyLocked(string(raw), now); ok {
		t.Fatal("tampered accepted")
	}
	site.Name = "other"
	other := newSignalObserver(site)
	other.refreshLocked(now)
	if _, ok := other.verifyLocked(cookie.Value, now); ok {
		t.Fatal("cross-site")
	}
	other.close()
	r := e091Request(t, nil, "192.0.2.2", nil)
	r.AddCookie(cookie)
	r.AddCookie(cookie)
	if a := o.begin(r, now); a.evidence.Identity != "INVALID" {
		t.Fatal("duplicate accepted")
	}
	r = e091Request(t, nil, "192.0.2.2", nil)
	r.AddCookie(cookie)
	r.Header.Set(signalPrivacyHeader, "delete")
	if a := o.begin(r, now); a.evidence.Identity != "OPT_OUT" || a.evidence.hint != "" || a.evidence.Source != signalUnknown {
		t.Fatal("privacy ignored")
	}
	o.refreshLocked(now.Add(signalWindow))
	if _, ok := o.verifyLocked(cookie.Value, now.Add(signalWindow)); ok {
		t.Fatal("expired token accepted")
	}
	o.close()
	if o.ready || o.key != ([32]byte{}) || len(o.identities) != 0 {
		t.Fatal("disable retained key/state")
	}
	cfg := Config{Sites: []SiteConfig{e091Site()}}
	if err := validateSignalObservations(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Sites[0].Hostnames = []string{"*.example.test"}
	if validateSignalObservations(cfg) == nil {
		t.Fatal("wildcard accepted")
	}
}

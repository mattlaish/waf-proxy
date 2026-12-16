package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Deferred: actual TLS backend, existing proxy and prefix capture, no new mock verdict.
func TestE081LoginProxyObservation(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(loginOutcomeHeader) != "" {
			t.Error("client outcome reached backend")
		}
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "application-failure") {
			w.Header().Set(loginOutcomeHeader, "failure")
		} else if strings.Contains(string(body), "application-success") {
			w.Header().Set(loginOutcomeHeader, "success")
		}
		w.WriteHeader(200)
	}))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	pool := &poolRuntime{name: "test", members: []*memberRuntime{{target: target, weight: 1}}, httpTransport: backend.Client().Transport.(*http.Transport)}
	o := newLoginObserver("site", loginObservationConfig{Path: "/login", AccountField: "username", SessionCookie: "sid", BackendContractConfirmed: true})
	defer o.close()
	p := buildProxy(pool, SiteConfig{Name: "site"}, Config{BackendTimeoutSec: 2}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, o)
	resolver, err := newClientIPResolver(nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := resolver.wrap(requestBodyPrefixWrap(false, false, true, o.wrap(p)))
	send := func(ip, name, pw string) {
		r := httptest.NewRequest("POST", "https://example.test/login", strings.NewReader(url.Values{"username": {name}, "password": {pw}}.Encode()))
		r.RemoteAddr = ip + ":1234"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set(loginOutcomeHeader, "success")
		r.AddCookie(&http.Cookie{Name: "sid", Value: "session-secret"})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 200 || w.Header().Get(loginOutcomeHeader) != "" {
			t.Fatalf("changed proxy behavior: %d", w.Code)
		}
	}
	send("192.0.2.1", "private-alice", "application-failure")
	send("192.0.2.2", "private-alice", "application-failure")
	send("192.0.2.1", "private-bob", "application-failure")
	send("192.0.2.1", "private-bob", "ordinary-password")
	send("192.0.2.1", "private-bob", "application-success")
	report := o.report(time.Now(), true)
	if report.Counts != (loginCounts{Success: 1, Failure: 3, Unknown: 1}) || len(report.Accounts) != 1 || len(report.Sources) != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	data, _ := json.Marshal(report)
	for _, s := range []string{"private-alice", "private-bob", "192.0.2.", "session-secret", "application-failure", "ordinary-password"} {
		if strings.Contains(string(data), s) {
			t.Fatal("raw identity in report")
		}
	}
}
func TestE081LoginBoundedCorrelation(t *testing.T) {
	o := newLoginObserver("a", loginObservationConfig{Path: "/login", AccountField: "username"})
	defer o.close()
	now := time.Now()
	makeRequest := func(body string) *http.Request {
		r := httptest.NewRequest("POST", "https://example.test/login", nil)
		r.Header.Set("Content-Type", "application/json")
		ctx := context.WithValue(r.Context(), requestCaptureContextKey{}, &requestCapture{bodyPrefix: []byte(body)})
		ctx = context.WithValue(ctx, clientIdentityContextKey{}, ClientIdentityDecision{ResolvedClientIP: "192.0.2.1", Decision: "ACCEPTED"})
		return r.WithContext(ctx)
	}
	for _, bad := range []string{`{"username":"one","username":"two"}`, `{"username":null}`, `{"username":"one"} {}`, `{"username":12}`} {
		if loginAccount(makeRequest(bad), "username") != "" {
			t.Fatal("ambiguous account accepted")
		}
	}
	for i := 0; i < loginMaxPairs+1; i++ {
		r := makeRequest(fmt.Sprintf(`{"username":"user%d"}`, i))
		a := o.begin(r, now)
		r = r.WithContext(context.WithValue(r.Context(), loginAttemptKey{}, a))
		o.record(r, "FAILURE", now)
		o.record(r, "FAILURE", now)
	}
	first := o.report(now, true)
	if first.Pairs != loginMaxPairs || first.CapacityDropped != 1 || first.Counts.Failure != loginMaxPairs+1 {
		t.Fatalf("capacity/once: %+v", first)
	}
	old := makeRequest(`{"username":"user0"}`)
	a := o.begin(old, now)
	old = old.WithContext(context.WithValue(old.Context(), loginAttemptKey{}, a))
	o.record(old, "FAILURE", now.Add(loginWindow))
	next := o.report(now.Add(loginWindow), true)
	if next.Pairs != 0 || next.ExpiredInFlight != 1 {
		t.Fatal("old generation admitted")
	}
	r := makeRequest(`{"username":"user0"}`)
	b := o.begin(r, now.Add(loginWindow))
	if a.pair.Account == b.pair.Account || b.pair.Account == b.pair.Source {
		t.Fatal("missing rotation or purpose separation")
	}
}
func TestE081LoginContractValidation(t *testing.T) {
	cfg := defaultConfig()
	cfg.Pools[0].Scheme = "https"
	cfg.Sites[0].LoginObservation = &loginObservationConfig{Path: "/login", AccountField: "username", BackendContractConfirmed: true}
	if err := validateLoginObservations(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.HA.Enabled = true
	if validateLoginObservations(cfg) == nil {
		t.Fatal("HA accepted")
	}
	cfg.HA.Enabled = false
	cfg.Pools[0].Scheme = "http"
	if validateLoginObservations(cfg) == nil {
		t.Fatal("plaintext backend accepted")
	}
	cfg.Pools[0].Scheme = "https"
	cfg.Sites[0].LoginObservation.AccountField = "password"
	if validateLoginObservations(cfg) == nil {
		t.Fatal("credential field accepted")
	}
}

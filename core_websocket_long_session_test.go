package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Authored for later qualification; no live engine or browser assumed.
func TestWebSocketReviewedLongSessionOptions(t *testing.T) {
	_, p := e141Request()
	if p.sessionLifetime() != 60*time.Second || !p.validTransportOptions() {
		t.Fatal("legacy default")
	}
	p.MaxSessionSeconds = 600
	if p.validTransportOptions() {
		t.Fatal("protocol-only extension")
	}
	p.Inspection = &wsInspectionConfig{Compression: "REFUSE", Endpoints: []wsEndpointInspection{{Path: "/socket", ClientToBackend: e142JSON(), BackendToClient: e142Text()}}}
	c := Config{Sites: []SiteConfig{{Name: "app", Hostnames: []string{"app.example.test"}, TLSCert: "fixture.crt", PreserveHost: true, WebSocketProtocol: p}}}
	if validateWebSocketProtocols(c) != nil || p.sessionLifetime() != 600*time.Second {
		t.Fatal("reviewed limit")
	}
	for _, n := range []int{-1, 59, 601} {
		p.MaxSessionSeconds = n
		if validateWebSocketProtocols(c) == nil {
			t.Fatal("invalid lifetime", n)
		}
	}
	p.MaxSessionSeconds = 600
	if policyProjection(c).Sites[0].WebSocketProtocol.MaxSessionSeconds != 600 {
		t.Fatal("projection lost")
	}
}
func TestWebSocketDeclinesOnlyReviewedBrowserOffer(t *testing.T) {
	r, p := e141Request()
	p.Inspection = &wsInspectionConfig{Compression: "REFUSE", Endpoints: []wsEndpointInspection{{Path: "/socket", ClientToBackend: e142JSON(), BackendToClient: e142Text()}}}
	r.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits")
	if _, ok := wsHandshake(r, p); ok {
		t.Fatal("legacy opt-in bypass")
	}
	p.DeclineBrowserCompression = true
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		called = true
		if !wsAbsent(req.Header, "Sec-WebSocket-Extensions") {
			t.Fatal("forwarded offer")
		}
		intent, ok := req.Context().Value(wsIntentKey{}).(wsIntent)
		again, valid := wsHandshake(req, p)
		if !ok || !valid || again != intent {
			t.Fatal("lost reviewed intent")
		}
	})
	wsIngress(p, next).ServeHTTP(httptest.NewRecorder(), r)
	if !called || wsAbsent(r.Header, "Sec-WebSocket-Extensions") {
		t.Fatal("offer not declined on isolated request")
	}
	for _, offer := range []string{"other", "permessage-deflate, other", "permessage-deflate; server_max_window_bits=15"} {
		r.Header.Set("Sec-WebSocket-Extensions", offer)
		called = false
		wsIngress(p, next).ServeHTTP(httptest.NewRecorder(), r)
		if called {
			t.Fatal("unsupported offer admitted")
		}
	}
}
func TestWebSocketLongSessionAssemblyDeadline(t *testing.T) {
	s := &wsSession{}
	g := &wsAssemblyGuard{session: s}
	s.assemblyIn = g
	p := wsParser{masked: true, assembly: g}
	var out bytes.Buffer
	if err := e141Feed(&p, e141Frame(1, false, true, []byte("a")), &out); err != nil || out.Len() != 0 {
		t.Fatal("partial emission", err)
	}
	g.mu.Lock()
	g.deadline = time.Now().Add(-time.Second)
	g.mu.Unlock()
	if err := e141Feed(&p, e141Frame(0, true, true, []byte("b")), &out); err == nil || out.Len() != 0 {
		t.Fatal("expired assembly emitted")
	}
	if !s.stopped || s.reason != wsEndAssembly {
		t.Fatal("expired session not closed")
	}
	if g.begin() {
		t.Fatal("stopped guard rearmed")
	}
}

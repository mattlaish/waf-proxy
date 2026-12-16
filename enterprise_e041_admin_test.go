package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// No real Apply is expected on any of these boundary cases. The actual
// product transaction for a changed target is separately qualified.
func TestE041PeerAdminBoundary(t *testing.T) {
	cfg := e041Config("secondary")
	s := &server{ha: newHAEngine(nil, nil)}
	s.ha.configure(cfg.HA)
	initial := &runtimeState{cfg: cfg}
	s.rt.Store(initial)
	a := &adminServer{srv: s, token: "admin-token", haPeerToken: "replica-token", haPeerTokenPinned: true, audit: newAuditLog()}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/ha/peer-status", a.haPeerAuth(a.handleHAPeerStatus))
	mux.HandleFunc("PUT /api/ha/peer-config", a.haPeerAuth(a.handleHAPeerConfig))
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	env := e041Envelope(cfg, cfg)
	body, _ := json.Marshal(env)
	for _, tc := range []struct {
		name, method, path, auth, version string
		body                              []byte
		status                            int
	}{
		{"status", "GET", "/api/ha/peer-status", "Bearer replica-token", "v2", nil, 200},
		{"statusWrongToken", "GET", "/api/ha/peer-status", "Bearer admin-token", "v2", nil, 401},
		{"statusNoScheme", "GET", "/api/ha/peer-status", "replica-token", "v2", nil, 401},
		{"oldProtocol", "PUT", "/api/ha/peer-config", "Bearer replica-token", "v1", body, 403},
		{"repeatNoApply", "PUT", "/api/ha/peer-config", "Bearer replica-token", "v2", body, 200},
		{"trailingJSON", "PUT", "/api/ha/peer-config", "Bearer replica-token", "v2", append(append([]byte(nil), body...), []byte(" {}")...), 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(tc.method, srv.URL+tc.path, bytes.NewReader(tc.body))
			req.Header.Set("Authorization", tc.auth)
			req.Header.Set("X-WAF-HA-Sync", tc.version)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != tc.status {
				t.Fatalf("got %d want %d: %s", resp.StatusCode, tc.status, raw)
			}
			if s.rt.Load() != initial {
				t.Fatal("runtime mutated")
			}
			if tc.name == "repeatNoApply" {
				var receipt haSyncReceipt
				if json.Unmarshal(raw, &receipt) != nil || receipt.Digest != env.TargetDigest {
					t.Fatal("wrong receipt")
				}
			}
		})
	}
	target := cfg
	target.EngineMode = "On"
	conflict := e041Envelope(cfg, target)
	conflict.BaseDigest = haDigest(target)
	body, _ = json.Marshal(conflict)
	req := httptest.NewRequest("PUT", "https://peer.example/api/ha/peer-config", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer replica-token")
	req.Header.Set("X-WAF-HA-Sync", "v2")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != 409 || s.rt.Load() != initial {
		t.Fatal("conflict was not refused before Apply")
	}
	req = httptest.NewRequest("GET", "http://peer.example/api/ha/peer-status", nil)
	req.Header.Set("Authorization", "Bearer replica-token")
	req.Header.Set("X-WAF-HA-Sync", "v2")
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != 401 {
		t.Fatal("plaintext peer auth accepted")
	}
}

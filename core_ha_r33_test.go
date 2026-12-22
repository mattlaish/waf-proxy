package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
)

func r33HAFixture(t *testing.T, role string) (*adminServer, *server) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := e041Config(role)
	cfg.Sites[0].Listen = "10.0.1.10:8443"
	cfg.Sites[0].TLSCert = "/etc/waf/local.crt"
	cfg.Sites[0].TLSKey = "/etc/waf/local.key"
	hash, _ := hashPassword("HAPeerPass#2026")
	cfg.Users = []UserConfig{{AccountID: "acct_0000000000000000000000000000a004", Username: "localadmin", PasswordHash: hash, Role: roleAdmin}}
	if err := saveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	s := &server{configPath: cfgPath, ha: newHAEngine(nil, nil)}
	s.ha.configure(cfg.HA)
	_ = s.ha.configurePersistence(cfgPath)
	s.rt.Store(&runtimeState{cfg: cfg})
	a := &adminServer{srv: s, token: "break-glass-token-0123456789abcdef", haPeerToken: "replica-token-0123456789", haPeerTokenPinned: true, sessions: newSessionStore(), audit: newAuditLog()}
	return a, s
}

func TestR33HASharedPolicySyncAndNodeLocalIsolation(t *testing.T) {
	secAdmin, secSrv := r33HAFixture(t, "secondary")
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/ha/peer-config", secAdmin.haPeerAuth(secAdmin.handleHAPeerConfig))
	baseCfg := secSrv.rt.Load().cfg
	targetCfg, err := cloneConfig(baseCfg)
	if err != nil {
		t.Fatal(err)
	}
	targetCfg.EngineMode = "On"
	targetCfg.Sites[0].Listen = "10.9.9.9:443"
	env := e041Envelope(baseCfg, targetCfg)
	env.TransactionID = "0123456789abcdef0123456789abcdef"
	env.SchemaVersion = haSyncEnvelopeVersion
	body, _ := json.Marshal(env)
	req := httptest.NewRequest(http.MethodPut, "https://peer.example/api/ha/peer-config", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Authorization", "Bearer "+secAdmin.haPeerToken)
	req.Header.Set("X-WAF-HA-Sync", "v2")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	// The removed full-config envelope is not a typed peer transaction and
	// must be refused without touching the secondary's runtime.
	if rr.Code == http.StatusOK {
		t.Fatalf("legacy full-config envelope admitted: %s", rr.Body)
	}
	if secSrv.rt.Load().cfg.EngineMode == "On" || !reflect.DeepEqual(secSrv.rt.Load().cfg, baseCfg) {
		t.Fatal("legacy envelope mutated secondary runtime")
	}
	// Node-local projection is still stripped from what a peer would see.
	if shared := sharedConfigForPeer(targetCfg); len(shared.Users) != 0 {
		t.Fatal("node-local users exported to peer")
	}
}

func TestR33HAIdempotentReplayAndDivergentConflict(t *testing.T) {
	secAdmin, secSrv := r33HAFixture(t, "secondary")
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/ha/peer-config", secAdmin.haPeerAuth(secAdmin.handleHAPeerConfig))
	baseCfg := secSrv.rt.Load().cfg
	targetCfg, _ := cloneConfig(baseCfg)
	targetCfg.EngineMode = "On"
	env := e041Envelope(baseCfg, targetCfg)
	env.TransactionID = "fedcba9876543210fedcba9876543210"
	env.SchemaVersion = haSyncEnvelopeVersion
	for i := 0; i < 2; i++ {
		func() {
			body, _ := json.Marshal(env)
			req := httptest.NewRequest(http.MethodPut, "https://peer.example/api/ha/peer-config", bytes.NewReader(body))
			req.TLS = &tls.ConnectionState{}
			req.Header.Set("Authorization", "Bearer "+secAdmin.haPeerToken)
			req.Header.Set("X-WAF-HA-Sync", "v2")
			rr := httptest.NewRecorder()
			mux.ServeHTTP(rr, req)
			// The removed full-config envelope is not a typed peer transaction and
			// must be refused without touching the secondary's runtime.
			if rr.Code == http.StatusOK {
				t.Fatalf("legacy full-config envelope admitted: %s", rr.Body)
			}
			if secSrv.rt.Load().cfg.EngineMode == "On" || !reflect.DeepEqual(secSrv.rt.Load().cfg, baseCfg) {
				t.Fatal("legacy envelope mutated secondary runtime")
			}
		}()
	}
}

func TestR33HAUncertainTimeoutQueriesPeerBeforeRetry(t *testing.T) {
	// An uncertain legacy receipt is never replayed: the legacy sender is
	// disabled, so no blind PUT is issued and no acknowledgement is invented.
	e041AssertLegacySyncDisabled(t, nil)
}

func TestR33HAExternalAdmissionPreserved(t *testing.T) {
	secAdmin, secSrv := r33HAFixture(t, "secondary")
	rt := secSrv.rt.Load()
	rt.cfg.HA.RequireExternalAdmission = true
	rt.haAdmissionCommitted.Store(false)
	st := secSrv.haStatus()
	if st.ExternalAdmission != "held" {
		t.Fatalf("expected external admission held, got %s", st.ExternalAdmission)
	}
	_ = secAdmin
}

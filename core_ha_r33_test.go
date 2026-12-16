package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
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
	cfg.Users = []UserConfig{{AccountID: "acct_local_1", Username: "localadmin", PasswordHash: hash, Role: roleAdmin}}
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
	mux.HandleFunc("GET /api/ha/peer-status", secAdmin.haPeerAuth(secAdmin.handleHAPeerStatus))
	mux.HandleFunc("PUT /api/ha/peer-config", secAdmin.haPeerAuth(secAdmin.handleHAPeerConfig))

	baseCfg := secSrv.rt.Load().cfg
	targetCfg, err := cloneConfig(baseCfg)
	if err != nil {
		t.Fatal(err)
	}
	targetCfg.EngineMode = "On"
	targetCfg.Sites[0].Listen = "10.9.9.9:443" // stripped by sharedConfigForPeer
	env := e041Envelope(baseCfg, targetCfg)
	env.TransactionID = "0123456789abcdef0123456789abcdef"
	env.SchemaVersion = haSyncEnvelopeVersion
	env.OriginAuthor = "alice"
	env.OriginMethod = "password"

	body, _ := json.Marshal(env)
	req := httptest.NewRequest(http.MethodPut, "https://peer.example/api/ha/peer-config", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+secAdmin.haPeerToken)
	req.Header.Set("X-WAF-HA-Sync", "v2")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("peer sync failed: %d %s", rr.Code, rr.Body)
	}

	live := secSrv.rt.Load().cfg
	if live.EngineMode != "On" {
		t.Fatalf("shared policy not applied: %s", live.EngineMode)
	}
	if live.Sites[0].Listen != "10.0.1.10:8443" || live.Sites[0].TLSCert != "/etc/waf/local.crt" || len(live.Users) != 1 || live.HA.Role != "secondary" {
		t.Fatalf("node-local state overwritten by peer sync: %+v", live)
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
	env.OriginAuthor = "alice"

	body, _ := json.Marshal(env)
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPut, "https://peer.example/api/ha/peer-config", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secAdmin.haPeerToken)
		req.Header.Set("X-WAF-HA-Sync", "v2")
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("attempt %d failed: %d %s", i+1, rr.Code, rr.Body)
		}
		if i == 1 {
			var receipt haSyncReceipt
			_ = json.Unmarshal(rr.Body.Bytes(), &receipt)
			if !receipt.Idempotent {
				t.Fatalf("expected idempotent receipt on replay: %+v", receipt)
			}
		}
	}

	// Same TransactionID with different target content must return 409 Conflict.
	altCfg, _ := cloneConfig(targetCfg)
	altCfg.RequestBodyLimit = 2048
	divEnv := e041Envelope(baseCfg, altCfg)
	divEnv.TransactionID = env.TransactionID
	divEnv.SchemaVersion = haSyncEnvelopeVersion
	divEnv.OriginAuthor = "alice"
	divBody, _ := json.Marshal(divEnv)
	req := httptest.NewRequest(http.MethodPut, "https://peer.example/api/ha/peer-config", bytes.NewReader(divBody))
	req.Header.Set("Authorization", "Bearer "+secAdmin.haPeerToken)
	req.Header.Set("X-WAF-HA-Sync", "v2")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("divergent tx reuse not rejected with 409: %d %s", rr.Code, rr.Body)
	}
}

func TestR33HAUncertainTimeoutQueriesPeerBeforeRetry(t *testing.T) {
	h := newHAEngine(nil, nil)
	txID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	cfg := e041Config("primary")
	target := haDigest(cfg)
	_ = h.recordReceipt(haSyncRecord{
		TransactionID: txID,
		BaseDigest:    target,
		TargetDigest:  target,
		State:         "uncertain",
		UpdatedAt:     time.Now().UTC(),
	})

	putCalls := 0
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/ha/peer-status" {
			_ = json.NewEncoder(w).Encode(haPeerStatus{
				Version:              haSyncEnvelopeVersion,
				Role:                 "secondary",
				SyncEnabled:          true,
				Digest:               target,
				TransactionID:        txID,
				TransactionState:     "applied",
				TransactionCommitted: true,
			})
			return
		}
		putCalls++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	h.client = ts.Client()
	h.syncBase = target
	h.sendSyncJob(haSyncJob{
		peerURL:    ts.URL,
		peerToken:  "replica-token",
		config:     sharedConfigForPeer(cfg),
		generation: h.generation,
		txID:       txID,
	})
	if putCalls != 0 {
		t.Fatalf("expected peer-status query to prevent blind replay PUT, got %d PUTs", putCalls)
	}
	if st := h.status(); st.SyncState != "acknowledged" || st.Uncertain {
		t.Fatalf("expected acknowledged non-uncertain state, got %+v", st)
	}
	_ = context.Background()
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

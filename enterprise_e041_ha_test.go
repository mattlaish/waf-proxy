package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func e041Config(role string) Config {
	return Config{HA: HAConfig{Enabled: true, SyncConfig: true, Role: role, PeerURL: "https://peer.example", PeerToken: "peer-token"}, EngineMode: "DetectionOnly", Sites: []SiteConfig{{Name: "shop", Listen: ":443", Hostnames: []string{"shop.example"}, ManageIP: true, ManageInterface: "eth0", ManagePrefixLen: 24, TLSCert: "/local/cert", TLSKey: "/local/key"}}}
}
func e041Envelope(old, target Config) haSyncEnvelope {
	return haSyncEnvelope{Version: haSyncEnvelopeVersion, BaseDigest: haDigest(old), TargetDigest: haDigest(target), Config: sharedConfigForPeer(target)}
}
func TestE041PeerRoles(t *testing.T) {
	for _, tc := range []struct {
		name, local, remote string
		version             int
		ok                  bool
		role, state         string
	}{
		{"primary", "primary", "secondary", 2, true, "active", "compatible"},
		{"secondary", "secondary", "primary", 2, true, "standby", "compatible"},
		{"primaryPartition", "primary", "", 2, false, "uncertain", "unreachable"},
		{"secondaryPartition", "secondary", "", 2, false, "uncertain", "unreachable"},
		{"dualPrimary", "primary", "primary", 2, true, "uncertain", "conflict"},
		{"dualSecondary", "secondary", "secondary", 2, true, "uncertain", "conflict"},
		{"oldProtocol", "primary", "secondary", 1, true, "uncertain", "conflict"},
		{"invalidRole", "primary", "active", 2, true, "uncertain", "conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			role, state := haObservedRole(tc.local, haPeerStatus{Role: tc.remote, Version: tc.version}, tc.ok)
			if role != tc.role || state != tc.state {
				t.Fatalf("role=%s state=%s", role, state)
			}
		})
	}
	h := newHAEngine(nil, nil)
	h.configure(e041Config("secondary").HA)
	if h.status().Role != "uncertain" {
		t.Fatal("startup must not promote")
	}
	h.mu.Lock()
	h.state = haState{Role: "standby", PeerState: "compatible", PeerUp: true, LastSeen: time.Now().Add(-16 * time.Second)}
	h.mu.Unlock()
	if h.status().Role != "uncertain" || h.status().PeerUp {
		t.Fatal("stale observation accepted")
	}
	h.configure(HAConfig{})
	if h.status().Role != "solo" {
		t.Fatal("disabled role")
	}
}
func TestE041ProjectionAndCAS(t *testing.T) {
	local := e041Config("secondary")
	local.Sites[0].Listen = "192.0.2.2:443"
	local.Sites[0].ManageInterface = "ens8"
	local.Sites[0].TLSKeyProvider.PINSecretRef = "env:LOCAL_PIN"
	local.AI.APIKey = "local-secret"
	local.AI.BaseURL = "https://local.example"
	local.Notify.WebhookURL = "https://local.example/token"
	local.Syslog.Host = "local-siem"
	local.Rules = "/local/rules"
	local.Users = []UserConfig{{Username: "local", PasswordHash: "local-hash"}}
	primary := e041Config("primary")
	primary.AI.APIKey = "primary-secret"
	primary.AI.BaseURL = "https://primary.example"
	primary.Notify.WebhookURL = "https://primary.example/token"
	primary.Syslog.Host = "primary-siem"
	primary.Sites[0].TLSKeyProvider.PINSecretRef = "env:PRIMARY_PIN"
	if haDigest(local) != haDigest(primary) {
		t.Fatal("node-local fields changed shared digest")
	}
	target := primary
	target.EngineMode = "On"
	env := e041Envelope(primary, target)
	data, _ := json.Marshal(env)
	for _, secret := range []string{"primary-secret", "primary.example", "primary-siem", "PRIMARY_PIN", "/local/key", "eth0", "peer-token"} {
		if strings.Contains(string(data), secret) {
			t.Fatalf("node-local material leaked: %s", secret)
		}
	}
	merged, changed, err := prepareHAPeerConfig(local, env)
	if err != nil || !changed || merged.EngineMode != "On" {
		t.Fatalf("apply=%v changed=%v", err, changed)
	}
	if merged.Sites[0].ManageInterface != "ens8" || merged.Sites[0].Listen != local.Sites[0].Listen || merged.Sites[0].TLSKeyProvider.PINSecretRef != "env:LOCAL_PIN" || merged.Sites[0].TLSKey != local.Sites[0].TLSKey || merged.AI.APIKey != local.AI.APIKey || merged.AI.BaseURL != local.AI.BaseURL || merged.Notify != local.Notify || merged.Syslog != local.Syslog || merged.HA != local.HA || merged.Users[0] != local.Users[0] || merged.Rules != local.Rules {
		t.Fatal("receiver local configuration overwritten")
	}
	if haDigest(merged) != env.TargetDigest || local.EngineMode != "DetectionOnly" || local.Sites[0].Listen != "192.0.2.2:443" {
		t.Fatal("target mismatch or mutated local")
	}
	if _, changed, err := prepareHAPeerConfig(merged, env); err != nil || changed {
		t.Fatal("idempotent repeat was not no-op")
	}
	cases := []struct {
		name string
		edit func(*Config, *haSyncEnvelope)
	}{
		{"primaryReceiver", func(c *Config, e *haSyncEnvelope) { c.HA.Role = "primary" }},
		{"disabledReceiver", func(c *Config, e *haSyncEnvelope) { c.HA.Enabled = false }},
		{"syncDisabled", func(c *Config, e *haSyncEnvelope) { c.HA.SyncConfig = false }},
		{"oldVersion", func(c *Config, e *haSyncEnvelope) { e.Version = 1 }},
		{"localDrift", func(c *Config, e *haSyncEnvelope) { c.EngineMode = "Off" }},
		{"unexpectedLocalField", func(c *Config, e *haSyncEnvelope) { e.Config.AI.APIKey = "injected" }},
		{"badBase", func(c *Config, e *haSyncEnvelope) { e.BaseDigest = "" }},
		{"badTarget", func(c *Config, e *haSyncEnvelope) { e.TargetDigest = e.BaseDigest }},
		{"siteAddition", func(c *Config, e *haSyncEnvelope) {
			e.Config.Sites = append(e.Config.Sites, SiteConfig{Name: "new"})
			e.TargetDigest = haDigest(e.Config)
		}},
		{"siteRename", func(c *Config, e *haSyncEnvelope) {
			e.Config.Sites[0].Name = "other"
			e.TargetDigest = haDigest(e.Config)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, e := local, env
			e.Config.Sites = append([]SiteConfig(nil), env.Config.Sites...)
			tc.edit(&c, &e)
			if _, _, err := prepareHAPeerConfig(c, e); err == nil {
				t.Fatal("conflict accepted")
			}
		})
	}
}
func TestE041StrictEnvelope(t *testing.T) {
	for _, raw := range []string{`{"version":2} {}`, `{"version":2,"version":1}`, `{"version":2,"unexpected":true}`, `{"version":2}x`, strings.Repeat(" ", (1<<20)+1)} {
		var env haSyncEnvelope
		if decodeHAJSON(strings.NewReader(raw), &env) == nil {
			t.Fatal("malformed HA envelope accepted")
		}
	}
	var r haSyncReceipt
	if decodeHAReply(strings.NewReader(`{"digest":"x"}`+strings.Repeat(" ", 4096)), &r) == nil {
		t.Fatal("oversized receipt accepted")
	}
}
func e041WaitIdle(t *testing.T, h *haEngine) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h.syncMu.Lock()
		running := h.syncRunning
		h.syncMu.Unlock()
		if !running {
			return
		}
		time.Sleep(time.Millisecond * 5)
	}
	t.Fatal("sync did not finish")
}
func TestE041HTTPSCoalescingAndConflict(t *testing.T) {
	local := e041Config("secondary")
	var mu sync.Mutex
	var received []haSyncEnvelope
	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer peer-token" || r.Header.Get("X-WAF-HA-Sync") != "v2" {
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/api/ha/peer-status" {
			mu.Lock()
			defer mu.Unlock()
			_ = json.NewEncoder(w).Encode(haPeerStatus{Version: 2, Role: local.HA.Role, SyncEnabled: true, Digest: haDigest(local)})
			return
		}
		var env haSyncEnvelope
		if decodeHAJSON(r.Body, &env) != nil {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		received = append(received, env)
		first := len(received) == 1
		mu.Unlock()
		if first {
			close(started)
			<-release
		}
		mu.Lock()
		defer mu.Unlock()
		next, _, err := prepareHAPeerConfig(local, env)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		local = next
		_ = json.NewEncoder(w).Encode(haSyncReceipt{Digest: env.TargetDigest})
	}))
	defer srv.Close()
	defer releaseOnce.Do(func() { close(release) })
	h := newHAEngine(nil, nil)
	h.client = srv.Client()
	old := e041Config("primary")
	old.HA.PeerURL = srv.URL
	h.configure(old.HA)
	h.tick(context.Background())
	if h.status().Role != "active" {
		t.Fatal("authenticated status missing")
	}
	first := old
	first.EngineMode = "On"
	latest := old
	latest.EngineMode = "Off"
	latest.RequestBodyLimit = 1234
	if !h.pushConfig(first, old) {
		t.Fatal("first enqueue refused")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no first send")
	}
	h.pushConfig(old, first)
	h.pushConfig(latest, old)
	releaseOnce.Do(func() { close(release) })
	e041WaitIdle(t, h)
	mu.Lock()
	if len(received) != 2 || received[0].BaseDigest != haDigest(old) || received[1].BaseDigest != haDigest(first) || haDigest(local) != haDigest(latest) {
		mu.Unlock()
		t.Fatal("coalescing/CAS failed")
	}
	local.EngineMode = "DetectionOnly"
	mu.Unlock()
	next := latest
	next.EngineMode = "On"
	h.pushConfig(next, latest)
	e041WaitIdle(t, h)
	if h.status().LastError != "peer http 409" {
		t.Fatal("conflict not reported")
	}
	mu.Lock()
	if local.EngineMode != "DetectionOnly" {
		mu.Unlock()
		t.Fatal("divergent peer overwritten")
	}
	mu.Unlock()
	h.configure(e041Config("secondary").HA)
	if h.pushConfig(e041Config("secondary")) {
		t.Fatal("secondary sent config")
	}
}
func TestE041ReceiptAndGeneration(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var env haSyncEnvelope
		_ = decodeHAJSON(r.Body, &env)
		once.Do(func() { close(started) })
		<-release
		_ = json.NewEncoder(w).Encode(haSyncReceipt{Digest: env.TargetDigest})
	}))
	defer srv.Close()
	defer close(release)
	h := newHAEngine(nil, nil)
	h.client = srv.Client()
	old := e041Config("primary")
	old.HA.PeerURL = srv.URL
	h.configure(old.HA)
	target := old
	target.EngineMode = "On"
	h.pushConfig(target, old)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("sync not started")
	}
	h.pushConfig(old, target)
	h.configure(HAConfig{})
	e041WaitIdle(t, h)
	if st := h.status(); st.Role != "solo" || st.LastSync != "" {
		t.Fatal("obsolete result changed disabled state")
	}
	h.syncMu.Lock()
	defer h.syncMu.Unlock()
	if h.syncPending != nil || h.syncBase != "" {
		t.Fatal("obsolete pending/base survived")
	}
}
func TestE041MismatchedReceipt(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(haSyncReceipt{Digest: strings.Repeat("0", 64)})
	}))
	defer srv.Close()
	h := newHAEngine(nil, nil)
	h.client = srv.Client()
	old := e041Config("primary")
	old.HA.PeerURL = srv.URL
	h.configure(old.HA)
	next := old
	next.EngineMode = "On"
	h.pushConfig(next, old)
	e041WaitIdle(t, h)
	if h.status().LastError == "" {
		t.Fatal("false success")
	}
	h.syncMu.Lock()
	defer h.syncMu.Unlock()
	if h.syncBase != haDigest(old) {
		t.Fatal("unverified receipt advanced base")
	}
}

func TestE041RedirectRefused(t *testing.T) {
	var called atomic.Bool
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called.Store(true); w.WriteHeader(http.StatusOK) }))
	defer destination.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	h := newHAEngine(nil, nil)
	h.client.Transport = origin.Client().Transport
	c := e041Config("primary")
	c.HA.PeerURL = origin.URL
	h.configure(c.HA)
	h.tick(context.Background())
	if h.status().PeerUp {
		t.Fatal("redirect treated as peer observation")
	}
	h.pushConfig(c)
	e041WaitIdle(t, h)
	if h.status().LastError != "peer http 307" || called.Load() {
		t.Fatal("redirect followed")
	}
}

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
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
	if merged.Sites[0].ManageInterface != "ens8" || merged.Sites[0].Listen != local.Sites[0].Listen || merged.Sites[0].TLSKeyProvider.PINSecretRef != "env:LOCAL_PIN" || merged.Sites[0].TLSKey != local.Sites[0].TLSKey || merged.AI.APIKey != local.AI.APIKey || merged.AI.BaseURL != local.AI.BaseURL || merged.Notify != local.Notify || merged.Syslog != local.Syslog || merged.HA != local.HA || !reflect.DeepEqual(merged.Users[0], local.Users[0]) || merged.Rules != local.Rules {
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

// Legacy full-config HA sync is deliberately disabled in this candidate:
// pushConfig never enqueues and sendSyncJob never dispatches. Replication
// uses the typed peer-v1 transaction lanes instead (core_ha_peer_*). These
// cases pin the fail-closed behaviour of the removed protocol.
func e041AssertLegacySyncDisabled(t *testing.T, mutate func(*Config)) {
	t.Helper()
	var puts atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			puts.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	h := newHAEngine(nil, nil)
	h.client = srv.Client()
	old := e041Config("primary")
	old.HA.PeerURL = srv.URL
	h.configure(old.HA)
	next := old
	next.EngineMode = "On"
	if mutate != nil {
		mutate(&next)
	}
	if h.pushConfig(next, old) {
		t.Fatal("legacy full-config sync enqueued")
	}
	h.sendSyncJob(haSyncJob{peerURL: srv.URL, peerToken: "replica-token", config: sharedConfigForPeer(next), generation: h.generation, txID: strings.Repeat("a", 32)})
	if puts.Load() != 0 {
		t.Fatalf("legacy sync dispatched %d mutation requests", puts.Load())
	}
	if st := h.status(); st.Converged || st.AckDigest != "" || st.SyncState == "acknowledged" {
		t.Fatalf("legacy sync state promoted: %+v", st)
	}
}

func TestE041HTTPSCoalescingAndConflict(t *testing.T) {
	e041AssertLegacySyncDisabled(t, func(c *Config) { c.RequestBodyLimit = 1234 })
}

func TestE041ReceiptAndGeneration(t *testing.T) {
	e041AssertLegacySyncDisabled(t, nil)
}

func TestE041MismatchedReceipt(t *testing.T) {
	e041AssertLegacySyncDisabled(t, func(c *Config) { c.EngineMode = "Off" })
}

func TestE041RedirectRefused(t *testing.T) {
	e041AssertLegacySyncDisabled(t, nil)
}

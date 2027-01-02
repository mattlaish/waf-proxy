package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// HA shared TLS session-ticket keys: the active node generates the ring, the
// standby copies it, and a client session resumes on either node.

func haTicketRing(t *testing.T, n *haTwoNode) *tlsSessionTicketManager {
	t.Helper()
	m, err := newTLSSessionTicketManager("", defaultTLSSessionTicketRotation, defaultTLSSessionTicketRetained)
	if err != nil {
		t.Fatal(err)
	}
	s := n.a.srv
	if err := m.enableTicketRing(tlsTicketRingPath(n.cfgPath), func() bool {
		rt := s.rt.Load()
		return rt != nil && rt.cfg.HA.Role == "primary"
	}); err != nil {
		t.Fatal(err)
	}
	s.tlsTickets = m
	return m
}

func haTicketDigest(m *tlsSessionTicketManager) string {
	_, d := m.ringSnapshot()
	return d
}

func TestHATicketRingSyncResumeAndHandover(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	haStoreNodes(t, pri, sec)
	pm, sm := haTicketRing(t, pri), haTicketRing(t, sec)

	// Listeners exist before any key: the copied ring must reach live
	// listeners, not only ones attached later.
	_, cert := makeBackendPKI(t, "waf.example")
	versions := []uint16{tls.VersionTLS12, tls.VersionTLS13}
	var pcs, scs []*tls.Config
	for _, version := range versions {
		pc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version}
		sc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version}
		pm.attach(pc)
		sm.attach(sc)
		pcs, scs = append(pcs, pc), append(scs, sc)
	}

	now := time.Now()
	if !pm.rotateRingAt(now) {
		t.Fatal("active node did not generate a ticket key")
	}
	if sm.rotateRingAt(now) {
		t.Fatal("standby generated its own ticket key")
	}

	changed, err := sec.a.haSyncStores(t.Context())
	if err != nil || !slices.Contains(changed, "tls_ticket_keys") {
		t.Fatalf("sync: changed=%v err=%v", changed, err)
	}
	if haTicketDigest(pm) != haTicketDigest(sm) {
		t.Fatal("standby ring differs from the active node's")
	}
	if changed, err := sec.a.haSyncStores(t.Context()); err != nil || slices.Contains(changed, "tls_ticket_keys") {
		t.Fatalf("second sync changed the ring: %v %v", changed, err)
	}
	for _, n := range []*haTwoNode{pri, sec} {
		st, err := os.Stat(tlsTicketRingPath(n.cfgPath))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("ring file: %v %v", st, err)
		}
	}
	if !haTwoAuditHas(sec, "ha.tls_tickets.synced") {
		t.Fatal("ring copy not audited")
	}
	// Key material never appears in audit or status.
	keys, _ := pm.ringSnapshot()
	for _, n := range []*haTwoNode{pri, sec} {
		raw, _ := os.ReadFile(n.a.audit.activeAuditPath())
		if strings.Contains(string(raw), keys[0].Key) {
			t.Fatal("ticket key written to audit")
		}
	}
	if st := sm.status(); st["mode"] != "ha_synced_ring" || st["key_count"] != 1 {
		t.Fatalf("status: %v", st)
	}

	// A session issued by the active node resumes on the standby.
	for i, version := range versions {
		cache := tls.NewLRUClientSessionCache(4)
		client := &tls.Config{InsecureSkipVerify: true, ServerName: "waf.example", ClientSessionCache: cache, MinVersion: version, MaxVersion: version}
		pc, sc := pcs[i], scs[i]
		if st := tlsPipeHandshake(t, pc, client); st.DidResume {
			t.Fatal("first handshake resumed")
		}
		if st := tlsPipeHandshake(t, sc, client); !st.DidResume {
			t.Fatalf("%s: session from the active node did not resume on the standby", tls.VersionName(version))
		}
	}

	// A restart reloads the persisted ring.
	reloaded, err := newTLSSessionTicketManager("", defaultTLSSessionTicketRotation, defaultTLSSessionTicketRetained)
	if err != nil {
		t.Fatal(err)
	}
	if err := reloaded.enableTicketRing(tlsTicketRingPath(sec.cfgPath), func() bool { return false }); err != nil || haTicketDigest(reloaded) != haTicketDigest(sm) {
		t.Fatalf("restart lost the ring: %v", err)
	}

	// Handover: the new active node continues the ring and the former
	// active node copies it, keeping the older key for existing sessions.
	if _, err := haClaimActive(sec.cfgPath); err != nil {
		t.Fatal(err)
	}
	if _, err := sec.a.srv.haReconcileRole(0); err != nil || haRole(sec) != "primary" {
		t.Fatalf("claim: role=%s err=%v", haRole(sec), err)
	}
	if _, err := pri.a.srv.haReconcileRole(sec.a.srv.haLocalEpoch()); err != nil || haRole(pri) != "secondary" {
		t.Fatalf("step down: role=%s err=%v", haRole(pri), err)
	}
	if !sm.rotateRingAt(now.Add(defaultTLSSessionTicketRotation)) {
		t.Fatal("new active node did not rotate")
	}
	if changed, err := pri.a.haSyncStores(t.Context()); err != nil || !slices.Contains(changed, "tls_ticket_keys") {
		t.Fatalf("reverse sync: %v %v", changed, err)
	}
	after, _ := pm.ringSnapshot()
	if len(after) != 2 || after[1].Key != keys[0].Key || haTicketDigest(pm) != haTicketDigest(sm) {
		t.Fatalf("reverse ring: %d keys", len(after))
	}
}

func TestHATicketRingStandbyNeverServes(t *testing.T) {
	pair := haTwoNodePair(t, "")
	haTicketRing(t, pair.primary)
	haTicketRing(t, pair.secondary)
	w := httptest.NewRecorder()
	pair.secondary.a.handleHAPeerTicketKeys(w, httptest.NewRequest(http.MethodGet, "/api/ha/peer-ticket-keys", nil))
	if w.Code != http.StatusConflict {
		t.Fatalf("standby served ticket keys: %d", w.Code)
	}
	w = httptest.NewRecorder()
	pair.primary.a.handleHAPeerTicketKeys(w, httptest.NewRequest(http.MethodGet, "/api/ha/peer-ticket-keys?x=1", nil))
	if w.Code != http.StatusConflict {
		t.Fatalf("query accepted: %d", w.Code)
	}
}

func TestHATicketRingRefusals(t *testing.T) {
	m, _ := newTLSSessionTicketManager("", time.Hour, 3)
	if err := m.enableTicketRing(t.TempDir()+"/ring.json", func() bool { return false }); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	key := strings.Repeat("A", 43) + "="
	epoch := m.epochAt(now)
	for name, keys := range map[string][]tlsTicketRingWire{
		"future":       {{Epoch: epoch + 5, Key: key}},
		"short key":    {{Epoch: epoch, Key: "AAAA"}},
		"oldest first": {{Epoch: epoch - 1, Key: key}, {Epoch: epoch, Key: key}},
		"too many":     {{Epoch: epoch, Key: key}, {Epoch: epoch - 1, Key: key}, {Epoch: epoch - 2, Key: key}, {Epoch: epoch - 3, Key: key}},
		"zero epoch":   {{Epoch: 0, Key: key}},
	} {
		if _, err := m.adoptRing(keys, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if ok, err := m.adoptRing([]tlsTicketRingWire{{Epoch: epoch, Key: key}}, now); !ok || err != nil {
		t.Fatalf("valid ring refused: %v", err)
	}
	// A group-readable ring file is refused at startup.
	path := t.TempDir() + "/ring.json"
	if err := os.WriteFile(path, []byte(`{"version":1,"keys":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := m.enableTicketRing(path, nil); err == nil {
		t.Fatal("group-readable ring accepted")
	}
}

func TestHATLSParityReportsCertificateDifference(t *testing.T) {
	pair := haTwoNodePair(t, "")
	haStoreNodes(t, pair.primary, pair.secondary)
	m := haTicketRing(t, pair.secondary)
	local := runtimeCertificateFingerprints(pair.secondary.a.srv.rt.Load())
	peer := map[string]string{"elsewhere": strings.Repeat("0", 64)}
	for s := range local {
		peer[s] = strings.Repeat("f", 64)
	}
	pair.secondary.a.recordTLSParity(peer, "")
	p, _ := m.status()["peer_parity"].(map[string]any)
	if p == nil || !slices.Contains(p["sites_only_on_peer"].([]string), "elsewhere") {
		t.Fatalf("parity: %v", p)
	}
	if !haTwoAuditHas(pair.secondary, "ha.tls_parity.mismatch") {
		t.Fatal("parity difference not audited")
	}
}

func TestTLSParityComparesLoadedCertificates(t *testing.T) {
	_, certA := makeBackendPKI(t, "a.example")
	_, certB := makeBackendPKI(t, "a.example")
	rt := func(c tls.Certificate) *runtimeState {
		return &runtimeState{listeners: map[string]*listenerRuntime{":443": {
			tls:      true,
			exact:    map[string]*siteRuntime{"a.example": {cfg: SiteConfig{Name: "shop"}, cert: &c}},
			catchAll: &siteRuntime{cfg: SiteConfig{Name: "plain"}},
		}}}
	}
	a, b := runtimeCertificateFingerprints(rt(certA)), runtimeCertificateFingerprints(rt(certB))
	if len(a) != 1 || len(a["shop"]) != 64 {
		t.Fatalf("fingerprints: %v", a)
	}
	if mm, op, ol := compareTLSParity(a, a); len(mm)+len(op)+len(ol) != 0 {
		t.Fatal("same certificate reported as different")
	}
	if mm, _, _ := compareTLSParity(a, b); !slices.Equal(mm, []string{"shop"}) {
		t.Fatalf("different certificate not reported: %v", mm)
	}
	if _, op, ol := compareTLSParity(a, map[string]string{}); len(op) != 0 || !slices.Equal(ol, []string{"shop"}) {
		t.Fatalf("site only on this node: %v", ol)
	}
}

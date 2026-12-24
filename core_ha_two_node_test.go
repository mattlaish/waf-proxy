package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Two real nodes in one process: each has its own config dir, review
// journal, durable audit and real runtime. The secondary's admin handler is
// served over real TLS; the primary publishes a reviewed change through the
// shipping decision route and its peer client, with the leaf pin enforced.

type haTwoNode struct {
	a       *adminServer
	cfgPath string
	dir     string
}

const (
	haTwoPrimaryID   = "11111111111111111111111111111111"
	haTwoSecondaryID = "22222222222222222222222222222222"
)

func haTwoNodeBuild(t *testing.T, role, listen, rules string, backendPort int, hc HAConfig, ownToken string, opt func(*Config)) *haTwoNode {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := defaultConfig()
	cfg.EngineMode = "DetectionOnly"
	cfg.Sites[0].Name = "site-a"
	cfg.Sites[0].EngineMode = "DetectionOnly"
	cfg.Sites[0].Listen = listen
	cfg.Sites[0].AIMode = "off"
	// One shared real backend with a TCP monitor (pools are shared intent).
	cfg.Nodes[0].Host = "127.0.0.1"
	cfg.Pools[0].Members[0].Port = backendPort
	cfg.Pools[0].Monitor.Type = "tcp"
	// Rules paths are shared intent: both nodes load the same path.
	cfg.Policies[0].RulesPath = rules
	hash, err := hashPassword("TwoNodePass#2026")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Users = []UserConfig{{AccountID: "acct_0000000000000000000000000000b001", Username: "olivia", PasswordHash: hash, Role: roleOperator},
		{AccountID: "acct_0000000000000000000000000000b002", Username: "adele", PasswordHash: hash, Role: roleAdmin}}
	hc.Role = role
	cfg.HA = hc
	if opt != nil {
		opt(&cfg)
	}
	if !haPeerLaneConfig(cfg.HA) {
		t.Fatalf("%s: not a typed peer lane config: %+v", role, cfg.HA)
	}
	if err := saveConfig(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := newNotifierBase(log)
	srv := &server{log: log, configPath: cfgPath, notify: n, ha: newHAEngine(log, n), metrics: newMetrics(), access: newAccessRing(32),
		matches: newMatchRing(32), syslog: newSyslogEngine(log), ai: &aiEngine{}, adminTLS: true}
	if cfg.UploadScanning != nil {
		// Startup-owned scanner binding, as production main does. The local
		// ClamAV socket is not contacted until an upload is scanned.
		sc, gate, err := configuredUploadScanning(cfg)
		if err != nil {
			t.Fatalf("%s upload binding: %v", role, err)
		}
		srv.bootCfg, srv.scanner, srv.uploadGate = cfg, sc, gate
	}
	if err := srv.apply(cfg); err != nil {
		t.Fatalf("%s apply: %v", role, err)
	}
	t.Cleanup(func() { srv.rt.Load().close() })
	if err := saveConfig(cfgPath, srv.rt.Load().cfg); err != nil {
		t.Fatal(err)
	}
	srv.ha.configure(srv.rt.Load().cfg.HA)
	a := &adminServer{srv: srv, token: "break-glass-" + role + "-token-0123456789abcdef", haPeerToken: ownToken, haPeerTokenPinned: true,
		sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog(), log: log,
		haPeerRetry: []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 300 * time.Millisecond, 400 * time.Millisecond}}
	if err := a.audit.configurePersistenceWithExpansion(filepath.Join(dir, "admin-audit.jsonl"), nil, ""); err != nil {
		t.Fatal(err)
	}
	if !a.haPeerReady(srv.rt.Load().cfg.HA) {
		t.Fatalf("%s: peer lane not ready", role)
	}
	return &haTwoNode{a: a, cfgPath: cfgPath, dir: dir}
}

type haTwoPair struct {
	primary, secondary *haTwoNode
	peer               *httptest.Server
	peerDown           *atomic.Int32
}

func haTwoNodePair(t *testing.T, pinOverride string) haTwoPair {
	t.Helper()
	return haTwoNodePairWith(t, pinOverride, nil)
}

func haTwoNodePairWith(t *testing.T, pinOverride string, opt func(*Config)) haTwoPair {
	t.Helper()
	primaryToken := "primary-peer-token-" + strings.Repeat("p", 24)
	secondaryToken := "secondary-peer-token-" + strings.Repeat("s", 24)
	// The secondary's admin handler, behind real TLS. Its handler is bound
	// once the node exists; the listener (and so the URL and cert) first.
	var secHandler http.Handler = http.NotFoundHandler()
	// peerDown > 0 makes the secondary unreachable (503) for that many
	// requests, to exercise the bounded dispatch retry.
	peerDown := new(atomic.Int32)
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if peerDown.Add(-1) >= 0 {
			http.Error(w, "peer unavailable", 503)
			return
		}
		peerDown.Store(0)
		secHandler.ServeHTTP(w, r)
	}))
	peer.StartTLS()
	t.Cleanup(peer.Close)
	// The primary is served over real TLS too, so a handover (the former
	// secondary publishing to the former primary) runs over the wire.
	var priHandler http.Handler = http.NotFoundHandler()
	priPeer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { priHandler.ServeHTTP(w, r) }))
	priPeer.StartTLS()
	t.Cleanup(priPeer.Close)
	priLeaf := sha256.Sum256(priPeer.Certificate().Raw)
	pool := x509.NewCertPool()
	pool.AddCert(peer.Certificate())
	pool.AddCert(priPeer.Certificate())
	prev := haPeerTestRoots
	haPeerTestRoots = pool
	t.Cleanup(func() { haPeerTestRoots = prev })
	leaf := sha256.Sum256(peer.Certificate().Raw)
	pin := hex.EncodeToString(leaf[:])
	if pinOverride != "" {
		pin = pinOverride
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }))
	t.Cleanup(backend.Close)
	backendPort := backend.Listener.Addr().(*net.TCPAddr).Port
	rules := filepath.Join(t.TempDir(), "shared.rules")
	if err := os.WriteFile(rules, []byte("SecRule REQUEST_URI \"@contains twonode\" \"id:9200,phase:1,deny,log\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sec := haTwoNodeBuild(t, "secondary", "10.0.2.20:8443", rules, backendPort, HAConfig{Enabled: true, SyncConfig: true, PeerTransactions: true,
		PeerURL: priPeer.URL, PeerToken: primaryToken, NodeID: haTwoSecondaryID, PeerNodeID: haTwoPrimaryID,
		PeerCertSHA256: hex.EncodeToString(priLeaf[:])}, secondaryToken, opt)
	secHandler = sec.a.handler()
	pri := haTwoNodeBuild(t, "primary", "10.0.2.10:8443", rules, backendPort, HAConfig{Enabled: true, SyncConfig: true, PeerTransactions: true,
		PeerURL: peer.URL, PeerToken: secondaryToken, NodeID: haTwoPrimaryID, PeerNodeID: haTwoSecondaryID, PeerCertSHA256: pin}, primaryToken, opt)
	priHandler = pri.a.handler()
	return haTwoPair{primary: pri, secondary: sec, peer: peer, peerDown: peerDown}
}

func haTwoReq(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	r := httptest.NewRequest(method, "https://admin.invalid"+path, rd)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	withTestTLS(h).ServeHTTP(w, r)
	return w
}

// Publish one reviewed page-policy change on the primary and return its id.
func haTwoPublish(t *testing.T, pri *haTwoNode, path string) string {
	t.Helper()
	return haTwoPublishWith(t, pri, func(proj *reviewPolicySet) {
		proj.Sites[0].PagePolicies = append(proj.Sites[0].PagePolicies, PagePolicy{Path: path, Match: "exact", Mode: "On", Source: "manual"})
	})
}

// Publish one reviewed change, made by mutate on the active projection,
// through the shipping login, submit and single-actor apply routes.
func haTwoPublishWith(t *testing.T, pri *haTwoNode, mutate func(*reviewPolicySet)) string {
	t.Helper()
	return haTwoPublishAs(t, pri, "olivia", mutate)
}

func haTwoPublishAs(t *testing.T, pri *haTwoNode, user string, mutate func(*reviewPolicySet)) string {
	t.Helper()
	h := pri.a.handler()
	w := haTwoReq(t, h, "POST", "/api/login", "", map[string]string{"username": user, "password": "TwoNodePass#2026"})
	if w.Code != 200 {
		t.Fatalf("login %d %s", w.Code, w.Body)
	}
	var login struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &login)
	cur := pri.a.srv.rt.Load().cfg
	base, _ := json.Marshal(cur)
	proj := policyProjection(cur)
	mutate(&proj)
	w = haTwoReq(t, h, "POST", "/api/policy-review", login.Token, map[string]any{"base_sha256": reviewHash(base), "policy": proj})
	if w.Code != 200 {
		t.Fatalf("submit %d %s", w.Code, w.Body)
	}
	var p policyReview
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	w = haTwoReq(t, h, "POST", "/api/policy-review/decision", login.Token, map[string]string{"version": p.Version, "target_sha256": p.Target, "action": "apply"})
	if w.Code != 200 {
		t.Fatalf("apply %d %s", w.Code, w.Body)
	}
	return p.Version
}

func haTwoHasPage(n *haTwoNode, path string) bool {
	for _, pp := range n.a.srv.rt.Load().cfg.Sites[0].PagePolicies {
		if pp.Path == path {
			return true
		}
	}
	return false
}

// Reads the sender ledger under applyMu, which the dispatcher also holds
// whenever it takes the (non-blocking) journal lock, so polling never makes
// the single dispatch attempt fail.
func haTwoSenderState(t *testing.T, n *haTwoNode, id string) string {
	t.Helper()
	n.a.srv.applyMu.Lock()
	defer n.a.srv.applyMu.Unlock()
	j, err := lockReviewJournal(n.cfgPath)
	if err != nil {
		return "locked"
	}
	defer j.close()
	recs, err := j.readHAPeerRecords()
	if err != nil {
		return "unreadable"
	}
	rec, ok := recs[id]
	switch {
	case !ok:
		return "absent"
	case rec.Terminal != nil:
		return fmt.Sprintf("%s/v%d", rec.Terminal.State, rec.Reservation.Proof.Version)
	case rec.Attempt != nil:
		return "uncertain"
	}
	return "reserved"
}

func haTwoWait(cond func() bool) bool {
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if cond() {
			return true
		}
	}
	return cond()
}

func haTwoAuditHas(n *haTwoNode, action string) bool {
	for _, e := range n.a.audit.list(1000) {
		if e.Action == action {
			return true
		}
	}
	return false
}

func TestR33HATwoNodeReviewedPublication(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	secBefore := sec.a.srv.rt.Load().cfg
	id := haTwoPublish(t, pri, "/two-node-page")
	if !haTwoHasPage(pri, "/two-node-page") {
		t.Fatal("primary did not apply its own reviewed change")
	}
	if !haTwoWait(func() bool { return haTwoSenderState(t, pri, id) == "confirmed/v1" }) {
		t.Fatalf("primary sender state %q, want confirmed/v1", haTwoSenderState(t, pri, id))
	}
	if !haTwoHasPage(sec, "/two-node-page") {
		t.Fatal("secondary did not receive the reviewed change")
	}
	secAfter := sec.a.srv.rt.Load().cfg
	// Node-local state on the secondary is untouched.
	if secAfter.HA != secBefore.HA || secAfter.Sites[0].Listen != secBefore.Sites[0].Listen || len(secAfter.Users) != len(secBefore.Users) {
		t.Fatal("secondary node-local state changed")
	}
	// The secondary persisted the change, not just its runtime.
	disk, err := loadConfig(sec.cfgPath)
	if err != nil || len(disk.Sites[0].PagePolicies) != len(secAfter.Sites[0].PagePolicies) {
		t.Fatalf("secondary did not persist the change: %v", err)
	}
	if !haTwoAuditHas(pri, "ha_peer.confirmed") || !haTwoAuditHas(sec, "ha_peer.intent") || !haTwoAuditHas(sec, "ha_peer.applied") {
		t.Fatal("durable audit trail incomplete on one of the nodes")
	}
	// Both nodes now agree on the shared page-lane digest.
	if haPeerCurrent(pri.a.srv.rt.Load(), 1) != haPeerCurrent(sec.a.srv.rt.Load(), 1) {
		t.Fatal("nodes disagree after confirmed publication")
	}
	// A repeat dispatch is idempotent: the secondary answers from its receipt.
	pri.a.dispatchHAPeer(id)
	if haTwoSenderState(t, pri, id) != "confirmed/v1" || len(sec.a.srv.rt.Load().cfg.Sites[0].PagePolicies) != len(secAfter.Sites[0].PagePolicies) {
		t.Fatal("repeat dispatch changed state")
	}
	// A second reviewed change chains from the new shared base.
	id2 := haTwoPublish(t, pri, "/two-node-page-2")
	if !haTwoWait(func() bool { return haTwoSenderState(t, pri, id2) == "confirmed/v1" }) || !haTwoHasPage(sec, "/two-node-page-2") {
		t.Fatalf("second publication not confirmed: %q", haTwoSenderState(t, pri, id2))
	}
}

func TestR33HATwoNodeWrongPinNeverSends(t *testing.T) {
	pair := haTwoNodePair(t, strings.Repeat("d", 64))
	pri, sec := pair.primary, pair.secondary
	id := haTwoPublish(t, pri, "/pinned-page")
	time.Sleep(500 * time.Millisecond)
	pri.a.dispatchHAPeer(id)
	if haTwoHasPage(sec, "/pinned-page") {
		t.Fatal("secondary changed through an unpinned TLS peer")
	}
	if st := haTwoSenderState(t, pri, id); strings.HasPrefix(st, "confirmed") || st == "absent" {
		t.Fatalf("sender state %q after pin failure", st)
	}
	if haTwoAuditHas(sec, "ha_peer.intent") {
		t.Fatal("secondary recorded an intent from an unpinned peer")
	}
}

// A secondary that drifted from the shared base refuses; the primary keeps
// the transaction unresolved rather than claiming success.
func TestR33HATwoNodeDriftedSecondaryRefuses(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	// Drift the secondary's shared page state out of band (test-only).
	// Done before the secondary serves any request.
	rt := sec.a.srv.rt.Load()
	rt.cfg.Sites[0].PagePolicies = append(rt.cfg.Sites[0].PagePolicies, PagePolicy{Path: "/local-drift", Match: "exact", Mode: "On", Source: "manual"})
	id := haTwoPublish(t, pri, "/after-drift")
	time.Sleep(500 * time.Millisecond)
	pri.a.dispatchHAPeer(id)
	if haTwoHasPage(sec, "/after-drift") {
		t.Fatal("drifted secondary applied the change")
	}
	if st := haTwoSenderState(t, pri, id); strings.HasPrefix(st, "confirmed") {
		t.Fatal("primary confirmed against a drifted secondary")
	}
}

// Owner decision: a failed send is retried automatically (bounded), so a
// briefly unreachable peer still converges without a manual resume.
func TestR33HATwoNodeRetriesUntilPeerReturns(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	pair.peerDown.Store(3) // first status queries fail; later attempts reach it
	id := haTwoPublish(t, pri, "/retry-page")
	if !haTwoWait(func() bool { return haTwoSenderState(t, pri, id) == "confirmed/v1" }) {
		t.Fatalf("not confirmed after peer returned: %q", haTwoSenderState(t, pri, id))
	}
	if !haTwoHasPage(sec, "/retry-page") {
		t.Fatal("secondary did not receive the change after retry")
	}
	if pair.peerDown.Load() != 0 {
		t.Fatal("outage was not consumed: retry did not reach the peer")
	}
}

// The retry is bounded: a peer that never returns leaves the transaction
// pending for manual resume, never confirmed.
func TestR33HATwoNodeRetryIsBounded(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	pair.peerDown.Store(1 << 20)
	id := haTwoPublish(t, pri, "/never-page")
	time.Sleep(1500 * time.Millisecond) // longer than the fixture's retry schedule
	before := pair.peerDown.Load()
	time.Sleep(500 * time.Millisecond)
	if after := pair.peerDown.Load(); after != before {
		t.Fatalf("retry still running after its schedule (%d more requests)", before-after)
	}
	if st := haTwoSenderState(t, pri, id); strings.HasPrefix(st, "confirmed") || st == "absent" {
		t.Fatalf("sender state %q, want pending", st)
	}
	if haTwoHasPage(sec, "/never-page") {
		t.Fatal("secondary changed while unreachable")
	}
	if n := (1 << 20) - before; n < 2 || n > 6 {
		t.Fatalf("expected a bounded number of attempts, got %d requests", n)
	}
}

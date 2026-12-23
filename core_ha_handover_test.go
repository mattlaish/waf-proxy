package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// HA step 1: the failover tool claims the active role on the node taking
// over; epochs fence the former active node.

func haRole(n *haTwoNode) string { return n.a.srv.rt.Load().cfg.HA.Role }

func haDiskRole(t *testing.T, n *haTwoNode) string {
	t.Helper()
	c, err := loadConfig(n.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return c.HA.Role
}

func TestHAHandoverByFailoverClaim(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary

	// Failover: the tool runs the claim command on the standby.
	epoch, err := haClaimActive(sec.cfgPath)
	if err != nil || epoch != 1 {
		t.Fatalf("claim: epoch=%d err=%v", epoch, err)
	}
	if _, err := sec.a.srv.haReconcileRole(0); err != nil { // the heartbeat tick does this
		t.Fatal(err)
	}
	if haRole(sec) != "primary" || haDiskRole(t, sec) != "primary" {
		t.Fatalf("claiming node did not become primary: runtime=%s disk=%s", haRole(sec), haDiskRole(t, sec))
	}

	// The new active node publishes; the former primary learns epoch 1 from
	// the request, steps down to secondary and applies the change.
	id := haTwoPublish(t, sec, "/after-handover")
	if !haTwoWait(func() bool { return haTwoSenderState(t, sec, id) == "confirmed/v1" }) {
		t.Fatalf("publication from the new active node: %q", haTwoSenderState(t, sec, id))
	}
	if !haTwoHasPage(pri, "/after-handover") {
		t.Fatal("former primary did not receive the change")
	}
	if haRole(pri) != "secondary" || haDiskRole(t, pri) != "secondary" {
		t.Fatalf("former primary did not step down: runtime=%s disk=%s", haRole(pri), haDiskRole(t, pri))
	}

	// The former primary can no longer publish.
	h := pri.a.handler()
	w := haTwoReq(t, h, "POST", "/api/login", "", map[string]string{"username": "olivia", "password": "TwoNodePass#2026"})
	tok := strings.Split(strings.Split(w.Body.String(), `"token":"`)[1], `"`)[0]
	cur := pri.a.srv.rt.Load().cfg
	proj := policyProjection(cur)
	proj.Sites[0].PagePolicies = append(proj.Sites[0].PagePolicies, PagePolicy{Path: "/stale-active", Match: "exact", Mode: "On", Source: "manual"})
	base := reviewHashConfig(t, cur)
	if w := haTwoReq(t, h, "POST", "/api/policy-review", tok, map[string]any{"base_sha256": base, "policy": proj}); w.Code == 200 {
		t.Fatalf("former primary accepted a new proposal: %s", w.Body)
	}
	if haTwoHasPage(pri, "/stale-active") || haTwoHasPage(sec, "/stale-active") {
		t.Fatal("stale active node published")
	}
}

func reviewHashConfig(t *testing.T, c Config) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return reviewHash(b)
}

// A newer claim on the other node makes the current active node step down as
// soon as it talks to its peer, and a stale epoch is refused outright.
func TestHAEpochFencing(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	// Both claim: the primary first (epoch 1), then the secondary, which has
	// learned epoch 1 from a heartbeat and therefore claims epoch 2.
	if e, err := haClaimActive(pri.cfgPath); err != nil || e != 1 {
		t.Fatalf("primary claim: %d %v", e, err)
	}
	if _, err := pri.a.srv.haReconcileRole(0); err != nil {
		t.Fatal(err)
	}
	if _, err := sec.a.srv.haReconcileRole(1); err != nil { // heartbeat from the primary
		t.Fatal(err)
	}
	if e, err := haClaimActive(sec.cfgPath); err != nil || e != 2 {
		t.Fatalf("secondary claim: %d %v", e, err)
	}
	if _, err := sec.a.srv.haReconcileRole(0); err != nil {
		t.Fatal(err)
	}
	if haRole(sec) != "primary" {
		t.Fatalf("newer claim not primary: %s", haRole(sec))
	}
	// The former primary still believes it is active until it hears epoch 2.
	if haRole(pri) != "primary" {
		t.Fatalf("former primary changed early: %s", haRole(pri))
	}
	c := pri.a.srv.rt.Load().cfg.HA
	if _, err := haPeerRequest(t.Context(), haPeerClient(c), c, "GET", "/api/ha/peer-status?transaction_id="+strings.Repeat("0", 32), nil, pri.a.srv); err == nil {
		// Any answer is fine; what matters is the epoch on the response.
		_ = err
	}
	if haRole(pri) != "secondary" {
		t.Fatalf("former primary did not step down after hearing epoch 2: %s", haRole(pri))
	}

	// A stale epoch below the highest the node has seen is refused (409).
	srv := httptest.NewUnstartedServer(sec.a.handler())
	srv.StartTLS()
	defer srv.Close()
	call := func(epoch uint64) int {
		req, _ := http.NewRequest("GET", srv.URL+"/api/ha/peer-status", nil)
		req.Header.Set("Authorization", "Bearer "+sec.a.haPeerToken)
		req.Header.Set("X-WAF-HA-Sync", "v2")
		req.Header.Set(haEpochHeader, strconv.FormatUint(epoch, 10))
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := resp.Header.Get(haEpochHeader); got != "2" {
			t.Fatalf("response epoch %q, want 2", got)
		}
		return resp.StatusCode
	}
	if code := call(1); code == http.StatusConflict {
		t.Fatalf("epoch equal to the highest seen refused")
	}
	if code := call(0); code == http.StatusConflict {
		t.Fatal("legacy request without an epoch refused")
	}
	if _, err := sec.a.srv.haReconcileRole(3); err != nil { // peer claims epoch 3
		t.Fatal(err)
	}
	if code := call(2); code != http.StatusConflict {
		t.Fatalf("stale epoch 2 after seeing 3: %d, want 409", code)
	}
	if haRole(sec) != "secondary" {
		t.Fatalf("node with epoch 2 did not step down after seeing 3: %s", haRole(sec))
	}
}

func TestHAClaimRules(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri := pair.primary
	// Next epoch is one more than anything seen, including the peer's.
	if _, err := pri.a.srv.haReconcileRole(7); err != nil {
		t.Fatal(err)
	}
	if e, err := haClaimActive(pri.cfgPath); err != nil || e != 8 {
		t.Fatalf("claim after seeing peer epoch 7: %d %v, want 8", e, err)
	}
	// Without typed peer transactions there is nothing to claim.
	c, _ := loadConfig(pri.cfgPath)
	c.HA.PeerTransactions = false
	other := t.TempDir() + "/config.json"
	if err := saveConfig(other, c); err != nil {
		t.Fatal(err)
	}
	if _, err := haClaimActive(other); err == nil {
		t.Fatal("claim accepted without typed peer transactions")
	}
}

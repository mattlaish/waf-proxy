package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func haRuntimeFixture(t *testing.T) *runtimeState {
	t.Helper()
	c := defaultConfig()
	c.HA = HAConfig{Enabled: true, SyncConfig: true, PeerTransactions: true, Role: "secondary",
		PeerURL: "https://peer.example:9443", PeerToken: strings.Repeat("a", 32),
		NodeID: strings.Repeat("1", 32), PeerNodeID: strings.Repeat("2", 32), PeerCertSHA256: strings.Repeat("3", 64)}
	if !haPeerLaneConfig(c.HA) {
		t.Fatal("fixture is not a typed peer lane")
	}
	// Real rules file captured the way a runtime build does, so reviewed
	// changes can re-pin every site's loaded rule bytes.
	rules := filepath.Join(t.TempDir(), "local.rules")
	if err := os.WriteFile(rules, []byte("SecRule REQUEST_URI \"@contains drill\" \"id:123,phase:1,deny,log\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.Policies[0].RulesPath = rules
	rt := &runtimeState{cfg: c}
	testCaptureRuleSnapshots(rt)
	if len(rt.ruleSnapshots) != len(c.Sites) {
		t.Fatal("rule snapshots not captured")
	}
	return rt
}

func withTimeouts(c Config, read, idle, backend int) Config {
	next, _ := cloneConfig(c)
	next.ReadTimeoutSec, next.IdleTimeoutSec, next.BackendTimeoutSec = read, idle, backend
	return next
}

func runtimeMessage(rt *runtimeState, target Config) haPeerMessage {
	ctx := haPeerContext(rt, haPeerRuntimeVersion)
	pages := haPeerPagesFor(target, haPeerRuntimeVersion)
	actor := "local:acct_" + strings.Repeat("5", 32)
	digest := strings.Repeat("6", 64)
	p := haPeerProof{Version: haPeerRuntimeVersion, ID: strings.Repeat("7", 32), Source: rt.cfg.HA.PeerNodeID, Target: rt.cfg.HA.NodeID,
		Author: actor, Reviewer: actor, Method: "password", Authorization: "single_actor",
		ProposalSHA: digest, IntentSHA: digest, ContextSHA: ctx, BaseDigest: haPeerCurrent(rt, haPeerRuntimeVersion),
		TargetDigest: haPeerDigest(ctx, pages), PayloadSHA: haPeerHash(pages)}
	return haPeerMessage{Proof: p, OriginOutcomeSHA: digest, Pages: pages}
}

func TestR33HAPeerRuntimeLaneSelection(t *testing.T) {
	base := haRuntimeFixture(t).cfg
	next := withTimeouts(base, base.ReadTimeoutSec+5, base.IdleTimeoutSec+5, base.BackendTimeoutSec+5)
	if got := haPeerPolicyVersion(base, next); got != haPeerRuntimeVersion {
		t.Fatalf("runtime-only change selected lane %d, want %d", got, haPeerRuntimeVersion)
	}
	disc, _ := cloneConfig(base)
	disc.PassiveDiscoveryEnabled = !base.PassiveDiscoveryEnabled
	if haPeerPolicyVersion(base, disc) != haPeerRuntimeVersion {
		t.Fatal("passive discovery change not carried by the runtime lane")
	}
	// Durable ingress is node-local storage behaviour: never this lane.
	durable, _ := cloneConfig(base)
	durable.DurableSecurityHistoryIngress = !base.DurableSecurityHistoryIngress
	if haPeerRuntimeOnly(base, durable) {
		t.Fatal("durable ingress replicated")
	}
	mixed, _ := cloneConfig(next)
	mixed.EngineMode = map[bool]string{true: "On", false: "DetectionOnly"}[base.EngineMode != "On"]
	if haPeerRuntimeOnly(base, mixed) {
		t.Fatal("runtime lane admitted an engine mode change")
	}
	invalid := withTimeouts(base, -1, base.IdleTimeoutSec, base.BackendTimeoutSec)
	if haPeerRuntimeOnly(base, invalid) {
		t.Fatal("invalid timeout admitted")
	}
	if haPeerRuntimeOnly(base, base) {
		t.Fatal("empty change admitted")
	}
}

func TestR33HAPeerRuntimeReceiverAppliesExactChange(t *testing.T) {
	rt := haRuntimeFixture(t)
	target := withTimeouts(rt.cfg, rt.cfg.ReadTimeoutSec+10, rt.cfg.IdleTimeoutSec+10, rt.cfg.BackendTimeoutSec+10)
	target.PassiveDiscoveryEnabled = !rt.cfg.PassiveDiscoveryEnabled
	if err := target.validate(); err != nil {
		t.Fatalf("fixture target invalid: %v", err)
	}
	m := runtimeMessage(rt, target)
	if !m.valid() {
		t.Fatal("valid lane-7 message refused")
	}
	got, err := haPeerCandidate(rt, m)
	if err != nil {
		t.Fatalf("receiver refused exact runtime change: %v", err)
	}
	if got.ReadTimeoutSec != target.ReadTimeoutSec || got.IdleTimeoutSec != target.IdleTimeoutSec || got.BackendTimeoutSec != target.BackendTimeoutSec || got.PassiveDiscoveryEnabled != target.PassiveDiscoveryEnabled {
		t.Fatalf("runtime not applied: %+v", haPeerRuntimeOf(got))
	}
	if got.HA != rt.cfg.HA || got.Sites[0].Listen != rt.cfg.Sites[0].Listen || got.DurableSecurityHistoryIngress != rt.cfg.DurableSecurityHistoryIngress {
		t.Fatal("receiver-local state overwritten")
	}
	// A receiver that drifted (different current timeouts) refuses: no blind overwrite.
	drift := haRuntimeFixture(t)
	drift.cfg.BackendTimeoutSec++
	if _, err := haPeerCandidate(drift, m); err == nil {
		t.Fatal("diverged receiver applied runtime change")
	}
	// Runtime values only on the first row; nowhere in other lanes.
	bad := m
	bad.Pages = append([]haPeerPage(nil), m.Pages...)
	if len(bad.Pages) > 1 {
		bad.Pages[1].Runtime = bad.Pages[0].Runtime
	} else {
		mode := "On"
		bad.Pages[0].SiteMode = &mode
	}
	bad.Proof.PayloadSHA = haPeerHash(bad.Pages)
	bad.Proof.TargetDigest = haPeerDigest(bad.Proof.ContextSHA, bad.Pages)
	if bad.valid() {
		t.Fatal("malformed lane-7 payload accepted")
	}
	v1 := haPeerPagesFor(target, 1)
	v1[0].Runtime = haPeerRuntimeOf(target)
	p1 := m.Proof
	p1.Version = 1
	p1.PayloadSHA = haPeerHash(v1)
	if haPeerValidPages(p1, v1) {
		t.Fatal("lane-1 page carrying runtime settings accepted")
	}
}

func TestR33HARuntimeReviewAllowsOnlySharedSettings(t *testing.T) {
	current := haRuntimeFixture(t).cfg
	ok := policyProjection(current)
	rs := *ok.RuntimeSettings
	rs.ReadTimeoutSec += 5
	ok.RuntimeSettings = &rs
	var target Config
	target, _ = cloneConfig(current)
	if err := applyReviewedRuntimeSettings(current, &target, ok); err != nil {
		t.Fatalf("shared timeout change refused on HA: %v", err)
	}
	if target.ReadTimeoutSec != current.ReadTimeoutSec+5 {
		t.Fatal("timeout not applied")
	}
	bad := policyProjection(current)
	brs := *bad.RuntimeSettings
	brs.DurableNotificationIngress = !current.Notify.DurableIngress
	bad.RuntimeSettings = &brs
	if err := applyReviewedRuntimeSettings(current, &target, bad); err == nil {
		t.Fatal("durable ingress change admitted on HA")
	}
	legacy := current
	legacy.HA.PeerTransactions = false
	if err := applyReviewedRuntimeSettings(legacy, &target, ok); err == nil {
		t.Fatal("HA runtime change admitted without typed peer transactions")
	}
}

// The primary builds lane-7 pages from the reviewed proposal projection; the
// secondary rebuilds them from its candidate Config. They must be identical.
func TestR33HAPeerRuntimeSenderMatchesReceiverPages(t *testing.T) {
	rt := haRuntimeFixture(t)
	target := withTimeouts(rt.cfg, rt.cfg.ReadTimeoutSec+3, rt.cfg.IdleTimeoutSec+3, rt.cfg.BackendTimeoutSec+3)
	raw, err := json.Marshal(policyProjection(target))
	if err != nil {
		t.Fatal(err)
	}
	fromProposal, err := haPeerProjectionPagesFor(raw, haPeerRuntimeVersion)
	if err != nil {
		t.Fatal(err)
	}
	if haPeerHash(fromProposal) != haPeerHash(haPeerPagesFor(target, haPeerRuntimeVersion)) {
		t.Fatal("sender and receiver lane-7 pages differ")
	}
	noRuntime, _ := json.Marshal(reviewPolicySet{Sites: policyProjection(target).Sites})
	if _, err := haPeerProjectionPagesFor(noRuntime, haPeerRuntimeVersion); err == nil {
		t.Fatal("proposal without runtime settings accepted for lane 7")
	}
}

package main

import (
	"strings"
	"testing"
)

// Source definitions only; no product test was executed for this candidate.
func TestR33HAPeerNamedPolicyTuningLane(t *testing.T) {
	c := Config{HA: HAConfig{Enabled: true, SyncConfig: true, PeerTransactions: true, Role: "primary",
		PeerURL: "https://peer.example:9090", PeerToken: strings.Repeat("a", 32),
		NodeID: strings.Repeat("1", 32), PeerNodeID: strings.Repeat("2", 32), PeerCertSHA256: strings.Repeat("3", 64)},
		Sites:    []SiteConfig{{Name: "test-site", Listen: "127.0.0.1:8443", Policy: "test-policy"}},
		Policies: []PolicyConfig{{Name: "test-policy", RulesPath: "/etc/waf/rules.conf", ParanoiaLevel: 1}}}
	next, err := cloneConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	next.Policies[0].ParanoiaLevel = 2
	if haPeerPolicyVersion(c, next) != 3 {
		t.Fatal("named tuning not isolated in v3")
	}
	rows := haPeerPagesFor(next, 3)
	if len(rows) != 1 || rows[0].PolicyTuning == nil || (*rows[0].PolicyTuning)[0].ParanoiaLevel != 2 {
		t.Fatal("missing named tuning projection")
	}
	next.Policies[0].RulesPath = "/etc/waf/other.conf"
	if haPeerPolicyOnly(c, next) {
		t.Fatal("rule path change admitted")
	}
}
func TestR33HAPeerRejoinRetainedConflictFence(t *testing.T) {
	r := haPeerRecord{Terminal: &haPeerTerminal{State: "reconciled_predecessor"}}
	if !haPeerFenceHeld(r) {
		t.Fatal("unresolved predecessor released")
	}
	r.RejoinIntent = &haPeerRejoinIntent{}
	if !haPeerFenceHeld(r) || haPeerTransactionSlots(map[string]haPeerRecord{"old": r}) != 2 {
		t.Fatal("unsettled repair or capacity not preserved")
	}
	r.RejoinTerminal = &haPeerRejoinTerminal{State: "rejoin_applied"}
	// Reader validation is required before this derived predicate is called.
	if !haPeerDivergent(r) || haPeerFenceHeld(r) {
		t.Fatal("historical conflict erased or validated recovery not settled")
	}
}
func TestR33HAPeerRejoinRemoteProofBinding(t *testing.T) {
	p := haPeerProof{ID: strings.Repeat("1", 32), Version: 2, Source: strings.Repeat("2", 32),
		Target: strings.Repeat("3", 32), TargetDigest: strings.Repeat("4", 64)}
	r := haPeerRecord{Reservation: haPeerReservation{Direction: "receiver", Proof: p},
		Terminal: &haPeerTerminal{State: "reconciled_predecessor"}, TerminalSHA: strings.Repeat("5", 64),
		Attempt: &haPeerAttempt{OriginOutcomeSHA: strings.Repeat("6", 64)}}
	o := haPeerRejoinObservation{ID: p.ID, Version: p.Version, Role: "primary", Node: p.Source, Peer: p.Target,
		ProofSHA: haPeerHash(p), OutcomeSHA: r.Attempt.OriginOutcomeSHA, CurrentSHA: p.TargetDigest,
		ReservationSHA: strings.Repeat("7", 64), TerminalSHA: strings.Repeat("8", 64),
		State: "peer_predecessor", ConflictReceiptSHA: r.TerminalSHA}
	if !haPeerRejoinRemoteMatches(r, o, "secondary") {
		t.Fatal("exact conflict binding refused")
	}
	o.ConflictReceiptSHA = strings.Repeat("9", 64)
	if haPeerRejoinRemoteMatches(r, o, "secondary") {
		t.Fatal("wrong original receipt admitted")
	}
}

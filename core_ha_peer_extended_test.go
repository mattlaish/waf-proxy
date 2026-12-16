package main

import (
	"strings"
	"testing"
)

// Source-only contracts; not a substitute for native two-node qualification.
func TestR33HAPeerVersionedPermanentModeLane(t *testing.T) {
	c := Config{EngineMode: "DetectionOnly", HA: HAConfig{Enabled: true, SyncConfig: true, PeerTransactions: true,
		Role: "primary", PeerURL: "https://peer.example:9090", PeerToken: strings.Repeat("a", 32),
		NodeID: strings.Repeat("1", 32), PeerNodeID: strings.Repeat("2", 32), PeerCertSHA256: strings.Repeat("3", 64)},
		Sites: []SiteConfig{{Name: "test-site", Listen: "127.0.0.1:8443"}}}
	next, err := cloneConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	next.EngineMode = "On"
	if haPeerPolicyVersion(c, next) != 2 || haPeerPageOnly(c, next) {
		t.Fatal("typed mode lane not separated from v1")
	}
	pages := haPeerPagesFor(next, 2)
	if len(pages) != 1 || pages[0].GlobalMode == nil || *pages[0].GlobalMode != "On" || pages[0].SiteMode == nil || pages[0].Profiles == nil {
		t.Fatal("incomplete v2 payload")
	}
	next.Sites[0].Listen = "127.0.0.1:9443"
	if haPeerPolicyOnly(c, next) {
		t.Fatal("node-local binding change admitted")
	}
}

func TestR33HAPeerVersionOneRejectsNewFields(t *testing.T) {
	d := strings.Repeat("a", 64)
	mode := "On"
	rows := []haPeerPage{{Site: "test-site", SiteMode: &mode}}
	p := haPeerProof{Version: 1, ID: strings.Repeat("1", 32), Source: strings.Repeat("2", 32), Target: strings.Repeat("3", 32),
		Author: "local:acct_" + strings.Repeat("4", 32), Reviewer: "local:acct_" + strings.Repeat("4", 32), Method: "password", Authorization: "single_actor",
		ProposalSHA: d, IntentSHA: d, ContextSHA: d, BaseDigest: strings.Repeat("b", 64), TargetDigest: haPeerDigest(d, rows), PayloadSHA: haPeerHash(rows)}
	if haPeerValidPages(p, rows) {
		t.Fatal("v1 proof accepted v2 fields")
	}
	p.Version = 2
	if haPeerValidPages(p, rows) {
		t.Fatal("v2 proof accepted incomplete global fields")
	}
}

func TestR33HAPeerConflictDispositionNotSettled(t *testing.T) {
	for _, state := range []string{"reconciled_predecessor", "peer_predecessor"} {
		if !haPeerDivergent(haPeerRecord{Terminal: &haPeerTerminal{State: state}}) {
			t.Fatal("divergent receipt treated as settled")
		}
	}
	if haPeerDivergent(haPeerRecord{Terminal: &haPeerTerminal{State: "confirmed"}}) {
		t.Fatal("successful retained receipt treated as conflict")
	}
}

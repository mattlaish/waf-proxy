package main

import (
	"strings"
	"testing"
)

// Source-only contract definitions. Real HTTPS, native crash and custody
// qualification remain separate and are not implied by these helper cases.
func TestR33HAPeerTypedPageLane(t *testing.T) {
	c := Config{HA: HAConfig{Enabled: true, SyncConfig: true, PeerTransactions: true,
		Role: "primary", PeerURL: "https://peer.example:9090", PeerToken: strings.Repeat("a", 32),
		NodeID: strings.Repeat("1", 32), PeerNodeID: strings.Repeat("2", 32), PeerCertSHA256: strings.Repeat("3", 64)},
		Sites: []SiteConfig{{Name: "test-site", Listen: "127.0.0.1:8443", ManageInterface: "eth0"}}}
	if !haPeerLaneConfig(c.HA) {
		t.Fatal("typed peer lane not admitted")
	}
	next, e := cloneConfig(c)
	if e != nil {
		t.Fatal(e)
	}
	next.Sites[0].PagePolicies = []PagePolicy{{Path: "/example", Match: "exact", Action: "deny"}}
	if !haPeerPageOnly(c, next) {
		t.Fatal("existing site page change must be admitted")
	}
	next.Sites[0].Listen = "127.0.0.1:9443"
	if haPeerPageOnly(c, next) {
		t.Fatal("node-local binding changed")
	}
	c.HA.RequireExternalAdmission = true
	if haPeerLaneConfig(c.HA) {
		t.Fatal("external admission/sync boundary weakened")
	}
}
func TestR33HAPeerExactProofAndReceipt(t *testing.T) {
	digest := strings.Repeat("a", 64)
	pages := []haPeerPage{{Site: "test-site", Pages: nil}}
	proof := haPeerProof{Version: 1, ID: strings.Repeat("1", 32), Source: strings.Repeat("2", 32),
		Target: strings.Repeat("3", 32), Author: "local:acct_" + strings.Repeat("4", 32),
		Reviewer: "local:acct_" + strings.Repeat("4", 32), Method: "password", Authorization: "single_actor",
		ProposalSHA: digest, IntentSHA: digest, ContextSHA: digest, BaseDigest: strings.Repeat("b", 64),
		TargetDigest: haPeerDigest(digest, pages), PayloadSHA: haPeerHash(pages)}
	m := haPeerMessage{Proof: proof, OriginOutcomeSHA: digest, Pages: pages}
	if !m.valid() {
		t.Fatal("valid exact peer proof refused")
	}
	ack := haPeerAck{ID: proof.ID, ProofSHA: haPeerHash(proof), OutcomeSHA: digest, TargetDigest: proof.TargetDigest}
	if !haPeerAckMatches(m, ack) {
		t.Fatal("exact receipt not matched")
	}
	ack.OutcomeSHA = strings.Repeat("c", 64)
	if haPeerAckMatches(m, ack) {
		t.Fatal("wrong origin terminal accepted")
	}
	m.Pages = []haPeerPage{{Site: "other-site", Pages: nil}}
	if m.valid() {
		t.Fatal("changed payload accepted")
	}
}

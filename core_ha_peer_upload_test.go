package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// HA upload scanning, simple model: each node keeps its own scanner boundary
// (UploadScanning, node-local); only per-site uploadSitePolicy replicates.
func haUploadFixture(t *testing.T) *runtimeState {
	t.Helper()
	rt := haRuntimeFixture(t)
	c := rt.cfg
	site := c.Sites[0].Name
	c.UploadScanning = &uploadScanningConfig{Site: site, Socket: "/run/clamav/clamd.ctl", UID: 997, ReviewManaged: true,
		ApprovedLocalContract: true, MaxBytes: 1024, TimeoutSeconds: 10, MaxSignatureAgeHours: 48, Quarantine: true, QuarantineTTLSeconds: 600}
	c.Sites[0].UploadPolicy = &uploadSitePolicy{Mode: "OFF", MaxBytes: 512, TimeoutSeconds: 10}
	if err := c.validate(); err != nil {
		t.Fatalf("upload fixture invalid: %v", err)
	}
	rt.cfg = c
	return rt
}

func withUploadPolicy(c Config, p *uploadSitePolicy) Config {
	next, _ := cloneConfig(c)
	next.Sites[0].UploadPolicy = p
	return next
}

func uploadMessage(rt *runtimeState, target Config) haPeerMessage {
	ctx := haPeerContext(rt, haPeerUploadVersion)
	pages := haPeerPagesFor(target, haPeerUploadVersion)
	actor := "local:acct_" + strings.Repeat("5", 32)
	digest := strings.Repeat("6", 64)
	p := haPeerProof{Version: haPeerUploadVersion, ID: strings.Repeat("7", 32), Source: rt.cfg.HA.PeerNodeID, Target: rt.cfg.HA.NodeID,
		Author: actor, Reviewer: actor, Method: "password", Authorization: "single_actor",
		ProposalSHA: digest, IntentSHA: digest, ContextSHA: ctx, BaseDigest: haPeerCurrent(rt, haPeerUploadVersion),
		TargetDigest: haPeerDigest(ctx, pages), PayloadSHA: haPeerHash(pages)}
	return haPeerMessage{Proof: p, OriginOutcomeSHA: digest, Pages: pages}
}

func TestR33HAUploadScanningAllowedOnlyWithTypedPeerTransactions(t *testing.T) {
	c := haUploadFixture(t).cfg
	if err := validateUploadScanning(c); err != nil {
		t.Fatalf("HA typed-peer node refused local upload scanning: %v", err)
	}
	legacy, _ := cloneConfig(c)
	legacy.HA.PeerTransactions = false
	if validateUploadScanning(legacy) == nil {
		t.Fatal("upload scanning admitted on HA without typed peer transactions")
	}
}

func TestR33HAPeerUploadLaneSelection(t *testing.T) {
	base := haUploadFixture(t).cfg
	enforce := withUploadPolicy(base, &uploadSitePolicy{Mode: "ENFORCE", MaxBytes: 512, TimeoutSeconds: 10})
	if got := haPeerPolicyVersion(base, enforce); got != haPeerUploadVersion {
		t.Fatalf("upload-only change selected lane %d, want %d", got, haPeerUploadVersion)
	}
	mixed, _ := cloneConfig(enforce)
	mixed.ReadTimeoutSec++
	if haPeerUploadOnly(base, mixed) {
		t.Fatal("upload lane admitted a mixed change")
	}
	// The local scanner boundary never replicates.
	scanner, _ := cloneConfig(base)
	b := *scanner.UploadScanning
	b.MaxBytes = 2048
	scanner.UploadScanning = &b
	if haPeerUploadOnly(base, scanner) || haPeerPolicyVersion(base, scanner) != 0 {
		t.Fatal("node-local scanner boundary carried by a peer lane")
	}
	if haPeerUploadOnly(base, base) {
		t.Fatal("empty change admitted")
	}
}

func TestR33HAPeerUploadReceiverAppliesExactChange(t *testing.T) {
	rt := haUploadFixture(t)
	target := withUploadPolicy(rt.cfg, &uploadSitePolicy{Mode: "ENFORCE", MaxBytes: 256, TimeoutSeconds: 5, Quarantine: true, QuarantineTTLSeconds: 300})
	m := uploadMessage(rt, target)
	if !m.valid() {
		t.Fatal("valid lane-8 message refused")
	}
	got, err := haPeerCandidate(rt, m)
	if err != nil {
		t.Fatalf("receiver refused exact upload policy change: %v", err)
	}
	if p := got.Sites[0].UploadPolicy; p == nil || *p != *target.Sites[0].UploadPolicy {
		t.Fatalf("upload policy not applied: %+v", p)
	}
	if !reflect.DeepEqual(got.UploadScanning, rt.cfg.UploadScanning) || got.HA != rt.cfg.HA {
		t.Fatal("receiver-local state overwritten")
	}

	// Drifted receiver (different current policy) refuses: no blind overwrite.
	drift := haUploadFixture(t)
	drift.cfg.Sites[0].UploadPolicy = &uploadSitePolicy{Mode: "OFF", MaxBytes: 500, TimeoutSeconds: 10}
	if _, err := haPeerCandidate(drift, m); err == nil {
		t.Fatal("diverged receiver applied upload policy change")
	}

	// A receiver whose own scanner boundary cannot hold the policy refuses it.
	small := haUploadFixture(t)
	sb := *small.cfg.UploadScanning
	sb.MaxBytes = 128
	small.cfg.UploadScanning = &sb
	small.cfg.Sites[0].UploadPolicy = &uploadSitePolicy{Mode: "OFF", MaxBytes: 128, TimeoutSeconds: 10}
	big := withUploadPolicy(small.cfg, &uploadSitePolicy{Mode: "ENFORCE", MaxBytes: 1024, TimeoutSeconds: 10})
	if _, err := haPeerCandidate(small, uploadMessage(small, big)); err == nil {
		t.Fatal("receiver applied a policy beyond its local scanner boundary")
	}

	// Removing an explicit policy is an implicit reset: refused on the peer too.
	reset := withUploadPolicy(rt.cfg, nil)
	if _, err := haPeerCandidate(rt, uploadMessage(rt, reset)); err == nil {
		t.Fatal("receiver applied implicit upload policy reset")
	}
}

func TestR33HAPeerUploadRowsStayInTheirLane(t *testing.T) {
	rt := haUploadFixture(t)
	target := withUploadPolicy(rt.cfg, &uploadSitePolicy{Mode: "ENFORCE", MaxBytes: 512, TimeoutSeconds: 10})
	m := uploadMessage(rt, target)
	bad := m
	bad.Pages = append([]haPeerPage(nil), m.Pages...)
	bad.Pages[0].Upload = nil
	bad.Proof.PayloadSHA = haPeerHash(bad.Pages)
	bad.Proof.TargetDigest = haPeerDigest(bad.Proof.ContextSHA, bad.Pages)
	if bad.valid() {
		t.Fatal("lane-8 row without upload policy accepted")
	}
	v1 := haPeerPagesFor(target, 1)
	v1[0].Upload = haPeerUploadOfSite(target.Sites[0])
	p1 := m.Proof
	p1.Version = 1
	p1.PayloadSHA = haPeerHash(v1)
	if haPeerValidPages(p1, v1) {
		t.Fatal("lane-1 page carrying upload policy accepted")
	}
}

func TestR33HAPeerUploadSenderMatchesReceiverPages(t *testing.T) {
	rt := haUploadFixture(t)
	target := withUploadPolicy(rt.cfg, &uploadSitePolicy{Mode: "ENFORCE", MaxBytes: 512, TimeoutSeconds: 10})
	raw, err := json.Marshal(policyProjection(target))
	if err != nil {
		t.Fatal(err)
	}
	fromProposal, err := haPeerProjectionPagesFor(raw, haPeerUploadVersion)
	if err != nil {
		t.Fatal(err)
	}
	if haPeerHash(fromProposal) != haPeerHash(haPeerPagesFor(target, haPeerUploadVersion)) {
		t.Fatal("sender and receiver lane-8 pages differ")
	}
}

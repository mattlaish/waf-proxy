package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestE102ApplicabilityExpiryAndException(t *testing.T) {
	now := time.Unix(1000, 0)
	ip := netip.MustParseAddr("192.0.2.10")
	p := netip.MustParsePrefix("192.0.2.0/24")
	idx := &threatIndex{until: 1100, observed: now, ip: map[netip.Addr]threatRule{ip: {until: 1005}}, cidr: map[netip.Prefix]threatRule{p: {until: 1100, withdrawn: true}}, asn: map[string]threatRule{"AS64496": {until: 1100}}, mapping: map[netip.Prefix]string{p: "AS64496"}, mappingUntil: 1006, exceptions: map[netip.Prefix]int64{p: 1002}}
	if d := idx.decide(now, ip, true); d.Status != "EXCEPTION" {
		t.Fatalf("exception precedence: %+v", d)
	}
	if d := idx.decide(now.Add(3*time.Second), ip, true); !d.IP || d.CIDR || !d.ASN {
		t.Fatalf("withdrawal and matching: %+v", d)
	}
	if d := idx.decide(now.Add(7*time.Second), ip, true); d.Status != "NO_MATCH_OBSERVED" || !d.ASNMissing {
		t.Fatalf("entry/mapping expiry: %+v", d)
	}
	if d := idx.decide(now, ip, false); d.Status != "SOURCE_NOT_APPLICABLE" {
		t.Fatal(d)
	}
	if d := idx.decide(now.Add(threatPolicyFreshness), ip, true); d.Status != "UNAVAILABLE" {
		t.Fatal(d)
	}
}
func TestE102PolicyContractAndRequestIsolation(t *testing.T) {
	pin := strings.Repeat("a", 64)
	p := &threatPolicyConfig{Mode: "DETECT", Directory: "/private/feed", IdentitySHA: pin, ApprovalSHA: pin, PayloadSHA: pin, AuthorizedUse: "LOCAL_TRAFFIC_DETECT", LicenseRef: "synthetic-only", ReviewRef: "synthetic-only", Until: 1000}
	if err := validateThreatPolicy(p); err != nil {
		t.Fatal(err)
	}
	p.Mode = "ENFORCE"
	if validateThreatPolicy(p) == nil {
		t.Fatal("enforcement admitted")
	}
	p.Mode = "DETECT"
	p.AuthorizedUse = "LOCAL_STAGING_AND_REVIEW"
	if validateThreatPolicy(p) == nil {
		t.Fatal("staging promoted")
	}
	r := httptest.NewRequest(http.MethodGet, "http://example.org/", nil)
	d := ClientIdentityDecision{RemoteAddr: "192.0.2.1", ResolvedClientIP: "192.0.2.1", Source: "REMOTE_ADDR", Decision: "ACCEPTED"}
	r = r.WithContext(context.WithValue(r.Context(), clientIdentityContextKey{}, d))
	if _, ok := threatRequestSource(r); !ok {
		t.Fatal("direct peer refused")
	}
	d.TrustedProxy = true
	r = r.WithContext(context.WithValue(r.Context(), clientIdentityContextKey{}, d))
	if _, ok := threatRequestSource(r); ok {
		t.Fatal("proxy admitted")
	}
	o := &threatPolicyObserver{policy: p, counts: map[string]uint64{}}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) })
	w := httptest.NewRecorder()
	o.wrap(next).ServeHTTP(w, r)
	if w.Code != 201 || o.counts["UNAVAILABLE"] != 1 {
		t.Fatal("observation changed flow")
	}
	r.Header.Set("Sec-GPC", "1")
	o.wrap(next).ServeHTTP(httptest.NewRecorder(), r)
	if o.counts["UNAVAILABLE"] != 1 {
		t.Fatal("privacy ignored")
	}
}
func TestE102ClockAndLongestPrefix(t *testing.T) {
	now := time.Unix(2000, 0)
	ip := netip.MustParseAddr("2001:db8::1")
	idx := &threatIndex{until: 2100, observed: now, asn: map[string]threatRule{"AS64496": {until: 2100}}, mapping: map[netip.Prefix]string{netip.MustParsePrefix("2001:db8::/32"): "AS64497", netip.MustParsePrefix("2001:db8::/48"): "AS64496"}, mappingUntil: 2100}
	if d := idx.decide(now, ip, true); !d.ASN {
		t.Fatal("longest prefix failed")
	}
	o := &threatPolicyObserver{index: idx}
	if !o.checkClockLocked(now) || o.checkClockLocked(now.Add(-time.Second)) || o.index != nil || o.checkClockLocked(now.Add(time.Second)) {
		t.Fatal("clock rollback not retired")
	}
}

func TestE102ExactVersionAndWithdrawal(t *testing.T) {
	oldRaw := []byte("192.0.2.1\n")
	old, oldApproval := e101ApprovalForTest(t, oldRaw, "ip-lines-v1", 86400)
	newRaw := []byte("192.0.2.2\n")
	next, nextApproval := e101ApprovalForTest(t, newRaw, "ip-lines-v1", 87300)
	s := feedStore{Schema: 1, Identity: old.identity(), LastClock: 87300, LastResult: "UPDATED", HighestIssued: next.IssuedAt, Current: &feedSnapshot{Approval: nextApproval, ApprovalSHA: reviewHash(nextApproval), Payload: newRaw, AcquiredAt: 87300, Acquisition: "local_import"}, Previous: &feedSnapshot{Approval: oldApproval, ApprovalSHA: reviewHash(oldApproval), Payload: oldRaw, AcquiredAt: 86400, Acquisition: "local_import"}}
	now := time.Unix(87301, 0)
	p := &threatPolicyConfig{Mode: "DETECT", Directory: "/private/feed", IdentitySHA: s.Identity, ApprovalSHA: reviewHash(oldApproval), PayloadSHA: old.PayloadSHA, AuthorizedUse: "LOCAL_TRAFFIC_DETECT", LicenseRef: "synthetic only", ReviewRef: "synthetic only", Until: old.ExpiresAt}
	if idx, status := threatCompile(p, s, now, false); idx != nil || status != "VERSION_REVIEW_REQUIRED" {
		t.Fatal("old snapshot used at runtime")
	}
	if idx, _ := threatCompile(p, s, now, true); idx == nil || !idx.decide(now, netip.MustParseAddr("192.0.2.1"), true).IP {
		t.Fatal("eligible baseline unavailable")
	}
	p.ApprovalSHA = reviewHash(nextApproval)
	p.PayloadSHA = next.PayloadSHA
	p.Until = next.ExpiresAt
	p.Entries = []threatPolicyEntry{{Kind: "ip", Value: "192.0.2.2", Until: p.Until, Withdrawn: true, Reason: "synthetic withdrawal"}}
	if idx, _ := threatCompile(p, s, now, false); idx == nil || idx.decide(now, netip.MustParseAddr("192.0.2.2"), true).IP {
		t.Fatal("entry withdrawal failed")
	}
	if err := s.withdraw(now.Unix()); err != nil {
		t.Fatal(err)
	}
	if idx, status := threatCompile(p, s, now, false); idx != nil || status != "WITHDRAWN" {
		t.Fatal("withdrawn source retained")
	}
}

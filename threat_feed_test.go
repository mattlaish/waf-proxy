package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

// Deferred with E10.1: these are authored cases, not executed evidence.
func e101ApprovalForTest(t *testing.T, raw []byte, format string, issued int64) (feedApproval, []byte) {
	t.Helper()
	a := feedApproval{Schema: 1, FeedID: "fixture", Provider: "fixture only", SourceURL: "https://example.org/feed", Format: format, LicenseRef: "synthetic-license-reference", AuthorizedUse: "LOCAL_STAGING_AND_REVIEW", ReviewRef: "synthetic-review", PayloadSHA: reviewHash(raw), IssuedAt: issued, ExpiresAt: issued + 3600, LicenseUntil: issued + 7200}
	b, e := json.Marshal(a)
	if e != nil {
		t.Fatal(e)
	}
	return a, b
}
func TestE101TypedFeedApprovalAndBounds(t *testing.T) {
	raw := []byte(`{"schema":1,"indicators":[{"kind":"ip","value":"2001:db8::1"},{"kind":"cidr","value":"192.0.2.0/24"},{"kind":"asn","value":"AS64496"}]}`)
	a, b := e101ApprovalForTest(t, raw, "ioc-json-v1", 1000)
	if _, err := feedParseApproval(b, reviewHash(b)); err != nil {
		t.Fatal(err)
	}
	if _, err := feedParseApproval(b, strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong approval pin accepted")
	}
	v, e := feedParse(a, raw)
	if e != nil || len(v) != 3 || v[0].Kind != "asn" {
		t.Fatalf("typed feed: %v %v", v, e)
	}
	for _, bad := range []string{`{"schema":1,"schema":1,"indicators":[]}`, `{"schema":1,"indicators":[{"kind":"url","value":"https://example.org"}]}`, `{"schema":1,"indicators":[{"kind":"ip","value":"192.0.2.1"},{"kind":"ip","value":"::ffff:192.0.2.1"}]}`, `{"schema":1,"indicators":[{"kind":"cidr","value":"192.0.2.1/24"}]}`, `{"schema":1,"indicators":[]}`} {
		v := []byte(bad)
		a.PayloadSHA = reviewHash(v)
		if _, e := feedParse(a, v); e == nil {
			t.Fatal("bad data accepted")
		}
	}
	raw = []byte("192.0.2.1\n2001:db8::/32\r\n")
	a, _ = e101ApprovalForTest(t, raw, "ip-lines-v1", 1000)
	if v, e := feedParse(a, raw); e != nil || len(v) != 2 {
		t.Fatal("line adapter refused")
	}
	raw = []byte(strings.Repeat("x", 500))
	a.PayloadSHA = reviewHash(raw)
	if _, e := feedParse(a, raw); e == nil {
		t.Fatal("long line accepted")
	}
}
func TestE101DNSAndURLBoundary(t *testing.T) {
	for _, raw := range []string{"http://example.org/feed", "https://user@example.org/feed", "https://example.org:443/feed", "https://example.org/feed?token=x", "https://127.0.0.1/feed", "https://example.org/feed#x", "https://example.org./feed"} {
		if feedURL(raw) {
			t.Fatal("forbidden URL accepted")
		}
	}
	if !feedURL("https://example.org/feed") {
		t.Fatal("valid URL rejected")
	}
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::ffff:127.0.0.1", "fc00::1", "64:ff9b::1", "2002::1", "3fff::1"} {
		if feedCheckDNS([]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(raw)}) == nil {
			t.Fatal("mixed forbidden DNS accepted")
		}
	}
	if feedCheckDNS([]netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("2606:4700::1111")}) != nil {
		t.Fatal("public answers refused")
	}
}
func TestE101BudgetExpiryAndRetainedVersions(t *testing.T) {
	raw := []byte("192.0.2.1\n")
	a, b := e101ApprovalForTest(t, raw, "ip-lines-v1", 86400)
	s := feedStore{Schema: 1, Identity: a.identity(), LastClock: 86400, LastResult: "INITIALIZED"}
	if s.reserve(86400) != nil || s.reserve(86401) == nil {
		t.Fatal("reservation interval")
	}
	s.Current = &feedSnapshot{Approval: b, ApprovalSHA: reviewHash(b), Payload: raw, AcquiredAt: 86400, Acquisition: "local_import"}
	s.HighestIssued = a.IssuedAt
	s.LastResult = "UPDATED"
	if feedValidateStore(s) != nil {
		t.Fatal("valid state refused")
	}
	if _, v, status := feedEffective(s, 86401); status != "AVAILABLE_DATA_ONLY" || len(v) != 1 {
		t.Fatal("live data missing")
	}
	if _, v, status := feedEffective(s, a.ExpiresAt); status != "EXPIRED" || len(v) != 0 {
		t.Fatal("expired data exported")
	}
	if _, v, status := feedEffective(s, 86399); status != "CLOCK_ROLLBACK" || len(v) != 0 {
		t.Fatal("clock rollback accepted")
	}
	s.Withdrawn = true
	if _, v, status := feedEffective(s, 86401); status != "WITHDRAWN" || len(v) != 0 {
		t.Fatal("withdrawn data exported")
	}
	s.Withdrawn = false
	s.Current.Payload = []byte("192.0.2.2\n")
	if feedValidateStore(s) == nil {
		t.Fatal("corrupt payload accepted")
	}
	s = feedStore{Schema: 1, Identity: a.identity(), LastClock: 86400, LastResult: "INITIALIZED"}
	for i := 0; i < feedDailyAttempts; i++ {
		if e := s.reserve(86400 + int64(i*feedMinInterval)); e != nil {
			t.Fatal(e)
		}
	}
	if s.reserve(86400+int64(feedDailyAttempts*feedMinInterval)) == nil {
		t.Fatal("daily budget bypassed")
	}
}

func TestE101ExactRollbackAndDiskState(t *testing.T) {
	oldRaw := []byte("192.0.2.1\n")
	old, oldApproval := e101ApprovalForTest(t, oldRaw, "ip-lines-v1", 86400)
	newRaw := []byte("192.0.2.2\n")
	next, nextApproval := e101ApprovalForTest(t, newRaw, "ip-lines-v1", 87300)
	s := feedStore{Schema: 1, Identity: old.identity(), LastClock: 87300, LastResult: "UPDATED", HighestIssued: next.IssuedAt, LastAttempt: 87300, Attempts: 2, AttemptDay: 1,
		Current:  &feedSnapshot{Approval: nextApproval, ApprovalSHA: reviewHash(nextApproval), Payload: newRaw, AcquiredAt: 87300, Acquisition: "https"},
		Previous: &feedSnapshot{Approval: oldApproval, ApprovalSHA: reviewHash(oldApproval), Payload: oldRaw, AcquiredAt: 86400, Acquisition: "local_import"}}
	dir := t.TempDir()
	if e := feedWrite(dir, s); e != nil {
		t.Fatal(e)
	}
	loaded, pin, e := feedReadStore(dir)
	if e != nil || !feedDigestPattern.MatchString(pin) {
		t.Fatal("exact store read", e)
	}
	if loaded.rollback(87301, strings.Repeat("0", 64)) == nil {
		t.Fatal("unapproved rollback")
	}
	if loaded.rollback(old.ExpiresAt, old.PayloadSHA) == nil {
		t.Fatal("expired rollback")
	}
	if loaded.rollback(87301, old.PayloadSHA) != nil || loaded.HighestIssued != next.IssuedAt || loaded.Previous != nil || loaded.Attempts != 2 {
		t.Fatal("rollback changed authority or budget")
	}
	if a, v, status := feedEffective(loaded, 87301); status != "AVAILABLE_DATA_ONLY" || a.ExpiresAt != old.ExpiresAt || len(v) != 1 || v[0].Value != "192.0.2.1" {
		t.Fatal("rollback not exact")
	}
	if e := feedWrite(dir, loaded); e != nil {
		t.Fatal(e)
	}
	restored, newPin, e := feedReadStore(dir)
	if e != nil || newPin == pin || restored.Current == nil {
		t.Fatal("rollback persistence", e)
	}
	if restored.withdraw(87302) != nil {
		t.Fatal("withdraw failed")
	}
	if _, v, status := feedEffective(restored, 87302); status != "WITHDRAWN" || len(v) != 0 {
		t.Fatal("withdraw still effective")
	}
}

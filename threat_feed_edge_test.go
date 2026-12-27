package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestE101ApprovalEdgeValidation(t *testing.T) {
	raw := []byte("192.0.2.1\n")
	base, _ := e101ApprovalForTest(t, raw, "ip-lines-v1", 10000)

	cases := []struct {
		name   string
		mutate func(*feedApproval)
	}{
		{"wrong_schema", func(a *feedApproval) { a.Schema = 2 }},
		{"bad_feed_id", func(a *feedApproval) { a.FeedID = "../escape" }},
		{"bad_authorized_use", func(a *feedApproval) { a.AuthorizedUse = "ENFORCE" }},
		{"bad_format", func(a *feedApproval) { a.Format = "csv-v1" }},
		{"zero_issued", func(a *feedApproval) { a.IssuedAt = 0 }},
		{"expires_before_issued", func(a *feedApproval) { a.ExpiresAt = a.IssuedAt }},
		{"ttl_exceeds_max", func(a *feedApproval) { a.ExpiresAt = a.IssuedAt + feedMaxTTL + 1; a.LicenseUntil = a.ExpiresAt }},
		{"license_before_expires", func(a *feedApproval) { a.LicenseUntil = a.ExpiresAt - 1 }},
		{"bad_payload_sha", func(a *feedApproval) { a.PayloadSHA = "not-a-sha" }},
		{"leading_space_provider", func(a *feedApproval) { a.Provider = " fixture" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := base
			tc.mutate(&a)
			b, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := feedParseApproval(b, reviewHash(b)); err == nil {
				t.Fatalf("case %s should have been refused", tc.name)
			}
		})
	}

	// Null field and extra key must be refused.
	bNull := []byte(`{"schema":1,"feed_id":"f","provider":"p","source_url":"https://example.org/feed","format":"ip-lines-v1","license_ref":"l","authorized_use":"LOCAL_STAGING_AND_REVIEW","review_ref":"r","payload_sha256":null,"issued_at_unix":1,"expires_at_unix":2,"license_until_unix":2}`)
	if _, err := feedParseApproval(bNull, reviewHash(bNull)); err == nil {
		t.Fatal("null field accepted")
	}
}

func TestE101CanonicalAndLiveBoundaries(t *testing.T) {
	ind, err := feedCanonical("ip", "::ffff:192.0.2.10")
	if err != nil || ind.Kind != "ip" || ind.Value != "192.0.2.10" {
		t.Fatalf("expected unmapped IPv4, got %+v err=%v", ind, err)
	}
	ind, err = feedCanonical("asn", "AS64496")
	if err != nil || ind.Value != "AS64496" {
		t.Fatalf("valid ASN refused: %+v err=%v", ind, err)
	}
	for _, bad := range [][2]string{
		{"ip", "fe80::1%eth0"},
		{"ip", " 192.0.2.1"},
		{"cidr", "::ffff:192.0.2.0/120"},
		{"cidr", "192.0.2.1/24"},
		{"asn", "AS0"},
		{"asn", "AS064496"},
		{"asn", "64496"},
		{"domain", "example.org"},
	} {
		if _, err := feedCanonical(bad[0], bad[1]); err == nil {
			t.Fatalf("expected canonical refusal for %s=%q", bad[0], bad[1])
		}
	}

	raw := []byte("192.0.2.1\n")
	a, _ := e101ApprovalForTest(t, raw, "ip-lines-v1", 1000)
	if a.live(999) || !a.live(1000) || !a.live(4599) || a.live(4600) {
		t.Fatalf("unexpected live() boundaries for %+v", a)
	}
	a.LicenseUntil = 2000
	if !a.live(1999) || a.live(2000) {
		t.Fatalf("license boundary not enforced for %+v", a)
	}
}

func TestE101ReadStoreRejectsSymlinkAndCorruption(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(realFile, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realFile, filepath.Join(dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := feedReadStore(dir); err == nil {
		t.Fatal("symlinked feed store accepted")
	}

	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "state.json"), []byte(`{invalid`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := feedReadStore(dir2); err == nil {
		t.Fatal("corrupt feed store accepted")
	}
}

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestE132CookiePathValueAndMessageEdges(t *testing.T) {
	if !cookiePathMatches("/app", "/app") || !cookiePathMatches("/app", "/app/profile") {
		t.Fatal("valid path matches rejected")
	}
	if cookiePathMatches("/app", "/apple") {
		t.Fatal("prefix without slash boundary matched")
	}
	if !cookiePathMatches("/app/", "/app/profile") || cookiePathMatches("/app/", "/app") {
		t.Fatal("trailing-slash scope boundary mismatch")
	}

	if !cookieIntegrityValue(strings.Repeat("a", 16)) || !cookieIntegrityValue("abc_DEF-1234567890") {
		t.Fatal("valid cookie value rejected")
	}
	for _, bad := range []string{
		strings.Repeat("a", 15),
		strings.Repeat("a", 513),
		"abc def 1234567890",
		"abc=def_1234567890",
		"abc;def_1234567890",
	} {
		if cookieIntegrityValue(bad) {
			t.Fatalf("invalid cookie value %q accepted", bad)
		}
	}

	// Message must be deterministic and domain-separated across cookie values / scopes.
	m1 := cookieIntegrityMessage("s1", "h1", "/app", "sid", "sid_mac", "value-1234567890", "k1", "100", "200")
	m2 := cookieIntegrityMessage("s1", "h1", "/app", "sid", "sid_mac", "value-1234567890", "k1", "100", "200")
	m3 := cookieIntegrityMessage("s1", "h1", "/api", "sid", "sid_mac", "value-1234567890", "k1", "100", "200")
	m4 := cookieIntegrityMessage("s1", "h1", "/app", "sid", "sid_mac", "value-0987654321", "k1", "100", "200")
	if !bytes.Equal(m1, m2) {
		t.Fatal("cookieIntegrityMessage is non-deterministic")
	}
	if bytes.Equal(m1, m3) || bytes.Equal(m1, m4) {
		t.Fatal("cookieIntegrityMessage failed domain separation")
	}
	if !bytes.HasPrefix(m1, []byte("WAF-COOKIE-E13.2-V1\n")) {
		t.Fatalf("unexpected domain prefix: %q", string(m1))
	}
}

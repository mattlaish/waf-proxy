package main

import (
	"encoding/base64"
	"net/http/httptest"
	"testing"
)

func TestE122CSRFKeyWindowAndHelpers(t *testing.T) {
	// Zero window means unrestricted.
	zero := csrfPublicKey{}
	if !zero.validWindow() || !zero.acceptsWindow(100, 200) || !zero.currentAt(999) {
		t.Fatalf("zero window should be valid & unrestricted: %+v", zero)
	}

	// Bounded valid window.
	k := csrfPublicKey{From: 1000, Until: 2000}
	if !k.validWindow() {
		t.Fatal("valid window rejected")
	}
	if !k.acceptsWindow(1000, 2000) || k.acceptsWindow(999, 2000) || k.acceptsWindow(1000, 2001) {
		t.Fatal("acceptsWindow boundary mismatch")
	}
	if k.currentAt(999) || !k.currentAt(1000) || !k.currentAt(1999) || k.currentAt(2000) {
		t.Fatal("currentAt half-open boundary mismatch")
	}

	// Invalid windows.
	for _, bad := range []csrfPublicKey{
		{From: 1000, Until: 1000},
		{From: 2000, Until: 1000},
		{From: 0, Until: 1000},
		{From: 1000, Until: 1000 + 31536001},
	} {
		if bad.validWindow() || bad.currentAt(1000) {
			t.Fatalf("invalid window accepted: %+v", bad)
		}
	}

	raw := []byte("0123456789abcdef")
	enc := base64.RawURLEncoding.EncodeToString(raw)
	if b, ok := csrfB64(enc, 16); !ok || string(b) != string(raw) {
		t.Fatalf("valid csrfB64 rejected: ok=%v", ok)
	}
	if _, ok := csrfB64(enc+"=", 16); ok {
		t.Fatal("padded csrfB64 accepted")
	}
	if _, ok := csrfB64(enc, 32); ok {
		t.Fatal("wrong-size csrfB64 accepted")
	}

	for _, m := range []string{"GET", "HEAD", "OPTIONS"} {
		if !csrfProofSafe(httptest.NewRequest(m, "/", nil)) {
			t.Fatalf("safe method %s rejected", m)
		}
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if csrfProofSafe(httptest.NewRequest(m, "/", nil)) {
			t.Fatalf("unsafe method %s treated as safe", m)
		}
	}
}

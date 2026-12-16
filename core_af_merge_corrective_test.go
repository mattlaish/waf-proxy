package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// These refusal checks supplement, not replace, the original successful
// authorized HA and local-governance acceptance tests.
func TestR33CorrectiveUnapprovedHAReceiptPreserved(t *testing.T) {
	h := newHAEngine(nil, nil)
	p := filepath.Join(t.TempDir(), "config.json")
	if err := h.configurePersistence(p); err != nil {
		t.Fatal(err)
	}
	if err := h.recordReceipt(haSyncRecord{TransactionID: "0123456789abcdef0123456789abcdef"}); err == nil {
		t.Fatal("unapproved receipt write admitted")
	}
	f := p + ".ha-sync.json"
	if _, err := os.Lstat(f); !os.IsNotExist(err) {
		t.Fatalf("receipt path created or unknown: %v", err)
	}
	const prior = "preserve unapproved evidence"
	if err := os.WriteFile(f, []byte(prior), 0600); err != nil {
		t.Fatal(err)
	}
	if err := h.configurePersistence(p); err == nil {
		t.Fatal("unapproved existing store accepted")
	}
	got, err := os.ReadFile(f)
	if err != nil || string(got) != prior {
		t.Fatal("unapproved evidence modified")
	}
	cfg := e041Config("primary")
	cfg.HA.Enabled, cfg.HA.SyncConfig = true, true
	h.configure(cfg.HA)
	if h.pushConfig(cfg) {
		t.Fatal("unapproved HA publication accepted")
	}
	st := h.status()
	if st.LocalCommitted || st.Converged || st.AckDigest != "" || st.SyncState != "blocked_unqualified" {
		t.Fatalf("unverified HA state promoted: %+v", st)
	}
	a := &adminServer{}
	rec := httptest.NewRecorder()
	a.handleHAPeerConfig(rec, httptest.NewRequest(http.MethodPut, "/api/ha/peer-config", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("peer mutation not fenced: %d", rec.Code)
	}
}

func TestR33CorrectiveExactDraftSelector(t *testing.T) {
	for _, tc := range []struct {
		method, query string
		want          bool
	}{
		{"PUT", "", true}, // existing handler returns review_required, never applies
		{"PUT", "?draft=1", true},
		{"PUT", "?draft=1&draft=1", false},
		{"PUT", "?draft=0", false},
		{"PUT", "?draft=1&apply=1", false},
		{"DELETE", "?draft=1", true},
		{"DELETE", "", false},
	} {
		req := httptest.NewRequest(tc.method, "/api/config"+tc.query, nil)
		req.Pattern = tc.method + " /api/config"
		if got := policyReviewRequestAllowed(req); got != tc.want {
			t.Fatalf("%s %s: admission=%v, want %v", tc.method, tc.query, got, tc.want)
		}
	}
}

func TestR33CorrectivePreflightDoesNotCreateAuthority(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	a := &adminServer{srv: &server{configPath: path}}
	res := a.enterpriseActivationPreflight()
	if res.Ready || res.ActivationVerified || res.ReviewJournalReady || res.AuditDurable {
		t.Fatalf("diagnostic claimed activation: %+v", res)
	}
	if _, err := os.Lstat(path + ".policy-review"); !os.IsNotExist(err) {
		t.Fatalf("read-only preflight created journal or unknown: %v", err)
	}
}

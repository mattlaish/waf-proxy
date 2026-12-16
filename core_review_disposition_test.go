package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Deferred source definitions only; use scratch fixtures, never actual policy dispatch.
func TestCoreReviewDispositionObservations(t *testing.T) {
	for _, tc := range []struct {
		name, want                                               string
		reserve, intent, scoped, terminal, unsafe, partial, busy bool
	}{
		{name: "no_observed_evidence", want: "no_specific_unresolved_pattern_observed"},
		{name: "historical_orphan", intent: true, want: "possible_historical_orphan"},
		{name: "scoped_orphan", scoped: true, want: "possible_historical_orphan"},
		{name: "reservation_only", reserve: true, want: "missing_outcome_terminal_not_observed"},
		{name: "missing_terminal", reserve: true, intent: true, want: "missing_outcome_terminal_not_observed"},
		{name: "terminal_observed_only", reserve: true, intent: true, terminal: true, want: "missing_outcome_terminal_observed_unverified"},
		{name: "partial_outcome_present", reserve: true, intent: true, partial: true, want: "receipt_files_present_unverified"},
		{name: "unsafe_receipt", reserve: true, unsafe: true},
		{name: "journal_busy", reserve: true, busy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, p, reviewer := journalFixture(t)
			a := r19Audit(t, filepath.Join(t.TempDir(), "audit.jsonl"))
			if tc.reserve {
				j, e := openReviewJournal(path)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = j.begin(p, reviewer, time.Now()); e != nil {
					j.close()
					t.Fatal(e)
				}
				if tc.busy {
					defer j.close()
				} else {
					j.close()
				}
			}
			if tc.intent {
				if !a.add(reviewer, "policy_review.apply_intent", reviewAuditDetail(p)) {
					t.Fatal("intent fixture")
				}
			}
			if tc.scoped {
				if !a.add(reviewer, "rbac.site.virtual_patch.intent", "version="+p.Version) {
					t.Fatal("scoped fixture")
				}
			}
			if tc.terminal {
				if !a.add(reviewer, "policy_review.applied", reviewAuditDetail(p)) {
					t.Fatal("terminal fixture")
				}
			}
			dir := path + ".policy-review"
			if tc.partial {
				if e := os.WriteFile(filepath.Join(dir, p.Version+".outcome.json"), []byte("{"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if tc.unsafe {
				if e := os.Chmod(filepath.Join(dir, p.Version+".intent.json"), 0644); e != nil {
					t.Fatal(e)
				}
			}
			got, e := observeReviewDisposition(context.Background(), a, path, p.Version)
			if tc.unsafe || tc.busy {
				if e == nil {
					t.Fatal("unsafe/busy evidence accepted")
				}
				return
			}
			if e != nil || got.Observation != tc.want || got.OrphanProven || got.ResultInferred || got.ReceiptsVerified || got.StateChanged || got.FenceReleased || got.AutomaticReplay {
				t.Fatalf("observation: %#v %v", got, e)
			}
			if !tc.reserve {
				if _, e = os.Lstat(dir); !os.IsNotExist(e) {
					t.Fatal("diagnostic created journal")
				}
				return
			}
			if !tc.partial {
				if _, e = os.Lstat(filepath.Join(dir, p.Version+".outcome.json")); !os.IsNotExist(e) {
					t.Fatal("diagnostic wrote outcome")
				}
			}
			if j, e := openReviewJournal(path); e == nil {
				j.close()
				t.Fatal("unfinished journal fence cleared")
			}
		})
	}
}

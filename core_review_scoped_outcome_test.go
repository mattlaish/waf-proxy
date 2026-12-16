package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Source-authored, deferred. Exercise exact retained receipts without invoking
// policy dispatch or changing any real configuration.
func TestCoreScopedReviewExactOutcomeEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, terminal, scopedResult string
		want                         bool
	}{
		{"applied", "applied", "exact", true},
		{"not_dispatched", "intent_expired_or_session_revoked", "absent", true},
		{"intermediate_only", "applied", "absent", false},
		{"mismatched_detail", "applied", "different", false},
		{"wrong_actor", "applied", "wrong_actor", false},
		{"duplicate_scoped_terminal", "applied", "duplicate", false},
		{"contradictory_terminal", "intent_expired_or_session_revoked", "exact", false},
		{"terminal_before_generic", "applied", "early", false},
		{"no_scoped_intent", "applied", "no_intent", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, p, other := journalFixture(t)
			p.Before = []byte(`{"engine_mode":"DetectionOnly","policies":[],"sites":[]}`)
			p.After = []byte(`{"engine_mode":"On","policies":[],"sites":[]}`)
			j, err := openReviewJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			defer j.close()
			if err = j.saveProposal(p); err != nil {
				t.Fatal(err)
			}
			a := r19Audit(t, filepath.Join(t.TempDir(), "audit.jsonl"))
			add := func(actor, action, detail string) auditEntry {
				t.Helper()
				row := a.addEntry(actor, action, detail)
				if !row.Durable {
					t.Fatal("fixture audit unavailable")
				}
				return row
			}
			detail := "site=site name binding=" + strings.Repeat("a", 64) + " base_page=" + strings.Repeat("b", 64) + " operation=POST path_sha=" + strings.Repeat("c", 64) + " version=" + p.Version
			add(p.Author, "policy_review.submitted", reviewAuditDetail(p))
			digest, err := j.beginAudited(p, p.Author, time.Now(), "apply", func() bool {
				if tc.scopedResult != "no_intent" {
					add(p.Author, "rbac.site.virtual_patch.intent", detail)
				}
				add(p.Author, "policy_review.single_actor_apply_intent", reviewAuditDetail(p))
				return true
			})
			if err != nil {
				t.Fatal(err)
			}
			var in reviewIntent
			if _, err = reviewJournalRead(filepath.Join(j.dir, p.Version+".intent.json"), &in); err != nil {
				t.Fatal(err)
			}
			if tc.scopedResult == "early" {
				add(p.Author, "rbac.site.virtual_patch.applied", detail)
			}
			term := add(p.Author, "policy_review."+tc.terminal, reviewAuditDetail(p))
			switch tc.scopedResult {
			case "exact", "no_intent":
				add(p.Author, "rbac.site.virtual_patch.applied", detail)
			case "different":
				add(p.Author, "rbac.site.virtual_patch.applied", strings.Replace(detail, "operation=POST", "operation=DELETE", 1))
			case "wrong_actor":
				add(other, "rbac.site.virtual_patch.applied", detail)
			case "duplicate":
				add(p.Author, "rbac.site.virtual_patch.applied", detail)
				add(p.Author, "rbac.site.virtual_patch.applied", detail)
			}
			out, prior, err := exactReviewTerminal(context.Background(), a, p, in, digest, term.EventID)
			if (err == nil) != tc.want || prior {
				t.Fatalf("unexpected disposition: %v %v", prior, err)
			}
			if j.check() == nil {
				t.Fatal("evidence scan must not clear fence")
			}
			if !tc.want {
				return
			}
			wantState := "applied"
			if tc.terminal != "applied" {
				wantState = "not_dispatched"
			}
			if out.State != wantState || out.IntentSHA != digest {
				t.Fatal(out)
			}
			// A durable reconciliation observation can be resumed after a crash,
			// but only by revalidating every original receipt again.
			add(other, reviewOutcomeReconciled, reviewRecoveryDetail(p, digest, term.EventID, out.State))
			out, prior, err = exactReviewTerminal(context.Background(), a, p, in, digest, term.EventID)
			if err != nil || !prior {
				t.Fatal("prior recovery evidence unavailable", err)
			}
			if _, err = j.write(p.Version+".outcome.json", out); err != nil || j.check() != nil {
				t.Fatal("outcome not admitted", err)
			}
			if j.checkRecordsExcept(p.Version) == nil {
				t.Fatal("existing outcome must not be overwritten")
			}
		})
	}
}

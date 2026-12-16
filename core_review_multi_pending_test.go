package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Deferred source-authored fixture: multiple historical reservations are
// deliberately constructed under the journal lock. Normal admission remains
// strict; no policy dispatch or actual managed state is touched.
func TestCoreReviewMultiplePendingDisposition(t *testing.T) {
	for _, kind := range []string{"disjoint", "shared_base", "shared_target", "cross_hash", "partial_peer_outcome", "partial_target_outcome", "partial_peer_intent", "missing_peer_snapshot", "applied_terminal", "missing_terminal"} {
		t.Run(kind, func(t *testing.T) {
			path, p, _ := journalFixture(t)
			p.Before = []byte(`{"engine_mode":"DetectionOnly","policies":[],"sites":[]}`)
			p.After = []byte(`{"engine_mode":"On","policies":[],"sites":[]}`)
			peer := newPolicyReview(strings.Repeat("b", 32), p.Author, []byte("peer base"), []byte("peer target"), p.Before, p.After, time.Now())
			switch kind {
			case "shared_base":
				peer.Base = p.Base
			case "shared_target":
				peer.Target = p.Target
			case "cross_hash":
				peer.Target = p.Base
			}
			j, err := openReviewJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			defer j.close()
			if err = j.saveProposal(p); err != nil {
				t.Fatal(err)
			}
			if err = j.saveProposal(peer); err != nil {
				t.Fatal(err)
			}
			a := r19Audit(t, filepath.Join(t.TempDir(), "audit.jsonl"))
			add := func(action string) auditEntry {
				t.Helper()
				row := a.addEntry(p.Author, action, reviewAuditDetail(p))
				if !row.Durable {
					t.Fatal("fixture audit unavailable")
				}
				return row
			}
			add("policy_review.submitted")
			digest, err := j.beginAudited(p, p.Author, time.Now(), "apply", func() bool { add("policy_review.single_actor_apply_intent"); return true })
			if err != nil {
				t.Fatal(err)
			}
			// Low-level begin deliberately constructs the historical peer;
			// ordinary runtime openReviewJournal cannot admit this state.
			if _, err = j.begin(peer, peer.Author, time.Now(), "apply"); err != nil {
				t.Fatal(err)
			}
			termID := strings.Repeat("e", 32)
			if kind != "missing_terminal" {
				action := "policy_review.intent_expired_or_session_revoked"
				if kind == "applied_terminal" {
					action = "policy_review.applied"
				}
				termID = add(action).EventID
			}
			var changed string
			switch kind {
			case "partial_peer_outcome":
				changed = peer.Version + ".outcome.json"
			case "partial_target_outcome":
				changed = p.Version + ".outcome.json"
			case "partial_peer_intent":
				changed = peer.Version + ".intent.json"
			case "missing_peer_snapshot":
				if err = os.Remove(filepath.Join(j.dir, peer.Version+".proposal.json")); err != nil {
					t.Fatal(err)
				}
			}
			if changed != "" {
				if err = os.WriteFile(filepath.Join(j.dir, changed), []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if j.check() == nil || j.checkRecordsExcept(p.Version) == nil {
				t.Fatal("ordinary or single-exception admission relaxed")
			}
			pending, err := j.reviewRecoveryPending(p.Version)
			eligible := kind == "disjoint" || kind == "applied_terminal" || kind == "missing_terminal"
			if (err == nil) != eligible {
				t.Fatalf("unexpected structural eligibility: %v", err)
			}
			if !eligible {
				if changed != "" {
					raw, e := os.ReadFile(filepath.Join(j.dir, changed))
					if e != nil || string(raw) != "{" {
						t.Fatal("partial record changed", e)
					}
				}
				return
			}
			if len(pending) != 2 {
				t.Fatal("lost peer")
			}
			in := pending[p.Version]
			out, prior, err := exactReviewTerminal(context.Background(), a, p, in, digest, termID)
			if kind == "missing_terminal" {
				if err == nil {
					t.Fatal("missing original terminal accepted")
				}
				return
			}
			if err != nil || prior {
				t.Fatal("exact terminal unavailable", err)
			}
			if kind == "applied_terminal" {
				if reviewRecoveryStateAdmissible(pending, out) {
					t.Fatal("multi-pending applied admitted")
				}
				return
			}
			if out.State != "not_dispatched" || !reviewRecoveryStateAdmissible(pending, out) {
				t.Fatal("exact non-dispatch rejected")
			}
			// Match the handler's existing exclusive publication and exact
			// post-write pending-set check without invoking the HTTP route.
			if _, err = j.write(p.Version+".outcome.json", out); err != nil {
				t.Fatal(err)
			}
			remaining := map[string]reviewIntent{}
			if err = j.checkRecordsWithPending("", remaining); err != nil || !sameReviewPending(pending, remaining, p.Version) || len(remaining) != 1 {
				t.Fatal("peer set changed", err)
			}
			if j.check() == nil {
				t.Fatal("remaining peer fence cleared")
			}
			if _, err = os.Lstat(filepath.Join(j.dir, peer.Version+".outcome.json")); !os.IsNotExist(err) {
				t.Fatal("peer outcome manufactured", err)
			}
			if _, err = j.reviewRecoveryPending(p.Version); err == nil {
				t.Fatal("existing outcome eligible for overwrite")
			}
		})
	}
}

package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

// Deferred source definitions. Historical evidence does not authorize a lease.
func TestCoreEmergencyReviewExactOutcomeEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, action, terminal, extra string
		want                          bool
	}{
		{"applied_single_actor", "apply", "applied", "", true},
		{"not_dispatched_single_actor", "apply", "intent_expired_or_session_revoked", "", true},
		{"applied_independent", "approve", "applied", "", true},
		{"wrong_ticket", "apply", "applied", "wrong_ticket", false},
		{"missing_terminal", "apply", "", "", false},
		{"conflicting_terminal", "apply", "applied", "conflict", false},
		{"mixed_rule_batch", "apply", "applied", "batch", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, _, other := journalFixture(t)
			// Historical removal of expired metadata. No policy dispatch in this test.
			now := time.Now().UTC()
			base := e052Config()
			base.EngineMode = "On"
			base.Sites[0].TemporaryException = &reviewException{Path: "/record", Method: "GET", RuleID: 920000, Target: "ARGS:fixture", ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339), Ticket: "INC-1", Reason: "historical fixture"}
			target, err := cloneConfig(base)
			if err != nil {
				t.Fatal(err)
			}
			target.Sites[0].TemporaryException = nil
			b, _ := json.Marshal(base)
			c, _ := json.Marshal(target)
			before, _ := json.Marshal(policyProjection(base))
			after, _ := json.Marshal(policyProjection(target))
			_, fixture, _ := journalFixture(t)
			p := newPolicyReview(fixture.Version, fixture.Author, b, c, before, after, now)
			p.Emergency = &reviewEmergency{Ticket: "INC-1", Reason: "remove expired metadata"}
			actor, intentAction := p.Author, "policy_review.single_actor_apply_intent"
			if tc.action == "approve" {
				actor, intentAction = other, "policy_review.apply_intent"
			}
			j, err := openReviewJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			defer j.close()
			if err = j.saveProposal(p); err != nil {
				t.Fatal(err)
			}
			a := r19Audit(t, filepath.Join(t.TempDir(), "audit.jsonl"))
			add := func(user, action, detail string) auditEntry {
				t.Helper()
				row := a.addEntry(user, action, detail)
				if !row.Durable {
					t.Fatal("fixture audit unavailable")
				}
				return row
			}
			detail := reviewAuditDetail(p)
			add(p.Author, "policy_review.submitted", detail)
			digest, err := j.beginAudited(p, actor, time.Now(), tc.action, func() bool { add(actor, intentAction, detail); return true })
			if err != nil {
				t.Fatal(err)
			}
			var in reviewIntent
			if _, err = reviewJournalRead(filepath.Join(j.dir, p.Version+".intent.json"), &in); err != nil {
				t.Fatal(err)
			}
			if tc.extra == "batch" {
				add(actor, "policy_review.rule_batch_backend_health_observed", detail)
			}
			terminalID := fixture.Version
			if tc.terminal != "" {
				terminalDetail := detail
				if tc.extra == "wrong_ticket" {
					changed := p
					changed.Emergency = &reviewEmergency{Ticket: "INC-2", Reason: "other"}
					terminalDetail = reviewAuditDetail(changed)
				}
				terminalID = add(actor, "policy_review."+tc.terminal, terminalDetail).EventID
			}
			if tc.extra == "conflict" {
				add(actor, "policy_review.intent_expired_or_session_revoked", detail)
			}
			out, prior, err := exactReviewTerminal(context.Background(), a, p, in, digest, terminalID)
			if (err == nil) != tc.want || prior {
				t.Fatalf("unexpected evidence disposition: %v %v", prior, err)
			}
			if j.check() == nil {
				t.Fatal("evidence scan cleared fence")
			}
			if !tc.want {
				return
			}
			want := "applied"
			if tc.terminal != "applied" {
				want = "not_dispatched"
			}
			if out.State != want || out.IntentSHA != digest {
				t.Fatal(out)
			}
			gate := &exceptionActivation{}
			rt := &runtimeState{reviewExceptions: gate}
			if !reviewOutcomeRuntimeAdmissible(p, out, rt) || gate.enabled.Load() {
				t.Fatal("historical recovery changed disabled gate")
			}
			add(other, reviewOutcomeReconciled, reviewRecoveryDetail(p, digest, terminalID, out.State))
			out, prior, err = exactReviewTerminal(context.Background(), a, p, in, digest, terminalID)
			if err != nil || !prior {
				t.Fatal("prior reconciliation missing", err)
			}
			if _, err = j.write(p.Version+".outcome.json", out); err != nil || j.check() != nil {
				t.Fatal("outcome not admitted", err)
			}
			if gate.enabled.Load() || j.checkRecordsExcept(p.Version) == nil {
				t.Fatal("activation or overwrite")
			}
		})
	}
}

func TestCoreEmergencyReviewRecoveryGateIsObservational(t *testing.T) {
	p := policyReview{Emergency: &reviewEmergency{Ticket: "INC-1", Reason: "fixture"}}
	gate := &exceptionActivation{}
	rt := &runtimeState{reviewExceptions: gate}
	applied := reviewOutcome{State: "applied"}
	canceled := reviewOutcome{State: "not_dispatched"}
	if !reviewOutcomeRuntimeAdmissible(p, applied, &runtimeState{}) || !reviewOutcomeRuntimeAdmissible(p, applied, rt) || gate.enabled.Load() {
		t.Fatal("disabled or restart gate refused or changed")
	}
	gate.enabled.Store(true) // synthetic contradictory state; no request handlers or leases
	if reviewOutcomeRuntimeAdmissible(p, applied, rt) || !gate.enabled.Load() {
		t.Fatal("contradictory applied state admitted or mutated")
	}
	if !reviewOutcomeRuntimeAdmissible(p, canceled, rt) || !gate.enabled.Load() {
		t.Fatal("predecessor state changed")
	}
	if reviewOutcomeRuntimeAdmissible(p, reviewOutcome{}, rt) || reviewOutcomeRuntimeAdmissible(p, applied, nil) {
		t.Fatal("unknown state admitted")
	}
}

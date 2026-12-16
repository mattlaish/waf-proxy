package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Historical outcome reconciliation, not an apply path. Only the exact
// existing terminal observation can authorize a replacement for a *missing*
// outcome file. No policy dispatch, temporary exception activation or repair
// of a partial record. Scoped attempts require their own retained evidence.
const reviewOutcomeReconciled = "policy_review.outcome_reconciled"

// Only this policy-review evidence domain accepts the new local actor prefix.
// Preserve the existing OIDC-only preservation and scoped receipt validators.
func validPolicyReviewAudit(e auditEntry, action, detail string) bool {
	if scopeOIDCUser(e.User) {
		return validReceiptAudit(e, action, detail)
	}
	t, err := time.Parse(time.RFC3339Nano, e.CreatedAt)
	return err == nil && !t.IsZero() && t.UTC().Format(time.RFC3339Nano) == e.CreatedAt &&
		validDeliveryEventID(e.EventID) && validLocalReviewActor(e.User) &&
		e.Durable && !e.Truncated && e.Action == action && e.Detail == detail && len(e.Time) == 19
}

func reviewRecoveryDetail(p policyReview, digest, terminal, state string) string {
	return fmt.Sprintf("version=%s intent_sha256=%s terminal_event_id=%s state=%s", p.Version, digest, terminal, state)
}

// Scoped marker details are emitted by the existing scoped commit handler.
// Refuse ambiguous/noncanonical details rather than guessing their meaning.
func validScopedReviewRecoveryDetail(detail, version string) bool {
	// Parse the fixed suffix from the right: a valid existing site name may
	// contain internal spaces. Preserve those bytes for exact marker matching.
	fields := strings.Split(detail, " ")
	if len(fields) < 6 {
		return false
	}
	n := len(fields) - 5
	site, ok := strings.CutPrefix(strings.Join(fields[:n], " "), "site=")
	if !ok || !scopeName(site) {
		return false
	}
	keys := []string{"binding=", "base_page=", "operation=", "path_sha=", "version="}
	values := make([]string, len(keys))
	for i, key := range keys {
		value, ok := strings.CutPrefix(fields[n+i], key)
		if !ok {
			return false
		}
		values[i] = value
	}
	return scopeDigest(values[0]) && scopeDigest(values[1]) &&
		(values[2] == http.MethodPost || values[2] == http.MethodDelete) && scopeDigest(values[3]) && values[4] == version
}

func exactReviewTerminal(ctx context.Context, a *auditLog, p policyReview, in reviewIntent, digest, terminalID string) (reviewOutcome, bool, error) {
	bad := errors.New("review outcome evidence unavailable")
	if a == nil || !a.persistMu.TryLock() {
		return reviewOutcome{}, false, bad
	}
	defer a.persistMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	intentAction := "policy_review.apply_intent"
	if in.Authorization == "single_actor" {
		intentAction = "policy_review.single_actor_apply_intent"
	}
	detail := reviewAuditDetail(p)
	intentID, recoveryID, submissionID := "", "", ""
	var intentTime, submissionTime time.Time
	var terminal, scopedIntent, scopedTerminal auditEntry
	var emergencyRecovery auditEntry
	emergencyGrant := ""
	var outcome reviewOutcome
	seen := map[string]os.FileInfo{}
	hasVersion := func(s string) bool {
		for _, word := range strings.Fields(s) {
			if word == "version="+p.Version {
				return true
			}
		}
		return false
	}
	err := a.scanAuditEvidence(ctx, true, func(_ string, raw []byte) error {
		var row auditEntry
		if json.Unmarshal(raw, &row) != nil || row.Time == "" || row.Action == "" {
			return bad
		}
		if row.EventID != "" {
			b, e := json.Marshal(row)
			if e != nil || !bytes.Equal(b, raw) || !validDeliveryEventID(row.EventID) {
				return bad
			}
		}
		if !hasVersion(row.Detail) {
			return nil
		}
		// Scoped recovery stays on the existing global-admin reconciliation
		// route. The generic applied audit is not a scoped terminal by itself.
		if strings.HasPrefix(row.Action, "rbac.site.virtual_patch.") {
			if in.Authorization != "single_actor" || p.Emergency != nil || row.User != in.Reviewer || !validScopedReviewRecoveryDetail(row.Detail, p.Version) || !validReceiptAudit(row, row.Action, row.Detail) {
				return bad
			}
			at, _ := time.Parse(time.RFC3339Nano, row.CreatedAt)
			switch row.Action {
			case "rbac.site.virtual_patch.intent":
				if submissionID == "" || scopedIntent.EventID != "" || intentID != "" || terminal.EventID != "" || recoveryID != "" || at.Before(submissionTime) {
					return bad
				}
				scopedIntent = row
			case "rbac.site.virtual_patch.applied":
				if scopedIntent.EventID == "" || scopedTerminal.EventID != "" || terminal.EventID == "" || outcome.State != "applied" || recoveryID != "" || row.Detail != scopedIntent.Detail || at.Before(outcome.At) {
					return bad
				}
				scopedTerminal = row
				outcome.At = at
			default:
				return bad
			}
			return nil
		}
		if !strings.HasPrefix(row.Action, "policy_review.") {
			return nil
		}
		switch row.Action {
		case "policy_review.submitted":
			if submissionID != "" || !validPolicyReviewAudit(row, row.Action, detail) || row.User != p.Author || intentID != "" {
				return bad
			}
			submissionID = row.EventID
			submissionTime, _ = time.Parse(time.RFC3339Nano, row.CreatedAt)
		case "policy_review.apply_intent", "policy_review.single_actor_apply_intent":
			if submissionID == "" || intentID != "" || terminal.EventID != "" || row.User != in.Reviewer || !validPolicyReviewAudit(row, intentAction, detail) {
				return bad
			}
			intentID = row.EventID
			intentTime, _ = time.Parse(time.RFC3339Nano, row.CreatedAt)
			if scopedIntent.EventID != "" {
				at, _ := time.Parse(time.RFC3339Nano, scopedIntent.CreatedAt)
				if intentTime.Before(at) {
					return bad
				}
			}
		case "policy_review.rule_batch_backend_health_observed":
			if p.Emergency != nil || scopedIntent.EventID != "" || intentID == "" || terminal.EventID != "" || row.User != in.Reviewer || !validPolicyReviewAudit(row, row.Action, detail) {
				return bad
			}
		case "policy_review.applied", "policy_review.intent_expired_or_session_revoked":
			if intentID == "" || terminal.EventID != "" || row.EventID != terminalID || row.EventID == intentID || row.User != in.Reviewer || !validPolicyReviewAudit(row, row.Action, detail) {
				return bad
			}
			at, _ := time.Parse(time.RFC3339Nano, row.CreatedAt)
			if at.Before(intentTime) || at.Before(in.At) {
				return bad
			}
			state := "applied"
			if row.Action == "policy_review.intent_expired_or_session_revoked" {
				state = "not_dispatched"
			}
			terminal = row
			outcome = reviewOutcome{IntentSHA: digest, State: state, At: at}
		case breakGlassReviewReconciled:
			expected := reviewRecoveryDetail(p, digest, terminalID, outcome.State)
			grant, ok := strings.CutPrefix(row.Detail, expected+" recovery_grant=")
			at, e := time.Parse(time.RFC3339Nano, row.CreatedAt)
			if terminal.EventID == "" || recoveryID != "" || !ok || !validDeliveryEventID(grant) || e != nil || at.Before(outcome.At) ||
				(scopedIntent.EventID != "" && outcome.State == "applied" && scopedTerminal.EventID == "") || !validBreakGlassAudit(row, breakGlassReviewReconciled, row.Detail) {
				return bad
			}
			recoveryID, emergencyGrant, emergencyRecovery = row.EventID, grant, row
		case reviewOutcomeReconciled:
			if terminal.EventID == "" || recoveryID != "" || !samePolicyReviewMethod(row.User, p.Author) || (scopedIntent.EventID != "" && outcome.State == "applied" && scopedTerminal.EventID == "") || !validPolicyReviewAudit(row, reviewOutcomeReconciled, reviewRecoveryDetail(p, digest, terminalID, outcome.State)) {
				return bad
			}
			recoveryID = row.EventID
		default:
			// A competing decision, failed apply or unknown version-specific event
			// is not authority to reconstruct a terminal outcome.
			return bad
		}
		return nil
	}, func(path string, st os.FileInfo) { seen[path] = st })
	if err != nil || intentID == "" || terminal.EventID != terminalID {
		return reviewOutcome{}, false, bad
	}
	if scopedIntent.EventID != "" && outcome.State == "applied" && scopedTerminal.EventID == "" {
		return reviewOutcome{}, false, bad
	}
	// Count distinct exact event identities across all retained rows, not only
	// this version. A scoped not_dispatched path has no scoped applied record.
	counts := map[string]int{}
	for _, id := range []string{intentID, terminalID, submissionID, recoveryID, scopedIntent.EventID, scopedTerminal.EventID} {
		if id == "" {
			continue
		}
		if _, exists := counts[id]; exists {
			return reviewOutcome{}, false, bad
		}
		counts[id] = 0
	}
	activationID := ""
	emergencyAt, _ := time.Parse(time.RFC3339Nano, emergencyRecovery.CreatedAt)
	err = a.scanAuditEvidence(ctx, true, func(_ string, raw []byte) error {
		var row auditEntry
		if json.Unmarshal(raw, &row) != nil {
			return bad
		}
		if emergencyGrant != "" && strings.HasPrefix(row.Action, "break_glass.") {
			fields := strings.Fields(row.Detail)
			if len(fields) > 0 && fields[0] == "grant="+emergencyGrant {
				at, e := time.Parse(time.RFC3339Nano, row.CreatedAt)
				canonical, marshalErr := json.Marshal(row)
				if e != nil || marshalErr != nil || !bytes.Equal(canonical, raw) || row.User != emergencyRecovery.User || !validBreakGlassAudit(row, row.Action, row.Detail) {
					return bad
				}
				switch row.Action {
				case "break_glass.activated":
					if activationID != "" || len(fields) != 4 || at.After(emergencyAt) {
						return bad
					}
					reason, rOK := strings.CutPrefix(fields[1], "reason=")
					ticket, tOK := strings.CutPrefix(fields[2], "ticket=")
					exp, xOK := strings.CutPrefix(fields[3], "expires=")
					expires, err := time.Parse(time.RFC3339Nano, exp)
					if !rOK || !tOK || !xOK || !validBreakGlassReason(reason) || !validBreakGlassTicket(ticket) ||
						err != nil || !expires.After(at) || expires.After(at.Add(breakGlassMaxTTL)) || !emergencyAt.Before(expires) {
						return bad
					}
					activationID = row.EventID
				case "break_glass.activation_not_issued":
					// A retained explicit non-issuance observation cannot establish
					// emergency recovery authority, regardless of record ordering.
					return bad
				case "break_glass.expired", "break_glass.revoked", "break_glass.identity_revoked":
					if !at.After(emergencyAt) {
						return bad
					}
				}
			}
		}
		if _, ok := counts[row.EventID]; ok {
			counts[row.EventID]++
		}
		return nil
	}, nil)
	if err != nil {
		return reviewOutcome{}, false, bad
	}
	if emergencyGrant != "" {
		if activationID == "" {
			return reviewOutcome{}, false, bad
		}
		if _, exists := counts[activationID]; exists {
			return reviewOutcome{}, false, bad
		}
		// A retained grant activation is a separate exact event identity.
		// Verify it occurs exactly once before accepting a missing outcome.
		n := 0
		err = a.scanAuditEvidence(ctx, true, func(_ string, raw []byte) error {
			var row auditEntry
			if json.Unmarshal(raw, &row) != nil {
				return bad
			}
			if row.EventID == activationID {
				n++
			}
			return nil
		}, nil)
		if err != nil || n != 1 {
			return reviewOutcome{}, false, bad
		}
	}
	for _, count := range counts {
		if count != 1 {
			return reviewOutcome{}, false, bad
		}
	}
	for path, st := range seen {
		if ctx.Err() != nil || !syncAuditSegment(path, st) {
			return reviewOutcome{}, false, bad
		}
	}
	if ctx.Err() != nil || syncDeliveryDir(filepath.Dir(a.persistPath)) != nil {
		return reviewOutcome{}, false, bad
	}
	return outcome, recoveryID != "", nil
}

// Require the presently published config to match the original result or
// predecessor exactly; a matching config alone is never terminal evidence.
func confirmReviewConfig(path string, cfg Config, expected string) bool {
	compact, err := json.Marshal(cfg)
	if err != nil || reviewHash(compact) != expected {
		return false
	}
	canonical, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return false
	}
	canonical = append(canonical, '\n')
	st, err := os.Lstat(path)
	if err != nil || !securityHistoryOwned(st) || st.Mode().Perm() != 0600 {
		return false
	}
	raw, err := packageReadState(path, packageAPIStateMax, false)
	if err != nil || !bytes.Equal(raw, canonical) || !syncAuditSegment(path, st) || syncDeliveryDir(filepath.Dir(path)) != nil {
		return false
	}
	latest, err := packageReadState(path, packageAPIStateMax, false)
	named, e := os.Lstat(path)
	return err == nil && e == nil && sameAuditHistoryObservation(st, named) && bytes.Equal(latest, raw)
}

// Emergency apply activates leases only after the original durable outcome.
// A missing applied outcome with an enabled gate is inconsistent with that
// sequence. Refuse rather than infer activation or alter any lease. A proven
// not_dispatched attempt may leave a legitimate predecessor gate unchanged.
func reviewOutcomeRuntimeAdmissible(p policyReview, out reviewOutcome, rt *runtimeState) bool {
	if rt == nil {
		return false
	}
	if p.Emergency == nil {
		return true
	}
	switch out.State {
	case "applied":
		return rt.reviewExceptions == nil || !rt.reviewExceptions.enabled.Load()
	case "not_dispatched":
		return true
	default:
		return false
	}
}

// Collect only fully validated missing outcomes. For multiple attempts, refuse
// any peer without a pinned snapshot or with an overlapping full-config hash.
// Hash separation is a conservative refusal filter, not proof of independence
// or of any peer's result. No applied outcome is reconstructed in this case.
func (j *reviewJournal) reviewRecoveryPending(version string) (map[string]reviewIntent, error) {
	pending := map[string]reviewIntent{}
	if err := j.checkRecordsWithPending(version, pending); err != nil {
		return nil, err
	}
	target, ok := pending[version]
	if !ok {
		return nil, errors.New("recovery requires absent outcome")
	}
	for id, peer := range pending {
		if id == version {
			continue
		}
		if !validReviewDigest(peer.ProposalSHA) || !validReviewDigest(target.ProposalSHA) || peer.Base == target.Base || peer.Base == target.Target || peer.Target == target.Base || peer.Target == target.Target {
			return nil, errors.New("overlapping or unpinned pending review; offline reconciliation required")
		}
	}
	return pending, nil
}

func sameReviewPending(before, after map[string]reviewIntent, removed string) bool {
	want := len(before)
	if removed != "" {
		if _, ok := before[removed]; !ok {
			return false
		}
		want--
	}
	if len(after) != want {
		return false
	}
	for id, in := range before {
		if id == removed {
			if _, exists := after[id]; exists {
				return false
			}
			continue
		}
		if observed, exists := after[id]; !exists || observed != in {
			return false
		}
	}
	return true
}

func reviewRecoveryStateAdmissible(pending map[string]reviewIntent, out reviewOutcome) bool {
	return (len(pending) == 1 && (out.State == "applied" || out.State == "not_dispatched")) || (len(pending) > 1 && out.State == "not_dispatched")
}

// Caller holds applyMu; only the existing decision route can invoke this.
func (a *adminServer) reconcileReviewOutcome(w http.ResponseWriter, r *http.Request, version, target, digest, terminalID string) {
	authorized := func() bool {
		return r.Context().Err() == nil && a.policyReviewIdentity(r, roleAdmin) && a.coreReviewStoreReady()
	}
	a.reconcileReviewOutcomeAuthorized(w, r, version, target, digest, terminalID, authorized, policyReviewActor(who(r)), "")
}

// Shared exact-outcome recovery only. The dedicated emergency caller supplies
// its own revalidated grant and distinct audit identity, never OIDC or Local
// proposal approval authority.
func (a *adminServer) reconcileReviewOutcomeAuthorized(w http.ResponseWriter, r *http.Request, version, target, digest, terminalID string, authorized func() bool, actor, grantID string) {
	refuse := func() { http.Error(w, "review reconciliation refused; preserve existing evidence", 409) }
	emergency := grantID != ""
	if (emergency && (!validBreakGlassActor(actor) || !validDeliveryEventID(grantID))) || (!emergency && !validPolicyReviewActor(actor)) || !authorized() {
		http.Error(w, "named global MFA administrator and ready standalone state required", 403)
		return
	}
	if r.URL.RawQuery != "" || !validDeliveryEventID(version) || !validDeliveryEventID(terminalID) || !validReviewDigest(target) || !validReviewDigest(digest) {
		http.Error(w, "invalid reconciliation request", 400)
		return
	}
	path := a.srv.configPath
	// Do not initialize a missing journal as a recovery side effect.
	st, e := os.Lstat(path + ".policy-review")
	lock, le := os.Lstat(filepath.Join(path+".policy-review", "journal.lock"))
	if e != nil || le != nil || !st.IsDir() || !securityHistoryOwned(st) || !lock.Mode().IsRegular() || !securityHistoryOwned(lock) || lock.Mode().Perm() != 0600 || !deliverySingleLink(lock) || lock.Size() != 0 {
		refuse()
		return
	}
	j, err := lockReviewJournal(path)
	if err != nil {
		refuse()
		return
	}
	defer j.close()
	pending, err := j.reviewRecoveryPending(version)
	if err != nil {
		refuse()
		return
	}
	history, _, err := j.history()
	entry, ok := history[version]
	if err != nil || !ok || entry.State != "inactive" || entry.Proposal.Target != target || (!emergency && !samePolicyReviewMethod(entry.Proposal.Author, actor)) {
		refuse()
		return
	}
	var in reviewIntent
	raw, err := reviewJournalRead(filepath.Join(j.dir, version+".intent.json"), &in)
	if err != nil || reviewHash(raw) != digest || in.ProposalSHA != entry.Digest || in != pending[version] {
		refuse()
		return
	}
	out, prior, err := exactReviewTerminal(r.Context(), a.audit, entry.Proposal, in, digest, terminalID)
	expected := in.Target
	if out.State == "not_dispatched" {
		expected = in.Base
	}
	rt := a.srv.rt.Load()
	if err != nil || !reviewRecoveryStateAdmissible(pending, out) || !reviewOutcomeRuntimeAdmissible(entry.Proposal, out, rt) || !authorized() || !confirmReviewConfig(path, rt.cfg, expected) {
		refuse()
		return
	}
	// Journal and proposal are independently durable before claiming recovery.
	for _, name := range []string{version + ".proposal.json", version + ".intent.json"} {
		p := filepath.Join(j.dir, name)
		st, e := os.Lstat(p)
		if e != nil || !syncAuditSegment(p, st) {
			refuse()
			return
		}
	}
	if syncDeliveryDir(j.dir) != nil || !authorized() {
		refuse()
		return
	}
	detail := reviewRecoveryDetail(entry.Proposal, digest, terminalID, out.State)
	action := reviewOutcomeReconciled
	if emergency {
		action = breakGlassReviewReconciled
		detail += " recovery_grant=" + grantID
	}
	if !prior && !a.audit.add(actor, action, detail) {
		refuse()
		return
	}
	if emergency && !prior {
		verified, retained, e := exactReviewTerminal(r.Context(), a.audit, entry.Proposal, in, digest, terminalID)
		if e != nil || !retained || verified != out || !authorized() {
			refuse()
			return
		}
	}
	// No re-dispatch, lease creation or activation, or new apply authority.
	// A partial outcome write remains fenced; only absence is recoverable.
	// Revalidate the exact unresolved set before writing just this outcome.
	again, err := j.reviewRecoveryPending(version)
	if err != nil || !sameReviewPending(pending, again, "") || !authorized() || (entry.Proposal.Emergency != nil && (a.srv.rt.Load() != rt || !reviewOutcomeRuntimeAdmissible(entry.Proposal, out, rt))) || (len(pending) > 1 && (a.srv.rt.Load() != rt || !confirmReviewConfig(path, rt.cfg, expected))) {
		refuse()
		return
	}
	if _, err = j.write(version+".outcome.json", out); err != nil {
		refuse()
		return
	}
	var observed reviewOutcome
	if _, err = reviewJournalRead(filepath.Join(j.dir, version+".outcome.json"), &observed); err != nil || observed != out {
		refuse()
		return
	}
	remaining := map[string]reviewIntent{}
	if j.checkRecordsWithPending("", remaining) != nil || !sameReviewPending(pending, remaining, version) || syncDeliveryDir(j.dir) != nil {
		refuse()
		return
	}
	// A successful per-version historical reconciliation is not ordinary
	// admission. All other absent outcomes continue to fail the strict check.
	healthy := len(remaining) == 0
	if healthy && j.check() != nil {
		refuse()
		return
	}
	if a.review.Version == version {
		a.review.State = out.State
	}
	writeJSON(w, map[string]any{"version": version, "state": out.State, "historical_outcome_reconciled": true, "dispatched": false, "journal_healthy": healthy, "remaining_pending": len(remaining)})
}

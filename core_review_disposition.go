package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Observation only. Retention, older formats and loss of a receipt prevent
// proving a negative. Never use this report as authority to dispatch, repair,
// release a fence, or reconstruct an outcome. The exact recovery route owns
// those decisions and remains unchanged.
type reviewDispositionObservation struct {
	Version          string `json:"version"`
	JournalPresent   bool   `json:"journal_directory_observed"`
	ProposalPresent  bool   `json:"proposal_file_observed"`
	IntentPresent    bool   `json:"intent_file_observed"`
	OutcomePresent   bool   `json:"outcome_file_observed"`
	GenericIntents   int    `json:"retained_generic_intent_rows"`
	ScopedIntents    int    `json:"retained_scoped_intent_rows"`
	GenericTerminals int    `json:"retained_generic_terminal_rows"`
	ScopedTerminals  int    `json:"retained_scoped_applied_rows"`
	OtherRows        int    `json:"retained_other_review_rows"`
	Observation      string `json:"observation"`
	Disposition      string `json:"disposition"`
	Coverage         string `json:"coverage"`
	OrphanProven     bool   `json:"orphan_proven"`
	ReceiptsVerified bool   `json:"receipt_contents_verified"`
	ResultInferred   bool   `json:"result_inferred"`
	StateChanged     bool   `json:"state_changed"`
	FenceReleased    bool   `json:"fence_released"`
	AutomaticReplay  bool   `json:"automatic_replay"`
}

func (o *reviewDispositionObservation) classify() {
	o.Coverage = "retained_local_audit_and_observed_journal_files_only"
	o.Disposition = "NO_CONCLUSION_PRESERVE_EVIDENCE"
	switch {
	case !o.IntentPresent && o.OutcomePresent:
		o.Observation = "outcome_without_observed_intent"
	case !o.IntentPresent && o.GenericIntents+o.ScopedIntents+o.GenericTerminals+o.ScopedTerminals > 0:
		o.Observation = "possible_historical_orphan"
	case o.IntentPresent && !o.OutcomePresent && o.GenericTerminals == 0 && o.ScopedTerminals == 0:
		o.Observation = "missing_outcome_terminal_not_observed"
	case o.IntentPresent && !o.OutcomePresent:
		o.Observation = "missing_outcome_terminal_observed_unverified"
	case o.IntentPresent && o.OutcomePresent:
		o.Observation = "receipt_files_present_unverified"
		return
	default:
		o.Observation = "no_specific_unresolved_pattern_observed"
		return
	}
	o.Disposition = "HOLD_FOR_EXPLICIT_RECOVERY_OR_OFFLINE_REVIEW"
}

// Caller holds applyMu. Reuse the existing no-create evidence lock, journal
// directory rules and bounded retained-audit scanner. No journal initialization
// even when the requested historical version lacks a proposal or directory.
func observeReviewDisposition(ctx context.Context, a *auditLog, configPath, version string) (reviewDispositionObservation, error) {
	bad := errors.New("review disposition evidence unavailable")
	o := reviewDispositionObservation{Version: version}
	if !validDeliveryEventID(version) || strings.TrimSpace(configPath) == "" || a == nil {
		return o, bad
	}
	dir, err := filepath.Abs(configPath + ".policy-review")
	if err != nil {
		return o, bad
	}
	dirInfo, err := os.Lstat(dir)
	absent := os.IsNotExist(err)
	observed := map[string]os.FileInfo{}
	if !absent {
		if err != nil || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0700 || !securityHistoryOwned(dirInfo) {
			return o, bad
		}
		lockPath := filepath.Join(dir, "journal.lock")
		lock, e := lockExistingEvidence(lockPath)
		if e != nil {
			return o, bad
		}
		defer lock.Close()
		st, e := lock.Stat()
		if e != nil || st.Size() != 0 {
			return o, bad
		}
		observed[lockPath] = st
		o.JournalPresent = true
		for _, f := range []struct {
			suffix  string
			limit   int64
			present *bool
		}{
			{".proposal.json", reviewHistoryMaxRecord, &o.ProposalPresent},
			{".intent.json", reviewJournalMaxRecord, &o.IntentPresent},
			{".outcome.json", reviewJournalMaxRecord, &o.OutcomePresent},
		} {
			path := filepath.Join(dir, version+f.suffix)
			st, e := os.Lstat(path)
			if os.IsNotExist(e) {
				observed[path] = nil
				continue
			}
			if e != nil || !validSecurityHistoryFile(st) || st.Size() > f.limit {
				return o, bad
			}
			// Presence only, including empty/partial receipts. Do not interpret
			// their contents or call this journal healthy.
			observed[path] = st
			*f.present = true
		}
	}
	if !a.persistMu.TryLock() {
		return o, bad
	}
	defer a.persistMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	err = a.scanAuditEvidence(ctx, true, func(_ string, raw []byte) error {
		var row auditEntry
		if json.Unmarshal(raw, &row) != nil || row.Time == "" || row.Action == "" {
			return bad
		}
		if !strings.HasPrefix(row.Action, "policy_review.") && !strings.HasPrefix(row.Action, "rbac.site.virtual_patch.") {
			return nil
		}
		matches := 0
		for _, field := range strings.Fields(row.Detail) {
			if field == "version="+version {
				matches++
			}
		}
		if matches == 0 {
			return nil
		}
		b, e := json.Marshal(row)
		if matches != 1 || e != nil || !bytes.Equal(b, raw) || (!validPolicyReviewAudit(row, row.Action, row.Detail) && !((row.Action == breakGlassReviewReconciled || row.Action == "policy_review.author_revoked") && validBreakGlassAudit(row, row.Action, row.Detail))) || (strings.HasPrefix(row.Action, "rbac.site.virtual_patch.") && !scopeOIDCUser(row.User)) {
			return bad
		}
		// Count observations, not verified unique transaction proofs. No
		// terminal IDs are emitted as recovery authority by this endpoint.
		switch row.Action {
		case "policy_review.apply_intent", "policy_review.single_actor_apply_intent":
			o.GenericIntents++
		case "rbac.site.virtual_patch.intent":
			o.ScopedIntents++
		case "policy_review.applied", "policy_review.intent_expired_or_session_revoked":
			o.GenericTerminals++
		case "rbac.site.virtual_patch.applied":
			o.ScopedTerminals++
		default:
			o.OtherRows++
		}
		return nil
	}, nil)
	if err != nil {
		return o, bad
	}
	current, err := os.Lstat(dir)
	if absent {
		if !os.IsNotExist(err) {
			return o, bad
		}
	} else {
		if err != nil || !os.SameFile(dirInfo, current) || current.Mode() != dirInfo.Mode() || !securityHistoryOwned(current) {
			return o, bad
		}
		for path, prior := range observed {
			st, e := os.Lstat(path)
			if prior == nil && os.IsNotExist(e) {
				continue
			}
			if e != nil || !sameAuditHistoryObservation(prior, st) || !securityHistoryOwned(st) {
				return o, bad
			}
		}
	}
	if ctx.Err() != nil {
		return o, bad
	}
	o.classify()
	return o, nil
}

// Optional exact-version observation on the existing history GET, even for a
// version absent from the snapshot list. Same named global MFA admin authority
// as the existing reconciliation route; no new mutation or route.
func (a *adminServer) handleReviewDisposition(w http.ResponseWriter, r *http.Request, version string) {
	if !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "named global MFA administrator required", 403)
		return
	}
	o, err := observeReviewDisposition(r.Context(), a.audit, a.srv.configPath, version)
	if err != nil || r.Context().Err() != nil {
		http.Error(w, "retained evidence unavailable or ambiguous; preserve evidence, do not replay", 503)
		return
	}
	if !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "named global MFA administrator required", 403)
		return
	}
	writeJSON(w, o)
}

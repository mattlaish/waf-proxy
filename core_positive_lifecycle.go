package main

import (
	"net/http"
	"reflect"
	"strings"
	"time"
)

// Lifecycle uses existing detached store methods and the existing transaction
// marker. Crossing the enforcement boundary requires an isolated, explicit
// mode decision; exact field exception and history rollback use explicit review.
// Input and governance base are approved; timestamps are assigned at commit.
type corePositiveLifecycleRequest struct {
	Preview          bool                              `json:"preview"`
	BaseSHA          string                            `json:"base_sha256,omitempty"`
	InputSHA         string                            `json:"input_sha256,omitempty"`
	Mode             string                            `json:"mode,omitempty"`
	BlockStatus      int                               `json:"block_status,omitempty"`
	ProfileVersionID string                            `json:"profile_version_id,omitempty"`
	Reason           string                            `json:"reason,omitempty"`
	ViolationType    string                            `json:"violation_type,omitempty"`
	Field            string                            `json:"field,omitempty"`
	ExpiresAt        string                            `json:"expires_at,omitempty"`
	Enabled          *bool                             `json:"enabled,omitempty"`
	HistoryIndex     *int                              `json:"history_index,omitempty"`
	HistoryRevision  *PositiveSchemaDeploymentRevision `json:"history_revision,omitempty"`
}

func corePositiveLifecycleInput(q corePositiveLifecycleRequest, kind, op, exception, binding string) string {
	q.Preview, q.BaseSHA, q.InputSHA = false, "", ""
	return investigationHash(struct {
		Request                             corePositiveLifecycleRequest
		Kind, Operation, Exception, Binding string
	}{q, kind, op, exception, binding})
}

func corePositiveLifecycleCandidate(base positiveSchemaStateFile, q corePositiveLifecycleRequest, kind, op, exception, actor string, now time.Time) (positiveSchemaStateFile, PositiveSchemaProfileVersion, error) {
	bad := func() (positiveSchemaStateFile, PositiveSchemaProfileVersion, error) {
		return positiveSchemaStateFile{}, PositiveSchemaProfileVersion{}, errInvestigationUncertain
	}
	if base.Pending != nil || validateCorePositiveState(base) != nil {
		return bad()
	}
	d, ok := base.Deployments[op]
	if !ok || (d.Mode == positiveSchemaModeEnforce && kind != "mode" && kind != "rollback" && kind != "toggle" && kind != "exception") {
		return bad()
	}
	profile, ok := base.Profiles[d.ProfileVersionID]
	if !ok {
		return bad()
	}
	if q.Reason == "" || strings.TrimSpace(q.Reason) != q.Reason || len(q.Reason) > 512 || strings.ContainsAny(q.Reason, "\x00\r\n") {
		return bad()
	}
	// Reject unused parameters, not silently accept malformed cross-action input.
	if kind != "mode" && (q.Mode != "" || q.BlockStatus != 0) || kind != "activate" && kind != "exception" && q.ProfileVersionID != "" || kind != "exception" && (q.ViolationType != "" || q.Field != "" || q.ExpiresAt != "") || kind != "toggle" && q.Enabled != nil {
		return bad()
	}
	if (q.HistoryIndex == nil) != (q.HistoryRevision == nil) || kind != "rollback" && q.HistoryIndex != nil {
		return bad()
	}
	tmp := newPositiveSchemaStore()
	tmp.coreAdoptLocked(base)
	var err error
	switch kind {
	case "activate":
		if q.ProfileVersionID == d.ProfileVersionID {
			return bad()
		}
		// An earlier profile must not silently regain its enabled exception.
		// A legacy unversioned exception also cannot cross a profile change.
		for _, ex := range base.Exceptions {
			if ex.OperationID == op && ex.Enabled && (ex.ProfileVersionID == "" || ex.ProfileVersionID == q.ProfileVersionID) {
				return bad()
			}
		}
		_, err = tmp.activate(op, q.ProfileVersionID, actor, q.Reason)
	case "mode":
		if q.Mode == d.Mode || q.BlockStatus != d.BlockStatus || !validPositiveModeTransition(d.Mode, q.Mode) {
			return bad()
		}
		if q.Mode == positiveSchemaModeEnforce {
			if d.Mode != positiveSchemaModeDetect || corePositiveHasEnabledException(base, op) {
				return bad()
			}
		}
		// Do not allow an explicit enforcement rollback to skip DETECT.
		if d.Mode == positiveSchemaModeEnforce && q.Mode != positiveSchemaModeDetect {
			return bad()
		}
		_, err = tmp.setMode(op, q.Mode, actor, q.Reason, q.BlockStatus)
	case "rollback":
		if q.HistoryIndex != nil {
			// Select an exact retained revision without walking or consuming
			// intervening history. In addition to advisory restoration, permit
			// the already-supported DETECT -> prior ENFORCE transition against
			// an explicit retained revision. Never lower active enforcement or
			// revive an exception through this indexed operation.
			i := *q.HistoryIndex
			if i < 0 || i >= len(d.History) || (d.Mode != positiveSchemaModeLearn && d.Mode != positiveSchemaModeDetect) || corePositiveHasEnabledException(base, op) {
				return bad()
			}
			prior := d.History[i]
			advisoryRestore := prior.Mode == d.Mode && prior.ProfileVersionID != d.ProfileVersionID
			blockingRestore := d.Mode == positiveSchemaModeDetect && prior.Mode == positiveSchemaModeEnforce
			if investigationHash(prior) != investigationHash(*q.HistoryRevision) || (!advisoryRestore && !blockingRestore) || prior.BlockStatus != d.BlockStatus || prior.ChangedAt.IsZero() {
				return bad()
			}
			if target, exists := base.Profiles[prior.ProfileVersionID]; !exists || target.OperationID != op {
				return bad()
			}
			// Existing bounded deployment history retains the outgoing state.
			// The normal append limit applies; no historical approval is copied.
			tmp.mu.Lock()
			restored := pushPositiveHistory(tmp.deployments[op], actor, q.Reason)
			restored.ProfileVersionID = prior.ProfileVersionID
			restored.Mode = prior.Mode
			restored.UpdatedAt, restored.UpdatedBy = now.UTC(), actor
			tmp.deployments[op] = restored
			tmp.rebuildRuntimeLocked()
			tmp.mu.Unlock()
			break
		}
		if len(d.History) == 0 {
			return bad()
		}
		prior := d.History[len(d.History)-1]
		// Exact historical rollback, never a caller-supplied arbitrary target.
		if _, exists := base.Profiles[prior.ProfileVersionID]; !exists || prior.BlockStatus != d.BlockStatus {
			return bad()
		}
		if prior.Mode == positiveSchemaModeEnforce && (d.Mode != positiveSchemaModeDetect || corePositiveHasEnabledException(base, op)) {
			return bad()
		}
		if d.Mode == positiveSchemaModeEnforce && prior.Mode != positiveSchemaModeDetect {
			return bad()
		}
		// Profile changes must not reactivate historical exceptions.
		if prior.ProfileVersionID != d.ProfileVersionID && corePositiveHasEnabledException(base, op) {
			return bad()
		}
		_, err = tmp.rollback(op, actor, q.Reason)
	case "exception":
		expiry, e := time.Parse(time.RFC3339, q.ExpiresAt)
		if e != nil || !expiry.After(now) || expiry.After(now.Add(24*time.Hour)) || q.ProfileVersionID != d.ProfileVersionID || q.ViolationType == "" || !validPositiveViolationType(q.ViolationType) {
			return bad()
		}
		// Enforced exceptions must be limited to validation of one known field,
		// never transport/body limits, malformed input, or content-type checks.
		if d.Mode == positiveSchemaModeEnforce {
			switch q.ViolationType {
			case "TYPE_MISMATCH", "FORMAT_MISMATCH", "ENUM_MISMATCH", "REQUIRED_FIELD_MISSING":
			default:
				return bad()
			}
		}
		// A field-specific exception must identify an actual field in the active
		// version, never an empty or global selector. No exception reactivation.
		found := false
		for _, f := range profile.Fields {
			if q.Field == f.Location+"|"+f.Path {
				found = true
				break
			}
		}
		if !found {
			return bad()
		}
		_, err = tmp.addException(PositiveSchemaException{OperationID: op, ProfileVersionID: q.ProfileVersionID, ViolationType: q.ViolationType, Field: q.Field, Reason: q.Reason, ExpiresAt: &expiry, CreatedBy: actor})
	case "toggle":
		ex, exists := base.Exceptions[exception]
		if !exists || ex.OperationID != op || !ex.Enabled || q.Enabled == nil || *q.Enabled {
			return bad()
		}
		_, err = tmp.setExceptionEnabled(exception, false)
	default:
		return bad()
	}
	if err != nil {
		return bad()
	}
	next := tmp.coreSnapshotLocked()
	if validateCorePositiveState(next) != nil || !reflect.DeepEqual(base.Profiles, next.Profiles) || !reflect.DeepEqual(base.VersionsByOperation, next.VersionsByOperation) {
		return bad()
	}
	for id, prior := range base.Deployments {
		if id != op && !reflect.DeepEqual(prior, next.Deployments[id]) {
			return bad()
		}
	}
	for id, prior := range base.Exceptions {
		if id != exception && !reflect.DeepEqual(prior, next.Exceptions[id]) {
			return bad()
		}
	}
	if next.Deployments[op].Mode == positiveSchemaModeEnforce && !(kind == "mode" && q.Mode == positiveSchemaModeEnforce || (kind == "toggle" || kind == "exception") && d.Mode == positiveSchemaModeEnforce || kind == "rollback") {
		return bad()
	}
	// Bind the prior immutable profile in the same existing marker shape. It is
	// historical profile provenance, not a claim of a fresh candidate approval.
	return next, profile, nil
}

func (a *adminServer) handleCorePositiveLifecycle(w http.ResponseWriter, r *http.Request, kind string) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.positiveSchema == nil || a.srv.apiOps == nil || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q corePositiveLifecycleRequest
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	if !reviewJSON(w, r, &q, 1<<14) {
		return
	}
	if q.Preview && (q.BaseSHA != "" || q.InputSHA != "") || !q.Preview && (!scopeDigest(q.BaseSHA) || !scopeDigest(q.InputSHA)) {
		http.Error(w, "exact preview required", 422)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, roleAdmin) || !a.coreStoreReady("positive_schema") {
		http.Error(w, "authority unavailable", 503)
		return
	}
	s := a.srv.positiveSchema
	opID, exception := r.PathValue("operation_id"), r.PathValue("exception_id")
	if kind == "toggle" {
		s.mu.RLock()
		opID = s.exceptions[exception].OperationID
		s.mu.RUnlock()
	}
	if !validSequenceOperationID(opID) {
		http.Error(w, "operation unavailable", 404)
		return
	}
	op, ok := a.srv.apiOps.get(opID)
	rt := a.srv.rt.Load()
	_, binding, active := siteScopeBinding(rt.cfg, op.Site)
	if !ok || !active || op.Ignored || op.ID != apiOperationID(op.Site, op.Method, op.Path) {
		http.Error(w, "current endpoint binding required", 422)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	base := s.coreSnapshotLocked()
	// Exclude changing violation telemetry only from preview; actual full state
	// is included in the prepared/published digests under the store lock.
	prior := base.Profiles[base.Deployments[opID].ProfileVersionID]
	profileSHA := investigationHash(prior)
	reviewBase := corePositiveReviewDigest(base, profileSHA, binding)
	input := corePositiveLifecycleInput(q, kind, opID, exception, binding)
	if !q.Preview && (q.BaseSHA != reviewBase || q.InputSHA != input) {
		http.Error(w, "preview changed", 409)
		return
	}
	next, profile, err := corePositiveLifecycleCandidate(base, q, kind, opID, exception, policyReviewActor(who(r)), time.Now().UTC())
	if err != nil {
		http.Error(w, "lifecycle candidate refused", 422)
		return
	}
	if q.Preview {
		if !a.apiGovernanceIdentity(r, roleAdmin) || r.Context().Err() != nil {
			http.Error(w, "authority unavailable", 403)
			return
		}
		writeJSON(w, map[string]any{"base_sha256": reviewBase, "input_sha256": input, "operation_id": opID, "action": kind, "result_mode": next.Deployments[opID].Mode, "result_profile_id": next.Deployments[opID].ProfileVersionID, "history_index": q.HistoryIndex, "history_revision": q.HistoryRevision})
		return
	}
	p := corePositivePending{Kind: kind, Phase: "prepared", Actor: policyReviewActor(who(r)), BaseSHA: corePositiveStateDigest(base), InputSHA: input, ResultSHA: corePositiveStateDigest(next), OperationID: opID, CandidateID: profile.CandidateID, CandidateSHA: profileSHA, Binding: binding}
	if a.commitCorePositive(w, r, s, base, next, p, roleAdmin) {
		writeJSON(w, map[string]any{"committed": true, "operation_id": opID, "action": kind, "deployment": next.Deployments[opID]})
	}
}

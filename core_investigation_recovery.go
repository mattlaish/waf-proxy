package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

// One marker in the existing BOLA/sequence state snapshot, not a second
// journal. The state format advances to 2 so older binaries cannot ignore it.
type investigationPending struct {
	Phase         string `json:"phase,omitempty"`
	BaseSHA       string `json:"base_sha256,omitempty"`
	Key           string `json:"key"`
	EvidenceID    string `json:"evidence_id"`
	Kind          string `json:"kind"`
	EvidenceSHA   string `json:"evidence_sha256"`
	Revision      string `json:"prior_revision"`
	State         string `json:"state"`
	Reason        string `json:"reason"`
	Actor         string `json:"actor"`
	IntentID      string `json:"intent_id"`
	ResultSHA     string `json:"result_sha256"`
	PolicyHistory bool   `json:"policy_history,omitempty"`
}

func validInvestigationKey(kind, key, id string) bool {
	b, e := hex.DecodeString(id)
	if e != nil || len(b) != 20 || hex.EncodeToString(b) != id {
		return false
	}
	return (kind == "BOLA" && key == id) || (kind == "SEQUENCE" && key == sequenceInvestigationKey(id))
}
func (p investigationPending) intentDetail() string {
	detail := fmt.Sprintf("kind=%s id=%s evidence=%s revision=%s state=%s reason=%s", p.Kind, p.EvidenceID, p.EvidenceSHA, p.Revision, p.State, p.Reason)
	if p.Phase != "" {
		detail += " base=" + p.BaseSHA
	}
	if p.Kind == "BOLA_POLICY" {
		detail += " candidate=" + p.ResultSHA
	}
	return detail
}
func (p investigationPending) terminalDetail() string {
	return p.intentDetail() + " intent=" + p.IntentID + " result=" + p.ResultSHA
}
func (p investigationPending) matches(row BOLAEvidenceReview) bool {
	return validInvestigationKey(p.Kind, p.Key, p.EvidenceID) && validPolicyReviewActor(p.Actor) && validDeliveryEventID(p.IntentID) && scopeDigest(p.ResultSHA) && validInvestigationChange(investigationChange{State: p.State, ReasonCode: p.Reason, EvidenceSHA256: p.EvidenceSHA, ReviewRevision: p.Revision}) && row.CandidateID == p.Key && row.EvidenceKind == p.Kind && row.EvidenceSHA256 == p.EvidenceSHA && row.Reviewer == p.Actor && row.State == p.State && row.ReasonCode == p.Reason && validBOLAEvidenceReview(row, row.UpdatedAt) && investigationHash(row) == p.ResultSHA
}
func validateBOLAPolicyHistory(rows []bolaPolicyPredecessor) error {
	if len(rows) > bolaPolicyMaxHistory {
		return errInvestigationUncertain
	}
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		p := row.Prior
		if !validDeliveryEventID(row.IntentID) || seen[row.IntentID] || !scopeDigest(row.PriorSHA) || investigationHash(p) != row.PriorSHA || !validBOLAPolicy(p, p.UpdatedAt) || bolaPolicyID(p.OperationID, p.LocatorID, p.CandidateType, p.MinConfidence) != p.ID {
			return errInvestigationUncertain
		}
		if (row.Mutation == "DELETE" && row.ReplacementSHA != "") || (row.Mutation == "UPSERT" && !scopeDigest(row.ReplacementSHA)) || (row.Mutation != "DELETE" && row.Mutation != "UPSERT") {
			return errInvestigationUncertain
		}
		seen[row.IntentID] = true
	}
	return nil
}

func validateInvestigationPending(v bolaPolicyStateFile) error {
	if validateBOLAPolicyHistory(v.PolicyHistory) != nil || (len(v.PolicyHistory) != 0 && v.Version != bolaPolicyHistoryVersion && v.Version != bolaPolicyHistoryPendingVersion) || (v.Version == bolaPolicyHistoryVersion && len(v.PolicyHistory) == 0) {
		return errInvestigationUncertain
	}
	if v.Pending == nil {
		if v.Version == bolaPolicyPendingVersion || v.Version == bolaPolicyHistoryPendingVersion {
			return errInvestigationUncertain
		}
		return nil
	}
	p := v.Pending
	if v.Version == bolaPolicyPendingVersion || v.Version == bolaPolicyHistoryPendingVersion || p.Kind == "BOLA_POLICY" {
		return validatePolicyMutationPending(v)
	}
	if p.PolicyHistory || !((v.Version == 2 && scopeOIDCUser(p.Actor) && p.Phase == "" && p.BaseSHA == "") || ((v.Version == bolaPolicyStateVersion || v.Version == bolaPolicyHistoryVersion) && (p.Phase == "prepared" || p.Phase == "reserved" || p.Phase == "published") && scopeDigest(p.BaseSHA))) || len(v.Reviews) > bolaReviewMaxRecords || len(v.Policies) > bolaPolicyMaxRules || !validInvestigationKey(p.Kind, p.Key, p.EvidenceID) || !validPolicyReviewActor(p.Actor) || !validDeliveryEventID(p.IntentID) || !scopeDigest(p.ResultSHA) || !validInvestigationChange(investigationChange{State: p.State, ReasonCode: p.Reason, EvidenceSHA256: p.EvidenceSHA, ReviewRevision: p.Revision}) {
		return errInvestigationUncertain
	}
	if (p.Phase == "prepared" || p.Phase == "reserved") && investigationPreparedDigest(v) != p.BaseSHA {
		return errInvestigationUncertain
	}
	found := 0
	seen := map[string]bool{}
	for _, row := range v.Reviews {
		if seen[row.CandidateID] {
			return errInvestigationUncertain
		}
		seen[row.CandidateID] = true
		if row.CandidateID == v.Pending.Key {
			if ((p.Phase == "prepared" || p.Phase == "reserved") && investigationHash(row) != p.Revision) || ((p.Phase != "prepared" && p.Phase != "reserved") && !p.matches(row)) {
				return errInvestigationUncertain
			}
			found++
		}
	}
	if (p.Phase == "prepared" || p.Phase == "reserved") && p.Revision == "" && found == 0 {
		return nil
	}
	if found != 1 {
		return errInvestigationUncertain
	}
	return nil
}

// Policy CRUD uses the same retained investigation snapshot and recovery
// authority. A distinct typed marker binds the complete image, not only a row.
// No replay or historical policy reconstruction is authorized by its hashes.
func validatePolicyMutationPending(v bolaPolicyStateFile) error {
	p := v.Pending
	if p == nil || !((v.Version == bolaPolicyPendingVersion && !p.PolicyHistory) || (v.Version == bolaPolicyHistoryPendingVersion && p.PolicyHistory)) || p.Kind != "BOLA_POLICY" ||
		p.Key != p.EvidenceID || !validPolicyReviewActor(p.Actor) || !validDeliveryEventID(p.IntentID) ||
		!scopeDigest(p.BaseSHA) || !scopeDigest(p.ResultSHA) || p.BaseSHA == p.ResultSHA ||
		!scopeDigest(p.EvidenceSHA) || (p.Revision != "" && !scopeDigest(p.Revision)) ||
		p.Reason != "" || (p.State != "UPSERT" && p.State != "DELETE") ||
		(p.Phase != "reserved" && p.Phase != "prepared" && p.Phase != "published") ||
		v.Saved.IsZero() || validateCapturedInvestigationKeys(v) != nil {
		return errInvestigationUncertain
	}
	raw, err := hex.DecodeString(p.Key)
	if err != nil || len(raw) != 20 || hex.EncodeToString(raw) != p.Key {
		return errInvestigationUncertain
	}
	var rowHash string
	for _, row := range v.Policies {
		if !validBOLAPolicy(row, row.UpdatedAt) || bolaPolicyID(row.OperationID, row.LocatorID, row.CandidateType, row.MinConfidence) != row.ID {
			return errInvestigationUncertain
		}
		if row.ID == p.Key {
			rowHash = investigationHash(row)
		}
	}
	for _, row := range v.Reviews {
		if !validBOLAEvidenceReview(row, row.UpdatedAt) {
			return errInvestigationUncertain
		}
	}
	if p.State == "DELETE" && (p.Revision == "" || p.EvidenceSHA != p.Revision) {
		return errInvestigationUncertain
	}
	// A published replacement/deletion must carry its exact predecessor in the
	// same image; cancellation must not fabricate a history entry.
	if p.PolicyHistory {
		found := 0
		for _, row := range v.PolicyHistory {
			if row.IntentID != p.IntentID {
				continue
			}
			found++
			if row.Prior.ID != p.Key || row.PriorSHA != p.Revision || row.Mutation != p.State || (p.State == "UPSERT" && row.ReplacementSHA != p.EvidenceSHA) {
				return errInvestigationUncertain
			}
		}
		want := 0
		if p.Phase == "published" && p.Revision != "" {
			want = 1
		}
		if found != want {
			return errInvestigationUncertain
		}
	}
	observed := investigationPreparedDigest(v)
	if p.Phase == "published" {
		if observed != p.ResultSHA || (p.State == "UPSERT" && rowHash != p.EvidenceSHA) || (p.State == "DELETE" && rowHash != "") {
			return errInvestigationUncertain
		}
	} else if observed != p.BaseSHA || rowHash != p.Revision {
		return errInvestigationUncertain
	}
	return nil
}

// Exact persisted marker readback uses the same typed decoder and custody
// checks as the existing recovery path. Caller owns the Store lock.
func (s *bolaPolicyStore) confirmPolicyMutationLocked(configPath string) error {
	_, err := s.confirmPolicyMutationImageLocked(configPath)
	return err
}

func (s *bolaPolicyStore) confirmPolicyMutationImageLocked(configPath string) ([]byte, error) {
	state := s.investigationSnapshotLocked()
	expected := investigationPreparedDigest(state)
	if !scopeDigest(expected) {
		return nil, errInvestigationUncertain
	}
	var confirmed []byte
	err := confirmPublishedCoreState(apiSecurityStatePath(configPath, "api-bola-policy.json"), func(raw []byte) bool {
		var disk bolaPolicyStateFile
		if json.Unmarshal(raw, &disk) != nil || disk.Version != state.Version || investigationPreparedDigest(disk) != expected || validateInvestigationPending(disk) != nil {
			return false
		}
		if state.Pending == nil {
			if disk.Pending != nil {
				return false
			}
		} else if disk.Pending == nil || *disk.Pending != *state.Pending {
			return false
		}
		confirmed = append([]byte(nil), raw...)
		return true
	})
	if err != nil {
		return nil, err
	}
	return confirmed, nil
}

// All candidate construction and publication shares the existing autosave and
// investigation mutex. An uncertain operation remains fenced, including review
// projection; no policy authority is added by this transaction preparation.
func (s *bolaPolicyStore) commitPolicyMutation(configPath string, req BOLAPolicy, ttl time.Duration, deleteID string, locators *objectLocatorStore, actor string, audit func(string, string, string) auditEntry, authorize func() bool) (BOLAPolicy, error) {
	var zero BOLAPolicy
	if s == nil || audit == nil || authorize == nil || !validPolicyReviewActor(actor) || configPath == "" {
		return zero, errInvestigationConflict
	}
	if deleteID == "" {
		var err error
		req, ttl, err = s.normalizePolicyRequest(req, ttl, locators)
		if err != nil {
			return zero, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.persistenceUncertain || s.pending != nil || s.runtimeMismatchFence {
		return zero, errInvestigationUncertain
	}
	if !authorize() {
		return zero, errInvestigationConflict
	}
	now := s.now().UTC()
	// Management must not retire unrelated policies or evidence. Only create
	// an enabled REVIEW rule at a previously unused policy identity.
	if deleteID == "" && (req.Action != bolaPolicyActionReview || !req.Enabled) {
		return zero, errInvestigationConflict
	}
	var next BOLAPolicy
	var prior *BOLAPolicy
	operation := "UPSERT"
	if deleteID != "" {
		operation = "DELETE"
		prior = s.policies[deleteID]
		if prior == nil {
			return zero, errInvestigationConflict
		}
		next = *prior
		// Removal is deliberately limited to a live suppression rule.
		// Removing a REVIEW rule could expose a different suppression rule.
		if next.Action != bolaPolicyActionSuppress || !next.Enabled || !validBOLAPolicy(next, now) || next.ID != deleteID || bolaPolicyID(next.OperationID, next.LocatorID, next.CandidateType, next.MinConfidence) != next.ID {
			return zero, errInvestigationConflict
		}
	} else {
		var err error
		next, err = s.preparePolicyLocked(req, ttl, now)
		if err != nil {
			return zero, err
		}
		prior = s.policies[next.ID]
		if prior != nil {
			return zero, errInvestigationConflict
		}
	}
	base := s.investigationSnapshotLocked()
	candidate := base
	candidate.Policies = make([]BOLAPolicy, 0, len(base.Policies)+1)
	for _, row := range base.Policies {
		if row.ID != next.ID {
			candidate.Policies = append(candidate.Policies, row)
		}
	}
	if operation == "UPSERT" {
		candidate.Policies = append(candidate.Policies, next)
	}
	p := investigationPending{Phase: "reserved", BaseSHA: investigationPreparedDigest(base), Key: next.ID, EvidenceID: next.ID, Kind: "BOLA_POLICY", EvidenceSHA: investigationHash(next), State: operation, Actor: actor, PolicyHistory: true}
	if prior != nil {
		p.Revision = investigationHash(*prior)
	}
	id, err := newDeliveryEventID()
	if err != nil || !validDeliveryEventID(id) {
		return zero, errInvestigationUncertain
	}
	p.IntentID = id
	if prior != nil {
		if len(base.PolicyHistory) >= bolaPolicyMaxHistory {
			return zero, errInvestigationConflict
		}
		row := bolaPolicyPredecessor{IntentID: id, Mutation: operation, Prior: *prior, PriorSHA: p.Revision}
		if operation == "UPSERT" {
			row.ReplacementSHA = p.EvidenceSHA
		}
		candidate.PolicyHistory = append(append([]bolaPolicyPredecessor(nil), base.PolicyHistory...), row)
	}
	p.ResultSHA = investigationPreparedDigest(candidate)
	base.Version, base.Pending = bolaPolicyHistoryPendingVersion, &p
	published := p
	published.Phase = "published"
	candidate.Version, candidate.Pending = bolaPolicyHistoryPendingVersion, &published
	if validatePolicyMutationPending(base) != nil || validatePolicyMutationPending(candidate) != nil || !authorize() {
		return zero, errInvestigationConflict
	}
	// Refuse a known oversized historical successor before reserving an
	// on-disk marker. The writer still enforces the actual serialized limit.
	for _, image := range []bolaPolicyStateFile{base, candidate} {
		raw, encodeErr := json.MarshalIndent(image, "", "  ")
		if encodeErr != nil || len(raw) > packageAPIStateMax {
			return zero, errInvestigationConflict
		}
	}
	// Require a matching settled disk image before reserving either limited
	// management operation. A known predecessor may checkpoint the current
	// observation under the same Store mutex; unknown bytes are not overwritten.
	var priorImage []byte
	path := apiSecurityStatePath(configPath, "api-bola-policy.json")
	confirmExact := func(raw []byte) bool {
		return len(raw) > 0 && confirmPublishedCoreState(path, func(observed []byte) bool { return bytes.Equal(raw, observed) }) == nil
	}
	priorImage, err = s.checkpointInvestigationLocked(configPath, authorize)
	if err != nil || !authorize() || !confirmExact(priorImage) {
		return zero, errInvestigationConflict
	}
	s.pending = &p
	if err = s.writeInvestigationSnapshotLocked(configPath); err != nil {
		if s.persistenceUncertain || errors.Is(err, errStateDirectorySync) || !confirmExact(priorImage) {
			s.persistenceUncertain = true
		} else {
			s.pending = nil
		}
		return zero, err
	}
	s.persistenceUncertain = true
	reservedImage, confirmErr := s.confirmPolicyMutationImageLocked(configPath)
	if confirmErr != nil || !authorize() {
		return zero, errInvestigationUncertain
	}
	intent := audit("api_investigation.intent", p.intentDetail(), p.IntentID)
	if intent.EventID != p.IntentID || intent.User != actor || !validReceiptAudit(intent, "api_investigation.intent", p.intentDetail()) || !authorize() {
		return zero, errInvestigationUncertain
	}
	// Recheck expiry at actual dispatch. Expired or revoked requests stay fenced
	// as the known reserved predecessor; recovery may cancel, never replay.
	if !next.ExpiresAt.After(s.now().UTC()) || !confirmExact(reservedImage) || !authorize() {
		return zero, errInvestigationUncertain
	}
	s.pending = &published
	oldHistory := s.policyHistory
	s.policyHistory = candidate.PolicyHistory
	if operation == "DELETE" {
		delete(s.policies, next.ID)
	} else {
		s.policies[next.ID] = &next
	}
	if err = s.writeInvestigationSnapshotLocked(configPath); err != nil {
		if !errors.Is(err, errStateDirectorySync) {
			s.pending = &p
			s.policyHistory = oldHistory
			if prior == nil {
				delete(s.policies, next.ID)
			} else {
				s.policies[next.ID] = prior
			}
		}
		return zero, err
	}
	publishedImage, confirmErr := s.confirmPolicyMutationImageLocked(configPath)
	if confirmErr != nil {
		return zero, errInvestigationUncertain
	}
	terminal := audit("api_investigation.committed", published.terminalDetail(), "")
	if terminal.User != actor || terminal.EventID == p.IntentID || !validReceiptAudit(terminal, "api_investigation.committed", published.terminalDetail()) || !confirmExact(publishedImage) {
		return zero, errInvestigationUncertain
	}
	s.pending = nil
	if err = s.writeInvestigationSnapshotLocked(configPath); err != nil || s.confirmPolicyMutationLocked(configPath) != nil {
		s.pending = &published
		return zero, errInvestigationUncertain
	}
	s.persistenceUncertain = false
	return next, nil
}

// Reuse the retained audit custody scanner. No terminal receipt is invented.
// Missing, duplicated, reordered or unavailable evidence keeps the fence.
func exactInvestigationAudit(ctx context.Context, a *auditLog, p investigationPending) error {
	return exactCoreAuditPair(ctx, a, p.Actor, p.IntentID, "api_investigation.intent", p.intentDetail(), "api_investigation.committed", p.terminalDetail())
}
func exactCoreAuditPair(ctx context.Context, a *auditLog, actor, intentID, intentAction, intentDetail, terminalAction, terminalDetail string) error {
	result := ""
	for _, field := range strings.Fields(terminalDetail) {
		if strings.HasPrefix(field, "result=") {
			if result != "" {
				return errInvestigationUncertain
			}
			result = strings.TrimPrefix(field, "result=")
		}
	}
	if !scopeDigest(result) {
		return errInvestigationUncertain
	}
	family := strings.TrimSuffix(terminalAction, ".committed")
	_, err := observeCoreRecoveryAudit(ctx, a, actor, intentID, intentAction, intentDetail, terminalAction, terminalDetail, family+".reconciled", "intent="+intentID+" result="+result, false, true)
	return err
}
func (s *bolaPolicyStore) reconcileInvestigation(configPath, expected string, proof func(investigationPending) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending
	if !s.persistenceUncertain || p == nil || p.IntentID != expected || proof == nil {
		return errInvestigationUncertain
	}
	if validateInvestigationPending(s.investigationSnapshotLocked()) != nil {
		return errInvestigationUncertain
	}
	if s.runtimeMismatchFence {
		return errInvestigationUncertain
	}
	// Reuse the existing exact-image readback for policy and evidence review. A distinct runtime/disk
	// phase requires controlled restart; never clear a different marker
	// merely because a prior receipt was observed.
	path := apiSecurityStatePath(configPath, "api-bola-policy.json")
	var before []byte
	var disk bolaPolicyStateFile
	expectedDigest := investigationPreparedDigest(s.investigationSnapshotLocked())
	if !scopeDigest(expectedDigest) || confirmPublishedCoreState(path, func(raw []byte) bool {
		if json.Unmarshal(raw, &disk) != nil || investigationPreparedDigest(disk) != expectedDigest {
			return false
		}
		if disk.Pending != nil {
			if *disk.Pending != *p || validateInvestigationPending(disk) != nil {
				return false
			}
		} else if disk.Version != settledInvestigationVersion(disk) {
			return false
		}
		before = append([]byte(nil), raw...)
		return true
	}) != nil {
		return errInvestigationUncertain
	}
	if err := proof(*p); err != nil {
		return err
	}
	if s.runtimeMismatchFence || confirmPublishedCoreState(path, func(raw []byte) bool {
		return bytes.Equal(raw, before)
	}) != nil {
		return errInvestigationUncertain
	}
	settled := before
	if disk.Pending != nil {
		disk.Pending = nil
		disk.Version = settledInvestigationVersion(disk)
		var err error
		settled, err = json.MarshalIndent(disk, "", "  ")
		if err != nil || len(settled) > packageAPIStateMax || packageDecodeAPIState("api-bola-policy.json", settled) != nil || atomicWriteJSONMode(path, disk, true, packageAPIStateMax) != nil {
			return errInvestigationUncertain
		}
	}
	if confirmPublishedCoreState(path, func(raw []byte) bool {
		var observed bolaPolicyStateFile
		return bytes.Equal(raw, settled) && json.Unmarshal(raw, &observed) == nil && observed.Pending == nil && observed.Version == settledInvestigationVersion(observed) && investigationPreparedDigest(observed) == expectedDigest
	}) != nil {
		return errInvestigationUncertain
	}
	s.confirmedImageSHA = reviewHash(settled)
	s.pending = nil
	s.persistenceUncertain = false
	s.pruneLocked(s.now().UTC())
	return nil
}
func (a *adminServer) handleInvestigationRecovery(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.apiGovernanceIdentity(r, roleAdmin) || a.srv == nil || a.srv.bolaPolicy == nil {
		http.Error(w, "forbidden or unavailable", 403)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	if r.URL.RawQuery != "" {
		// Only the fixed local observation stores are selectable. The original
		// investigation recovery request remains the empty-query lane.
		var name string
		switch r.URL.RawQuery {
		case "store=operation":
			name = "api-operations.json"
		case "store=sequence":
			name = "api-sequence.json"
		case "store=locator":
			name = "api-object-locators.json"
		default:
			http.Error(w, "invalid reconciliation request", 400)
			return
		}
		a.handleObservationRecovery(w, r, name)
		return
	}
	var req struct {
		IntentID        string `json:"intent_id"`
		ResultSHA       string `json:"result_sha256,omitempty"`
		AcceptPublished bool   `json:"accept_published_state,omitempty"`
		AcceptPrepared  bool   `json:"accept_prepared_base,omitempty"`
		BaseSHA         string `json:"base_sha256,omitempty"`
	}
	if r.Method != http.MethodGet {
		if !reviewJSON(w, r, &req, 1024) {
			return
		}
		if !validDeliveryEventID(req.IntentID) || (req.AcceptPublished && !scopeDigest(req.ResultSHA)) || (!req.AcceptPublished && req.ResultSHA != "" && (!scopeDigest(req.ResultSHA) || req.AcceptPrepared)) || (req.AcceptPrepared && (req.AcceptPublished || !scopeDigest(req.BaseSHA))) || (!req.AcceptPrepared && req.BaseSHA != "") {
			http.Error(w, "invalid reconciliation request", 400)
			return
		}
	}
	reviewer := policyReviewActor(who(r))
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, roleAdmin) || policyReviewActor(who(r)) != reviewer || r.Context().Err() != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	store := a.srv.bolaPolicy
	if r.Method == http.MethodGet {
		store.mu.RLock()
		defer store.mu.RUnlock()
		out := map[string]any{
			"persistence_uncertain":    store.persistenceUncertain,
			"pending":                  store.pending != nil,
			"runtime_adopted":          store.pending == nil && !store.runtimeMismatchFence,
			"runtime_restart_required": store.runtimeMismatchFence,
			"automatic_replay":         false,
		}
		if store.pending != nil {
			out["intent_id"] = store.pending.IntentID
			out["result_sha256"] = store.pending.ResultSHA
			out["phase"] = store.pending.Phase
			out["base_sha256"] = store.pending.BaseSHA
			if p := store.pending; p.Kind == "BOLA_POLICY" {
				out["exact_disposition_required"] = true
				out["runtime_phase"] = p.Phase
				matches := false
				reconcilable := false
				diskPhase := ""
				if a.coreStoreReady("bola_decisions") && store.persistenceUncertain && validateInvestigationPending(store.investigationSnapshotLocked()) == nil {
					raw, err := packageReadState(apiSecurityStatePath(a.srv.configPath, "api-bola-policy.json"), packageAPIStateMax, false)
					var disk bolaPolicyStateFile
					if err == nil && packageDecodeAPIState("api-bola-policy.json", raw) == nil && json.Unmarshal(raw, &disk) == nil {
						if disk.Pending != nil && validateInvestigationPending(disk) == nil && disk.Pending.Kind == "BOLA_POLICY" && disk.Pending.IntentID == p.IntentID && disk.Pending.BaseSHA == p.BaseSHA && disk.Pending.ResultSHA == p.ResultSHA && disk.Pending.Actor == p.Actor {
							diskPhase = disk.Pending.Phase
							diskExpected := disk.Pending.BaseSHA
							if diskPhase == "published" {
								diskExpected = disk.Pending.ResultSHA
							}
							if investigationPreparedDigest(disk) == diskExpected {
								reconcilable = true
								matches = diskPhase == p.Phase && *disk.Pending == *p
								out["phase"] = diskPhase
							}
						} else if disk.Pending == nil && disk.Version == settledInvestigationVersion(disk) {
							diskDigest := investigationPreparedDigest(disk)
							if diskDigest == p.BaseSHA {
								diskPhase = "clean_base"
								reconcilable = true
								matches = p.Phase == "reserved" || p.Phase == "prepared"
							} else if diskDigest == p.ResultSHA {
								diskPhase = "clean_published"
								reconcilable = true
								matches = p.Phase == "published"
							}
						}
					}
				}
				out["disk_phase"] = diskPhase
				out["disk_phase_matches"] = matches && !store.runtimeMismatchFence
				out["disk_reconcilable"] = reconcilable && matches && !store.runtimeMismatchFence
				out["runtime_adopted"] = p.Phase == "published" && reconcilable && matches && !store.runtimeMismatchFence
				out["runtime_restart_required"] = store.runtimeMismatchFence || (reconcilable && !matches)
				effPhase, _ := out["phase"].(string)
				out["published_image_matches"] = reconcilable && matches && !store.runtimeMismatchFence && (effPhase == "published" || diskPhase == "clean_published")
			}
		}
		if !a.apiGovernanceIdentity(r, roleAdmin) || policyReviewActor(who(r)) != reviewer || r.Context().Err() != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		writeJSON(w, out)
		return
	}
	rt := a.srv.rt.Load()
	dir, e := filepath.Abs(filepath.Dir(a.srv.configPath))
	if rt == nil || rt.cfg.HA.Enabled || e != nil || a.srv.configPath == "" || a.socOutbox == "" || checkRestoreHold(dir) != nil || runtimeRestoreGuard(a.socOutbox) != nil {
		http.Error(w, "recovery unavailable", 503)
		return
	}
	err := store.reconcileInvestigation(a.srv.configPath, req.IntentID, func(p investigationPending) error {
		// Policy CRUD uses the existing explicit evidence-based dispositions.
		// The typed marker binds the whole retained image, not a replay command.
		eff := p
		var diskSnapshot *bolaPolicyStateFile
		if p.Kind == "BOLA_POLICY" {
			raw, readErr := packageReadState(apiSecurityStatePath(a.srv.configPath, "api-bola-policy.json"), packageAPIStateMax, false)
			var disk bolaPolicyStateFile
			if readErr != nil || packageDecodeAPIState("api-bola-policy.json", raw) != nil || json.Unmarshal(raw, &disk) != nil {
				return errInvestigationUncertain
			}
			if disk.Pending != nil {
				if validateInvestigationPending(disk) != nil || disk.Pending.Kind != "BOLA_POLICY" || disk.Pending.IntentID != p.IntentID || disk.Pending.BaseSHA != p.BaseSHA || disk.Pending.ResultSHA != p.ResultSHA || disk.Pending.Actor != p.Actor {
					return errInvestigationUncertain
				}
				eff = *disk.Pending
				diskSnapshot = &disk
			}
			if req.AcceptPrepared {
				if (eff.Phase != "reserved" && eff.Phase != "prepared") || req.BaseSHA != eff.BaseSHA || req.ResultSHA != "" {
					return errInvestigationUncertain
				}
			} else if eff.Phase != "published" || req.ResultSHA != eff.ResultSHA {
				return errInvestigationUncertain
			}
			if eff != p {
				return errInvestigationUncertain
			}
		} else if !req.AcceptPublished && req.ResultSHA != "" {
			return errInvestigationUncertain
		}
		if req.AcceptPrepared && req.BaseSHA != eff.BaseSHA || req.AcceptPublished && req.ResultSHA != eff.ResultSHA {
			return errInvestigationUncertain
		}
		expected := investigationPreparedDigest(store.investigationSnapshotLocked())
		if diskSnapshot != nil {
			expected = investigationPreparedDigest(*diskSnapshot)
		}
		if !scopeDigest(expected) {
			return errInvestigationUncertain
		}
		observe := func() (bool, error) {
			clean := false
			err := confirmPublishedCoreState(apiSecurityStatePath(a.srv.configPath, "api-bola-policy.json"), func(raw []byte) bool {
				var disk bolaPolicyStateFile
				if json.Unmarshal(raw, &disk) != nil || investigationPreparedDigest(disk) != expected {
					return false
				}
				if disk.Pending != nil {
					return *disk.Pending == eff && validateInvestigationPending(disk) == nil
				}
				clean = disk.Version == settledInvestigationVersion(disk) && (eff.Phase == "prepared" || eff.Phase == "reserved" || eff.Phase == "published")
				return clean
			})
			return clean, err
		}
		_, err := a.recoverCoreMarker(r.Context(), reviewer, eff.Actor, eff.IntentID, "api_investigation", eff.intentDetail(), eff.terminalDetail(), eff.Phase, eff.BaseSHA, eff.ResultSHA, req.AcceptPrepared, req.AcceptPublished, observe, func() bool {
			return a.apiGovernanceIdentity(r, roleAdmin) && policyReviewActor(who(r)) == reviewer && a.coreStoreReady("bola_decisions") && r.Context().Err() == nil
		})
		return err
	})
	if err != nil {
		http.Error(w, "reconciliation refused; retain evidence and fence", 503)
		return
	}
	if !a.apiGovernanceIdentity(r, roleAdmin) || policyReviewActor(who(r)) != reviewer || r.Context().Err() != nil {
		http.Error(w, "result withheld; inspect using current authority", 403)
		return
	}
	writeJSON(w, map[string]any{"reconciled": true, "intent_id": req.IntentID, "replayed": false, "published_state_observation": req.AcceptPublished, "prepared_base_canceled": req.AcceptPrepared, "runtime_adopted": true, "runtime_restart_required": false})
}

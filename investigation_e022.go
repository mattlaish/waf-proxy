package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"time"
)

// Review metadata only. Neither these states nor their reasons are request
// authorization, ownership, exceptions, or evidence of a successful attack.
type investigationView struct {
	State                    string    `json:"state"`
	ReasonCode               string    `json:"reason_code,omitempty"`
	EvidenceSHA256           string    `json:"evidence_sha256"`
	ReviewRevision           string    `json:"review_revision"`
	ReviewedAt               time.Time `json:"reviewed_at,omitempty"`
	Reviewer                 string    `json:"reviewer,omitempty"`
	Reopened                 bool      `json:"reopened"`
	Scope                    string    `json:"scope"`
	Explanation              string    `json:"explanation,omitempty"`
	AuthorizationEstablished bool      `json:"authorization_established"`
	PersistenceUncertain     bool      `json:"persistence_uncertain,omitempty"`
}

type investigationChange struct {
	State          string `json:"state"`
	ReasonCode     string `json:"reason_code"`
	EvidenceSHA256 string `json:"evidence_sha256"`
	ReviewRevision string `json:"review_revision"`
}

type sequenceInvestigationView struct {
	SequenceViolation
	Investigation investigationView `json:"investigation"`
}

func investigationHash(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return reviewHash(b)
}

// Separate namespace in the existing bounded review map, not a second store.
func sequenceInvestigationKey(id string) string {
	return reviewHash([]byte("e022-sequence-review\x00" + id))[:40]
}

func projectInvestigation(kind, digest string, r *BOLAEvidenceReview) investigationView {
	v := investigationView{State: bolaWorkflowOpen, EvidenceSHA256: digest, Scope: "node_local_observation_only"}
	if r == nil {
		return v
	}
	v.ReviewRevision = investigationHash(*r)
	v.ReviewedAt = r.UpdatedAt
	v.Reviewer = r.Reviewer
	// Legacy reviews were not bound to the complete observed evidence. Treat
	// them as requiring review rather than silently carrying closure forward.
	if digest == "" || r.EvidenceKind != kind || r.EvidenceSHA256 != digest {
		v.Reopened = r.State != bolaWorkflowOpen
		return v
	}
	v.State, v.ReasonCode = r.State, r.ReasonCode
	return v
}

// Caller holds store.mu. Do not display a possibly committed closure as
// authoritative after a local persistence or terminal-audit failure.
func (s *bolaPolicyStore) projectStoredInvestigation(kind, digest string, r *BOLAEvidenceReview) investigationView {
	if s != nil && (s.persistenceUncertain || s.runtimeMismatchFence || s.pending != nil) {
		v := projectInvestigation(kind, digest, nil)
		v.PersistenceUncertain = true
		return v
	}
	return projectInvestigation(kind, digest, r)
}

func investigationExplanation(t string) string {
	switch t {
	case bolaCandidateIdentityDivergence:
		return "Observed access differs from a learned repeated identity-object relationship; ownership is unknown."
	case bolaCandidateTenantDivergence:
		return "Observed tenant relationship differs from the learned baseline; cross-tenant authorization is unknown."
	case bolaCandidateEnumeration:
		return "Many distinct objects were observed within the bounded window; legitimate bulk access is possible."
	case sequenceAnomalyUnknownTransition:
		return "Transition was not observed in the mature model."
	case sequenceAnomalyPrerequisiteSkipped:
		return "An expected preceding operation was not observed in this session."
	case sequenceAnomalyUnexpectedEntryPoint:
		return "Entry operation differs from the mature workflow baseline."
	case sequenceAnomalySequenceReversal:
		return "Observed transition reverses a learned workflow relationship."
	case sequenceAnomalyAbnormalRepetition:
		return "Observed repeated operation exceeds the learned repetition pattern."
	case sequenceAnomalyWorkflowDivergence:
		return "Observed workflow differs from a high-confidence learned transition."
	default:
		return "Observation requires investigation; authorization is not established."
	}
}
func (s *bolaPolicyStore) sequenceInvestigationViews(rows []SequenceViolation) []sequenceInvestigationView {
	out := make([]sequenceInvestigationView, 0, len(rows))
	if s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.pruneLocked(s.now().UTC())
	}
	for _, row := range rows {
		var review *BOLAEvidenceReview
		if s != nil {
			review = s.reviews[sequenceInvestigationKey(row.ID)]
		}
		view := s.projectStoredInvestigation("SEQUENCE", investigationHash(row), review)
		view.Explanation = investigationExplanation(row.Type)
		out = append(out, sequenceInvestigationView{row, view})
	}
	return out
}

func validInvestigationChange(c investigationChange) bool {
	if !scopeDigest(c.EvidenceSHA256) || (c.ReviewRevision != "" && !scopeDigest(c.ReviewRevision)) {
		return false
	}
	switch c.State {
	case bolaWorkflowOpen:
		return c.ReasonCode == ""
	case bolaWorkflowAcknowledged:
		return c.ReasonCode == "INVESTIGATING" || c.ReasonCode == "CONFIRMED_OBSERVATION"
	case bolaWorkflowDismissed:
		return c.ReasonCode == "FALSE_POSITIVE" || c.ReasonCode == "EXPECTED_SHARED_RESOURCE" || c.ReasonCode == "TEST_TRAFFIC" || c.ReasonCode == "OTHER_REVIEWED"
	case bolaWorkflowResolved:
		return c.ReasonCode == "FIX_DEPLOYED" || c.ReasonCode == "OTHER_REVIEWED"
	}
	return false
}

var errInvestigationConflict = errors.New("evidence or review changed; refresh")
var errInvestigationUncertain = errors.New("investigation state or audit outcome uncertain")

// Serialize against the existing policy autosave; only publish a successful
// review after the existing atomic JSON writer returns success. This is not a
// cross-store transaction with the audit log or power-loss durability proof.
func (s *bolaPolicyStore) commitInvestigation(configPath, kind, key, evidenceID, digest, actor string, count uint64, seen time.Time, c investigationChange, audit func(string, string, string) auditEntry, authorize ...func() bool) (BOLAEvidenceReview, error) {
	var zero BOLAEvidenceReview
	if s == nil || !validInvestigationChange(c) || !validPolicyReviewActor(actor) || count == 0 || seen.IsZero() || !validInvestigationKey(kind, key, evidenceID) {
		return zero, errInvestigationConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.persistenceUncertain || s.runtimeMismatchFence || s.pending != nil {
		return zero, errInvestigationUncertain
	}
	now := s.now().UTC()
	s.pruneLocked(now)
	old := s.reviews[key]
	if old != nil && old.EvidenceKind != "" && old.EvidenceKind != kind {
		return zero, errInvestigationConflict
	}
	view := projectInvestigation(kind, digest, old)
	if c.EvidenceSHA256 != digest || c.ReviewRevision != view.ReviewRevision || (old == nil && len(s.reviews) >= bolaReviewMaxRecords) {
		return zero, errInvestigationConflict
	}
	if audit == nil {
		return zero, errors.New("review audit unavailable")
	}
	row := BOLAEvidenceReview{CandidateID: key, EvidenceKind: kind, EvidenceSHA256: digest, Reviewer: actor, State: c.State, ReasonCode: c.ReasonCode, EvidenceCountAtReview: count, CandidateLastSeen: seen, UpdatedAt: now, ExpiresAt: now.Add(bolaReviewDefaultTTL)}
	pending := investigationPending{Phase: "prepared", BaseSHA: investigationPreparedDigest(s.investigationSnapshotLocked()), Key: key, EvidenceID: evidenceID, Kind: kind, EvidenceSHA: digest, Revision: c.ReviewRevision, State: c.State, Reason: c.ReasonCode, Actor: actor, ResultSHA: investigationHash(row)}
	if !scopeDigest(pending.BaseSHA) || !coreDispatchAuthorized(authorize) {
		return zero, errInvestigationConflict
	}
	reservedID, idErr := newDeliveryEventID()
	if idErr != nil || !validDeliveryEventID(reservedID) {
		return zero, errInvestigationUncertain
	}
	pending.IntentID = reservedID
	pending.Phase = "reserved"
	priorImage, err := s.checkpointInvestigationLocked(configPath, func() bool { return coreDispatchAuthorized(authorize) })
	if err != nil || !coreDispatchAuthorized(authorize) {
		return zero, errInvestigationUncertain
	}
	path := apiSecurityStatePath(configPath, "api-bola-policy.json")
	confirmExact := func(raw []byte) bool {
		return len(raw) > 0 && confirmPublishedCoreState(path, func(observed []byte) bool { return bytes.Equal(raw, observed) }) == nil
	}
	if !confirmExact(priorImage) {
		s.persistenceUncertain = true
		return zero, errInvestigationUncertain
	}
	s.pending = &pending
	if err := s.writeInvestigationSnapshotLocked(configPath); err != nil {
		if s.persistenceUncertain || errors.Is(err, errStateDirectorySync) || !confirmExact(priorImage) {
			s.persistenceUncertain = true
		} else {
			s.pending = nil
		}
		return zero, err
	}
	s.persistenceUncertain = true
	reservedImage, err := s.confirmPolicyMutationImageLocked(configPath)
	if err != nil || !coreDispatchAuthorized(authorize) {
		return zero, errInvestigationUncertain
	}
	intent := audit("api_investigation.intent", pending.intentDetail(), pending.IntentID)
	if intent.EventID != pending.IntentID || intent.User != actor || !validReceiptAudit(intent, "api_investigation.intent", pending.intentDetail()) {
		return zero, errInvestigationUncertain
	}
	if !coreDispatchAuthorized(authorize) || !confirmExact(reservedImage) {
		return zero, errInvestigationUncertain
	}
	published := pending
	published.Phase = "published"
	s.pending = &published
	s.reviews[key] = &row
	if err := s.writeInvestigationSnapshotLocked(configPath); err != nil {
		if !errors.Is(err, errStateDirectorySync) {
			s.pending = &pending
			if old == nil {
				delete(s.reviews, key)
			} else {
				s.reviews[key] = old
			}
		}
		return zero, err
	}
	pending = published
	publishedImage, err := s.confirmPolicyMutationImageLocked(configPath)
	if err != nil {
		return zero, errInvestigationUncertain
	}
	// Marker and candidate are now durable in the same snapshot. Never publish
	// authoritative closure until exact terminal audit and marker clearing commit.
	terminal := audit("api_investigation.committed", pending.terminalDetail(), "")
	if terminal.User != actor || terminal.EventID == pending.IntentID || !validReceiptAudit(terminal, "api_investigation.committed", pending.terminalDetail()) || !confirmExact(publishedImage) {
		s.persistenceUncertain = true
		return zero, errInvestigationUncertain
	}
	s.pending = nil
	if err := s.writeInvestigationSnapshotLocked(configPath); err != nil {
		s.pending = &pending
		s.persistenceUncertain = true
		return zero, errInvestigationUncertain
	}
	s.persistenceUncertain = false
	return row, nil
}

func (a *adminServer) handleSequenceEvidenceWorkflow(w http.ResponseWriter, r *http.Request) {
	a.handleInvestigationWorkflow(w, r, "SEQUENCE", r.PathValue("violation_id"))
}

func (a *adminServer) handleInvestigationWorkflow(w http.ResponseWriter, r *http.Request, kind, id string) {
	oidcHeaders(w)
	// Explicitly admitted metadata-only writes still require named global MFA;
	// service, scoped, emergency/break-glass and HA writes remain denied.
	if !a.apiGovernanceIdentity(r, roleReviewer) {
		http.Error(w, "forbidden", 403)
		return
	}
	if _, err := hex.DecodeString(id); len(id) != 40 || err != nil || r.URL.RawQuery != "" {
		http.Error(w, "invalid evidence identifier", 400)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	var c investigationChange
	if err != nil || validateBoundedAPIJSON(raw, false, 2, 8) != nil || !exactScopeFields(raw, "state", "reason_code", "evidence_sha256", "review_revision") || json.Unmarshal(raw, &c) != nil || !validInvestigationChange(c) {
		http.Error(w, "invalid investigation request", 400)
		return
	}
	if a.srv == nil || a.srv.bolaPolicy == nil {
		http.Error(w, "investigation unavailable", 503)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	rt := a.srv.rt.Load()
	if !a.apiGovernanceIdentity(r, roleReviewer) || rt == nil || rt.cfg.HA.Enabled {
		http.Error(w, "investigation writes unavailable", 403)
		return
	}
	dir, err := filepath.Abs(filepath.Dir(a.srv.configPath))
	if err != nil || a.srv.configPath == "" || a.socOutbox == "" || checkRestoreHold(dir) != nil || runtimeRestoreGuard(a.socOutbox) != nil {
		http.Error(w, "investigation state unavailable", 503)
		return
	}
	key, digest := id, ""
	var count uint64
	var seen time.Time
	switch kind {
	case "BOLA":
		if row, ok := candidateByID(a.srv.bolaCandidates, id); ok {
			digest = investigationHash(row)
			count = row.EvidenceCount
			seen = row.LastSeen
		}
	case "SEQUENCE":
		if a.srv.sequence != nil {
			for _, row := range a.srv.sequence.snapshot().Violations {
				if row.ID == id {
					if digest != "" {
						http.Error(w, "ambiguous evidence", 409)
						return
					}
					digest = investigationHash(row)
					count = 1
					seen = row.Time
				}
			}
		}
		key = sequenceInvestigationKey(id)
	default:
		http.Error(w, "invalid evidence kind", 400)
		return
	}
	if digest == "" {
		http.Error(w, "evidence not found or expired", 404)
		return
	}
	actor := policyReviewActor(who(r))
	row, err := a.srv.bolaPolicy.commitInvestigation(a.srv.configPath, kind, key, id, digest, actor, count, seen, c, func(action, detail, reservedID string) auditEntry {
		if r.Context().Err() != nil || !a.apiGovernanceIdentity(r, roleReviewer) || a.audit == nil {
			return auditEntry{}
		}
		if reservedID != "" {
			return a.audit.addReservedEntry(actor, action, detail, reservedID, nil)
		}
		return a.audit.addEntry(actor, action, detail)
	}, func() bool { return r.Context().Err() == nil && a.apiGovernanceIdentity(r, roleReviewer) })
	if errors.Is(err, errInvestigationConflict) {
		http.Error(w, "evidence or review changed; refresh", 409)
		return
	}
	if err != nil {
		http.Error(w, "investigation persistence unavailable or uncertain; inspect state before retry", 503)
		return
	}
	writeJSON(w, projectInvestigation(kind, digest, &row))
}

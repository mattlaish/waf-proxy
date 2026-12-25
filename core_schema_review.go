package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"time"
)

const schemaReviewStateVersion = 3

// Exact advisory schema review only. This never activates a positive-schema
// policy, changes an API/GraphQL enforcement setting or calls an LLM.
type schemaReviewPending struct {
	Phase       string `json:"phase,omitempty"`
	BaseSHA     string `json:"base_sha256,omitempty"`
	CandidateID string `json:"candidate_id"`
	PriorSHA    string `json:"prior_sha256"`
	Decision    string `json:"decision"`
	Actor       string `json:"actor"`
	IntentID    string `json:"intent_id"`
	ResultSHA   string `json:"result_sha256"`
}

func (p schemaReviewPending) intentDetail() string {
	detail := fmt.Sprintf("candidate=%s prior=%s decision=%s", p.CandidateID, p.PriorSHA, p.Decision)
	if p.Phase != "" {
		detail += " base=" + p.BaseSHA
	}
	return detail
}
func (p schemaReviewPending) terminalDetail() string {
	return p.intentDetail() + " intent=" + p.IntentID + " result=" + p.ResultSHA
}
func validSchemaReviewID(id string) bool {
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == 16 && hex.EncodeToString(b) == id
}
func (p schemaReviewPending) matches(c *SchemaCandidate) bool {
	if c == nil || c.Review == nil || !validSchemaReviewID(p.CandidateID) || !scopeDigest(p.PriorSHA) || !scopeDigest(p.ResultSHA) || !validPolicyReviewActor(p.Actor) || !validDeliveryEventID(p.IntentID) || c.ID != p.CandidateID || c.Review.Source != "operator" || c.Review.CandidateVersion != c.Version || investigationHash(cloneSchemaCandidate(c)) != p.ResultSHA {
		return false
	}
	return (p.Decision == "approve" && c.Status == "REVIEWED" && c.Review.Recommendation == "approved") || (p.Decision == "return_to_candidate" && c.Status == "CANDIDATE" && c.Review.Recommendation == "returned_to_candidate")
}
func validateSchemaReviewPending(v schemaStateFile) error {
	if v.Pending == nil {
		return nil
	}
	p := v.Pending
	if !((v.Version == 2 && scopeOIDCUser(p.Actor) && p.Phase == "" && p.BaseSHA == "") || (v.Version == schemaReviewStateVersion && (p.Phase == "prepared" || p.Phase == "reserved" || p.Phase == "published") && scopeDigest(p.BaseSHA))) || !validSchemaReviewID(p.CandidateID) || !scopeDigest(p.PriorSHA) || !scopeDigest(p.ResultSHA) || !validPolicyReviewActor(p.Actor) || !validDeliveryEventID(p.IntentID) || (p.Decision != "approve" && p.Decision != "return_to_candidate") {
		return errInvestigationUncertain
	}
	if (p.Phase == "prepared" || p.Phase == "reserved") && schemaPreparedDigest(v) != p.BaseSHA {
		return errInvestigationUncertain
	}
	count := 0
	seen := map[string]bool{}
	for _, c := range v.Candidates {
		if c == nil || c.ID == "" || seen[c.ID] {
			return errInvestigationUncertain
		}
		seen[c.ID] = true
		if c.ID == v.Pending.CandidateID {
			if ((p.Phase == "prepared" || p.Phase == "reserved") && investigationHash(cloneSchemaCandidate(c)) != p.PriorSHA) || ((p.Phase != "prepared" && p.Phase != "reserved") && !p.matches(c)) {
				return errInvestigationUncertain
			}
			count++
		}
	}
	if count != 1 {
		return errInvestigationUncertain
	}
	return nil
}
func (s *schemaStore) projectSchemaCandidateLocked(c *SchemaCandidate) *SchemaCandidate {
	cp := cloneSchemaCandidate(c)
	if cp != nil && s.reviewUncertain && (s.pending == nil || s.pending.CandidateID == cp.ID) {
		if cp.Status == "REVIEWED" {
			cp.Status = "CANDIDATE"
		}
		cp.Review = nil
	}
	return cp
}

// All reviewed writes and periodic saves share saveMu. The observation lock
// remains held across this bounded management transaction. This may delay
// passive learning; no request-blocking authority is added.
func (s *schemaStore) writeExactSchemaSnapshotLocked(configPath string) error {
	state := s.persistenceSnapshotLocked()
	state.Version = schemaReviewStateVersion
	if s.pending != nil && s.pending.Phase == "" {
		state.Version = 2
	}
	state.Saved = time.Now().UTC()
	return atomicWriteJSONMode(apiSecurityStatePath(configPath, "api-schema.json"), state, true, packageAPIStateMax)
}
func (s *schemaStore) commitExactSchemaReview(configPath, id, revision, decision, actor string, audit func(string, string, string) auditEntry, authorize ...func() bool) (*SchemaCandidate, error) {
	if !validSchemaReviewID(id) || !scopeDigest(revision) || !validPolicyReviewActor(actor) || audit == nil {
		return nil, errInvestigationConflict
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil || s.reviewUncertain {
		return nil, errInvestigationUncertain
	}
	old := s.candidates[id]
	if old == nil || investigationHash(cloneSchemaCandidate(old)) != revision {
		return nil, errInvestigationConflict
	}
	next := cloneSchemaCandidate(old)
	now := time.Now().UTC()
	var status, recommendation string
	switch decision {
	case "approve":
		if old.Status != "CANDIDATE" && old.Status != "REVIEWED" {
			return nil, errInvestigationConflict
		}
		status = "REVIEWED"
		recommendation = "approved"
	case "return_to_candidate":
		if old.Status != "REVIEWED" {
			return nil, errInvestigationConflict
		}
		status = "CANDIDATE"
		recommendation = "returned_to_candidate"
	default:
		return nil, errInvestigationConflict
	}
	next.Status = status
	next.UpdatedAt = now
	next.Review = &SchemaReviewRecommendation{Recommendation: recommendation, Confidence: 100, Reason: "exact operator review", ReviewedAt: now, Source: "operator", CandidateVersion: next.Version}
	p := schemaReviewPending{Phase: "prepared", BaseSHA: schemaPreparedDigest(s.persistenceSnapshotLocked()), CandidateID: id, PriorSHA: revision, Decision: decision, Actor: actor, ResultSHA: investigationHash(cloneSchemaCandidate(next))}
	if !scopeDigest(p.BaseSHA) || !coreDispatchAuthorized(authorize) {
		return nil, errInvestigationConflict
	}
	reservedID, idErr := newDeliveryEventID()
	if idErr != nil || !validDeliveryEventID(reservedID) {
		return nil, errInvestigationUncertain
	}
	p.IntentID = reservedID
	p.Phase = "reserved"
	s.pending = &p
	if err := s.writeExactSchemaSnapshotLocked(configPath); err != nil {
		if errors.Is(err, errStateDirectorySync) {
			s.reviewUncertain = true
		} else {
			s.pending = nil
		}
		return nil, err
	}
	s.reviewUncertain = true
	intent := audit("api_schema_review.intent", p.intentDetail(), p.IntentID)
	if intent.EventID != p.IntentID || intent.User != actor || !validReceiptAudit(intent, "api_schema_review.intent", p.intentDetail()) {
		return nil, errInvestigationUncertain
	}
	if !coreDispatchAuthorized(authorize) {
		return nil, errInvestigationUncertain
	}
	published := p
	published.Phase = "published"
	s.pending = &published
	s.candidates[id] = next
	if err := s.writeExactSchemaSnapshotLocked(configPath); err != nil {
		if !errors.Is(err, errStateDirectorySync) {
			s.pending = &p
			s.candidates[id] = old
		}
		return nil, err
	}
	p = published
	end := audit("api_schema_review.committed", p.terminalDetail(), "")
	if end.User != actor || end.EventID == p.IntentID || !validReceiptAudit(end, "api_schema_review.committed", p.terminalDetail()) {
		s.reviewUncertain = true
		return nil, errInvestigationUncertain
	}
	s.pending = nil
	if err := s.writeExactSchemaSnapshotLocked(configPath); err != nil {
		s.pending = &p
		s.reviewUncertain = true
		return nil, errInvestigationUncertain
	}
	s.reviewUncertain = false
	return cloneSchemaCandidate(next), nil
}
func (s *schemaStore) reconcileExactSchemaReview(configPath, id string, proof func(schemaReviewPending) error) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending
	if !s.reviewUncertain || p == nil || p.IntentID != id || proof == nil {
		return errInvestigationUncertain
	}
	v := s.persistenceSnapshotLocked()
	v.Version = schemaReviewStateVersion
	if p.Phase == "" {
		v.Version = 2
	}
	if validateSchemaReviewPending(v) != nil {
		return errInvestigationUncertain
	}
	if err := proof(*p); err != nil {
		return err
	}
	s.pending = nil
	if err := s.writeExactSchemaSnapshotLocked(configPath); err != nil {
		s.pending = p
		return errInvestigationUncertain
	}
	if p.Phase != "" {
		expected := schemaPreparedDigest(s.persistenceSnapshotLocked())
		if !scopeDigest(expected) || confirmPublishedCoreState(apiSecurityStatePath(configPath, "api-schema.json"), func(raw []byte) bool {
			var disk schemaStateFile
			return json.Unmarshal(raw, &disk) == nil && disk.Version == schemaReviewStateVersion && disk.Pending == nil && schemaPreparedDigest(disk) == expected
		}) != nil {
			s.pending = p
			return errInvestigationUncertain
		}
	}
	s.reviewUncertain = false
	return nil
}

// A dedicated API governance admission, not an expansion of the OIDC-only
// reviewIdentity used by scoped operations, upload, websocket or fleet.
func (a *adminServer) apiGovernanceIdentity(r *http.Request, min string) bool {
	return a.policyReviewIdentity(r, min)
}

func (a *adminServer) coreReviewStoreReady() bool {
	rt := a.srv.rt.Load()
	dir, err := filepath.Abs(filepath.Dir(a.srv.configPath))
	return rt != nil && !rt.cfg.HA.Enabled && err == nil && a.srv.configPath != "" && a.socOutbox != "" && checkRestoreHold(dir) == nil && runtimeRestoreGuard(a.socOutbox) == nil
}
func (a *adminServer) handleSchemaReviewRecovery(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.schema == nil || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	var q struct {
		IntentID        string `json:"intent_id"`
		ResultSHA       string `json:"result_sha256,omitempty"`
		AcceptPublished bool   `json:"accept_published_state,omitempty"`
		AcceptPrepared  bool   `json:"accept_prepared_base,omitempty"`
		BaseSHA         string `json:"base_sha256,omitempty"`
	}
	if r.Method != http.MethodGet {
		if !reviewJSON(w, r, &q, 1024) {
			return
		}
		if !validDeliveryEventID(q.IntentID) || (q.AcceptPublished && !scopeDigest(q.ResultSHA)) || (!q.AcceptPublished && q.ResultSHA != "") || (q.AcceptPrepared && (q.AcceptPublished || !scopeDigest(q.BaseSHA))) || (!q.AcceptPrepared && q.BaseSHA != "") {
			http.Error(w, "invalid intent", 400)
			return
		}
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	s := a.srv.schema
	if r.Method == http.MethodGet {
		s.mu.RLock()
		defer s.mu.RUnlock()
		v := map[string]any{"persistence_uncertain": s.reviewUncertain, "pending": s.pending != nil, "automatic_replay": false}
		if s.pending != nil {
			v["intent_id"] = s.pending.IntentID
			v["result_sha256"] = s.pending.ResultSHA
			v["phase"] = s.pending.Phase
			v["base_sha256"] = s.pending.BaseSHA
		}
		writeJSON(w, v)
		return
	}
	if !a.coreStoreReady("schema_reviews") {
		http.Error(w, "recovery unavailable", 503)
		return
	}
	err := s.reconcileExactSchemaReview(a.srv.configPath, q.IntentID, func(p schemaReviewPending) error {
		if q.AcceptPrepared && q.BaseSHA != p.BaseSHA || q.AcceptPublished && q.ResultSHA != p.ResultSHA {
			return errInvestigationUncertain
		}
		expected := schemaPreparedDigest(s.persistenceSnapshotLocked())
		if !scopeDigest(expected) {
			return errInvestigationUncertain
		}
		observe := func() (bool, error) {
			clean := false
			err := confirmPublishedCoreState(apiSecurityStatePath(a.srv.configPath, "api-schema.json"), func(raw []byte) bool {
				var disk schemaStateFile
				if json.Unmarshal(raw, &disk) != nil || schemaPreparedDigest(disk) != expected {
					return false
				}
				if disk.Pending != nil {
					return *disk.Pending == p && validateSchemaReviewPending(disk) == nil
				}
				clean = disk.Version == schemaReviewStateVersion && (p.Phase == "prepared" || p.Phase == "reserved" || p.Phase == "published")
				return clean
			})
			return clean, err
		}
		_, err := a.recoverCoreMarker(r.Context(), policyReviewActor(who(r)), p.Actor, p.IntentID, "api_schema_review", p.intentDetail(), p.terminalDetail(), p.Phase, p.BaseSHA, p.ResultSHA, q.AcceptPrepared, q.AcceptPublished, observe, func() bool {
			return a.apiGovernanceIdentity(r, roleAdmin) && a.coreStoreReady("schema_reviews") && r.Context().Err() == nil
		})
		return err
	})
	if err != nil {
		http.Error(w, "reconciliation refused; retain evidence and fence", 503)
		return
	}
	writeJSON(w, map[string]any{"reconciled": true, "intent_id": q.IntentID, "replayed": false, "published_state_observation": q.AcceptPublished, "prepared_base_canceled": q.AcceptPrepared})
}

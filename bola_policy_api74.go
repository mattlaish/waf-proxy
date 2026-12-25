package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	bolaPolicyStateVersion = 3
	// V4 retains the earlier unresolved policy CRUD marker. V5 stores
	// predecessor history, V6 the new pending publication. Older binaries
	// must refuse history rather than discard it during their next save.
	bolaPolicyPendingVersion        = 4 // legacy unsealed policy marker
	bolaPolicyHistoryVersion        = 5
	bolaPolicyHistoryPendingVersion = 6
	bolaPolicyMaxHistory            = 4096
	bolaPolicyMaxRules              = 1024
	bolaReviewMaxRecords            = 4096
	bolaPolicyDefaultTTL            = 30 * 24 * time.Hour
	bolaPolicyMaxTTL                = 180 * 24 * time.Hour
	bolaReviewDefaultTTL            = 30 * 24 * time.Hour

	bolaPolicyActionReview   = "REVIEW"
	bolaPolicyActionSuppress = "SUPPRESS"

	bolaWorkflowOpen         = "OPEN"
	bolaWorkflowAcknowledged = "ACKNOWLEDGED"
	bolaWorkflowDismissed    = "DISMISSED"
	bolaWorkflowResolved     = "RESOLVED"
)

var bolaWorkflowReasonCodes = map[string]struct{}{
	"":                         {},
	"INVESTIGATING":            {},
	"CONFIRMED_OBSERVATION":    {},
	"EXPECTED_SHARED_RESOURCE": {},
	"AUTHORIZED_CROSS_TENANT":  {},
	"TEST_TRAFFIC":             {},
	"FALSE_POSITIVE":           {},
	"FIX_DEPLOYED":             {},
	"OTHER_REVIEWED":           {},
}

// BOLAPolicy is an evidence-handling policy, not a request authorization or
// enforcement policy. It can make API-7.3 candidates visible for review or
// suppress them from the actionable queue, but it never writes BLOCK/DENY/403
// decisions into the request path.
type BOLAPolicy struct {
	ID            string    `json:"id"`
	OperationID   string    `json:"operation_id"`
	LocatorID     string    `json:"locator_id,omitempty"`
	CandidateType string    `json:"candidate_type,omitempty"`
	MinConfidence string    `json:"min_confidence"`
	Action        string    `json:"action"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// BOLAEvidenceReview is bounded operator workflow metadata. It references only
// an API-7.3 candidate ID and enumerated reason code; it does not accept free-
// text notes or raw identity/object selectors.
type BOLAEvidenceReview struct {
	CandidateID           string    `json:"candidate_id"`
	EvidenceKind          string    `json:"evidence_kind,omitempty"`
	EvidenceSHA256        string    `json:"evidence_sha256,omitempty"`
	Reviewer              string    `json:"reviewer,omitempty"`
	State                 string    `json:"state"`
	ReasonCode            string    `json:"reason_code,omitempty"`
	EvidenceCountAtReview uint64    `json:"evidence_count_at_review"`
	CandidateLastSeen     time.Time `json:"candidate_last_seen"`
	UpdatedAt             time.Time `json:"updated_at"`
	ExpiresAt             time.Time `json:"expires_at"`
}

type BOLAEvidenceView struct {
	Candidate       BOLACandidate     `json:"candidate"`
	Policy          *BOLAPolicy       `json:"policy,omitempty"`
	EffectiveAction string            `json:"effective_action"`
	WorkflowState   string            `json:"workflow_state"`
	ReasonCode      string            `json:"reason_code,omitempty"`
	Reopened        bool              `json:"reopened"`
	Suppressed      bool              `json:"suppressed"`
	ReviewedAt      time.Time         `json:"reviewed_at,omitempty"`
	Investigation   investigationView `json:"investigation"`
}

type BOLAPolicyStatus struct {
	PolicyCount                int  `json:"policy_count"`
	ReviewCount                int  `json:"review_count"`
	SequenceReviewCount        int  `json:"sequence_review_count"`
	EvidenceCount              int  `json:"evidence_count"`
	SuppressedCount            int  `json:"suppressed_count"`
	ReopenedCount              int  `json:"reopened_count"`
	MaxPolicies                int  `json:"max_policies"`
	MaxReviews                 int  `json:"max_reviews"`
	InferenceBlocking          bool `json:"inference_blocking"`
	PersistenceUncertain       bool `json:"persistence_uncertain"`
	RetainedPolicyPredecessors int  `json:"retained_policy_predecessors"`
	MaxPolicyPredecessors      int  `json:"max_policy_predecessors"`
}

// A retained predecessor is evidence of the published replacement/removal, not
// a new active policy or a substitute for an original terminal Audit.
type bolaPolicyPredecessor struct {
	IntentID       string     `json:"intent_id"`
	Mutation       string     `json:"mutation"`
	Prior          BOLAPolicy `json:"prior"`
	PriorSHA       string     `json:"prior_sha256"`
	ReplacementSHA string     `json:"replacement_sha256,omitempty"`
}

type bolaPolicyStateFile struct {
	Version       int                     `json:"version"`
	Saved         time.Time               `json:"saved"`
	Policies      []BOLAPolicy            `json:"policies"`
	Reviews       []BOLAEvidenceReview    `json:"reviews"`
	Pending       *investigationPending   `json:"pending,omitempty"`
	PolicyHistory []bolaPolicyPredecessor `json:"policy_history,omitempty"`
}

type bolaPolicyStore struct {
	mu                   sync.RWMutex
	policies             map[string]*BOLAPolicy
	reviews              map[string]*BOLAEvidenceReview
	now                  func() time.Time
	persistenceUncertain bool // guarded by mu; no autosave after an uncertain commit
	runtimeMismatchFence bool // guarded by mu; reconciled disk phase differs from runtime
	pending              *investigationPending
	confirmedImageSHA     string // guarded by mu; exact last loaded or durably confirmed image
	policyHistory        []bolaPolicyPredecessor
}

func newBOLAPolicyStore() *bolaPolicyStore {
	return &bolaPolicyStore{
		policies: map[string]*BOLAPolicy{},
		reviews:  map[string]*BOLAEvidenceReview{},
		now:      func() time.Time { return time.Now().UTC() },
	}
}

func bolaPolicyID(operationID, locatorID, candidateType, minConfidence string) string {
	h := sha256.Sum256([]byte("api74-bola-policy\x00" + operationID + "\x00" + locatorID + "\x00" + candidateType + "\x00" + minConfidence))
	return hex.EncodeToString(h[:20])
}

func validBOLACandidateType(v string) bool {
	return v == "" || v == bolaCandidateIdentityDivergence || v == bolaCandidateTenantDivergence || v == bolaCandidateEnumeration
}

func validBOLAConfidence(v string) bool {
	return v == bolaConfidenceMedium || v == bolaConfidenceHigh
}

func confidenceRank(v string) int {
	switch v {
	case bolaConfidenceHigh:
		return 2
	case bolaConfidenceMedium:
		return 1
	default:
		return 0
	}
}

func validBOLAPolicy(p BOLAPolicy, now time.Time) bool {
	if len(p.ID) != 40 || !validSequenceOperationID(p.OperationID) || (p.LocatorID != "" && len(p.LocatorID) != 32) ||
		!validBOLACandidateType(p.CandidateType) || !validBOLAConfidence(p.MinConfidence) ||
		(p.Action != bolaPolicyActionReview && p.Action != bolaPolicyActionSuppress) || p.CreatedAt.IsZero() || p.UpdatedAt.IsZero() || !p.ExpiresAt.After(now) {
		return false
	}
	for _, digest := range []string{p.ID, p.OperationID, p.LocatorID} {
		if digest == "" {
			continue
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return false
		}
	}
	return !p.ExpiresAt.After(p.UpdatedAt.Add(bolaPolicyMaxTTL + time.Second))
}

func validBOLAWorkflowState(v string) bool {
	return v == bolaWorkflowOpen || v == bolaWorkflowAcknowledged || v == bolaWorkflowDismissed || v == bolaWorkflowResolved
}

func validBOLAEvidenceReview(v BOLAEvidenceReview, now time.Time) bool {
	if len(v.CandidateID) != 40 || !validBOLAWorkflowState(v.State) || v.EvidenceCountAtReview == 0 || v.CandidateLastSeen.IsZero() || v.UpdatedAt.IsZero() || !v.ExpiresAt.After(now) {
		return false
	}
	if _, ok := bolaWorkflowReasonCodes[v.ReasonCode]; !ok {
		return false
	}
	_, err := hex.DecodeString(v.CandidateID)
	if v.EvidenceKind != "" && v.EvidenceKind != "BOLA" && v.EvidenceKind != "SEQUENCE" {
		return false
	}
	if v.EvidenceSHA256 != "" && !scopeDigest(v.EvidenceSHA256) {
		return false
	}
	if v.Reviewer != "" && !validPolicyReviewActor(v.Reviewer) {
		return false
	}
	if v.EvidenceKind == "SEQUENCE" && (v.EvidenceSHA256 == "" || v.Reviewer == "") {
		return false
	}
	return err == nil
}

func (s *bolaPolicyStore) pruneLocked(now time.Time) {
	// Preserve the exact pending review or policy for reconciliation even after expiry.
	if s.persistenceUncertain || s.runtimeMismatchFence || s.pending != nil {
		return
	}
	for id, p := range s.policies {
		if p == nil || !p.ExpiresAt.After(now) {
			delete(s.policies, id)
		}
	}
	for id, r := range s.reviews {
		if r == nil || !r.ExpiresAt.After(now) {
			delete(s.reviews, id)
		}
	}
}

func (s *bolaPolicyStore) locatorBelongsToOperation(locatorID, operationID string, locators *objectLocatorStore) bool {
	if locatorID == "" {
		return true
	}
	if locators == nil {
		return false
	}
	locators.saveMu.Lock()
	defer locators.saveMu.Unlock()
	if locators.pending != nil {
		return false
	}
	locators.mu.RLock()
	defer locators.mu.RUnlock()
	row := locators.locators[locatorID]
	return row != nil && row.ID == locatorID && row.OperationID == operationID && objectLocatorID(row.OperationID, row.Location, row.Field) == locatorID && validObjectLocator(*row, locators.now())
}

func (s *bolaPolicyStore) normalizePolicyRequest(req BOLAPolicy, ttl time.Duration, locators *objectLocatorStore) (BOLAPolicy, time.Duration, error) {
	if s == nil {
		return BOLAPolicy{}, 0, errors.New("BOLA policy store unavailable")
	}
	req.OperationID = strings.TrimSpace(req.OperationID)
	req.LocatorID = strings.TrimSpace(req.LocatorID)
	req.CandidateType = strings.TrimSpace(req.CandidateType)
	req.MinConfidence = strings.TrimSpace(req.MinConfidence)
	req.Action = strings.TrimSpace(req.Action)
	if !validSequenceOperationID(req.OperationID) {
		return BOLAPolicy{}, 0, errors.New("operation_id must be a normalized API operation ID")
	}
	if req.LocatorID != "" {
		if len(req.LocatorID) != 32 {
			return BOLAPolicy{}, 0, errors.New("locator_id must be an API-7.1 locator ID")
		}
		if _, err := hex.DecodeString(req.LocatorID); err != nil || !s.locatorBelongsToOperation(req.LocatorID, req.OperationID, locators) {
			return BOLAPolicy{}, 0, errors.New("locator_id must belong to operation_id")
		}
	}
	if !validBOLACandidateType(req.CandidateType) {
		return BOLAPolicy{}, 0, errors.New("unsupported candidate_type")
	}
	if req.MinConfidence == "" {
		req.MinConfidence = bolaConfidenceMedium
	}
	if !validBOLAConfidence(req.MinConfidence) {
		return BOLAPolicy{}, 0, errors.New("min_confidence must be MEDIUM or HIGH")
	}
	if req.Action != bolaPolicyActionReview && req.Action != bolaPolicyActionSuppress {
		return BOLAPolicy{}, 0, errors.New("action must be REVIEW or SUPPRESS")
	}
	if ttl == 0 {
		ttl = bolaPolicyDefaultTTL
	}
	if ttl < time.Minute || ttl > bolaPolicyMaxTTL {
		return BOLAPolicy{}, 0, fmt.Errorf("ttl must be between 60 seconds and %d seconds", int64(bolaPolicyMaxTTL/time.Second))
	}
	return req, ttl, nil
}

// Caller holds the existing policy store lock. No live row is changed.
func (s *bolaPolicyStore) preparePolicyLocked(req BOLAPolicy, ttl time.Duration, now time.Time) (BOLAPolicy, error) {
	id := bolaPolicyID(req.OperationID, req.LocatorID, req.CandidateType, req.MinConfidence)
	prior := s.policies[id]
	var next BOLAPolicy
	if prior == nil {
		if len(s.policies) >= bolaPolicyMaxRules {
			return BOLAPolicy{}, errors.New("BOLA policy capacity reached")
		}
		next = BOLAPolicy{ID: id, OperationID: req.OperationID, LocatorID: req.LocatorID, CandidateType: req.CandidateType, MinConfidence: req.MinConfidence, CreatedAt: now}
	} else {
		if prior.ID != id || prior.OperationID != req.OperationID || prior.LocatorID != req.LocatorID || prior.CandidateType != req.CandidateType || prior.MinConfidence != req.MinConfidence {
			return BOLAPolicy{}, errors.New("policy identity inconsistent; retain existing evidence")
		}
		next = *prior
	}
	next.Action = req.Action
	next.Enabled = req.Enabled
	next.UpdatedAt = now
	next.ExpiresAt = now.Add(ttl)
	if !validBOLAPolicy(next, now) {
		return BOLAPolicy{}, errors.New("policy candidate refused")
	}
	return next, nil
}

func (s *bolaPolicyStore) upsertPolicy(req BOLAPolicy, ttl time.Duration, locators *objectLocatorStore) (BOLAPolicy, error) {
	request, ttl, err := s.normalizePolicyRequest(req, ttl, locators)
	if err != nil {
		return BOLAPolicy{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.persistenceUncertain || s.pending != nil {
		return BOLAPolicy{}, errInvestigationUncertain
	}
	now := s.now().UTC()
	s.pruneLocked(now)
	next, err := s.preparePolicyLocked(request, ttl, now)
	if err != nil {
		return BOLAPolicy{}, err
	}
	// Retained internal helper; management uses the durable transaction below.
	s.policies[next.ID] = &next
	return next, nil
}

func (s *bolaPolicyStore) deletePolicy(id string) (BOLAPolicy, error) {
	if s == nil {
		return BOLAPolicy{}, errors.New("BOLA policy store unavailable")
	}
	id = strings.TrimSpace(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.persistenceUncertain || s.pending != nil {
		return BOLAPolicy{}, errInvestigationUncertain
	}
	p := s.policies[id]
	if p == nil {
		return BOLAPolicy{}, errors.New("BOLA policy not found")
	}
	if p.ID != id || bolaPolicyID(p.OperationID, p.LocatorID, p.CandidateType, p.MinConfidence) != id {
		return BOLAPolicy{}, errors.New("policy identity inconsistent; retain existing evidence")
	}
	out := *p
	delete(s.policies, id)
	return out, nil
}

func (s *bolaPolicyStore) policiesSnapshot() []BOLAPolicy {
	if s == nil {
		return []BOLAPolicy{}
	}
	now := s.now().UTC()
	s.mu.Lock()
	s.pruneLocked(now)
	out := make([]BOLAPolicy, 0, len(s.policies))
	for _, p := range s.policies {
		out = append(out, *p)
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].OperationID != out[j].OperationID {
			return out[i].OperationID < out[j].OperationID
		}
		if out[i].LocatorID != out[j].LocatorID {
			return out[i].LocatorID < out[j].LocatorID
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func policySpecificity(p BOLAPolicy) int {
	n := 0
	if p.LocatorID != "" {
		n += 2
	}
	if p.CandidateType != "" {
		n++
	}
	return n
}

func policyMatchesCandidate(p BOLAPolicy, c BOLACandidate, now time.Time) bool {
	if !p.Enabled || !p.ExpiresAt.After(now) || p.OperationID != c.OperationID || confidenceRank(c.Confidence) < confidenceRank(p.MinConfidence) {
		return false
	}
	if p.LocatorID != "" && p.LocatorID != c.LocatorID {
		return false
	}
	return p.CandidateType == "" || p.CandidateType == c.Type
}

func (s *bolaPolicyStore) matchingPolicyLocked(c BOLACandidate, now time.Time) *BOLAPolicy {
	var best *BOLAPolicy
	for _, p := range s.policies {
		if p == nil || !policyMatchesCandidate(*p, c, now) {
			continue
		}
		if best == nil || policySpecificity(*p) > policySpecificity(*best) ||
			(policySpecificity(*p) == policySpecificity(*best) && p.UpdatedAt.After(best.UpdatedAt)) ||
			(policySpecificity(*p) == policySpecificity(*best) && p.UpdatedAt.Equal(best.UpdatedAt) && p.ID < best.ID) {
			cp := *p
			best = &cp
		}
	}
	return best
}

func (s *bolaPolicyStore) reviewCandidate(candidate BOLACandidate, state, reasonCode string) (BOLAEvidenceReview, error) {
	if s == nil {
		return BOLAEvidenceReview{}, errors.New("BOLA policy store unavailable")
	}
	state = strings.TrimSpace(state)
	reasonCode = strings.TrimSpace(reasonCode)
	if !validBOLAWorkflowState(state) {
		return BOLAEvidenceReview{}, errors.New("unsupported workflow state")
	}
	if _, ok := bolaWorkflowReasonCodes[reasonCode]; !ok {
		return BOLAEvidenceReview{}, errors.New("unsupported reason_code")
	}
	if state != bolaWorkflowOpen && reasonCode == "" {
		return BOLAEvidenceReview{}, errors.New("reason_code is required for reviewed workflow states")
	}
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.persistenceUncertain {
		return BOLAEvidenceReview{}, errInvestigationUncertain
	}
	s.pruneLocked(now)
	if _, exists := s.reviews[candidate.ID]; !exists && len(s.reviews) >= bolaReviewMaxRecords {
		return BOLAEvidenceReview{}, errors.New("BOLA review capacity reached")
	}
	r := &BOLAEvidenceReview{
		CandidateID: candidate.ID, State: state, ReasonCode: reasonCode, EvidenceKind: "BOLA", EvidenceSHA256: investigationHash(candidate),
		EvidenceCountAtReview: candidate.EvidenceCount, CandidateLastSeen: candidate.LastSeen,
		UpdatedAt: now, ExpiresAt: now.Add(bolaReviewDefaultTTL),
	}
	s.reviews[candidate.ID] = r
	return *r, nil
}

func candidateByID(store *bolaDetectionStore, id string) (BOLACandidate, bool) {
	if store == nil {
		return BOLACandidate{}, false
	}
	for _, c := range store.snapshot() {
		if c.ID == id {
			return c, true
		}
	}
	return BOLACandidate{}, false
}

func (s *bolaPolicyStore) evidenceSnapshot(candidates *bolaDetectionStore) []BOLAEvidenceView {
	if s == nil || candidates == nil {
		return []BOLAEvidenceView{}
	}
	now := s.now().UTC()
	rows := candidates.snapshot()
	s.mu.Lock()
	s.pruneLocked(now)
	out := make([]BOLAEvidenceView, 0, len(rows))
	for _, c := range rows {
		view := BOLAEvidenceView{Candidate: c, EffectiveAction: bolaPolicyActionReview, WorkflowState: bolaWorkflowOpen}
		if p := s.matchingPolicyLocked(c, now); p != nil && !s.persistenceUncertain && !s.runtimeMismatchFence && s.pending == nil {
			view.Policy = p
			view.EffectiveAction = p.Action
			view.Suppressed = p.Action == bolaPolicyActionSuppress
		}
		view.Investigation = s.projectStoredInvestigation("BOLA", investigationHash(c), s.reviews[c.ID])
		view.Investigation.Explanation = investigationExplanation(c.Type)
		view.WorkflowState = view.Investigation.State
		view.ReasonCode = view.Investigation.ReasonCode
		view.Reopened = view.Investigation.Reopened
		view.ReviewedAt = view.Investigation.ReviewedAt
		out = append(out, view)
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Suppressed != out[j].Suppressed {
			return !out[i].Suppressed
		}
		if !out[i].Candidate.LastSeen.Equal(out[j].Candidate.LastSeen) {
			return out[i].Candidate.LastSeen.After(out[j].Candidate.LastSeen)
		}
		return out[i].Candidate.ID < out[j].Candidate.ID
	})
	return out
}

func (s *bolaPolicyStore) status(candidates *bolaDetectionStore) BOLAPolicyStatus {
	evidence := s.evidenceSnapshot(candidates)
	status := BOLAPolicyStatus{EvidenceCount: len(evidence), MaxPolicies: bolaPolicyMaxRules, MaxReviews: bolaReviewMaxRecords, InferenceBlocking: false}
	for _, row := range evidence {
		if row.Suppressed {
			status.SuppressedCount++
		}
		if row.Reopened {
			status.ReopenedCount++
		}
	}
	s.mu.RLock()
	status.PersistenceUncertain = s.persistenceUncertain || s.runtimeMismatchFence || s.pending != nil
	status.PolicyCount = len(s.policies)
	status.RetainedPolicyPredecessors = len(s.policyHistory)
	status.MaxPolicyPredecessors = bolaPolicyMaxHistory
	for _, r := range s.reviews {
		if r.EvidenceKind == "SEQUENCE" {
			status.SequenceReviewCount++
		} else {
			status.ReviewCount++
		}
	}
	s.mu.RUnlock()
	return status
}

func (s *bolaPolicyStore) save(configPath string) error {
	if s == nil {
		return nil
	}
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked(configPath, now)
}

// Serialize the actual file replacement with review mutations and autosave.
func (s *bolaPolicyStore) saveLocked(configPath string, now time.Time) error {
	if s.persistenceUncertain || s.runtimeMismatchFence || s.pending != nil {
		return errInvestigationUncertain
	}
	if err := s.confirmInvestigationPredecessorLocked(configPath); err != nil {
		s.persistenceUncertain = true
		return err
	}
	s.pruneLocked(now)
	return s.writeInvestigationSnapshotLocked(configPath)
}

func (s *bolaPolicyStore) investigationSnapshotLocked() bolaPolicyStateFile {
	state := bolaPolicyStateFile{Version: bolaPolicyStateVersion, Saved: time.Now().UTC(), Policies: make([]BOLAPolicy, 0, len(s.policies)), Reviews: make([]BOLAEvidenceReview, 0, len(s.reviews)), Pending: s.pending}
	for _, p := range s.policies {
		state.Policies = append(state.Policies, *p)
	}
	for _, r := range s.reviews {
		state.Reviews = append(state.Reviews, *r)
	}
	sort.Slice(state.Policies, func(i, j int) bool { return state.Policies[i].ID < state.Policies[j].ID })
	sort.Slice(state.Reviews, func(i, j int) bool { return state.Reviews[i].CandidateID < state.Reviews[j].CandidateID })
	state.PolicyHistory = append([]bolaPolicyPredecessor(nil), s.policyHistory...)
	state.Version = settledInvestigationVersion(state)
	if s.pending != nil {
		if s.pending.Kind == "BOLA_POLICY" {
			state.Version = bolaPolicyPendingVersion
			if s.pending.PolicyHistory {
				state.Version = bolaPolicyHistoryPendingVersion
			}
		} else if s.pending.Phase == "" {
			state.Version = 2
		}
	}
	return state
}
// Caller owns mu. The existing single-writer boundary remains required;
// compare the last known exact bytes even when the preceding image is pending.
func (s *bolaPolicyStore) confirmInvestigationPredecessorLocked(configPath string) error {
	path := apiSecurityStatePath(configPath, "api-bola-policy.json")
	if s.confirmedImageSHA == "" {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return nil
		}
		return errInvestigationUncertain
	}
	if !scopeDigest(s.confirmedImageSHA) {
		return errInvestigationUncertain
	}
	return confirmPublishedCoreState(path, func(raw []byte) bool {
		return reviewHash(raw) == s.confirmedImageSHA
	})
}

func (s *bolaPolicyStore) writeInvestigationSnapshotLocked(configPath string) error {
	state := s.investigationSnapshotLocked()
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil || len(raw) > packageAPIStateMax || packageDecodeAPIState("api-bola-policy.json", raw) != nil {
		return errInvestigationUncertain
	}
	if err = s.confirmInvestigationPredecessorLocked(configPath); err != nil {
		s.persistenceUncertain = true
		return err
	}
	path := apiSecurityStatePath(configPath, "api-bola-policy.json")
	if err = atomicWriteJSONMode(path, state, true, packageAPIStateMax); err != nil {
		if errors.Is(err, errStateDirectorySync) || s.confirmInvestigationPredecessorLocked(configPath) != nil {
			s.persistenceUncertain = true
		}
		return err
	}
	if err = confirmPublishedCoreState(path, func(observed []byte) bool { return bytes.Equal(raw, observed) }); err != nil {
		s.persistenceUncertain = true
		return err
	}
	s.confirmedImageSHA = reviewHash(raw)
	return nil
}

// Save only the existing settled observation, never the management candidate.
// Unknown predecessor bytes cannot be adopted by an ordinary checkpoint.
func (s *bolaPolicyStore) checkpointInvestigationLocked(configPath string, authorize func() bool) ([]byte, error) {
	if s.pending != nil || s.persistenceUncertain || s.runtimeMismatchFence || authorize == nil || !authorize() {
		return nil, errInvestigationUncertain
	}
	if err := s.confirmInvestigationPredecessorLocked(configPath); err != nil {
		s.persistenceUncertain = true
		return nil, err
	}
	if raw, err := s.confirmPolicyMutationImageLocked(configPath); err == nil && reviewHash(raw) == s.confirmedImageSHA {
		return raw, nil
	}
	if !authorize() {
		return nil, errInvestigationConflict
	}
	if err := s.writeInvestigationSnapshotLocked(configPath); err != nil {
		return nil, err
	}
	raw, err := s.confirmPolicyMutationImageLocked(configPath)
	if err != nil || reviewHash(raw) != s.confirmedImageSHA {
		s.persistenceUncertain = true
		return nil, errInvestigationUncertain
	}
	return raw, nil
}

func (s *bolaPolicyStore) load(configPath string) error {
	if s == nil {
		return nil
	}
	var state bolaPolicyStateFile
	digest, err := readSettledObservationState(configPath, "api-bola-policy.json", &state)
	if err != nil {
		return err
	}
	if state.Version != 0 && state.Version != 1 && state.Version != 2 && state.Version != bolaPolicyStateVersion && state.Version != bolaPolicyPendingVersion && state.Version != bolaPolicyHistoryVersion && state.Version != bolaPolicyHistoryPendingVersion {
		return fmt.Errorf("unsupported BOLA policy state version %d", state.Version)
	}
	now := s.now().UTC()
	if err := validateInvestigationPending(state); err != nil {
		return err
	}
	policies := make(map[string]*BOLAPolicy)
	reviews := make(map[string]*BOLAEvidenceReview)
	seenPolicies, seenReviews := map[string]bool{}, map[string]bool{}
	if len(state.Policies) > bolaPolicyMaxRules || len(state.Reviews) > bolaReviewMaxRecords {
		return errInvestigationUncertain
	}
	for _, p := range state.Policies {
		if seenPolicies[p.ID] || !validBOLAPolicy(p, p.UpdatedAt) || bolaPolicyID(p.OperationID, p.LocatorID, p.CandidateType, p.MinConfidence) != p.ID {
			return errInvestigationUncertain
		}
		seenPolicies[p.ID] = true
		if state.Pending == nil && !p.ExpiresAt.After(now) {
			continue
		}
		cp := p
		policies[p.ID] = &cp
	}
	for _, r := range state.Reviews {
		if seenReviews[r.CandidateID] || !validBOLAEvidenceReview(r, r.UpdatedAt) {
			return errInvestigationUncertain
		}
		seenReviews[r.CandidateID] = true
		if state.Pending == nil && !r.ExpiresAt.After(now) {
			continue
		}
		cp := r
		reviews[r.CandidateID] = &cp
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policies, s.reviews = policies, reviews
	s.policyHistory = append([]bolaPolicyPredecessor(nil), state.PolicyHistory...)
	s.pending = state.Pending
	s.persistenceUncertain = s.pending != nil
	if validateInvestigationPending(s.investigationSnapshotLocked()) != nil {
		s.persistenceUncertain = true
		return errInvestigationUncertain
	}
	s.confirmedImageSHA = digest
	return nil
}

// Existing CRUD handlers use the existing global review identity and Store
// transaction. Removal is restricted to SUPPRESS; upsert only creates an
// enabled REVIEW at an unused identity. The Store is the final authority.
func (a *adminServer) runBOLAPolicyMutation(w http.ResponseWriter, r *http.Request, req BOLAPolicy, ttl time.Duration, deleteID string) (BOLAPolicy, bool) {
	var zero BOLAPolicy
	oidcHeaders(w)
	if a == nil || a.srv == nil || a.srv.bolaPolicy == nil || a.audit == nil || !a.apiGovernanceIdentity(r, roleReviewer) {
		http.Error(w, "forbidden or unavailable", 403)
		return zero, false
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	actor := policyReviewActor(who(r))
	referencesCurrent := func() bool { return true }
	authorize := func() bool {
		return r.Context().Err() == nil && a.apiGovernanceIdentity(r, roleReviewer) && policyReviewActor(who(r)) == actor && a.coreStoreReady("bola_decisions") && referencesCurrent()
	}
	if !authorize() {
		http.Error(w, "policy management unavailable", 503)
		return zero, false
	}
	// Only the BOLA upsert's actual source identities are held through its
	// existing commit. Use the existing per-store locks in operation -> locator
	// order; refuse a busy source before any Audit intent. Do not recursively
	// acquire a source RWMutex from normalizePolicyRequest: give it a detached
	// copy of the one retained locator, not a new authoritative Store.
	var locatorInput *objectLocatorStore
	if deleteID == "" {
		ops := a.srv.apiOps
		if ops == nil || !ops.saveMu.TryLock() {
			http.Error(w, "operation unavailable or busy", 409)
			return zero, false
		}
		defer ops.saveMu.Unlock()
		if !ops.mu.TryRLock() {
			http.Error(w, "operation busy", 409)
			return zero, false
		}
		defer ops.mu.RUnlock()
		id := strings.TrimSpace(req.OperationID)
		locatorID := strings.TrimSpace(req.LocatorID)
		operationCurrent := func() bool {
			row := ops.ops[id]
			return ops.pending == nil && !ops.runtimeMismatchFence && row != nil && validRetainedOperationIdentity(id, *row)
		}
		referencesCurrent = operationCurrent
		if !operationCurrent() {
			http.Error(w, "operation unavailable", 409)
			return zero, false
		}
		if locatorID != "" {
			locators := a.srv.objectLocators
			if locators == nil || !locators.saveMu.TryLock() {
				http.Error(w, "locator unavailable or busy", 409)
				return zero, false
			}
			defer locators.saveMu.Unlock()
			if !locators.mu.TryRLock() {
				http.Error(w, "locator busy", 409)
				return zero, false
			}
			defer locators.mu.RUnlock()
			referencesCurrent = func() bool {
				row := locators.locators[locatorID]
				return operationCurrent() && locators.pending == nil && !locators.runtimeMismatchFence && row != nil && row.ID == locatorID && row.OperationID == id && objectLocatorID(row.OperationID, row.Location, row.Field) == locatorID && validObjectLocator(*row, locators.now())
			}
			if !referencesCurrent() {
				http.Error(w, "locator unavailable", 409)
				return zero, false
			}
			row := cloneObjectLocator(*locators.locators[locatorID])
			locatorInput = &objectLocatorStore{locators: map[string]*ObjectLocator{locatorID: &row}, now: locators.now}
		}
	}
	reservation, err := a.audit.reserveAuditWrites(2)
	if err != nil {
		http.Error(w, "audit capacity unavailable", 503)
		return zero, false
	}
	defer a.audit.releaseAuditWrites(reservation)
	row, err := a.srv.bolaPolicy.commitPolicyMutation(a.srv.configPath, req, ttl, deleteID, locatorInput, actor, func(action, detail, id string) auditEntry {
		// Terminal evidence describes the already attempted publication; do not
		// skip it solely because the initiating session has since expired.
		var idErr error
		if id == "" {
			id, idErr = newDeliveryEventID()
		}
		return a.audit.addCapacityEntry(actor, action, detail, id, idErr, reservation)
	}, authorize)
	if err != nil {
		// No false "not performed" assertion on an uncertain durable write.
		http.Error(w, "policy mutation refused or uncertain; inspect retained recovery state before retry", 503)
		return zero, false
	}
	if !authorize() {
		// Commit may already have happened. Withhold protected result, do not
		// imply cancellation or request a replay.
		http.Error(w, "result withheld; inspect retained state with current authority", 403)
		return zero, false
	}
	return row, true
}

func decodeAPI74JSON(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func (a *adminServer) handleBOLAPolicies(w http.ResponseWriter, r *http.Request) {
	rows := a.srv.bolaPolicy.policiesSnapshot()
	a.audit.add(policyReviewActor(who(r)), "api_bola.policies_view", fmt.Sprintf("count=%d", len(rows)))
	writeJSON(w, rows)
}

func (a *adminServer) handleBOLAPolicyUpsert(w http.ResponseWriter, r *http.Request) {
	if !a.requireNamedGovernance(w, r, roleReviewer) {
		return
	}
	var req struct {
		OperationID   string `json:"operation_id"`
		LocatorID     string `json:"locator_id"`
		CandidateType string `json:"candidate_type"`
		MinConfidence string `json:"min_confidence"`
		Action        string `json:"action"`
		Enabled       bool   `json:"enabled"`
		TTLSeconds    int64  `json:"ttl_seconds"`
	}
	if r.URL.RawQuery != "" || !reviewJSON(w, r, &req, 1<<14) {
		if r.URL.RawQuery != "" {
			http.Error(w, "invalid query", 400)
		}
		return
	}
	if req.Action != bolaPolicyActionReview || !req.Enabled {
		http.Error(w, "only enabled REVIEW creation is available", http.StatusUnprocessableEntity)
		return
	}
	if req.TTLSeconds < 0 || req.TTLSeconds > int64(bolaPolicyMaxTTL/time.Second) {
		http.Error(w, "policy ttl outside allowed range", http.StatusUnprocessableEntity)
		return
	}
	p, ok := a.runBOLAPolicyMutation(w, r, BOLAPolicy{OperationID: req.OperationID, LocatorID: req.LocatorID, CandidateType: req.CandidateType, MinConfidence: req.MinConfidence, Action: req.Action, Enabled: req.Enabled}, time.Duration(req.TTLSeconds)*time.Second, "")
	if ok {
		writeJSON(w, p)
	}
}

func (a *adminServer) handleBOLAPolicyDelete(w http.ResponseWriter, r *http.Request) {
	if !a.requireNamedGovernance(w, r, roleReviewer) {
		return
	}
	id := r.PathValue("policy_id")
	raw, err := hex.DecodeString(id)
	if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || err != nil || len(raw) != 20 || hex.EncodeToString(raw) != id {
		http.Error(w, "invalid policy identifier", 400)
		return
	}
	p, ok := a.runBOLAPolicyMutation(w, r, BOLAPolicy{}, 0, id)
	if ok {
		writeJSON(w, map[string]any{"ok": true, "id": p.ID})
	}
}

func (a *adminServer) handleBOLAEvidence(w http.ResponseWriter, r *http.Request) {
	rows := a.srv.bolaPolicy.evidenceSnapshot(a.srv.bolaCandidates)
	a.audit.add(policyReviewActor(who(r)), "api_bola.evidence_view", fmt.Sprintf("count=%d", len(rows)))
	writeJSON(w, rows)
}

func (a *adminServer) handleBOLAEvidenceWorkflow(w http.ResponseWriter, r *http.Request) {
	a.handleInvestigationWorkflow(w, r, "BOLA", r.PathValue("candidate_id"))
}

func (a *adminServer) handleBOLAPolicyStatus(w http.ResponseWriter, r *http.Request) {
	status := a.srv.bolaPolicy.status(a.srv.bolaCandidates)
	a.audit.add(policyReviewActor(who(r)), "api_bola.policy_status_view", fmt.Sprintf("policies=%d evidence=%d", status.PolicyCount, status.EvidenceCount))
	writeJSON(w, status)
}

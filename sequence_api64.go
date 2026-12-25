package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	sequenceDefaultExceptionTTL = 24 * time.Hour
	sequenceMaximumExceptionTTL = 30 * 24 * time.Hour
)

// SequenceSiteControl is the explicit API-6.4 operator control plane for one
// site. Only LEARN and DETECT are valid. There is deliberately no ENFORCE
// mode: learned sequence evidence can never become request-blocking authority.
type SequenceSiteControl struct {
	Site       string    `json:"site"`
	Mode       string    `json:"mode"`
	Generation uint64    `json:"generation"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// SequenceRecentSession is a bounded, privacy-preserving summary retained
// after an active session expires or is capacity-evicted. It contains only
// keyed fingerprints and normalized API-1 operation IDs.
type SequenceRecentSession struct {
	SessionFingerprint  string    `json:"session_fingerprint"`
	Site                string    `json:"site"`
	WorkflowID          string    `json:"workflow_id"`
	CorrelationKind     string    `json:"correlation_kind"`
	EntryOperationID    string    `json:"entry_operation_id,omitempty"`
	TerminalOperationID string    `json:"terminal_operation_id,omitempty"`
	RequestCount        uint64    `json:"request_count"`
	StartedAt           time.Time `json:"started_at"`
	EndedAt             time.Time `json:"ended_at"`
	ExpiresAt           time.Time `json:"expires_at"`
}

// SequenceLearningState is the bounded operational read model used by the
// API-6.4 console. Counts are derived from the immutable sequence snapshot.
type SequenceLearningState struct {
	Site              string    `json:"site"`
	Mode              string    `json:"mode"`
	Generation        uint64    `json:"generation"`
	UpdatedAt         time.Time `json:"updated_at,omitempty"`
	WorkflowCount     int       `json:"workflow_count"`
	LearningWorkflows int       `json:"learning_workflows"`
	MatureWorkflows   int       `json:"mature_workflows"`
	StaleWorkflows    int       `json:"stale_workflows"`
	TransitionCount   int       `json:"transition_count"`
	ActiveSessions    int       `json:"active_sessions"`
	RecentSessions    int       `json:"recent_sessions"`
	ViolationCount    int       `json:"violation_count"`
	ExceptionCount    int       `json:"exception_count"`
}

// SequenceResetResult records the bounded scope of a reset/relearn action.
// Explicit exceptions are intentionally preserved because they are operator
// policy, not learned state. Reset/relearn always returns the site to LEARN.
type SequenceResetResult struct {
	Site                string    `json:"site"`
	Mode                string    `json:"mode"`
	Generation          uint64    `json:"generation"`
	ResetAt             time.Time `json:"reset_at"`
	RemovedSessions     int       `json:"removed_sessions"`
	RemovedRecent       int       `json:"removed_recent_sessions"`
	RemovedTransitions  int       `json:"removed_transitions"`
	RemovedWorkflows    int       `json:"removed_workflows"`
	RemovedViolations   int       `json:"removed_violations"`
	PreservedExceptions int       `json:"preserved_exceptions"`
}

func validSequenceSite(site string) bool {
	site = strings.TrimSpace(site)
	if site == "" || len(site) > 256 {
		return false
	}
	for _, r := range site {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validSequenceMode(mode string) bool {
	return mode == sequenceDetectionLearn || mode == sequenceDetectionDetect
}

func (s *sequenceStore) sequenceModeLocked(site string) string {
	if c, ok := s.controls[site]; ok && validSequenceMode(c.Mode) {
		return c.Mode
	}
	return sequenceDetectionLearn
}

func (s *sequenceStore) siteControlLocked(site string) SequenceSiteControl {
	if c, ok := s.controls[site]; ok {
		return c
	}
	return SequenceSiteControl{Site: site, Mode: sequenceDetectionLearn}
}

func (s *sequenceStore) setSequenceMode(site, mode string, now time.Time) (SequenceSiteControl, error) {
	site = strings.TrimSpace(site)
	mode = strings.ToUpper(strings.TrimSpace(mode))
	if !validSequenceSite(site) {
		return SequenceSiteControl{}, fmt.Errorf("site is required and must be bounded")
	}
	if !validSequenceMode(mode) {
		return SequenceSiteControl{}, fmt.Errorf("sequence mode must be LEARN or DETECT")
	}
	if now.IsZero() {
		now = s.now()
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if _, exists := s.controls[site]; !exists && len(s.controls) >= s.settings.MaxWorkflows {
		return SequenceSiteControl{}, fmt.Errorf("maximum sequence site controls reached")
	}
	if mode == sequenceDetectionDetect {
		mature := false
		for id, w := range s.workflows {
			if w != nil && w.Site == site && s.workflowMaturityLocked(id, now) == sequenceMaturityMature {
				mature = true
				break
			}
		}
		if !mature {
			return SequenceSiteControl{}, fmt.Errorf("DETECT requires at least one MATURE workflow for site")
		}
	}
	c := s.siteControlLocked(site)
	c.Site = site
	c.Mode = mode
	c.UpdatedAt = now.UTC()
	if c.Generation == 0 {
		c.Generation = 1
	}
	s.controls[site] = c
	return c, nil
}

func (s *sequenceStore) recordRecentSessionLocked(session SequenceSession, endedAt time.Time) {
	if session.Key == "" || !validSequenceSite(session.Site) || session.WorkflowID == "" || session.CurrentOperationID == "" {
		return
	}
	if endedAt.IsZero() {
		endedAt = s.now()
	}
	v := SequenceRecentSession{
		SessionFingerprint:  session.Key,
		Site:                session.Site,
		WorkflowID:          session.WorkflowID,
		CorrelationKind:     session.CorrelationKind,
		EntryOperationID:    session.EntryOperationID,
		TerminalOperationID: session.CurrentOperationID,
		RequestCount:        session.RequestCount,
		StartedAt:           session.StartedAt,
		EndedAt:             endedAt.UTC(),
		ExpiresAt:           endedAt.UTC().Add(s.settings.RecentSessionTTL),
	}
	if len(s.recentSessions) >= s.settings.MaxRecentSessions {
		copy(s.recentSessions, s.recentSessions[len(s.recentSessions)-s.settings.MaxRecentSessions+1:])
		s.recentSessions = s.recentSessions[:s.settings.MaxRecentSessions-1]
		s.evictedRecentSessions.Add(1)
	}
	s.recentSessions = append(s.recentSessions, v)
}

func validSequenceRecentSession(v SequenceRecentSession, now time.Time) bool {
	if len(v.SessionFingerprint) != 40 || len(v.WorkflowID) != 40 || !validSequenceSite(v.Site) ||
		(v.CorrelationKind != "anonymous" && v.CorrelationKind != "verified_identity") ||
		!validSequenceOperationID(v.TerminalOperationID) || !v.ExpiresAt.After(now) || v.EndedAt.IsZero() || v.StartedAt.IsZero() || v.EndedAt.Before(v.StartedAt) {
		return false
	}
	if v.EntryOperationID != "" && !validSequenceOperationID(v.EntryOperationID) {
		return false
	}
	return true
}

func (s *sequenceStore) pruneOperationsLocked(now time.Time) {
	if len(s.recentSessions) > 0 {
		out := s.recentSessions[:0]
		for _, v := range s.recentSessions {
			if v.ExpiresAt.After(now) {
				out = append(out, v)
			}
		}
		s.recentSessions = out
	}
}

func (s *sequenceStore) resetAndRelearn(site string, now time.Time) (SequenceResetResult, error) {
	site = strings.TrimSpace(site)
	if !validSequenceSite(site) {
		return SequenceResetResult{}, fmt.Errorf("site is required and must be bounded")
	}
	if now.IsZero() {
		now = s.now()
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if _, exists := s.controls[site]; !exists && len(s.controls) >= s.settings.MaxWorkflows {
		return SequenceResetResult{}, fmt.Errorf("maximum sequence site controls reached")
	}
	// Prepare the replacement collections under the existing state lock. A
	// generation must identify a distinct reset, never wrap or reuse its ID.
	c := s.siteControlLocked(site)
	if c.Generation == ^uint64(0) {
		return SequenceResetResult{}, fmt.Errorf("sequence generation exhausted; retain existing evidence")
	}
	result := SequenceResetResult{Site: site, Mode: sequenceDetectionLearn, ResetAt: now.UTC()}
	sessions := make(map[string]SequenceSession, len(s.sessions))
	for id, v := range s.sessions {
		if v.Site == site {
			result.RemovedSessions++
		} else {
			sessions[id] = v
		}
	}
	transitions := make(map[string]SequenceTransition, len(s.transitions))
	for id, v := range s.transitions {
		if v.Site == site {
			result.RemovedTransitions++
		} else {
			transitions[id] = v
		}
	}
	workflows := make(map[string]*sequenceWorkflowRuntime, len(s.workflows))
	for id, v := range s.workflows {
		if v != nil && v.Site == site {
			result.RemovedWorkflows++
		} else {
			workflows[id] = v
		}
	}
	recent := make([]SequenceRecentSession, 0, len(s.recentSessions))
	for _, v := range s.recentSessions {
		if v.Site == site {
			result.RemovedRecent++
		} else {
			recent = append(recent, v)
		}
	}
	violations := make([]SequenceViolation, 0, len(s.violations))
	for _, v := range s.violations {
		if v.Site == site {
			result.RemovedViolations++
		} else {
			violations = append(violations, v)
		}
	}
	for _, v := range s.exceptions {
		if v.Site == site {
			result.PreservedExceptions++
		}
	}
	c.Site = site
	c.Mode = sequenceDetectionLearn
	c.UpdatedAt = now.UTC()
	c.Generation++
	result.Generation = c.Generation
	// The management transaction invokes this mutation on a detached Store.
	// This primitive alone is not a durable transaction.
	s.sessions, s.transitions, s.workflows = sessions, transitions, workflows
	s.recentSessions, s.violations = recent, violations
	s.controls[site] = c
	return result, nil
}

func (s *sequenceStore) createSequenceException(v SequenceException, ttl time.Duration, now time.Time) (SequenceException, error) {
	v.Site = strings.TrimSpace(v.Site)
	v.Type = strings.TrimSpace(v.Type)
	v.WorkflowID = strings.TrimSpace(v.WorkflowID)
	v.FromOperationID = strings.TrimSpace(v.FromOperationID)
	v.ToOperationID = strings.TrimSpace(v.ToOperationID)
	v.RelatedOperationID = strings.TrimSpace(v.RelatedOperationID)
	if !validSequenceSite(v.Site) || !validSequenceAnomalyType(v.Type) {
		return SequenceException{}, fmt.Errorf("site and a valid anomaly type are required")
	}
	if v.WorkflowID == "" && v.FromOperationID == "" && v.ToOperationID == "" && v.RelatedOperationID == "" {
		return SequenceException{}, fmt.Errorf("exception must include workflow or normalized operation scope")
	}
	if ttl <= 0 {
		ttl = sequenceDefaultExceptionTTL
	}
	if ttl > sequenceMaximumExceptionTTL {
		return SequenceException{}, fmt.Errorf("exception ttl exceeds maximum")
	}
	if now.IsZero() {
		now = s.now()
	}
	v.Enabled = true
	v.ExpiresAt = now.UTC().Add(ttl)
	v.ID = s.digest(strings.Join([]string{"sequence-exception", v.Site, v.WorkflowID, v.Type, v.FromOperationID, v.ToOperationID, v.RelatedOperationID, now.UTC().Format(time.RFC3339Nano)}, "\x00"))
	if !validSequenceException(v, now) {
		return SequenceException{}, fmt.Errorf("invalid sequence exception selector")
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if len(s.exceptions) >= s.settings.MaxExceptions {
		return SequenceException{}, fmt.Errorf("maximum sequence exceptions reached")
	}
	if _, exists := s.exceptions[v.ID]; exists {
		return SequenceException{}, fmt.Errorf("sequence exception identity collision; retain existing exception")
	}
	s.exceptions[v.ID] = v
	return v, nil
}

func (s *sequenceStore) deleteSequenceException(id string) (SequenceException, error) {
	id = strings.TrimSpace(id)
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	v, ok := s.exceptions[id]
	if !ok {
		return SequenceException{}, fmt.Errorf("sequence exception not found")
	}
	delete(s.exceptions, id)
	return v, nil
}

func sequenceLearningStates(model SequenceModel) []SequenceLearningState {
	bySite := make(map[string]*SequenceLearningState)
	ensure := func(site string) *SequenceLearningState {
		v := bySite[site]
		if v == nil {
			v = &SequenceLearningState{Site: site, Mode: sequenceDetectionLearn}
			bySite[site] = v
		}
		return v
	}
	for _, c := range model.Controls {
		v := ensure(c.Site)
		v.Mode, v.Generation, v.UpdatedAt = c.Mode, c.Generation, c.UpdatedAt
	}
	for _, w := range model.Workflows {
		v := ensure(w.Site)
		v.WorkflowCount++
		switch w.Maturity {
		case sequenceMaturityMature:
			v.MatureWorkflows++
		case sequenceMaturityStale:
			v.StaleWorkflows++
		default:
			v.LearningWorkflows++
		}
	}
	for _, t := range model.Transitions {
		ensure(t.Site).TransitionCount++
	}
	for _, s := range model.Sessions {
		ensure(s.Site).ActiveSessions++
	}
	for _, s := range model.RecentSessions {
		ensure(s.Site).RecentSessions++
	}
	for _, v := range model.Violations {
		ensure(v.Site).ViolationCount++
	}
	for _, e := range model.Exceptions {
		ensure(e.Site).ExceptionCount++
	}
	out := make([]SequenceLearningState, 0, len(bySite))
	for _, v := range bySite {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Site < out[j].Site })
	return out
}

func cloneSequenceControls(in []SequenceSiteControl) []SequenceSiteControl {
	return append([]SequenceSiteControl(nil), in...)
}
func cloneSequenceRecentSessions(in []SequenceRecentSession) []SequenceRecentSession {
	return append([]SequenceRecentSession(nil), in...)
}

func (a *adminServer) handleSequenceLearningState(w http.ResponseWriter, r *http.Request) {
	states := sequenceLearningStates(a.srv.sequence.snapshot())
	a.audit.add(who(r).user, "api_sequence.learning_state_view", fmt.Sprintf("sites=%d", len(states)))
	writeJSON(w, states)
}

func (a *adminServer) handleSequenceRecentSessions(w http.ResponseWriter, r *http.Request) {
	model := a.srv.sequence.snapshot()
	a.audit.add(who(r).user, "api_sequence.recent_sessions_view", fmt.Sprintf("count=%d", len(model.RecentSessions)))
	writeJSON(w, model.RecentSessions)
}

func (a *adminServer) handleSequenceExceptions(w http.ResponseWriter, r *http.Request) {
	model := a.srv.sequence.snapshot()
	a.audit.add(who(r).user, "api_sequence.exceptions_view", fmt.Sprintf("count=%d", len(model.Exceptions)))
	writeJSON(w, model.Exceptions)
}

func (a *adminServer) handleSequenceMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Site string `json:"site"`
		Mode string `json:"mode"`
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	if !reviewJSON(w, r, &req, 1<<14) {
		return
	}
	site := strings.TrimSpace(req.Site)
	if !validSequenceSite(site) || req.Site != site || req.Mode != sequenceDetectionDetect {
		http.Error(w, "only explicit activation of existing mature-workflow monitoring is currently supported", 403)
		return
	}
	result, ok := a.runObservationManagement(w, r, "sequence_decisions", func(actor string, audit func(string, string, string) auditEntry, authorize func() bool) (any, error) {
		return a.srv.sequence.commitManagement(a.srv.configPath, "mode", site, actor, nil, func(cp *sequenceStore) (any, error) {
			// cp is detached, owned by this transaction. Existing mode and
			// maturity requirements are rechecked rather than trusting the UI.
			if cp.sequenceModeLocked(site) != sequenceDetectionLearn {
				return nil, errInvestigationConflict
			}
			return cp.setSequenceMode(site, sequenceDetectionDetect, time.Time{})
		}, audit, authorize)
	})
	if ok {
		writeJSON(w, result)
	}
}

func (a *adminServer) handleSequenceRelearn(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Site string `json:"site"`
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	if !reviewJSON(w, r, &req, 1<<14) {
		return
	}
	site := strings.TrimSpace(req.Site)
	result, ok := a.runObservationManagement(w, r, "sequence_decisions", func(actor string, audit func(string, string, string) auditEntry, authorize func() bool) (any, error) {
		return a.srv.sequence.commitManagement(a.srv.configPath, "relearn", site, actor, a.srv.bolaPolicy, func(cp *sequenceStore) (any, error) { return cp.resetAndRelearn(site, time.Time{}) }, audit, authorize)
	})
	if ok {
		writeJSON(w, result)
	}
}

func (a *adminServer) handleSequenceExceptionCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Site               string `json:"site"`
		WorkflowID         string `json:"workflow_id"`
		Type               string `json:"type"`
		FromOperationID    string `json:"from_operation_id"`
		ToOperationID      string `json:"to_operation_id"`
		RelatedOperationID string `json:"related_operation_id"`
		TTLSeconds         int64  `json:"ttl_seconds"`
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	if !reviewJSON(w, r, &req, 1<<14) {
		return
	}
	if req.TTLSeconds < 0 || req.TTLSeconds > int64(sequenceMaximumExceptionTTL/time.Second) {
		http.Error(w, "exception ttl outside allowed range", 422)
		return
	}
	result, ok := a.runObservationManagement(w, r, "sequence_decisions", func(actor string, audit func(string, string, string) auditEntry, authorize func() bool) (any, error) {
		return a.srv.sequence.commitManagement(a.srv.configPath, "exception_create", strings.TrimSpace(req.Site), actor, nil, func(cp *sequenceStore) (any, error) {
			return cp.createSequenceException(SequenceException{Site: req.Site, WorkflowID: req.WorkflowID, Type: req.Type, FromOperationID: req.FromOperationID, ToOperationID: req.ToOperationID, RelatedOperationID: req.RelatedOperationID}, time.Duration(req.TTLSeconds)*time.Second, time.Time{})
		}, audit, authorize)
	})
	if ok {
		writeJSON(w, result)
	}
}

func (a *adminServer) handleSequenceExceptionDelete(w http.ResponseWriter, r *http.Request) {
	if !a.requireNamedGovernance(w, r, roleReviewer) {
		return
	}
	id := r.PathValue("exception_id")
	if r.URL.RawQuery != "" || len(id) != 40 || id != strings.TrimSpace(id) {
		http.Error(w, "invalid exception selector", 400)
		return
	}
	result, ok := a.runObservationManagement(w, r, "sequence_decisions", func(actor string, audit func(string, string, string) auditEntry, authorize func() bool) (any, error) {
		return a.srv.sequence.commitManagement(a.srv.configPath, "exception_delete", id, actor, nil, func(cp *sequenceStore) (any, error) {
			row, ok := cp.exceptions[id]
			if !ok || row.ID != id || !row.Enabled || row.ExpiresAt.IsZero() || !validSequenceException(row, cp.now()) || !validSequenceSite(row.Site) || !validSequenceAnomalyType(row.Type) || (row.WorkflowID == "" && row.FromOperationID == "" && row.ToOperationID == "" && row.RelatedOperationID == "") {
				return nil, errInvestigationConflict
			}
			return cp.deleteSequenceException(id)
		}, audit, authorize)
	})
	if ok {
		if ex, valid := result.(SequenceException); valid {
			writeJSON(w, map[string]any{"ok": true, "id": ex.ID})
		} else {
			http.Error(w, "result unavailable", 503)
		}
	}
}

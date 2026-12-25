package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"time"
)

const corePositiveVersion = 2
const corePositiveAction = "api_positive_profile_authoring"

// One marker in the existing store, not a second transaction database.
type corePositivePending struct {
	Kind         string `json:"kind,omitempty"`
	Phase        string `json:"phase"`
	Actor        string `json:"actor"`
	IntentID     string `json:"intent_id"`
	BaseSHA      string `json:"base_sha256"`
	InputSHA     string `json:"input_sha256"`
	ResultSHA    string `json:"result_sha256"`
	OperationID  string `json:"operation_id"`
	CandidateID  string `json:"candidate_id"`
	CandidateSHA string `json:"candidate_sha256"`
	Binding      string `json:"site_binding_sha256"`
}

func (p corePositivePending) intentDetail() string {
	detail := fmt.Sprintf("operation=%s candidate=%s candidate_sha=%s binding=%s base=%s input=%s result=%s", p.OperationID, p.CandidateID, p.CandidateSHA, p.Binding, p.BaseSHA, p.InputSHA, p.ResultSHA)
	if p.Kind != "" {
		detail = "kind=" + p.Kind + " " + detail
	}
	return detail
}
func (p corePositivePending) terminalDetail() string {
	return p.intentDetail() + " intent=" + p.IntentID
}

func cloneCorePositive(v positiveSchemaStateFile) positiveSchemaStateFile {
	v.Profiles = cloneMap(v.Profiles)
	for id, p := range v.Profiles {
		v.Profiles[id] = clonePositiveProfile(p)
	}
	v.VersionsByOperation = cloneStringSliceMap(v.VersionsByOperation)
	v.Deployments = cloneMap(v.Deployments)
	for id, d := range v.Deployments {
		v.Deployments[id] = clonePositiveDeployment(d)
	}
	v.Exceptions = cloneMap(v.Exceptions)
	v.Violations = append([]PositiveSchemaViolation(nil), v.Violations...)
	return v
}
func (s *positiveSchemaStore) coreSnapshotLocked() positiveSchemaStateFile {
	return cloneCorePositive(positiveSchemaStateFile{Version: corePositiveVersion, Saved: time.Now().UTC(), Profiles: s.profiles, VersionsByOperation: s.versionsByOperation, Deployments: s.deployments, Exceptions: s.exceptions, Violations: s.violations, Pending: s.corePending})
}
func (s *positiveSchemaStore) coreAdoptLocked(v positiveSchemaStateFile) {
	v = cloneCorePositive(v)
	s.profiles = v.Profiles
	s.versionsByOperation = v.VersionsByOperation
	s.deployments = v.Deployments
	s.exceptions = v.Exceptions
	s.violations = v.Violations
	s.corePending = v.Pending
	s.coreVersion = v.Version
	s.rebuildRuntimeLocked()
}
func corePositiveStateDigest(v positiveSchemaStateFile) string {
	v.Saved = time.Time{}
	v.Pending = nil
	return investigationHash(v)
}
func corePositiveReviewDigest(v positiveSchemaStateFile, candidateSHA, binding string) string {
	v.Violations = nil
	return investigationHash(struct{ State, Candidate, Binding string }{corePositiveStateDigest(v), candidateSHA, binding})
}

// Validate v2 reference graph before accepting a new snapshot. Older clean
// versions retain their original reader. No inferred cross-store repair.
func validateCorePositiveState(v positiveSchemaStateFile) error {
	bad := errInvestigationUncertain
	if v.Version != corePositiveVersion || v.Profiles == nil || v.VersionsByOperation == nil || v.Deployments == nil || v.Exceptions == nil || len(v.Exceptions) > positiveSchemaMaxExceptions || len(v.Violations) > positiveSchemaMaxViolations {
		return bad
	}
	seen := map[string]bool{}
	for op, ids := range v.VersionsByOperation {
		if !validSequenceOperationID(op) || len(ids) == 0 {
			return bad
		}
		for i, id := range ids {
			p, ok := v.Profiles[id]
			if !ok || seen[id] || p.ID != id || p.OperationID != op || p.Version != i+1 || id != positiveSchemaProfileID(op, p.Version) || !validSchemaReviewID(p.CandidateID) || p.CandidateVersion < 1 || len(p.Fields) == 0 {
				return bad
			}
			seen[id] = true
		}
	}
	if len(seen) != len(v.Profiles) {
		return bad
	}
	for op, d := range v.Deployments {
		p, ok := v.Profiles[d.ProfileVersionID]
		mode, e := normalizePositiveSchemaMode(d.Mode)
		if !ok || p.OperationID != op || d.OperationID != op || e != nil || mode != d.Mode || len(d.History) > positiveSchemaMaxHistory {
			return bad
		}
		for _, h := range d.History {
			p, ok := v.Profiles[h.ProfileVersionID]
			if !ok || p.OperationID != op {
				return bad
			}
		}
	}
	for id, e := range v.Exceptions {
		if id == "" || e.ID != id {
			return bad
		}
		if _, ok := v.Deployments[e.OperationID]; !ok {
			return bad
		}
		if e.ProfileVersionID != "" {
			p, ok := v.Profiles[e.ProfileVersionID]
			if !ok || p.OperationID != e.OperationID {
				return bad
			}
		}
	}
	p := v.Pending
	if p == nil {
		return nil
	}
	if !validPolicyReviewActor(p.Actor) || !validDeliveryEventID(p.IntentID) || !scopeDigest(p.BaseSHA) || !scopeDigest(p.InputSHA) || !scopeDigest(p.ResultSHA) || !scopeDigest(p.CandidateSHA) || !scopeDigest(p.Binding) || !validSequenceOperationID(p.OperationID) || !validSchemaReviewID(p.CandidateID) {
		return bad
	}
	switch p.Kind {
	case "", "activate", "mode", "rollback", "exception", "toggle":
	default:
		return bad
	}
	digest := corePositiveStateDigest(v)
	if (p.Phase == "prepared" || p.Phase == "reserved") && digest == p.BaseSHA || p.Phase == "published" && digest == p.ResultSHA {
		return nil
	}
	return bad
}

type corePositiveRequest struct {
	Preview            bool   `json:"preview"`
	BaseSHA            string `json:"base_sha256,omitempty"`
	InputSHA           string `json:"input_sha256,omitempty"`
	UnknownFields      string `json:"unknown_fields"`
	EnforceFormats     bool   `json:"enforce_formats"`
	EnforceEnums       *bool  `json:"enforce_enums,omitempty"`
	EnforceContentType bool   `json:"enforce_content_type"`
	BlockStatus        int    `json:"block_status"`
}

func (q corePositiveRequest) inputDigest(candidateSHA, binding string, op apiOperation) string {
	q.Preview = false
	q.BaseSHA = ""
	q.InputSHA = ""
	var types []string
	if q.EnforceContentType {
		types = sortedCountKeys(op.ContentTypes)
	}
	return investigationHash(struct {
		Request                       corePositiveRequest
		Candidate, Binding, Operation string
		Types                         []string
	}{q, candidateSHA, binding, op.ID, types})
}
func corePositiveCandidate(base positiveSchemaStateFile, c *SchemaCandidate, op apiOperation, q corePositiveRequest, actor string) (positiveSchemaStateFile, PositiveSchemaProfileVersion, error) {
	bad := func() (positiveSchemaStateFile, PositiveSchemaProfileVersion, error) {
		return positiveSchemaStateFile{}, PositiveSchemaProfileVersion{}, errInvestigationUncertain
	}
	if base.Pending != nil || validateCorePositiveState(base) != nil {
		return bad()
	}
	tmp := newPositiveSchemaStore()
	tmp.coreAdoptLocked(base)
	enums := true
	if q.EnforceEnums != nil {
		enums = *q.EnforceEnums
	}
	profile, _, err := tmp.promote(c, op, positiveSchemaPromoteOptions{UnknownFields: q.UnknownFields, EnforceFormats: q.EnforceFormats, EnforceEnums: enums, EnforceContentType: q.EnforceContentType, CreatedBy: actor, Activate: false, BlockStatus: q.BlockStatus})
	if err != nil {
		return bad()
	}
	next := tmp.coreSnapshotLocked()
	// A new profile never replaces an existing deployment, including one in
	// ENFORCE. Only the first deployment may be created, always in LEARN.
	for id, d := range base.Deployments {
		if !reflect.DeepEqual(d, next.Deployments[id]) {
			return bad()
		}
	}
	if _, ok := base.Deployments[op.ID]; !ok && next.Deployments[op.ID].Mode != positiveSchemaModeLearn {
		return bad()
	}
	if validateCorePositiveState(next) != nil {
		return bad()
	}
	return next, profile, nil
}

func (a *adminServer) handleReviewedPositiveSchema(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.schema == nil || a.srv.positiveSchema == nil || a.srv.apiOps == nil || !a.apiGovernanceIdentity(r, roleOperator) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q corePositiveRequest
	id := r.PathValue("id")
	if r.URL.RawQuery != "" || !validSchemaReviewID(id) {
		http.Error(w, "invalid selector", 400)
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
	if !a.apiGovernanceIdentity(r, roleOperator) || !a.coreStoreReady("positive_schema") {
		http.Error(w, "authoring unavailable", 503)
		return
	}
	schema := a.srv.schema
	schema.mu.RLock()
	defer schema.mu.RUnlock()
	if schema.pending != nil || schema.reviewUncertain {
		http.Error(w, "schema recovery pending", 503)
		return
	}
	c := cloneSchemaCandidate(schema.candidates[id])
	if c == nil || c.ID != id {
		http.Error(w, "candidate unavailable", 404)
		return
	}
	op, ok := a.srv.apiOps.get(c.OperationID)
	rt := a.srv.rt.Load()
	_, binding, active := siteScopeBinding(rt.cfg, op.Site)
	if !ok || !active || op.Ignored || op.ID != apiOperationID(op.Site, op.Method, op.Path) {
		http.Error(w, "current endpoint binding required", 422)
		return
	}
	candidateSHA := investigationHash(c)
	s := a.srv.positiveSchema
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corePending != nil {
		http.Error(w, "positive schema recovery pending", 503)
		return
	}
	base := s.coreSnapshotLocked()
	reviewBase := corePositiveReviewDigest(base, candidateSHA, binding)
	input := q.inputDigest(candidateSHA, binding, op)
	if !q.Preview && (q.BaseSHA != reviewBase || q.InputSHA != input) {
		http.Error(w, "preview changed", 409)
		return
	}
	next, profile, err := corePositiveCandidate(base, c, op, q, policyReviewActor(who(r)))
	if err != nil {
		http.Error(w, "profile candidate refused", 422)
		return
	}
	if q.Preview {
		writeJSON(w, map[string]any{"base_sha256": reviewBase, "input_sha256": input, "profile_id": profile.ID, "candidate_sha256": candidateSHA, "existing_deployment_unchanged": true})
		return
	}
	if a.audit == nil || !a.apiGovernanceIdentity(r, roleOperator) || r.Context().Err() != nil {
		http.Error(w, "authority unavailable", 503)
		return
	}
	p := corePositivePending{Phase: "prepared", Actor: policyReviewActor(who(r)), BaseSHA: corePositiveStateDigest(base), InputSHA: input, ResultSHA: corePositiveStateDigest(next), OperationID: op.ID, CandidateID: id, CandidateSHA: candidateSHA, Binding: binding}
	if a.commitCorePositive(w, r, s, base, next, p, roleOperator) {
		writeJSON(w, map[string]any{"committed": true, "profile_id": profile.ID, "existing_deployment_unchanged": true})
	}
}

// The caller owns applyMu and the existing store mutex, validates candidate and
// current binding, and provides a typed marker. Reuse the same recovery family.
func (a *adminServer) commitCorePositive(w http.ResponseWriter, r *http.Request, s *positiveSchemaStore, base, next positiveSchemaStateFile, p corePositivePending, role string) bool {
	if a.audit == nil || !a.apiGovernanceIdentity(r, role) || r.Context().Err() != nil {
		http.Error(w, "authority unavailable", 503)
		return false
	}
	// Reserve and durably write the exact predecessor before the first
	// intent append. A crash cannot leave a new unlocatable intent here.
	id, idErr := newDeliveryEventID()
	if idErr != nil || !validDeliveryEventID(id) {
		http.Error(w, "intent identity unavailable", 503)
		return false
	}
	p.IntentID = id
	p.Phase = "reserved"
	path := apiSecurityStatePath(a.srv.configPath, "api-positive-schema.json")
	base.Pending = &p
	if validateCorePositiveState(base) != nil {
		http.Error(w, "prepare refused", 503)
		return false
	}
	if err := atomicWriteJSONMode(path, base, true, packageAPIStateMax); err != nil {
		if errors.Is(err, errStateDirectorySync) {
			s.coreAdoptLocked(base)
		}
		http.Error(w, "prepare refused or uncertain", 503)
		return false
	}
	s.coreAdoptLocked(base)
	intent := a.audit.addReservedEntry(p.Actor, corePositiveAction+".intent", p.intentDetail(), p.IntentID, nil)
	if intent.User != p.Actor || !validReceiptAudit(intent, corePositiveAction+".intent", p.intentDetail()) {
		http.Error(w, "reserved base requires recovery; durable audit unavailable", 503)
		return false
	}
	if !a.apiGovernanceIdentity(r, role) || r.Context().Err() != nil {
		http.Error(w, "prepared state requires cancellation", 503)
		return false
	}
	published := p
	published.Phase = "published"
	next.Pending = &published
	if validateCorePositiveState(next) != nil {
		http.Error(w, "publication refused", 503)
		return false
	}
	if err := atomicWriteJSONMode(path, next, true, packageAPIStateMax); err != nil {
		if errors.Is(err, errStateDirectorySync) {
			s.coreAdoptLocked(next)
		}
		http.Error(w, "publication uncertain; recover", 503)
		return false
	}
	s.coreAdoptLocked(next)
	end := a.audit.addEntry(p.Actor, corePositiveAction+".committed", published.terminalDetail())
	if end.EventID == p.IntentID || end.User != p.Actor || !validReceiptAudit(end, corePositiveAction+".committed", published.terminalDetail()) {
		http.Error(w, "terminal audit unavailable; recover", 503)
		return false
	}
	next.Pending = nil
	if atomicWriteJSONMode(path, next, true, packageAPIStateMax) != nil {
		http.Error(w, "marker clearing uncertain", 503)
		return false
	}
	s.coreAdoptLocked(next)
	return true
}

func (a *adminServer) handlePositiveAuthoringRecovery(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.positiveSchema == nil || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q struct {
		IntentID        string `json:"intent_id"`
		BaseSHA         string `json:"base_sha256,omitempty"`
		ResultSHA       string `json:"result_sha256,omitempty"`
		AcceptPrepared  bool   `json:"accept_prepared_base,omitempty"`
		AcceptPublished bool   `json:"accept_published_state,omitempty"`
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	if r.Method != http.MethodGet {
		if !reviewJSON(w, r, &q, 1024) {
			return
		}
		if !validDeliveryEventID(q.IntentID) || q.AcceptPrepared && (!scopeDigest(q.BaseSHA) || q.AcceptPublished) || !q.AcceptPrepared && q.BaseSHA != "" || q.AcceptPublished && !scopeDigest(q.ResultSHA) || !q.AcceptPublished && q.ResultSHA != "" {
			http.Error(w, "invalid recovery", 400)
			return
		}
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	s := a.srv.positiveSchema
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.corePending
	if r.Method == http.MethodGet {
		writeJSON(w, map[string]any{"pending": p})
		return
	}
	v := s.coreSnapshotLocked()
	if !a.coreStoreReady("positive_schema") || p == nil || p.IntentID != q.IntentID || validateCorePositiveState(v) != nil {
		http.Error(w, "recovery refused", 503)
		return
	}
	path := apiSecurityStatePath(a.srv.configPath, "api-positive-schema.json")
	// The pending image and any marker-free retry must match the entire retained snapshot.
	expected := corePositiveStateDigest(v)
	observe := func() (bool, error) {
		clean := false
		err := confirmPublishedCoreState(path, func(raw []byte) bool {
			var disk positiveSchemaStateFile
			if json.Unmarshal(raw, &disk) != nil || validateCorePositiveState(disk) != nil || corePositiveStateDigest(disk) != expected {
				return false
			}
			if disk.Pending != nil {
				return *disk.Pending == *p
			}
			clean = p.Phase == "prepared" || p.Phase == "reserved" || p.Phase == "published"
			return clean
		})
		return clean, err
	}
	if q.AcceptPrepared && q.BaseSHA != p.BaseSHA || q.AcceptPublished && q.ResultSHA != p.ResultSHA {
		http.Error(w, "recovery digest mismatch", 409)
		return
	}
	authorize := func() bool {
		return a.apiGovernanceIdentity(r, roleAdmin) && a.coreStoreReady("positive_schema") && r.Context().Err() == nil
	}
	alreadyClean, err := a.recoverCoreMarker(r.Context(), policyReviewActor(who(r)), p.Actor, p.IntentID, corePositiveAction, p.intentDetail(), p.terminalDetail(), p.Phase, p.BaseSHA, p.ResultSHA, q.AcceptPrepared, q.AcceptPublished, observe, authorize)
	if err != nil || !authorize() {
		http.Error(w, "recovery refused; retain fence", 503)
		return
	}
	v.Pending = nil
	if !alreadyClean && atomicWriteJSONMode(path, v, true, packageAPIStateMax) != nil {
		http.Error(w, "marker clearing uncertain", 503)
		return
	}
	if !alreadyClean {
		// Legacy contract markers keep their old reader; current formats require
		// exact marker-free readback before releasing the in-memory fence.
		if p.Phase != "" {
			clean, err := observe()
			if err != nil || !clean {
				http.Error(w, "marker clearing readback uncertain", 503)
				return
			}
		}
	}
	s.coreAdoptLocked(v)
	writeJSON(w, map[string]any{"reconciled": true, "replayed": false})
}

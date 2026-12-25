package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"time"
)

const coreIdentityVersion = 2
const coreIdentityAction = "api_identity_policy_authoring"

// Reuse the exact endpoint-bound marker shape and evidence helpers, with a
// distinct action family. No shared mutable transaction store or remote call.
type coreIdentityPending = coreGraphQLPending

func cloneCoreIdentity(v apiIdentityStateFile) apiIdentityStateFile {
	v.Issuers = cloneMap(v.Issuers)
	for id, i := range v.Issuers {
		i.Audiences = append([]string(nil), i.Audiences...)
		i.AllowedAlgs = append([]string(nil), i.AllowedAlgs...)
		v.Issuers[id] = i
	}
	v.Policies = cloneMap(v.Policies)
	for id, p := range v.Policies {
		p.RequiredRoles = append([]string(nil), p.RequiredRoles...)
		p.RequiredScopes = append([]string(nil), p.RequiredScopes...)
		p.AllowedClientIDs = append([]string(nil), p.AllowedClientIDs...)
		v.Policies[id] = p
	}
	v.Violations = append([]APIIdentityViolation(nil), v.Violations...)
	return v
}
func (s *apiIdentityStore) coreSnapshotLocked() apiIdentityStateFile {
	return cloneCoreIdentity(apiIdentityStateFile{Version: coreIdentityVersion, Saved: time.Now().UTC(), Issuers: s.issuers, Policies: s.policies, Violations: s.violations, Pending: s.corePending})
}
func (s *apiIdentityStore) coreAdoptLocked(v apiIdentityStateFile) {
	v = cloneCoreIdentity(v)
	s.issuers = v.Issuers
	s.policies = v.Policies
	s.violations = v.Violations
	s.corePending = v.Pending
	s.coreVersion = v.Version
	// Existing unchanged issuer verifier/key caches are retained by rebuild.
	s.rebuildRuntimeLocked()
}
func coreIdentityStateDigest(v apiIdentityStateFile) string {
	v.Saved = time.Time{}
	v.Pending = nil
	return investigationHash(v)
}
func coreIdentityReviewDigest(v apiIdentityStateFile, binding string) string {
	v.Violations = nil
	return investigationHash(struct{ State, Binding string }{coreIdentityStateDigest(v), binding})
}
func validateCoreIdentityState(v apiIdentityStateFile) error {
	bad := errInvestigationUncertain
	if v.Version != coreIdentityVersion || v.Issuers == nil || v.Policies == nil || len(v.Violations) > apiIdentityMaxViolations {
		return bad
	}
	for id, i := range v.Issuers {
		if !scopeName(id) || i.ID != id || i.LocalJWKS && i.JWKSURL != "local-jwks" {
			return bad
		}
	}
	for id, p := range v.Policies {
		issuer, ok := v.Issuers[p.IssuerID]
		if !validSequenceOperationID(id) || p.OperationID != id || !ok || !issuer.Enabled || (p.Mode != apiIdentityModeDetect && p.Mode != apiIdentityModeEnforce) {
			return bad
		}
	}
	p := v.Pending
	if p == nil {
		return nil
	}
	if (p.Kind != "identity_policy" && p.Kind != "identity_policy_delete" && p.Kind != "identity_policy_enforce" && p.Kind != "identity_policy_detect" && p.Kind != "identity_issuer_stage") || !validPolicyReviewActor(p.Actor) || !validDeliveryEventID(p.IntentID) || !scopeDigest(p.BaseSHA) || !scopeDigest(p.ResultSHA) || !scopeDigest(p.InputSHA) || !scopeDigest(p.Binding) || !validSequenceOperationID(p.Endpoint) {
		return bad
	}
	digest := coreIdentityStateDigest(v)
	if (p.Phase == "prepared" || p.Phase == "reserved") && digest == p.BaseSHA || p.Phase == "published" && digest == p.ResultSHA {
		return nil
	}
	return bad
}

type coreIdentityRequest struct {
	Action   string            `json:"action,omitempty"`
	Reason   string            `json:"reason,omitempty"`
	Preview  bool              `json:"preview"`
	BaseSHA  string            `json:"base_sha256,omitempty"`
	InputSHA string            `json:"input_sha256,omitempty"`
	Policy   APIIdentityPolicy `json:"policy"`
}

func (q coreIdentityRequest) inputDigest(op, binding string) string {
	q.Preview = false
	q.BaseSHA = ""
	q.InputSHA = ""
	return investigationHash(struct {
		Request            coreIdentityRequest
		Operation, Binding string
	}{q, op, binding})
}
func coreIdentityCandidate(base apiIdentityStateFile, q coreIdentityRequest, op, actor string) (apiIdentityStateFile, error) {
	bad := func() (apiIdentityStateFile, error) { return apiIdentityStateFile{}, errInvestigationUncertain }
	if base.Pending != nil || validateCoreIdentityState(base) != nil {
		return bad()
	}
	if q.Action == "enforce" || q.Action == "detect" {
		old, ok := base.Policies[op]
		if !ok || !coreEnforcementReason(q.Reason) || !reflect.DeepEqual(q.Policy, APIIdentityPolicy{}) {
			return bad()
		}
		target := apiIdentityModeEnforce
		if q.Action == "enforce" {
			if old.Mode != apiIdentityModeDetect || !old.RequireAuth || old.UnauthorizedCode != 401 || old.ForbiddenCode != 403 {
				return bad()
			}
			issuer := base.Issuers[old.IssuerID]
			normalized, err := normalizeIssuerConfig(issuer, actor, &issuer)
			if err != nil || !sameIssuerRuntimeConfig(normalized, issuer) || !issuer.Enabled {
				return bad()
			}
			normalizedPolicy, err := normalizeIdentityPolicy(old, actor, &old)
			if err != nil {
				return bad()
			}
			normalizedPolicy.UpdatedAt, normalizedPolicy.UpdatedBy = old.UpdatedAt, old.UpdatedBy
			if investigationHash(normalizedPolicy) != investigationHash(old) {
				return bad()
			}
		} else {
			if old.Mode != apiIdentityModeEnforce {
				return bad()
			}
			target = apiIdentityModeDetect
		}
		tmp := newAPIIdentityStore()
		tmp.coreAdoptLocked(base)
		if _, err := tmp.setPolicyMode(op, target, actor, q.Reason); err != nil {
			return bad()
		}
		next := tmp.coreSnapshotLocked()
		if !reflect.DeepEqual(base.Issuers, next.Issuers) || validateCoreIdentityState(next) != nil {
			return bad()
		}
		for id, prior := range base.Policies {
			if id != op && !reflect.DeepEqual(prior, next.Policies[id]) {
				return bad()
			}
		}
		return next, nil
	}
	if q.Reason != "" {
		return bad()
	}
	if q.Action == "delete" {
		old, ok := base.Policies[op]
		if !ok || old.Mode != apiIdentityModeDetect || !reflect.DeepEqual(q.Policy, APIIdentityPolicy{}) {
			return bad()
		}
		tmp := newAPIIdentityStore()
		tmp.coreAdoptLocked(base)
		if tmp.deletePolicy(op) != nil {
			return bad()
		}
		next := tmp.coreSnapshotLocked()
		if !reflect.DeepEqual(base.Issuers, next.Issuers) || validateCoreIdentityState(next) != nil {
			return bad()
		}
		return next, nil
	}
	if q.Action != "" {
		return bad()
	}
	p := q.Policy
	if p.OperationID != "" || p.Mode != "" || p.CreatedBy != "" || p.UpdatedBy != "" || !p.CreatedAt.IsZero() || !p.UpdatedAt.IsZero() || p.Reason != "" || strings.TrimSpace(p.IssuerID) != p.IssuerID || len(p.RequiredTenant) > 512 || strings.ContainsAny(p.RequiredTenant, "\x00\r\n") {
		return bad()
	}
	if old, ok := base.Policies[op]; ok && old.Mode != apiIdentityModeDetect {
		return bad()
	}
	issuer, ok := base.Issuers[p.IssuerID]
	if !ok || !issuer.Enabled {
		return bad()
	}
	// Validate pre-existing local trust configuration without fetching JWKS,
	// modifying any issuer, or treating it as independently qualified.
	normalized, err := normalizeIssuerConfig(issuer, actor, &issuer)
	if err != nil || !sameIssuerRuntimeConfig(normalized, issuer) {
		return bad()
	}
	p.OperationID = op
	tmp := newAPIIdentityStore()
	tmp.coreAdoptLocked(base)
	if _, err = tmp.upsertPolicy(p, actor, func(id string) bool { return id == op }); err != nil {
		return bad()
	}
	next := tmp.coreSnapshotLocked()
	if !reflect.DeepEqual(base.Issuers, next.Issuers) || next.Policies[op].Mode != apiIdentityModeDetect {
		return bad()
	}
	for id, old := range base.Policies {
		if id != op && !reflect.DeepEqual(old, next.Policies[id]) {
			return bad()
		}
	}
	if validateCoreIdentityState(next) != nil {
		return bad()
	}
	return next, nil
}
func (a *adminServer) handleReviewedIdentity(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.identity == nil || a.srv.apiOps == nil || !a.apiGovernanceIdentity(r, roleOperator) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q coreIdentityRequest
	endpoint := r.PathValue("operation_id")
	if r.URL.RawQuery != "" || !validSequenceOperationID(endpoint) {
		http.Error(w, "invalid operation", 400)
		return
	}
	if !reviewJSON(w, r, &q, 1<<16) {
		return
	}
	if q.Preview && (q.BaseSHA != "" || q.InputSHA != "") || !q.Preview && (!scopeDigest(q.BaseSHA) || !scopeDigest(q.InputSHA)) {
		http.Error(w, "exact preview required", 422)
		return
	}
	role := roleOperator
	if q.Action != "" {
		role = roleAdmin
		if !a.apiGovernanceIdentity(r, role) {
			http.Error(w, "forbidden", 403)
			return
		}
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, role) || !a.coreStoreReady("identity") {
		http.Error(w, "authoring unavailable", 503)
		return
	}
	rt := a.srv.rt.Load()
	op, ok := a.srv.apiOps.get(endpoint)
	_, binding, active := siteScopeBinding(rt.cfg, op.Site)
	if !ok || !active || op.Ignored || op.ID != apiOperationID(op.Site, op.Method, op.Path) {
		http.Error(w, "current endpoint binding required", 422)
		return
	}
	s := a.srv.identity
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corePending != nil {
		http.Error(w, "identity recovery pending", 503)
		return
	}
	base := s.coreSnapshotLocked()
	reviewBase := coreIdentityReviewDigest(base, binding)
	cacheSHA := ""
	if q.Action == "enforce" {
		// Prevent concurrent cache replacement during this existing review
		// transaction. Never wait for an in-flight remote fetch under applyMu.
		runtime := s.runtimes[base.Policies[endpoint].IssuerID]
		if runtime == nil || !runtime.refreshMu.TryLock() {
			http.Error(w, "issuer cache unavailable or busy", 503)
			return
		}
		defer runtime.refreshMu.Unlock()
		var fresh bool
		cacheSHA, fresh = coreIdentityKeyCacheDigest(s, base.Policies[endpoint], time.Now().UTC())
		if !fresh {
			http.Error(w, "fresh existing issuer key cache required", 422)
			return
		}
		reviewBase = investigationHash(struct{ State, Cache string }{reviewBase, cacheSHA})
	}
	input := q.inputDigest(endpoint, binding)
	if cacheSHA != "" {
		input = investigationHash(struct{ Request, Cache string }{input, cacheSHA})
	}
	if !q.Preview && (q.BaseSHA != reviewBase || q.InputSHA != input) {
		http.Error(w, "preview changed", 409)
		return
	}
	actor := policyReviewActor(who(r))
	next, err := coreIdentityCandidate(base, q, endpoint, actor)
	if err != nil {
		http.Error(w, "identity policy refused", 422)
		return
	}
	if q.Preview {
		if !a.apiGovernanceIdentity(r, role) || r.Context().Err() != nil {
			http.Error(w, "authority unavailable", 403)
			return
		}
		writeJSON(w, map[string]any{"base_sha256": reviewBase, "input_sha256": input, "mode": next.Policies[endpoint].Mode, "deleted": q.Action == "delete", "key_cache_sha256": cacheSHA, "issuer_trust_qualified": false})
		return
	}
	if a.audit == nil || !a.apiGovernanceIdentity(r, role) || r.Context().Err() != nil {
		http.Error(w, "authority unavailable", 503)
		return
	}
	kind := "identity_policy"
	if q.Action == "delete" || q.Action == "enforce" || q.Action == "detect" {
		kind = "identity_policy_" + q.Action
	}
	p := coreIdentityPending{Kind: kind, Phase: "prepared", Actor: actor, BaseSHA: coreIdentityStateDigest(base), ResultSHA: coreIdentityStateDigest(next), InputSHA: input, Endpoint: endpoint, Binding: binding}
	authorize := func() bool {
		if !a.apiGovernanceIdentity(r, role) || r.Context().Err() != nil || !a.coreStoreReady("identity") {
			return false
		}
		if q.Action != "enforce" {
			return true
		}
		digest, ok := coreIdentityKeyCacheDigest(s, base.Policies[endpoint], time.Now().UTC())
		return ok && digest == cacheSHA
	}
	if a.commitReviewedIdentity(w, s, base, next, p, authorize) {
		writeJSON(w, map[string]any{"committed": true, "mode": next.Policies[endpoint].Mode, "deleted": q.Action == "delete", "issuer_trust_qualified": false})
	}
}

// Caller owns applyMu and the existing identity store lock. Reuse the same
// persistence and recovery authority for policy and disabled issuer staging.
func (a *adminServer) commitReviewedIdentity(w http.ResponseWriter, s *apiIdentityStore, base, next apiIdentityStateFile, p coreIdentityPending, authorize func() bool) bool {
	if a.audit == nil || !authorize() {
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
	path := apiSecurityStatePath(a.srv.configPath, "api-identity.json")
	base.Pending = &p
	if validateCoreIdentityState(base) != nil {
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
	intent := a.audit.addReservedEntry(p.Actor, coreIdentityAction+".intent", p.intentDetail(), p.IntentID, nil)
	if intent.User != p.Actor || !validReceiptAudit(intent, coreIdentityAction+".intent", p.intentDetail()) {
		http.Error(w, "reserved base requires recovery; durable audit unavailable", 503)
		return false
	}
	if !authorize() {
		http.Error(w, "prepared state requires cancellation", 503)
		return false
	}
	published := p
	published.Phase = "published"
	next.Pending = &published
	if validateCoreIdentityState(next) != nil {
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
	end := a.audit.addEntry(p.Actor, coreIdentityAction+".committed", published.terminalDetail())
	if end.EventID == p.IntentID || end.User != p.Actor || !validReceiptAudit(end, coreIdentityAction+".committed", published.terminalDetail()) {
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

func (a *adminServer) handleIdentityAuthoringRecovery(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.identity == nil || !a.apiGovernanceIdentity(r, roleAdmin) {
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
	s := a.srv.identity
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.corePending
	if r.Method == http.MethodGet {
		writeJSON(w, map[string]any{"pending": p})
		return
	}
	v := s.coreSnapshotLocked()
	if !a.coreStoreReady("identity") || p == nil || p.IntentID != q.IntentID || validateCoreIdentityState(v) != nil {
		http.Error(w, "recovery refused", 503)
		return
	}
	path := apiSecurityStatePath(a.srv.configPath, "api-identity.json")
	// The pending image and any marker-free retry must match the entire retained snapshot.
	expected := coreIdentityStateDigest(v)
	observe := func() (bool, error) {
		clean := false
		err := confirmPublishedCoreState(path, func(raw []byte) bool {
			var disk apiIdentityStateFile
			if json.Unmarshal(raw, &disk) != nil || validateCoreIdentityState(disk) != nil || coreIdentityStateDigest(disk) != expected {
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
		return a.apiGovernanceIdentity(r, roleAdmin) && a.coreStoreReady("identity") && r.Context().Err() == nil
	}
	alreadyClean, e := a.recoverCoreMarker(r.Context(), policyReviewActor(who(r)), p.Actor, p.IntentID, coreIdentityAction, p.intentDetail(), p.terminalDetail(), p.Phase, p.BaseSHA, p.ResultSHA, q.AcceptPrepared, q.AcceptPublished, observe, authorize)
	if e != nil || !authorize() {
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

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Extend the existing GraphQL snapshot, not a second transaction store.
// New policies cannot override DETECT/ENFORCE endpoints. Existing exact
// advisory policy edits preserve sibling records and shared fallback identity.
type coreGraphQLPending struct {
	Kind      string `json:"kind"`
	Phase     string `json:"phase"`
	Actor     string `json:"actor"`
	IntentID  string `json:"intent_id"`
	BaseSHA   string `json:"base_sha256"`
	InputSHA  string `json:"input_sha256"`
	ResultSHA string `json:"result_sha256"`
	Endpoint  string `json:"endpoint_operation_id"`
	Binding   string `json:"site_binding_sha256"`
}

const coreGraphQLAction = "api_graphql_authoring"

func (p coreGraphQLPending) intentDetail() string {
	return fmt.Sprintf("kind=%s endpoint=%s binding=%s base=%s input=%s result=%s", p.Kind, p.Endpoint, p.Binding, p.BaseSHA, p.InputSHA, p.ResultSHA)
}
func (p coreGraphQLPending) terminalDetail() string {
	return p.intentDetail() + " intent=" + p.IntentID
}

func (s *graphqlStore) coreSnapshotLocked() graphqlStateFile {
	v := graphqlStateFile{Version: graphqlStateVersion, Saved: s.now().UTC(), Operations: make([]GraphQLOperation, 0, len(s.operations)), Persisted: make([]GraphQLPersistedProfile, 0, len(s.persisted)), Contracts: make([]GraphQLSchemaContract, 0, len(s.contracts)), Policies: make([]GraphQLPolicy, 0, len(s.policies)), Violations: append([]GraphQLViolation(nil), s.violations...), Pending: s.corePending}
	for _, x := range s.operations {
		v.Operations = append(v.Operations, cloneGraphQLOperation(*x))
	}
	for _, x := range s.persisted {
		v.Persisted = append(v.Persisted, cloneGraphQLPersisted(*x))
	}
	for _, x := range s.contracts {
		v.Contracts = append(v.Contracts, cloneGraphQLContract(*x))
	}
	for _, x := range s.policies {
		v.Policies = append(v.Policies, cloneGraphQLPolicy(*x))
	}
	sort.Slice(v.Operations, func(i, j int) bool { return v.Operations[i].ID < v.Operations[j].ID })
	sort.Slice(v.Persisted, func(i, j int) bool { return v.Persisted[i].SHA256Hash < v.Persisted[j].SHA256Hash })
	sort.Slice(v.Contracts, func(i, j int) bool { return v.Contracts[i].ID < v.Contracts[j].ID })
	sort.Slice(v.Policies, func(i, j int) bool { return v.Policies[i].ID < v.Policies[j].ID })
	return v
}
func coreGraphQLStateDigest(v graphqlStateFile) string {
	v.Saved = time.Time{}
	v.Pending = nil
	return investigationHash(v)
}
func coreGraphQLReviewDigest(v graphqlStateFile, binding string) string {
	return investigationHash(struct {
		Contracts []GraphQLSchemaContract
		Policies  []GraphQLPolicy
		Binding   string
	}{v.Contracts, v.Policies, binding})
}
func validateCoreGraphQLState(v graphqlStateFile) error {
	bad := errInvestigationUncertain
	if len(v.Contracts) > graphqlMaxSchemaContracts || len(v.Policies) > graphqlMaxPolicies || len(v.Operations) > graphqlMaxOperations || len(v.Persisted) > graphqlMaxPersistedQueries || len(v.Violations) > graphqlMaxViolations {
		return bad
	}
	contracts := map[string]string{}
	ids := map[string]bool{}
	for _, x := range v.Contracts {
		if !validGraphQLSchemaContract(x) || ids[x.ID] {
			return bad
		}
		ids[x.ID] = true
		contracts[x.ID] = x.EndpointOperationID
	}
	ids = map[string]bool{}
	for _, x := range v.Policies {
		if !validGraphQLPolicy(x) || ids[x.ID] || x.SchemaContractID != "" && contracts[x.SchemaContractID] != x.EndpointOperationID {
			return bad
		}
		ids[x.ID] = true
	}
	ids = map[string]bool{}
	for _, x := range v.Operations {
		if !validGraphQLOperation(x, time.Time{}) || ids[x.ID] {
			return bad
		}
		ids[x.ID] = true
	}
	ids = map[string]bool{}
	for _, x := range v.Persisted {
		if !validGraphQLPersisted(x, time.Time{}) || ids[x.SHA256Hash] {
			return bad
		}
		ids[x.SHA256Hash] = true
	}
	for _, x := range v.Violations {
		if !validGraphQLViolation(x) {
			return bad
		}
	}
	return nil
}
func validateCoreGraphQLPending(v graphqlStateFile) error {
	p := v.Pending
	if p == nil {
		return nil
	}
	if v.Version != graphqlStateVersion || !validPolicyReviewActor(p.Actor) || !validDeliveryEventID(p.IntentID) || !scopeDigest(p.BaseSHA) || !scopeDigest(p.ResultSHA) || !scopeDigest(p.InputSHA) || !scopeDigest(p.Binding) || !validSequenceOperationID(p.Endpoint) || (p.Kind != "schema" && p.Kind != "policy" && p.Kind != "schema_delete" && p.Kind != "policy_delete" && p.Kind != "policy_detect" && p.Kind != "policy_enforce" && p.Kind != "policy_return_detect" && p.Kind != "policy_edit_detect" && p.Kind != "policy_edit_learn" && p.Kind != "schema_replace") || validateCoreGraphQLState(v) != nil {
		return errInvestigationUncertain
	}
	hash := coreGraphQLStateDigest(v)
	if (p.Phase == "prepared" || p.Phase == "reserved") && hash == p.BaseSHA || p.Phase == "published" && hash == p.ResultSHA {
		return nil
	}
	return errInvestigationUncertain
}
func (s *graphqlStore) coreAdoptLocked(v graphqlStateFile) {
	s.operations = map[string]*GraphQLOperation{}
	for _, x := range v.Operations {
		cp := cloneGraphQLOperation(x)
		s.operations[x.ID] = &cp
	}
	s.persisted = map[string]*GraphQLPersistedProfile{}
	for _, x := range v.Persisted {
		cp := cloneGraphQLPersisted(x)
		s.persisted[x.SHA256Hash] = &cp
	}
	s.contracts = map[string]*GraphQLSchemaContract{}
	for _, x := range v.Contracts {
		cp := cloneGraphQLContract(x)
		s.contracts[x.ID] = &cp
	}
	s.policies = map[string]*GraphQLPolicy{}
	for _, x := range v.Policies {
		cp := cloneGraphQLPolicy(x)
		s.policies[x.ID] = &cp
	}
	s.violations = append([]GraphQLViolation(nil), v.Violations...)
	s.corePending = v.Pending
	s.rebuildRuntimeLocked()
}

type coreGraphQLRequest struct {
	Preview  bool           `json:"preview"`
	BaseSHA  string         `json:"base_sha256,omitempty"`
	InputSHA string         `json:"input_sha256,omitempty"`
	Name     string         `json:"name,omitempty"`
	Endpoint string         `json:"endpoint_operation_id,omitempty"`
	SDL      string         `json:"sdl,omitempty"`
	Policy   *GraphQLPolicy `json:"policy,omitempty"`
	Action   string         `json:"action,omitempty"`
	TargetID string         `json:"target_id,omitempty"`
	Reason   string         `json:"reason,omitempty"`
}

func (q coreGraphQLRequest) inputDigest(kind, binding string) string {
	q.Preview = false
	q.BaseSHA = ""
	q.InputSHA = ""
	return investigationHash(struct {
		Kind    string
		Binding string
		Request coreGraphQLRequest
	}{kind, binding, q})
}
func coreGraphQLCandidate(base graphqlStateFile, q coreGraphQLRequest, kind, actor string, now time.Time) (graphqlStateFile, error) {
	bad := func() (graphqlStateFile, error) { return graphqlStateFile{}, errors.New("GraphQL candidate refused") }
	if base.Pending != nil || validateCoreGraphQLState(base) != nil || (kind != "policy_enforce" && kind != "policy_return_detect" && kind != "schema_replace" && kind != "policy_delete" && q.Reason != "") {
		return bad()
	}
	if kind == "policy_delete" && q.Reason != "" && !coreEnforcementReason(q.Reason) {
		return bad()
	}
	// Reuse the existing parser and policy validators on a detached store. No
	// background worker, remote fetch or change to the live runtime occurs here.
	tmp := newGraphQLStore()
	tmp.now = func() time.Time { return now }
	tmp.coreAdoptLocked(base)
	if kind == "schema_delete" || kind == "policy_delete" || kind == "policy_detect" || kind == "policy_enforce" || kind == "policy_return_detect" {
		if err := coreGraphQLMaintain(tmp, base, q, kind, actor); err != nil {
			return bad()
		}
	} else if kind == "schema" || kind == "schema_replace" {
		if kind == "schema" && (q.Action != "" || q.TargetID != "") || kind == "schema_replace" && (q.Action != "replace" || !coreEnforcementReason(q.Reason)) {
			return bad()
		}
		if q.Policy != nil || !coreContractName(q.Name) || strings.TrimSpace(q.Endpoint) != q.Endpoint {
			return bad()
		}
		id := graphqlSchemaContractID(q.Endpoint, q.Name)
		if kind == "schema_replace" {
			found := false
			for _, c := range base.Contracts {
				if c.ID == id && q.TargetID == id && c.EndpointOperationID == q.Endpoint {
					found = true
				}
			}
			if !found {
				return bad()
			}
		}
		for _, x := range base.Policies {
			if x.SchemaContractID == id && (kind != "schema_replace" || x.Mode == graphqlModeEnforce) {
				return bad()
			}
		}
		if _, e := tmp.upsertSchemaContract(q.Name, q.Endpoint, q.SDL, actor); e != nil {
			return bad()
		}
		if kind == "schema_replace" && !coreGraphQLSchemaReplacementIsolation(base, tmp.coreSnapshotLocked(), q.Endpoint, id) {
			return bad()
		}
	} else if kind == "policy" || kind == "policy_edit_detect" || kind == "policy_edit_learn" {
		editing := kind != "policy"
		editMode, editAction := graphqlModeDetect, "edit_detect"
		if kind == "policy_edit_learn" {
			editMode, editAction = graphqlModeLearn, "edit_learn"
		}
		if !editing && (q.Action != "" || q.TargetID != "" || q.Endpoint != "") || editing && (q.Action != editAction || q.TargetID == "" || q.Endpoint == "") {
			return bad()
		}
		if q.Name != "" || q.SDL != "" || q.Policy == nil {
			return bad()
		}
		p := *q.Policy
		if p.ID != "" || p.Mode != "" || p.CreatedBy != "" || p.UpdatedBy != "" || !p.CreatedAt.IsZero() || !p.UpdatedAt.IsZero() || strings.TrimSpace(p.EndpointOperationID) != p.EndpointOperationID || strings.TrimSpace(p.OperationName) != p.OperationName || strings.TrimSpace(p.SchemaContractID) != p.SchemaContractID {
			return bad()
		}
		// A reviewed edit of an existing DETECT policy returns it to LEARN.
		// An ordinary create cannot implicitly edit a DETECT policy, and the
		// maintenance lane cannot introduce a shadow or edit enforced policies.
		// Existing named advisory policies may be edited under an unchanged
		// enforced fallback, with all sibling policies preserved. An explicit
		// LEARN edit continues the same reviewed lifecycle after DETECT edits.
		sharedNamedEdit := editing && coreGraphQLNamedAdvisoryUnderEnforcement(base, p.EndpointOperationID, q.TargetID, editMode)
		if kind == "policy_edit_learn" && !sharedNamedEdit {
			return bad()
		}
		targetID := graphqlPolicyID(p.EndpointOperationID, p.OperationName)
		found := false
		shared := false
		for _, x := range base.Policies {
			if x.EndpointOperationID != p.EndpointOperationID {
				continue
			}
			if x.ID == targetID {
				found = true
				if editing {
					if x.Mode != editMode || q.TargetID != targetID || q.Endpoint != p.EndpointOperationID {
						return bad()
					}
				} else if x.Mode != graphqlModeLearn {
					return bad()
				}
				continue
			}
			shared = true
			if x.Mode == graphqlModeEnforce && !sharedNamedEdit {
				return bad()
			}
		}
		if editing && (!found || !coreEnforcementReason(p.Reason)) {
			return bad()
		}
		if !found {
			// Never create a new override of an already detecting or enforcing
			// policy. Existing exact LEARN/DETECT identities are different.
			for _, x := range base.Policies {
				if x.EndpointOperationID == p.EndpointOperationID && x.Mode != graphqlModeLearn {
					return bad()
				}
			}
		}
		if _, e := tmp.upsertPolicy(p, actor); e != nil {
			return bad()
		}
		if found && shared && !coreGraphQLExistingPolicyEditIsolation(base, tmp.coreSnapshotLocked(), p.EndpointOperationID, targetID) {
			return bad()
		}
		if sharedNamedEdit && !coreGraphQLNamedAdvisoryIsolation(base, tmp.coreSnapshotLocked(), p.EndpointOperationID, q.TargetID, graphqlModeLearn) {
			return bad()
		}
	} else {
		return bad()
	}
	v := tmp.coreSnapshotLocked()
	if validateCoreGraphQLState(v) != nil {
		return bad()
	}
	return v, nil
}

// Existing exact policy edits must preserve every sibling and the endpoint's
// fallback identity. The explicitly reviewed target returns to LEARN.
func coreGraphQLExistingPolicyEditIsolation(base, next graphqlStateFile, endpoint, targetID string) bool {
	if len(base.Policies) != len(next.Policies) || !reflect.DeepEqual(base.Contracts, next.Contracts) {
		return false
	}
	old := make(map[string]GraphQLPolicy, len(base.Policies))
	var beforeFallback, afterFallback GraphQLPolicy
	for _, p := range base.Policies {
		old[p.ID] = p
		if p.EndpointOperationID == endpoint && (beforeFallback.ID == "" || graphqlFallbackPolicyBetter(p, beforeFallback)) {
			beforeFallback = p
		}
	}
	found := false
	for _, p := range next.Policies {
		prior, ok := old[p.ID]
		if !ok {
			return false
		}
		if p.ID == targetID {
			if prior.Mode == graphqlModeEnforce || p.Mode != graphqlModeLearn || p.EndpointOperationID != endpoint || p.OperationName != prior.OperationName {
				return false
			}
			found = true
		} else if !reflect.DeepEqual(prior, p) {
			return false
		}
		if p.EndpointOperationID == endpoint && (afterFallback.ID == "" || graphqlFallbackPolicyBetter(p, afterFallback)) {
			afterFallback = p
		}
	}
	return found && beforeFallback.ID != "" && beforeFallback.ID == afterFallback.ID
}

// A body-free projection of exact affected policy identities and modes; the
// reviewed base/input hashes still authorize the complete detached candidate.
func coreGraphQLPolicyChanges(base, next graphqlStateFile) []map[string]string {
	old := make(map[string]GraphQLPolicy, len(base.Policies))
	for _, p := range base.Policies {
		old[p.ID] = p
	}
	changes := make([]map[string]string, 0)
	for _, p := range next.Policies {
		prior, ok := old[p.ID]
		if !ok || !reflect.DeepEqual(prior, p) {
			changes = append(changes, map[string]string{"policy_id": p.ID, "operation_name": p.OperationName, "before_mode": prior.Mode, "after_mode": p.Mode})
		}
		delete(old, p.ID)
	}
	for _, p := range old {
		changes = append(changes, map[string]string{"policy_id": p.ID, "operation_name": p.OperationName, "before_mode": p.Mode, "after_mode": "REMOVED"})
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i]["policy_id"] < changes[j]["policy_id"] })
	return changes
}

func (a *adminServer) handleReviewedGraphQL(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.graphql == nil || a.srv.apiOps == nil || !a.apiGovernanceIdentity(r, roleOperator) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q coreGraphQLRequest
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	if !reviewJSON(w, r, &q, 512<<10) {
		return
	}
	kind := "schema"
	endpoint := q.Endpoint
	if r.URL.Path == "/api/security/graphql/policies" {
		kind = "policy"
		if q.Action == "" {
			if q.Policy == nil {
				http.Error(w, "policy required", 400)
				return
			}
			endpoint = q.Policy.EndpointOperationID
		}
	}
	role := roleOperator
	if q.Action != "" {
		if q.Action == "delete" {
			kind += "_delete"
		} else if q.Action == "replace" && kind == "schema" {
			kind = "schema_replace"
		} else if q.Action == "detect" && kind == "policy" {
			kind = "policy_detect"
		} else if kind == "policy" && (q.Action == "enforce" || q.Action == "return_detect" || q.Action == "edit_detect" || q.Action == "edit_learn") {
			kind = "policy_" + q.Action
		} else {
			http.Error(w, "maintenance action refused", 422)
			return
		}
		role = roleAdmin
		if !a.apiGovernanceIdentity(r, role) {
			http.Error(w, "forbidden", 403)
			return
		}
	}
	if !validSequenceOperationID(endpoint) || q.Preview && (q.BaseSHA != "" || q.InputSHA != "") || !q.Preview && (!scopeDigest(q.BaseSHA) || !scopeDigest(q.InputSHA)) {
		http.Error(w, "exact preview required", 422)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, role) || !a.coreStoreReady("graphql") {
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
	s := a.srv.graphql
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corePending != nil {
		http.Error(w, "GraphQL recovery pending", 503)
		return
	}
	base := s.coreSnapshotLocked()
	reviewBase := coreGraphQLReviewDigest(base, binding)
	input := q.inputDigest(kind, binding)
	if !q.Preview && (q.BaseSHA != reviewBase || q.InputSHA != input) {
		http.Error(w, "preview changed", 409)
		return
	}
	actor := policyReviewActor(who(r))
	v, e := coreGraphQLCandidate(base, q, kind, actor, s.now().UTC())
	if e != nil {
		http.Error(w, "candidate refused", 422)
		return
	}
	if q.Preview {
		if !a.apiGovernanceIdentity(r, role) || r.Context().Err() != nil {
			http.Error(w, "authority unavailable", 403)
			return
		}
		writeJSON(w, map[string]any{"base_sha256": reviewBase, "input_sha256": input, "site_binding_sha256": binding, "operation": kind, "policy_changes": coreGraphQLPolicyChanges(base, v), "advisory_only": kind != "policy_enforce" && kind != "policy_return_detect" && kind != "policy_delete", "qualification_verified": false})
		return
	}
	p := coreGraphQLPending{Kind: kind, Phase: "prepared", Actor: actor, BaseSHA: coreGraphQLStateDigest(base), ResultSHA: coreGraphQLStateDigest(v), InputSHA: input, Endpoint: endpoint, Binding: binding}
	if a.audit == nil || !a.apiGovernanceIdentity(r, role) || r.Context().Err() != nil {
		http.Error(w, "authority unavailable", 503)
		return
	}
	// Reserve and durably write the exact predecessor before the first
	// intent append. A crash cannot leave a new unlocatable intent here.
	id, idErr := newDeliveryEventID()
	if idErr != nil || !validDeliveryEventID(id) {
		http.Error(w, "intent identity unavailable", 503)
		return
	}
	p.IntentID = id
	p.Phase = "reserved"
	path := apiSecurityStatePath(a.srv.configPath, "api-graphql.json")
	base.Pending = &p
	if validateCoreGraphQLPending(base) != nil {
		http.Error(w, "prepared state refused", 503)
		return
	}
	if e = atomicWriteJSONMode(path, base, true, packageAPIStateMax); e != nil {
		if errors.Is(e, errStateDirectorySync) {
			s.coreAdoptLocked(base)
		}
		http.Error(w, "prepare refused or uncertain", 503)
		return
	}
	s.coreAdoptLocked(base)
	intent := a.audit.addReservedEntry(actor, coreGraphQLAction+".intent", p.intentDetail(), p.IntentID, nil)
	if intent.User != actor || !validReceiptAudit(intent, coreGraphQLAction+".intent", p.intentDetail()) {
		http.Error(w, "reserved base requires recovery; durable audit unavailable", 503)
		return
	}
	if !a.apiGovernanceIdentity(r, role) || r.Context().Err() != nil {
		http.Error(w, "prepared state requires cancellation", 503)
		return
	}
	published := p
	published.Phase = "published"
	v.Pending = &published
	if validateCoreGraphQLPending(v) != nil {
		http.Error(w, "publication refused", 503)
		return
	}
	if e = atomicWriteJSONMode(path, v, true, packageAPIStateMax); e != nil {
		if errors.Is(e, errStateDirectorySync) {
			s.coreAdoptLocked(v)
		}
		http.Error(w, "publication uncertain; recover", 503)
		return
	}
	s.coreAdoptLocked(v)
	end := a.audit.addEntry(actor, coreGraphQLAction+".committed", published.terminalDetail())
	if end.EventID == p.IntentID || end.User != actor || !validReceiptAudit(end, coreGraphQLAction+".committed", published.terminalDetail()) {
		http.Error(w, "terminal audit unavailable; recover", 503)
		return
	}
	v.Pending = nil
	if atomicWriteJSONMode(path, v, true, packageAPIStateMax) != nil {
		http.Error(w, "marker clearing uncertain", 503)
		return
	}
	s.coreAdoptLocked(v)
	writeJSON(w, map[string]any{"committed": true, "operation": kind, "advisory_only": kind != "policy_enforce" && kind != "policy_return_detect" && kind != "policy_delete", "qualification_verified": false})
}

func (a *adminServer) handleGraphQLAuthoringRecovery(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.graphql == nil || !a.apiGovernanceIdentity(r, roleAdmin) {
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
	s := a.srv.graphql
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.corePending
	if r.Method == http.MethodGet {
		writeJSON(w, map[string]any{"pending": p})
		return
	}
	v := s.coreSnapshotLocked()
	if !a.coreStoreReady("graphql") || p == nil || p.IntentID != q.IntentID || validateCoreGraphQLPending(v) != nil {
		http.Error(w, "recovery refused", 503)
		return
	}
	path := apiSecurityStatePath(a.srv.configPath, "api-graphql.json")
	// The pending image and any marker-free retry must match the entire retained snapshot.
	expected := coreGraphQLStateDigest(v)
	observe := func() (bool, error) {
		clean := false
		err := confirmPublishedCoreState(path, func(raw []byte) bool {
			var disk graphqlStateFile
			if json.Unmarshal(raw, &disk) != nil || validateCoreGraphQLPending(disk) != nil || coreGraphQLStateDigest(disk) != expected {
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
		return a.apiGovernanceIdentity(r, roleAdmin) && a.coreStoreReady("graphql") && r.Context().Err() == nil
	}
	alreadyClean, e := a.recoverCoreMarker(r.Context(), policyReviewActor(who(r)), p.Actor, p.IntentID, coreGraphQLAction, p.intentDetail(), p.terminalDetail(), p.Phase, p.BaseSHA, p.ResultSHA, q.AcceptPrepared, q.AcceptPublished, observe, authorize)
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

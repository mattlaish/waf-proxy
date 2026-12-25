package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const contractReviewStateVersion = 3

type contractImportPending struct {
	Kind      string `json:"kind,omitempty"`
	Phase     string `json:"phase,omitempty"`
	Actor     string `json:"actor"`
	IntentID  string `json:"intent_id"`
	BaseSHA   string `json:"base_sha256"`
	InputSHA  string `json:"input_sha256"`
	ResultSHA string `json:"result_sha256"`
	VersionID string `json:"version_id"`
}

func (p contractImportPending) action() string {
	if p.Kind == "match" || p.Kind == "compare" {
		return "api_contract_" + p.Kind
	}
	return "api_contract_import"
}
func (p contractImportPending) intentDetail() string {
	return fmt.Sprintf("base=%s input=%s result=%s version=%s", p.BaseSHA, p.InputSHA, p.ResultSHA, p.VersionID)
}
func (p contractImportPending) terminalDetail() string {
	return p.intentDetail() + " intent=" + p.IntentID
}
func contractStateDigest(v contractStateFile) string {
	v.Saved = time.Time{}
	if v.Version != 2 {
		v.Version = contractReviewStateVersion
	}
	v.Pending = nil
	return investigationHash(v)
}
func validateContractImportPending(v contractStateFile) error {
	p := v.Pending
	if p == nil {
		return nil
	}
	if !((v.Version == 2 && scopeOIDCUser(p.Actor) && p.Kind == "" && p.Phase == "") || (v.Version == contractReviewStateVersion && (p.Kind == "import" || p.Kind == "match" || p.Kind == "compare") && (p.Phase == "prepared" || p.Phase == "reserved" || p.Phase == "published"))) || !validPolicyReviewActor(p.Actor) || !validDeliveryEventID(p.IntentID) || !scopeDigest(p.BaseSHA) || !scopeDigest(p.InputSHA) || !scopeDigest(p.ResultSHA) || len(p.VersionID) != 16 {
		return errInvestigationUncertain
	}
	if p.Phase == "prepared" || p.Phase == "reserved" {
		if contractStateDigest(v) != p.BaseSHA {
			return errInvestigationUncertain
		}
		return nil
	}
	ver, ok := v.Versions[p.VersionID]
	_, contractOK := v.Contracts[ver.ContractID]
	count := 0
	for _, id := range v.ContractVersions[ver.ContractID] {
		if id == p.VersionID {
			count++
		}
	}
	if !ok || !contractOK || ver.ID != p.VersionID || count != 1 || len(v.Operations[p.VersionID]) != ver.OperationCount || contractStateDigest(v) != p.ResultSHA {
		return errInvestigationUncertain
	}
	return nil
}
func (s *contractStore) snapshotLocked() contractStateFile {
	version := contractReviewStateVersion
	if s.pending != nil && s.pending.Kind == "" {
		version = 2
	}
	return contractStateFile{Version: version, Saved: time.Now().UTC(), Contracts: cloneMap(s.contracts), Versions: cloneMap(s.versions), ContractVersions: cloneStringSliceMap(s.contractVersions), Operations: cloneContractOperationsMap(s.operations), Bindings: cloneBindingsMap(s.bindings), Diffs: cloneDiffsMap(s.diffs), Pending: s.pending}
}
func (s *contractStore) adoptLocked(v contractStateFile) {
	s.contracts = v.Contracts
	s.versions = v.Versions
	s.contractVersions = v.ContractVersions
	s.operations = v.Operations
	s.bindings = v.Bindings
	s.diffs = v.Diffs
	s.pending = v.Pending
}
func (s *contractStore) importReady() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pending == nil && !s.importUncertain
}

type coreContractRequest struct {
	Name        string `json:"name"`
	Application string `json:"application"`
	Document    string `json:"document"`
	Preview     bool   `json:"preview"`
	BaseSHA     string `json:"base_sha256,omitempty"`
	InputSHA    string `json:"input_sha256,omitempty"`
}

func (q coreContractRequest) inputDigest() string {
	return investigationHash(struct{ Name, Application, Document string }{q.Name, q.Application, q.Document})
}

// Reuse existing parser/import semantics in a detached in-memory candidate.
// JSON-only here avoids introducing YAML alias expansion to a newly admitted
// mutation. No external refs, bindings, enforcement, or inferred identity.
func coreContractName(name string) bool {
	if !scopeName(name) {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == ' ') {
			return false
		}
	}
	return true
}
func (s *contractStore) prepareImportLocked(q coreContractRequest) (contractStateFile, APIContractVersion, error) {
	if s.pending != nil || s.importUncertain || !coreContractName(q.Name) || !coreContractName(q.Application) || len(q.Document) > 1<<20 || !json.Valid([]byte(q.Document)) || validateBoundedAPIJSON([]byte(q.Document), true, 32, 512) != nil {
		return contractStateFile{}, APIContractVersion{}, errors.New("invalid or fenced contract import")
	}
	base := s.snapshotLocked()
	if prior, ok := s.contracts[shortContractHash(q.Application+"|"+strings.ToLower(q.Name))]; ok && (prior.Application != q.Application || !strings.EqualFold(prior.Name, q.Name)) {
		return contractStateFile{}, APIContractVersion{}, errors.New("contract identity conflict")
	}
	candidate := newContractStore()
	candidate.adoptLocked(base)
	version, err := candidate.importDocument(q.Name, q.Application, q.Document)
	if err != nil {
		return contractStateFile{}, APIContractVersion{}, err
	}
	if _, exists := s.versions[version.ID]; exists || len(candidate.contracts) > 128 || len(candidate.versions) > 512 || version.OperationCount < 1 || version.OperationCount > 512 {
		return contractStateFile{}, APIContractVersion{}, errors.New("duplicate or oversized import")
	}
	v := candidate.snapshotLocked()
	raw, err := json.MarshalIndent(v, "", "  ")
	var roundtrip contractStateFile
	if err != nil || len(raw) > packageAPIStateMax-4096 || json.Unmarshal(raw, &roundtrip) != nil || contractStateDigest(roundtrip) != contractStateDigest(v) {
		return contractStateFile{}, APIContractVersion{}, errors.New("contract state budget")
	}
	return v, version, nil
}
func (a *adminServer) handleReviewedContractImport(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.contracts == nil || !a.apiGovernanceIdentity(r, roleOperator) {
		http.Error(w, "forbidden or unavailable", 403)
		return
	}
	var q coreContractRequest
	if !reviewJSON(w, r, &q, 2<<20) {
		return
	}
	if (q.Preview && (q.BaseSHA != "" || q.InputSHA != "")) || (!q.Preview && (!scopeDigest(q.BaseSHA) || q.InputSHA != q.inputDigest())) {
		http.Error(w, "exact import preview required", 422)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, roleOperator) || !a.coreStoreReady("api_contracts") {
		http.Error(w, "contract authoring unavailable", 503)
		return
	}
	s := a.srv.contracts
	s.mu.Lock()
	defer s.mu.Unlock()
	base := contractStateDigest(s.snapshotLocked())
	if !scopeDigest(base) {
		http.Error(w, "contract base unavailable", 503)
		return
	}
	if !q.Preview && q.BaseSHA != base {
		http.Error(w, "contract base changed", 409)
		return
	}
	v, version, err := s.prepareImportLocked(q)
	if err != nil {
		http.Error(w, "contract candidate refused", 422)
		return
	}
	if q.Preview {
		writeJSON(w, map[string]any{"base_sha256": base, "input_sha256": q.inputDigest(), "version_id": version.ID, "operation_count": version.OperationCount, "schema_count": version.SchemaCount, "advisory_only": true})
		return
	}
	if !a.apiGovernanceIdentity(r, roleOperator) || a.audit == nil {
		http.Error(w, "authority unavailable", 503)
		return
	}
	p := contractImportPending{Kind: "import", Actor: policyReviewActor(who(r)), BaseSHA: base, InputSHA: q.InputSHA, ResultSHA: contractStateDigest(v), VersionID: version.ID}
	if !a.commitReviewedContract(w, r, s, v, p) {
		return
	}
	writeJSONCode(w, 201, version)
}

// One commit path for imports and derived advisory state. Caller owns applyMu
// and the contract store lock. No other store is mutated in this transaction.
func (a *adminServer) commitReviewedContract(w http.ResponseWriter, r *http.Request, s *contractStore, v contractStateFile, p contractImportPending) bool {
	if a.audit == nil || !a.apiGovernanceIdentity(r, roleOperator) || s.pending != nil || s.importUncertain {
		http.Error(w, "authority unavailable", 503)
		return false
	}
	if validateContractV3State(s.snapshotLocked()) != nil || validateContractV3State(v) != nil {
		http.Error(w, "state semantic compatibility refused", 503)
		return false
	}
	action := p.action()
	id, idErr := newDeliveryEventID()
	if idErr != nil || !validDeliveryEventID(id) {
		http.Error(w, "intent identity unavailable", 503)
		return false
	}
	p.IntentID = id
	path := apiSecurityStatePath(a.srv.configPath, "api-contracts.json")
	// Persist the predecessor and exact intent before attempting publication.
	// A restart with this phase never resumes or replays the candidate.
	prepared := s.snapshotLocked()
	p.Phase = "reserved"
	prepared.Pending = &p
	if validateContractImportPending(prepared) != nil {
		http.Error(w, "prepared marker refused", 503)
		return false
	}
	if err := atomicWriteJSONMode(path, prepared, true, packageAPIStateMax); err != nil {
		if errors.Is(err, errStateDirectorySync) {
			s.adoptLocked(prepared)
			s.importUncertain = true
		}
		http.Error(w, "prepared state refused or uncertain", 503)
		return false
	}
	s.adoptLocked(prepared)
	s.importUncertain = true
	intent := a.audit.addReservedEntry(p.Actor, action+".intent", p.intentDetail(), p.IntentID, nil)
	if intent.EventID != p.IntentID || intent.User != p.Actor || !validReceiptAudit(intent, action+".intent", p.intentDetail()) {
		http.Error(w, "reserved base requires recovery; durable audit unavailable", 503)
		return false
	}
	if !a.apiGovernanceIdentity(r, roleOperator) || r.Context().Err() != nil {
		http.Error(w, "prepared state requires cancellation", 503)
		return false
	}
	// Keep the prepared marker immutable in memory until rename has occurred.
	published := p
	published.Phase = "published"
	v.Pending = &published
	if validateContractImportPending(v) != nil {
		http.Error(w, "publication refused", 503)
		return false
	}
	if err := atomicWriteJSONMode(path, v, true, packageAPIStateMax); err != nil {
		if errors.Is(err, errStateDirectorySync) {
			s.adoptLocked(v)
		}
		http.Error(w, "contract publication uncertain or refused; recovery required", 503)
		return false
	}
	s.adoptLocked(v)
	s.importUncertain = true
	end := a.audit.addEntry(p.Actor, action+".committed", p.terminalDetail())
	if end.EventID == p.IntentID || end.User != p.Actor || !validReceiptAudit(end, action+".committed", p.terminalDetail()) {
		http.Error(w, "contract terminal audit unavailable; recovery required", 503)
		return false
	}
	v.Pending = nil
	if atomicWriteJSONMode(path, v, true, packageAPIStateMax) != nil {
		http.Error(w, "contract marker clearing uncertain", 503)
		return false
	}
	s.adoptLocked(v)
	s.importUncertain = false
	return true
}

func (a *adminServer) handleContractImportRecovery(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.contracts == nil || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q struct {
		IntentID        string `json:"intent_id"`
		ResultSHA       string `json:"result_sha256,omitempty"`
		AcceptPublished bool   `json:"accept_published_state,omitempty"`
		AcceptPrepared  bool   `json:"accept_prepared_base,omitempty"`
		BaseSHA         string `json:"base_sha256,omitempty"`
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	if r.Method != http.MethodGet {
		if !reviewJSON(w, r, &q, 1024) {
			return
		}
		if !validDeliveryEventID(q.IntentID) || (q.AcceptPublished && !scopeDigest(q.ResultSHA)) || (!q.AcceptPublished && q.ResultSHA != "") || (q.AcceptPrepared && (q.AcceptPublished || !scopeDigest(q.BaseSHA))) || (!q.AcceptPrepared && q.BaseSHA != "") {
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
	s := a.srv.contracts
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending
	if r.Method == http.MethodGet {
		out := map[string]any{"pending": p != nil, "persistence_uncertain": s.importUncertain}
		if p != nil {
			out["intent_id"] = p.IntentID
			out["result_sha256"] = p.ResultSHA
			out["base_sha256"] = p.BaseSHA
			out["phase"] = p.Phase
			out["operation"] = p.Kind
		}
		writeJSON(w, out)
		return
	}
	v := s.snapshotLocked()
	if !a.coreStoreReady("api_contracts") || p == nil || !s.importUncertain || p.IntentID != q.IntentID || validateContractImportPending(v) != nil {
		http.Error(w, "recovery refused", 503)
		return
	}
	path := apiSecurityStatePath(a.srv.configPath, "api-contracts.json")
	expected := contractStateDigest(v)
	observe := func() (bool, error) {
		clean := false
		err := confirmPublishedCoreState(path, func(raw []byte) bool {
			var disk contractStateFile
			if json.Unmarshal(raw, &disk) != nil || contractStateDigest(disk) != expected {
				return false
			}
			if disk.Pending != nil {
				return *disk.Pending == *p && validateContractImportPending(disk) == nil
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
		return a.apiGovernanceIdentity(r, roleAdmin) && a.coreStoreReady("api_contracts") && r.Context().Err() == nil
	}
	alreadyClean, err := a.recoverCoreMarker(r.Context(), policyReviewActor(who(r)), p.Actor, p.IntentID, p.action(), p.intentDetail(), p.terminalDetail(), p.Phase, p.BaseSHA, p.ResultSHA, q.AcceptPrepared, q.AcceptPublished, observe, authorize)
	if err != nil || r.Context().Err() != nil || !a.apiGovernanceIdentity(r, roleAdmin) {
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
	s.adoptLocked(v)
	s.importUncertain = false
	writeJSON(w, map[string]any{"reconciled": true, "replayed": false, "published_state_observation": q.AcceptPublished, "prepared_base_canceled": q.AcceptPrepared})
}

// Existing contract read paths share applyMu with reviewed import/recovery.
// Underlying read methods keep their own RLocks; no half-published import is
// exposed through the admin contract API. Existing bindings are unchanged.
func (a *adminServer) contractReadFence(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.srv == nil || a.srv.contracts == nil {
			http.Error(w, "contract unavailable", 503)
			return
		}
		a.srv.applyMu.Lock()
		defer a.srv.applyMu.Unlock()
		if !a.srv.contracts.importReady() {
			http.Error(w, "contract import recovery pending", 503)
			return
		}
		next(w, r)
	}
}

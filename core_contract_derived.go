package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
)

type contractDerivedRequest struct {
	Site    string `json:"site,omitempty"`
	From    string `json:"from_version_id,omitempty"`
	To      string `json:"to_version_id,omitempty"`
	Preview bool   `json:"preview"`
	Base    string `json:"base_sha256,omitempty"`
	Result  string `json:"result_sha256,omitempty"`
	Input   string `json:"input_sha256,omitempty"`
}

// Only the explicitly reviewed application's site observation is used. No
// raw requests or other sites' operation IDs become binding candidates.
func reviewedMatchObservations(observed []apiOperation, site string) []apiOperation {
	out := []apiOperation{}
	for _, op := range observed {
		if op.Site == site && !op.Ignored && validSequenceOperationID(op.ID) && op.ID == apiOperationID(op.Site, op.Method, op.Path) {
			out = append(out, op)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
func prepareContractDerived(base contractStateFile, id, kind string, q contractDerivedRequest, observed []apiOperation) (contractStateFile, string, any, error) {
	bad := errors.New("derived candidate refused")
	if _, ok := base.Contracts[id]; !ok {
		return contractStateFile{}, "", nil, bad
	}
	v := base
	var version string
	var result any
	switch kind {
	case "match":
		if !scopeName(q.Site) || q.From != "" || q.To != "" || len(observed) > 10000 {
			return v, "", nil, bad
		}
		ids := base.ContractVersions[id]
		if len(ids) == 0 {
			return v, "", nil, bad
		}
		version = ids[len(ids)-1]
		ver, ok := base.Versions[version]
		ops := base.Operations[version]
		if !ok || ver.ContractID != id || len(ops) < 1 || len(ops) > 512 || len(ops) != ver.OperationCount {
			return v, "", nil, bad
		}
		rows := matchContractOperations(ver, ops, reviewedMatchObservations(observed, q.Site))
		// Ambiguous evidence remains advisory and carries no usable operation ID.
		for i := range rows {
			if rows[i].Status != "MATCHED" {
				rows[i].APIOperationID = ""
			}
		}
		v.Bindings = cloneBindingsMap(base.Bindings)
		v.Bindings[version] = append([]OperationBinding(nil), rows...)
		result = rows
	case "compare":
		if q.Site != "" || q.From == q.To {
			return v, "", nil, bad
		}
		from, ok := base.Versions[q.From]
		to, ok2 := base.Versions[q.To]
		if !ok || !ok2 || from.ContractID != id || to.ContractID != id {
			return v, "", nil, bad
		}
		a, b := base.Operations[from.ID], base.Operations[to.ID]
		if len(a) > 512 || len(b) > 512 || len(a) != from.OperationCount || len(b) != to.OperationCount {
			return v, "", nil, bad
		}
		rows := compareContractVersions(id, from, a, to, b)
		if len(rows) > 4096 {
			return v, "", nil, bad
		}
		// Existing comparison may traverse maps; deterministic ordering is needed
		// for an exact preview/confirm digest.
		sort.Slice(rows, func(i, j int) bool {
			a, b := rows[i], rows[j]
			if a.ID != b.ID {
				return a.ID < b.ID
			}
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			return string(x) < string(y)
		})
		if rows == nil {
			rows = []ContractDiff{}
		}
		v.Diffs = cloneDiffsMap(base.Diffs)
		v.Diffs[id] = append([]ContractDiff(nil), rows...)
		version = to.ID
		result = rows
	default:
		return v, "", nil, bad
	}
	raw, e := json.Marshal(v)
	var roundtrip contractStateFile
	if e != nil || len(raw) > packageAPIStateMax-4096 || json.Unmarshal(raw, &roundtrip) != nil || contractStateDigest(roundtrip) != contractStateDigest(v) {
		return v, "", nil, bad
	}
	return v, version, result, nil
}
func (a *adminServer) handleReviewedContractDerived(w http.ResponseWriter, r *http.Request, kind string) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.contracts == nil || !a.apiGovernanceIdentity(r, roleOperator) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q contractDerivedRequest
	if !reviewJSON(w, r, &q, 8192) {
		return
	}
	if q.Preview && (q.Base != "" || q.Result != "" || q.Input != "") || !q.Preview && (!scopeDigest(q.Base) || !scopeDigest(q.Result) || !scopeDigest(q.Input)) {
		http.Error(w, "exact preview required", 422)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, roleOperator) || !a.coreStoreReady("api_contracts") {
		http.Error(w, "unavailable", 503)
		return
	}
	binding := ""
	if kind == "match" {
		cfg := a.srv.rt.Load().cfg
		_, digest, ok := siteScopeBinding(cfg, q.Site)
		if !ok || a.srv.apiOps == nil {
			http.Error(w, "exact application site required", 422)
			return
		}
		for _, site := range cfg.Sites {
			if site.Name != q.Site && strings.EqualFold(strings.TrimSpace(site.Name), q.Site) {
				http.Error(w, "ambiguous site identity", 422)
				return
			}
		}
		binding = digest
	}
	var observed []apiOperation
	if kind == "match" {
		observed = a.srv.apiOps.snapshot()
	}
	s := a.srv.contracts
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil || s.importUncertain {
		http.Error(w, "recovery required", 503)
		return
	}
	base := s.snapshotLocked()
	baseSHA := contractStateDigest(base)
	if !q.Preview && q.Base != baseSHA {
		http.Error(w, "base changed", 409)
		return
	}
	id := r.PathValue("id")
	v, ver, rows, e := prepareContractDerived(base, id, kind, q, observed)
	if e != nil {
		http.Error(w, "candidate refused", 422)
		return
	}
	resultSHA := contractStateDigest(v)
	inputSHA := investigationHash(struct{ Kind, ID, Site, From, To, Binding string }{kind, id, q.Site, q.From, q.To, binding})
	if q.Preview {
		writeJSON(w, map[string]any{"base_sha256": baseSHA, "result_sha256": resultSHA, "input_sha256": inputSHA, "version_id": ver, "rows": rows, "advisory_only": true, "site_binding_sha256": binding})
		return
	}
	if resultSHA != q.Result || inputSHA != q.Input {
		http.Error(w, "candidate changed", 409)
		return
	}
	// All scope and input selectors are bound into the existing audit intent.
	pending := contractImportPending{Kind: kind, Actor: policyReviewActor(who(r)), BaseSHA: baseSHA, InputSHA: inputSHA, ResultSHA: resultSHA, VersionID: ver}
	if !a.commitReviewedContract(w, r, s, v, pending) {
		return
	}
	writeJSON(w, rows)
}

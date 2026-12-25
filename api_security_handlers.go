package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
)

func (a *adminServer) handleAPIOperationDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	op, ok := a.srv.apiOps.get(id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, op)
}

func (a *adminServer) handleAPIOperationIgnore(w http.ResponseWriter, r *http.Request) {
	if !a.requireNamedGovernance(w, r, roleReviewer) {
		return
	}
	id := r.PathValue("id")
	var req struct {
		Ignored *bool `json:"ignored"`
	}
	if r.URL.RawQuery != "" || !validSequenceOperationID(id) {
		http.Error(w, "invalid operation selector", 400)
		return
	}
	if !reviewJSON(w, r, &req, 1<<16) {
		return
	}
	// The admitted operation restores observation only. Missing/true must
	// never become an implicit request to suppress learning.
	if req.Ignored == nil || *req.Ignored {
		http.Error(w, "only explicit restoration of learning is currently supported", 403)
		return
	}
	result, ok := a.runObservationManagement(w, r, "api_operations", func(actor string, audit func(string, string, string) auditEntry, authorize func() bool) (any, error) {
		return a.srv.apiOps.commitManagement(a.srv.configPath, "ignore", id, actor, nil, func(cp *apiOperationStore) (apiOperation, error) {
			prior, exists := cp.get(id)
			if !exists || !prior.Ignored {
				return apiOperation{}, errInvestigationConflict
			}
			return cp.ignore(id, false)
		}, audit, authorize)
	})
	if ok {
		writeJSON(w, result)
	}
}

func (a *adminServer) handleAPIOperationReclassify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID             string `json:"id"`
		NormalizedPath string `json:"normalized_path"`
		Classification string `json:"classification"`
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	if !reviewJSON(w, r, &req, 1<<16) {
		return
	}
	id := strings.TrimSpace(req.ID)
	if !validSequenceOperationID(id) {
		http.Error(w, "invalid operation selector", 400)
		return
	}
	result, ok := a.runObservationManagement(w, r, "api_operations", func(actor string, audit func(string, string, string) auditEntry, authorize func() bool) (any, error) {
		return a.srv.apiOps.commitManagement(a.srv.configPath, "reclassify", id, actor, func() (func(), bool) { return a.holdOperationReferences(id) }, func(cp *apiOperationStore) (apiOperation, error) {
			return cp.reclassify(id, req.NormalizedPath, req.Classification)
		}, audit, authorize)
	})
	if ok {
		writeJSON(w, result)
	}
}

func (a *adminServer) handleSchemaReview(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.schema == nil || !a.apiGovernanceIdentity(r, roleReviewer) {
		http.Error(w, "named global OIDC MFA reviewer required", 403)
		return
	}
	var req struct {
		Decision string `json:"decision"`
		Revision string `json:"review_revision"`
	}
	if !reviewJSON(w, r, &req, 4096) {
		return
	}
	if r.URL.RawQuery != "" || !scopeDigest(req.Revision) || (req.Decision != "approve" && req.Decision != "return_to_candidate") {
		http.Error(w, "exact revision and decision required", 400)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, roleReviewer) {
		http.Error(w, "forbidden", 403)
		return
	}
	if !a.coreStoreReady("schema_reviews") {
		http.Error(w, "schema review unavailable", 503)
		return
	}
	actor := policyReviewActor(who(r))
	row, err := a.srv.schema.commitExactSchemaReview(a.srv.configPath, r.PathValue("id"), req.Revision, req.Decision, actor, func(action, detail, reservedID string) auditEntry {
		if r.Context().Err() != nil || !a.apiGovernanceIdentity(r, roleReviewer) || a.audit == nil {
			return auditEntry{}
		}
		if reservedID != "" {
			return a.audit.addReservedEntry(actor, action, detail, reservedID, nil)
		}
		return a.audit.addEntry(actor, action, detail)
	}, func() bool { return r.Context().Err() == nil && a.apiGovernanceIdentity(r, roleReviewer) })
	if errors.Is(err, errInvestigationConflict) {
		http.Error(w, "candidate or revision changed; refresh", 409)
		return
	}
	if err != nil {
		http.Error(w, "schema review unavailable or uncertain; do not retry automatically", 503)
		return
	}
	writeJSON(w, row)
}

func (a *adminServer) handleSchemaAIReview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	candidate, ok := a.srv.schema.get(id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if a.srv.ai == nil || !a.srv.ai.snapshotCfg().Enabled {
		http.Error(w, "AI connector is not enabled", http.StatusPreconditionFailed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	review, err := a.srv.ai.reviewSchemaCandidate(ctx, candidate)
	if err != nil {
		http.Error(w, "schema AI review failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	// AI is advisory only: preserve LEARNING/CANDIDATE/REVIEWED lifecycle status.
	updated, ok := a.srv.schema.setReview(id, "", review)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := a.srv.schema.save(a.srv.configPath); err != nil {
		http.Error(w, "schema AI review persistence failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"candidate": updated, "review": review, "enforcement_changed": false})
}

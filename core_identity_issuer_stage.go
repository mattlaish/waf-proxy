package main

import (
	"net/http"
	"reflect"
	"time"
)

// Stage operator-authored issuer metadata using existing state authority.
// This lane never admits a new network trust target. New metadata stays disabled
// until an exact, independently provisioned local snapshot is approved.
// Explicit local replacement preserves all referencing DETECT policies and
// requires a real independently provisioned matching snapshot; ENFORCE stays protected.
type coreIssuerStageRequest struct {
	ReplaceLocal bool            `json:"replace_local,omitempty"`
	Activate     bool            `json:"activate,omitempty"`
	SnapshotSHA  string          `json:"snapshot_sha256,omitempty"`
	Retire       bool            `json:"retire,omitempty"`
	Preview      bool            `json:"preview"`
	BaseSHA      string          `json:"base_sha256,omitempty"`
	InputSHA     string          `json:"input_sha256,omitempty"`
	Reason       string          `json:"reason"`
	Issuer       JWTIssuerConfig `json:"issuer"`
}

func coreIssuerStageCandidate(base apiIdentityStateFile, q coreIssuerStageRequest, actor string) (apiIdentityStateFile, error) {
	bad := func() (apiIdentityStateFile, error) { return apiIdentityStateFile{}, errInvestigationUncertain }
	i := q.Issuer
	if base.Pending != nil || validateCoreIdentityState(base) != nil || !coreEnforcementReason(q.Reason) || !scopeName(i.ID) || len(i.Name) > 512 || len(i.AllowedAlgs) > 16 || !i.CreatedAt.IsZero() || !i.UpdatedAt.IsZero() || i.CreatedBy != "" || i.UpdatedBy != "" {
		return bad()
	}
	old, exists := base.Issuers[i.ID]
	if q.ReplaceLocal {
		if q.Activate || q.Retire || !exists || !old.Enabled || !old.LocalJWKS || !i.Enabled || !i.LocalJWKS || i.Issuer != old.Issuer || i.JWKSURL != old.JWKSURL || (!q.Preview && !scopeDigest(q.SnapshotSHA)) {
			return bad()
		}
	} else if q.Activate {
		if q.Retire || !exists || old.Enabled || !old.LocalJWKS || !scopeDigest(q.SnapshotSHA) || !reflect.DeepEqual(i, JWTIssuerConfig{ID: i.ID}) {
			return bad()
		}
		i = old
		i.Enabled = true
		i.CreatedAt, i.UpdatedAt = time.Time{}, time.Time{}
		i.CreatedBy, i.UpdatedBy = "", ""
	} else if q.SnapshotSHA != "" {
		return bad()
	}

	// Explicit local retirement derives the full existing configuration from
	// the exact reviewed base, never from caller-supplied trust fields.
	if q.Retire {
		if !exists || !old.Enabled || !reflect.DeepEqual(i, JWTIssuerConfig{ID: i.ID}) {
			return bad()
		}
		i = old
		i.Enabled = false
		i.CreatedAt = JWTIssuerConfig{}.CreatedAt
		i.UpdatedAt = JWTIssuerConfig{}.UpdatedAt
		i.CreatedBy, i.UpdatedBy = "", ""
	}
	if !exists && len(base.Issuers) >= 128 {
		return bad()
	}
	if i.Enabled && (!exists || !old.Enabled) && !q.Activate {
		return bad()
	}
	var previous *JWTIssuerConfig
	if exists {
		previous = &old
	}
	normalized, err := normalizeIssuerConfig(i, actor, previous)
	if err != nil || normalized.ID != i.ID {
		return bad()
	}
	if q.ReplaceLocal && sameIssuerRuntimeConfig(normalized, old) {
		return bad()
	}
	for _, p := range base.Policies {
		if p.IssuerID != i.ID {
			continue
		}
		if !normalized.Enabled || (!sameIssuerRuntimeConfig(normalized, old) && (!q.ReplaceLocal || p.Mode != apiIdentityModeDetect)) {
			return bad()
		}
	}
	if !q.ReplaceLocal && (normalized.Enabled || q.Retire || q.Activate) && !sameIssuerRuntimeConfig(normalized, old) {
		return bad()
	}
	tmp := newAPIIdentityStore()
	tmp.coreAdoptLocked(base)
	if _, err = tmp.upsertIssuer(i, actor); err != nil {
		return bad()
	}
	next := tmp.coreSnapshotLocked()
	if q.Retire {
		retired := next.Issuers[i.ID]
		expected := old
		expected.Enabled = false
		expected.UpdatedAt = retired.UpdatedAt
		expected.UpdatedBy = actor
		if retired.UpdatedAt.IsZero() || !reflect.DeepEqual(retired, expected) {
			return bad()
		}
	}
	if !reflect.DeepEqual(base.Policies, next.Policies) || validateCoreIdentityState(next) != nil {
		return bad()
	}
	for id, prior := range base.Issuers {
		if id != i.ID && !reflect.DeepEqual(prior, next.Issuers[id]) {
			return bad()
		}
	}
	return next, nil
}

func (a *adminServer) handleReviewedIssuerStage(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.identity == nil || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q coreIssuerStageRequest
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	if !reviewJSON(w, r, &q, 1<<16) {
		return
	}
	if q.Preview && (q.BaseSHA != "" || q.InputSHA != "") || !q.Preview && (!scopeDigest(q.BaseSHA) || !scopeDigest(q.InputSHA)) {
		http.Error(w, "exact preview required", 422)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, roleAdmin) || !a.coreStoreReady("identity") {
		http.Error(w, "authority unavailable", 503)
		return
	}
	s := a.srv.identity
	s.mu.Lock()
	defer s.mu.Unlock()
	base := s.coreSnapshotLocked()
	if q.Activate {
		old, ok := base.Issuers[q.Issuer.ID]
		if !ok || old.Enabled || !old.LocalJWKS || q.Retire || !reflect.DeepEqual(q.Issuer, JWTIssuerConfig{ID: q.Issuer.ID}) || q.Preview && q.SnapshotSHA != "" || !q.Preview && !scopeDigest(q.SnapshotSHA) {
			http.Error(w, "local activation refused", 422)
			return
		}
		_, digest, err := loadLocalIssuerSnapshot(old)
		if err != nil {
			http.Error(w, "trusted local snapshot unavailable", 422)
			return
		}
		if !q.Preview && q.SnapshotSHA != digest {
			http.Error(w, "snapshot changed", 409)
			return
		}
		q.SnapshotSHA = digest
	}

	if q.ReplaceLocal {
		if q.Preview && q.SnapshotSHA != "" || !q.Preview && !scopeDigest(q.SnapshotSHA) {
			http.Error(w, "exact local snapshot required", 422)
			return
		}
		candidate, err := coreIssuerStageCandidate(base, q, policyReviewActor(who(r)))
		if err != nil {
			http.Error(w, "local issuer replacement refused", 422)
			return
		}
		replacement := candidate.Issuers[q.Issuer.ID]
		_, digest, err := loadLocalIssuerSnapshot(replacement)
		if err != nil {
			if q.Preview {
				// A provisioning preview is not an executable approval. No input
				// or base token is returned until the real snapshot is available.
				writeJSON(w, map[string]any{"snapshot_ready": false, "issuer_binding_sha256": localIssuerBinding(replacement), "issuer_trust_qualified": false})
				return
			}
			http.Error(w, "trusted local snapshot unavailable", 422)
			return
		}
		if !q.Preview && q.SnapshotSHA != digest {
			http.Error(w, "snapshot changed", 409)
			return
		}
		q.SnapshotSHA = digest
	}

	// Distinct issuer-domain marker. Endpoint field is a typed transaction
	// subject digest for this kind, not an asserted API operation.
	binding := investigationHash(struct{ Domain, Issuer string }{"identity-issuer-stage-v1", q.Issuer.ID})
	subject := binding[:32]
	reviewBase := coreIdentityReviewDigest(base, binding)
	request := q
	request.Preview = false
	request.BaseSHA = ""
	request.InputSHA = ""
	input := investigationHash(request)
	if !q.Preview && (q.BaseSHA != reviewBase || q.InputSHA != input) {
		http.Error(w, "preview changed", 409)
		return
	}
	next, err := coreIssuerStageCandidate(base, q, policyReviewActor(who(r)))
	if err != nil {
		http.Error(w, "issuer staging refused", 422)
		return
	}
	if q.Preview {
		if !a.apiGovernanceIdentity(r, roleAdmin) || r.Context().Err() != nil {
			http.Error(w, "authority unavailable", 403)
			return
		}
		writeJSON(w, map[string]any{"base_sha256": reviewBase, "input_sha256": input, "enabled": next.Issuers[q.Issuer.ID].Enabled, "local_jwks": next.Issuers[q.Issuer.ID].LocalJWKS, "issuer_binding_sha256": localIssuerBinding(next.Issuers[q.Issuer.ID]), "snapshot_sha256": q.SnapshotSHA, "snapshot_ready": q.SnapshotSHA != "", "replace_local": q.ReplaceLocal, "issuer_trust_qualified": false})
		return
	}
	p := coreIdentityPending{Kind: "identity_issuer_stage", Phase: "prepared", Actor: policyReviewActor(who(r)), BaseSHA: coreIdentityStateDigest(base), InputSHA: input, ResultSHA: coreIdentityStateDigest(next), Endpoint: subject, Binding: binding}
	authorize := func() bool {
		if !a.apiGovernanceIdentity(r, roleAdmin) || r.Context().Err() != nil || !a.coreStoreReady("identity") {
			return false
		}
		if !q.Activate && !q.ReplaceLocal {
			return true
		}
		// Reuse the existing provisioned snapshot reader at both commit
		// boundaries. A changed or expired snapshot cannot authorize staging.
		set, digest, err := loadLocalIssuerSnapshot(next.Issuers[q.Issuer.ID])
		return err == nil && set != nil && digest == q.SnapshotSHA && time.Now().UTC().Before(set.ExpiresAt) && a.apiGovernanceIdentity(r, roleAdmin) && r.Context().Err() == nil
	}
	if a.commitReviewedIdentity(w, s, base, next, p, authorize) {
		writeJSON(w, map[string]any{"committed": true, "issuer_id": q.Issuer.ID, "enabled": next.Issuers[q.Issuer.ID].Enabled, "local_jwks": next.Issuers[q.Issuer.ID].LocalJWKS, "issuer_binding_sha256": localIssuerBinding(next.Issuers[q.Issuer.ID]), "snapshot_sha256": q.SnapshotSHA, "local_cache_published": false, "issuer_trust_qualified": false})
	}
}

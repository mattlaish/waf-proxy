package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Local snapshots are provisioned independently by the trusted host operator.
// A fixed non-URL marker is retained; this mode never fetches remote JWKS.
func localIssuerBinding(i JWTIssuerConfig) string {
	i.Enabled = false
	i.Name = ""
	i.CreatedAt, i.UpdatedAt = time.Time{}, time.Time{}
	i.CreatedBy, i.UpdatedBy = "", ""
	return investigationHash(i)
}

type localIssuerSnapshot struct {
	Version int             `json:"version"`
	Binding string          `json:"issuer_binding_sha256"`
	Issued  time.Time       `json:"issued_at"`
	Expires time.Time       `json:"expires_at"`
	JWKS    json.RawMessage `json:"jwks"`
}

func parseLocalIssuerSnapshot(raw []byte, i JWTIssuerConfig, now time.Time) (*jwksKeySet, string, error) {
	bad := errors.New("local issuer snapshot unavailable or invalid")
	var d localIssuerSnapshot
	if !i.LocalJWKS || len(raw) == 0 || len(raw) > apiIdentityMaxJWKSBytes || strictOutboxJSON(raw, &d) != nil || d.Version != 1 || d.Binding != localIssuerBinding(i) || d.Issued.IsZero() || d.Expires.IsZero() || d.Issued.After(now) || !now.Before(d.Expires) || d.Expires.Sub(d.Issued) > 24*time.Hour {
		return nil, "", bad
	}
	normalized, err := normalizeIssuerConfig(i, "local", &i)
	if err != nil || !sameIssuerRuntimeConfig(i, normalized) {
		return nil, "", bad
	}
	// Only the public fields understood by the existing parser are admitted.
	var public struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if strictOutboxJSON(d.JWKS, &public) != nil || len(public.Keys) == 0 || len(public.Keys) > 256 {
		return nil, "", bad
	}
	for _, key := range public.Keys {
		for name := range key {
			switch name {
			case "kty", "kid", "use", "alg", "key_ops", "n", "e", "crv", "x", "y":
			default:
				return nil, "", bad
			}
		}
	}
	keys, err := parseJWKS(d.JWKS)
	if err != nil {
		return nil, "", bad
	}
	usable := false
	for _, k := range keys {
		for _, alg := range i.AllowedAlgs {
			if (k.Alg == "" || k.Alg == alg) && compatibleJWTKey(alg, k.Key) {
				usable = true
			}
		}
	}
	if !usable {
		return nil, "", bad
	}
	expiry := now.Add(time.Duration(i.CacheTTLSec) * time.Second)
	if d.Expires.Before(expiry) {
		expiry = d.Expires
	}
	return &jwksKeySet{Keys: keys, FetchedAt: now, ExpiresAt: expiry, SourceSHA: reviewHash(raw)}, reviewHash(raw), nil
}

func loadLocalIssuerSnapshot(i JWTIssuerConfig) (*jwksKeySet, string, error) {
	raw, err := readLocalIssuerTrustFile(localIssuerBinding(i))
	if err != nil {
		return nil, "", err
	}
	return parseLocalIssuerSnapshot(raw, i, time.Now().UTC())
}

type localIssuerRefreshRequest struct {
	Withdraw    bool   `json:"withdraw,omitempty"`
	Preview     bool   `json:"preview"`
	BaseSHA     string `json:"base_sha256,omitempty"`
	SnapshotSHA string `json:"snapshot_sha256,omitempty"`
}

// Reuses the existing refresh route, but only for already enabled local trust.
// No remote request is dispatched, and the cache is not persistent authority.
func (a *adminServer) handleReviewedLocalIssuerRefresh(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || a.srv.identity == nil || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q localIssuerRefreshRequest
	id := r.PathValue("issuer_id")
	if r.URL.RawQuery != "" || !scopeName(id) {
		http.Error(w, "invalid selector", 400)
		return
	}
	if !reviewJSON(w, r, &q, 1024) {
		return
	}
	if q.Preview && (q.BaseSHA != "" || q.SnapshotSHA != "") || !q.Preview && (!scopeDigest(q.BaseSHA) || !scopeDigest(q.SnapshotSHA)) {
		http.Error(w, "exact preview required", 422)
		return
	}
	if !a.srv.applyMu.TryLock() {
		http.Error(w, "busy", 503)
		return
	}
	defer a.srv.applyMu.Unlock()
	authorized := func() bool {
		return r.Context().Err() == nil && a.apiGovernanceIdentity(r, roleAdmin) && a.coreStoreReady("identity")
	}
	if !authorized() {
		http.Error(w, "authority unavailable", 503)
		return
	}
	s := a.srv.identity
	s.mu.Lock()
	defer s.mu.Unlock()
	base := s.coreSnapshotLocked()
	i, ok := base.Issuers[id]
	rt := s.runtimes[id]
	if !ok || !i.Enabled || !i.LocalJWKS || rt == nil || !sameIssuerRuntimeConfig(i, rt.config) || base.Pending != nil || validateCoreIdentityState(base) != nil {
		http.Error(w, "local refresh refused", 422)
		return
	}
	if !rt.refreshMu.TryLock() {
		http.Error(w, "cache busy", 503)
		return
	}
	defer rt.refreshMu.Unlock()
	binding := localIssuerBinding(i)
	current := rt.keys.Load()
	type cacheIdentity struct {
		Source           string
		Fetched, Expires time.Time
	}
	cache := cacheIdentity{}
	if current != nil {
		cache = cacheIdentity{current.SourceSHA, current.FetchedAt, current.ExpiresAt}
	}
	baseSHA := investigationHash(struct {
		State    string
		Cache    cacheIdentity
		Withdraw bool
	}{coreIdentityReviewDigest(base, binding), cache, q.Withdraw})
	var set *jwksKeySet
	var digest string
	var err error
	if q.Withdraw {
		if current == nil || !scopeDigest(current.SourceSHA) {
			http.Error(w, "no reviewed local cache to withdraw", 409)
			return
		}
		set, digest = current, current.SourceSHA
	} else {
		set, digest, err = loadLocalIssuerSnapshot(i)
		if err != nil {
			http.Error(w, "trusted local snapshot unavailable", 422)
			return
		}
	}
	if q.Preview {
		if !authorized() {
			http.Error(w, "authority unavailable", 403)
			return
		}
		writeJSON(w, map[string]any{"base_sha256": baseSHA, "snapshot_sha256": digest, "issuer_binding_sha256": binding, "expires_at": set.ExpiresAt, "key_count": len(set.Keys), "withdraw": q.Withdraw, "external_trust_qualified": false})
		return
	}
	if q.BaseSHA != baseSHA || q.SnapshotSHA != digest {
		http.Error(w, "preview changed", 409)
		return
	}
	if a.audit == nil {
		http.Error(w, "audit unavailable", 503)
		return
	}

	reservation, err := a.audit.reserveAuditWrites(2)
	if err != nil {
		http.Error(w, "audit capacity unavailable", 503)
		return
	}
	defer a.audit.releaseAuditWrites(reservation)
	intentID, e1 := newDeliveryEventID()
	endID, e2 := newDeliveryEventID()
	if e1 != nil || e2 != nil || !validDeliveryEventID(intentID) || !validDeliveryEventID(endID) || intentID == endID || !authorized() {
		http.Error(w, "refresh refused", 503)
		return
	}
	detail := fmt.Sprintf("issuer_binding=%s base=%s snapshot=%s withdraw=%t", binding, baseSHA, digest, q.Withdraw)
	intent := a.audit.addCapacityEntry(policyReviewActor(who(r)), "api_identity.local_refresh.intent", detail, intentID, e1, reservation)
	if intent.User != policyReviewActor(who(r)) || intent.EventID != intentID || !validReceiptAudit(intent, "api_identity.local_refresh.intent", detail) {
		http.Error(w, "durable intent unavailable", 503)
		return
	}
	outcome := "NOT_PUBLISHED"
	status := 409
	if q.Withdraw {
		if authorized() && rt.keys.Load() == current {
			rt.keys.Store(nil)
			outcome = "LOCAL_CACHE_WITHDRAWN"
			status = 200
		}
	} else if fresh, hash, err := loadLocalIssuerSnapshot(i); err == nil && hash == digest && authorized() && time.Now().UTC().Before(fresh.ExpiresAt) {
		rt.keys.Store(fresh)
		set = fresh
		outcome = "LOCAL_CACHE_PUBLISHED"
		status = 200
	}
	terminalDetail := fmt.Sprintf("intent=%s %s outcome=%s", intentID, detail, outcome)
	terminal := a.audit.addCapacityEntry(policyReviewActor(who(r)), "api_identity.local_refresh", terminalDetail, endID, e2, reservation)
	if terminal.User != policyReviewActor(who(r)) || terminal.EventID != endID || !validReceiptAudit(terminal, "api_identity.local_refresh", terminalDetail) {
		http.Error(w, "local cache outcome uncertain; do not blindly retry", 503)
		return
	}
	if status != 200 {
		http.Error(w, "snapshot or authorization changed; not published", status)
		return
	}
	if q.Withdraw {
		writeJSON(w, map[string]any{"outcome": outcome, "snapshot_sha256": digest, "key_count": 0, "audit_event_id": endID, "external_trust_qualified": false})
		return
	}
	writeJSON(w, map[string]any{"outcome": outcome, "snapshot_sha256": digest, "expires_at": set.ExpiresAt, "key_count": len(set.Keys), "audit_event_id": endID, "external_trust_qualified": false})
}

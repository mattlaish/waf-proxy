package main

import (
	"encoding/json"
	"net/http"
	"reflect"
	"time"
)

type scopedPatchCommitRequest struct {
	Site    string `json:"site"`
	Path    string `json:"path"`
	Binding string `json:"site_binding_sha256"`
	PageSHA string `json:"page_policy_sha256"`
}

func scopedDenyChanged(a, b Config) bool {
	rows := func(c Config) map[string][]PagePolicy {
		out := map[string][]PagePolicy{}
		for _, s := range c.Sites {
			for _, p := range s.PagePolicies {
				if p.Source == scopedDenySource {
					out[s.Name] = append(out[s.Name], p)
				}
			}
		}
		return out
	}
	return !reflect.DeepEqual(rows(a), rows(b))
}
func scopedPageSHA(s SiteConfig) string {
	rows := s.PagePolicies
	if rows == nil {
		rows = []PagePolicy{}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return ""
	}
	return reviewHash(raw)
}

// Fixed delegated action, not authority to submit a global policy projection.
// The request binds the exact current site and page-policy digest. The existing
// journal records a one-shot same-actor proposal/intent/outcome; there is no
// scoped pending global proposal or scoped access to the global snapshot.
func (a *adminServer) handleScopedPatchCommit(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	var q scopedPatchCommitRequest
	if r.URL.RawQuery != "" || (r.Method != http.MethodPost && r.Method != http.MethodDelete) {
		http.Error(w, "invalid scoped patch request", 400)
		return
	}
	if !reviewJSON(w, r, &q, 4096) {
		return
	}
	if !scopeName(q.Site) || !scopedDenyPath(q.Path) || !scopeDigest(q.Binding) || !scopeDigest(q.PageSHA) {
		http.Error(w, "invalid scoped patch", 400)
		return
	}
	if a.srv == nil || !a.namedAuditIdentity(r, roleReviewer, scopeSite) {
		http.Error(w, "forbidden", 403)
		return
	}
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if !a.namedAuditIdentity(r, roleReviewer, scopeSite) || !a.coreReviewStoreReady() {
		http.Error(w, "scope unavailable", 503)
		return
	}
	rt := s.rt.Load()
	id, ok := a.scopeIdentity(who(r), r)
	if !ok || rt == nil || id.grants[q.Site] != q.Binding {
		http.Error(w, "forbidden", 403)
		return
	}
	site, ok := scopedSite(rt.cfg, id, q.Site)
	if !ok || scopedPageSHA(site) != q.PageSHA {
		http.Error(w, "site policy changed or forbidden", 409)
		return
	}
	for _, v := range rt.cfg.Sites {
		if v.TemporaryException != nil {
			http.Error(w, "temporary exception requires separate review", 409)
			return
		}
	}
	now := time.Now()
	if a.review.State == "apply_failed_or_uncertain" || a.review.State == "applied_audit_uncertain" || a.review.State == "pending" && now.Before(a.review.Expires) {
		http.Error(w, "existing review requires resolution", 409)
		return
	}
	j, err := openReviewJournal(s.configPath)
	if err != nil {
		http.Error(w, "review journal unavailable", 503)
		return
	}
	defer j.close()
	c, err := cloneConfig(rt.cfg)
	if err != nil {
		http.Error(w, "config unavailable", 503)
		return
	}
	if err = changeScopedDeny(&c, id, scopedDenyRequest{Site: q.Site, Path: q.Path}, r.Method == http.MethodDelete); err != nil || c.validate() != nil {
		http.Error(w, "scoped patch refused", 422)
		return
	}
	// Preserve every current rule snapshot through the reviewed rebuild.
	if _, _, err = ruleTransitionPins(rt, c); err != nil {
		http.Error(w, "rule pins unavailable", 503)
		return
	}
	before, e1 := json.Marshal(policyProjection(rt.cfg))
	after, e2 := json.Marshal(policyProjection(c))
	base, e3 := json.Marshal(rt.cfg)
	target, e4 := json.Marshal(c)
	version, e5 := newDeliveryEventID()
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		http.Error(w, "review unavailable", 503)
		return
	}
	p := newPolicyReview(version, id.user, base, target, before, after, now)
	detail := "site=" + q.Site + " binding=" + q.Binding + " base_page=" + q.PageSHA + " operation=" + r.Method + " path_sha=" + reviewHash([]byte(q.Path)) + " version=" + p.Version
	if !a.reviewAudit(id, "submitted", p) || j.saveProposal(p) != nil {
		http.Error(w, "scoped review evidence unavailable", 503)
		return
	}
	// Both apply-intent audit records follow the durable reservation. Preserve
	// the scoped marker before the generic intent; neither grants dispatch alone.
	digest, err := j.beginAudited(p, id.user, time.Now(), "apply", func() bool {
		return a.audit.add(id.user, "rbac.site.virtual_patch.intent", detail) && a.reviewAudit(id, "single_actor_apply_intent", p)
	})
	if err != nil {
		p.State = "apply_failed_or_uncertain"
		a.review = p
		http.Error(w, "review reservation or intent audit uncertain; do not retry", 503)
		return
	}
	p.State = "consumed"
	a.review = p
	fresh, ok := a.scopeIdentity(who(r), r)
	_, allowed := scopedSite(rt.cfg, fresh, q.Site)
	if !ok || !allowed || fresh.grants[q.Site] != q.Binding || !a.namedAuditIdentity(r, roleReviewer, scopeSite) || r.Context().Err() != nil || !time.Now().Before(p.Expires) {
		if !a.reviewAudit(id, "intent_expired_or_session_revoked", p) || j.finish(p.Version, digest, "not_dispatched") != nil {
			a.review.State = "apply_failed_or_uncertain"
		}
		http.Error(w, "scoped authorization expired", 409)
		return
	}
	if err = s.applyReviewedPersistedLocked(c); err != nil {
		a.review.State = "apply_failed_or_uncertain"
		a.reviewAudit(id, a.review.State, p)
		http.Error(w, "scoped apply uncertain; do not retry", 503)
		return
	}
	a.review.State = "applied"
	if !a.reviewAudit(id, "applied", p) || !a.audit.add(id.user, "rbac.site.virtual_patch.applied", detail) || j.finish(p.Version, digest, "applied") != nil {
		a.review.State = "applied_audit_uncertain"
		http.Error(w, "scoped apply audit uncertain; do not retry", 503)
		return
	}
	resultSite, _ := scopedSite(c, fresh, q.Site)
	writeJSON(w, map[string]any{"site": q.Site, "version": p.Version, "page_policy_sha256": scopedPageSHA(resultSite), "applied": true})
}

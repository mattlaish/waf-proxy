package main

import (
	"encoding/json"
	"net/http"
	"strings"
)

// A read-only route-selection preview, not a Coraza transaction, backend
// probe, job dispatch or proof of WAF enforcement. Only safe literal paths.
func scopedLiteralMatches(rows []PagePolicy, path string) []PagePolicy {
	out := []PagePolicy{}
	for _, p := range rows {
		v := sanitizePrefix(p.Path)
		if (p.Match == "exact" && v == path) || (p.Match != "exact" && strings.HasPrefix(path, v)) {
			out = append(out, p)
		}
	}
	return out
}
func (a *adminServer) handleScopedRoutePreview(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || !a.namedAuditIdentity(r, roleReviewer, scopeSite) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q struct {
		Site    string `json:"site"`
		Path    string `json:"path"`
		Binding string `json:"site_binding_sha256"`
	}
	if !reviewJSON(w, r, &q, 4096) {
		return
	}
	if !scopeName(q.Site) || !scopedDenyPath(q.Path) || !scopeDigest(q.Binding) {
		http.Error(w, "invalid preview", 400)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.namedAuditIdentity(r, roleReviewer, scopeSite) {
		http.Error(w, "forbidden", 403)
		return
	}
	id, ok := a.scopeIdentity(who(r), r)
	rt := a.srv.rt.Load()
	if !ok || rt == nil {
		http.Error(w, "unavailable", 503)
		return
	}
	site, ok := scopedSite(rt.cfg, id, q.Site)
	if !ok || id.grants[q.Site] != q.Binding {
		http.Error(w, "scope changed", 403)
		return
	}
	rows := scopedLiteralMatches(site.PagePolicies, q.Path)
	raw, err := json.Marshal(rows)
	if err != nil || len(rows) > 256 || len(raw) > 1<<20 {
		http.Error(w, "preview budget exceeded", 503)
		return
	}
	eventID, confirmed := a.scopedDisclosureAudit(r, id.user, "rbac.site.route_preview", "site="+site.Name+" binding="+q.Binding+" input="+reviewHash([]byte(q.Path))+" result="+reviewHash(raw))
	if !confirmed || a.srv.rt.Load() != rt {
		http.Error(w, "preview audit unavailable", 503)
		return
	}
	writeJSON(w, map[string]any{"site": site.Name, "site_binding_sha256": q.Binding, "matched_page_policies": rows, "audit_event_id": eventID, "admin_audit_durable_this_response": true, "sha256": reviewHash(raw), "mode": "literal_route_projection_only", "coraza_executed": false, "backend_contacted": false, "job_created": false})
}

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
)

// Bind grants to the site's non-page configuration and directly referenced
// pool, base policy, and backend nodes. Changes require explicit reapproval.
// This is not a permanent site UUID; an identical recreated binding is possible.
func siteScopeBinding(cfg Config, name string) (SiteConfig, string, bool) {
	var site SiteConfig
	n := 0
	for _, s := range cfg.Sites {
		if s.Name == name {
			site = s
			n++
		}
	}
	if n != 1 {
		return SiteConfig{}, "", false
	}
	bound := site
	bound.PagePolicies = nil
	var pool PoolConfig
	n = 0
	for _, p := range cfg.Pools {
		if p.Name == site.Pool {
			pool = p
			n++
		}
	}
	if n != 1 {
		return SiteConfig{}, "", false
	}
	var policy PolicyConfig
	n = 0
	for _, p := range cfg.Policies {
		if p.Name == site.Policy {
			policy = p
			n++
		}
	}
	if n != 1 {
		return SiteConfig{}, "", false
	}
	nodes := []NodeConfig{}
	needed := map[string]bool{}
	for _, m := range pool.Members {
		needed[m.Node] = true
	}
	for _, v := range cfg.Nodes {
		if needed[v.Name] {
			nodes = append(nodes, v)
		}
	}
	if len(nodes) != len(needed) {
		return SiteConfig{}, "", false
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	for i := 1; i < len(nodes); i++ {
		if nodes[i].Name == nodes[i-1].Name {
			return SiteConfig{}, "", false
		}
	}
	raw, err := json.Marshal(struct {
		Site   SiteConfig
		Pool   PoolConfig
		Policy PolicyConfig
		Nodes  []NodeConfig
	}{bound, pool, policy, nodes})
	if err != nil {
		return SiteConfig{}, "", false
	}
	h := sha256.Sum256(raw)
	return site, hex.EncodeToString(h[:]), true
}
func scopedSite(cfg Config, id identity, name string) (SiteConfig, bool) {
	want, ok := id.grants[name]
	if !ok || id.scope != scopeSite {
		return SiteConfig{}, false
	}
	s, d, ok := siteScopeBinding(cfg, name)
	return s, ok && d == want
}

type scopedSiteSummary struct {
	Name      string   `json:"name"`
	Hostnames []string `json:"hostnames"`
}

func (a *adminServer) handleScopedSites(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	id, allowed := a.currentScopedIdentity(r, roleViewer, true)
	if !allowed || a.srv == nil {
		http.Error(w, "forbidden", 403)
		return
	}
	rt := a.srv.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	out := []scopedSiteSummary{}
	for name := range id.grants {
		if s, ok := scopedSite(rt.cfg, id, name); ok {
			out = append(out, scopedSiteSummary{s.Name, s.Hostnames})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if _, ok := a.currentScopedIdentity(r, roleViewer, true); !ok || a.srv.rt.Load() != rt {
		http.Error(w, "scope changed", 403)
		return
	}
	writeJSON(w, out)
}
func scopeQuerySite(r *http.Request) (string, bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", false
	}
	v := q["site"]
	return firstScopeValue(v), len(q) == 1 && len(v) == 1 && scopeName(firstScopeValue(v))
}
func firstScopeValue(v []string) string {
	if len(v) != 1 {
		return ""
	}
	return v[0]
}
func (a *adminServer) handleScopedPagePolicies(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	id, allowed := a.currentScopedIdentity(r, roleViewer, true)
	if !allowed || a.srv == nil {
		http.Error(w, "forbidden", 403)
		return
	}
	name, ok := scopeQuerySite(r)
	if !ok {
		http.Error(w, "invalid site selector", 400)
		return
	}
	rt := a.srv.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	site, ok := scopedSite(rt.cfg, id, name)
	if !ok {
		a.scopeAudit(id, "rbac.site.denied", "pagepolicy.read")
		http.Error(w, "forbidden", 403)
		return
	}
	a.scopeAudit(id, "rbac.site.read", "pagepolicy site="+site.Name)
	pp := site.PagePolicies
	if pp == nil {
		pp = []PagePolicy{}
	}
	if _, ok := a.currentScopedIdentity(r, roleViewer, true); !ok || a.srv.rt.Load() != rt {
		http.Error(w, "scope changed", 403)
		return
	}
	writeJSON(w, pp)
}

// Only a constrained exact-path virtual patch is delegated. No arbitrary
// exclusions, mode changes, shared-resource mutations, or background jobs.
const scopedDenySource = "scoped-deny"
const scopedDenyMaxPerSite = 32

var errScopeForbidden = errors.New("scope forbidden")
var errScopeConflict = errors.New("page policy conflict")

type scopedDenyRequest struct {
	Site string `json:"site"`
	Path string `json:"path"`
}

func scopedDenyPath(path string) bool {
	if len(path) < 2 || len(path) > 512 || path[0] != '/' || strings.Contains(path, "//") {
		return false
	}
	for _, p := range strings.Split(path, "/") {
		if p == "." || p == ".." {
			return false
		}
	}
	for _, c := range path {
		if !(c == '/' || c == '-' || c == '_' || c == '.' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
func changeScopedDeny(cfg *Config, id identity, req scopedDenyRequest, remove bool) error {
	if id.method != "oidc_mfa" || roleRank(id.role) < roleRank(roleReviewer) || !scopedDenyPath(req.Path) {
		return errScopeForbidden
	}
	if _, ok := scopedSite(*cfg, id, req.Site); !ok {
		return errScopeForbidden
	}
	for i := range cfg.Sites {
		if cfg.Sites[i].Name != req.Site {
			continue
		}
		p := &cfg.Sites[i].PagePolicies
		found := -1
		count := 0
		expected := PagePolicy{Path: req.Path, Match: "exact", Action: "deny", DenyStatus: 403, Source: scopedDenySource}
		for j, e := range *p {
			if e.Source == scopedDenySource {
				count++
			}
			if e.Path == req.Path && e.Match == "exact" {
				if found >= 0 || !reflect.DeepEqual(e, expected) {
					return errScopeConflict
				}
				found = j
			}
		}
		if remove {
			if found < 0 {
				return errScopeConflict
			}
			*p = append((*p)[:found], (*p)[found+1:]...)
			return nil
		}
		if found >= 0 || count >= scopedDenyMaxPerSite {
			return errScopeConflict
		}
		*p = append(*p, expected)
		return nil
	}
	return errScopeForbidden
}
func (a *adminServer) handleScopedDeny(w http.ResponseWriter, r *http.Request) {
	id := who(r)
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var req scopedDenyRequest
	if err != nil || validateBoundedAPIJSON(raw, false, 4, 8) != nil || !exactScopeFields(raw, "site", "path") || json.Unmarshal(raw, &req) != nil || !scopeName(req.Site) || !scopedDenyPath(req.Path) || r.URL.RawQuery != "" {
		http.Error(w, "invalid scoped virtual patch", 400)
		return
	}
	// Reject obviously unauthorized targets before copying the global config.
	rt := a.srv.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	if _, ok := scopedSite(rt.cfg, id, req.Site); !ok {
		a.scopeAudit(id, "rbac.site.denied", "pagepolicy.write")
		http.Error(w, "forbidden", 403)
		return
	}
	// Authorization is re-evaluated against the latest config inside applyMu.
	_, err = a.srv.mutatePersisted(false, func(cfg *Config) error { return changeScopedDeny(cfg, id, req, r.Method == http.MethodDelete) })
	if err != nil {
		switch {
		case errors.Is(err, errScopeForbidden):
			a.scopeAudit(id, "rbac.site.denied", "pagepolicy.write")
			http.Error(w, "forbidden", 403)
		case errors.Is(err, errScopeConflict):
			http.Error(w, "page policy conflict", 409)
		default:
			http.Error(w, "policy apply failed", 422)
		}
		return
	}
	a.scopeAudit(id, "rbac.site.virtual_patch", r.Method+" site="+req.Site+" path="+req.Path)
	writeJSON(w, map[string]bool{"ok": true})
}

type scopeImpactRow struct {
	Kind  string   `json:"kind"`
	Name  string   `json:"name"`
	Sites []string `json:"sites"`
}

func scopeResourceImpact(cfg Config) []scopeImpactRow {
	rows := []scopeImpactRow{}
	for _, p := range cfg.Pools {
		r := scopeImpactRow{Kind: "pool", Name: p.Name, Sites: []string{}}
		for _, s := range cfg.Sites {
			if s.Pool == p.Name {
				r.Sites = append(r.Sites, s.Name)
			}
		}
		sort.Strings(r.Sites)
		rows = append(rows, r)
	}
	for _, p := range cfg.Policies {
		r := scopeImpactRow{Kind: "policy", Name: p.Name, Sites: []string{}}
		for _, s := range cfg.Sites {
			if s.Policy == p.Name {
				r.Sites = append(r.Sites, s.Name)
			}
		}
		sort.Strings(r.Sites)
		rows = append(rows, r)
	}
	for _, n := range cfg.Nodes {
		r := scopeImpactRow{Kind: "node", Name: n.Name, Sites: []string{}}
		pools := map[string]bool{}
		for _, p := range cfg.Pools {
			for _, m := range p.Members {
				if m.Node == n.Name {
					pools[p.Name] = true
				}
			}
		}
		for _, s := range cfg.Sites {
			if pools[s.Pool] {
				r.Sites = append(r.Sites, s.Name)
			}
		}
		sort.Strings(r.Sites)
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Kind == rows[j].Kind {
			return rows[i].Name < rows[j].Name
		}
		return rows[i].Kind < rows[j].Kind
	})
	return rows
}
func (a *adminServer) handleScopeImpact(w http.ResponseWriter, r *http.Request) {
	rt := a.srv.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	bindings := map[string]string{}
	for _, s := range rt.cfg.Sites {
		if _, digest, ok := siteScopeBinding(rt.cfg, s.Name); ok {
			bindings[s.Name] = digest
		}
	}
	writeJSON(w, map[string]any{"site_bindings": bindings, "resources": scopeResourceImpact(rt.cfg), "strict": a.scopeRequired, "ready": a.scopePolicy != nil})
}

// Export only the current exact site's page-policy projection. No historical
// telemetry, shared policy, raw config, job or test privilege is delegated.
func (a *adminServer) handleScopedPagePolicyExport(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	name, ok := scopeQuerySite(r)
	if !ok {
		http.Error(w, "invalid site selector", 400)
		return
	}
	if a.srv == nil || !a.namedAuditIdentity(r, roleReviewer, scopeSite) {
		http.Error(w, "forbidden", 403)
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
	site, ok := scopedSite(rt.cfg, id, name)
	if !ok {
		http.Error(w, "forbidden", 403)
		return
	}
	rows := site.PagePolicies
	if rows == nil {
		rows = []PagePolicy{}
	}
	raw, err := json.Marshal(rows)
	if err != nil || len(raw) > 1<<20 {
		http.Error(w, "export unavailable", 503)
		return
	}
	digest := reviewHash(raw)
	eventID, confirmed := a.scopedDisclosureAudit(r, id.user, "rbac.site.pagepolicy_export", "site="+site.Name+" binding="+id.grants[name]+" sha256="+digest)
	if !confirmed || a.srv.rt.Load() != rt {
		http.Error(w, "export unavailable", 503)
		return
	}
	writeJSON(w, map[string]any{"site": site.Name, "site_binding_sha256": id.grants[name], "page_policy_sha256": digest, "page_policies": rows, "audit_event_id": eventID, "admin_audit_durable_this_response": true})
}

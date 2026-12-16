package main

// Node-local, opt-in management authorization. Missing/invalid policy never
// grants a named identity global privileges once strict mode is requested.
import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"reflect"
	"strings"
	"time"
)

const scopePolicyEnv = "WAF_ADMIN_SCOPE_POLICY"
const scopeGlobal = "global"
const scopeSite = "site"
const scopeSelf = "self"
const scopeServicePrefix = "wafsvc_"

type adminSiteGrants map[string]string

type adminServiceGrant struct {
	TokenSHA256 string          `json:"token_sha256"`
	ExpiresAt   string          `json:"expires_at"`
	Sites       adminSiteGrants `json:"sites"`
}

type adminScopePolicy struct {
	GlobalOIDC []string                     `json:"global_oidc"`
	SiteOIDC   map[string]adminSiteGrants   `json:"site_oidc"`
	Services   map[string]adminServiceGrant `json:"services"`
}

func scopeDigest(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func scopeName(s string) bool {
	if len(s) == 0 || len(s) > 128 || strings.TrimSpace(s) != s {
		return false
	}
	for _, c := range s {
		if c < 32 || c == 127 || c == '\uFFFD' {
			return false
		}
	}
	return true
}
func scopeOIDCUser(s string) bool {
	return strings.HasPrefix(s, oidcUserPrefix) && scopeDigest(strings.TrimPrefix(s, oidcUserPrefix))
}
func validSiteGrants(g adminSiteGrants) bool {
	if len(g) == 0 || len(g) > 32 {
		return false
	}
	for name, digest := range g {
		if !scopeName(name) || !scopeDigest(digest) {
			return false
		}
	}
	return true
}
func exactScopeFields(raw []byte, keys ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(keys) {
		return false
	}
	for _, k := range keys {
		v, ok := fields[k]
		if !ok || string(v) == "null" {
			return false
		}
	}
	return true
}
func parseAdminScopePolicy(raw string) (*adminScopePolicy, error) {
	bad := errors.New("invalid management scope policy")
	if len(raw) == 0 || len(raw) > 64<<10 || validateBoundedAPIJSON([]byte(raw), false, 12, 128) != nil || !exactScopeFields([]byte(raw), "global_oidc", "site_oidc", "services") {
		return nil, bad
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal([]byte(raw), &fields)
	var services map[string]json.RawMessage
	if json.Unmarshal(fields["services"], &services) != nil {
		return nil, bad
	}
	for _, v := range services {
		if !exactScopeFields(v, "token_sha256", "expires_at", "sites") {
			return nil, bad
		}
	}
	var p adminScopePolicy
	if json.Unmarshal([]byte(raw), &p) != nil || p.GlobalOIDC == nil || p.SiteOIDC == nil || p.Services == nil || len(p.GlobalOIDC)+len(p.SiteOIDC)+len(p.Services) > 128 {
		return nil, bad
	}
	seen := map[string]bool{}
	tokens := map[string]bool{}
	for _, u := range p.GlobalOIDC {
		if !scopeOIDCUser(u) || seen[u] {
			return nil, bad
		}
		seen[u] = true
	}
	for u, g := range p.SiteOIDC {
		if !scopeOIDCUser(u) || seen[u] || !validSiteGrants(g) {
			return nil, bad
		}
		seen[u] = true
	}
	for name, g := range p.Services {
		expiry, err := time.Parse(time.RFC3339, g.ExpiresAt)
		if err != nil || expiry.UTC().Format(time.RFC3339) != g.ExpiresAt {
			return nil, bad
		}
		if !scopeName(name) || strings.ContainsAny(name, " :/\\") || !scopeDigest(g.TokenSHA256) || tokens[g.TokenSHA256] || !validSiteGrants(g.Sites) {
			return nil, bad
		}
		tokens[g.TokenSHA256] = true
	}
	return &p, nil
}
func (p *adminScopePolicy) oidcGrant(user string) (string, adminSiteGrants) {
	if p == nil {
		return "", nil
	}
	for _, u := range p.GlobalOIDC {
		if u == user {
			return scopeGlobal, nil
		}
	}
	if g, ok := p.SiteOIDC[user]; ok {
		return scopeSite, g
	}
	return "", nil
}
func (p *adminScopePolicy) serviceIdentity(token string) (identity, bool) {
	if p == nil || !strings.HasPrefix(token, scopeServicePrefix) || !scopeDigest(strings.TrimPrefix(token, scopeServicePrefix)) {
		return identity{}, false
	}
	digest := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(digest[:])
	for name, g := range p.Services {
		if subtle.ConstantTimeCompare([]byte(g.TokenSHA256), []byte(hash)) == 1 {
			expiry, err := time.Parse(time.RFC3339, g.ExpiresAt)
			if err != nil || !time.Now().Before(expiry) {
				return identity{}, false
			}
			return identity{user: "service:" + name, role: roleViewer, method: "service_token", scope: scopeSite, grants: g.Sites}, true
		}
	}
	return identity{}, false
}
func (a *adminServer) configureScope(pinnedToken, adminTLS bool) {
	raw, present := os.LookupEnv(scopePolicyEnv)
	a.scopeRequired = present
	a.scopePolicy = nil
	if !present {
		return
	}
	if !pinnedToken || len(a.token) < 32 || strings.HasPrefix(a.token, scopeServicePrefix) || !adminTLS {
		a.log.Error("management scope policy unavailable: distinct pinned non-service emergency token and native TLS required")
		return
	}
	p, err := parseAdminScopePolicy(raw)
	if err != nil {
		a.log.Error("management scope policy rejected")
		return
	}
	a.scopePolicy = p
}
func (a *adminServer) scopeIdentity(id identity, r *http.Request) (identity, bool) {
	if id.method == "break_glass" {
		id.scope = scopeGlobal
		return id, true
	}
	if !a.scopeRequired {
		id.scope = scopeGlobal
		return id, true
	}
	if r.TLS == nil || a.scopePolicy == nil {
		return id, false
	}
	if id.method == "service_token" {
		return id, id.scope == scopeSite
	}
	if id.method != "oidc_mfa" || !a.oidc.correctOrigin(r) {
		return id, false
	}
	id.scope, id.grants = a.scopePolicy.oidcGrant(id.user)
	return id, id.scope != ""
}
func (a *adminServer) scopeOIDCAllowed(user string) bool {
	if !a.scopeRequired {
		return true
	}
	s, _ := a.scopePolicy.oidcGrant(user)
	return s != ""
}
func scopeRouteAllowed(id identity, mode, method string) bool {
	if id.method == "service_token" {
		return mode == scopeSite && method == http.MethodGet
	}
	switch mode {
	case scopeGlobal:
		return id.scope == scopeGlobal
	case scopeSelf:
		return id.scope == scopeGlobal || id.scope == scopeSite
	case scopeSite:
		return id.scope == scopeSite
	}
	return false
}
func (a *adminServer) scopeAudit(id identity, action, detail string) {
	if a.audit != nil {
		a.audit.add(id.user, action, detail)
	}
}

// Reobserve the original site-scoped credential and exact grant set. This
// cannot elevate a service credential into a named reviewer. The result is
// an ordered observation, not a lease on future authorization.
func (a *adminServer) currentScopedIdentity(r *http.Request, min string, serviceRead bool) (identity, bool) {
	old := who(r)
	if !a.scopeRequired || a.scopePolicy == nil || r.TLS == nil || old.scope != scopeSite || r.Context().Err() != nil || roleRank(old.role) < roleRank(min) {
		return identity{}, false
	}
	var fresh identity
	var ok bool
	if old.method == "service_token" {
		header := r.Header.Get("Authorization")
		if !serviceRead || r.Method != http.MethodGet || !strings.HasPrefix(header, "Bearer ") || len(r.Header.Values("Authorization")) != 1 {
			return identity{}, false
		}
		fresh, ok = a.scopePolicy.serviceIdentity(strings.TrimPrefix(header, "Bearer "))
	} else {
		if !a.namedAuditIdentity(r, min, scopeSite) {
			return identity{}, false
		}
		fresh, ok = a.scopeIdentity(old, r)
	}
	if !ok || fresh.user != old.user || fresh.role != old.role || fresh.method != old.method || fresh.scope != old.scope || !reflect.DeepEqual(fresh.grants, old.grants) {
		return identity{}, false
	}
	return fresh, true
}

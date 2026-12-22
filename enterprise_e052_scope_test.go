package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func e052User(c string) string { return oidcUserPrefix + strings.Repeat(c, 64) }
func e052Token() string        { return scopeServicePrefix + strings.Repeat("a", 64) }
func e052Config() Config {
	return Config{Sites: []SiteConfig{{Name: "a", Hostnames: []string{"a.example.invalid"}, Pool: "shared", Policy: "base", PagePolicies: []PagePolicy{{Path: "/a-only", Match: "exact"}}}, {Name: "b", Hostnames: []string{"b.example.invalid"}, Pool: "shared", Policy: "base", PagePolicies: []PagePolicy{{Path: "/b-secret", Match: "exact"}}}}, Pools: []PoolConfig{{Name: "shared", Members: []MemberConfig{{Node: "backend", Port: 80}}}}, Policies: []PolicyConfig{{Name: "base"}}, Nodes: []NodeConfig{{Name: "backend", Host: "127.0.0.1"}}}
}
func e052Policy(t *testing.T, cfg Config) *adminScopePolicy {
	t.Helper()
	_, digest, ok := siteScopeBinding(cfg, "a")
	if !ok {
		t.Fatal("fixture binding")
	}
	hash := sha256.Sum256([]byte(e052Token()))
	return &adminScopePolicy{GlobalOIDC: []string{e052User("d")}, SiteOIDC: map[string]adminSiteGrants{e052User("b"): {"a": digest}, e052User("c"): {"a": digest}, e052User("f"): {"a": digest}}, Services: map[string]adminServiceGrant{"reporter": {TokenSHA256: hex.EncodeToString(hash[:]), ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339), Sites: adminSiteGrants{"a": digest}}}}
}
func TestE052StrictPolicy(t *testing.T) {
	p := e052Policy(t, e052Config())
	raw, _ := json.Marshal(p)
	if _, e := parseAdminScopePolicy(string(raw)); e != nil {
		t.Fatal(e)
	}
	cases := map[string]string{"empty": "", "null": "null", "duplicate": `{"global_oidc":[],"site_oidc":{},"services":{},"global_oidc":[]}`, "unknown": `{"global_oidc":[],"site_oidc":{},"services":{},"unknown":true}`, "case alias": `{"Global_OIDC":[],"site_oidc":{},"services":{}}`, "null section": `{"global_oidc":[],"site_oidc":null,"services":{}}`, "trailing": string(raw) + `{}`, "bad digest": strings.Replace(string(raw), p.Services["reporter"].TokenSHA256, "short", 1), "wildcard": strings.Replace(string(raw), e052User("b"), "*", 1), "global and scoped": strings.Replace(string(raw), e052User("d"), e052User("b"), 1), "service alias": strings.Replace(string(raw), `"token_sha256"`, `"Token_SHA256"`, 1)}
	for name, v := range cases {
		t.Run(name, func(t *testing.T) {
			if _, e := parseAdminScopePolicy(v); e == nil {
				t.Fatal("accepted malformed policy")
			}
		})
	}
	t.Run("expired and reserved credential namespace", func(t *testing.T) {
		expired := p.Services["reporter"]
		expired.ExpiresAt = time.Now().UTC().Add(-time.Second).Format(time.RFC3339)
		q := e052Policy(t, e052Config())
		q.Services["reporter"] = expired
		if _, ok := q.serviceIdentity(e052Token()); ok {
			t.Fatal("expired token accepted")
		}
		a := &adminServer{token: e052Token(), scopeRequired: true, scopePolicy: p, audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		req := httptest.NewRequest("GET", "https://admin.invalid/global", nil)
		req.Header.Set("Authorization", "Bearer "+e052Token())
		w := httptest.NewRecorder()
		a.auth(func(http.ResponseWriter, *http.Request) { t.Fatal("service credential became master token") })(w, req)
		if w.Code != 403 {
			t.Fatal(w.Code)
		}
		a.haPeerToken = e052Token()
		a.haPeerTokenPinned = true
		w = httptest.NewRecorder()
		req.Header.Set("X-WAF-HA-Sync", "v2")
		a.haPeerAuth(func(http.ResponseWriter, *http.Request) { t.Fatal("service credential became HA token") })(w, req)
		if w.Code != 503 {
			t.Fatal(w.Code)
		}
	})
	t.Run("invalid requested mode", func(t *testing.T) {
		a := &adminServer{token: strings.Repeat("z", 40), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
		t.Setenv(scopePolicyEnv, "bad")
		a.configureScope(true, true)
		if !a.scopeRequired || a.scopePolicy != nil || a.scopeOIDCAllowed(e052User("b")) {
			t.Fatal("failed open")
		}
		r := httptest.NewRequest("GET", "https://admin.invalid/", nil)
		if _, ok := a.scopeIdentity(identity{method: "password"}, r); ok {
			t.Fatal("password fallback")
		}
		if _, ok := a.scopeIdentity(identity{method: "break_glass"}, r); !ok {
			t.Fatal("emergency disabled")
		}
	})
}
func TestE052BindingAndMutation(t *testing.T) {
	cfg := e052Config()
	p := e052Policy(t, cfg)
	id := identity{user: e052User("b"), role: roleReviewer, method: "oidc_mfa", scope: scopeSite, grants: p.SiteOIDC[e052User("b")]}
	beforeB := cfg.Sites[1]
	beforePool := cfg.Pools[0]
	beforePolicy := cfg.Policies[0]
	beforeNode := cfg.Nodes[0]
	t.Run("authorized exact patch", func(t *testing.T) {
		if e := changeScopedDeny(&cfg, id, scopedDenyRequest{"a", "/blocked"}, false); e != nil {
			t.Fatal(e)
		}
		if len(cfg.Sites[0].PagePolicies) != 2 || cfg.Sites[0].PagePolicies[1].Source != scopedDenySource {
			t.Fatal("not applied")
		}
		if !reflect.DeepEqual(beforeB, cfg.Sites[1]) || !reflect.DeepEqual(beforePool, cfg.Pools[0]) || !reflect.DeepEqual(beforePolicy, cfg.Policies[0]) || !reflect.DeepEqual(beforeNode, cfg.Nodes[0]) {
			t.Fatal("cross-scope mutation")
		}
		if _, ok := scopedSite(cfg, id, "a"); !ok {
			t.Fatal("self invalidation")
		}
	})
	t.Run("cross site and guessed ID", func(t *testing.T) {
		for _, name := range []string{"b", "missing", "A", "a "} {
			if !errors.Is(changeScopedDeny(&cfg, id, scopedDenyRequest{name, "/blocked"}, false), errScopeForbidden) {
				t.Fatal(name)
			}
		}
	})
	t.Run("no overwrite or delete existing", func(t *testing.T) {
		for _, remove := range []bool{false, true} {
			if !errors.Is(changeScopedDeny(&cfg, id, scopedDenyRequest{"a", "/a-only"}, remove), errScopeConflict) {
				t.Fatal(remove)
			}
		}
		if !errors.Is(changeScopedDeny(&cfg, id, scopedDenyRequest{"a", "/blocked"}, false), errScopeConflict) {
			t.Fatal("duplicate")
		}
	})
	t.Run("viewer and service cannot mutate", func(t *testing.T) {
		for _, method := range []string{"oidc_mfa", "service_token"} {
			no := id
			no.role = roleViewer
			no.method = method
			if !errors.Is(changeScopedDeny(&cfg, no, scopedDenyRequest{"a", "/blocked"}, true), errScopeForbidden) {
				t.Fatal(method)
			}
		}
	})
	t.Run("path constraints", func(t *testing.T) {
		for _, path := range []string{"/", "/../x", "//x", "/x%2fy", "/x?y", "/x\n", "/x'", "/x\\", "/x y", "/x;"} {
			if scopedDenyPath(path) {
				t.Fatal(path)
			}
		}
	})
	t.Run("remove delegated only", func(t *testing.T) {
		if e := changeScopedDeny(&cfg, id, scopedDenyRequest{"a", "/blocked"}, true); e != nil || len(cfg.Sites[0].PagePolicies) != 1 {
			t.Fatal(e)
		}
	})
	t.Run("bounded patch count", func(t *testing.T) {
		other := e052Config()
		for i := 0; i < scopedDenyMaxPerSite; i++ {
			other.Sites[0].PagePolicies = append(other.Sites[0].PagePolicies, PagePolicy{Source: scopedDenySource})
		}
		if !errors.Is(changeScopedDeny(&other, id, scopedDenyRequest{"a", "/new"}, false), errScopeConflict) {
			t.Fatal("unbounded")
		}
	})
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{{"hostname reassigned", func(c *Config) { c.Sites[0].Hostnames = []string{"new.invalid"} }}, {"pool changed", func(c *Config) { c.Pools[0].Members[0].Port = 81 }}, {"policy changed", func(c *Config) { c.Policies[0].ParanoiaLevel = 4 }}, {"node changed", func(c *Config) { c.Nodes[0].Host = "other.invalid" }}, {"site missing", func(c *Config) { c.Sites = c.Sites[1:] }}, {"ambiguous node", func(c *Config) { c.Nodes = append(c.Nodes, c.Nodes[0]) }}} {
		t.Run(tc.name, func(t *testing.T) {
			c := e052Config()
			tc.change(&c)
			if _, ok := scopedSite(c, id, "a"); ok {
				t.Fatal("stale grant accepted")
			}
			if !errors.Is(changeScopedDeny(&c, id, scopedDenyRequest{"a", "/new"}, false), errScopeForbidden) {
				t.Fatal("stale write")
			}
		})
	}
	t.Run("cross-pool backend impact", func(t *testing.T) {
		c := e052Config()
		q := c.Pools[0]
		q.Name = "other"
		c.Pools = append(c.Pools, q)
		c.Sites[1].Pool = "other"
		for _, row := range scopeResourceImpact(c) {
			if row.Kind == "node" && !reflect.DeepEqual(row.Sites, []string{"a", "b"}) {
				t.Fatal(row)
			}
		}
	})
	t.Run("shared impact", func(t *testing.T) {
		for _, r := range scopeResourceImpact(cfg) {
			if !reflect.DeepEqual(r.Sites, []string{"a", "b"}) {
				t.Fatal(r)
			}
		}
	})
}
func TestE052ActualHTTPSRoutes(t *testing.T) {
	cfg := e052Config()
	srv := &server{}
	srv.rt.Store(&runtimeState{cfg: cfg})
	a := &adminServer{srv: srv, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), haPeerTokenPinned: true, haPeerToken: strings.Repeat("h", 40), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true}
	// Exercise the shipping route registry, not a caller-selected site parameter.
	ts := httptest.NewTLSServer(a.handler())
	defer ts.Close()
	a.oidc = &adminOIDC{host: strings.TrimPrefix(ts.URL, "https://")}
	c := ts.Client()
	reviewer, e := a.sessions.createOIDC(e052User("b"), roleReviewer, time.Now().Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	viewer, e := a.sessions.createOIDC(e052User("c"), roleViewer, time.Now().Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	global, e := a.sessions.createOIDC(e052User("d"), roleAdmin, time.Now().Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	scopedAdmin, e := a.sessions.createOIDC(e052User("f"), roleAdmin, time.Now().Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	unknown, e := a.sessions.createOIDC(e052User("e"), roleAdmin, time.Now().Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	call := func(method, path, tok, body string) (int, string) {
		t.Helper()
		r, e := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		resp, e := c.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		return e051Read(t, resp)
	}
	check := func(method, path, tok, body string, want int, contains, absent string) {
		t.Helper()
		status, data := call(method, path, tok, body)
		if status != want || (contains != "" && !strings.Contains(data, contains)) || (absent != "" && strings.Contains(data, absent)) {
			t.Fatalf("%s %s status=%d body=%s", method, path, status, data)
		}
	}
	t.Run("site inventory and policies", func(t *testing.T) {
		check("GET", "/api/scoped/sites", reviewer, "", 200, `"name":"a"`, "b.example.invalid")
		check("GET", "/api/scoped/pagepolicy?site=a", reviewer, "", 200, "/a-only", "/b-secret")
		check("GET", "/api/whoami", reviewer, "", 200, `"can_scoped_patch":true`, `"can_edit_config":true`)
	})
	t.Run("site guessing and ambiguous query", func(t *testing.T) {
		for _, name := range []string{"b", "missing", "A"} {
			check("GET", "/api/scoped/pagepolicy?site="+name, reviewer, "", 403, "", "/b-secret")
		}
		for _, q := range []string{"", "site=a&site=b", "site=a&x=b", "site=a%ZZ", "site=a;site=b"} {
			check("GET", "/api/scoped/pagepolicy?"+q, reviewer, "", 400, "", "")
		}
	})
	t.Run("service read only", func(t *testing.T) {
		check("GET", "/api/scoped/sites", e052Token(), "", 200, `"name":"a"`, "b.example.invalid")
		check("GET", "/api/scoped/pagepolicy?site=b", e052Token(), "", 403, "", "")
		check("POST", "/api/scoped/virtual-patch", e052Token(), `{"site":"a","path":"/new"}`, 403, "", "")
		check("GET", "/api/whoami", e052Token(), "", 403, "", "")
		check("HEAD", "/api/scoped/sites", e052Token(), "", 403, "", "")
		check("GET", "/api/scoped/sites", scopeServicePrefix+strings.Repeat("b", 64), "", 401, "", "")
	})
	t.Run("write input and wrong site", func(t *testing.T) {
		// Reviewed scoped patch requires exact digests; old bodies remain refused.
		// Preserve the isolated original handler input validation.
		id := identity{user: e052User("b"), role: roleReviewer, method: "oidc_mfa", scope: scopeSite, grants: a.scopePolicy.SiteOIDC[e052User("b")]}
		for _, body := range []string{`{"site":"a","site":"b","path":"/new"}`, `{"Site":"a","path":"/new"}`, `{"site":"a","path":"/new","mode":"Off"}`, `{"site":"a","path":"/new"}{}`, `{"site":"a","path":"/"}`} {
			check("POST", "/api/scoped/virtual-patch", reviewer, body, 400, "", "")
			r := httptest.NewRequest("POST", "https://admin.invalid/api/scoped/virtual-patch", strings.NewReader(body))
			w := httptest.NewRecorder()
			a.handleScopedDeny(w, r.WithContext(context.WithValue(r.Context(), identityKey, id)))
			if w.Code != 400 {
				t.Fatalf("direct handler input validation: %d", w.Code)
			}
		}
		check("POST", "/api/scoped/virtual-patch", reviewer, `{"site":"b","path":"/new"}`, 400, "", "")
		r := httptest.NewRequest("POST", "https://admin.invalid/api/scoped/virtual-patch", strings.NewReader(`{"site":"b","path":"/new"}`))
		w := httptest.NewRecorder()
		a.handleScopedDeny(w, r.WithContext(context.WithValue(r.Context(), identityKey, id)))
		if w.Code != 403 {
			t.Fatalf("direct handler cross-site refusal: %d", w.Code)
		}
		check("POST", "/api/scoped/virtual-patch", reviewer, `{"site":"a","path":"/new"}`, 400, "", "")
		check("DELETE", "/api/scoped/virtual-patch", reviewer, `{"site":"a","path":"/new"}`, 400, "", "")
		check("DELETE", "/api/scoped/virtual-patch", viewer, `{"site":"a","path":"/new"}`, 403, "", "")
		if !reflect.DeepEqual(srv.rt.Load().cfg, cfg) {
			t.Fatal("fenced routes changed runtime")
		}
	})
	t.Run("global resource impact and explicit exceptions", func(t *testing.T) {
		check("GET", "/api/admin/scope-impact", global, "", 200, `"sites":["a","b"]`, "")
		check("GET", "/api/admin/scope-impact", a.token, "", 200, `"site_bindings"`, e052Token())
		check("GET", "/api/whoami", unknown, "", 403, "", "")
		seen := false
		for _, e := range a.audit.list(100) {
			if e.Action == "rbac.break_glass" {
				seen = true
			}
			if strings.Contains(e.Detail, e052Token()) {
				t.Fatal("credential leaked")
			}
		}
		if !seen {
			t.Fatal("missing emergency audit")
		}
	})
	t.Run("all global routes denied before handlers", func(t *testing.T) {
		keyfile := filepath.Join(t.TempDir(), "publisher.pem")
		if e := os.WriteFile(keyfile, []byte("test-only-public-key"), 0600); e != nil {
			t.Fatal(e)
		}
		t.Setenv("WAF_PUBLISHER_KEY_FILE", keyfile)
		for _, route := range e052GlobalRoutes {
			t.Run(route, func(t *testing.T) {
				parts := strings.SplitN(route, " ", 2)
				check(parts[0], parts[1], scopedAdmin, "", 403, "", "")
				check(parts[0], parts[1], e052Token(), "", 403, "", "")
			})
		}
	})
	t.Run("stale binding after runtime replacement", func(t *testing.T) {
		prior := srv.rt.Load().cfg
		_, staleBinding, _ := siteScopeBinding(prior, "a")
		stalePage := scopedPageSHA(prior.Sites[0])
		changed := e052Config()
		changed.Nodes[0].Host = "new.invalid"
		srv.rt.Store(&runtimeState{cfg: changed})
		check("GET", "/api/scoped/sites", reviewer, "", 200, "[]", "a.example.invalid")
		check("GET", "/api/scoped/pagepolicy?site=a", reviewer, "", 403, "", "")
		// A commit bound to the pre-replacement site scope is refused. This
		// fixture has no review store, so refusal happens at the readiness
		// fence (503) before any grant lookup; the stale-digest conflict with
		// a ready store is covered by TestEnterpriseE052ScopedPatchRuntime.
		stale, _ := json.Marshal(scopedPatchCommitRequest{Site: "a", Path: "/new", Binding: staleBinding, PageSHA: stalePage})
		check("POST", "/api/scoped/virtual-patch", reviewer, string(stale), 503, "", "")
	})
	t.Run("separate HA authority", func(t *testing.T) {
		for _, tok := range []string{reviewer, scopedAdmin, e052Token(), a.token} {
			check("GET", "/api/ha/peer-status", tok, "", 401, "", "")
			check("PUT", "/api/ha/peer-config", tok, "", 401, "", "")
		}
	})
	t.Run("logout", func(t *testing.T) {
		check("POST", "/api/logout", reviewer, "", 200, "", "")
		check("GET", "/api/whoami", reviewer, "", 401, "", "")
	})
}
func TestE052OIDCAdmission(t *testing.T) {
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	f := e051New(t, key)
	f.a.scopeRequired = true
	f.a.scopePolicy = e052Policy(t, e052Config())
	path, cookie := f.begin(t)
	if status, _ := f.callback(t, path, cookie); status != 401 {
		t.Fatal("unmapped OIDC admitted", status)
	}
	f = e051New(t, key)
	f.a.scopeRequired = true
	f.a.scopePolicy = e052Policy(t, e052Config())
	h := sha256.Sum256([]byte(f.provider.URL + "\x00stable-subject"))
	user := oidcUserPrefix + hex.EncodeToString(h[:])
	f.a.scopePolicy.SiteOIDC[user] = f.a.scopePolicy.SiteOIDC[e052User("b")]
	path, cookie = f.begin(t)
	status, html := f.callback(t, path, cookie)
	if status != 200 {
		t.Fatal(status)
	}
	tok := e051SessionToken(t, html)
	if s, ok := f.a.sessions.lookup(tok); !ok || s.user != user {
		t.Fatal("subject mapping")
	}
}

var e052GlobalRoutes = []string{
	"GET /api/audit/retention",
	"GET /api/audit/retention/impact",
	"GET /api/audit/retention/inventory",
	"GET /api/audit/retention/receipt",
	"GET /api/audit/search",
	"GET /api/policy-review",
	"GET /api/policy-review/history",
	"POST /api/audit/retention",
	"POST /api/audit/retention/export",
	"POST /api/audit/retention/receipt",
	"POST /api/policy-review",
	"POST /api/policy-review/decision",

	"GET /api/status",
	"GET /api/config",
	"GET /api/interfaces",
	"PUT /api/config",
	"DELETE /api/config",
	"POST /api/reload",
	"GET /api/matches",
	"GET /api/access",
	"GET /api/pools",
	"GET /api/ai/verdicts",
	"GET /api/ai/blocklist",
	"POST /api/ai/unblock",
	"POST /api/ai/test",
	"POST /api/syslog/test",
	"GET /api/learn",
	"POST /api/learn/apply",
	"POST /api/learn/clear",
	"GET /api/notifications",
	"POST /api/notifications/read",
	"POST /api/notifications/handle",
	"POST /api/notifications/test",
	"POST /api/notifications/dismiss",
	"DELETE /api/notifications/webhook",
	"POST /api/notifications/apply",
	"POST /api/admin/oidc/revoke",
	"GET /api/admin/scope-impact",
	"GET /api/users",
	"POST /api/users/create",
	"POST /api/users/update",
	"POST /api/users/password",
	"POST /api/users/delete",
	"GET /api/audit",
	"GET /api/ha",
	"POST /api/ha/sync",
	"GET /api/pagepolicy",
	"GET /api/forms",
	"GET /api/security/contracts",
	"POST /api/security/contracts/import",
	"GET /api/security/contracts/guessed-id",
	"GET /api/security/contracts/guessed-id/versions",
	"POST /api/security/contracts/guessed-id/match",
	"GET /api/security/contracts/guessed-id/bindings",
	"POST /api/security/contracts/guessed-id/compare",
	"GET /api/security/contracts/guessed-id/diffs",
	"GET /api/security/contracts/guessed-id/drift",
	"GET /api/security/contracts/guessed-id/export",
	"GET /api/security/schema/candidates",
	"GET /api/security/schema/enforcement",
	"GET /api/security/schema/enforcement/violations",
	"GET /api/security/schema/enforcement/guessed-id",
	"POST /api/security/schema/enforcement/guessed-id/mode",
	"POST /api/security/schema/enforcement/guessed-id/activate",
	"POST /api/security/schema/enforcement/guessed-id/rollback",
	"POST /api/security/schema/enforcement/guessed-id/exceptions",
	"POST /api/security/schema/enforcement/exceptions/guessed-id/toggle",
	"GET /api/security/schema/guessed-id",
	"POST /api/security/schema/guessed-id/review",
	"POST /api/security/schema/guessed-id/ai-review",
	"POST /api/security/schema/guessed-id/enforcement",
	"GET /api/security/identity/issuers",
	"POST /api/security/identity/issuers",
	"POST /api/security/identity/issuers/guessed-id/refresh",
	"GET /api/security/identity/policies",
	"POST /api/security/identity/policies/guessed-id",
	"POST /api/security/identity/policies/guessed-id/mode",
	"DELETE /api/security/identity/policies/guessed-id",
	"GET /api/security/identity/violations",
	"GET /api/security/sequence/model",
	"GET /api/security/sequence/sessions",
	"GET /api/security/sequence/transitions",
	"GET /api/security/sequence/workflows",
	"GET /api/security/sequence/violations",
	"POST /api/security/sequence/violations/guessed-id/workflow",
	"GET /api/security/sequence/recent-sessions",
	"GET /api/security/sequence/exceptions",
	"GET /api/security/sequence/learning-state",
	"POST /api/security/sequence/mode",
	"POST /api/security/sequence/relearn",
	"POST /api/security/sequence/exceptions",
	"DELETE /api/security/sequence/exceptions/guessed-id",
	"GET /api/security/object-locators",
	"GET /api/security/object-locators/overrides",
	"POST /api/security/object-locators/overrides",
	"DELETE /api/security/object-locators/overrides/guessed-id",
	"GET /api/security/object-relationships",
	"GET /api/security/object-relationships/status",
	"GET /api/security/bola/candidates",
	"GET /api/security/bola/status",
	"GET /api/security/bola/evidence",
	"POST /api/security/bola/evidence/guessed-id/workflow",
	"GET /api/security/bola/policies",
	"POST /api/security/bola/policies",
	"DELETE /api/security/bola/policies/guessed-id",
	"GET /api/security/bola/policy-status",
	"GET /api/security/graphql/operations",
	"GET /api/security/graphql/persisted-queries",
	"GET /api/security/graphql/schema-contracts",
	"POST /api/security/graphql/schema-contracts",
	"DELETE /api/security/graphql/schema-contracts/guessed-id",
	"GET /api/security/graphql/policies",
	"POST /api/security/graphql/policies",
	"POST /api/security/graphql/policies/guessed-id/mode",
	"DELETE /api/security/graphql/policies/guessed-id",
	"GET /api/security/graphql/violations",
	"GET /api/security/graphql/status",
	"POST /api/pagepolicy/upsert",
	"POST /api/pagepolicy/delete",
	"GET /api/profiles",
	"GET /api/profiles/suggest",
	"POST /api/profiles/apply",
	"POST /api/profiles/auto",
	"GET /api/fs",
	"GET /api/sitemap",
	"POST /api/crawl",
	"POST /api/sitemap/clear",
	"GET /api/discovered",
	"GET /api/security/operations",
	"GET /api/security/operations/guessed-id",
	"POST /api/security/operations/guessed-id/ignore",
	"POST /api/security/operations/reclassify",
	"GET /api/metrics",
	"GET /api/vector-acceleration",
	"POST /api/vector-acceleration/reset",
	"GET /api/tls-acceleration",
	"GET /api/hsm/status",
	"GET /api/hsm/audit",
	"GET /api/doctor",
	"GET /api/debug/status",
	"POST /api/debug/capture",
	"GET /api/debug/evidence",
	"GET /api/debug/export",
	"GET /api/update/status",
	"GET /api/update/catalog",
	"POST /api/update/stage",
	"POST /api/update/download",
	"POST /api/update/install",
	"POST /api/update/discard",
	"POST /api/update/rollback",
	"POST /api/update/restart",
}

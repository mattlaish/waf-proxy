package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// C2: resource authorization for site-scoped identities, against a real
// two-site runtime served over real TLS with enterprise scope enforcement.
//   - A reviewer scoped to site "a" never succeeds on any global route
//     (undelegated routes stay global-only), and is refused before input
//     validation (401/403 only).
//   - On site-scoped routes, a request naming site "b" never succeeds.

type c2Env struct {
	a                    *adminServer
	srv                  *httptest.Server
	scopedTok, globalTok string
}

func c2Setup(t *testing.T) c2Env {
	t.Helper()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	t.Cleanup(backend.Close)
	u, _ := url.Parse(backend.URL)
	port, _ := strconv.Atoi(u.Port())
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.conf")
	if err := os.WriteFile(rules, []byte("SecRuleEngine On\nSecRequestBodyAccess On\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	cfg.Rules = rules
	cfg.Nodes[0].Host = u.Hostname()
	cfg.Pools[0].Members[0].Port = port
	cfg.Pools[0].Monitor.Type = "none"
	cfg.Policies[0].RulesPath = rules
	cfg.Sites[0].Name = "a"
	cfg.Sites[0].Listen = "127.0.0.1:18081"
	cfg.Sites[0].Hostnames = []string{"a.example.invalid"}
	cfg.Sites[0].AIMode = "off"
	other := cfg.Sites[0]
	other.Name = "b"
	other.Hostnames = []string{"b.example.invalid"}
	other.PagePolicies = []PagePolicy{{Path: "/b-secret", Match: "exact", Mode: "On", Source: "manual"}}
	cfg.Sites = append(cfg.Sites, other)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := newNotifierBase(log)
	s := &server{log: log, configPath: filepath.Join(dir, "config.json"), notify: n, ha: newHAEngine(log, n), metrics: newMetrics(),
		access: newAccessRing(32), matches: newMatchRing(32), syslog: newSyslogEngine(log), ai: &aiEngine{}, adminTLS: true}
	if err := saveConfig(s.configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.apply(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.rt.Load().close() })
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: log,
		oidcRequired: true, scopeRequired: true, scopePolicy: e052Policy(t, cfg), socOutbox: filepath.Join(dir, "notification-outbox")}
	if err := a.audit.configurePersistence(filepath.Join(dir, "admin-audit.jsonl"), nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.audit.persistLock.Close() })
	hs := httptest.NewTLSServer(a.handler())
	t.Cleanup(hs.Close)
	a.oidc = &adminOIDC{host: strings.TrimPrefix(hs.URL, "https://")}
	return c2Env{a: a, srv: hs}
}

// A fresh session per call, so a route that ends a session cannot weaken
// later checks.
func (e c2Env) tok(t *testing.T, user, role string) string {
	t.Helper()
	tok, err := e.a.sessions.createOIDC(user, role, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (e c2Env) do(t *testing.T, tok, method, path string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Origin", e.srv.URL)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(b)
}

func c2ScopedOrSelf(wrapperSrc string) bool {
	return strings.Contains(wrapperSrc, "scopeSite") || strings.Contains(wrapperSrc, "scopeSelf")
}

func TestCoreC2ScopedReviewerNeverReachesGlobalRoutes(t *testing.T) {
	e := c2Setup(t)
	src, _ := os.ReadFile("admin.go")
	var leaks []string
	checked := 0
	for _, m := range routeLine.FindAllStringSubmatch(string(src), -1) {
		pattern := m[1] + " " + m[2]
		if publicRoutes[pattern] || c2ScopedOrSelf(m[3]) || strings.HasPrefix(m[3], "a.haPeerAuth(") {
			continue
		}
		checked++
		code, body := e.do(t, e.tok(t, e052User("b"), roleReviewer), m[1], concretePath(m[2]), nil)
		// 403, not 401: the session authenticated and scope refused it.
		if code != 403 {
			leaks = append(leaks, pattern+" -> "+strconv.Itoa(code)+" "+strings.TrimSpace(body))
		}
	}
	sort.Strings(leaks)
	if checked < 150 {
		t.Fatalf("only %d global routes checked", checked)
	}
	if len(leaks) != 0 {
		t.Fatalf("scoped reviewer was not refused with 403 on %d global routes:\n%s", len(leaks), strings.Join(leaks, "\n"))
	}
	// Positive control: the same harness admits a global identity.
	if code, body := e.do(t, e.tok(t, e052User("d"), roleAdmin), "GET", "/api/config", nil); code != 200 {
		t.Fatalf("global admin control refused: %d %s", code, body)
	}
}

func TestCoreC2ScopedRoutesRefuseOtherSites(t *testing.T) {
	e := c2Setup(t)
	gets := []string{"/api/scoped/pagepolicy", "/api/scoped/pagepolicy/export", "/api/scoped/api-operations/export"}
	for _, p := range gets {
		if code, body := e.do(t, e.tok(t, e052User("b"), roleReviewer), "GET", p+"?site=b", nil); code < 400 || strings.Contains(body, "/b-secret") {
			t.Errorf("GET %s?site=b by site-a reviewer: %d %s", p, code, body)
		}
		if code, body := e.do(t, e.tok(t, e052User("b"), roleReviewer), "GET", p+"?site=a", nil); code == 401 || code == 403 {
			t.Errorf("GET %s?site=a by site-a reviewer: %d %s", p, code, body)
		}
	}
	// The site list shows only granted sites.
	if code, body := e.do(t, e.tok(t, e052User("b"), roleReviewer), "GET", "/api/scoped/sites", nil); code != 200 || strings.Contains(body, `"b"`) {
		t.Errorf("scoped site list: %d %s", code, body)
	}
	// Fully valid requests, including site b's real binding digest (worst
	// case: the caller knows it). Only the site grant can refuse them.
	cfg := e.a.srv.rt.Load().cfg
	body := func(site string) map[string]map[string]any {
		sc, bind, _ := siteScopeBinding(cfg, site)
		return map[string]map[string]any{
			"rule-test": {"site": site, "site_binding_sha256": bind, "path": "/probe", "host": sc.Hostnames[0], "method": "GET"},
			"preview":   {"site": site, "site_binding_sha256": bind, "path": "/probe"},
			"patch":     {"site": site, "site_binding_sha256": bind, "path": "/probe", "page_policy_sha256": scopedPageSHA(sc)},
		}
	}
	posts := []struct{ method, path, kind string }{
		{"POST", "/api/scoped/rule-test", "rule-test"},
		{"POST", "/api/scoped/pagepolicy/preview", "preview"},
		{"POST", "/api/scoped/virtual-patch", "patch"},
		{"DELETE", "/api/scoped/virtual-patch", "patch"},
	}
	for _, p := range posts {
		code, resp := e.do(t, e.tok(t, e052User("b"), roleReviewer), p.method, p.path, body("b")[p.kind])
		if code != 403 || strings.Contains(resp, "/b-secret") {
			t.Errorf("%s %s for site b by site-a reviewer: %d %s (want 403)", p.method, p.path, code, resp)
		}
		own, ownResp := e.do(t, e.tok(t, e052User("b"), roleReviewer), p.method, p.path, body("a")[p.kind])
		t.Logf("%s %s: site=b -> %d; site=a -> %d %s", p.method, p.path, code, own, strings.TrimSpace(ownResp))
	}
	b2 := e.a.srv.rt.Load().cfg.Sites[1].PagePolicies
	if len(b2) != 1 || b2[0].Path != "/b-secret" {
		t.Fatal("site b policy changed by a site-a reviewer")
	}
}

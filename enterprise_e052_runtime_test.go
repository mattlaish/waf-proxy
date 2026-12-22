package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Native full-product acceptance, intentionally not included in the stdlib
// component harness. Exercise real config persistence, Coraza and a shared
// HTTP backend for two host-routed sites. Requires the pinned project toolchain.
func TestEnterpriseE052ScopedPatchRuntime(t *testing.T) {
	received := make(chan string, 16)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received <- r.Host + r.URL.Path; w.WriteHeader(204) }))
	defer backend.Close()
	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.conf")
	if err := os.WriteFile(rules, []byte("SecRuleEngine On\nSecRequestBodyAccess On\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	cfg.Rules = rules
	cfg.EngineMode = "On"
	cfg.Nodes[0].Host = u.Hostname()
	cfg.Pools[0].Members[0].Port = port
	cfg.Pools[0].Monitor.Type = "none"
	cfg.Policies[0].RulesPath = rules
	cfg.Policies[0].ParanoiaLevel = 0
	cfg.Sites[0].Name = "a"
	cfg.Sites[0].Listen = "127.0.0.1:18080"
	cfg.Sites[0].Hostnames = []string{"a.example.invalid"}
	cfg.Sites[0].AIMode = "off"
	other := cfg.Sites[0]
	other.Name = "b"
	other.Hostnames = []string{"b.example.invalid"}
	cfg.Sites = append(cfg.Sites, other)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := newNotifierBase(log)
	s := &server{log: log, configPath: filepath.Join(dir, "config.json"), notify: n, ha: newHAEngine(log, n), metrics: newMetrics(), access: newAccessRing(32), matches: newMatchRing(32), syslog: newSyslogEngine(log), ai: &aiEngine{}}
	// Startup publication path; direct persisted apply is fenced behind the
	// authorized policy transaction.
	if err := saveConfig(s.configPath, cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.apply(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { s.rt.Load().close() }()
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: log, oidcRequired: true, scopeRequired: true, scopePolicy: e052Policy(t, cfg), socOutbox: filepath.Join(dir, "notification-outbox")}
	if err := a.audit.configurePersistence(filepath.Join(dir, "admin-audit.jsonl"), nil); err != nil {
		t.Fatal(err)
	}
	defer a.audit.persistLock.Close()
	admin := httptest.NewTLSServer(a.handler())
	defer admin.Close()
	a.oidc = &adminOIDC{host: strings.TrimPrefix(admin.URL, "https://")}
	token, err := a.sessions.createOIDC(e052User("b"), roleReviewer, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(newListenerManager(s, log).buildServer(cfg.Sites[0].Listen, false, cfg).Handler)
	defer proxy.Close()
	send := func(host string, want int, forward bool) {
		t.Helper()
		req, err := http.NewRequest("GET", proxy.URL+"/blocked", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		res, err := proxy.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatal(host, res.StatusCode, want)
		}
		select {
		case got := <-received:
			if !forward || got != host+"/blocked" {
				t.Fatal(got)
			}
		default:
			if forward {
				t.Fatal("backend not reached")
			}
		}
	}
	stalePage := ""
	patch := func(method, site string, want int) {
		t.Helper()
		// The commit binds the exact current site scope and page-policy digest.
		live := s.rt.Load().cfg
		_, binding, _ := siteScopeBinding(live, site)
		var pageSHA string
		for _, v := range live.Sites {
			if v.Name == site {
				pageSHA = scopedPageSHA(v)
			}
		}
		if stalePage != "" {
			pageSHA, stalePage = stalePage, ""
		}
		payload, _ := json.Marshal(scopedPatchCommitRequest{Site: site, Path: "/blocked", Binding: binding, PageSHA: pageSHA})
		req, err := http.NewRequest(method, admin.URL+"/api/scoped/virtual-patch", strings.NewReader(string(payload)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := admin.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%d want %d: %s", res.StatusCode, want, b)
		}
	}
	send("a.example.invalid", 204, true)
	send("b.example.invalid", 204, true)
	patch("POST", "b", 403)
	before := scopedPageSHA(s.rt.Load().cfg.Sites[0])
	patch("POST", "a", 200)
	send("a.example.invalid", 403, false)
	// A commit bound to the superseded page-policy digest is refused.
	stalePage = before
	patch("DELETE", "a", 409)
	send("b.example.invalid", 204, true)
	var disk Config
	raw, err := os.ReadFile(s.configPath)
	if err != nil || json.Unmarshal(raw, &disk) != nil {
		t.Fatal("persisted config unreadable", err)
	}
	if len(disk.Sites[0].PagePolicies) != 1 || !reflect.DeepEqual(disk.Sites[1], cfg.Sites[1]) || !reflect.DeepEqual(disk.Pools, cfg.Pools) || !reflect.DeepEqual(disk.Policies, cfg.Policies) {
		t.Fatal("unexpected persisted scope")
	}
	patch("DELETE", "a", 200)
	send("a.example.invalid", 204, true)
}

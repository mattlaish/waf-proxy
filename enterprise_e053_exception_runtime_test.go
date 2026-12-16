package main

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Full product runtime fixture using real Coraza and a synthetic phase-2 rule.
// Requires the pinned Go/modules. It does not substitute for installed CRS or
// the real management apply/persistence transaction qualification.
func TestE053RuntimeExceptionRouting(t *testing.T) {
	var receipts atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { receipts.Add(1); w.WriteHeader(204) }))
	defer backend.Close()
	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	pn, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &server{log: log, notify: newNotifier(log), metrics: newMetrics(), access: newAccessRing(256), matches: newMatchRing(32), syslog: newSyslogEngine(log), ai: &aiEngine{}}
	cfg := defaultConfig()
	cfg.EngineMode = "On"
	cfg.PassiveDiscoveryEnabled = false
	cfg.Sites[0].Name = "a"
	cfg.Sites[0].Listen = "127.0.0.1:18080"
	cfg.Sites[0].Hostnames = []string{"a.example.test"}
	cfg.Sites[0].AIMode = "off"
	cfg.Nodes[0].Host = host
	cfg.Pools[0].Members[0].Port = pn
	cfg.Pools[0].Monitor.Type = "none"
	rules := filepath.Join(t.TempDir(), "pilot.conf")
	if err := os.WriteFile(rules, []byte("SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS \"@streq trigger\" \"id:942100,phase:2,deny,status:403,log,t:none\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Policies[0].RulesPath = rules
	cfg.Policies[0].ParanoiaLevel = 0
	now := time.Now()
	e := reviewException{Path: "/login", Method: "POST", RuleID: 942100, Target: "ARGS:password", ExpiresAt: now.UTC().Add(time.Hour).Format(time.RFC3339), Ticket: "INC-1", Reason: "fixture"}
	cfg.Sites[0].TemporaryException = &e
	b := cfg.Sites[0]
	b.Name = "b"
	b.Hostnames = []string{"b.example.test"}
	b.TemporaryException = nil
	cfg.Sites = append(cfg.Sites, b)
	g := newExceptionActivation(map[string]reviewException{"a": e}, now)
	rt, err := s.buildRuntime(cfg, g)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()
	s.rt.Store(rt)
	front := httptest.NewServer(newListenerManager(s, log).buildServer(cfg.Sites[0].Listen, false, cfg).Handler)
	defer front.Close()
	send := func(host, method, p, body string, status int) {
		t.Helper()
		before := receipts.Load()
		r, err := http.NewRequest(method, front.URL+p, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = host
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := front.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		want := before
		if status == 204 {
			want++
		}
		if res.StatusCode != status || receipts.Load() != want {
			t.Fatalf("%s %s %s status=%d receipts=%d want %d/%d", host, method, p, res.StatusCode, receipts.Load(), status, want)
		}
	}
	send("a.example.test", "POST", "/login", "password=trigger", 403)
	g.enabled.Store(true)
	send("a.example.test", "POST", "/login", "password=trigger", 204)
	send("a.example.test", "POST", "/login", "password=trigger&username=trigger", 403)
	send("a.example.test", "POST", "/login/child", "password=trigger", 403)
	send("a.example.test", "POST", "/log%69n", "password=trigger", 403)
	send("a.example.test", "GET", "/login?password=trigger", "", 403)
	send("b.example.test", "POST", "/login", "password=trigger", 403)
	deadline, _ := e.expiry()
	if g.active("a", deadline) {
		t.Fatal("deadline admitted")
	}
	send("a.example.test", "POST", "/login", "password=trigger", 403)
	// A normal rebuild has no authority even with the same configured metadata.
	restarted, err := s.buildRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.close()
	s.rt.Store(restarted)
	send("a.example.test", "POST", "/login", "password=trigger", 403)
}

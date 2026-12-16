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
	"sync/atomic"
	"testing"
	"time"
)

// Full product buildRuntime + listener routing fixture, not a target-host qualification.
func TestE031RuntimeSiteQuotaReceipts(t *testing.T) {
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
	cfg.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	cfg.L7Abuse = L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60}
	cfg.Sites[0].Name = "a"
	cfg.Sites[0].Listen = "127.0.0.1:18080"
	cfg.Sites[0].Hostnames = []string{"a.example.test"}
	cfg.Sites[0].AIMode = "off"
	siteB := cfg.Sites[0]
	siteB.Name = "b"
	siteB.Hostnames = []string{"b.example.test"}
	cfg.Sites = append(cfg.Sites, siteB)
	cfg.Nodes[0].Host = host
	cfg.Pools[0].Members[0].Port = pn
	cfg.Pools[0].Monitor.Type = "none"
	rules := filepath.Join(t.TempDir(), "pilot.conf")
	if err := os.WriteFile(rules, []byte("SecRuleEngine On\nSecRequestBodyAccess On\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Policies[0].RulesPath = rules
	cfg.Policies[0].ParanoiaLevel = 0
	rt, err := s.buildRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()
	s.rt.Store(rt)
	c := rt.l7Abuse
	a := c.httpScopes["a"]
	if a == nil || c.httpScopes["b"] == nil {
		t.Fatal("runtime scope configuration missing")
	}
	now := time.Now()
	ids := e031IDs(c, "a", 0, a.perShard+2)
	for _, id := range ids[:a.perShard] {
		c.releaseState(e031Allow(t, c, "a", id, now))
	}
	front := httptest.NewServer(newListenerManager(s, log).buildServer(cfg.Sites[0].Listen, false, cfg).Handler)
	defer front.Close()
	for _, tc := range []struct {
		host, id string
		status   int
		count    int64
	}{{"a.example.test", ids[0], 429, 0}, {"a.example.test", ids[a.perShard], 204, 1}, {"a.example.test", ids[a.perShard+1], 429, 1}, {"b.example.test", e031IDs(c, "b", 0, 1)[0], 204, 2}} {
		req, err := http.NewRequest(http.MethodGet, front.URL+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.host
		req.Header.Set("X-Forwarded-For", tc.id)
		res, err := front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != tc.status || receipts.Load() != tc.count {
			t.Fatalf("host=%s status=%d receipts=%d", tc.host, res.StatusCode, receipts.Load())
		}
	}
}

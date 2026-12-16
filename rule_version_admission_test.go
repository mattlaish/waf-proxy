package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
)

// Backend monitor is independent of optimistic runtime health. NOT_RUN.
func TestE012FreshBatchHealth(t *testing.T) {
	var fail atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Sites: []SiteConfig{{Name: "site", Pool: "p", RuleVersion: &siteRuleVersion{}}}}
	member := &memberRuntime{target: target, healthy: 1}
	pool := &poolRuntime{monitor: MonitorConfig{Type: "http", Path: "/health", ExpectStatus: 200}, members: []*memberRuntime{member}}
	rt := &runtimeState{cfg: cfg, pools: map[string]*poolRuntime{"p": pool}}
	if err = checkRuleBatchHealth(rt, cfg); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if checkRuleBatchHealth(rt, cfg) == nil {
		t.Fatal("optimistic health bypass")
	}
	pool.monitor.Type = "none"
	if checkRuleBatchHealth(rt, cfg) == nil {
		t.Fatal("unconfigured monitor bypass")
	}
}

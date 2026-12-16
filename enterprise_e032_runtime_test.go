package main

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"
)

// Actual listener manager prepare/serve/reconcile boundaries. Runtime routing
// uses a fixture site; this test does not stand for complete Coraza validation.
func TestE032ManagedListenerAdmissionAndTimeoutTruth(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &server{log: log, hosts: newHostObserver(log), metrics: newMetrics()}
	cfg := defaultConfig()
	addr := "127.0.0.1:0"
	cfg.ReadTimeoutSec = 1
	cfg.IdleTimeoutSec = 1
	s.rt.Store(&runtimeState{cfg: cfg, listeners: map[string]*listenerRuntime{addr: {catchAll: smokeSite("fixture")}}})
	m := newListenerManager(s, log)
	s.listenMgr = m
	m.resources = newDataPlaneResources(1, 1)
	ml, e := m.prepare(addr, false, cfg)
	if e != nil {
		t.Fatal(e)
	}
	m.live[addr] = ml
	go m.serveBound(addr, ml, cfg)
	defer func() { ml.srv.Close(); waitListenerStopped(ml) }()
	c, e := net.DialTimeout("tcp", ml.ln.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	waitResource(t, &m.resources.connections, 1)
	if s.restartPending(cfg) {
		t.Fatal("matching deadlines marked pending")
	}
	changed := cfg
	changed.ReadTimeoutSec = 2
	if !s.restartPending(changed) {
		t.Fatal("stale bound deadline hidden")
	}
	status := m.resourceStatus(changed)
	rows := status["listeners"].([]map[string]any)
	if len(rows) != 1 || rows[0]["timeout_config_mismatch"] != true || rows[0]["read_seconds"] != int64(1) {
		t.Fatal("wrong effective timeout evidence")
	}
	extra, e := net.DialTimeout("tcp", ml.ln.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer extra.Close()
	assertSocketClosed(t, extra)
	c.Close()
	waitResource(t, &m.resources.connections, 0)
	client := http.Client{Timeout: 2 * time.Second}
	resp, e := client.Get("http://" + ml.ln.Addr().String() + "/")
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 || resp.Header.Get("X-Smoke-Site") != "fixture" {
		t.Fatal(resp.Status)
	}
}

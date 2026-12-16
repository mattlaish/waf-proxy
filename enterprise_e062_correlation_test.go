package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func e062RequestServer() *server {
	n := newNotifierBase(slog.New(slog.NewTextHandler(io.Discard, nil)))
	cfg := defaultNotifyConfig()
	cfg.AttackThreshold = 2
	n.configure(cfg)
	return &server{access: newAccessRing(1000), matches: newMatchRing(250), notify: n, metrics: newMetrics(), syslog: &syslogEngine{}}
}

// Actual shipping logWrap and alert engine. The handler injects the same
// bounded observation interface used by the Coraza adapter; not real Coraza.
func TestE062CorrelationRequestJourney(t *testing.T) {
	s := e062RequestServer()
	h := s.logWrap("shop", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := r.Context().Value(attackSignalKey{}).(*attackSignals)
		a.noteAuditTransaction()
		a.noteSeverity("CRITICAL")
		a.noteAuditRule(123, "CRITICAL", time.Now())
		a.noteAuditRule(123, "CRITICAL", time.Now())
		if r.URL.Path == "/blocked" {
			markAttackBlock(r)
		}
		w.WriteHeader(403)
	}))
	for _, path := range []string{"/first", "/blocked", "/third"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("X-Request-ID", strings.Repeat("a", 32))
		req.Header.Set("X-WAF-Audit-Request-ID", strings.Repeat("b", 32))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	records := s.access.snapshot(3)
	seen := map[string]bool{}
	for _, rec := range records {
		e := rec.Audit
		if !validDeliveryEventID(e.RequestID) || e.RequestID == strings.Repeat("a", 32) || e.RequestID == strings.Repeat("b", 32) || seen[e.RequestID] || e.RuleCount != 1 || !e.CorazaObserved {
			t.Fatalf("bad identity/evidence %+v", e)
		}
		seen[e.RequestID] = true
	}
	incident := records[1].Audit.IncidentID
	if !validDeliveryEventID(incident) || records[0].Audit.IncidentID != incident || records[2].Audit.IncidentID != "" || !records[1].Audit.Blocked || records[0].Audit.Blocked || records[2].Audit.Blocked {
		t.Fatal("wrong threshold membership or status confused with block")
	}
	s.matches.add(matchRec{Site: "shop", RuleID: 123, Client: records[1].Client, OccurredAt: records[1].At.Format(time.RFC3339Nano), Data: "SECRET-DATA"})
	q, err := parseAuditSearch("request_id=" + records[1].Audit.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	result := collectAuditSearch(q, nil, s.matches, s.access, s.notify)
	if result.Matched != 2 {
		t.Fatalf("request must contain access and exact tx evidence only: %+v", result)
	}
	for _, event := range result.Events {
		if event.RequestID != q.requestID || event.IncidentID != incident || event.Kind == "rule_match" {
			t.Fatal("false join")
		}
	}
	q, err = parseAuditSearch("incident_id=" + incident)
	if err != nil {
		t.Fatal(err)
	}
	result = collectAuditSearch(q, nil, s.matches, s.access, s.notify)
	if result.Matched != 5 {
		t.Fatalf("expected two requests, two tx rules and one actual notification: %+v", result)
	}
	for _, event := range result.Events {
		if event.IncidentID != incident || event.Kind == "rule_match" {
			t.Fatal("false incident join")
		}
	}
	b, _ := json.Marshal(result)
	if strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "/blocked") {
		t.Fatal("raw evidence leaked")
	}
	legacy, _ := json.Marshal(records[1])
	if strings.Contains(string(legacy), incident) || strings.Contains(string(legacy), records[1].Audit.RequestID) {
		t.Fatal("legacy raw wire widened")
	}
}

func TestE062CorrelationIncidentLifecycle(t *testing.T) {
	n := e062RequestServer().notify
	now := time.Now().UTC()
	if n.observeAttack("a", "match", "WARNING", now) != "" || n.observeAttack("a", "block", "", now) != "" {
		t.Fatal("prethreshold assigned")
	}
	a := n.observeAttack("a", "block", "", now)
	if !validDeliveryEventID(a) {
		t.Fatal("threshold missing identity")
	}
	if n.observeAttack("b", "block", "", now) != "" {
		t.Fatal("cross-site threshold")
	}
	b := n.observeAttack("b", "block", "", now)
	if !validDeliveryEventID(b) || b == a {
		t.Fatal("cross-site identity reused")
	}
	// Keep incident active at 30-second intervals across the hourly reminder.
	for i := 1; i <= 120; i++ {
		if n.observeAttack("a", "block", "", now.Add(time.Duration(i)*30*time.Second)) != a {
			t.Fatal("incident split")
		}
	}
	alerts := n.list(200)
	count := 0
	for _, v := range alerts {
		if v.Context != nil && v.Context.IncidentID == a {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("initial + hourly reminder expected, got %d", count)
	}
	later := now.Add(time.Hour + time.Minute)
	if n.observeAttack("a", "block", "", later) != "" {
		t.Fatal("idle boundary did not reset")
	}
	c := n.observeAttack("a", "block", "", later)
	if !validDeliveryEventID(c) || c == a {
		t.Fatal("new incident reused identity")
	}
	cfg := defaultNotifyConfig()
	cfg.AttackThreshold = 2
	cfg.OnAttack = false
	n.configure(cfg)
	if n.observeAttack("a", "block", "", later) != "" {
		t.Fatal("disabled alerts assigned incident")
	}
	cfg.OnAttack = true
	n.configure(cfg)
	if n.observeAttack("a", "block", "", later) != "" {
		t.Fatal("settings reset retained incident")
	}
}

func TestE062CorrelationBoundedConcurrent(t *testing.T) {
	s := e062RequestServer()
	h := s.logWrap("a", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := r.Context().Value(attackSignalKey{}).(*attackSignals)
		a.noteAuditTransaction()
		for i := 1; i <= auditRequestRuleLimit+4; i++ {
			a.noteAuditRule(i, "WARNING", time.Now())
		}
		w.WriteHeader(200)
	}))
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)) }()
	}
	wg.Wait()
	rows := s.access.snapshot(1000)
	if len(rows) != 100 {
		t.Fatal(len(rows))
	}
	seen := map[string]bool{}
	for _, rec := range rows {
		e := rec.Audit
		if !validDeliveryEventID(e.RequestID) || seen[e.RequestID] || e.RuleCount != auditRequestRuleLimit || !e.RulesTruncated {
			t.Fatal("bad bounded evidence")
		}
		seen[e.RequestID] = true
	}
	q, _ := parseAuditSearch("kind=transaction_match&limit=200")
	result := collectAuditSearch(q, nil, nil, s.access, s.notify)
	if result.Matched != 100*auditRequestRuleLimit || len(result.Events) != 200 || !result.Truncated || result.Sources[2].TruncatedRequests != 100 || result.Sources[2].ObservedTransactions != 100 || result.Sources[3].ParentSamples != 100 {
		t.Fatal("bounded projection incorrect")
	}
	q, _ = parseAuditSearch("request_id=" + rows[0].Audit.RequestID)
	result = collectAuditSearch(q, nil, nil, s.access, s.notify)
	if result.Matched != 1+auditRequestRuleLimit {
		t.Fatal("cross-request evidence")
	}
}

func TestE062CorrelationCoverageAndEviction(t *testing.T) {
	s := e062RequestServer()
	s.access = newAccessRing(2)
	s.notify.cap = 2
	cfg := defaultNotifyConfig()
	cfg.AttackThreshold = 1
	s.notify.configure(cfg)
	h := s.logWrap("shop", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := r.Context().Value(attackSignalKey{}).(*attackSignals)
		a.noteAuditTransaction()
		a.noteAuditRule(1, "CRITICAL", time.Now())
		markAttackBlock(r)
		w.WriteHeader(403)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	first := s.access.snapshot(1)[0].Audit
	for i := 0; i < 2; i++ {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	}
	// The underlying notification ring can be full even if it no longer retains
	// any eligible attack notification. No absence or SIEM-delivery claim follows.
	for i := 0; i < 2; i++ {
		s.notify.push(notifyInfo, "info", "info", "body", "", "", nil)
	}
	q, _ := parseAuditSearch("request_id=" + first.RequestID)
	res := collectAuditSearch(q, nil, nil, s.access, s.notify)
	if res.Matched != 0 || !res.Sources[2].AtCapacity || !res.Sources[3].ParentAtCapacity || !res.Sources[4].ParentAtCapacity || res.Sources[4].SampleCount != 0 || res.Sources[4].ParentSamples != 2 {
		t.Fatalf("eviction/coverage hidden: %+v", res)
	}
	q, _ = parseAuditSearch("incident_id=" + first.IncidentID)
	res = collectAuditSearch(q, nil, nil, s.access, s.notify)
	if res.Matched != 4 {
		t.Fatalf("retained membership must survive notification eviction: %+v", res)
	}
}

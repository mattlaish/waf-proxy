package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func r6Open(t *testing.T, dir string) *securityHistory {
	t.Helper()
	h, e := openSecurityHistory(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { r6Stop(t, h) })
	return h
}
func r6Stop(t *testing.T, h *securityHistory) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Shutdown reports incomplete volatile durability whenever an accepted
	// record was refused. Fault-injection cases refuse on purpose and assert
	// the refusal separately, so only an unexplained stop error fails here.
	if e := h.stop(ctx); e != nil && h.refused.Load() == 0 {
		if _, faulted := r6Faulted.Load(h); !faulted {
			t.Fatal(e)
		}
	}
}

// r6Faulted holds stores whose on-disk custody a test deliberately broke
// (simulated crash staging). Their shutdown must report the fault.
var r6Faulted sync.Map

// r6StopFaulted stops a store after a deliberate custody fault and requires
// shutdown to report it rather than claim a clean close.
func r6StopFaulted(t *testing.T, h *securityHistory) {
	t.Helper()
	r6Faulted.Store(h, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if e := h.stop(ctx); e == nil {
		t.Fatal("faulted security history stopped cleanly")
	}
}
func r6WaitRefused(t *testing.T, h *securityHistory, n uint64) {
	t.Helper()
	until := time.Now().Add(10 * time.Second)
	for h.refused.Load() < n {
		if time.Now().After(until) {
			t.Fatalf("refused=%d want=%d", h.refused.Load(), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func r6Query(t *testing.T, h *securityHistory, raw string, now time.Time) auditSearchResult {
	t.Helper()
	q, e := parseAuditSearch("history=security&" + raw)
	if e != nil {
		t.Fatal(e)
	}
	r, e := h.search(context.Background(), q, now)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func r6Wait(t *testing.T, h *securityHistory, n int) {
	t.Helper()
	until := time.Now().Add(10 * time.Second)
	for {
		h.mu.Lock()
		count := len(h.rows)
		state := h.state
		h.mu.Unlock()
		if count == n {
			return
		}
		if state != "ready" || time.Now().After(until) {
			t.Fatalf("count=%d want=%d state=%s refused=%d dropped=%d", count, n, state, h.refused.Load(), h.dropped.Load())
		}
		time.Sleep(time.Millisecond)
	}
}
func TestE062R6PersistentJourney(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	s := e062RequestServer()
	s.securityHistory = h
	s.notify.securityHistory = h
	s.access = newAccessRing(1)
	wrap := s.logWrap("shop", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sig := r.Context().Value(attackSignalKey{}).(*attackSignals)
		sig.noteAuditTransaction()
		sig.noteAuditRule(123, "CRITICAL", time.Now())
		sig.noteSeverity("CRITICAL")
		w.WriteHeader(403)
	}), auditScopeStamp{strings.Repeat("a", 64), &auditScopeEpoch{marker: 1, id: strings.Repeat("b", 32)}})
	var ids []string
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/PRIVATE-PATH?token=PRIVATE-QUERY", nil)
		req.Header.Set("X-Request-ID", strings.Repeat("c", 32))
		wrap.ServeHTTP(httptest.NewRecorder(), req)
		ids = append(ids, s.access.snapshot(1)[0].Audit.RequestID)
	}
	incident := s.access.snapshot(1)[0].Audit.IncidentID
	if !validDeliveryEventID(incident) {
		t.Fatal("no incident")
	}
	r6Wait(t, h, 8)
	r6Stop(t, h)
	raw, e := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if e != nil || bytes.Contains(raw, []byte("PRIVATE")) || bytes.Contains(raw, []byte(strings.Repeat("c", 32))) {
		t.Fatal("raw or caller data persisted")
	}
	h = r6Open(t, dir)
	r := r6Query(t, h, "request_id="+ids[0]+"&mask=metadata", time.Now())
	if r.Matched != 2 || r.SecurityHistory.Rows != 8 {
		t.Fatalf("old request after ring eviction and reopen: %+v", r)
	}
	for _, e := range r.Events {
		if e.IncidentID != "" || e.ClientIP != "" || e.RequestID != ids[0] {
			t.Fatal("false join or mask")
		}
	}
	r = r6Query(t, h, "incident_id="+incident, time.Now())
	if r.Matched != 6 {
		t.Fatalf("incident history: %+v", r)
	}
	kinds := map[string]int{}
	for _, e := range r.Events {
		kinds[e.Kind]++
	}
	if kinds["incident"] != 1 || kinds["attack_notification"] != 1 || kinds["access"] != 2 || kinds["transaction_match"] != 2 {
		t.Fatal(kinds)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if !bytes.Equal(raw, after) {
		t.Fatal("search/recovery mutated journal")
	}
}
func TestE062R6VisibilityAndScope(t *testing.T) {
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	binding := strings.Repeat("a", 64)
	epoch := &auditScopeEpoch{marker: 1, id: strings.Repeat("b", 32)}
	for i, at := range []time.Time{now.Add(-outboxTTL), now.Add(-outboxTTL + time.Nanosecond), now, now.Add(time.Nanosecond)} {
		h.recordAccess(accessRec{Site: "shop", Client: "192.0.2.1", Method: "GET", Status: 200, At: at, AuditSiteBinding: binding, AuditSiteEpoch: epoch, Audit: auditRequestEvidence{RequestID: strings.Repeat(string(rune('a'+i)), 32)}})
	}
	h.recordAccess(accessRec{Site: "shop", Status: 200, At: now, AuditSiteBinding: binding, AuditSiteEpoch: &auditScopeEpoch{marker: 1, id: strings.Repeat("c", 32)}})
	h.recordAccess(accessRec{Site: "other", Status: 200, At: now, AuditSiteBinding: binding, AuditSiteEpoch: epoch})
	h.recordAccess(accessRec{Site: "shop", Status: 200, At: now})
	r6Wait(t, h, 7)
	r := r6Query(t, h, "limit=1", now)
	if r.Matched != 5 || !r.Truncated || r.SecurityHistory.OutsideWindow != 2 || r.SecurityHistory.PhysicalDeletion != "disabled" {
		t.Fatalf("bad visibility %+v", r)
	}
	q, _ := parseAuditSearch("history=security&site=shop")
	q.scopeBinding = binding
	q.scopeEpoch = epoch
	q.masked = true
	r, e := h.search(context.Background(), q, now)
	if e != nil || r.Matched != 2 || r.SecurityHistory != nil || len(r.Sources) != 2 || r.Coverage != "site_binding_persistent_current_runtime_only" {
		t.Fatalf("bad scope %v %+v", e, r)
	}
	for _, v := range r.Events {
		if v.ClientIP != "" || v.Site != "shop" {
			t.Fatal("scope leak")
		}
	}
	q.scopeEpoch = &auditScopeEpoch{marker: 1, id: strings.Repeat("d", 32)}
	r, e = h.search(context.Background(), q, now)
	if e != nil || r.Matched != 0 {
		t.Fatal("prior epoch visible")
	}
	r6Stop(t, h)
	h = r6Open(t, filepath.Dir(h.path))
	if r = r6Query(t, h, "limit=200", now); r.SecurityHistory.Rows != 7 || r.Matched != 5 {
		t.Fatal("expired rows were deleted")
	}
}
func TestE062R6StorageRefusal(t *testing.T) {
	for _, name := range []string{"owner", "missing", "partial", "malformed", "symlink", "hardlink", "mode", "changed", "capacity", "queue"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now()
			rec := accessRec{At: now, Site: "site", Status: 200}
			h.recordAccess(rec)
			r6Wait(t, h, 1)
			switch name {
			case "owner":
				if other, e := openSecurityHistory(dir); e == nil {
					r6Stop(t, other)
					t.Fatal("two owners")
				}
				return
			case "capacity":
				h.mu.Lock()
				h.rows = make([]securityHistoryRow, securityHistoryRows*securityHistorySegments)
				h.mu.Unlock()
				h.recordAccess(rec)
				r6Stop(t, h)
				if h.refused.Load() != 1 {
					t.Fatal("capacity not refused")
				}
				h = r6Open(t, dir)
				if r6Query(t, h, "limit=10", now).Matched != 1 {
					t.Fatal("existing data changed")
				}
				return
			case "queue":
				h.mu.Lock()
				for i := 0; i < securityHistoryQueue+4; i++ {
					h.recordAccess(rec)
				}
				h.mu.Unlock()
				if h.dropped.Load() == 0 {
					t.Fatal("unbounded ingress")
				}
				r6Stop(t, h)
				return
			case "changed":
				before, _ := os.ReadFile(h.path)
				if e := os.Chtimes(h.path, now.Add(time.Hour), now.Add(time.Hour)); e != nil {
					t.Fatal(e)
				}
				q, _ := parseAuditSearch("history=security")
				if _, e := h.search(context.Background(), q, now); e == nil {
					t.Fatal("changed file accepted")
				}
				h.recordAccess(rec)
				r6Stop(t, h)
				after, _ := os.ReadFile(h.path)
				if !bytes.Equal(before, after) || h.refused.Load() != 1 {
					t.Fatal("modified journal appended")
				}
				return
			}
			r6Stop(t, h)
			path := h.path
			switch name {
			case "missing":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
			case "partial":
				f, e := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				f.WriteString("{")
				f.Close()
			case "malformed":
				if e := os.WriteFile(path, []byte("{}\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Rename(path, path+".old"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(path+".old", path); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(path, path+".alias"); e != nil {
					t.Fatal(e)
				}
			case "mode":
				if e := os.Chmod(path, 0644); e != nil {
					t.Fatal(e)
				}
			}
			if other, e := openSecurityHistory(dir); e == nil {
				r6Stop(t, other)
				t.Fatal("unsafe recovery accepted")
			}
		})
	}
}
func TestE062R6ShippingRoute(t *testing.T) {
	cfg := e052Config()
	s := e062RequestServer()
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	s.securityHistory = h
	epoch := &auditScopeEpoch{marker: 1, id: strings.Repeat("a", 32)}
	s.rt.Store(&runtimeState{cfg: cfg, auditScopeEpoch: epoch})
	_, binding, _ := siteScopeBinding(cfg, "a")
	h.recordAccess(accessRec{Site: "a", Status: 200, At: time.Now(), AuditSiteBinding: binding, AuditSiteEpoch: epoch, Client: "192.0.2.1"})
	r6Wait(t, h, 1)
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	token := func(user, role string) string {
		v, e := a.sessions.createOIDC(user, role, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	global := token(e052User("d"), roleReviewer)
	scoped := token(e052User("b"), roleReviewer)
	viewer := token(e052User("d"), roleViewer)
	mux := a.handler()
	path := "/api/audit/search?history=security"
	sp := "/api/scoped/audit/search?history=security&site=a"
	for _, tc := range []struct {
		name, tok, path string
		code            int
	}{{"anonymous", "", path, 401}, {"master", a.token, path, 403}, {"service", e052Token(), path, 403}, {"viewer", viewer, path, 403}, {"scoped global", scoped, path, 403}, {"global", global, path, 200}, {"scoped", scoped, sp, 200}, {"global scoped", global, sp, 403}, {"scope oracle", scoped, sp + "&client_ip=192.0.2.1", 400}, {"scope foreign", scoped, strings.Replace(sp, "site=a", "site=b", 1), 403}, {"admin kind", global, path + "&kind=admin_audit", 400}, {"actor", global, path + "&actor=x", 400}} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://admin.invalid"+tc.path, nil)
			if tc.tok != "" {
				r.Header.Set("Authorization", "Bearer "+tc.tok)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != tc.code {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			if w.Code == 200 {
				var v auditSearchResult
				if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Matched != 1 || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatal(w.Body.String())
				}
				if tc.tok == scoped && (v.SecurityHistory != nil || strings.Contains(w.Body.String(), "192.0.2.1")) {
					t.Fatal("scope leak")
				}
			}
		})
	}
	// Simulate a previously observed future wall time without changing the host
	// clock. Both shipping routes must refuse and never return retained rows.
	future := time.Now().UTC().Add(time.Hour)
	r6Query(t, h, "limit=1", future)
	for _, tc := range []struct{ name, tok, path string }{{"global", global, path}, {"scoped", scoped, sp}} {
		t.Run("R7 rollback "+tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "https://admin.invalid"+tc.path, nil)
			req.Header.Set("Authorization", "Bearer "+tc.tok)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != 503 || strings.Contains(w.Body.String(), "visibility_high_water") || strings.Contains(w.Body.String(), "192.0.2.1") || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("rollback response: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestE062R6DuplicateDiagnostics(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now()
	r := accessRec{Site: "site", Status: 200, At: now, Audit: auditRequestEvidence{RequestID: strings.Repeat("a", 32)}}
	h.recordAccess(r)
	h.recordAccess(r)
	r.Audit.RequestID = ""
	h.recordAccess(r)
	r6Wait(t, h, 3)
	r6Stop(t, h)
	h = r6Open(t, dir)
	result := r6Query(t, h, "limit=100", now)
	if result.Matched != 3 || result.SecurityHistory.DuplicateIdentityRows != 1 || result.SecurityHistory.MissingRequestIDs != 1 {
		t.Fatalf("wrong durable diagnostics %+v", result)
	}
}

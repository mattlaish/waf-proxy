package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func r9Batch(at time.Time, id string) securityHistoryBatch {
	return securityHistoryBatch{Version: 1, Binding: strings.Repeat("a", 64), Epoch: strings.Repeat("b", 32), Events: []auditSearchEvent{{Kind: "access", OccurredAt: &at, Site: "shop", ClientIP: "192.0.2.1", HTTPStatus: 200, RequestID: id, CorrelationBasis: "server_request_context"}}}
}
func r9Rotate(t *testing.T, h *securityHistory) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := h.rotateHistory(); e != nil {
		t.Fatal(e)
	}
}
func r9Read(t *testing.T, path string) []byte {
	t.Helper()
	v, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func r9Refuse(t *testing.T, dir string) {
	t.Helper()
	if h, e := openSecurityHistory(dir); e == nil {
		r6Stop(t, h)
		t.Fatal("unsafe archive opened")
	}
}
func TestE062R9ActualRowRollover(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	r6Stop(t, h)
	now := time.Now().UTC()
	b := r9Batch(now, strings.Repeat("c", 32))
	raw, _ := json.Marshal(b)
	raw = append(raw, '\n')
	fixture := bytes.Repeat(raw, securityHistoryRows)
	if e := os.WriteFile(h.path, fixture, 0600); e != nil {
		t.Fatal(e)
	}
	h = r6Open(t, dir)
	h.append(r9Batch(now, strings.Repeat("d", 32)))
	r := r6Query(t, h, "limit=2", now)
	if r.Matched != securityHistoryRows+1 || r.SecurityHistory.Segments != 2 || r.SecurityHistory.ArchivedRows != securityHistoryRows || r.SecurityHistory.ActiveRows != 1 || r.SecurityHistory.DuplicateIdentityRows != securityHistoryRows-1 {
		t.Fatalf("bad rotation %+v", r.SecurityHistory)
	}
	if !bytes.Equal(fixture, r9Read(t, filepath.Join(dir, "events.jsonl"))) {
		t.Fatal("original bytes changed")
	}
	r6Stop(t, h)
	h = r6Open(t, dir)
	r = r6Query(t, h, "request_id="+strings.Repeat("d", 32), now)
	if r.Matched != 1 || r.SecurityHistory.Segments != 2 {
		t.Fatal("lost active row after reopen")
	}
	r = r6Query(t, h, "request_id="+strings.Repeat("c", 32), now)
	if r.Matched != securityHistoryRows {
		t.Fatal("lost archived rows")
	}
}
func TestE062R9ScopeClockAndCapacity(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	h.append(r9Batch(now.Add(-outboxTTL), strings.Repeat("c", 32)))
	h.append(r9Batch(now, strings.Repeat("d", 32)))
	r9Rotate(t, h)
	h.append(r9Batch(now, strings.Repeat("e", 32)))
	r9Rotate(t, h)
	h.append(r9Batch(now, strings.Repeat("f", 32)))
	r9Rotate(t, h)
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	q, _ := parseAuditSearch("history=security&site=shop")
	q.scopeBinding = strings.Repeat("a", 64)
	q.scopeEpoch = &auditScopeEpoch{id: strings.Repeat("b", 32)}
	q.masked = true
	r, e := h.search(context.Background(), q, now)
	if e != nil || r.Matched != 4 || r.SecurityHistory != nil {
		t.Fatalf("scope %v %+v", e, r)
	}
	for _, v := range r.Events {
		if v.ClientIP != "" {
			t.Fatal("unmasked")
		}
	}
	q.scopeEpoch = &auditScopeEpoch{id: strings.Repeat("c", 32)}
	r, e = h.search(context.Background(), q, now)
	if e != nil || r.Matched != 0 {
		t.Fatal("epoch leak")
	}
	r = r6Query(t, h, "limit=10", now)
	if r.Matched != 4 || r.SecurityHistory.ExpiredRows != 1 || r.SecurityHistory.ArchivedRows != 4 || r.SecurityHistory.Segments != 4 {
		t.Fatal("retention or capacity diagnostic")
	}
	h.mu.Lock()
	h.rows = append(h.rows, make([]securityHistoryRow, securityHistoryRows-1)...)
	h.mu.Unlock()
	before := r9Read(t, h.path)
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	if h.state != "capacity_refused" || h.refused.Load() != 1 || !bytes.Equal(before, r9Read(t, h.path)) {
		t.Fatal("last segment overwritten")
	}
	r6Stop(t, h)
	h = r6Open(t, dir)
	r = r6Query(t, h, "limit=10", now)
	if r.Matched != 4 {
		t.Fatal("archive lost")
	}
	q, _ = parseAuditSearch("history=security")
	if _, e = h.search(context.Background(), q, now.Add(-time.Second)); e == nil {
		t.Fatal("rollback accepted")
	}
}
func TestE062R9ArchiveRefusals(t *testing.T) {
	for _, name := range []string{"missing-data", "missing-seal", "missing-active", "missing-lock", "changed-data", "changed-seal", "extra-segment", "marker-rollback", "partial-marker", "seal-symlink", "data-hardlink", "incomplete-transition"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			h.append(r9Batch(now, strings.Repeat("c", 32)))
			r9Rotate(t, h)
			h.append(r9Batch(now, strings.Repeat("d", 32)))
			r6Stop(t, h)
			data := filepath.Join(dir, "events.jsonl")
			seal := filepath.Join(dir, historySealName(0))
			lock := filepath.Join(dir, "history.lock")
			var e error
			switch name {
			case "missing-data":
				e = os.Rename(data, data+".saved")
			case "missing-seal":
				e = os.Rename(seal, filepath.Join(dir, "saved.seal"))
			case "missing-active":
				e = os.Rename(h.path, filepath.Join(dir, "saved.active"))
			case "missing-lock":
				e = os.Rename(lock, filepath.Join(dir, "saved.lock"))
			case "changed-data":
				raw := r9Read(t, data)
				e = os.WriteFile(data, bytes.Replace(raw, []byte("192.0.2.1"), []byte("192.0.2.2"), 1), 0600)
			case "changed-seal":
				e = os.WriteFile(seal, []byte("{}\n"), 0600)
			case "extra-segment":
				e = os.WriteFile(filepath.Join(dir, historySegmentName(2)), nil, 0600)
			case "marker-rollback":
				e = os.WriteFile(lock, []byte(historyClockMarker), 0600)
			case "partial-marker":
				e = os.WriteFile(lock, []byte(historyArchiveMarkerPrefix), 0600)
			case "seal-symlink":
				if e = os.Rename(seal, filepath.Join(dir, "saved.seal")); e == nil {
					e = os.Symlink("saved.seal", seal)
				}
			case "data-hardlink":
				e = os.Link(data, filepath.Join(dir, "saved.data"))
			case "incomplete-transition":
				e = os.WriteFile(lock, []byte(historyMarkerFor(2)), 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			r9Refuse(t, dir)
		})
	}
}
func TestE062R9LiveCustody(t *testing.T) {
	for _, name := range []string{"data", "seal", "marker", "unexpected"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			h.append(r9Batch(now, strings.Repeat("c", 32)))
			r9Rotate(t, h)
			var e error
			switch name {
			case "data":
				e = os.Chtimes(filepath.Join(dir, "events.jsonl"), now.Add(time.Hour), now.Add(time.Hour))
			case "seal":
				e = os.Chmod(filepath.Join(dir, historySealName(0)), 0644)
			case "marker":
				e = os.WriteFile(filepath.Join(dir, "history.lock"), []byte(historyClockMarker), 0600)
			case "unexpected":
				e = os.WriteFile(filepath.Join(dir, historySegmentName(2)), nil, 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			q, _ := parseAuditSearch("history=security")
			if _, e = h.search(context.Background(), q, now); e == nil {
				t.Fatal("unsafe search")
			}
			h.append(r9Batch(now, strings.Repeat("d", 32)))
			if h.state != "uncertain" || h.refused.Load() != 1 || len(r9Read(t, h.path)) != 0 {
				t.Fatal("unsafe append")
			}
		})
	}
}

func TestE062R9ActualByteRolloverAndFinalRefusal(t *testing.T) {
	for _, final := range []bool{false, true} {
		name := "rollover"
		if final {
			name = "final-refusal"
		}
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			b := r9Batch(now, strings.Repeat("c", 32))
			if final {
				for i := 0; i < securityHistorySegments-1; i++ {
					h.append(b)
					r9Rotate(t, h)
				}
			}
			r6Stop(t, h)
			oldPath := h.path
			// A valid bounded label with JSON escaping consumes the byte budget before
			// the row budget. Repeated synthetic events are intentionally retained.
			b.Events[0].Site = strings.Repeat("<", 256)
			raw, _ := json.Marshal(b)
			raw = append(raw, '\n')
			n := securityHistoryBytes / len(raw)
			if n >= securityHistoryRows || !validSecurityHistoryBatch(b) {
				t.Fatal("bad byte fixture")
			}
			fixture := bytes.Repeat(raw, n)
			if e := os.WriteFile(oldPath, fixture, 0600); e != nil {
				t.Fatal(e)
			}
			h = r6Open(t, dir)
			h.append(b)
			if !bytes.Equal(fixture, r9Read(t, oldPath)) {
				t.Fatal("sealed or saturated bytes mutated")
			}
			if final {
				if h.state != "capacity_refused" || h.refused.Load() != 1 || len(h.archives) != 3 {
					t.Fatal("final bytes not refused")
				}
			} else {
				if h.state != "ready" || len(h.archives) != 1 || h.archivedRows != n || h.bytes != int64(len(raw)) {
					t.Fatal("byte threshold failed")
				}
			}
			result := r6Query(t, h, "limit=1", now)
			expected := n + 1
			if final {
				expected = n + 3
			}
			if result.Matched != expected || result.SecurityHistory.Bytes > securityHistoryBytes*securityHistorySegments {
				t.Fatal("bad total coverage")
			}
			r6Stop(t, h)
			h = r6Open(t, dir)
			if r6Query(t, h, "limit=1", now).Matched != expected {
				t.Fatal("restart lost evidence")
			}
		})
	}
}

func TestE062R9ShippingArchivedRoutes(t *testing.T) {
	cfg := e052Config()
	s := e062RequestServer()
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	s.securityHistory = h
	epoch := &auditScopeEpoch{marker: 1, id: strings.Repeat("a", 32)}
	s.rt.Store(&runtimeState{cfg: cfg, auditScopeEpoch: epoch})
	_, binding, _ := siteScopeBinding(cfg, "a")
	now := time.Now().UTC()
	id := strings.Repeat("c", 32)
	h.recordAccess(accessRec{Site: "a", Status: 200, At: now, AuditSiteBinding: binding, AuditSiteEpoch: epoch, Client: "192.0.2.1", Audit: auditRequestEvidence{RequestID: id}})
	r6Wait(t, h, 1)
	r9Rotate(t, h)
	h.recordAccess(accessRec{Site: "a", Status: 200, At: now, AuditSiteBinding: binding, AuditSiteEpoch: epoch, Client: "192.0.2.2", Audit: auditRequestEvidence{RequestID: strings.Repeat("d", 32)}})
	r6Wait(t, h, 2)
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	tok := func(user string) string {
		v, e := a.sessions.createOIDC(user, roleReviewer, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	global, scoped := tok(e052User("d")), tok(e052User("b"))
	mux := a.handler()
	g := "/api/audit/search?history=security"
	sp := "/api/scoped/audit/search?history=security&site=a"
	call := func(token, path string, code int) auditSearchResult {
		r := httptest.NewRequest("GET", "https://admin.invalid"+path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		var v auditSearchResult
		if code == 200 {
			if json.Unmarshal(w.Body.Bytes(), &v) != nil || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("bad response")
			}
		}
		return v
	}
	v := call(global, g, 200)
	if v.Matched != 2 || v.SecurityHistory.Segments != 2 || v.SecurityHistory.ArchivedRows != 1 {
		t.Fatal("global archive coverage")
	}
	v = call(scoped, sp+"&request_id="+id, 200)
	if v.Matched != 1 || v.SecurityHistory != nil || v.Events[0].ClientIP != "" {
		t.Fatal("archive scoped leakage")
	}
	call(scoped, g, 403)
	call(scoped, strings.Replace(sp, "site=a", "site=b", 1), 403)
	if e := os.Chmod(filepath.Join(filepath.Dir(h.path), historySealName(0)), 0644); e != nil {
		t.Fatal(e)
	}
	r6Faulted.Store(h, true) // custody deliberately broken
	call(global, g, 503)
	call(scoped, sp, 503)
}

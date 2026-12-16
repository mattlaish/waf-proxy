package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func r30Policy(t *testing.T, h *securityHistory, now time.Time, days int) retentionView {
	t.Helper()
	v := r11State(t, h, now)
	c := r11Input(v, "set_policy")
	c.Days = days
	return r11Change(t, h, c, now)
}
func TestE062R30PolicyWindow(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	for i, age := range []time.Duration{31 * 24 * time.Hour, 30 * 24 * time.Hour, 30*24*time.Hour - time.Second, 8 * 24 * time.Hour, time.Hour, -time.Hour} {
		b := r9Batch(now.Add(-age), strings.Repeat(string(rune('a'+i)), 32))
		h.append(b)
		if i == 2 {
			r9Rotate(t, h)
		}
	}
	r30Policy(t, h, now, 30)
	q := "window=policy&mask=metadata&limit=10"
	if r := r6Query(t, h, "limit=10", now); r.Matched != 1 || r.PolicyDays != 0 {
		t.Fatal(r)
	}
	r := r6Query(t, h, q, now)
	if r.Matched != 3 || r.PolicyDays != 30 || r.RetentionSeconds != 30*86400 || r.PolicyHead == "" || r.SecurityHistory.FutureRows != 1 || r.SecurityHistory.ExpiredRows != 2 {
		t.Fatalf("%+v %+v", r, r.SecurityHistory)
	}
	for _, e := range r.Events {
		if e.ClientIP != "" || e.Actor != "" {
			t.Fatal("mask failed")
		}
	}
	if r6Query(t, h, q+"&request_id="+strings.Repeat("c", 32)+"&site=shop", now).Matched != 1 {
		t.Fatal("archived id filter")
	}
	if r6Query(t, h, q+"&site=other", now).Matched != 0 {
		t.Fatal("wrong site")
	}
	r6Stop(t, h)
	h = r6Open(t, dir)
	if r6Query(t, h, q, now).Matched != 3 {
		t.Fatal("restart")
	}
	r30Policy(t, h, now, 3650)
	if r := r6Query(t, h, q, now); r.Matched != 5 || r.PolicyDays != 3650 || r.RetentionSeconds != 3650*86400 {
		t.Fatal(r)
	}
	r30Policy(t, h, now, 7)
	if r6Query(t, h, q, now).Matched != 1 {
		t.Fatal("shrink")
	}
	p, _ := parseAuditSearch("history=security&" + q)
	if _, e := h.search(context.Background(), p, now.Add(-time.Second)); e == nil {
		t.Fatal("rollback")
	}
	if e := os.WriteFile(h.governance.path("head"), []byte("invalid\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := h.search(context.Background(), p, now); e == nil {
		t.Fatal("governance failure admitted")
	}
	if r6Query(t, h, "limit=10", now).Matched != 1 {
		t.Fatal("legacy history regression")
	}
}
func TestE062R30PolicyFilters(t *testing.T) {
	for _, q := range []string{"window=policy&mask=metadata", "history=retained&window=policy&mask=metadata", "history=security&window=policy", "history=security&window=policy&mask=metadata&client_ip=192.0.2.1", "history=security&window=policy&window=policy&mask=metadata", "history=security&window=other&mask=metadata"} {
		t.Run(q, func(t *testing.T) {
			if _, e := parseAuditSearch(q); e == nil {
				t.Fatal("accepted", q)
			}
		})
	}
	now := time.Now().UTC()
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	q, _ := parseAuditSearch("history=security&window=policy&mask=metadata")
	q.scopeBinding = strings.Repeat("a", 64)
	q.scopeEpoch = &auditScopeEpoch{id: strings.Repeat("b", 32)}
	if _, e := h.search(context.Background(), q, now); e == nil {
		t.Fatal("scope extension")
	}
}

func r30RehearsalFixture(t *testing.T, mode string) string {
	t.Helper()
	root := t.TempDir()
	h := r6Open(t, filepath.Join(root, "security-event-history"))
	a := r19Audit(t, filepath.Join(root, "admin-audit.jsonl"))
	now := time.Now().UTC().Add(-time.Minute)
	a.addEntry(e052User("d"), "test_retention_fixture", "synthetic only")
	b := r9Batch(now.Add(-40*24*time.Hour), strings.Repeat("a", 32))
	b.Events[0].CorazaObserved = true
	switch mode {
	case "fresh":
		b.Events[0].OccurredAt = &now
	case "unknown":
		b.Events[0].CorazaObserved = false
	case "blocked":
		b.Events[0].HTTPStatus = 403
	case "correlated":
		b.Events[0].IncidentID = strings.Repeat("c", 32)
	}
	h.append(b)
	if mode == "duplicate" {
		h.append(b)
	}
	if mode == "mixed" {
		for i, age := range []time.Duration{40 * 24 * time.Hour, time.Hour, 40 * 24 * time.Hour} {
			x := r9Batch(now.Add(-age), strings.Repeat(string(rune('b'+i)), 32))
			x.Events[0].CorazaObserved = true
			if i == 2 {
				x.Events[0].IncidentID = strings.Repeat("e", 32)
			}
			h.append(x)
		}
	}
	if mode == "wide" {
		for i := 0; i < 159; i++ {
			age := 40 * 24 * time.Hour
			if i%2 == 0 {
				age = time.Hour
			}
			x := r9Batch(now.Add(-age), fmt.Sprintf("%032x", i+1))
			x.Events[0].CorazaObserved = true
			h.append(x)
		}
	}
	if mode != "default" {
		r30Policy(t, h, now, 30)
	}
	if mode == "hold" || mode == "released" {
		v := r14Hold(t, h, now, "request", b.Events[0].RequestID)
		if mode == "released" {
			c := r11Input(v, "release_hold")
			c.HoldID = v.Holds[len(v.Holds)-1].ID
			r11Change(t, h, c, now)
		}
	}
	if mode == "mixed" {
		r14Hold(t, h, now, "request", strings.Repeat("b", 32))
	}
	if mode == "archived" {
		r9Rotate(t, h)
		b.Events[0].RequestID = strings.Repeat("b", 32)
		h.append(b)
	}
	if mode == "orphan" {
		a.addEntry(e052User("d"), "retention_preservation.export_prepared", "unresolved synthetic")
	}
	r21Close(t, h, a)
	for _, name := range []string{"active-incidents", "notification-outbox"} {
		if e := os.Mkdir(filepath.Join(root, name), 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, name := range []string{"active-incidents/incident.lock", "notification-outbox/outbox.lock"} {
		if e := os.WriteFile(filepath.Join(root, name), nil, 0600); e != nil {
			t.Fatal(e)
		}
	}
	inc := incidentCheckpoint{Version: 1, Active: map[string]incidentCheckpointRow{}}
	s := outboxState{Version: 1}
	if mode == "pending" {
		s.Records = []outboxRecord{e061Record(t, e061Config("http://127.0.0.1:1"), now)}
	}
	r22Write(t, root, inc, s)
	return root
}
func TestE062R30RetentionRehearsal(t *testing.T) {
	for _, mode := range []string{"eligible", "mixed", "wide", "released", "hold", "fresh", "unknown", "blocked", "correlated", "duplicate", "archived", "orphan", "pending", "default"} {
		t.Run(mode, func(t *testing.T) {
			root := r30RehearsalFixture(t, mode)
			before := r21Bytes(t, root)
			p, e := planEvidenceRetention(root)
			if e != nil {
				t.Fatal(e)
			}
			want := mode == "eligible" || mode == "released" || mode == "mixed" || mode == "wide"
			if p.Eligible != want || p.Activation != "not_approved" || p.Source == "" || p.Rows == 0 || !reflect.DeepEqual(before, r21Bytes(t, root)) {
				t.Fatalf("%+v", p)
			}
			if !want && len(p.Reasons) == 0 {
				t.Fatal("missing denial reason")
			}
			if mode == "mixed" {
				if p.Rows != 4 || p.RemovedRows != 1 || p.Held != 1 || p.NonExpired != 1 || p.Protected != 1 || p.RemovedBatches != 1 {
					t.Fatal(p)
				}
				raw := r9Read(t, filepath.Join(root, "security-event-history/events.jsonl"))
				lines := strings.SplitAfter(string(raw), "\n")
				if p.DerivedSHA != preservationSHA([]byte(strings.Join(lines[1:], ""))) {
					t.Fatal("wrong kept digest")
				}
			}
			if mode == "wide" {
				if p.Rows != 160 || p.Batches != 160 || p.RemovedRows != 80 || p.NonExpired != 80 || p.Bytes < 32768 {
					t.Fatal(p)
				}
			}
			if mode == "mixed" || mode == "wide" {
				key := "WAF_R30_FIXTURE_DIR"
				if mode == "wide" {
					key = "WAF_R30_WIDE_FIXTURE_DIR"
				}
				if target := os.Getenv(key); target != "" {
					for rel := range before {
						path := filepath.Join(target, rel)
						if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
							t.Fatal(e)
						}
						if e := os.WriteFile(path, r9Read(t, filepath.Join(root, rel)), 0600); e != nil {
							t.Fatal(e)
						}
					}
				}
			}
		})
	}
}
func TestE062R30ReceiptBoundRehearsalDenied(t *testing.T) {
	root, _, _ := r22Fixture(t)
	p, e := planEvidenceRetention(root)
	if e != nil || p.Eligible || !strings.Contains(strings.Join(p.Reasons, ","), "preservation_evidence_present") {
		t.Fatal(p, e)
	}
}
func TestE062R30ShippingPolicyWindow(t *testing.T) {
	cfg := e052Config()
	s := e062RequestServer()
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	s.securityHistory = h
	epoch := &auditScopeEpoch{marker: 1, id: strings.Repeat("a", 32)}
	s.rt.Store(&runtimeState{cfg: cfg, auditScopeEpoch: epoch})
	now := time.Now().UTC()
	h.append(r9Batch(now.Add(-10*24*time.Hour), strings.Repeat("b", 32)))
	r30Policy(t, h, now, 30)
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
	path := "/api/audit/search?history=security&window=policy&mask=metadata"
	for _, tc := range []struct {
		name, tok, path string
		code            int
	}{{"anonymous", "", path, 401}, {"master", a.token, path, 403}, {"service", e052Token(), path, 403}, {"viewer", viewer, path, 403}, {"scoped-global", scoped, path, 403}, {"global", global, path, 200}, {"scoped-policy", scoped, "/api/scoped/audit/search?history=security&window=policy&mask=metadata&site=a", 400}} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "https://admin.invalid"+tc.path, nil)
			if tc.tok != "" {
				req.Header.Set("Authorization", "Bearer "+tc.tok)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != tc.code {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			if w.Code == 200 {
				var r auditSearchResult
				if json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Matched != 1 || r.PolicyDays != 30 || r.Events[0].ClientIP != "" || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatal(w.Body.String())
				}
			}
		})
	}
}

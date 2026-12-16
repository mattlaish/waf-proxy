package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func retainedFixture(t *testing.T) (*auditLog, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var old, current bytes.Buffer
	for i := 0; i < 520; i++ {
		e := auditEntry{EventID: fmt.Sprintf("%032x", i+1), Time: "legacy local", CreatedAt: base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano), User: "PRIVATE-ACTOR", Action: "policy", Detail: "PRIVATE-DETAIL"}
		b, _ := json.Marshal(e)
		dst := &old
		if i >= 260 {
			dst = &current
		}
		dst.Write(b)
		dst.WriteByte('\n')
	}
	old.WriteString("bad row\n{\"time\":\"legacy\",\"action\":\"legacy\"}\n")
	if err := os.WriteFile(path+".1", old.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, current.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	a := newAuditLog()
	if err := a.configurePersistence(path, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.persistLock.Close() })
	return a, path, fmt.Sprintf("%032x", 1)
}
func TestE062R5RetainedHistory(t *testing.T) {
	a, path, id := retainedFixture(t)
	query := func(raw string) auditSearchResult {
		t.Helper()
		q, e := parseAuditSearch("history=retained&" + raw)
		if e != nil {
			t.Fatal(e)
		}
		v, e := a.searchRetained(context.Background(), q)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	before, _ := os.ReadFile(path)
	old, _ := os.ReadFile(path + ".1")
	if a.list(500)[499].EventID == id {
		t.Fatal("old record still in ring")
	}
	r := query("event_id=" + id + "&mask=metadata")
	b, _ := json.Marshal(r)
	if r.Matched != 1 || len(r.Events) != 1 || r.Events[0].EventID != id || r.Events[0].Durability != "retained_file_observed" || r.Events[0].Actor != "" || strings.Contains(string(b), "PRIVATE") || r.Delivery != nil || r.Syslog != nil || r.Retained.ValidRows != 521 || r.Retained.InvalidRows != 1 || r.Retained.UnknownTime != 1 || r.Retained.MissingEventIDs != 1 || r.Retained.Segments != 2 {
		t.Fatalf("unexpected retained result %s", b)
	}
	r = query("limit=2")
	if r.Matched != 521 || len(r.Events) != 2 || !r.Truncated || r.Events[0].EventID != fmt.Sprintf("%032x", 520) || r.Events[1].EventID != fmt.Sprintf("%032x", 519) {
		t.Fatal("limit or newest order incorrect")
	}
	r = query("from=2026-12-01T00%3A00%3A00Z&until=2026-12-01T00%3A00%3A01Z")
	if r.Matched != 1 || r.Events[0].EventID != id {
		t.Fatal("time boundary")
	}
	r = query("action=legacy")
	if r.Matched != 1 || r.Events[0].OccurredAt != nil || r.Events[0].EventID != "" {
		t.Fatal("invented legacy identity/time")
	}
	after, _ := os.ReadFile(path)
	afterOld, _ := os.ReadFile(path + ".1")
	if !bytes.Equal(before, after) || !bytes.Equal(old, afterOld) {
		t.Fatal("history query mutated evidence")
	}
	if !a.add("new", "apply", "private") {
		t.Fatal("write after read failed")
	}
	r = query("actor=new")
	if r.Matched != 1 {
		t.Fatal("new committed row not found")
	}
}
func TestE062R5RetainedRefusal(t *testing.T) {
	for _, s := range []string{"history=all", "history=retained&history=retained", "history=retained&site=a", "history=retained&kind=access", "history=retained&client_ip=192.0.2.1", "history=retained&rule_id=1", "history=retained&request_id=" + strings.Repeat("a", 32), "history=retained&incident_id=" + strings.Repeat("a", 32), "history=retained&mask=metadata&actor=a"} {
		if _, e := parseAuditSearch(s); e == nil {
			t.Fatalf("accepted %s", s)
		}
	}
	q, _ := parseAuditSearch("history=retained")
	for _, name := range []string{"memory only", "busy", "poisoned", "missing current", "symlink", "hardlink", "permissions", "unterminated", "oversized", "oversized line", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			a, path, _ := retainedFixture(t)
			ctx := context.Background()
			switch name {
			case "memory only":
				a = newAuditLog()
			case "busy":
				a.persistMu.Lock()
				defer a.persistMu.Unlock()
			case "poisoned":
				a.lastPersistError = "private storage error"
			case "missing current":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
			case "symlink", "hardlink":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
				var e error
				if name == "symlink" {
					e = os.Symlink(path+".1", path)
				} else {
					e = os.Link(path+".1", path)
				}
				if e != nil {
					t.Fatal(e)
				}
			case "permissions":
				if e := os.Chmod(path, 0644); e != nil {
					t.Fatal(e)
				}
			case "unterminated":
				if e := os.WriteFile(path, []byte(`{"time":"x","action":"x"}`), 0600); e != nil {
					t.Fatal(e)
				}
			case "oversized":
				if e := os.Truncate(path, adminAuditLegacyReadBytes+1); e != nil {
					t.Fatal(e)
				}
			case "oversized line":
				if e := os.WriteFile(path, []byte(strings.Repeat("x", (1<<20)+1)+"\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "cancelled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			}
			if _, e := a.searchRetained(ctx, q); e == nil {
				t.Fatal("unsafe history accepted")
			}
		})
	}
}
func TestE062R5RetainedShippingRoute(t *testing.T) {
	cfg := e052Config()
	srv := e062RequestServer()
	srv.rt.Store(&runtimeState{cfg: cfg, auditScopeEpoch: &auditScopeEpoch{marker: 1}})
	audit, _, id := retainedFixture(t)
	a := &adminServer{srv: srv, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: audit, log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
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
	h := a.handler()
	req := func(tok, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://admin.invalid"+path, nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	path := "/api/audit/search?history=retained&event_id=" + id + "&mask=metadata"
	for _, c := range []struct {
		name, tok, path string
		code            int
	}{{"anonymous", "", path, 401}, {"master", a.token, path, 403}, {"service", e052Token(), path, 403}, {"viewer", viewer, path, 403}, {"scoped", scoped, path, 403}, {"scoped mode", scoped, "/api/scoped/audit/search?site=a&history=retained", 400}, {"global", global, path, 200}} {
		t.Run(c.name, func(t *testing.T) {
			w := req(c.tok, c.path)
			if w.Code != c.code || strings.Contains(w.Body.String(), "PRIVATE") {
				t.Fatalf("response %d %s", w.Code, w.Body.String())
			}
			if w.Code == 200 {
				var r auditSearchResult
				if json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Matched != 1 || r.Retained == nil || r.Coverage != retainedAuditCoverage || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("invalid history response")
				}
			}
		})
	}
	audit.persistMu.Lock()
	w := req(global, path)
	audit.persistMu.Unlock()
	if w.Code != 503 || strings.Contains(w.Body.String(), id) {
		t.Fatal("busy query returned results")
	}
}

// Force the shipping writer to rotate actual JSONL, then read both segments.
func TestE062R5RetainedAfterRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	legacy := "{\"time\":\"legacy\",\"action\":\"old\",\"detail\":\"" + strings.Repeat("x", 4096) + "\"}\n"
	n := int(adminAuditRotateBytes / int64(len(legacy)))
	if err := os.WriteFile(path, []byte(strings.Repeat(legacy, n)), 0600); err != nil {
		t.Fatal(err)
	}
	a := newAuditLog()
	if err := a.configurePersistence(path, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { a.persistLock.Close() }()
	// Fill remainder using a bounded valid row to guarantee the next write rotates.
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if e != nil {
		t.Fatal(e)
	}
	remain := int(adminAuditRotateBytes) - n*len(legacy)
	if remain > 0 {
		if _, e = f.WriteString(strings.Repeat(" ", remain-1) + "\n"); e != nil {
			f.Close()
			t.Fatal(e)
		}
	}
	f.Close()
	if !a.add("new", "rotate", "detail") {
		t.Fatal("rotation failed")
	}
	q, _ := parseAuditSearch("history=retained&limit=1")
	r, e := a.searchRetained(context.Background(), q)
	if e != nil || r.Retained.Segments != 2 || r.Matched != n+1 || len(r.Events) != 1 || r.Events[0].Action != "rotate" || !r.Truncated {
		t.Fatalf("rotation history: %+v %v", r, e)
	}
	a.persistLock.Close()
	a = newAuditLog()
	if e = a.configurePersistence(path, nil); e != nil {
		t.Fatal(e)
	}
	r, e = a.searchRetained(context.Background(), q)
	if e != nil || r.Matched != n+1 || r.Events[0].Action != "rotate" {
		t.Fatal("restart history failed", e)
	}
}

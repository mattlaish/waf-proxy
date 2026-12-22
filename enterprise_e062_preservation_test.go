package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func r14Hold(t *testing.T, h *securityHistory, now time.Time, target, id string) retentionView {
	t.Helper()
	v := r11State(t, h, now)
	c := r11Input(v, "create_hold")
	c.HoldID = fmt.Sprintf("%032x", len(v.Revisions)+1)
	c.Target = target
	c.TargetID = id
	return r11Change(t, h, c, now)
}
func r14Inventory(t *testing.T, h *securityHistory, now time.Time) preservationInventory {
	t.Helper()
	v, e := h.preservationInventory(context.Background(), now)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func r14Request(v preservationInventory, i int) preservationRequest {
	return preservationRequest{v.Head, i, v.Segments[i].SHA256, "CASE-14", "preservation for investigation"}
}
func r14Verify(t *testing.T, b []byte) (preservationManifest, []preservationRow) {
	t.Helper()
	z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if e != nil || len(z.File) != 3 {
		t.Fatal(e)
	}
	entries := map[string][]byte{}
	for _, f := range z.File {
		r, e := f.Open()
		if e != nil {
			t.Fatal(e)
		}
		entries[f.Name], e = io.ReadAll(r)
		r.Close()
		if e != nil {
			t.Fatal(e)
		}
	}
	var m preservationManifest
	if json.Unmarshal(entries["manifest.json"], &m) != nil {
		t.Fatal("manifest")
	}
	p := entries["records.jsonl"]
	if m.PayloadBytes != len(p) || m.PayloadSHA256 != preservationSHA(p) || string(entries["SHA256SUMS.txt"]) != fmt.Sprintf("%s  manifest.json\n%s  records.jsonl\n", preservationSHA(entries["manifest.json"]), preservationSHA(p)) {
		t.Fatal("hash mismatch")
	}
	var rows []preservationRow
	for _, line := range bytes.Split(bytes.TrimSuffix(p, []byte("\n")), []byte("\n")) {
		var r preservationRow
		if json.Unmarshal(line, &r) != nil || r.Event.ClientIP != "" || r.Event.Actor != "" {
			t.Fatal("invalid masked row")
		}
		rows = append(rows, r)
	}
	if len(rows) != m.ExportedRows || len(rows) != m.Segment.Held {
		t.Fatal("count")
	}
	return m, rows
}
func TestE062R14PreservationInventoryExport(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	id := strings.Repeat("a", 32)
	other := strings.Repeat("b", 32)
	h.append(r9Batch(now.Add(-10*24*time.Hour), id))
	h.append(r9Batch(now.Add(-10*24*time.Hour), other))
	h.append(r9Batch(now, id))
	r9Rotate(t, h)
	h.append(r9Batch(now, other))
	h.append(r9Batch(now, id))
	r14Hold(t, h, now, "request", id)
	r14Hold(t, h, now, "request", id)
	before := map[string][]byte{}
	entries, _ := os.ReadDir(dir)
	for _, f := range entries {
		before[f.Name()] = r9Read(t, filepath.Join(dir, f.Name()))
	}
	v := r14Inventory(t, h, now)
	if len(v.Segments) != 2 || v.Segments[0].Held != 2 || v.Segments[0].AgeEligible != 1 || v.Segments[1].Held != 1 || v.Segments[1].Other != 1 || !v.Segments[0].Sealed || v.Segments[1].Sealed {
		t.Fatalf("%+v", v)
	}
	impact, e := h.retentionSimulation(context.Background(), 0, now)
	if e != nil || impact.HeldRows != 3 || impact.AgeEligibleUnheldRows != 1 || impact.OtherRows != 1 {
		t.Fatal(impact, e)
	}
	for i := range v.Segments {
		q := r14Request(v, i)
		b, m, e := h.preservationExport(context.Background(), q, e052User("d"), now)
		if e != nil {
			t.Fatal(e)
		}
		verified, rows := r14Verify(t, b)
		if verified.Head != m.Head || !verified.AsOf.Equal(m.AsOf) || m.Head != v.Head || m.Segment.SHA256 != preservationSHA(before[historySegmentName(i)]) {
			t.Fatal("manifest binding")
		}
		for _, r := range rows {
			if r.Event.RequestID != id {
				t.Fatal("unheld record exported")
			}
		}
		if i == 0 && (len(rows) != 2 || rows[0].Ordinal != 1 || rows[1].Ordinal != 3) {
			t.Fatal("ordinal")
		}
	}
	for name, raw := range before {
		if !bytes.Equal(raw, r9Read(t, filepath.Join(dir, name))) {
			t.Fatal("source changed", name)
		}
	}
	if got := r6Query(t, h, "request_id="+id, now); got.Matched != 2 {
		t.Fatal(got.Matched)
	}
	r6Stop(t, h)
	h = r6Open(t, dir)
	again := r14Inventory(t, h, now)
	if again.Head != v.Head || again.Segments[0] != v.Segments[0] {
		t.Fatal("restart mismatch")
	}
}
func TestE062R14StaleAndUnavailable(t *testing.T) {
	for _, tc := range []string{"no_hold", "head_changed", "active_changed", "bad_digest", "custody_missing", "archive_missing", "cancelled", "busy", "clock_rollback"} {
		t.Run(tc, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			h.append(r9Batch(now, strings.Repeat("a", 32)))
			if tc == "archive_missing" {
				r9Rotate(t, h)
			}
			if tc != "no_hold" {
				r14Hold(t, h, now, "all", "")
			}
			v := r14Inventory(t, h, now)
			q := r14Request(v, 0)
			ctx := context.Background()
			want := errRetentionConflict
			switch tc {
			case "head_changed":
				c := r11Input(r11State(t, h, now), "set_policy")
				c.Days = 8
				r11Change(t, h, c, now)
			case "active_changed":
				h.append(r9Batch(now, strings.Repeat("b", 32)))
			case "bad_digest":
				q.SHA256 = strings.Repeat("f", 64)
			case "custody_missing":
				if e := os.Rename(h.governance.path("custody"), filepath.Join(dir, "test-only-custody")); e != nil {
					t.Fatal(e)
				}
				want = errSecurityHistory
			case "archive_missing":
				if e := os.Rename(filepath.Join(dir, historySegmentName(0)), filepath.Join(dir, "test-only-segment")); e != nil {
					t.Fatal(e)
				}
				r6Faulted.Store(h, true) // custody deliberately broken
				want = errSecurityHistory
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
				want = errSecurityHistory
			case "busy":
				h.mu.Lock()
				defer h.mu.Unlock()
				want = errSecurityHistory
			case "clock_rollback":
				r6Query(t, h, "limit=1", now.Add(time.Hour))
				want = errSecurityHistory
			}
			b, _, e := h.preservationExport(ctx, q, e052User("d"), now)
			if !errors.Is(e, want) || len(b) != 0 {
				t.Fatal(e, len(b), want)
			}
		})
	}
}
func TestE062R14StrictRequest(t *testing.T) {
	q := preservationRequest{retentionGenesis, 0, strings.Repeat("a", 64), "CASE-14", "reason"}
	raw, _ := json.Marshal(q)
	if got, e := decodePreservationRequest(raw); e != nil || got != q {
		t.Fatal(got, e)
	}
	for _, s := range []string{strings.Replace(string(raw), `"segment":0,`, "", 1), strings.Replace(string(raw), `"segment":0`, `"segment":0,"segment":1`, 1), strings.Replace(string(raw), `"segment":0`, `"segment":null`, 1), strings.Replace(string(raw), `"segment":0`, `"segment":-1`, 1), strings.Replace(string(raw), `"segment":0`, `"segment":4`, 1), strings.Replace(string(raw), `"segment":0`, `"segment":0,"extra":1`, 1), string(raw) + "{}", strings.Replace(string(raw), `"reason":"reason"`, `"reason":""`, 1)} {
		if _, e := decodePreservationRequest([]byte(s)); e == nil {
			t.Fatal(s)
		}
	}
}
func TestE062R14ShippingRoutes(t *testing.T) {
	cfg := e052Config()
	s := e062RequestServer()
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	s.securityHistory = h
	s.rt.Store(&runtimeState{cfg: cfg})
	now := time.Now().UTC()
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	r14Hold(t, h, now, "all", "")
	v := r14Inventory(t, h, now)
	q := r14Request(v, 0)
	raw, _ := json.Marshal(q)
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	tok := func(user, role string) string {
		v, e := a.sessions.createOIDC(user, role, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	admin := tok(e052User("d"), roleAdmin)
	reviewer := tok(e052User("d"), roleReviewer)
	operator := tok(e052User("d"), roleOperator)
	scoped := tok(e052User("b"), roleAdmin)
	viewer := tok(e052User("d"), roleViewer)
	mux := a.handler()
	call := func(method, path, token string, body []byte, code int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://admin.invalid/api/audit/retention/"+path, bytes.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %d %s", path, w.Code, w.Body.String())
		}
		return w
	}
	for _, tc := range []struct {
		token string
		code  int
	}{{"", 401}, {a.token, 403}, {scoped, 403}, {viewer, 403}, {reviewer, 200}, {operator, 200}, {admin, 200}} {
		call("GET", "inventory", tc.token, nil, tc.code)
	}
	for _, token := range []string{a.token, scoped, reviewer, operator, viewer} {
		call("POST", "export", token, raw, 403)
	}
	call("GET", "inventory?extra=1", admin, nil, 400)
	call("POST", "export", admin, []byte("{}"), 400)
	call("POST", "export", admin, raw, 503)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if e := a.audit.configurePersistence(path, nil); e != nil {
		t.Fatal(e)
	}
	defer a.audit.persistLock.Close()
	w := call("POST", "export", admin, raw, 200)
	b := w.Body.Bytes()
	if w.Header().Get("Content-Type") != "application/zip" || w.Header().Get("X-WAF-Preservation-SHA256") != preservationSHA(b) || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Length") != strconv.Itoa(len(b)) {
		t.Fatal(w.Header())
	}
	r14Verify(t, b)
	if dir := os.Getenv("WAF_R14_SYNTHETIC_EXPORT_DIR"); dir != "" {
		if e := os.WriteFile(filepath.Join(dir, "synthetic-export.zip"), b, 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(filepath.Join(dir, "synthetic-export.sha256"), []byte(w.Header().Get("X-WAF-Preservation-SHA256")+"\n"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	// R15: capture actual recent audit route and inventory for browser receipt tests.
	readAudit := func(token string, want int) []byte {
		r := httptest.NewRequest("GET", "https://admin.invalid/api/audit?limit=200", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, r)
		if res.Code != want {
			t.Fatalf("audit status %d want %d", res.Code, want)
		}
		return res.Body.Bytes()
	}
	readAudit(scoped, 403)
	auditBody := readAudit(admin, 200)
	var recent []auditEntry
	if e := json.Unmarshal(auditBody, &recent); e != nil {
		t.Fatal(e)
	}
	matched := 0
	for _, e := range recent {
		if e.Action == "retention_preservation.export_prepared" && e.Durable && !e.Truncated && e.EventID != "" && e.User == e052User("d") && strings.Contains(e.Detail, "bundle_sha256="+preservationSHA(b)+" ") {
			matched++
		}
	}
	if matched != 1 {
		t.Fatalf("expected unique durable preparation audit, got %d", matched)
	}
	if dir := os.Getenv("WAF_R14_SYNTHETIC_EXPORT_DIR"); dir != "" {
		for name, payload := range map[string][]byte{"synthetic-audit.json": auditBody, "synthetic-inventory.json": call("GET", "inventory", admin, nil, 200).Body.Bytes()} {
			if e := os.WriteFile(filepath.Join(dir, name), payload, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	data := r9Read(t, path)
	if !bytes.Contains(data, []byte("retention_preservation.export_prepared")) || !bytes.Contains(data, []byte(preservationSHA(b))) {
		t.Fatal("durable export audit missing")
	}
	a.preservationMu.Lock()
	call("POST", "export", admin, raw, 503)
	a.preservationMu.Unlock()
	cfg.HA.Enabled = true
	s.rt.Store(&runtimeState{cfg: cfg})
	call("POST", "export", admin, raw, 403)
	call("GET", "inventory", admin, nil, 200)
}

func TestE062R14ReleaseInvalidatesExport(t *testing.T) {
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	id := strings.Repeat("a", 32)
	h.append(r9Batch(now, id))
	v := r14Hold(t, h, now, "all", "")
	inv := r14Inventory(t, h, now)
	q := r14Request(inv, 0)
	c := r11Input(v, "release_hold")
	c.HoldID = v.Holds[0].ID
	r11Change(t, h, c, now)
	if b, _, e := h.preservationExport(context.Background(), q, e052User("d"), now); len(b) != 0 || !errors.Is(e, errRetentionConflict) {
		t.Fatal(e)
	}
	inv = r14Inventory(t, h, now)
	if inv.Segments[0].Held != 0 {
		t.Fatal(inv)
	}
	if b, _, e := h.preservationExport(context.Background(), r14Request(inv, 0), e052User("d"), now); len(b) != 0 || !errors.Is(e, errRetentionConflict) {
		t.Fatal(e)
	}
}
func TestE062R14SourceByteBinding(t *testing.T) {
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	id := strings.Repeat("a", 32)
	h.append(r9Batch(now, id))
	r14Hold(t, h, now, "all", "")
	inv := r14Inventory(t, h, now)
	// Simulate stale in-memory projection without changing file. The export must decode real bytes, not that cache.
	h.mu.Lock()
	h.rows[0].event.RequestID = strings.Repeat("b", 32)
	h.mu.Unlock()
	b, _, e := h.preservationExport(context.Background(), r14Request(inv, 0), e052User("d"), now)
	if e != nil {
		t.Fatal(e)
	}
	_, rows := r14Verify(t, b)
	if len(rows) != 1 || rows[0].Event.RequestID != id {
		t.Fatal("export from stale cache")
	}
}

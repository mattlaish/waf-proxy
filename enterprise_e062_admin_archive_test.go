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

func r19Audit(t *testing.T, path string) *auditLog {
	t.Helper()
	a := newAuditLog()
	if e := a.configurePersistence(path, nil); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.persistLock.Close() })
	return a
}

// Real 4 MiB files with bounded JSONL rows and at most one malformed padding row.
func r19Fill(t *testing.T, path string) []byte {
	t.Helper()
	st, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	row := []byte(`{"time":"legacy","action":"fill","detail":"` + strings.Repeat("x", 4096) + `"}` + "\n")
	remaining := int(adminAuditRotateBytes - st.Size())
	if remaining < 0 {
		t.Fatal("fixture oversized")
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write(bytes.Repeat(row, remaining/len(row))); e != nil {
		f.Close()
		t.Fatal(e)
	}
	if rem := remaining % len(row); rem > 0 {
		if _, e = f.WriteString(strings.Repeat(" ", rem-1) + "\n"); e != nil {
			f.Close()
			t.Fatal(e)
		}
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	return r9Read(t, path)
}
func r19Query(t *testing.T, a *auditLog, query string) auditSearchResult {
	t.Helper()
	q, e := parseAuditSearch("history=retained&" + query)
	if e != nil {
		t.Fatal(e)
	}
	v, e := a.searchRetained(context.Background(), q)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func TestE062R19FullCapacityAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	legacy := []byte("{\"time\":\"old\",\"action\":\"legacy\"}\n")
	if e := os.WriteFile(path+".1", legacy, 0600); e != nil {
		t.Fatal(e)
	}
	a := r19Audit(t, path)
	if !a.add("private", "first", "detail") {
		t.Fatal("initial append")
	}
	id := a.list(1)[0].EventID
	originals := map[string][]byte{path + ".1": legacy}
	for i := 0; i < adminAuditSegments; i++ {
		p := auditSegmentPath(path, i)
		originals[p] = r19Fill(t, p)
		if i+1 < adminAuditSegments {
			if !a.add("private", fmt.Sprint("rotate", i), "detail") {
				t.Fatal("rollover", i, a.persistenceStats())
			}
			if a.activeAuditPath() != auditSegmentPath(path, i+1) {
				t.Fatal("wrong active path")
			}
		}
	}
	if a.add("private", "refused", "detail") || a.persistenceStats()["state"] != "capacity_exhausted" {
		t.Fatal(a.persistenceStats())
	}
	for p, b := range originals {
		if !bytes.Equal(r9Read(t, p), b) {
			t.Fatal("evidence overwritten", p)
		}
	}
	v := r19Query(t, a, "event_id="+id+"&mask=metadata")
	if v.Matched != 1 || v.Events[0].Actor != "" || v.Retained.Segments != 5 || v.Retained.SealedSegments != 4 || !v.Retained.CapacityExhausted || v.Retained.ActiveBytes != adminAuditRotateBytes {
		t.Fatalf("bad diagnostics %+v", v.Retained)
	}
	a.persistLock.Close()
	a = r19Audit(t, path)
	v = r19Query(t, a, "event_id="+id)
	if v.Matched != 1 || v.Retained.SealedSegments != 4 || v.Retained.Custody != "sealed_sha256_verified" {
		t.Fatal(v)
	}
	if a.add("private", "refused_after_restart", "detail") {
		t.Fatal("capacity reset")
	}
	if r19Query(t, a, "action=legacy").Matched != 1 {
		t.Fatal("legacy missing")
	}
	for p, b := range originals {
		if !bytes.Equal(r9Read(t, p), b) {
			t.Fatal("restart modified evidence", p)
		}
	}
}
func TestE062R19ArchiveRefusal(t *testing.T) {
	for _, mode := range []string{"missing_seal_data", "changed_seal_data", "unexpected_successor", "missing_active", "catalog_damage", "catalog_empty_with_successor", "unsafe_link", "legacy_missing", "legacy_changed"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			if e := os.WriteFile(path+".1", []byte("{\"time\":\"legacy\",\"action\":\"old\"}\n"), 0600); e != nil {
				t.Fatal(e)
			}
			a := r19Audit(t, path)
			r19Fill(t, path)
			if !a.add("x", "new", "y") {
				t.Fatal(a.persistenceStats())
			}
			a.persistLock.Close()
			var e error
			switch mode {
			case "missing_seal_data":
				e = os.Rename(path, path+".fixture")
			case "changed_seal_data":
				b := r9Read(t, path)
				b[10] ^= 1
				e = os.WriteFile(path, b, 0600)
			case "unexpected_successor":
				e = os.WriteFile(auditSegmentPath(path, 2), nil, 0600)
			case "missing_active":
				e = os.Rename(a.activeAuditPath(), a.activeAuditPath()+".fixture")
			case "catalog_damage":
				e = os.WriteFile(path+".lock", []byte("torn"), 0600)
			case "catalog_empty_with_successor":
				e = os.WriteFile(path+".lock", nil, 0600)
			case "unsafe_link":
				if e = os.Rename(path, path+".fixture"); e == nil {
					e = os.Symlink(path+".fixture", path)
				}
			case "legacy_missing":
				e = os.Rename(path+".1", path+".legacy-fixture")
			case "legacy_changed":
				e = os.WriteFile(path+".1", []byte("changed\n"), 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			before := map[string][]byte{}
			entries, _ := os.ReadDir(filepath.Dir(path))
			for _, v := range entries {
				p := filepath.Join(filepath.Dir(path), v.Name())
				if v.Type().IsRegular() {
					before[p] = r9Read(t, p)
				}
			}
			b := newAuditLog()
			if e = b.configurePersistence(path, nil); e == nil {
				b.persistLock.Close()
				t.Fatal("unsafe reopen", mode)
			}
			if b.add("x", "y", "z") {
				t.Fatal("unsafe durable append")
			}
			q, _ := parseAuditSearch("history=retained")
			if _, e = b.searchRetained(context.Background(), q); e == nil {
				t.Fatal("unsafe read")
			}
			for p, raw := range before {
				if !bytes.Equal(raw, r9Read(t, p)) {
					t.Fatal("changed refused evidence", p)
				}
			}
		})
	}
}
func TestE062R19LiveArchiveDamage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := r19Audit(t, path)
	r19Fill(t, path)
	if !a.add("x", "rotate", "y") {
		t.Fatal(a.persistenceStats())
	}
	b := r9Read(t, path)
	b[10] ^= 1
	if e := os.WriteFile(path, b, 0600); e != nil {
		t.Fatal(e)
	}
	q, _ := parseAuditSearch("history=retained")
	if _, e := a.searchRetained(context.Background(), q); e == nil {
		t.Fatal("tamper accepted")
	}
	if a.add("x", "after", "y") {
		t.Fatal("tamper append admitted")
	}
	if !bytes.Equal(b, r9Read(t, path)) {
		t.Fatal("evidence overwritten")
	}
}
func TestE062R19LegacyRenameGap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	old := []byte("{\"time\":\"legacy\",\"action\":\"old\"}\n")
	if e := os.WriteFile(path+".1", old, 0600); e != nil {
		t.Fatal(e)
	}
	a := r19Audit(t, path)
	if !a.add("new", "first", "x") {
		t.Fatal(a.persistenceStats())
	}
	if r19Query(t, a, "action=old").Matched != 1 || !bytes.Equal(old, r9Read(t, path+".1")) {
		t.Fatal("legacy gap not preserved")
	}
}
func TestE062R19OrphanDiagnostics(t *testing.T) {
	h, a, p, _ := r17Fixture(t)
	old := r9Read(t, h.receiptPath(receiptFile))
	anchor := r9Read(t, h.receiptPath(receiptCustodyFile))
	candidate := p
	candidate.Bundle = strings.Repeat("f", 64)
	orphan := a.addEntry(p.Preparation.User, "retention_preservation.export_prepared", candidate.preparationDetail())
	if !orphan.Durable {
		t.Fatal(orphan)
	}
	r19Fill(t, a.activeAuditPath())
	if !a.add("x", "rotate", "y") {
		t.Fatal(a.persistenceStats())
	}
	v, e := h.auditOrphanView(context.Background(), a)
	if e != nil || v.RegistryReferences != 1 || v.ExactReferences != 1 || v.UnindexedRows != 1 || len(v.UnindexedEventIDs) != 1 || v.UnindexedEventIDs[0] != orphan.EventID || v.Reconciliation != "diagnostic_only" || v.ExternalReceipt != "not_verified" {
		t.Fatal(v, e)
	}
	if !bytes.Equal(old, r9Read(t, h.receiptPath(receiptFile))) || !bytes.Equal(anchor, r9Read(t, h.receiptPath(receiptCustodyFile))) {
		t.Fatal("diagnostic changed registry")
	}
	raw, _ := json.Marshal(p.Preparation)
	f, e := os.OpenFile(a.activeAuditPath(), os.O_WRONLY|os.O_APPEND, 0600)
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.Write(append(raw, '\n'))
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	v, e = h.auditOrphanView(context.Background(), a)
	if e != nil || v.ConflictingReferences != 1 || v.ExactReferences != 0 {
		t.Fatal(v, e)
	}
}
func TestE062R19OrphanRouteAndEmpty(t *testing.T) {
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	a := r19Audit(t, filepath.Join(t.TempDir(), "audit.jsonl"))
	cfg := e052Config()
	srv := e062RequestServer()
	srv.securityHistory = h
	srv.rt.Store(&runtimeState{cfg: cfg})
	adm := &adminServer{srv: srv, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: a, log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	tok := func(u, role string) string {
		v, e := adm.sessions.createOIDC(u, role, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	admin := tok(e052User("d"), roleAdmin)
	review := tok(e052User("d"), roleReviewer)
	scoped := tok(e052User("b"), roleAdmin)
	mux := adm.handler()
	call := func(token, q string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", "https://admin.invalid/api/audit/retention/receipt?"+q, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%d want %d %s", w.Code, want, w.Body.String())
		}
		return w
	}
	for _, v := range []string{review, scoped, adm.token} {
		call(v, "orphans=1", 403)
	}
	call("", "orphans=1", 401)
	call(admin, "orphans=1&capacity=1", 400)
	w := call(admin, "orphans=1", 200)
	var v auditOrphanDiagnostics
	if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.RegistryReferences != 0 || v.Reconciliation != "diagnostic_only" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Body.String())
	}
	if _, e := os.Stat(h.receiptPath(receiptFile)); !os.IsNotExist(e) {
		t.Fatal("diagnostic initialized registry")
	}
	a.persistMu.Lock()
	call(admin, "orphans=1", 503)
	a.persistMu.Unlock()
}
func TestE062R19ArchivedShippingRoute(t *testing.T) {
	h, a, p, _ := r17Fixture(t)
	r19Fill(t, a.activeAuditPath())
	if !a.add("other", "rotate", "y") {
		t.Fatal(a.persistenceStats())
	}
	cfg := e052Config()
	srv := e062RequestServer()
	srv.securityHistory = h
	srv.rt.Store(&runtimeState{cfg: cfg})
	adm := &adminServer{srv: srv, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: a, log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	mux := adm.handler()
	for _, tc := range []struct {
		user, role string
		code       int
	}{{e052User("d"), roleReviewer, 200}, {e052User("b"), roleReviewer, 403}, {e052User("d"), roleViewer, 403}} {
		tok, e := adm.sessions.createOIDC(tc.user, tc.role, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequest("GET", "https://admin.invalid/api/audit/search?history=retained&mask=metadata&event_id="+p.Preparation.EventID, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatal(w.Code, w.Body.String())
		}
		if tc.code == 200 {
			var v auditSearchResult
			if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Matched != 1 || len(v.Events) != 1 || v.Events[0].Actor != "" || v.Retained.SealedSegments != 1 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(w.Body.String())
			}
		}
	}
}
func TestE062R19MissingReferenceDiagnostic(t *testing.T) {
	h, _, _, _ := r17Fixture(t)
	empty := r19Audit(t, filepath.Join(t.TempDir(), "other-audit.jsonl"))
	v, e := h.auditOrphanView(context.Background(), empty)
	if e != nil || v.RegistryReferences != 1 || v.MissingReferences != 1 || v.ExactReferences != 0 || v.UnindexedRows != 0 {
		t.Fatal(v, e)
	}
}

func TestE062R19PendingRegistryDiagnosticsRefused(t *testing.T) {
	h, a, p, _ := r17Fixture(t)
	r17Pending(t, h, a, p, "local")
	old := r9Read(t, h.receiptPath(receiptFile))
	stage := r9Read(t, h.receiptPath(receiptStageFile))
	anchor := r9Read(t, h.receiptPath(receiptCustodyFile))
	if _, e := h.auditOrphanView(context.Background(), a); e == nil {
		t.Fatal("pending accepted")
	}
	for n, b := range map[string][]byte{receiptFile: old, receiptStageFile: stage, receiptCustodyFile: anchor} {
		if !bytes.Equal(b, r9Read(t, h.receiptPath(n))) {
			t.Fatal("pending mutated", n)
		}
	}
}

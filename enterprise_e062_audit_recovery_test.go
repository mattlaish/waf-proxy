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

func r20PendingAudit(t *testing.T, a *auditLog) (auditCatalog, []byte) {
	t.Helper()
	old := a.activeAuditPath()
	raw := r9Read(t, old)
	p := a.auditCatalog
	p.Pending = preservationSHA(raw)
	if e := writeAuditCatalog(a.persistLock, a.persistPath, auditCatalogRaw(a.auditCatalog), p); e != nil {
		t.Fatal(e)
	}
	return p, raw
}
func TestE062R20AuditRotationRecovery(t *testing.T) {
	for _, phase := range []string{"intent_only", "empty_successor", "already_committed"} {
		t.Run(phase, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			a := r19Audit(t, path)
			if !a.add("fixture", "before", "first") {
				t.Fatal(a.persistenceStats())
			}
			// Existing sealed segment also participates in subsequent recovery.
			if e := a.rotateAudit(); e != nil {
				t.Fatal(e)
			}
			if !a.add("fixture", "second", "second") {
				t.Fatal(a.persistenceStats())
			}
			old := a.activeAuditPath()
			first := r9Read(t, path)
			pending, raw := r20PendingAudit(t, a)
			next := auditSegmentPath(path, 2)
			if phase != "intent_only" {
				if e := createAuditSegment(next); e != nil {
					t.Fatal(e)
				}
			}
			if phase == "already_committed" {
				if _, e := finishAuditRotation(context.Background(), path, a.persistLock, pending); e != nil {
					t.Fatal(e)
				}
			}
			a.persistLock.Close()
			a = r19Audit(t, path)
			if a.auditRecoveredOnOpen != (phase != "already_committed") || a.activeAuditPath() != next || a.auditCatalog.Pending != "" || len(a.auditCatalog.Seals) != 2 {
				t.Fatal(a.persistenceStats())
			}
			if len(r9Read(t, next)) != 0 || !bytes.Equal(first, r9Read(t, path)) || !bytes.Equal(raw, r9Read(t, old)) {
				t.Fatal("evidence changed")
			}
			if r19Query(t, a, "action=second").Matched != 1 {
				t.Fatal("history missing")
			}
			if !a.add("fixture", "after", "new") {
				t.Fatal(a.persistenceStats())
			}
			if !bytes.Equal(raw, r9Read(t, old)) {
				t.Fatal("old segment overwritten")
			}
			marker := r9Read(t, path+".lock")
			a.persistLock.Close()
			a = r19Audit(t, path)
			if a.auditRecoveredOnOpen || !bytes.Equal(marker, r9Read(t, path+".lock")) || r19Query(t, a, "action=after").Matched != 1 {
				t.Fatal("non-idempotent recovery")
			}
		})
	}
}
func TestE062R20AuditRotationRefusal(t *testing.T) {
	for _, mode := range []string{"nonempty_next", "missing_predecessor", "changed_predecessor", "extra_segment", "unsafe_next", "partial_catalog", "wrong_digest", "missing_sealed", "unbound_r19_successor"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			a := r19Audit(t, path)
			if !a.add("fixture", "before", "first") {
				t.Fatal(a.persistenceStats())
			}
			if e := a.rotateAudit(); e != nil {
				t.Fatal(e)
			}
			if !a.add("fixture", "second", "second") {
				t.Fatal(a.persistenceStats())
			}
			old := a.activeAuditPath()
			next := auditSegmentPath(path, 2)
			p, _ := r20PendingAudit(t, a)
			switch mode {
			case "nonempty_next":
				if e := os.WriteFile(next, []byte("unexpected\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "missing_predecessor":
				if e := os.Remove(old); e != nil {
					t.Fatal(e)
				}
			case "changed_predecessor":
				if e := os.WriteFile(old, []byte("changed\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "extra_segment":
				if e := createAuditSegment(auditSegmentPath(path, 3)); e != nil {
					t.Fatal(e)
				}
			case "unsafe_next":
				if e := os.Symlink(old, next); e != nil {
					t.Fatal(e)
				}
			case "partial_catalog":
				if e := os.WriteFile(path+".lock", []byte("{broken"), 0600); e != nil {
					t.Fatal(e)
				}
			case "wrong_digest":
				p.Pending = strings.Repeat("f", 64)
				if e := os.WriteFile(path+".lock", auditCatalogRaw(p), 0600); e != nil {
					t.Fatal(e)
				}
			case "missing_sealed":
				if e := os.Remove(path); e != nil {
					t.Fatal(e)
				}
			case "unbound_r19_successor":
				if e := os.WriteFile(path+".lock", auditCatalogRaw(a.auditCatalog), 0600); e != nil {
					t.Fatal(e)
				}
				if e := createAuditSegment(next); e != nil {
					t.Fatal(e)
				}
			}
			a.persistLock.Close()
			before := map[string][]byte{}
			entries, _ := os.ReadDir(filepath.Dir(path))
			for _, f := range entries {
				if f.Type().IsRegular() {
					n := filepath.Join(filepath.Dir(path), f.Name())
					before[n] = r9Read(t, n)
				}
			}
			b := newAuditLog()
			if e := b.configurePersistence(path, nil); e == nil {
				b.persistLock.Close()
				t.Fatal("unsafe recovery")
			}
			if b.add("fixture", "after", "x") {
				t.Fatal("unsafe append")
			}
			for n, raw := range before {
				if !bytes.Equal(raw, r9Read(t, n)) {
					t.Fatal("refusal modified", n)
				}
			}
			after, _ := os.ReadDir(filepath.Dir(path))
			if len(after) != len(entries) {
				t.Fatal("refusal created evidence")
			}
		})
	}
}
func r20Orphan(t *testing.T) (*securityHistory, *auditLog, preservationReceipt, auditEntry, auditReconcileRequest, string) {
	t.Helper()
	h, a, p, dir := r17Fixture(t)
	row := a.addEntry(p.Preparation.User, "retention_preservation.local_receipt_reported", p.localDetail())
	if !row.Durable {
		t.Fatal(row)
	}
	q := auditReconcileRequest{Bundle: p.Bundle, EventID: row.EventID, AuditSHA: receiptAuditSHA(row), ExpectedRegistry: h.receiptDigest, Ticket: "CASE-R20", Reason: "Reconcile retained original local report"}
	return h, a, p, row, q, dir
}
func TestE062R20ReconcileOriginal(t *testing.T) {
	h, a, p, row, q, dir := r20Orphan(t)
	ctx := context.Background()
	actor := row.User
	allow := func() bool { return true }
	if e := a.rotateAudit(); e != nil {
		t.Fatal(e)
	}
	sealed := r9Read(t, a.persistPath)
	before := r9Read(t, h.receiptPath(receiptFile))
	v, e := h.reconcileAuditReport(ctx, a, q, actor, false, allow)
	if e != nil || v.State != "candidate" || v.AuditSHA != q.AuditSHA || v.ExpectedRegistry != q.ExpectedRegistry || !bytes.Equal(before, r9Read(t, h.receiptPath(receiptFile))) {
		t.Fatal(v, e)
	}
	v, e = h.reconcileAuditReport(ctx, a, q, actor, true, allow)
	if e != nil || v.State != "linked" || v.External != "not_verified" {
		t.Fatal(v, e)
	}
	got, ok, e := h.findReceipt(p.Bundle)
	if e != nil || !ok || got.Local == nil || *got.Local != row || got.Preparation != p.Preparation {
		t.Fatal(got, e)
	}
	after := r9Read(t, h.receiptPath(receiptFile))
	n := a.persisted
	v, e = h.reconcileAuditReport(ctx, a, q, actor, true, allow)
	if e != nil || v.State != "already_linked" || a.persisted != n || !bytes.Equal(after, r9Read(t, h.receiptPath(receiptFile))) {
		t.Fatal(v, e)
	}
	if !bytes.Equal(sealed, r9Read(t, a.persistPath)) || r19Query(t, a, "event_id="+row.EventID).Matched != 1 || r19Query(t, a, "action=retention_preservation.reconciliation_prepared").Matched != 1 {
		t.Fatal("source or proof mismatch")
	}
	r6Stop(t, h)
	h = r6Open(t, dir)
	got, ok, e = h.findReceipt(p.Bundle)
	if e != nil || !ok || got.Local == nil || *got.Local != row {
		t.Fatal(got, e)
	}
}
func TestE062R20ReconcileRefuses(t *testing.T) {
	for _, mode := range []string{"wrong_digest", "stale_registry", "wrong_actor", "authorization", "duplicate_id", "competing_report", "missing_preparation", "prep_only", "invalid_row", "noncanonical_modern", "audit_unavailable", "pending_registry", "wrong_bundle"} {
		t.Run(mode, func(t *testing.T) {
			h, a, p, row, q, _ := r20Orphan(t)
			actor := row.User
			allow := func() bool { return true }
			switch mode {
			case "wrong_digest":
				q.AuditSHA = strings.Repeat("f", 64)
			case "stale_registry":
				q.ExpectedRegistry = strings.Repeat("f", 64)
			case "wrong_actor":
				actor = e052User("b")
			case "authorization":
				allow = func() bool { return false }
			case "duplicate_id":
				other := row
				other.Action = "unrelated"
				raw, _ := json.Marshal(other)
				f, e := os.OpenFile(a.activeAuditPath(), os.O_APPEND|os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				_, e = f.Write(append(raw, '\n'))
				f.Close()
				if e != nil {
					t.Fatal(e)
				}
			case "competing_report":
				a.addEntry(actor, row.Action, row.Detail)
			case "missing_preparation":
				raw, _ := json.Marshal(row)
				if e := os.WriteFile(a.activeAuditPath(), append(raw, '\n'), 0600); e != nil {
					t.Fatal(e)
				}
			case "prep_only":
				q.EventID = p.Preparation.EventID
				q.AuditSHA = p.PreparationSHA
			case "invalid_row":
				f, e := os.OpenFile(a.activeAuditPath(), os.O_APPEND|os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				_, e = f.WriteString("broken\n")
				f.Close()
				if e != nil {
					t.Fatal(e)
				}
			case "noncanonical_modern":
				other := row
				other.EventID = strings.Repeat("e", 32)
				other.Action = "unrelated"
				raw, _ := json.Marshal(other)
				raw = append([]byte(`{"event_id":"`+row.EventID+`",`), raw[1:]...)
				f, e := os.OpenFile(a.activeAuditPath(), os.O_APPEND|os.O_WRONLY, 0600)
				if e != nil {
					t.Fatal(e)
				}
				_, e = f.Write(append(raw, '\n'))
				f.Close()
				if e != nil {
					t.Fatal(e)
				}
			case "audit_unavailable":
				a.lastPersistError = "fixture"
			case "pending_registry":
				if e := h.writeReceiptCustody(retentionCustody{Head: h.receiptDigest, Pending: strings.Repeat("f", 64)}); e != nil {
					t.Fatal(e)
				}
			case "wrong_bundle":
				q.Bundle = strings.Repeat("f", 64)
			}
			before := r9Read(t, h.receiptPath(receiptFile))
			n := a.persisted
			if _, e := h.reconcileAuditReport(context.Background(), a, q, actor, true, allow); e == nil {
				t.Fatal("unsafe adoption", mode)
			}
			if !bytes.Equal(before, r9Read(t, h.receiptPath(receiptFile))) || n != a.persisted {
				t.Fatal("refusal wrote evidence")
			}
		})
	}
}
func TestE062R20ReconciliationRoute(t *testing.T) {
	h, a, _, row, q, _ := r20Orphan(t)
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
	admin := tok(row.User, roleAdmin)
	review := tok(row.User, roleReviewer)
	scoped := tok(e052User("b"), roleAdmin)
	mux := adm.handler()
	call := func(method, query, token string, body []byte, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://admin.invalid/api/audit/retention/receipt?"+query, bytes.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %d want %d %s", method, w.Code, want, w.Body.String())
		}
		return w
	}
	query := "reconcile=1&bundle_sha256=" + q.Bundle + "&event_id=" + q.EventID
	body, _ := json.Marshal(q)
	for _, token := range []string{review, scoped, adm.token} {
		call("GET", query, token, nil, 403)
		call("POST", "reconcile=1", token, body, 403)
	}
	call("GET", query, "", nil, 401)
	call("GET", query+"&event_id="+q.EventID, admin, nil, 400)
	call("POST", "reconcile=1", admin, []byte(`{"bundle_sha256":null}`), 400)
	var v auditReconcileCandidate
	w := call("GET", query, admin, nil, 200)
	if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.State != "candidate" || v.AuditSHA != q.AuditSHA || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Body.String())
	}
	cfg.HA.Enabled = true
	srv.rt.Store(&runtimeState{cfg: cfg})
	call("POST", "reconcile=1", admin, body, 403)
	cfg.HA.Enabled = false
	srv.rt.Store(&runtimeState{cfg: cfg})
	w = call("POST", "reconcile=1", admin, body, 200)
	if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.State != "linked" {
		t.Fatal(w.Body.String())
	}
	w = call("POST", "reconcile=1", admin, body, 200)
	if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.State != "already_linked" {
		t.Fatal(w.Body.String())
	}
}

func TestE062R20ReconcileAuthorizationLostAfterAudit(t *testing.T) {
	h, a, p, row, q, _ := r20Orphan(t)
	before := r9Read(t, h.receiptPath(receiptFile))
	calls := 0
	allow := func() bool { calls++; return calls < 3 }
	if _, e := h.reconcileAuditReport(context.Background(), a, q, row.User, true, allow); e == nil {
		t.Fatal("revoked authorization accepted")
	}
	if !bytes.Equal(before, r9Read(t, h.receiptPath(receiptFile))) || r19Query(t, a, "action=retention_preservation.reconciliation_prepared").Matched != 1 {
		t.Fatal("failed transaction did not preserve evidence")
	}
	got, ok, e := h.findReceipt(p.Bundle)
	if e != nil || !ok || got.Local != nil {
		t.Fatal(got, e)
	}
	v, e := h.reconcileAuditReport(context.Background(), a, q, row.User, true, func() bool { return true })
	if e != nil || v.State != "linked" {
		t.Fatal(v, e)
	}
	if r19Query(t, a, "event_id="+row.EventID).Matched != 1 {
		t.Fatal("original audit replayed")
	}
}

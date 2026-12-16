package main

import (
	"bytes"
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

// A real first preparation and bounded canonical synthetic fill. Subsequent
// rollover uses the production audit and transaction code, not a fake limit.
func r18FullGroup(t *testing.T) (*securityHistory, *auditLog, preservationReceipt, string, []byte) {
	t.Helper()
	h, a, p, dir := r17Fixture(t)
	h.mu.Lock()
	defer h.mu.Unlock()
	s, old, e := h.loadReceipts(time.Now().UTC(), false)
	if e != nil {
		t.Fatal(e)
	}
	for i := 1; i < receiptGroupLimit; i++ {
		x := p
		x.Bundle = fmt.Sprintf("%064x", i)
		x.Preparation.EventID = fmt.Sprintf("%032x", i)
		x.Preparation.Detail = x.preparationDetail()
		x.PreparationSHA = receiptAuditSHA(x.Preparation)
		s.Records = append(s.Records, x)
	}
	if e = h.saveReceipts(s, old); e != nil {
		t.Fatal(e)
	}
	return h, a, p, dir, r9Read(t, filepath.Join(dir, receiptFile))
}
func r18Manifest(p preservationReceipt) preservationManifest {
	return preservationManifest{Head: p.Head, Segment: preservationSegment{Index: p.Segment, SHA256: p.Source}, PayloadSHA256: p.Payload, ExportedRows: p.Rows, Ticket: p.Ticket, Actor: p.Preparation.User}
}
func r18Append(t *testing.T, h *securityHistory, a *auditLog, p preservationReceipt) string {
	t.Helper()
	d := strings.Repeat("f", 64)
	if e := h.prepareReceipt(r18Manifest(p), d, a, func() bool { return true }); e != nil {
		t.Fatal(e)
	}
	return d
}
func r18Stage(t *testing.T, h *securityHistory, a *auditLog, p preservationReceipt) (receiptSnapshot, []byte) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	old, _, e := h.loadReceipts(time.Now().UTC(), false)
	if e != nil {
		t.Fatal(e)
	}
	next := old
	next.Records = append(append([]preservationReceipt(nil), old.Records...), p)
	q := &next.Records[len(next.Records)-1]
	q.Bundle = strings.Repeat("f", 64)
	q.Preparation = a.addEntry(p.Preparation.User, "retention_preservation.export_prepared", q.preparationDetail())
	q.PreparationSHA = receiptAuditSHA(q.Preparation)
	if !receiptArchivePlan(old, &next) {
		t.Fatal("archive plan")
	}
	raw := receiptRaw(next)
	if e = retentionCreate(h.receiptPath(receiptStageFile), raw); e != nil {
		t.Fatal(e)
	}
	next, _, _, e = readReceipts(h.receiptPath(receiptStageFile))
	if e != nil {
		t.Fatal(e)
	}
	if e = h.writeReceiptCustody(retentionCustody{Head: old.Digest, Pending: next.Digest}); e != nil {
		t.Fatal(e)
	}
	return next, raw
}
func TestE062R18RolloverAndHistoricalReport(t *testing.T) {
	h, a, p, dir, old := r18FullGroup(t)
	before, e := h.receiptCapacityView()
	if e != nil || before.Records != 512 || before.ArchivedGroups != 0 || before.ActiveRecords != 512 {
		t.Fatal(before, e)
	}
	d := r18Append(t, h, a, p)
	archive := filepath.Join(dir, receiptArchiveName(0))
	if !bytes.Equal(old, r9Read(t, archive)) {
		t.Fatal("legacy exact bytes not preserved")
	}
	cap, e := h.receiptCapacityView()
	if e != nil || cap.Records != 513 || cap.ArchivedGroups != 1 || cap.ActiveRecords != 1 || cap.ArchiveBytes != int64(len(old)) || cap.MaxRecords != 2048 {
		t.Fatal(cap, e)
	}
	got, e := h.reportReceipt(receiptRequest{p.Bundle, p.Preparation.EventID}, p.Preparation.User, a, func() bool { return true })
	if e != nil || got.Local == nil {
		t.Fatal(got, e)
	}
	n := a.persisted
	again, e := h.reportReceipt(receiptRequest{p.Bundle, p.Preparation.EventID}, p.Preparation.User, a, func() bool { return true })
	if e != nil || again.Local == nil || *again.Local != *got.Local || a.persisted != n {
		t.Fatal("report replay", e)
	}
	if !bytes.Equal(old, r9Read(t, archive)) {
		t.Fatal("archive overwritten")
	}
	r9Rotate(t, h)
	r6Stop(t, h)
	h = r6Open(t, dir)
	if got, ok, e := h.findReceipt(p.Bundle); e != nil || !ok || got.Local == nil {
		t.Fatal(got, ok, e)
	}
	if _, ok, e := h.findReceipt(d); e != nil || !ok {
		t.Fatal(ok, e)
	}
	if !bytes.Equal(old, r9Read(t, archive)) {
		t.Fatal("archive changed after restart")
	}
}
func TestE062R18RecoverRollover(t *testing.T) {
	for _, phase := range []string{"staged", "sealed", "published"} {
		t.Run(phase, func(t *testing.T) {
			h, a, p, dir, old := r18FullGroup(t)
			next, raw := r18Stage(t, h, a, p)
			n := a.persisted
			r6Stop(t, h)
			archive := filepath.Join(dir, receiptArchiveName(0))
			if phase != "staged" {
				if e := retentionCreate(archive, old); e != nil {
					t.Fatal(e)
				}
			}
			if phase == "published" {
				if e := os.Rename(filepath.Join(dir, receiptStageFile), filepath.Join(dir, receiptFile)); e != nil {
					t.Fatal(e)
				}
			}
			h = r6Open(t, dir)
			if !bytes.Equal(old, r9Read(t, archive)) || !bytes.Equal(raw, r9Read(t, filepath.Join(dir, receiptFile))) || h.receiptCustody.Head != next.Digest || h.receiptCustody.Pending != "" || !receiptAbsent(filepath.Join(dir, receiptStageFile)) || n != a.persisted {
				t.Fatal("invalid recovered state")
			}
			anchor := r9Read(t, filepath.Join(dir, receiptCustodyFile))
			r6Stop(t, h)
			h = r6Open(t, dir)
			if _, ok, e := h.findReceipt(next.Records[512].Bundle); e != nil || !ok || !bytes.Equal(anchor, r9Read(t, filepath.Join(dir, receiptCustodyFile))) || !bytes.Equal(old, r9Read(t, archive)) || n != a.persisted {
				t.Fatal("non-idempotent", e)
			}
		})
	}
}
func TestE062R18ArchiveFaults(t *testing.T) {
	for _, mode := range []string{"missing_committed", "corrupt_committed", "symlink_committed", "permission_committed", "unexpected", "bad_pending_seal", "published_missing_seal", "live_corrupt", "missing_old_archive_during_next_transition"} {
		t.Run(mode, func(t *testing.T) {
			h, a, p, dir, old := r18FullGroup(t)
			archive := filepath.Join(dir, receiptArchiveName(0))
			pending := mode == "bad_pending_seal" || mode == "published_missing_seal"
			if pending {
				r18Stage(t, h, a, p)
			} else {
				r18Append(t, h, a, p)
			}
			if mode == "missing_old_archive_during_next_transition" {
				// Fill second group to its boundary, then stage third-group admission.
				h.mu.Lock()
				s, raw, e := h.loadReceipts(time.Now().UTC(), false)
				if e != nil {
					t.Fatal(e)
				}
				for i := 513; i < 1024; i++ {
					x := p
					x.Bundle = fmt.Sprintf("%064x", i)
					x.Preparation.EventID = fmt.Sprintf("%032x", i)
					x.Preparation.Detail = x.preparationDetail()
					x.PreparationSHA = receiptAuditSHA(x.Preparation)
					s.Records = append(s.Records, x)
				}
				e = h.saveReceipts(s, raw)
				h.mu.Unlock()
				if e != nil {
					t.Fatal(e)
				}
				h.mu.Lock()
				s, _, e = h.loadReceipts(time.Now().UTC(), false)
				if e != nil {
					t.Fatal(e)
				}
				prior := s
				s.Records = append(append([]preservationReceipt(nil), s.Records...), p)
				q := &s.Records[len(s.Records)-1]
				q.Bundle = strings.Repeat("e", 64)
				q.Preparation = a.addEntry(p.Preparation.User, "retention_preservation.export_prepared", q.preparationDetail())
				q.PreparationSHA = receiptAuditSHA(q.Preparation)
				if !receiptArchivePlan(prior, &s) {
					t.Fatal("plan")
				}
				raw = receiptRaw(s)
				if e = retentionCreate(h.receiptPath(receiptStageFile), raw); e != nil {
					t.Fatal(e)
				}
				s, _, _, e = readReceipts(h.receiptPath(receiptStageFile))
				if e != nil {
					t.Fatal(e)
				}
				e = h.writeReceiptCustody(retentionCustody{Head: prior.Digest, Pending: s.Digest})
				h.mu.Unlock()
				if e != nil {
					t.Fatal(e)
				}
			}
			if mode != "live_corrupt" {
				r6Stop(t, h)
			}
			var e error
			switch mode {
			case "missing_committed", "missing_old_archive_during_next_transition":
				e = os.Rename(archive, archive+".fixture") // move outside namespace below
				if e == nil {
					e = os.Rename(archive+".fixture", filepath.Join(dir, "removed-archive.fixture"))
				}
			case "corrupt_committed", "live_corrupt":
				e = os.WriteFile(archive, []byte("bad"), 0600)
			case "symlink_committed":
				e = os.Rename(archive, filepath.Join(dir, "original-archive.fixture"))
				if e == nil {
					e = os.Symlink("original-archive.fixture", archive)
				}
			case "permission_committed":
				e = os.Chmod(archive, 0644)
			case "unexpected":
				e = os.WriteFile(filepath.Join(dir, receiptArchiveName(2)), old, 0600)
			case "bad_pending_seal":
				e = os.WriteFile(archive, []byte("wrong"), 0600)
			case "published_missing_seal":
				e = os.Rename(filepath.Join(dir, receiptStageFile), filepath.Join(dir, receiptFile))
			}
			if e != nil {
				t.Fatal(e)
			}
			paths := []string{receiptFile, receiptStageFile, receiptCustodyFile, receiptArchiveName(0), receiptArchiveName(1), receiptArchiveName(2)}
			before := map[string][]byte{}
			for _, name := range paths {
				if b, e := os.ReadFile(filepath.Join(dir, name)); e == nil {
					before[name] = b
				}
			}
			if mode != "live_corrupt" {
				h = r6Open(t, dir)
			}
			if _, _, e = h.findReceipt(p.Bundle); e == nil {
				t.Fatal("accepted invalid archive")
			}
			if _, e = h.receiptCapacityView(); e == nil {
				t.Fatal("capacity claimed healthy")
			}
			for _, name := range paths {
				b, e := os.ReadFile(filepath.Join(dir, name))
				prior, ok := before[name]
				if ok && (e != nil || !bytes.Equal(prior, b)) || !ok && e == nil {
					t.Fatal("refused evidence mutated", name)
				}
			}
			if r6Query(t, h, "limit=1", time.Now().UTC()).Matched != 1 {
				t.Fatal("healthy history unavailable")
			}
		})
	}
}

func TestE062R18ShippingArchiveAndCapacity(t *testing.T) {
	h, a, p, dir, old := r18FullGroup(t)
	cfg := e052Config()
	s := e062RequestServer()
	s.securityHistory = h
	s.rt.Store(&runtimeState{cfg: cfg})
	admin := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: a, log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	tok := func(u, r string) string {
		v, e := admin.sessions.createOIDC(u, r, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	auth := tok(e052User("d"), roleAdmin)
	reviewer := tok(e052User("d"), roleReviewer)
	scoped := tok(e052User("b"), roleAdmin)
	mux := admin.handler()
	call := func(method, path, token string, body []byte, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://admin.invalid/api/audit/retention/"+path, bytes.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w
	}
	for _, token := range []string{reviewer, scoped, admin.token} {
		call("GET", "receipt?capacity=1", token, nil, 403)
	}
	call("GET", "receipt?capacity=1", "", nil, 401)
	call("GET", "receipt?capacity=1&capacity=1", auth, nil, 400)
	var before receiptCapacity
	if e := json.Unmarshal(call("GET", "receipt?capacity=1", auth, nil, 200).Body.Bytes(), &before); e != nil || before.Records != 512 || before.ArchivedGroups != 0 {
		t.Fatal(before, e)
	}
	q, _ := json.Marshal(r14Request(r14Inventory(t, h, time.Now().UTC()), 0))
	w := call("POST", "export", auth, q, 200)
	digest := preservationSHA(w.Body.Bytes())
	if digest == p.Bundle {
		t.Fatal("fixture same bundle")
	}
	if !bytes.Equal(old, r9Read(t, filepath.Join(dir, receiptArchiveName(0)))) {
		t.Fatal("seal bytes changed")
	}
	capraw := call("GET", "receipt?capacity=1", auth, nil, 200).Body.Bytes()
	var cap receiptCapacity
	if e := json.Unmarshal(capraw, &cap); e != nil || cap.Records != 513 || cap.ArchivedGroups != 1 || cap.ActiveRecords != 1 || cap.Custody != "committed" {
		t.Fatal(cap, e)
	}
	call("GET", "receipt?bundle_sha256="+digest, auth, nil, 200)
	archivedPath := "receipt?bundle_sha256=" + p.Bundle
	call("GET", archivedPath, auth, nil, 200)
	body, _ := json.Marshal(receiptRequest{p.Bundle, p.Preparation.EventID})
	r := call("POST", "receipt", auth, body, 200)
	var reported preservationReceipt
	if e := json.Unmarshal(r.Body.Bytes(), &reported); e != nil || reported.Local == nil || reported.External != "not_verified" {
		t.Fatal(reported, e)
	}
	if !bytes.Equal(old, r9Read(t, filepath.Join(dir, receiptArchiveName(0)))) {
		t.Fatal("archive report rewrote archive")
	}
	if d := os.Getenv("WAF_R14_SYNTHETIC_EXPORT_DIR"); d != "" {
		for name, b := range map[string][]byte{"r18-capacity.json": capraw, "r18-rollover-export.zip": w.Body.Bytes(), "r18-archived-report.json": r.Body.Bytes(), "r18-archive-0000.json": old} {
			if e := os.WriteFile(filepath.Join(d, name), b, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	r6Stop(t, h)
	h = r6Open(t, dir)
	s.securityHistory = h
	if !bytes.Equal(r.Body.Bytes(), call("GET", archivedPath, auth, nil, 200).Body.Bytes()) {
		t.Fatal("archived report lost")
	}
}
func TestE062R18UninitializedAndUnexpectedArchive(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	r14Hold(t, h, now, "all", "")
	v, e := h.receiptCapacityView()
	if e != nil || v.Custody != "uninitialized" || v.Records != 0 || v.IndexBytes != 0 || !receiptAbsent(filepath.Join(dir, receiptFile)) {
		t.Fatal(v, e)
	}
	if e = os.WriteFile(filepath.Join(dir, receiptArchiveName(0)), receiptRaw(emptyReceipts()), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = h.receiptCapacityView(); e == nil || !receiptAbsent(filepath.Join(dir, receiptFile)) {
		t.Fatal("unexpected seal was adopted", e)
	}
}

package main

import (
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
	"strings"
	"testing"
	"time"
)

func TestE062R16ShippingRegistry(t *testing.T) {
	cfg := e052Config()
	s := e062RequestServer()
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	s.securityHistory = h
	s.rt.Store(&runtimeState{cfg: cfg})
	now := time.Now().UTC()
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	r14Hold(t, h, now, "all", "")
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	if e := a.audit.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), nil); e != nil {
		t.Fatal(e)
	}
	defer a.audit.persistLock.Close()
	tok := func(u, r string) string {
		v, e := a.sessions.createOIDC(u, r, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	admin := tok(e052User("d"), roleAdmin)
	reviewer := tok(e052User("d"), roleReviewer)
	scoped := tok(e052User("b"), roleAdmin)
	mux := a.handler()
	call := func(method, path, token string, body []byte, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://admin.invalid/api/audit/retention/"+path, bytes.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d wanted %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w
	}
	missing := "receipt?bundle_sha256=" + strings.Repeat("f", 64)
	call("GET", missing, admin, nil, 404)
	if _, e := os.Stat(filepath.Join(dir, receiptFile)); !os.IsNotExist(e) {
		t.Fatal("GET initialized registry")
	}
	q, _ := json.Marshal(r14Request(r14Inventory(t, h, now), 0))
	w := call("POST", "export", admin, q, 200)
	sha := preservationSHA(w.Body.Bytes())
	path := "receipt?bundle_sha256=" + sha
	var p preservationReceipt
	if json.Unmarshal(call("GET", path, admin, nil, 200).Body.Bytes(), &p) != nil || !p.valid() || p.Local != nil {
		t.Fatal(p)
	}
	if p.Bundle != sha || p.Preparation.Detail != p.preparationDetail() {
		t.Fatal("bad binding")
	}
	before := r9Read(t, filepath.Join(dir, historySegmentName(0)))
	if d := os.Getenv("WAF_R14_SYNTHETIC_EXPORT_DIR"); d != "" { // browser fixture from this exact route, not a hand-built receipt
		for n, b := range map[string][]byte{"r16-export.zip": w.Body.Bytes(), "r16-receipt.json": call("GET", path, admin, nil, 200).Body.Bytes()} {
			if e := os.WriteFile(filepath.Join(d, n), b, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	body, _ := json.Marshal(receiptRequest{sha, p.Preparation.EventID})
	wrong, _ := json.Marshal(receiptRequest{sha, strings.Repeat("f", 32)})
	for _, token := range []string{reviewer, scoped, a.token} {
		call("GET", path, token, nil, 403)
		call("POST", "receipt", token, body, 403)
	}
	call("GET", path, "", nil, 401)
	call("GET", path+"&bundle_sha256="+sha, admin, nil, 400)
	call("POST", "receipt", admin, wrong, 409)
	call("POST", "receipt", admin, []byte(`{"bundle_sha256":null}`), 400)
	// More than the recent ring capacity; historical lookup must not read it.
	for i := 0; i < 501; i++ {
		a.audit.add(e052User("d"), "test.fixture", fmt.Sprint(i))
	}
	for _, e := range a.audit.list(500) {
		if e.EventID == p.Preparation.EventID {
			t.Fatal("preparation still in ring")
		}
	}
	call("GET", path, admin, nil, 200)
	current := r11State(t, h, time.Now().UTC())
	release := r11Input(current, "release_hold")
	release.HoldID = current.Holds[0].ID
	r11Change(t, h, release, time.Now().UTC())
	call("GET", path, admin, nil, 200)
	cfg.HA.Enabled = true
	s.rt.Store(&runtimeState{cfg: cfg})
	call("POST", "receipt", admin, body, 403)
	call("GET", path, admin, nil, 200)
	cfg.HA.Enabled = false
	s.rt.Store(&runtimeState{cfg: cfg})
	r := call("POST", "receipt", admin, body, 200)
	var got preservationReceipt
	if json.Unmarshal(r.Body.Bytes(), &got) != nil || !got.valid() || got.Local == nil || got.External != "not_verified" {
		t.Fatal(got)
	}
	snapshot := r9Read(t, filepath.Join(dir, receiptFile))
	n := a.audit.persisted
	same := call("POST", "receipt", admin, body, 200)
	if !bytes.Equal(same.Body.Bytes(), r.Body.Bytes()) || !bytes.Equal(snapshot, r9Read(t, filepath.Join(dir, receiptFile))) || a.audit.persisted != n+1 || a.audit.list(1)[0].Action != "http.mutation" {
		t.Fatal("non-idempotent registry report (ordinary HTTP attempt audit is retained)")
	}
	if d := os.Getenv("WAF_R14_SYNTHETIC_EXPORT_DIR"); d != "" {
		if e := os.WriteFile(filepath.Join(d, "r16-reported.json"), r.Body.Bytes(), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if !bytes.Equal(before, r9Read(t, filepath.Join(dir, historySegmentName(0)))) {
		t.Fatal("event mutation")
	}
	r9Rotate(t, h)
	r6Stop(t, h)
	h = r6Open(t, dir)
	s.securityHistory = h
	if !bytes.Equal(call("GET", path, admin, nil, 200).Body.Bytes(), r.Body.Bytes()) || !h.receiptBound {
		t.Fatal("restart or archive binding lost")
	}
	call("POST", "receipt", admin, body, 200)
	if _, e := h.reportReceipt(receiptRequest{sha, p.Preparation.EventID}, e052User("e"), a.audit, func() bool { return true }); !errors.Is(e, errRetentionConflict) {
		t.Fatal(e)
	}
}
func TestE062R16RegistryFaults(t *testing.T) {
	for _, mode := range []string{"missing", "corrupt", "symlink", "rollback_live", "permission"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			h.append(r9Batch(now, strings.Repeat("a", 32)))
			r14Hold(t, h, now, "all", "")
			v := r14Inventory(t, h, now)
			b, m, e := h.preservationExport(context.Background(), r14Request(v, 0), e052User("d"), now)
			if e != nil {
				t.Fatal(e)
			}
			a := newAuditLog()
			if e = a.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), nil); e != nil {
				t.Fatal(e)
			}
			defer a.persistLock.Close()
			if e = h.prepareReceipt(m, preservationSHA(b), a, func() bool { return true }); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(dir, receiptFile)
			switch mode {
			case "missing":
				e = os.Rename(path, path+".fixture")
			case "corrupt":
				e = os.WriteFile(path, []byte("broken"), 0600)
			case "symlink":
				if e = os.Rename(path, path+".fixture"); e == nil {
					e = os.Symlink(path+".fixture", path)
				}
			case "rollback_live":
				e = os.WriteFile(path, receiptRaw(emptyReceipts()), 0600)
			case "permission":
				e = os.Chmod(path, 0644)
			}
			if e != nil {
				t.Fatal(e)
			}
			if mode != "rollback_live" {
				r6Stop(t, h)
				h = r6Open(t, dir)
			}
			if _, _, e = h.findReceipt(preservationSHA(b)); e == nil {
				t.Fatal("accepted corrupt/missing/changed registry")
			}
			if r6Query(t, h, "limit=1", time.Now().UTC()).Matched != 1 {
				t.Fatal("healthy history unavailable")
			}
		})
	}
}
func TestE062R16StrictReceiptRequest(t *testing.T) {
	q := receiptRequest{strings.Repeat("a", 64), strings.Repeat("b", 32)}
	raw, _ := json.Marshal(q)
	if got, e := decodeReceiptRequest(raw); e != nil || got != q {
		t.Fatal(got, e)
	}
	for _, bad := range []string{`{}`, `{"bundle_sha256":null}`, string(raw) + `{}`, strings.Replace(string(raw), `"preparation_event_id":`, `"extra":1,"preparation_event_id":`, 1), strings.Replace(string(raw), `"preparation_event_id":`, `"bundle_sha256":"x","preparation_event_id":`, 1)} {
		if _, e := decodeReceiptRequest([]byte(bad)); e == nil {
			t.Fatal(bad)
		}
	}
}

func TestE062R16CapacityAndAuditBoundary(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	r14Hold(t, h, now, "all", "")
	v := r14Inventory(t, h, now)
	b, m, e := h.preservationExport(context.Background(), r14Request(v, 0), e052User("d"), now)
	if e != nil {
		t.Fatal(e)
	}
	a := newAuditLog()
	if e = h.prepareReceipt(m, preservationSHA(b), a, func() bool { return true }); !errors.Is(e, errSecurityHistory) {
		t.Fatal(e)
	}
	if _, ok, e := h.findReceipt(preservationSHA(b)); ok || e != nil {
		t.Fatal(ok, e)
	}
	if e = a.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), nil); e != nil {
		t.Fatal(e)
	}
	defer a.persistLock.Close()
	if e = h.prepareReceipt(m, preservationSHA(b), a, func() bool { return true }); e != nil {
		t.Fatal(e)
	}
	p, ok, e := h.findReceipt(preservationSHA(b))
	if !ok || e != nil {
		t.Fatal(e)
	}
	q := receiptRequest{p.Bundle, p.Preparation.EventID}
	raw := r9Read(t, filepath.Join(dir, receiptFile))
	if _, e = h.reportReceipt(q, e052User("d"), newAuditLog(), func() bool { return true }); !errors.Is(e, errSecurityHistory) {
		t.Fatal(e)
	}
	if !bytes.Equal(raw, r9Read(t, filepath.Join(dir, receiptFile))) {
		t.Fatal("failed audit changed registry")
	}
	// Populate a bounded synthetic full snapshot with canonical record identities.
	h.mu.Lock()
	snap, old, e := h.loadReceipts(time.Now().UTC(), false)
	if e != nil {
		t.Fatal(e)
	}
	for i := 1; i < receiptLimit; i++ {
		if i%receiptGroupLimit == 0 {
			if e = h.saveReceipts(snap, old); e != nil {
				t.Fatal(e)
			}
			snap, old, e = h.loadReceipts(time.Now().UTC(), false)
			if e != nil {
				t.Fatal(e)
			}
		}
		x := p
		x.Bundle = fmt.Sprintf("%064x", i)
		x.Preparation.EventID = fmt.Sprintf("%032x", i)
		x.Preparation.Detail = x.preparationDetail()
		x.PreparationSHA = receiptAuditSHA(x.Preparation)
		snap.Records = append(snap.Records, x)
	}
	e = h.saveReceipts(snap, old)
	h.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	cap, e := h.receiptCapacityView()
	if e != nil || cap.Records != receiptLimit || cap.ArchivedGroups != 3 || cap.ActiveRecords != 512 {
		t.Fatal(cap, e)
	}
	archives := make([][]byte, 3)
	for i := range archives {
		archives[i] = r9Read(t, filepath.Join(dir, receiptArchiveName(i)))
	}
	n := a.persisted
	if e = h.prepareReceipt(m, strings.Repeat("f", 64), a, func() bool { return true }); !errors.Is(e, errRetentionConflict) || a.persisted != n {
		t.Fatal(e)
	}
	// New preparations stop but all existing slots may be reported; no eviction.
	for _, x := range []preservationReceipt{snap.Records[0], snap.Records[receiptLimit-1]} {
		if _, e = h.reportReceipt(receiptRequest{x.Bundle, x.Preparation.EventID}, e052User("d"), a, func() bool { return true }); e != nil {
			t.Fatal(e)
		}
	}
	for i, b := range archives {
		if !bytes.Equal(b, r9Read(t, filepath.Join(dir, receiptArchiveName(i)))) {
			t.Fatal("sealed receipt group changed")
		}
	}
	got, _, _, e := readReceipts(filepath.Join(dir, receiptFile))
	if e != nil || len(got.Records) != receiptLimit || got.Records[0].Local == nil || got.Records[receiptLimit-1].Local == nil {
		t.Fatal(e)
	}
}
func TestE062R16RehashedBindingRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	r14Hold(t, h, now, "all", "")
	b, m, e := h.preservationExport(context.Background(), r14Request(r14Inventory(t, h, now), 0), e052User("d"), now)
	if e != nil {
		t.Fatal(e)
	}
	a := newAuditLog()
	if e = a.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), nil); e != nil {
		t.Fatal(e)
	}
	defer a.persistLock.Close()
	if e = h.prepareReceipt(m, preservationSHA(b), a, func() bool { return true }); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, receiptFile)
	snap, _, _, e := readReceipts(path)
	if e != nil {
		t.Fatal(e)
	}
	r6Stop(t, h)
	snap.Records[0].Source = strings.Repeat("f", 64)
	if e = os.WriteFile(path, receiptRaw(snap), 0600); e != nil {
		t.Fatal(e)
	}
	h = r6Open(t, dir)
	if _, _, e = h.findReceipt(preservationSHA(b)); e == nil {
		t.Fatal("rehashed inconsistent record accepted")
	}
}

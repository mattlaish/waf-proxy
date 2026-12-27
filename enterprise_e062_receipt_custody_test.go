package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func r17Fixture(t *testing.T) (*securityHistory, *auditLog, preservationReceipt, string) {
	t.Helper()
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
	t.Cleanup(func() { a.persistLock.Close() })
	if e = h.prepareReceipt(m, preservationSHA(b), a, func() bool { return true }); e != nil {
		t.Fatal(e)
	}
	p, ok, e := h.findReceipt(preservationSHA(b))
	if e != nil || !ok {
		t.Fatal(e)
	}
	return h, a, p, dir
}
func r17Pending(t *testing.T, h *securityHistory, a *auditLog, p preservationReceipt, kind string) (old, next []byte) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	s, old, e := h.loadReceipts(time.Now().UTC(), false)
	if e != nil {
		t.Fatal(e)
	}
	if kind == "local" {
		entry := a.addEntry(p.Preparation.User, "retention_preservation.local_receipt_reported", p.localDetail())
		p.Local = &entry
		if !p.valid() {
			t.Fatal("invalid durable report")
		}
		s.Records[0] = p
	} else {
		p.Bundle = strings.Repeat("f", 64)
		p.Preparation = a.addEntry(p.Preparation.User, "retention_preservation.export_prepared", p.preparationDetail())
		p.PreparationSHA = receiptAuditSHA(p.Preparation)
		if !p.valid() {
			t.Fatal("invalid durable prep")
		}
		s.Records = append(s.Records, p)
	}
	next = receiptRaw(s)
	if e = retentionCreate(h.receiptPath(receiptStageFile), next); e != nil {
		t.Fatal(e)
	}
	n, _, _, e := readReceipts(h.receiptPath(receiptStageFile))
	if e != nil {
		t.Fatal(e)
	}
	if e = h.writeReceiptCustody(retentionCustody{Head: h.receiptDigest, Pending: n.Digest}); e != nil {
		t.Fatal(e)
	}
	return old, next
}
func TestE062R17RecoverExactPending(t *testing.T) {
	for _, kind := range []string{"local", "prepare"} {
		for _, phase := range []string{"staged", "renamed"} {
			t.Run(kind+"_"+phase, func(t *testing.T) {
				h, a, p, dir := r17Fixture(t)
				_, next := r17Pending(t, h, a, p, kind)
				auditCount := a.persisted
				r6Stop(t, h)
				if phase == "renamed" {
					if e := os.Rename(filepath.Join(dir, receiptStageFile), filepath.Join(dir, receiptFile)); e != nil {
						t.Fatal(e)
					}
				}
				h = r6Open(t, dir)
				if !bytes.Equal(next, r9Read(t, filepath.Join(dir, receiptFile))) || !receiptAbsent(filepath.Join(dir, receiptStageFile)) || h.receiptCustody.Pending != "" || a.persisted != auditCount {
					t.Fatal("recovery did not commit exact snapshot without audit replay")
				}
				digest := p.Bundle
				if kind == "prepare" {
					digest = strings.Repeat("f", 64)
				}
				got, ok, e := h.findReceipt(digest)
				if e != nil || !ok || kind == "local" && got.Local == nil {
					t.Fatal(got, ok, e)
				}
				anchor := r9Read(t, filepath.Join(dir, receiptCustodyFile))
				r6Stop(t, h)
				h = r6Open(t, dir)
				if _, ok, e = h.findReceipt(digest); e != nil || !ok || !bytes.Equal(anchor, r9Read(t, filepath.Join(dir, receiptCustodyFile))) || a.persisted != auditCount {
					t.Fatal("non-idempotent recovery", e)
				}
			})
		}
	}
}
func TestE062R17RefuseAmbiguousCustody(t *testing.T) {
	for _, mode := range []string{"rollback", "missing_anchor", "missing_stage", "bad_stage", "unbound_stage", "already_committed_with_stage", "missing_snapshot", "bad_anchor", "nonmonotonic_stage"} {
		t.Run(mode, func(t *testing.T) {
			h, a, p, dir := r17Fixture(t)
			old, next := r17Pending(t, h, a, p, "local")
			anchor := filepath.Join(dir, receiptCustodyFile)
			stage := filepath.Join(dir, receiptStageFile)
			path := filepath.Join(dir, receiptFile)
			pending := h.receiptCustody
			r6Stop(t, h)
			var e error
			switch mode {
			case "rollback":
				e = os.Rename(stage, path)
				if e == nil {
					e = os.WriteFile(anchor, custodyBytes(retentionCustody{Head: pending.Pending}), 0600)
				}
				if e == nil {
					e = os.WriteFile(path, old, 0600)
				}
			case "missing_anchor":
				e = os.Rename(anchor, anchor+".fixture")
			case "missing_stage":
				e = os.Rename(stage, stage+".fixture")
			case "bad_stage":
				e = os.WriteFile(stage, []byte("partial"), 0600)
			case "unbound_stage":
				e = os.WriteFile(anchor, custodyBytes(retentionCustody{Head: pending.Head}), 0600)
			case "already_committed_with_stage":
				e = os.WriteFile(path, next, 0600)
			case "missing_snapshot":
				e = os.Rename(path, path+".fixture")
			case "bad_anchor":
				e = os.WriteFile(anchor, []byte("bad"), 0600)
			case "nonmonotonic_stage":
				e = os.WriteFile(stage, receiptRaw(emptyReceipts()), 0600)
				if e == nil {
					var n receiptSnapshot
					n, _, _, e = readReceipts(stage)
					if e == nil {
						e = os.WriteFile(anchor, custodyBytes(retentionCustody{Head: pending.Head, Pending: n.Digest}), 0600)
					}
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			before := map[string][]byte{}
			for _, f := range []string{anchor, stage, path} {
				if b, e := os.ReadFile(f); e == nil {
					before[f] = b
				}
			}
			h = r6Open(t, dir)
			if _, _, e = h.findReceipt(p.Bundle); e == nil {
				t.Fatal("accepted ambiguous state")
			}
			for f, b := range before {
				if !bytes.Equal(b, r9Read(t, f)) {
					t.Fatal("modified refused evidence", f)
				}
			}
			if r6Query(t, h, "limit=1", time.Now().UTC()).Matched != 1 {
				t.Fatal("healthy history unavailable")
			}
		})
	}
}
func TestE062R17LegacyMigrationAndBinding(t *testing.T) {
	h, _, p, dir := r17Fixture(t)
	r6Stop(t, h)
	marker := filepath.Join(dir, "history.lock")
	raw := r9Read(t, marker)
	if !bytes.HasSuffix(raw, []byte(receiptCustodyMarker)) {
		t.Fatal("no R17 binding")
	}
	if e := os.WriteFile(marker, bytes.TrimSuffix(raw, []byte(receiptCustodyMarker)), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(filepath.Join(dir, receiptCustodyFile), filepath.Join(dir, "legacy-test-anchor")); e != nil {
		t.Fatal(e)
	}
	before := r9Read(t, filepath.Join(dir, receiptFile))
	h = r6Open(t, dir)
	if _, ok, e := h.findReceipt(p.Bundle); e != nil || !ok || !h.receiptCustodyBound || !bytes.Equal(before, r9Read(t, filepath.Join(dir, receiptFile))) {
		t.Fatal("migration failed", e)
	}
	r6Stop(t, h)
	if e := os.Rename(filepath.Join(dir, receiptCustodyFile), filepath.Join(dir, "lost-anchor")); e != nil {
		t.Fatal(e)
	}
	h = r6Open(t, dir)
	if _, _, e := h.findReceipt(p.Bundle); e == nil {
		t.Fatal("recreated bound missing anchor")
	}
}
func TestE062R17LiveAnchorMutationRefused(t *testing.T) {
	h, _, p, dir := r17Fixture(t)
	path := filepath.Join(dir, receiptCustodyFile)
	old, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	raw := r9Read(t, path)
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	// Ensure mtime advances deterministically on coarse-granularity filesystems.
	if e := os.Chtimes(path, old.ModTime(), old.ModTime().Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, _, e := h.findReceipt(p.Bundle); e == nil {
		t.Fatal("live anchor change accepted")
	}
}

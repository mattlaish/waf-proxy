package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func r21Fixture(t *testing.T, archive bool) (string, *securityHistory, *auditLog, preservationReceipt) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "security-event-history")
	h := r6Open(t, dir)
	a := r19Audit(t, filepath.Join(root, "admin-audit.jsonl"))
	now := time.Now().UTC()
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	r14Hold(t, h, now, "all", "")
	b, m, e := h.preservationExport(context.Background(), r14Request(r14Inventory(t, h, now), 0), e052User("d"), now)
	if e != nil {
		t.Fatal(e)
	}
	if e = h.prepareReceipt(m, preservationSHA(b), a, func() bool { return true }); e != nil {
		t.Fatal(e)
	}
	p, ok, e := h.findReceipt(preservationSHA(b))
	if e != nil || !ok {
		t.Fatal(e)
	}
	if archive {
		h.mu.Lock()
		s, old, e := h.loadReceipts(time.Now().UTC(), false)
		if e != nil {
			h.mu.Unlock()
			t.Fatal(e)
		}
		for i := 1; i < receiptGroupLimit; i++ {
			q := p
			q.Bundle = fmt.Sprintf("%064x", i)
			q.Preparation = a.addEntry(p.Preparation.User, "retention_preservation.export_prepared", q.preparationDetail())
			q.PreparationSHA = receiptAuditSHA(q.Preparation)
			if !q.valid() {
				h.mu.Unlock()
				t.Fatal("bad fixture")
			}
			s.Records = append(s.Records, q)
		}
		e = h.saveReceipts(s, old)
		h.mu.Unlock()
		if e != nil {
			t.Fatal(e)
		}
		r18Append(t, h, a, p)
	}
	if e = a.rotateAudit(); e != nil {
		t.Fatal(e)
	}
	if _, e = h.reportReceipt(receiptRequest{p.Bundle, p.Preparation.EventID}, p.Preparation.User, a, func() bool { return true }); e != nil {
		t.Fatal(e)
	}
	h.append(r9Batch(now, strings.Repeat("c", 32))) // the old export source is now a proper prefix
	r9Rotate(t, h)
	h.append(r9Batch(now, strings.Repeat("b", 32)))
	return root, h, a, p
}
func r21Close(t *testing.T, h *securityHistory, a *auditLog) {
	t.Helper()
	r6Stop(t, h)
	if e := a.persistLock.Close(); e != nil {
		t.Fatal(e)
	}
}
func r21Bytes(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if e := filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			b, e := os.ReadFile(p)
			if e != nil {
				return e
			}
			out[rel] = preservationSHA(b)
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	return out
}
func TestE062R21CommittedEvidenceAdmission(t *testing.T) {
	for _, archive := range []bool{false, true} {
		t.Run(fmt.Sprint(archive), func(t *testing.T) {
			root, h, a, _ := r21Fixture(t, archive)
			r21Close(t, h, a)
			before := r21Bytes(t, root)
			v, e := verifyEvidenceDirectory(root)
			if e != nil {
				t.Fatal(e)
			}
			want := 1
			if archive {
				want = 513
			}
			if v.ReceiptRecords != want || v.RegistryReferences != want+1 || v.ExactReferences != want+1 || v.HistoryRows != 3 || v.SourcePrefixMatches != want || v.HistorySegments != 2 || v.AuditSegments != 2 || v.GovernanceRevisions != 1 || v.Activation != "not_approved" {
				t.Fatal(v)
			}
			again, e := verifyEvidenceDirectory(root)
			if e != nil || again != v || !reflect.DeepEqual(before, r21Bytes(t, root)) {
				t.Fatal("admission modified evidence", e)
			}
			if !archive {
				if target := os.Getenv("WAF_R21_FIXTURE_DIR"); target != "" {
					for rel := range before {
						p := filepath.Join(target, rel)
						if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
							t.Fatal(e)
						}
						if e = os.WriteFile(p, r9Read(t, filepath.Join(root, rel)), 0600); e != nil {
							t.Fatal(e)
						}
					}
				}
			}
		})
	}
}
func TestE062R21RefusesLiveLocks(t *testing.T) {
	root, h, a, _ := r21Fixture(t, false)
	before := r21Bytes(t, root)
	if _, e := verifyEvidenceDirectory(root); e == nil {
		t.Fatal("live history accepted")
	}
	r6Stop(t, h)
	if _, e := verifyEvidenceDirectory(root); e == nil {
		t.Fatal("live audit accepted")
	}
	if e := a.persistLock.Close(); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(before, r21Bytes(t, root)) {
		t.Fatal("changed files")
	}
	if _, e := verifyEvidenceDirectory(root); e != nil {
		t.Fatal(e)
	}
}
func TestE062R21RefusesAmbiguousEvidence(t *testing.T) {
	for _, mode := range []string{"pending_audit", "pending_history", "pending_governance", "pending_receipt", "missing_archive", "bad_seal", "missing_receipt", "unbound_file", "missing_indexed_audit", "duplicate_indexed_audit", "invalid_audit_row", "future_clock", "missing_lock", "extra_top", "missing_governance", "noncanonical_audit"} {
		t.Run(mode, func(t *testing.T) {
			root, h, a, p := r21Fixture(t, false)
			dir := filepath.Dir(h.path)
			base := a.persistPath
			switch mode {
			case "pending_audit":
				r20PendingAudit(t, a)
			case "pending_receipt": // New preparation intent with no claim of download.
				r17Pending(t, h, a, p, "prepare")
			}
			r21Close(t, h, a)
			write := func(p string, b []byte) {
				if e := os.WriteFile(p, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			remove := func(p string) {
				if e := os.Remove(p); e != nil {
					t.Fatal(e)
				}
			}
			switch mode {
			case "pending_history":
				write(filepath.Join(dir, historyTransitionName(1)), []byte("pending\n"))
			case "pending_governance":
				write(filepath.Join(dir, "retention-governance.custody"), custodyBytes(retentionCustody{Head: h.governance.view.Head, Pending: strings.Repeat("f", 64)}))
			case "missing_archive":
				remove(filepath.Join(dir, historySegmentName(0)))
			case "bad_seal":
				write(filepath.Join(dir, historySealName(0)), []byte("bad\n"))
			case "missing_receipt":
				remove(filepath.Join(dir, receiptFile))
			case "unbound_file":
				write(filepath.Join(dir, "unexpected"), []byte("unexpected"))
			case "missing_indexed_audit":
				write(auditSegmentPath(base, 1), nil)
			case "duplicate_indexed_audit":
				b := r9Read(t, auditSegmentPath(base, 1))
				write(auditSegmentPath(base, 1), append(b, b...))
			case "invalid_audit_row":
				write(auditSegmentPath(base, 1), []byte("invalid\n"))
			case "future_clock":
				write(filepath.Join(dir, historyClockFile), historyClockBytes(time.Now().UTC().Add(time.Hour)))
			case "missing_lock":
				remove(filepath.Join(dir, "history.lock"))
			case "extra_top":
				write(filepath.Join(root, "extra"), nil)
			case "missing_governance":
				remove(filepath.Join(dir, "retention-governance.journal"))
			case "noncanonical_audit":
				b := r9Read(t, auditSegmentPath(base, 1))
				write(auditSegmentPath(base, 1), append([]byte(" "), b...))
			}
			before := r21Bytes(t, root)
			if _, e := verifyEvidenceDirectory(root); e == nil {
				t.Fatal("unsafe evidence accepted", mode)
			}
			if !reflect.DeepEqual(before, r21Bytes(t, root)) {
				t.Fatal("refusal modified evidence")
			}
		})
	}
}
func TestE062R21UnindexedIsDiagnosticOnly(t *testing.T) {
	root, h, a, p := r21Fixture(t, false)
	q := p
	q.Bundle = strings.Repeat("e", 64)
	if !a.addEntry(q.Preparation.User, "retention_preservation.export_prepared", q.preparationDetail()).Durable {
		t.Fatal("fixture")
	}
	r21Close(t, h, a)
	before := r21Bytes(t, root)
	v, e := verifyEvidenceDirectory(root)
	if e != nil || v.UnindexedRows != 1 || v.ReceiptRecords != 1 || v.ExternalReceipt != "not_verified" {
		t.Fatal(v, e)
	}
	if !reflect.DeepEqual(before, r21Bytes(t, root)) {
		t.Fatal("mutated")
	}
}
func TestE062R21AdmissionJSON(t *testing.T) {
	root, h, a, _ := r21Fixture(t, false)
	r21Close(t, h, a)
	v, e := verifyEvidenceDirectory(root)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(v)
	if e != nil || bytes.Contains(raw, []byte("CASE-14")) || bytes.Contains(raw, []byte("192.0.2.1")) {
		t.Fatal("sensitive output")
	}
}

func TestE062R21ReceiptSourceAndPolicyBinding(t *testing.T) {
	for _, mode := range []string{"source_digest", "unknown_policy", "missing_segment", "too_many_rows"} {
		t.Run(mode, func(t *testing.T) {
			root, h, a, p := r21Fixture(t, false)
			h.mu.Lock()
			s, old, e := h.loadReceipts(time.Now().UTC(), false)
			if e != nil {
				h.mu.Unlock()
				t.Fatal(e)
			}
			q := p
			q.Bundle = strings.Repeat("e", 64)
			switch mode {
			case "source_digest":
				q.Source = strings.Repeat("f", 64)
			case "unknown_policy":
				q.Head = strings.Repeat("f", 64)
			case "missing_segment":
				q.Segment = 3
			case "too_many_rows":
				q.Rows = 2
			} // original prefix contains one row
			q.Preparation = a.addEntry(q.Preparation.User, "retention_preservation.export_prepared", q.preparationDetail())
			q.PreparationSHA = receiptAuditSHA(q.Preparation)
			q.Local = nil
			if !q.valid() {
				h.mu.Unlock()
				t.Fatal("invalid fixture")
			}
			s.Records = append(s.Records, q)
			e = h.saveReceipts(s, old)
			h.mu.Unlock()
			if e != nil {
				t.Fatal(e)
			}
			r21Close(t, h, a)
			before := r21Bytes(t, root)
			if _, e := verifyEvidenceDirectory(root); e == nil {
				t.Fatal("inconsistent cross-store receipt admitted")
			}
			if !reflect.DeepEqual(before, r21Bytes(t, root)) {
				t.Fatal("mutation")
			}
		})
	}
}

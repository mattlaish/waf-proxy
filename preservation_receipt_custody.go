package main

// R17: an independently pinned registry head and one authorized pending
// snapshot. No audit replay, no external proof, no deletion of evidence.
import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
)

const receiptCustodyMarker = "preservation-receipt-custody-v1\n"
const receiptCustodyFile = "preservation-receipts.custody"
const receiptStageFile = "preservation-receipts.pending"

func receiptAbsent(path string) bool { _, e := os.Lstat(path); return os.IsNotExist(e) }
func (h *securityHistory) receiptPath(name string) string {
	return filepath.Join(filepath.Dir(h.path), name)
}
func (h *securityHistory) receiptMarkerReady() bool {
	marker, e := h.clockMarker()
	return e == nil && marker == h.expectedArchiveMarker() && h.receiptBound && h.receiptCustodyBound && h.ownsLock()
}
func (h *securityHistory) readReceiptCustody() (retentionCustody, os.FileInfo, error) {
	var c retentionCustody
	raw, st, e := retentionRead(h.receiptPath(receiptCustodyFile), retentionCustodyLimit)
	if e != nil {
		return c, nil, e
	}
	if json.Unmarshal(raw, &c) != nil || !scopeDigest(c.Head) || (c.Pending != "" && (!scopeDigest(c.Pending) || c.Pending == c.Head)) || !bytes.Equal(raw, custodyBytes(c)) {
		return c, nil, errSecurityHistory
	}
	return c, st, nil
}
func (h *securityHistory) writeReceiptCustody(next retentionCustody) error {
	if !h.receiptMarkerReady() {
		return errSecurityHistory
	}
	g := retentionGovernance{dir: filepath.Dir(h.path)}
	if e := g.replaceMetadata(h.receiptPath(receiptCustodyFile), custodyBytes(h.receiptCustody), custodyBytes(next), h.receiptCustodyInfo); e != nil {
		return e
	}
	c, st, e := h.readReceiptCustody()
	if e != nil || c.Head != next.Head || c.Pending != next.Pending {
		return errSecurityHistory
	}
	h.receiptCustody, h.receiptCustodyInfo = c, st
	return nil
}
func (h *securityHistory) checkReceiptCustody(digest string) error {
	c, st, e := h.readReceiptCustody()
	if e != nil || c != h.receiptCustody || !sameAuditHistoryObservation(st, h.receiptCustodyInfo) || c.Head != digest || c.Pending != "" || !receiptAbsent(h.receiptPath(receiptStageFile)) {
		return errSecurityHistory
	}
	return nil
}

// Copy forward only: existing preparations and reports cannot be changed,
// removed or reordered; only new preparations or first reports are allowed.
func receiptExtends(old, next receiptSnapshot) bool {
	if len(next.Records) < len(old.Records) || len(next.Records) > receiptLimit || !receiptArchiveExtension(old, next) {
		return false
	}
	changed := len(next.Records) > len(old.Records)
	for i, p := range old.Records {
		q := next.Records[i]
		if p.Local == nil && q.Local != nil {
			changed = true
			q.Local = nil
		}
		if p.ExternalSignature == nil && q.ExternalSignature != nil {
			changed = true
			q.ExternalSignature = nil
		}
		a, _ := json.Marshal(p)
		b, _ := json.Marshal(q)
		if !bytes.Equal(a, b) {
			return false
		}
	}
	for _, p := range next.Records[len(old.Records):] {
		if p.Local != nil || p.ExternalSignature != nil {
			return false
		}
	}
	return changed
}

// Caller holds the history lock. Legacy R16 is accepted only as a migration
// baseline; once the marker is bound the anchor cannot be recreated.
func (h *securityHistory) openReceiptCustody(s receiptSnapshot, st os.FileInfo, raw []byte) (receiptSnapshot, os.FileInfo, []byte, error) {
	fail := func() (receiptSnapshot, os.FileInfo, []byte, error) {
		return receiptSnapshot{}, nil, nil, errSecurityHistory
	}
	c, cs, e := h.readReceiptCustody()
	if !h.receiptCustodyBound {
		if s.Version != 1 || h.verifyReceiptArchives(s, false) != nil {
			return fail()
		}
		if !receiptAbsent(h.receiptPath(receiptStageFile)) {
			return fail()
		}
		if os.IsNotExist(e) {
			if e = retentionCreate(h.receiptPath(receiptCustodyFile), custodyBytes(retentionCustody{Head: s.Digest})); e != nil {
				return fail()
			}
			c, cs, e = h.readReceiptCustody()
		}
		if e != nil || c.Head != s.Digest || c.Pending != "" || !syncHistoryTransitionFile(h.receiptPath(receiptCustodyFile), cs) || !syncHistoryTransitionFile(h.receiptPath(receiptFile), st) || syncDeliveryDir(filepath.Dir(h.path)) != nil {
			return fail()
		}
		base, e := h.clockMarker()
		if e != nil || base != h.expectedArchiveMarker() {
			return fail()
		}
		h.receiptCustodyBound = true
		if h.writeHistoryMarker(base, true) != nil || !h.receiptMarkerReady() {
			return fail()
		}
	}
	if e != nil || !h.receiptMarkerReady() || (h.receiptCustodyInfo != nil && (c != h.receiptCustody || !sameAuditHistoryObservation(cs, h.receiptCustodyInfo))) {
		return fail()
	}
	h.receiptCustody, h.receiptCustodyInfo = c, cs
	if c.Pending != "" {
		// Only on initial observation, never adopt an externally modified live state.
		if h.receiptObserved != nil {
			return fail()
		}
		return h.finishReceiptCustody(s, st, raw)
	}
	if h.checkReceiptCustody(s.Digest) != nil || h.verifyReceiptArchives(s, false) != nil {
		return fail()
	}
	return s, st, raw, nil
}
func (h *securityHistory) finishReceiptCustody(s receiptSnapshot, st os.FileInfo, raw []byte) (receiptSnapshot, os.FileInfo, []byte, error) {
	fail := func() (receiptSnapshot, os.FileInfo, []byte, error) {
		return receiptSnapshot{}, nil, nil, errSecurityHistory
	}
	c, cs, e := h.readReceiptCustody()
	if e != nil || c != h.receiptCustody || !sameAuditHistoryObservation(cs, h.receiptCustodyInfo) || c.Pending == "" || !h.receiptMarkerReady() {
		return fail()
	}
	path, stage := h.receiptPath(receiptFile), h.receiptPath(receiptStageFile)
	if s.Digest == c.Head {
		next, ns, nraw, e := readReceipts(stage)
		if e != nil || next.Digest != c.Pending || !receiptExtends(s, next) || !syncHistoryTransitionFile(stage, ns) {
			return fail()
		}
		_, before, braw, e := readReceipts(path)
		if e != nil || !sameAuditHistoryObservation(st, before) || !bytes.Equal(raw, braw) || !h.receiptMarkerReady() {
			return fail()
		}
		if h.publishReceiptArchives(s, next) != nil {
			return fail()
		}
		// Recheck the staged identity and exact bytes after fsync.
		_, last, lraw, e := readReceipts(stage)
		if e != nil || !sameAuditHistoryObservation(ns, last) || !bytes.Equal(nraw, lraw) {
			return fail()
		}
		if os.Rename(stage, path) != nil || syncDeliveryDir(filepath.Dir(path)) != nil {
			return fail()
		}
		s, st, raw, e = readReceipts(path)
		if e != nil || !os.SameFile(ns, st) || !bytes.Equal(raw, nraw) {
			return fail()
		}
	} else if s.Digest != c.Pending || !receiptAbsent(stage) {
		return fail()
	}
	if s.Digest != c.Pending || !receiptAbsent(stage) || h.verifyReceiptArchives(s, false) != nil || !syncHistoryTransitionFile(path, st) || syncDeliveryDir(filepath.Dir(path)) != nil {
		return fail()
	}
	if h.writeReceiptCustody(retentionCustody{Head: c.Pending}) != nil || h.checkReceiptCustody(s.Digest) != nil {
		return fail()
	}
	return s, st, raw, nil
}

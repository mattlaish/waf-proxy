package main

// R18: fixed immutable archive copies of completed receipt groups. The R17
// current snapshot remains the bounded authoritative lookup index (including
// later first reports). Its custody digest binds the archive SHA-256 list.
// No archive is deleted, updated, or substituted for a missing committed file.
import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const receiptGroupLimit = 512
const receiptGroupBytes = 2 << 20
const receiptGroups = 4
const receiptArchivePrefix = "preservation-receipts.archive."

func receiptArchiveName(i int) string { return fmt.Sprintf("%s%04d", receiptArchivePrefix, i) }
func receiptArchiveCount(n int) int {
	if n == 0 {
		return 0
	}
	return (n - 1) / receiptGroupLimit
}
func receiptArchiveRaw(s receiptSnapshot, i int) []byte {
	return receiptRaw(receiptSnapshot{Version: 1, Records: s.Records[i*receiptGroupLimit : (i+1)*receiptGroupLimit]})
}
func receiptArchiveRefsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Canonical legacy encoding remains byte identical until the first rollover.
func receiptSnapshotShape(s receiptSnapshot, size int) bool {
	n := len(s.Records)
	count := receiptArchiveCount(n)
	if s.Records == nil || n > receiptLimit || count >= receiptGroups || size > receiptBytes {
		return false
	}
	if count == 0 {
		return s.Version == 1 && len(s.Archives) == 0 && size <= receiptGroupBytes
	}
	if s.Version != 2 || len(s.Archives) != count {
		return false
	}
	for _, d := range s.Archives {
		if !scopeDigest(d) {
			return false
		}
	}
	// The active group must itself fit the legacy per-group byte bound.
	return len(receiptRaw(receiptSnapshot{Version: 1, Records: s.Records[count*receiptGroupLimit:]})) <= receiptGroupBytes
}

// Preserve old archive references and seal only a complete old group. A
// mutation cannot cross two boundaries, or seal records it has just changed.
func receiptArchivePlan(old receiptSnapshot, next *receiptSnapshot) bool {
	if next.Version != old.Version || !receiptArchiveRefsEqual(old.Archives, next.Archives) {
		return false
	}
	n := receiptArchiveCount(len(next.Records))
	k := len(old.Archives)
	if n == k {
		return true
	}
	if n != k+1 || n >= receiptGroups || len(old.Records) != (k+1)*receiptGroupLimit {
		return false
	}
	raw := receiptArchiveRaw(old, k)
	if len(raw) > receiptGroupBytes {
		return false
	}
	next.Version = 2
	next.Archives = append(append([]string(nil), old.Archives...), preservationSHA(raw))
	return true
}
func receiptArchiveExtension(old, next receiptSnapshot) bool {
	x := next
	x.Version = old.Version
	x.Archives = old.Archives
	return receiptArchivePlan(old, &x) && x.Version == next.Version && receiptArchiveRefsEqual(x.Archives, next.Archives)
}

// Archived preparations and already-present reports are immutable. The live
// index may add a first local report to a preparation sealed without one.
func receiptArchivePrefixMatches(archive, current []preservationReceipt) bool {
	if len(archive) != receiptGroupLimit || len(current) != len(archive) {
		return false
	}
	for i, p := range archive {
		q := current[i]
		if p.Local != nil && (q.Local == nil || *p.Local != *q.Local) {
			return false
		}
		if p.ExternalSignature != nil && (q.ExternalSignature == nil || *p.ExternalSignature != *q.ExternalSignature) {
			return false
		}
		p.ExternalSignature, q.ExternalSignature = nil, nil
		p.Local, q.Local = nil, nil
		if p != q {
			return false
		}
	}
	return true
}

// Inventory is exact for this namespace. During an authorized transition only
// one additional named archive is permitted, and only exact bytes are adopted.
func (h *securityHistory) checkReceiptArchiveNames(count int, allowNext bool) error {
	entries, e := os.ReadDir(filepath.Dir(h.path))
	if e != nil {
		return errSecurityHistory
	}
	for _, f := range entries {
		if !strings.HasPrefix(f.Name(), receiptArchivePrefix) {
			continue
		}
		ok := false
		for i := 0; i < count; i++ {
			if f.Name() == receiptArchiveName(i) {
				ok = true
				break
			}
		}
		if allowNext && f.Name() == receiptArchiveName(count) {
			ok = true
		}
		if !ok {
			return errSecurityHistory
		}
	}
	return nil
}
func (h *securityHistory) verifyReceiptArchives(s receiptSnapshot, allowNext bool) error {
	if h.checkReceiptArchiveNames(len(s.Archives), allowNext) != nil {
		return errSecurityHistory
	}
	for i, d := range s.Archives {
		a, st, raw, e := readReceipts(h.receiptPath(receiptArchiveName(i)))
		if e != nil || st.Size() > receiptGroupBytes || a.Version != 1 || preservationSHA(raw) != d || !receiptArchivePrefixMatches(a.Records, s.Records[i*receiptGroupLimit:(i+1)*receiptGroupLimit]) {
			return errSecurityHistory
		}
	}
	return nil
}
func (h *securityHistory) publishReceiptArchives(old, next receiptSnapshot) error {
	k := len(old.Archives)
	rollover := len(next.Archives) == k+1
	if !receiptArchiveExtension(old, next) || h.verifyReceiptArchives(old, rollover) != nil {
		return errSecurityHistory
	}
	if rollover {
		path := h.receiptPath(receiptArchiveName(k))
		raw := receiptArchiveRaw(old, k)
		if !h.receiptMarkerReady() || preservationSHA(raw) != next.Archives[k] {
			return errSecurityHistory
		}
		if receiptAbsent(path) {
			if retentionCreate(path, raw) != nil {
				return errSecurityHistory
			}
		}
		got, st, e := retentionRead(path, receiptGroupBytes)
		if e != nil || !bytes.Equal(got, raw) || !syncHistoryTransitionFile(path, st) || syncDeliveryDir(filepath.Dir(path)) != nil {
			return errSecurityHistory
		}
	}
	return h.verifyReceiptArchives(next, false)
}

type receiptCapacity struct {
	Schema           string `json:"schema"`
	Records          int    `json:"records"`
	MaxRecords       int    `json:"max_records"`
	ArchivedGroups   int    `json:"archived_groups"`
	ActiveRecords    int    `json:"active_records"`
	MaxGroups        int    `json:"max_groups"`
	GroupMaxRecords  int    `json:"group_max_records"`
	IndexBytes       int    `json:"index_bytes"`
	IndexMaxBytes    int    `json:"index_max_bytes"`
	ArchiveBytes     int64  `json:"archive_bytes"`
	ArchiveMaxBytes  int    `json:"archive_max_bytes"`
	Custody          string `json:"custody_state"`
	PhysicalDeletion string `json:"physical_deletion"`
	ExternalReceipt  string `json:"external_receipt"`
}

func (h *securityHistory) receiptCapacityView() (receiptCapacity, error) {
	if h == nil || !h.mu.TryLock() {
		return receiptCapacity{}, errSecurityHistory
	}
	defer h.mu.Unlock()
	s, raw, e := h.loadReceipts(time.Now().UTC(), false)
	if e != nil {
		return receiptCapacity{}, e
	}
	var size int64
	for i, d := range s.Archives {
		b, _, e := retentionRead(h.receiptPath(receiptArchiveName(i)), receiptGroupBytes)
		if e != nil || preservationSHA(b) != d {
			return receiptCapacity{}, errSecurityHistory
		}
		size += int64(len(b))
	}
	state := "committed"
	if !h.receiptBound {
		state = "uninitialized"
	}
	return receiptCapacity{Schema: "waf.retention.receipt_capacity.v1", Records: len(s.Records), MaxRecords: receiptLimit, ArchivedGroups: len(s.Archives), ActiveRecords: len(s.Records) - len(s.Archives)*receiptGroupLimit, MaxGroups: receiptGroups, GroupMaxRecords: receiptGroupLimit, IndexBytes: len(raw), IndexMaxBytes: receiptBytes, ArchiveBytes: size, ArchiveMaxBytes: (receiptGroups - 1) * receiptGroupBytes, Custody: state, PhysicalDeletion: "disabled", ExternalReceipt: "not_verified"}, nil
}

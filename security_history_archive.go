package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Four local segments, including the original R6 journal. No purge, rename,
// truncation, compression, or automatic repair of evidence. The lock marker
// records the required active ordinal and fences pre-R9 readers after rollover.
const securityHistorySegments = 4
const historyArchiveMarkerPrefix = historyClockMarker + "archive-v1:"
const historyArchiveSealMax = 256

type historyArchiveSeal struct {
	Version int    `json:"version"`
	Index   int    `json:"index"`
	Bytes   int64  `json:"bytes"`
	Rows    int    `json:"rows"`
	SHA256  string `json:"sha256"`
}
type historyArchiveObservation struct {
	seal                    historyArchiveSeal
	data, metadata, receipt os.FileInfo
}

func historySegmentName(index int) string {
	if index == 0 {
		return "events.jsonl"
	}
	return fmt.Sprintf("events.%04d.jsonl", index)
}
func historySealName(index int) string { return fmt.Sprintf("events.%04d.seal", index) }
func historyMarkerFor(index int) string {
	if index == 0 {
		return historyClockMarker
	}
	return fmt.Sprintf("%s%d\n", historyArchiveMarkerPrefix, index)
}
func historyMarkerIndex(marker string) (int, bool) {
	for i := 0; i < securityHistorySegments; i++ {
		if marker == historyMarkerFor(i) {
			return i, true
		}
	}
	return 0, false
}
func historyArchiveInventory(dir string, active, first int, pending bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	expected := map[string]bool{historySegmentName(0): true}
	for i := 0; i < active; i++ {
		expected[historySealName(i)] = true
		expected[historySegmentName(i+1)] = true
		if first >= 0 && i >= first {
			expected[historyTransitionName(i)] = true
		}
	}
	if pending {
		expected[historyTransitionName(active)] = true
	}
	for _, e := range entries {
		if pending && (e.Name() == historySealName(active) || e.Name() == historySegmentName(active+1)) {
			continue
		}
		if strings.HasPrefix(e.Name(), "events.") {
			if !expected[e.Name()] {
				return errSecurityHistory
			}
			delete(expected, e.Name())
		}
	}
	if len(expected) != 0 {
		return errSecurityHistory
	}
	return nil
}
func historyReadSeal(path string, index int) (historyArchiveSeal, os.FileInfo, error) {
	var seal historyArchiveSeal
	f, err := openAuditHistorySegment(path)
	if err != nil {
		return seal, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !validSecurityHistoryFile(st) || st.Size() > historyArchiveSealMax {
		return seal, nil, errSecurityHistory
	}
	raw, err := io.ReadAll(io.LimitReader(f, historyArchiveSealMax+1))
	if err != nil || int64(len(raw)) != st.Size() || json.Unmarshal(raw, &seal) != nil {
		return seal, nil, errSecurityHistory
	}
	canonical, _ := json.Marshal(seal)
	digest, e := hex.DecodeString(seal.SHA256)
	if !bytes.Equal(raw, append(canonical, '\n')) || seal.Version != 1 || seal.Index != index || seal.Bytes <= 0 || seal.Bytes > securityHistoryBytes || seal.Rows <= 0 || seal.Rows > securityHistoryRows || e != nil || len(digest) != 32 || hex.EncodeToString(digest) != seal.SHA256 {
		return seal, nil, errSecurityHistory
	}
	after, err := f.Stat()
	named, e := os.Lstat(path)
	if err != nil || e != nil || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(after, named) {
		return seal, nil, errSecurityHistory
	}
	return seal, st, nil
}
func historyDigest(f *os.File, st os.FileInfo) (string, error) {
	sum := sha256.New()
	n, err := io.Copy(sum, io.NewSectionReader(f, 0, st.Size()))
	if err != nil || n != st.Size() {
		return "", errSecurityHistory
	}
	after, err := f.Stat()
	if err != nil || !validSecurityHistoryFile(after) || !sameAuditHistoryObservation(st, after) {
		return "", errSecurityHistory
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}
func historyCreateFile(path string, raw []byte) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	n, err := f.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = syncDeliveryDir(filepath.Dir(path))
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func (h *securityHistory) loadArchives(index int) error {
	dir := filepath.Dir(h.path)
	for i := 0; i < index; i++ {
		seal, meta, err := historyReadSeal(filepath.Join(dir, historySealName(i)), i)
		if err != nil {
			return err
		}
		path := filepath.Join(dir, historySegmentName(i))
		f, err := openAuditHistorySegment(path)
		if err != nil {
			return err
		}
		start := len(h.rows)
		st, err := h.loadHistoryRows(f, path)
		if err != nil {
			f.Close()
			return err
		}
		digest, err := historyDigest(f, st)
		f.Close()
		if err != nil || seal.SHA256 != digest || seal.Bytes != st.Size() || seal.Rows != len(h.rows)-start {
			return errSecurityHistory
		}
		var receipt os.FileInfo
		if h.archiveFirst >= 0 && i >= h.archiveFirst {
			proof, info, err := historyReadSeal(filepath.Join(dir, historyTransitionName(i)), i)
			if err != nil || proof != seal {
				return errSecurityHistory
			}
			receipt = info
		}
		h.archives = append(h.archives, historyArchiveObservation{seal, st, meta, receipt})
		h.archivedBytes += seal.Bytes
		h.archivedRows += seal.Rows
	}
	return nil
}
func (h *securityHistory) checkArchiveCustody() error {
	marker, err := h.clockMarker()
	if err != nil || marker != h.expectedArchiveMarker() {
		return errSecurityHistory
	}
	dir := filepath.Dir(h.path)
	if err = historyArchiveInventory(dir, len(h.archives), h.archiveFirst, false); err != nil {
		return err
	}
	return historyCheckArchiveObservations(dir, h.archives)
}

func historyCheckArchiveObservations(dir string, archives []historyArchiveObservation) error {
	for i, a := range archives {
		data, e := os.Lstat(filepath.Join(dir, historySegmentName(i)))
		meta, m := os.Lstat(filepath.Join(dir, historySealName(i)))
		if e != nil || m != nil || !validSecurityHistoryFile(data) || !validSecurityHistoryFile(meta) || !sameAuditHistoryObservation(a.data, data) || !sameAuditHistoryObservation(a.metadata, meta) {
			return errSecurityHistory
		}
		if a.receipt != nil {
			proof, e := os.Lstat(filepath.Join(dir, historyTransitionName(i)))
			if e != nil || !validSecurityHistoryFile(proof) || !sameAuditHistoryObservation(a.receipt, proof) {
				return errSecurityHistory
			}
		}
	}
	return nil
}

// Caller holds writer mutex. Publish a durable intent before any transition
// mutation. A complete, verified intent can be resumed on the next open.
func (h *securityHistory) rotateHistory() error {
	index := len(h.archives)
	if !historyRuntimeAllowed(filepath.Dir(h.path)) || index+1 >= securityHistorySegments || h.bytes <= 0 || len(h.rows) <= h.archivedRows || h.checkArchiveCustody() != nil || h.checkVisibilityClock() != nil {
		return errSecurityHistory
	}
	st, err := h.file.Stat()
	named, e := os.Lstat(h.path)
	if err != nil || e != nil || !validSecurityHistoryFile(st) || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(h.observed, st) || !sameAuditHistoryObservation(st, named) || st.Size() != h.bytes {
		return errSecurityHistory
	}
	digest, err := historyDigest(h.file, st)
	if err != nil {
		return err
	}
	seal := historyArchiveSeal{1, index, h.bytes, len(h.rows) - h.archivedRows, digest}
	dir := filepath.Dir(h.path)
	raw, _ := json.Marshal(seal)
	if !historyRuntimeAllowed(dir) {
		return errSecurityHistory
	}
	f, err := historyCreateFile(filepath.Join(dir, historyTransitionName(index)), append(raw, '\n'))
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	first := h.archiveFirst
	if first < 0 {
		first = index
	}
	meta, receipt, err := h.finishArchiveTransition(index, first, seal, st, h.archives)
	if err != nil {
		return err
	}
	next := filepath.Join(dir, historySegmentName(index+1))
	nf, err := openSecurityHistoryFile(next)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			nf.Close()
		}
	}()
	ns, err := nf.Stat()
	nn, e := os.Lstat(next)
	if err != nil || e != nil || !validSecurityHistoryFile(ns) || ns.Size() != 0 || !sameAuditHistoryObservation(ns, nn) {
		return errSecurityHistory
	}
	h.archiveFirst = first
	h.archives = append(h.archives, historyArchiveObservation{seal, st, meta, receipt})
	h.archivedRows += seal.Rows
	h.archivedBytes += seal.Bytes
	if err = h.checkArchiveCustody(); err != nil {
		return err
	}
	if err = h.file.Close(); err != nil {
		return err
	}
	h.file, h.path, h.observed, h.bytes = nf, next, ns, 0
	ok = true
	return nil
}

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// R10 retains each immutable transition receipt. The v2 lock marker binds
// the first R10 ordinal so missing receipts cannot be mistaken for legacy R9.
func historyTransitionName(i int) string { return fmt.Sprintf("events.%04d.transition", i) }
func historyV2Marker(active, first int) string {
	return fmt.Sprintf("%sarchive-v2:%d:%d\n", historyClockMarker, active, first)
}
func historyParseMarker(marker string) (int, int, bool) {
	if i, ok := historyMarkerIndex(marker); ok {
		return i, -1, true
	}
	for i := 1; i < securityHistorySegments; i++ {
		for first := 0; first < i; first++ {
			if marker == historyV2Marker(i, first) {
				return i, first, true
			}
		}
	}
	return 0, -1, false
}
func (h *securityHistory) expectedArchiveMarker() string {
	if h.archiveFirst >= 0 {
		return historyV2Marker(len(h.archives), h.archiveFirst)
	}
	return historyMarkerFor(len(h.archives))
}

// The only repair allowed is completing a transition whose intent is intact,
// whose preceding custody and clock are valid, and whose next file is absent
// or empty. Never replay a batch, modify evidence, or repair a committed gap.
func (h *securityHistory) recoverArchiveTransition(index int) (int, error) {
	dir := filepath.Dir(h.path)
	intent := filepath.Join(dir, historyTransitionName(index))
	if _, err := os.Lstat(intent); os.IsNotExist(err) {
		return index, historyArchiveInventory(dir, index, h.archiveFirst, false)
	} else if err != nil {
		return index, err
	}
	if index+1 >= securityHistorySegments || historyArchiveInventory(dir, index, h.archiveFirst, true) != nil {
		return index, errSecurityHistory
	}
	if _, _, err := readHistoryClock(filepath.Join(dir, historyClockFile)); err != nil {
		return index, errSecurityHistory
	}
	prior := &securityHistory{path: h.path, archiveFirst: h.archiveFirst}
	if err := prior.loadArchives(index); err != nil {
		return index, err
	}
	path := filepath.Join(dir, historySegmentName(index))
	f, err := openAuditHistorySegment(path)
	if err != nil {
		return index, err
	}
	defer f.Close()
	start := len(prior.rows)
	st, err := prior.loadHistoryRows(f, path)
	if err != nil {
		return index, err
	}
	digest, err := historyDigest(f, st)
	if err != nil {
		return index, err
	}
	seal := historyArchiveSeal{1, index, st.Size(), len(prior.rows) - start, digest}
	first := h.archiveFirst
	if first < 0 {
		first = index
	}
	if _, _, err = h.finishArchiveTransition(index, first, seal, st, prior.archives); err != nil {
		return index, err
	}
	h.archiveFirst = first
	h.archiveRecovered = true
	return index + 1, nil
}

// All existing phase artifacts must be verified before creating anything.
// Marker publication is last; once committed, missing data is never recreated.
func (h *securityHistory) finishArchiveTransition(index, first int, seal historyArchiveSeal, old os.FileInfo, prior []historyArchiveObservation) (os.FileInfo, os.FileInfo, error) {
	dir := filepath.Dir(h.path)
	fail := func() (os.FileInfo, os.FileInfo, error) { return nil, nil, errSecurityHistory }
	oldMarker := historyMarkerFor(index)
	if h.archiveFirst >= 0 {
		oldMarker = historyV2Marker(index, h.archiveFirst)
	}
	marker, err := h.clockMarker()
	if err != nil || marker != oldMarker || !historyRuntimeAllowed(dir) || historyArchiveInventory(dir, index, h.archiveFirst, true) != nil {
		return fail()
	}
	clockPath := filepath.Join(dir, historyClockFile)
	high, clockInfo, err := readHistoryClock(clockPath)
	if err != nil || historyCheckArchiveObservations(dir, prior) != nil {
		return fail()
	}
	intent := filepath.Join(dir, historyTransitionName(index))
	proof, receipt, err := historyReadSeal(intent, index)
	if err != nil || proof != seal {
		return fail()
	}
	oldPath := filepath.Join(dir, historySegmentName(index))
	named, err := os.Lstat(oldPath)
	if err != nil || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(old, named) {
		return fail()
	}
	sealPath := filepath.Join(dir, historySealName(index))
	next := filepath.Join(dir, historySegmentName(index+1))
	checked, meta, err := historyReadSeal(sealPath, index)
	missingSeal := os.IsNotExist(err)
	if !missingSeal && (err != nil || checked != seal) {
		return fail()
	}
	ns, err := os.Lstat(next)
	missingNext := os.IsNotExist(err)
	if !missingNext && (err != nil || missingSeal || !validSecurityHistoryFile(ns) || ns.Size() != 0) {
		return fail()
	}
	// Re-sync already present files: a process could have died before fsync.
	if !syncHistoryTransitionFile(intent, receipt) {
		return fail()
	}
	if missingSeal {
		if !historyRuntimeAllowed(dir) {
			return fail()
		}
		raw, _ := json.Marshal(seal)
		f, e := historyCreateFile(sealPath, append(raw, '\n'))
		if e != nil {
			return fail()
		}
		if f.Close() != nil {
			return fail()
		}
	}
	checked, meta, err = historyReadSeal(sealPath, index)
	if err != nil || checked != seal || !syncHistoryTransitionFile(sealPath, meta) {
		return fail()
	}
	if missingNext {
		if !historyRuntimeAllowed(dir) {
			return fail()
		}
		f, e := historyCreateFile(next, nil)
		if e != nil {
			return fail()
		}
		if f.Close() != nil {
			return fail()
		}
	}
	ns, err = os.Lstat(next)
	if err != nil || !validSecurityHistoryFile(ns) || ns.Size() != 0 || !syncHistoryTransitionFile(next, ns) {
		return fail()
	}
	named, err = os.Lstat(oldPath)
	if err != nil || !sameAuditHistoryObservation(old, named) || syncDeliveryDir(dir) != nil || !h.ownsLock() {
		return fail()
	}
	// Recheck every retained observation before the commit marker, including
	// the clock and the newly created evidence. No expensive full rehash per query.
	lastHigh, lastClock, e := readHistoryClock(clockPath)
	lastProof, lastReceipt, e2 := historyReadSeal(intent, index)
	lastSeal, lastMeta, e3 := historyReadSeal(sealPath, index)
	lastNext, e4 := os.Lstat(next)
	if e != nil || e2 != nil || e3 != nil || e4 != nil || !lastHigh.Equal(high) || !sameAuditHistoryObservation(clockInfo, lastClock) || lastProof != seal || lastSeal != seal || !sameAuditHistoryObservation(receipt, lastReceipt) || !sameAuditHistoryObservation(meta, lastMeta) || !sameAuditHistoryObservation(ns, lastNext) || historyArchiveInventory(dir, index, h.archiveFirst, true) != nil || historyCheckArchiveObservations(dir, prior) != nil {
		return fail()
	}
	// A torn/invalid marker is never guessed or rewritten on recovery.
	newMarker := historyV2Marker(index+1, first)
	if !historyRuntimeAllowed(dir) {
		return fail()
	}
	if err = h.writeHistoryMarker(newMarker, h.governanceBound); err != nil {
		return fail()
	}
	if marker, err = h.clockMarker(); err != nil || marker != newMarker || !historyRuntimeAllowed(dir) {
		return fail()
	}
	return meta, receipt, nil
}
func syncHistoryTransitionFile(path string, expected os.FileInfo) bool {
	f, err := openAuditHistorySegment(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !validSecurityHistoryFile(st) || !sameAuditHistoryObservation(expected, st) || f.Sync() != nil {
		return false
	}
	named, err := os.Lstat(path)
	return err == nil && sameAuditHistoryObservation(st, named)
}

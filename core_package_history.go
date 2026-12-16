package main

import (
	"os"
	"path/filepath"
	"time"
)

// Offline target compatibility for the existing committed history namespace.
// Reuses the runtime decoders without opening a writer, repairing a transition,
// initializing a clock, or advancing retention. Caller holds maintenance custody.
func verifyPackageHistoryDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return errSecurityHistory
	}
	ds, e := os.Stat(dir)
	if e != nil || !ds.IsDir() || ds.Mode().Perm() != 0700 || !securityHistoryOwned(ds) {
		return errSecurityHistory
	}
	lock, e := lockExistingEvidence(filepath.Join(dir, "history.lock"))
	if e != nil {
		return e
	}
	defer lock.Close()
	h := &securityHistory{path: filepath.Join(dir, historySegmentName(0)), lock: lock, archiveFirst: -1}
	marker, e := h.clockMarker()
	if e != nil || marker == "" {
		return errSecurityHistory
	}
	active, first, ok := historyParseMarker(marker)
	if !ok {
		return errSecurityHistory
	}
	h.archiveFirst = first
	if historyArchiveInventory(dir, active, first, false) != nil || h.loadArchives(active) != nil {
		return errSecurityHistory
	}
	names := map[string]bool{"history.lock": true, historyClockFile: true}
	for i := 0; i <= active; i++ {
		names[historySegmentName(i)] = true
		if i < active {
			names[historySealName(i)] = true
			if first >= 0 && i >= first {
				names[historyTransitionName(i)] = true
			}
		}
	}
	h.path = filepath.Join(dir, historySegmentName(active))
	f, e := openAuditHistorySegment(h.path)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := h.loadHistoryRows(f, h.path)
	if e != nil {
		return e
	}
	h.observed = st
	high, clock, e := readHistoryClock(filepath.Join(dir, historyClockFile))
	if e != nil || high.After(time.Now().UTC()) {
		return errSecurityHistory
	}
	if h.governanceBound {
		for _, name := range []string{"retention-governance.v1", "retention-governance.journal", "retention-governance.head", "retention-governance.custody"} {
			names[name] = true
		}
		if e := verifyPackageGovernanceLocked(dir, h, marker); e != nil {
			return e
		}
		if h.receiptBound {
			s, _, _, e := readReceipts(h.receiptPath(receiptFile))
			if e != nil || h.checkReceiptCustody(s.Digest) != nil || h.verifyReceiptArchives(s, false) != nil {
				return errSecurityHistory
			}
			names[receiptFile], names[receiptCustodyFile] = true, true
			for i := range s.Archives {
				names[receiptArchiveName(i)] = true
			}
			g := &retentionGovernance{dir: dir}
			if g.load(false) != nil || evidenceReceiptSources(h, g, s) != nil {
				return errSecurityHistory
			}
		}
	}
	after, e := f.Stat()
	named, ne := os.Lstat(h.path)
	lastHigh, lastClock, ce := readHistoryClock(filepath.Join(dir, historyClockFile))
	if e != nil || ne != nil || ce != nil || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(st, named) || !lastHigh.Equal(high) || !sameAuditHistoryObservation(clock, lastClock) || evidenceExactNames(dir, names) != nil || h.checkArchiveCustody() != nil {
		return errSecurityHistory
	}
	return nil
}

// Active incident checkpoint is separate from notification/history admission.
// Validate the canonical existing image without starting the incident writer.
func verifyPackageIncidentDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return errSecurityHistory
	}
	ds, e := os.Stat(dir)
	if e != nil || !ds.IsDir() || ds.Mode().Perm() != 0700 || !securityHistoryOwned(ds) {
		return errSecurityHistory
	}
	names := map[string]bool{"incident.lock": true, "active.v1": true}
	if evidenceExactNames(dir, names) != nil {
		return errSecurityHistory
	}
	lp := filepath.Join(dir, "incident.lock")
	lock, e := lockExistingEvidence(lp)
	if e != nil {
		return e
	}
	defer lock.Close()
	ls, e := lock.Stat()
	if e != nil || ls.Size() != 0 {
		return errSecurityHistory
	}
	p := filepath.Join(dir, "active.v1")
	s, obs, e := readIncidentCheckpoint(p)
	if e != nil || s.High.After(time.Now().UTC()) {
		return errSecurityHistory
	}
	last, e := lock.Stat()
	named, ne := os.Lstat(lp)
	_, again, re := readIncidentCheckpoint(p)
	if e != nil || ne != nil || re != nil || !sameAuditHistoryObservation(ls, last) || !sameAuditHistoryObservation(ls, named) || !sameAuditHistoryObservation(obs, again) || evidenceExactNames(dir, names) != nil {
		return errSecurityHistory
	}
	return nil
}

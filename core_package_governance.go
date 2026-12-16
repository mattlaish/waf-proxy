package main

import (
	"os"
	"path/filepath"
	"strings"
)

// Managed captured history directory only. Reuse the canonical readers
// without invoking any live startup, recovery, initialization, or write.
func verifyPackageGovernanceDir(dir string) error {
	if !filepath.IsAbs(dir) {
		return errSecurityHistory
	}
	// The managed package caller supplies an inherited directory FD.
	// Stat follows only this caller-held descriptor; all children use the
	// existing private, no-follow retention/evidence file readers.
	ds, e := os.Stat(dir)
	if e != nil || !ds.IsDir() || ds.Mode().Perm() != 0700 || !securityHistoryOwned(ds) {
		return errSecurityHistory
	}
	lock, e := lockExistingEvidence(filepath.Join(dir, "history.lock"))
	if e != nil {
		return e
	}
	defer lock.Close()
	h := &securityHistory{path: filepath.Join(dir, "events.jsonl"), lock: lock}
	marker, e := h.clockMarker()
	if e != nil || marker == "" || !h.governanceBound {
		return errSecurityHistory
	}
	return verifyPackageGovernanceLocked(dir, h, marker)
}

// Caller holds the existing history lock; share the committed-state decoder.
func verifyPackageGovernanceLocked(dir string, h *securityHistory, marker string) error {
	g := &retentionGovernance{dir: dir}
	c, ci, e := g.readCustody()
	if e != nil || c.Pending != "" || g.load(false) != nil || c.Head != g.view.Head {
		return errSecurityHistory
	}
	g.custody, g.custodyInfo = c, ci
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "retention-governance.") &&
			name != "retention-governance.v1" && name != "retention-governance.journal" &&
			name != "retention-governance.head" && name != "retention-governance.custody" {
			return errSecurityHistory
		}
		if strings.HasPrefix(name, ".retention-meta-") || name == receiptStageFile {
			return errSecurityHistory
		}
		if strings.HasPrefix(name, "preservation-receipts.") && !h.receiptBound {
			return errSecurityHistory
		}
		if strings.HasPrefix(name, "preservation-receipts.") && name != receiptFile && name != receiptCustodyFile && !strings.HasPrefix(name, receiptArchivePrefix) {
			return errSecurityHistory
		}
	}
	if h.receiptBound {
		if !h.receiptCustodyBound {
			return errSecurityHistory
		}
		s, _, raw, e := readReceipts(h.receiptPath(receiptFile))
		if e != nil || len(raw) == 0 {
			return errSecurityHistory
		}
		rc, ri, e := h.readReceiptCustody()
		if e != nil || rc.Pending != "" || rc.Head != s.Digest || h.verifyReceiptArchives(s, false) != nil {
			return errSecurityHistory
		}
		h.receiptCustody, h.receiptCustodyInfo = rc, ri
		if h.checkReceiptCustody(s.Digest) != nil {
			return errSecurityHistory
		}
		// Validate exact references to the retained governance heads; full
		// source segment and Admin Audit matching remain the evidence checker.
		heads := map[string]bool{}
		for _, r := range g.view.Revisions {
			heads[r.Digest] = true
		}
		for _, p := range s.Records {
			if !heads[p.Head] {
				return errSecurityHistory
			}
		}
	}
	if g.load(true) != nil || g.checkCustody() != nil {
		return errSecurityHistory
	}
	again, e := h.clockMarker()
	if e != nil || again != marker {
		return errSecurityHistory
	}
	return nil
}

package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
)

// Version 1 is byte-compatible with existing catalogs. Version 2 represents
// exactly one explicitly approved expansion. No segment is removed or renamed.
func (c auditCatalog) segmentLimit() int {
	if c.Version == 2 {
		return expandedAdminAuditSegments
	}
	return adminAuditSegments
}

func auditCatalogSHA(c auditCatalog) string {
	return fmt.Sprintf("%x", sha256.Sum256(auditCatalogRaw(c)))
}

func validAuditCapacityCatalog(c auditCatalog) bool {
	switch c.Version {
	case 1:
		return c.ExpansionFrom == "" && c.ExpansionSeals == 0
	case 2:
		if !scopeDigest(c.ExpansionFrom) || c.ExpansionSeals < 0 || c.ExpansionSeals >= adminAuditSegments || c.ExpansionSeals > len(c.Seals) {
			return false
		}
		// Reconstruct the exact committed v1 predecessor from the retained prefix.
		old := auditCatalog{Version: 1, Legacy: c.Legacy, Seals: append([]string{}, c.Seals[:c.ExpansionSeals]...)}
		return auditCatalogSHA(old) == c.ExpansionFrom
	default:
		return false
	}
}

// Local service startup authority only; no browser mutation or new route.
// Refuse a requested migration before openAuditCatalog could repair or create
// anything. A repeated exact approval after migration is a read-only no-op.
func checkAuditExpansionRequest(path string, lock *os.File, expected string) error {
	if !scopeDigest(expected) || runtimeRestoreGuard(filepath.Join(filepath.Dir(path), "notification-outbox")) != nil {
		return errAuditCustody
	}
	raw, err := auditLockRaw(lock, path)
	if err != nil || len(raw) == 0 {
		return errAuditCustody
	}
	c, err := decodeAuditCatalog(raw)
	if err != nil || c.Pending != "" || auditCatalogNames(path, c) != nil {
		return errAuditCustody
	}
	if c.Version == 1 && auditCatalogSHA(c) == expected || c.Version == 2 && c.ExpansionFrom == expected {
		return nil
	}
	return errAuditCustody
}

// Caller holds the existing exclusive writer lock and persistMu, after the
// normal full startup scan. Only metadata changes; all evidence bytes survive.
func expandAuditCatalog(path string, lock *os.File, old auditCatalog, expected string, observed map[string]os.FileInfo) (auditCatalog, error) {
	if old.Version != 1 || old.Pending != "" || auditCatalogSHA(old) != expected || len(observed) != len(old.paths(path)) {
		return old, errAuditCustody
	}
	if err := checkAuditExpansionRequest(path, lock, expected); err != nil {
		return old, err
	}
	for _, p := range old.paths(path) {
		st := observed[p]
		if st == nil || !syncAuditSegment(p, st) {
			return old, errAuditCustody
		}
	}
	if err := syncDeliveryDir(filepath.Dir(path)); err != nil {
		return old, err
	}
	for _, p := range old.paths(path) {
		st, err := checkedAuditFile(p)
		if err != nil || !sameAuditHistoryObservation(st, observed[p]) {
			return old, errAuditCustody
		}
	}
	if err := auditCatalogNames(path, old); err != nil {
		return old, err
	}
	next := old
	next.Version = 2
	next.ExpansionFrom = expected
	next.ExpansionSeals = len(old.Seals)
	if !validAuditCapacityCatalog(next) {
		return old, errAuditCustody
	}
	if err := checkAuditExpansionRequest(path, lock, expected); err != nil {
		return old, err
	}
	if err := writeAuditCatalog(lock, path, auditCatalogRaw(old), next); err != nil {
		return old, err
	}
	raw, err := auditLockRaw(lock, path)
	if err != nil || !bytes.Equal(raw, auditCatalogRaw(next)) || auditCatalogNames(path, next) != nil {
		return old, errAuditCustody
	}
	for _, p := range next.paths(path) {
		st, err := checkedAuditFile(p)
		if err != nil || !sameAuditHistoryObservation(st, observed[p]) {
			return old, errAuditCustody
		}
	}
	return next, nil
}

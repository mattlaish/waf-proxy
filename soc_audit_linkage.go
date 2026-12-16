package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

// Observe the original reserved Audit terminals for linked operations, using
// the existing bounded retained scanner. Unlinked v1 operations are legacy
// history, never inferred audited. No row is appended or synthesized here.
func confirmLinkedSOCAudit(ctx context.Context, a *auditLog, j socJournal) error {
	if _, err := projectSOC(j); err != nil {
		return errSecurityHistory
	}
	type expected struct {
		op     socOperation
		detail string
	}
	wanted := map[string]expected{}
	byDetail := map[string]string{}
	for _, op := range j.Operations {
		if op.AuditEventID == "" {
			continue
		}
		detail, err := socAuditDetail(op)
		if err != nil {
			return errSecurityHistory
		}
		wanted[op.AuditEventID] = expected{op, detail}
		byDetail["soc."+op.Change.Action+"\x00"+detail] = op.AuditEventID
	}
	if len(wanted) == 0 {
		return nil
	}
	if a == nil || !a.persistMu.TryLock() {
		return errSecurityHistory
	}
	defer a.persistMu.Unlock()
	if a.persistLock == nil || !a.persistenceRequested {
		return errSecurityHistory
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	seen := map[string]bool{}
	observed := map[string]os.FileInfo{}
	err := a.scanAuditEvidence(ctx, true, func(_ string, line []byte) error {
		var row auditEntry
		if json.Unmarshal(line, &row) != nil || row.Time == "" || row.Action == "" {
			return errSecurityHistory
		}
		if row.EventID != "" {
			raw, e := json.Marshal(row)
			if e != nil || !bytes.Equal(raw, line) || !validDeliveryEventID(row.EventID) {
				return errSecurityHistory
			}
		}
		if id, ok := byDetail[row.Action+"\x00"+row.Detail]; ok && id != row.EventID {
			return errSecurityHistory
		}
		if w, ok := wanted[row.EventID]; ok {
			at, e := time.Parse(time.RFC3339Nano, row.CreatedAt)
			if seen[row.EventID] || e != nil || at.Before(w.op.At) || row.User != w.op.Actor || !validPolicyReviewAudit(row, "soc."+w.op.Change.Action, w.detail) {
				return errSecurityHistory
			}
			seen[row.EventID] = true
		}
		return nil
	}, func(path string, st os.FileInfo) { observed[path] = st })
	if err != nil || len(seen) != len(wanted) {
		return errSecurityHistory
	}
	for path, st := range observed {
		if ctx.Err() != nil || !syncAuditSegment(path, st) {
			return errSecurityHistory
		}
	}
	if syncDeliveryDir(filepath.Dir(a.persistPath)) != nil || ctx.Err() != nil || a.auditCatalogReady() != nil || a.checkAuditSealedObservations() != nil {
		return errSecurityHistory
	}
	for path, st := range observed {
		named, e := checkedAuditFile(path)
		if e != nil || !sameAuditHistoryObservation(st, named) {
			return errSecurityHistory
		}
	}
	return nil
}

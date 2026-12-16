package main

// R20: explicit historical local-report reconciliation, never export adoption.
// Reuse the R17 transaction and lock order. No original audit is replayed.
import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"
)

type auditReconcileRequest struct {
	Bundle           string `json:"bundle_sha256"`
	EventID          string `json:"event_id"`
	AuditSHA         string `json:"audit_sha256"`
	ExpectedRegistry string `json:"expected_registry"`
	Ticket           string `json:"ticket"`
	Reason           string `json:"reason"`
}
type auditReconcileCandidate struct {
	Bundle           string `json:"bundle_sha256"`
	EventID          string `json:"event_id"`
	PreparationID    string `json:"preparation_event_id"`
	AuditSHA         string `json:"audit_sha256"`
	ExpectedRegistry string `json:"expected_registry"`
	State            string `json:"state"`
	External         string `json:"external_receipt"`
}

func decodeAuditReconcile(raw []byte) (auditReconcileRequest, error) {
	var q auditReconcileRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return q, errRetentionInput
	}
	seen := map[string]bool{}
	for d.More() {
		t, e = d.Token()
		k, ok := t.(string)
		if e != nil || !ok || seen[k] {
			return q, errRetentionInput
		}
		seen[k] = true
		var dest *string
		switch k {
		case "bundle_sha256":
			dest = &q.Bundle
		case "event_id":
			dest = &q.EventID
		case "audit_sha256":
			dest = &q.AuditSHA
		case "expected_registry":
			dest = &q.ExpectedRegistry
		case "ticket":
			dest = &q.Ticket
		case "reason":
			dest = &q.Reason
		default:
			return q, errRetentionInput
		}
		if d.Decode(dest) != nil {
			return q, errRetentionInput
		}
	}
	if t, e = d.Token(); e != nil || t != json.Delim('}') || d.Decode(new(any)) != io.EOF || len(seen) != 6 || !scopeDigest(q.Bundle) || !scopeDigest(q.AuditSHA) || !scopeDigest(q.ExpectedRegistry) || !validDeliveryEventID(q.EventID) || !validReviewReason(q.Ticket, q.Reason) {
		return q, errRetentionInput
	}
	return q, nil
}

// Called with h.mu. Refuse pending/missing/unbound registry, never initialize
// or implicitly recover it as a side effect of reconciliation.
func (h *securityHistory) reconciliationSnapshot() (receiptSnapshot, []byte, error) {
	if !h.receiptBound || !h.receiptCustodyBound {
		return receiptSnapshot{}, nil, errRetentionConflict
	}
	c, _, e := h.readReceiptCustody()
	if e != nil || c.Pending != "" {
		return receiptSnapshot{}, nil, errAuditCustody
	}
	return h.loadReceipts(time.Now().UTC(), false)
}

// All retained evidence is scanned under the existing audit lock. Refuse
// ambiguous identities, invalid rows, competing local assertions, or a missing
// original preparation. Require canonical modern records to reject ambiguous JSON identities.
func exactOrphanReport(ctx context.Context, a *auditLog, p preservationReceipt, id, actor string, proof *auditEntry) (auditEntry, error) {
	var found auditEntry
	if a == nil || !a.persistMu.TryLock() {
		return found, errAuditCustody
	}
	defer a.persistMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	prepCount, idCount, localCount, proofCount := 0, 0, 0, 0
	matchedPaths := map[string]bool{}
	observed := map[string]os.FileInfo{}
	e := a.scanAuditEvidence(ctx, true, func(path string, line []byte) error {
		var row auditEntry
		if json.Unmarshal(line, &row) != nil || row.Time == "" || row.Action == "" || (row.EventID != "" && !validDeliveryEventID(row.EventID)) {
			return errAuditCustody
		}
		if row.Action == "retention_preservation.local_receipt_reported" && row.Detail == p.localDetail() {
			localCount++
		}
		if row.EventID != "" {
			raw, _ := json.Marshal(row)
			if !bytes.Equal(raw, line) {
				return errAuditCustody
			}
		}
		if row.EventID == p.Preparation.EventID {
			prepCount++
			matchedPaths[path] = true
			if receiptAuditSHA(row) != p.PreparationSHA {
				return errAuditCustody
			}
		}
		if row.EventID == id {
			idCount++
			matchedPaths[path] = true
			found = row
		}
		if proof != nil && row.EventID == proof.EventID {
			proofCount++
			matchedPaths[path] = true
			if row != *proof {
				return errAuditCustody
			}
		}
		return nil
	}, func(path string, st os.FileInfo) { observed[path] = st })
	if e != nil {
		return auditEntry{}, e
	}
	if prepCount != 1 || idCount != 1 || localCount != 1 || found.User != actor || !validReceiptAudit(found, "retention_preservation.local_receipt_reported", p.localDetail()) {
		return auditEntry{}, errRetentionConflict
	}
	p.Local = &found
	if !p.valid() {
		return auditEntry{}, errRetentionConflict
	}
	// Preview is read-only. Before publication, confirm the original records
	// and the independent preparation together under the retained audit lock.
	if proof != nil {
		if proofCount != 1 || proof.EventID == id || proof.EventID == p.Preparation.EventID || !validReceiptAudit(*proof, "retention_preservation.reconciliation_prepared", proof.Detail) {
			return auditEntry{}, errAuditCustody
		}
		for path := range matchedPaths {
			if ctx.Err() != nil || !syncAuditSegment(path, observed[path]) {
				return auditEntry{}, errAuditCustody
			}
		}
		if syncDeliveryDir(filepath.Dir(a.persistPath)) != nil || a.auditCatalogReady() != nil || a.checkAuditSealedObservations() != nil {
			return auditEntry{}, errAuditCustody
		}
		for path, prior := range observed {
			named, err := checkedAuditFile(path)
			if err != nil || !sameAuditHistoryObservation(prior, named) || !securityHistoryOwned(named) {
				return auditEntry{}, errAuditCustody
			}
		}
		if ctx.Err() != nil {
			return auditEntry{}, errAuditCustody
		}
	}
	return found, nil
}
func (h *securityHistory) reconcileAuditReport(ctx context.Context, a *auditLog, q auditReconcileRequest, actor string, commit bool, authorized func() bool) (auditReconcileCandidate, error) {
	var v auditReconcileCandidate
	if h == nil || !h.mu.TryLock() {
		return v, errAuditCustody
	}
	defer h.mu.Unlock()
	if !validPolicyReviewActor(actor) || !authorized() || ctx.Err() != nil {
		return v, errRetentionDenied
	}
	s, old, e := h.reconciliationSnapshot()
	if e != nil {
		return v, e
	}
	i := receiptIndex(s, q.Bundle)
	if i < 0 {
		return v, errRetentionConflict
	}
	p := s.Records[i]
	for j, r := range s.Records {
		if r.Preparation.EventID == q.EventID || (j != i && r.Local != nil && r.Local.EventID == q.EventID) {
			return v, errRetentionConflict
		}
	}
	v = auditReconcileCandidate{Bundle: p.Bundle, EventID: q.EventID, PreparationID: p.Preparation.EventID, ExpectedRegistry: s.Digest, External: "not_verified", State: "candidate"}
	if p.Local != nil {
		if p.Local.EventID != q.EventID || p.Local.User != actor || (commit && receiptAuditSHA(*p.Local) != q.AuditSHA) {
			return v, errRetentionConflict
		}
		v.AuditSHA = receiptAuditSHA(*p.Local)
		v.State = "already_linked"
		return v, nil
	}
	if commit && (!validReviewReason(q.Ticket, q.Reason) || q.ExpectedRegistry != s.Digest) {
		return v, errRetentionConflict
	}
	found, e := exactOrphanReport(ctx, a, p, q.EventID, actor, nil)
	if e != nil {
		return v, e
	}
	v.AuditSHA = receiptAuditSHA(found)
	if !commit {
		return v, nil
	}
	if q.AuditSHA != v.AuditSHA {
		return v, errRetentionConflict
	}
	if !authorized() || ctx.Err() != nil {
		return v, errRetentionDenied
	}
	// This is a preparation audit, not a claim of successful commit. A failure
	// after this append leaves evidence but cannot invent an applied receipt.
	detail, _ := json.Marshal(q)
	proof := a.addEntry(actor, "retention_preservation.reconciliation_prepared", string(detail))
	if !validReceiptAudit(proof, "retention_preservation.reconciliation_prepared", string(detail)) {
		return v, errAuditCustody
	}
	verified, e := exactOrphanReport(ctx, a, p, q.EventID, actor, &proof)
	if e != nil || verified != found {
		return v, errAuditCustody
	}
	if !authorized() || ctx.Err() != nil {
		return v, errRetentionDenied
	}
	p.Local = &verified
	s.Records[i] = p
	if e = h.saveReceipts(s, old); e != nil {
		return v, e
	}
	v.ExpectedRegistry = h.receiptDigest
	v.State = "linked"
	return v, nil
}

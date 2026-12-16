package main

import (
	"context"
	"encoding/json"
	"time"
)

// R19 diagnostics only, never adoption. h.mu -> a.persistMu matches the
// existing preparation/report transaction order. Exact record identity and
// digest matching; an absent index reference is not proof of an orphan.
type auditOrphanDiagnostics struct {
	Coverage              string   `json:"coverage"`
	RegistryReferences    int      `json:"registry_references"`
	ExactReferences       int      `json:"exact_references"`
	MissingReferences     int      `json:"missing_references"`
	ConflictingReferences int      `json:"conflicting_references"`
	UnindexedRows         int      `json:"unindexed_rows"`
	UnindexedEventIDs     []string `json:"unindexed_event_ids"`
	UnindexedIDsTruncated bool     `json:"unindexed_ids_truncated"`
	InvalidRows           int      `json:"invalid_rows"`
	Reconciliation        string   `json:"reconciliation"`
	ExternalReceipt       string   `json:"external_receipt"`
}

func (h *securityHistory) auditOrphanView(ctx context.Context, a *auditLog) (auditOrphanDiagnostics, error) {
	var zero auditOrphanDiagnostics
	if h == nil || a == nil || !h.mu.TryLock() {
		return zero, errAuditCustody
	}
	defer h.mu.Unlock()
	if h.receiptBound {
		if !h.receiptCustodyBound {
			return zero, errAuditCustody
		}
		c, _, e := h.readReceiptCustody()
		if e != nil || c.Pending != "" {
			return zero, errAuditCustody
		}
	}
	s, _, e := h.loadReceipts(time.Now().UTC(), false)
	if e != nil {
		return zero, e
	}
	if !a.persistMu.TryLock() {
		return zero, errAuditCustody
	}
	defer a.persistMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	v := auditOrphanDiagnostics{Coverage: "local_retained_admin_and_current_receipt_registry", UnindexedEventIDs: []string{}, Reconciliation: "diagnostic_only", ExternalReceipt: "not_verified"}
	type match struct {
		digest       string
		exact, other int
	}
	refs := map[string]*match{}
	for _, p := range s.Records {
		refs[p.Preparation.EventID] = &match{digest: p.PreparationSHA}
		if p.Local != nil {
			refs[p.Local.EventID] = &match{digest: receiptAuditSHA(*p.Local)}
		}
		if p.ExternalSignature != nil {
			e := p.ExternalSignature.Audit
			refs[e.EventID] = &match{digest: receiptAuditSHA(e)}
		}
	}
	v.RegistryReferences = len(refs)
	// Track only referenced identities and at most 200 candidate IDs; count rows,
	// not unique unmatched IDs. Pre-R16 preparations are indistinguishable here.
	seen := map[string]bool{}
	e = a.scanAuditEvidence(ctx, true, func(_ string, line []byte) error {
		var row auditEntry
		if json.Unmarshal(line, &row) != nil || row.Time == "" || row.Action == "" || (row.EventID != "" && !validDeliveryEventID(row.EventID)) {
			v.InvalidRows++
			return nil
		}
		if m := refs[row.EventID]; m != nil {
			if receiptAuditSHA(row) == m.digest {
				m.exact++
			} else {
				m.other++
			}
			return nil
		}
		if (row.Action == "retention_preservation.export_prepared" || row.Action == "retention_preservation.local_receipt_reported" || row.Action == externalPreservationAction) && validReceiptAudit(row, row.Action, row.Detail) {
			v.UnindexedRows++
			if !seen[row.EventID] {
				if len(v.UnindexedEventIDs) < 200 {
					v.UnindexedEventIDs = append(v.UnindexedEventIDs, row.EventID)
					seen[row.EventID] = true
				} else {
					v.UnindexedIDsTruncated = true
				}
			}
		}
		return nil
	}, nil)
	if e != nil {
		return zero, e
	}
	for _, m := range refs {
		switch {
		case m.exact == 1 && m.other == 0:
			v.ExactReferences++
		case m.exact == 0 && m.other == 0:
			v.MissingReferences++
		default:
			v.ConflictingReferences++
		}
	}
	return v, nil
}

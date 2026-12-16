package main

// R30: bounded deletion rehearsal for complete eligible batches in the
// unsealed local journal. This planner never mutates evidence or starts Runtime.
import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"time"
)

const retentionRehearsalSchema = "waf.retention.rehearsal.v1"

type retentionRehearsalPlan struct {
	Schema         string    `json:"schema"`
	ActiveSegment  *int      `json:"active_segment,omitempty"`
	Head           string    `json:"policy_head"`
	Days           int       `json:"policy_days"`
	AsOf           time.Time `json:"as_of"`
	Cutoff         time.Time `json:"cutoff"`
	Source         string    `json:"source_sha256"`
	Bytes          int64     `json:"source_bytes"`
	Rows           int       `json:"rows"`
	Batches        int       `json:"batches"`
	RemoveBitmap   string    `json:"remove_bitmap"`
	SelectionSHA   string    `json:"selection_sha256"`
	RemovedBatches int       `json:"removed_batches"`
	RemovedRows    int       `json:"removed_rows"`
	RemovedBytes   int64     `json:"removed_bytes"`
	DerivedSHA     string    `json:"derived_sha256"`
	Eligible       bool      `json:"eligible"`
	Held           int       `json:"held_rows"`
	NonExpired     int       `json:"nonexpired_rows"`
	Protected      int       `json:"protected_rows"`
	Reasons        []string  `json:"reasons"`
	Activation     string    `json:"activation"`
	Scope          string    `json:"scope"`
}

func planEvidenceRetention(root string) (retentionRehearsalPlan, error) {
	var plan retentionRehearsalPlan
	_, err := verifyEvidenceProfileRetention(root, true, &plan, false)
	if err != nil {
		return retentionRehearsalPlan{}, err
	}
	return plan, nil
}

func planMetadataRetention(root string) (retentionRehearsalPlan, error) {
	var plan retentionRehearsalPlan
	_, err := verifyEvidenceProfileRetention(root, true, &plan, true)
	if err != nil {
		return retentionRehearsalPlan{}, err
	}
	return plan, nil
}

// Called under the exact existing History/Audit/Incident/Outbox admission locks.
// A receipt source covers a full historical prefix: do not rewrite it, even if
// all of its rows appear expired. No inference from receiver assertion or TTL.
func retentionRehearsal(h *securityHistory, v retentionView, evidence evidenceAdmission, preservationAudit bool, high, now time.Time, reclaim bool) (retentionRehearsalPlan, error) {
	p := retentionRehearsalPlan{Schema: retentionRehearsalSchema, Head: v.Head, Days: v.PolicyDays, AsOf: now, Rows: len(h.rows) - h.archivedRows, Bytes: h.bytes, Reasons: []string{}, Activation: "not_approved", Scope: "isolated_unsealed_metadata_batches_only"}
	if reclaim {
		index := len(h.archives)
		p.ActiveSegment = &index
		p.Schema = "waf.retention.reclaim.v1"
		p.Scope = "offline_active_metadata_batches_only"
	}
	if !retentionDaysValid(v.PolicyDays) || now.IsZero() || now.Before(high) || (len(v.Revisions) > 0 && now.Before(v.Revisions[len(v.Revisions)-1].At)) {
		return p, errEvidenceAdmission
	}
	p.Cutoff = now.Add(-time.Duration(v.PolicyDays) * 24 * time.Hour)
	deny := func(s string) { p.Reasons = append(p.Reasons, s) }
	explicit := false
	for _, r := range v.Revisions {
		if r.Change.Action == "set_policy" {
			explicit = true
		}
	}
	if !explicit {
		deny("policy_not_explicitly_set")
	}
	if len(h.archives) != 0 && !reclaim {
		deny("sealed_history_present")
	}
	if h.receiptBound || evidence.ReceiptRecords != 0 || evidence.UnindexedRows != 0 || preservationAudit {
		deny("preservation_evidence_present")
	}
	if evidence.HistoricalUnknownTime != 0 {
		deny("uncertain_audit_time")
	}
	d := evidence.Delivery
	if d == nil || d.ActiveIncidents != 0 || d.PendingUncertain != 0 || d.IncidentConfigured || d.RetainedAccepted != 0 || d.RetainedRefused != 0 || d.RetainedExpired != 0 || d.RetainedReceiverAssertions != 0 || d.TransportAccepted != 0 || d.TerminalRefused != 0 || d.Expired != 0 || d.ReceiverAssertions != 0 {
		deny("incident_or_delivery_evidence_present")
	}
	if p.Rows == 0 {
		deny("empty_history")
	}
	// Any global blocker prohibits selection of every batch. Row-level protection
	// does not prevent selecting an unrelated eligible complete batch.
	globallyAllowed := len(p.Reasons) == 0
	held := retentionHeldPredicate(v)
	seen := map[string]int{}
	for _, row := range h.rows {
		if row.event.RequestID != "" {
			seen[row.event.RequestID]++
		}
	}
	reader := bufio.NewReaderSize(io.NewSectionReader(h.file, 0, h.bytes), securityHistoryLine+1)
	source, derived := sha256.New(), sha256.New()
	var bitmap []byte
	var readBytes int64
	rows := 0
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil || len(line) >= securityHistoryLine {
			return retentionRehearsalPlan{}, errEvidenceAdmission
		}
		var b securityHistoryBatch
		if json.Unmarshal(line, &b) != nil || !validSecurityHistoryBatch(b) || rows+len(b.Events) > p.Rows {
			return retentionRehearsalPlan{}, errEvidenceAdmission
		}
		rows += len(b.Events)
		readBytes += int64(len(line))
		source.Write(line)
		remove := globallyAllowed
		for _, e := range b.Events {
			if held(e) {
				p.Held++
				remove = false
			}
			if e.OccurredAt == nil || !e.OccurredAt.Before(p.Cutoff) {
				p.NonExpired++
				remove = false
			}
			// Keep suspicious, incomplete, correlated and duplicated request evidence.
			if e.Kind != "access" || e.RequestID == "" || seen[e.RequestID] != 1 || e.IncidentID != "" || e.EventID != "" || e.HTTPStatus < 200 || e.HTTPStatus >= 400 || e.SecurityBlock || e.RulesTruncated || !e.CorazaObserved || b.Binding == "" || b.Epoch == "" {
				p.Protected++
				remove = false
			}
		}
		if p.Batches%8 == 0 {
			bitmap = append(bitmap, 0)
		}
		if remove {
			bitmap[p.Batches/8] |= 1 << uint(p.Batches%8)
			p.RemovedBatches++
			p.RemovedRows += len(b.Events)
			p.RemovedBytes += int64(len(line))
		} else {
			derived.Write(line)
		}
		p.Batches++
	}
	if rows != p.Rows || readBytes != p.Bytes || p.Batches > securityHistoryRows {
		return retentionRehearsalPlan{}, errEvidenceAdmission
	}
	if p.RemovedBatches == 0 {
		if p.Held != 0 {
			deny("legal_hold")
		}
		if p.NonExpired != 0 {
			deny("nonexpired_rows")
		}
		if p.Protected != 0 {
			deny("protected_or_uncertain_rows")
		}
		deny("no_eligible_batches")
	}
	p.Source = hex.EncodeToString(source.Sum(nil))
	p.DerivedSHA = hex.EncodeToString(derived.Sum(nil))
	p.RemoveBitmap = base64.StdEncoding.EncodeToString(bitmap)
	p.SelectionSHA = preservationSHA(bitmap)
	st, err := h.file.Stat()
	named, nerr := os.Lstat(h.path)
	if err != nil || nerr != nil || !sameAuditHistoryObservation(h.observed, st) || !sameAuditHistoryObservation(st, named) || !h.ownsLock() || h.checkArchiveCustody() != nil {
		return retentionRehearsalPlan{}, errEvidenceAdmission
	}
	p.Eligible = len(p.Reasons) == 0 && p.RemovedBatches > 0
	return p, nil
}

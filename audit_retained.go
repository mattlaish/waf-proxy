package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"time"
)

// Read-only retained admin audit search. The writer lock protects against our
// own rotation/append. Files are not an authenticated external audit ledger.
// No file is created, rewritten, deleted, or mixed with the memory ring.
const retainedAuditCoverage = "local_retained_admin_segments_only"

type retainedAuditHealth struct {
	Segments                      int    `json:"segments"`
	Bytes                         int64  `json:"bytes"`
	ValidRows                     int    `json:"valid_rows"`
	InvalidRows                   int    `json:"invalid_rows"`
	UnknownTime                   int    `json:"unknown_time"`
	MissingEventIDs               int    `json:"missing_event_ids"`
	SealedSegments                int    `json:"sealed_segments"`
	SegmentLimit                  int    `json:"segment_limit"`
	WritingSegmentLimit           int    `json:"writing_segment_limit"`
	UnusedWritingSegments         int    `json:"unused_writing_segments"`
	CapacityExpanded              bool   `json:"capacity_expanded"`
	OrdinaryActiveHeadroom        int64  `json:"ordinary_active_headroom_bytes"`
	ActiveBytes                   int64  `json:"active_bytes"`
	ActiveLimit                   int64  `json:"active_byte_limit"`
	CapacityExhausted             bool   `json:"capacity_exhausted"`
	TerminalRecoveryReservedBytes int64  `json:"terminal_recovery_reserved_bytes"`
	CapacityExhaustedSemantics    string `json:"capacity_exhausted_semantics"`
	Custody                       string `json:"custody"`
	RotationRecovered             bool   `json:"rotation_recovered_on_open"`
	PhysicalDeletion              string `json:"physical_deletion"`
}

func (a *auditLog) searchRetained(ctx context.Context, q auditSearchQuery) (auditSearchResult, error) {
	bad := errors.New("retained audit unavailable")
	r := auditSearchResult{Schema: auditSearchSchema, Coverage: retainedAuditCoverage, ExternalReceipt: "not_verified", SnapshotConsistency: "local_writer_locked_segments", Events: []auditSearchEvent{}, Sources: []auditSearchSource{}, Limit: q.limit}
	if a == nil || q.limit < 1 || q.limit > auditSearchMaxLimit || !a.persistMu.TryLock() {
		return r, bad
	}
	defer a.persistMu.Unlock()
	if a.persistPath == "" || a.persistLock == nil || a.lastPersistError != "" {
		return r, bad
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	health := &retainedAuditHealth{SegmentLimit: a.auditCatalog.segmentLimit() + 1, WritingSegmentLimit: a.auditCatalog.segmentLimit(), UnusedWritingSegments: a.auditCatalog.segmentLimit() - len(a.auditCatalog.Seals) - 1, CapacityExpanded: a.auditCatalog.Version == 2, ActiveLimit: adminAuditRotateBytes, CapacityExhausted: a.auditCapacityFull, TerminalRecoveryReservedBytes: coreAuditRecoveryReserve, CapacityExhaustedSemantics: "ordinary_admission_exhausted_terminal_reserve_may_remain", Custody: "sealed_sha256_verified", PhysicalDeletion: "disabled", RotationRecovered: a.auditRecoveredOnOpen}
	err := a.scanAuditEvidence(ctx, true, func(path string, line []byte) error {
		var entry auditEntry
		if json.Unmarshal(line, &entry) != nil || entry.Time == "" || entry.Action == "" || (entry.EventID != "" && !validDeliveryEventID(entry.EventID)) {
			health.InvalidRows++
			return nil
		}
		health.ValidRows++
		v := auditSearchEvent{Kind: "admin_audit", OccurredAt: auditSearchTime(entry.CreatedAt), Actor: auditSearchLabel(entry.User), Action: auditSearchLabel(entry.Action), EventID: entry.EventID, Durability: "retained_file_observed"}
		if v.OccurredAt == nil {
			health.UnknownTime++
		}
		if v.EventID == "" {
			health.MissingEventIDs++
		}
		if !q.matches(v) {
			return nil
		}
		r.Matched++
		if q.masked {
			v.Actor = ""
		}
		pos := sort.Search(len(r.Events), func(i int) bool {
			existing := r.Events[i].OccurredAt
			return v.OccurredAt != nil && (existing == nil || v.OccurredAt.After(*existing))
		})
		if pos >= q.limit {
			return nil
		}
		if len(r.Events) < q.limit {
			r.Events = append(r.Events, auditSearchEvent{})
		}
		copy(r.Events[pos+1:], r.Events[pos:len(r.Events)-1])
		r.Events[pos] = v
		return nil
	}, func(path string, st os.FileInfo) {
		health.Segments++
		health.Bytes += st.Size()
		if path == a.activeAuditPath() {
			health.ActiveBytes = st.Size()
			if left := a.ordinaryAuditLimit() - st.Size(); left > 0 {
				health.OrdinaryActiveHeadroom = left
			}
		} else {
			health.SealedSegments++
		}
	})
	if err != nil {
		return auditSearchResult{}, bad
	}
	r.Retained = health
	r.Sources = append(r.Sources, auditSearchSource{Kind: "admin_audit", Available: true, SampleCount: health.ValidRows, UnknownTime: health.UnknownTime})
	r.Truncated = r.Matched > len(r.Events)
	if q.masked {
		r.Masking = "metadata_without_client_ip_or_actor"
	}
	return r, nil
}

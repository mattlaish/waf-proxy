package main

// R14: a bounded, masked metadata preservation projection. No deletion,
// source-file export, external receipt, or authority to change preservation.
import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"
)

const preservationSchema = "waf.retention.preservation.v1"
const preservationPayloadLimit = 36 << 20

type preservationSegment struct {
	Index       int    `json:"segment"`
	Sealed      bool   `json:"sealed"`
	SHA256      string `json:"source_sha256"`
	Bytes       int64  `json:"source_bytes"`
	Rows        int    `json:"rows"`
	Held        int    `json:"held_rows"`
	AgeEligible int    `json:"age_eligible_unheld_rows"`
	Other       int    `json:"other_rows"`
}
type preservationInventory struct {
	Schema           string                `json:"schema"`
	Head             string                `json:"head"`
	AsOf             time.Time             `json:"as_of"`
	PolicyDays       int                   `json:"policy_days"`
	Coverage         string                `json:"coverage"`
	PhysicalDeletion string                `json:"physical_deletion"`
	ExternalReceipt  string                `json:"external_receipt"`
	AdvisoryOnly     bool                  `json:"advisory_only"`
	CustodyState     string                `json:"custody_state"`
	Segments         []preservationSegment `json:"segments"`
}
type preservationRequest struct {
	Head    string `json:"expected_head"`
	Segment int    `json:"segment"`
	SHA256  string `json:"source_sha256"`
	Ticket  string `json:"ticket"`
	Reason  string `json:"reason"`
}
type preservationManifest struct {
	Schema           string              `json:"schema"`
	Head             string              `json:"head"`
	AsOf             time.Time           `json:"as_of"`
	PolicyDays       int                 `json:"policy_days"`
	Segment          preservationSegment `json:"segment"`
	Coverage         string              `json:"coverage"`
	Selection        string              `json:"selection"`
	Masking          string              `json:"masking"`
	PhysicalDeletion string              `json:"physical_deletion"`
	ExternalReceipt  string              `json:"external_receipt"`
	AdvisoryOnly     bool                `json:"advisory_only"`
	CustodyState     string              `json:"custody_state"`
	Actor            string              `json:"actor"`
	Ticket           string              `json:"ticket"`
	Reason           string              `json:"reason"`
	PayloadSHA256    string              `json:"payload_sha256"`
	PayloadBytes     int                 `json:"payload_bytes"`
	ExportedRows     int                 `json:"exported_rows"`
}
type preservationRow struct {
	Ordinal int              `json:"ordinal"`
	Event   auditSearchEvent `json:"event"`
}

func preservationSHA(raw []byte) string { s := sha256.Sum256(raw); return hex.EncodeToString(s[:]) }

// Shared with advisory impact evaluation; overlapping active holds are ORed.
func retentionHeldPredicate(v retentionView) func(auditSearchEvent) bool {
	all := false
	targets := map[string]bool{}
	for _, hold := range v.Holds {
		if hold.Active {
			if hold.Target == "all" {
				all = true
			} else {
				targets[hold.Target+":"+hold.TargetID] = true
			}
		}
	}
	return func(e auditSearchEvent) bool {
		return all || targets["incident:"+e.IncidentID] || targets["request:"+e.RequestID] || targets["event:"+e.EventID]
	}
}

// Caller holds h.mu, has verified retentionReady, and rechecks it before
// releasing a snapshot. Hash actual bytes; never expose paths or raw bytes.
func (h *securityHistory) preservationSegmentAt(ctx context.Context, index int, held func(auditSearchEvent) bool, cutoff time.Time) (preservationSegment, []securityHistoryRow, error) {
	var out preservationSegment
	if index < 0 || index > len(h.archives) {
		return out, nil, errRetentionInput
	}
	start := 0
	for i := 0; i < index; i++ {
		start += h.archives[i].seal.Rows
	}
	end := len(h.rows)
	expected := h.observed
	if index < len(h.archives) {
		end = start + h.archives[index].seal.Rows
		expected = h.archives[index].data
	}
	if start < 0 || end < start || end > len(h.rows) || end-start > securityHistoryRows || ctx.Err() != nil {
		return out, nil, errSecurityHistory
	}
	path := filepath.Join(filepath.Dir(h.path), historySegmentName(index))
	f, e := openAuditHistorySegment(path)
	if e != nil {
		return out, nil, errSecurityHistory
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !validSecurityHistoryFile(st) || !sameAuditHistoryObservation(expected, st) || st.Size() > securityHistoryBytes {
		return out, nil, errSecurityHistory
	}
	// Decode and hash the same bounded byte stream, not a cached row projection.
	if st.Size() > 0 {
		var tail [1]byte
		if _, e = f.ReadAt(tail[:], st.Size()-1); e != nil || tail[0] != '\n' {
			return out, nil, errSecurityHistory
		}
	}
	sum := sha256.New()
	var snapshot securityHistory
	if e = scanSecurityHistoryRows(io.TeeReader(io.NewSectionReader(f, 0, st.Size()), sum), snapshot.addRows); e != nil {
		return out, nil, errSecurityHistory
	}
	after, e := f.Stat()
	named, n := os.Lstat(path)
	if e != nil || n != nil || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(st, named) || len(snapshot.rows) != end-start {
		return out, nil, errSecurityHistory
	}
	digest := hex.EncodeToString(sum.Sum(nil))
	out = preservationSegment{Index: index, Sealed: index < len(h.archives), SHA256: digest, Bytes: st.Size(), Rows: len(snapshot.rows)}
	if out.Sealed && (digest != h.archives[index].seal.SHA256 || st.Size() != h.archives[index].seal.Bytes) {
		return preservationSegment{}, nil, errSecurityHistory
	}
	rows := snapshot.rows
	for _, row := range rows {
		if ctx.Err() != nil {
			return preservationSegment{}, nil, errSecurityHistory
		}
		if held(row.event) {
			out.Held++
		} else if row.event.OccurredAt != nil && row.event.OccurredAt.Before(cutoff) {
			out.AgeEligible++
		} else {
			out.Other++
		}
	}
	return out, rows, nil
}
func (h *securityHistory) preservationInventory(ctx context.Context, now time.Time) (preservationInventory, error) {
	var out preservationInventory
	if h == nil || !h.mu.TryLock() {
		return out, errSecurityHistory
	}
	defer h.mu.Unlock()
	now = now.UTC()
	if ctx.Err() != nil || !h.retentionReady(now) {
		return out, errSecurityHistory
	}
	v := h.governance.view
	held := retentionHeldPredicate(v)
	cutoff := now.Add(-time.Duration(v.PolicyDays) * 24 * time.Hour)
	out = preservationInventory{Schema: preservationSchema, Head: v.Head, AsOf: now, PolicyDays: v.PolicyDays, Coverage: securityHistoryCoverage, PhysicalDeletion: "disabled", ExternalReceipt: "not_verified", AdvisoryOnly: true, CustodyState: "committed", Segments: []preservationSegment{}}
	for i := 0; i <= len(h.archives); i++ {
		s, _, e := h.preservationSegmentAt(ctx, i, held, cutoff)
		if e != nil {
			return preservationInventory{}, e
		}
		out.Segments = append(out.Segments, s)
	}
	if ctx.Err() != nil || !h.retentionReady(now) {
		return preservationInventory{}, errSecurityHistory
	}
	return out, nil
}
func (h *securityHistory) preservationExport(ctx context.Context, q preservationRequest, actor string, now time.Time) ([]byte, preservationManifest, error) {
	var m preservationManifest
	if h == nil || !h.mu.TryLock() {
		return nil, m, errSecurityHistory
	}
	defer h.mu.Unlock()
	now = now.UTC()
	if ctx.Err() != nil || !h.retentionReady(now) {
		return nil, m, errSecurityHistory
	}
	if !validPolicyReviewActor(actor) || !scopeDigest(q.Head) || !scopeDigest(q.SHA256) || !validReviewReason(q.Ticket, q.Reason) || q.Segment < 0 || q.Segment >= securityHistorySegments {
		return nil, m, errRetentionInput
	}
	v := h.governance.view
	if q.Head != v.Head || q.Segment > len(h.archives) {
		return nil, m, errRetentionConflict
	}
	held := retentionHeldPredicate(v)
	cutoff := now.Add(-time.Duration(v.PolicyDays) * 24 * time.Hour)
	s, rows, e := h.preservationSegmentAt(ctx, q.Segment, held, cutoff)
	if e != nil {
		return nil, m, e
	}
	if s.SHA256 != q.SHA256 || s.Held == 0 {
		return nil, m, errRetentionConflict
	}
	var payload bytes.Buffer
	count := 0
	for i, row := range rows {
		if ctx.Err() != nil {
			return nil, m, errSecurityHistory
		}
		if !held(row.event) {
			continue
		}
		event := row.event
		event.ClientIP = ""
		event.Actor = ""
		event.Durability = "local_history_observed"
		raw, e := json.Marshal(preservationRow{Ordinal: i + 1, Event: event})
		if e != nil || payload.Len()+len(raw)+1 > preservationPayloadLimit {
			return nil, m, errRetentionConflict
		}
		payload.Write(raw)
		payload.WriteByte('\n')
		count++
	}
	if count != s.Held || ctx.Err() != nil || !h.retentionReady(now) {
		return nil, m, errSecurityHistory
	}
	m = preservationManifest{Schema: preservationSchema, Head: v.Head, AsOf: now, PolicyDays: v.PolicyDays, Segment: s, Coverage: securityHistoryCoverage, Selection: "active_legal_hold_only_including_outside_search_window", Masking: "metadata_without_client_ip_or_actor", PhysicalDeletion: "disabled", ExternalReceipt: "not_verified", AdvisoryOnly: true, CustodyState: "committed", Actor: actor, Ticket: q.Ticket, Reason: q.Reason, PayloadSHA256: preservationSHA(payload.Bytes()), PayloadBytes: payload.Len(), ExportedRows: count}
	manifest, e := json.Marshal(m)
	if e != nil {
		return nil, preservationManifest{}, errSecurityHistory
	}
	manifest = append(manifest, '\n')
	checks := []byte(fmt.Sprintf("%s  manifest.json\n%s  records.jsonl\n", preservationSHA(manifest), m.PayloadSHA256))
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for _, entry := range []struct {
		name string
		raw  []byte
	}{{"manifest.json", manifest}, {"records.jsonl", payload.Bytes()}, {"SHA256SUMS.txt", checks}} {
		w, e := z.CreateHeader(&zip.FileHeader{Name: entry.name, Method: zip.Store})
		if e != nil {
			return nil, preservationManifest{}, errSecurityHistory
		}
		if _, e = w.Write(entry.raw); e != nil {
			return nil, preservationManifest{}, errSecurityHistory
		}
	}
	if z.Close() != nil || ctx.Err() != nil || !h.retentionReady(now) {
		return nil, preservationManifest{}, errSecurityHistory
	}
	return out.Bytes(), m, nil
}

func decodePreservationRequest(raw []byte) (preservationRequest, error) {
	var q preservationRequest
	if !utf8.Valid(raw) {
		return q, errRetentionInput
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return q, errRetentionInput
	}
	seen := map[string]bool{}
	allowed := map[string]bool{"expected_head": true, "segment": true, "source_sha256": true, "ticket": true, "reason": true}
	for d.More() {
		tok, e = d.Token()
		key, ok := tok.(string)
		if e != nil || !ok || seen[key] || !allowed[key] {
			return q, errRetentionInput
		}
		seen[key] = true
		var val json.RawMessage
		if d.Decode(&val) != nil || bytes.Equal(val, []byte("null")) {
			return q, errRetentionInput
		}
	}
	if tok, e = d.Token(); e != nil || tok != json.Delim('}') || d.Decode(new(any)) != io.EOF || len(seen) != len(allowed) || json.Unmarshal(raw, &q) != nil || !scopeDigest(q.Head) || !scopeDigest(q.SHA256) || q.Segment < 0 || q.Segment >= securityHistorySegments || !validReviewReason(q.Ticket, q.Reason) {
		return preservationRequest{}, errRetentionInput
	}
	return q, nil
}

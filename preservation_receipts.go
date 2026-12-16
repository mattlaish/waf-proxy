package main

// R16: bounded local index of exact durable preparation audits and operator
// assertions. The existing history lock serializes the full snapshot commit.
// No ZIP bytes, external receipt, evidence deletion, or new authority.
import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const receiptMarker = "preservation-receipts-v1\n"
const receiptLimit = receiptGroupLimit * receiptGroups
const receiptBytes = receiptGroupBytes * receiptGroups
const receiptFile = "preservation-receipts.v1"

type preservationReceipt struct {
	Bundle            string                     `json:"bundle_sha256"`
	Head              string                     `json:"head"`
	Segment           int                        `json:"segment"`
	Source            string                     `json:"source_sha256"`
	Payload           string                     `json:"payload_sha256"`
	Rows              int                        `json:"rows"`
	Ticket            string                     `json:"ticket"`
	Preparation       auditEntry                 `json:"preparation"`
	PreparationSHA    string                     `json:"preparation_sha256"`
	Local             *auditEntry                `json:"local_report,omitempty"`
	External          string                     `json:"external_receipt"`
	ExternalSignature *externalPreservationProof `json:"external_signature,omitempty"`
}
type receiptSnapshot struct {
	Version  int                   `json:"version"`
	Records  []preservationReceipt `json:"records"`
	Archives []string              `json:"archives,omitempty"`
	Digest   string                `json:"digest"`
}
type receiptRequest struct {
	Bundle        string `json:"bundle_sha256"`
	PreparationID string `json:"preparation_event_id"`
}

func (p preservationReceipt) preparationDetail() string {
	return fmt.Sprintf("head=%s segment=%d source_sha256=%s payload_sha256=%s bundle_sha256=%s rows=%d ticket=%s", p.Head, p.Segment, p.Source, p.Payload, p.Bundle, p.Rows, p.Ticket)
}
func (p preservationReceipt) localDetail() string {
	return fmt.Sprintf("bundle_sha256=%s preparation_event_id=%s assertion=operator_reported_local_sha256_match", p.Bundle, p.Preparation.EventID)
}
func validReceiptAudit(e auditEntry, action, detail string) bool {
	t, err := time.Parse(time.RFC3339Nano, e.CreatedAt)
	return err == nil && !t.IsZero() && t.UTC().Format(time.RFC3339Nano) == e.CreatedAt && validDeliveryEventID(e.EventID) && validPolicyReviewActor(e.User) && e.Durable && !e.Truncated && e.Action == action && e.Detail == detail && len(e.Time) == 19
}
func receiptAuditSHA(e auditEntry) string { raw, _ := json.Marshal(e); return preservationSHA(raw) }
func (p preservationReceipt) valid() bool {
	if p.PreparationSHA != receiptAuditSHA(p.Preparation) || !scopeDigest(p.Bundle) || !scopeDigest(p.Head) || !scopeDigest(p.Source) || !scopeDigest(p.Payload) || p.Segment < 0 || p.Segment >= securityHistorySegments || p.Rows < 1 || p.Rows > securityHistoryRows || !reviewTicketPattern.MatchString(p.Ticket) || p.External != "not_verified" || !validReceiptAudit(p.Preparation, "retention_preservation.export_prepared", p.preparationDetail()) {
		return false
	}
	if p.ExternalSignature != nil && !p.ExternalSignature.valid(p) {
		return false
	}
	if p.Local == nil {
		return true
	}
	a, _ := time.Parse(time.RFC3339Nano, p.Preparation.CreatedAt)
	b, _ := time.Parse(time.RFC3339Nano, p.Local.CreatedAt)
	return validReceiptAudit(*p.Local, "retention_preservation.local_receipt_reported", p.localDetail()) && p.Local.EventID != p.Preparation.EventID && !b.Before(a)
}
func receiptRaw(s receiptSnapshot) []byte {
	s.Digest = ""
	raw, _ := json.Marshal(s)
	s.Digest = preservationSHA(raw)
	raw, _ = json.Marshal(s)
	return append(raw, '\n')
}
func emptyReceipts() receiptSnapshot {
	return receiptSnapshot{Version: 1, Records: []preservationReceipt{}}
}
func readReceipts(path string) (receiptSnapshot, os.FileInfo, []byte, error) {
	var s receiptSnapshot
	raw, st, e := retentionRead(path, receiptBytes)
	if e != nil {
		return s, nil, nil, e
	}
	if json.Unmarshal(raw, &s) != nil || !receiptSnapshotShape(s, len(raw)) || !bytes.Equal(raw, receiptRaw(s)) {
		return s, nil, nil, errSecurityHistory
	}
	bundles, ids, challenges := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range s.Records {
		if !p.valid() || bundles[p.Bundle] || ids[p.Preparation.EventID] {
			return s, nil, nil, errSecurityHistory
		}
		bundles[p.Bundle] = true
		ids[p.Preparation.EventID] = true
		if p.Local != nil {
			if ids[p.Local.EventID] {
				return s, nil, nil, errSecurityHistory
			}
			ids[p.Local.EventID] = true
		}
		if p.ExternalSignature != nil {
			v := p.ExternalSignature
			if ids[v.Audit.EventID] || challenges[v.Request.Challenge] {
				return s, nil, nil, errSecurityHistory
			}
			ids[v.Audit.EventID] = true
			challenges[v.Request.Challenge] = true
		}
	}
	return s, st, raw, nil
}

// Caller holds h.mu. Empty legacy state is readable without mutation; a bound
// missing file is never recreated. Pin actual bytes and inode within a process.
func (h *securityHistory) loadReceipts(now time.Time, init bool) (receiptSnapshot, []byte, error) {
	var zero receiptSnapshot
	if h.receiptUncertain || !h.retentionReady(now) {
		return zero, nil, errSecurityHistory
	}
	path := filepath.Join(filepath.Dir(h.path), receiptFile)
	s, st, raw, e := readReceipts(path)
	if !h.receiptBound {
		if h.checkReceiptArchiveNames(0, false) != nil {
			return zero, nil, errSecurityHistory
		}
		if !receiptAbsent(filepath.Join(filepath.Dir(path), receiptCustodyFile)) || !receiptAbsent(filepath.Join(filepath.Dir(path), receiptStageFile)) {
			return zero, nil, errSecurityHistory
		}
		if os.IsNotExist(e) {
			if !init {
				return emptyReceipts(), nil, nil
			}
			if e = retentionCreate(path, receiptRaw(emptyReceipts())); e != nil {
				return zero, nil, e
			}
			s, st, raw, e = readReceipts(path)
		}
		if e != nil || len(s.Records) != 0 {
			return zero, nil, errSecurityHistory
		}
		if !init {
			return emptyReceipts(), nil, nil
		}
		if !syncHistoryTransitionFile(path, st) || syncDeliveryDir(filepath.Dir(path)) != nil {
			return zero, nil, errSecurityHistory
		}
		base, e := h.clockMarker()
		if e != nil {
			return zero, nil, e
		}
		h.receiptBound = true
		if e = h.writeHistoryMarker(base, true); e != nil {
			h.receiptUncertain = true
			return zero, nil, e
		}
		if _, e = h.clockMarker(); e != nil {
			h.receiptUncertain = true
			return zero, nil, e
		}
	}
	if e != nil || (h.receiptObserved != nil && (!sameAuditHistoryObservation(h.receiptObserved, st) || h.receiptDigest != s.Digest)) {
		h.receiptUncertain = true
		return zero, nil, errSecurityHistory
	}
	s, st, raw, e = h.openReceiptCustody(s, st, raw)
	if e != nil {
		h.receiptUncertain = true
		return zero, nil, e
	}
	h.receiptObserved, h.receiptDigest = st, s.Digest
	return s, raw, nil
}
func (h *securityHistory) saveReceipts(s receiptSnapshot, old []byte) error {
	path := filepath.Join(filepath.Dir(h.path), receiptFile)
	prior, st, before, e := readReceipts(path)
	if e != nil {
		return errSecurityHistory
	}
	if !receiptArchivePlan(prior, &s) {
		return errRetentionConflict
	}
	raw := receiptRaw(s)
	if !receiptSnapshotShape(s, len(raw)) {
		return errRetentionConflict
	}
	if !bytes.Equal(before, old) || !sameAuditHistoryObservation(h.receiptObserved, st) || !receiptExtends(prior, s) || !h.receiptMarkerReady() || h.checkReceiptCustody(prior.Digest) != nil || h.verifyReceiptArchives(prior, false) != nil {
		return errSecurityHistory
	}
	var next receiptSnapshot
	if json.Unmarshal(raw, &next) != nil {
		return errSecurityHistory
	}
	h.receiptUncertain = true
	// Intent is published only after the caller has obtained the durable audit.
	// A missing/partial stage is never reconstructed or silently discarded.
	if e = h.writeReceiptCustody(retentionCustody{Head: prior.Digest, Pending: next.Digest}); e != nil {
		return e
	}
	if e = retentionCreate(filepath.Join(filepath.Dir(path), receiptStageFile), raw); e != nil {
		return e
	}
	got, after, _, e := h.finishReceiptCustody(prior, st, before)
	if e != nil {
		return e
	}
	h.receiptObserved, h.receiptDigest, h.receiptUncertain = after, got.Digest, false
	return nil
}
func receiptIndex(s receiptSnapshot, digest string) int {
	for i, p := range s.Records {
		if p.Bundle == digest {
			return i
		}
	}
	return -1
}
func (h *securityHistory) prepareReceipt(m preservationManifest, bundle string, a *auditLog, authorized func() bool) error {
	if h == nil || !h.mu.TryLock() {
		return errSecurityHistory
	}
	defer h.mu.Unlock()
	if a == nil {
		return errSecurityHistory
	}
	if !authorized() {
		return errRetentionDenied
	}
	s, old, e := h.loadReceipts(time.Now().UTC(), true)
	if e != nil {
		return e
	}
	if m.Head != h.governance.view.Head || len(s.Records) >= receiptLimit || receiptIndex(s, bundle) >= 0 {
		return errRetentionConflict
	}
	if a == nil || !authorized() {
		return errRetentionDenied
	}
	p := preservationReceipt{Bundle: bundle, Head: m.Head, Segment: m.Segment.Index, Source: m.Segment.SHA256, Payload: m.PayloadSHA256, Rows: m.ExportedRows, Ticket: m.Ticket, External: "not_verified"}
	p.Preparation = a.addEntry(m.Actor, "retention_preservation.export_prepared", p.preparationDetail())
	p.PreparationSHA = receiptAuditSHA(p.Preparation)
	if !p.valid() || !authorized() {
		return errSecurityHistory
	}
	s.Records = append(s.Records, p)
	return h.saveReceipts(s, old)
}
func (h *securityHistory) findReceipt(digest string) (preservationReceipt, bool, error) {
	if h == nil || !h.mu.TryLock() {
		return preservationReceipt{}, false, errSecurityHistory
	}
	defer h.mu.Unlock()
	s, _, e := h.loadReceipts(time.Now().UTC(), false)
	if e != nil {
		return preservationReceipt{}, false, e
	}
	i := receiptIndex(s, digest)
	if i < 0 {
		return preservationReceipt{}, false, nil
	}
	return s.Records[i], true, nil
}
func (h *securityHistory) reportReceipt(q receiptRequest, actor string, a *auditLog, authorized func() bool) (preservationReceipt, error) {
	if h == nil || !h.mu.TryLock() {
		return preservationReceipt{}, errSecurityHistory
	}
	defer h.mu.Unlock()
	s, old, e := h.loadReceipts(time.Now().UTC(), false)
	if e != nil {
		return preservationReceipt{}, e
	}
	i := receiptIndex(s, q.Bundle)
	if i < 0 || s.Records[i].Preparation.EventID != q.PreparationID {
		return preservationReceipt{}, errRetentionConflict
	}
	p := s.Records[i]
	if !authorized() {
		return preservationReceipt{}, errRetentionDenied
	}
	if p.Local != nil {
		if p.Local.User != actor {
			return preservationReceipt{}, errRetentionConflict
		}
		return p, nil
	}
	if a == nil {
		return preservationReceipt{}, errSecurityHistory
	}
	if !validPolicyReviewActor(actor) {
		return preservationReceipt{}, errRetentionDenied
	}
	entry := a.addEntry(actor, "retention_preservation.local_receipt_reported", p.localDetail())
	p.Local = &entry
	if !p.valid() || !authorized() {
		return preservationReceipt{}, errSecurityHistory
	}
	s.Records[i] = p
	if e = h.saveReceipts(s, old); e != nil {
		return preservationReceipt{}, e
	}
	return p, nil
}

// Exact keys, no duplicate/unknown/null fields or trailing JSON.
func decodeReceiptRequest(raw []byte) (receiptRequest, error) {
	var q receiptRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return q, errRetentionInput
	}
	seen := map[string]bool{}
	for d.More() {
		tok, e = d.Token()
		k, ok := tok.(string)
		if e != nil || !ok || seen[k] {
			return q, errRetentionInput
		}
		seen[k] = true
		switch k {
		case "bundle_sha256":
			e = d.Decode(&q.Bundle)
		case "preparation_event_id":
			e = d.Decode(&q.PreparationID)
		default:
			return q, errRetentionInput
		}
		if e != nil {
			return q, errRetentionInput
		}
	}
	if tok, e = d.Token(); e != nil || tok != json.Delim('}') || d.Decode(new(any)) != io.EOF || !scopeDigest(q.Bundle) || !validDeliveryEventID(q.PreparationID) {
		return q, errRetentionInput
	}
	return q, nil
}

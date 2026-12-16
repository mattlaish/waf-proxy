package main

// Explicit disposition of the existing retention intent-only custody gap.
// No retention revision, hold, history row or original audit is rewritten.
import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const retentionPendingAuditAction = "retention_governance.pending_predecessor_observed"

type retentionPendingView struct {
	Head      string `json:"head"`
	Pending   string `json:"pending"`
	State     string `json:"state"`
	Revisions int    `json:"revisions"`
}
type retentionPendingRequest struct {
	Head    string `json:"head"`
	Pending string `json:"pending"`
	Ticket  string `json:"ticket"`
	Reason  string `json:"reason"`
}

func decodeRetentionPending(raw []byte) (retentionPendingRequest, error) {
	var q retentionPendingRequest
	if !utf8.Valid(raw) {
		return q, errRetentionInput
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return q, errRetentionInput
	}
	fields := map[string]*string{"head": &q.Head, "pending": &q.Pending, "ticket": &q.Ticket, "reason": &q.Reason}
	for d.More() {
		t, err = d.Token()
		k, ok := t.(string)
		dest := fields[k]
		if err != nil || !ok || dest == nil || d.Decode(dest) != nil {
			return q, errRetentionInput
		}
		delete(fields, k)
	}
	if t, err = d.Token(); err != nil || t != json.Delim('}') || d.Decode(new(any)) != io.EOF || len(fields) != 0 || !scopeDigest(q.Head) || !scopeDigest(q.Pending) || q.Head == q.Pending || !validReviewReason(q.Ticket, q.Reason) {
		return q, errRetentionInput
	}
	return q, nil
}

// Caller owns h.mu; never initialize, adopt or repair unknown custody here.
func (h *securityHistory) inspectRetentionPending(now time.Time) (*retentionGovernance, retentionPendingView, error) {
	var v retentionPendingView
	if h.file == nil || h.lock == nil || (h.governance != nil && !h.governance.uncertain) || !h.governanceBound || !h.ownsLock() || (h.state != "ready" && h.state != "capacity_refused") || now.IsZero() || now.Before(h.clock.high) || h.checkVisibilityClock() != nil || h.checkArchiveCustody() != nil {
		return nil, v, errSecurityHistory
	}
	st, e := h.file.Stat()
	named, n := os.Lstat(h.path)
	if e != nil || n != nil || !sameAuditHistoryObservation(st, h.observed) || !sameAuditHistoryObservation(st, named) {
		return nil, v, errSecurityHistory
	}
	g := &retentionGovernance{dir: filepath.Dir(h.path)}
	c, cs, e := g.readCustody()
	if e != nil || c.Pending == "" {
		return nil, v, errRetentionConflict
	}
	g.custody, g.custodyInfo = c, cs
	// Strict committed journal/head: a complete successor belongs to existing
	// startup recovery, and a torn/unknown journal is not eligible.
	if g.load(false) != nil || g.view.Head != c.Head {
		return nil, v, errRetentionConflict
	}
	if rev := g.view.Revisions; len(rev) > 0 && now.Before(rev[len(rev)-1].At) {
		return nil, v, errSecurityHistory
	}
	for _, r := range g.view.Revisions {
		if r.Digest == c.Pending {
			return nil, v, errRetentionConflict
		}
	}
	return g, retentionPendingView{Head: c.Head, Pending: c.Pending, State: "intent_only_predecessor_observed", Revisions: len(g.view.Revisions)}, nil
}

// Exact prior independent receipt is reusable only for the same reviewed
// request and actor. Scan retained canonical rows; no original event inferred.
func retentionPendingReceipt(ctx context.Context, a *auditLog, q retentionPendingRequest, actor string) (auditEntry, error) {
	var found auditEntry
	if a == nil || !a.persistMu.TryLock() {
		return found, errSecurityHistory
	}
	defer a.persistMu.Unlock()
	rawDetail, _ := json.Marshal(q)
	prefix := "pending=" + q.Pending + " "
	detail := prefix + string(rawDetail)
	var source string
	var info os.FileInfo
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	e := a.scanAuditEvidence(ctx, true, func(path string, raw []byte) error {
		var row auditEntry
		if json.Unmarshal(raw, &row) != nil {
			return errAuditCustody
		}
		if row.Action != retentionPendingAuditAction || !strings.HasPrefix(row.Detail, prefix) {
			return nil
		}
		canonical, _ := json.Marshal(row)
		if found.EventID != "" || !bytes.Equal(canonical, raw) || !validReceiptAudit(row, retentionPendingAuditAction, detail) || row.User != actor {
			return errAuditCustody
		}
		found, source = row, path
		return nil
	}, func(path string, st os.FileInfo) {
		if path == source {
			info = st
		}
	})
	if e != nil {
		return auditEntry{}, e
	}
	if found.EventID == "" {
		return found, nil
	}
	// Reject the same identity in any other retained record. Both scans are
	// serialized by persistMu, and source metadata must still match.
	count := 0
	e = a.scanAuditEvidence(ctx, true, func(path string, raw []byte) error {
		var row auditEntry
		if json.Unmarshal(raw, &row) != nil {
			return errAuditCustody
		}
		if row.Action == retentionPendingAuditAction && strings.HasPrefix(row.Detail, prefix) && row.EventID != found.EventID {
			return errAuditCustody
		}
		if row.EventID == found.EventID {
			count++
			canonical, _ := json.Marshal(row)
			if row != found || path != source || !bytes.Equal(canonical, raw) {
				return errAuditCustody
			}
		}
		return nil
	}, nil)
	if e != nil || count != 1 || info == nil || !syncAuditSegment(source, info) || syncDeliveryDir(filepath.Dir(source)) != nil || ctx.Err() != nil || a.auditCatalogReady() != nil || a.checkAuditSealedObservations() != nil {
		return auditEntry{}, errAuditCustody
	}
	return found, nil
}

func (h *securityHistory) retentionPending(ctx context.Context, q *retentionPendingRequest, actor string, a *auditLog, authorized func() bool) (retentionPendingView, string, error) {
	var empty retentionPendingView
	if h == nil || !h.mu.TryLock() {
		return empty, "", errSecurityHistory
	}
	defer h.mu.Unlock()
	if ctx.Err() != nil || authorized == nil || !authorized() {
		return empty, "", errRetentionDenied
	}
	g, v, e := h.inspectRetentionPending(time.Now().UTC())
	if e != nil {
		return empty, "", e
	}
	if q == nil {
		return v, "", nil
	}
	if v.Head != q.Head || v.Pending != q.Pending || !validPolicyReviewActor(actor) {
		return empty, "", errRetentionConflict
	}
	// Verify and sync exact predecessor before recording the disposition.
	for name, st := range map[string]os.FileInfo{"v1": g.marker, "journal": g.journal, "head": g.head, "custody": g.custodyInfo} {
		if !syncHistoryTransitionFile(g.path(name), st) {
			return empty, "", errSecurityHistory
		}
	}
	if syncDeliveryDir(g.dir) != nil {
		return empty, "", errSecurityHistory
	}
	receipt, e := retentionPendingReceipt(ctx, a, *q, actor)
	if e != nil {
		return empty, "", e
	}
	if receipt.EventID == "" {
		res, e := a.reserveAuditWrites(1)
		if e != nil {
			return empty, "", e
		}
		defer a.releaseAuditWrites(res)
		id, idErr := newDeliveryEventID()
		raw, _ := json.Marshal(q)
		if idErr != nil || ctx.Err() != nil || !authorized() {
			return empty, "", errRetentionDenied
		}
		receipt = a.addCapacityEntry(actor, retentionPendingAuditAction, "pending="+q.Pending+" "+string(raw), id, idErr, res)
		if !validReceiptAudit(receipt, retentionPendingAuditAction, "pending="+q.Pending+" "+string(raw)) || receipt.User != actor {
			return empty, "", errSecurityHistory
		}
	}
	verified, e := retentionPendingReceipt(ctx, a, *q, actor)
	if e != nil || verified.EventID != receipt.EventID {
		return empty, "", errSecurityHistory
	}
	next, observed, e := h.inspectRetentionPending(time.Now().UTC())
	if e != nil || observed != v || !sameAuditHistoryObservation(g.marker, next.marker) || !sameAuditHistoryObservation(g.journal, next.journal) || !sameAuditHistoryObservation(g.head, next.head) || !sameAuditHistoryObservation(g.custodyInfo, next.custodyInfo) || ctx.Err() != nil || !authorized() {
		return empty, "", errRetentionConflict
	}
	// Only clear the matching unappended intent; the retained audit observation
	// survives an interruption. Do not publish any revision or replay a change.
	if h.governance != nil {
		h.governance.uncertain = true
	}
	if e = next.writeCustody(retentionCustody{Head: v.Head}); e != nil {
		return empty, "", errSecurityHistory
	}
	if next.load(false) != nil || next.view.Head != v.Head || len(next.view.Revisions) != v.Revisions || next.checkCustody() != nil {
		return empty, "", errSecurityHistory
	}
	h.governance = next
	v.State = "predecessor_reconciled"
	return v, verified.EventID, nil
}

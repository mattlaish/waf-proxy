package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"
)

// Reserve space inside the *existing* last segment for bounded transaction
// closure/recovery. No deletion, capacity increase or new archive authority.
// The reserve is finite, not a guarantee that every pending transaction fits.
const coreAuditRecoveryReserve int64 = 8 * adminAuditRecordBytes

func coreAuditRecoveryRecord(action string) bool {
	switch action {
	case "policy_review.applied", "policy_review.intent_expired_or_session_revoked", "policy_review.rule_batch_backend_health_observed", "policy_review.rule_batch_health_refused", "policy_review.apply_failed_or_uncertain", "rbac.site.virtual_patch.applied", reviewOutcomeReconciled,
		"config.draft_saved", "config.draft_saved.not_performed", "config.draft_saved.uncertain",
		"config.draft_discarded", "config.draft_discarded.not_performed", "config.draft_discarded.uncertain", draftRecoveryAction,
		"ha_peer.not_dispatched", "ha_peer.applied", "ha_peer.reconciled_applied", "ha_peer.confirmed", "ha_peer.peer_predecessor", "ha_peer.reconciled_predecessor":
		return true
	}
	family, suffix, ok := strings.Cut(action, ".")
	if !ok {
		return false
	}
	switch family {
	case coreGraphQLAction, coreIdentityAction, corePositiveAction, "api_investigation", "api_schema_review", "api_contract_import", "api_contract_match", "api_contract_compare", "api_operation_management", "api_sequence_management", "api_locator_management":
	default:
		return false
	}
	switch suffix {
	case "committed", "reconciled", "reserved_base_canceled", "prepared_base_canceled", "published_state_recovered", "refused_before_publication", "prepare_refused":
		return true
	}
	return false
}

// Cooperatively wait for the existing ingress lock. An in-flight filesystem
// operation is not interrupted; a timed-out stop can be retried. Never close
// a queue/file while a synchronous writer still owns its admission lock.
func lockCoreIngressUntil(ctx context.Context, mu interface{ TryLock() bool }) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if mu.TryLock() {
		return nil
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := ctx.Err(); err != nil {
				return err
			}
			if mu.TryLock() {
				return nil
			}
		}
	}
}

// A bounded in-process admission reservation, not an on-disk transaction or
// guarantee against filesystem failure. The existing exclusive audit lock and
// persistMu govern every append; one reservation pins the current segment.
// Do not use the pre-existing terminal/recovery reserve or delete evidence.
var errAuditReservation = errors.New("audit write capacity temporarily reserved")

type auditWriteReservation struct {
	path      string
	file      os.FileInfo
	remaining int
}

func (a *auditLog) ordinaryAuditLimit() int64 {
	if len(a.auditCatalog.Seals)+1 == a.auditCatalog.segmentLimit() {
		return adminAuditRotateBytes - coreAuditRecoveryReserve
	}
	return adminAuditRotateBytes
}

// At most two full record budgets, enough for the supported original intent
// and terminal or a single SOC terminal. The reservation is private and only
// its owner may consume it. No waiter or lock is held across business I/O.
func (a *auditLog) reserveAuditWrites(records int) (*auditWriteReservation, error) {
	if a == nil || records < 1 || records > 2 {
		return nil, errAuditReservation
	}
	a.persistMu.Lock()
	defer a.persistMu.Unlock()
	if a.writeReservation != nil {
		return nil, errAuditReservation
	}
	if !a.persistenceRequested || a.persistPath == "" || a.lastPersistError != "" {
		return nil, errAuditCustody
	}
	if err := a.auditCatalogReady(); err != nil {
		return nil, err
	}
	if err := a.checkAuditSealedObservations(); err != nil {
		return nil, err
	}
	path := a.activeAuditPath()
	st, err := checkedAuditFile(path)
	if err != nil || !securityHistoryOwned(st) || !auditSegmentSizeOK(a.persistPath, path, st) {
		return nil, errAuditCustody
	}
	need := int64(records) * adminAuditRecordBytes
	if st.Size()+need > a.ordinaryAuditLimit() {
		if len(a.auditCatalog.Seals)+1 == a.auditCatalog.segmentLimit() {
			return nil, errAuditCapacity
		}
		// Existing non-destructive rotation; can seal a segment slightly early.
		if err = a.rotateAudit(); err != nil {
			if !errors.Is(err, errAuditCapacity) {
				a.lastPersistError = deliveryStorageReason(err)
			}
			return nil, err
		}
		path = a.activeAuditPath()
		st, err = checkedAuditFile(path)
		if err != nil || !securityHistoryOwned(st) || !auditSegmentSizeOK(a.persistPath, path, st) {
			return nil, errAuditCustody
		}
	}
	if st.Size()+need > a.ordinaryAuditLimit() {
		return nil, errAuditCapacity
	}
	res := &auditWriteReservation{path: path, file: st, remaining: records}
	a.writeReservation = res
	return res, nil
}

func (a *auditLog) releaseAuditWrites(res *auditWriteReservation) {
	if a == nil || res == nil {
		return
	}
	a.persistMu.Lock()
	defer a.persistMu.Unlock()
	if a.writeReservation == res {
		a.writeReservation = nil
		res.remaining = 0
	}
}

// Called only under persistMu, before any possible rotation or append. While
// pinned, all competing producers (including recovery) must leave the full
// unused record budgets in the ordinary segment. Refusal is transient, not
// a storage fault. An owning attempt consumes one slot, even if I/O fails;
// the existing storage error/fence and caller's defer remain authoritative.
func (a *auditLog) admitReservedAuditWrite(path string, st os.FileInfo, bytes int64, res *auditWriteReservation) error {
	active := a.writeReservation
	if active == nil {
		if res != nil {
			return errAuditReservation
		}
		return nil
	}
	if res != nil && (res != active || active.remaining <= 0) {
		return errAuditReservation
	}
	if path != active.path || !os.SameFile(st, active.file) || !securityHistoryOwned(st) {
		return errAuditCustody
	}
	left := active.remaining
	if res != nil {
		left--
	}
	if st.Size()+bytes+int64(left)*adminAuditRecordBytes > a.ordinaryAuditLimit() {
		if res != nil {
			return errAuditCustody
		}
		return errAuditReservation
	}
	if res != nil {
		active.remaining = left
	}
	return nil
}

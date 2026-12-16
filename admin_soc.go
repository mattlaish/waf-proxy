package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"time"
)

type socStatus struct {
	Enabled                bool   `json:"enabled"`
	Revision               uint64 `json:"revision"`
	Scope                  string `json:"scope"`
	Adapter                string `json:"adapter"`
	Writable               bool   `json:"writable"`
	ExternalTicketVerified bool   `json:"external_ticket_verified"`
	OperationLimit         int    `json:"operation_limit"`
	TicketLimit            int    `json:"ticket_limit"`
}

func socStatusFor(j socJournal, p socProjection, writable bool) socStatus {
	return socStatus{Enabled: p.Enabled, Revision: uint64(len(j.Operations)), Scope: "node_local_not_HA_replicated", Adapter: "local_ticket_v1", Writable: writable, OperationLimit: socOperationLimit, TicketLimit: socTicketLimit}
}
func socError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, errSOCInput):
		http.Error(w, "invalid SOC request", 400)
	case errors.Is(e, errSOCConflict):
		http.Error(w, "SOC revision, duplicate incident or capacity conflict", 409)
	case errors.Is(e, errSOCDisabled):
		http.Error(w, "SOC disabled", 403)
	default:
		http.Error(w, "SOC state unavailable; refresh before retry", 503)
	}
}
func decodeSOCChange(w http.ResponseWriter, r *http.Request) (socChange, error) {
	var c socChange
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	if err != nil || validateBoundedAPIJSON(raw, false, 2, 8) != nil || json.Unmarshal(raw, &c) != nil || !validSOCChange(c) {
		return c, errSOCInput
	}
	keys := []string{"operation_id", "action", "expected_revision", "reason"}
	if c.IncidentID != "" {
		keys = append(keys, "incident_id")
	}
	if !exactScopeFields(raw, keys...) {
		return c, errSOCInput
	}
	return c, nil
}

// A read-only admission observation, not a reservation of Audit capacity.
// The actual terminal append is still mandatory after the SOC commit.
func socAuditReady(a *auditLog) bool {
	if a == nil {
		return false
	}
	a.persistMu.Lock()
	defer a.persistMu.Unlock()
	if !a.persistenceRequested || a.persistPath == "" || a.lastPersistError != "" || a.auditCapacityFull || a.auditCatalogReady() != nil || a.checkAuditSealedObservations() != nil {
		return false
	}
	path := a.activeAuditPath()
	st, err := checkedAuditFile(path)
	if err != nil || !securityHistoryOwned(st) || !auditSegmentSizeOK(a.persistPath, path, st) {
		return false
	}
	return len(a.auditCatalog.Seals)+1 != a.auditCatalog.segmentLimit() || st.Size() < adminAuditRotateBytes-coreAuditRecoveryReserve
}

// Called only after the exact original journal commit returned successfully.
// Never called by receipt-only retry; a historical terminal is not fabricated.
// Caller owns applyMu, as for the existing SOC fence.
func socAuditDetail(op socOperation) (string, error) {
	raw, err := json.Marshal(op)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("revision=%d operation=%s incident=%s operation_sha256=%x", op.Revision, op.Change.OperationID, op.Change.IncidentID, sha256.Sum256(raw)), nil
}

func (a *adminServer) socCommitAudit(op socOperation, reservation *auditWriteReservation) bool {
	detail, err := socAuditDetail(op)
	if err != nil || a.audit == nil || reservation == nil || !validDeliveryEventID(op.AuditEventID) {
		a.socFenced = true
		return false
	}
	entry := a.audit.addCapacityEntry(op.Actor, "soc."+op.Change.Action, detail, op.AuditEventID, nil, reservation)
	if entry.EventID != op.AuditEventID || !entry.Durable || entry.Truncated || entry.Detail != detail {
		a.socFenced = true
		return false
	}
	return true
}

func (a *adminServer) handleSOC(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	// Authenticate and authorize even when disabled or state unavailable. Never
	// expose the switch or storage status to anonymous, scoped or service tokens.
	settings := r.URL.Path == "/api/soc/settings"
	role := roleReviewer
	if settings && r.Method == http.MethodPost {
		role = roleAdmin
	}
	if !a.policyReviewIdentity(r, role) {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	if a.srv == nil || a.socDir == "" || a.socOutbox == "" {
		socError(w, errSecurityHistory)
		return
	}
	var c socChange
	incident := ""
	if r.Method == http.MethodPost {
		if r.URL.RawQuery != "" {
			socError(w, errSOCInput)
			return
		}
		var e error
		c, e = decodeSOCChange(w, r)
		if e != nil {
			socError(w, e)
			return
		}
		if settings != (c.Action == "enable" || c.Action == "disable") {
			socError(w, errSOCInput)
			return
		}
	} else if r.URL.RawQuery != "" {
		if settings || len(r.URL.RawQuery) > 100 {
			socError(w, errSOCInput)
			return
		}
		q, e := url.ParseQuery(r.URL.RawQuery)
		v := q["incident_id"]
		if e != nil || len(q) != 1 || len(v) != 1 || !validDeliveryEventID(v[0]) {
			socError(w, errSOCInput)
			return
		}
		incident = v[0]
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.policyReviewIdentity(r, role) {
		http.Error(w, "forbidden", 403)
		return
	}
	rt := a.srv.rt.Load()
	// A fenced process may only confirm a previously persisted exact POST
	// receipt. Reads and new operations remain fenced; no reset is performed.
	if rt == nil || (a.socFenced && r.Method != http.MethodPost) || runtimeRestoreGuard(a.socOutbox) != nil {
		socError(w, errSecurityHistory)
		return
	}
	writable := !rt.cfg.HA.Enabled && !a.socFenced
	if r.Method == http.MethodPost && !settings && rt.cfg.HA.Enabled {
		http.Error(w, "SOC writes unavailable in HA mode", 403)
		return
	}
	initializeRequested := !a.socFenced && settings && r.Method == http.MethodPost && c.Action == "enable" && *c.Expected == 0
	// Exact retries never need capacity for a new terminal. Acquire before
	// initialization only when there is no existing store.
	var reservation *auditWriteReservation
	defer func() {
		if reservation != nil {
			a.audit.releaseAuditWrites(reservation)
		}
	}()
	initialize := false
	store, e := openLocalTicketAdapter(a.socDir, false)
	if e == nil && store == nil && initializeRequested {
		reservation, e = a.audit.reserveAuditWrites(1)
		if e != nil || !a.policyReviewIdentity(r, role) || r.Context().Err() != nil || a.srv.rt.Load() != rt || runtimeRestoreGuard(a.socOutbox) != nil {
			socError(w, errSecurityHistory)
			return
		}
		initialize = true
		store, e = openLocalTicketAdapter(a.socDir, true)
	}
	if e != nil {
		socError(w, e)
		return
	}
	j := socJournal{Version: 1, Operations: []socOperation{}}
	if store != nil {
		defer store.close()
		j = store.journal
	}
	p, e := projectSOC(j)
	if e != nil {
		socError(w, e)
		return
	}
	// A linked operation without its exact original durable Audit terminal is
	// pending on every process start. Legacy unlinked history stays unverified.
	// The in-process fence is never reset here; exact receipt return remains
	// available without asserting Audit or replaying any operation.
	linkedAuditOK := store == nil || confirmLinkedSOCAudit(r.Context(), a.audit, j) == nil
	writable = !rt.cfg.HA.Enabled && !a.socFenced && linkedAuditOK
	if (a.socFenced || !linkedAuditOK) && r.Method == http.MethodGet {
		socError(w, errSecurityHistory)
		return
	}
	if !settings && !p.Enabled {
		socError(w, errSOCDisabled)
		return
	}
	if r.Method == http.MethodGet {
		if settings {
			if !a.policyReviewIdentity(r, role) {
				http.Error(w, "forbidden", 403)
				return
			}
			writeJSON(w, socStatusFor(j, p, writable))
			return
		}
		q := auditSearchQuery{kind: "incident", incidentID: incident, limit: 50, securityHistory: true, masked: true, correlationOnly: true}
		result, e := a.srv.securityHistory.search(r.Context(), q, time.Now().UTC())
		if e != nil {
			socError(w, e)
			return
		}
		applyAuditCorrelationMask(q, &result)
		tickets := make([]socTicket, 0, len(p.Tickets))
		for _, t := range p.Tickets {
			if incident == "" || t.IncidentID == incident {
				tickets = append(tickets, t)
			}
		}
		sort.Slice(tickets, func(i, j int) bool { return tickets[i].Revision > tickets[j].Revision })
		truncated := len(tickets) > 100
		if truncated {
			tickets = tickets[:100]
		}
		if !a.policyReviewIdentity(r, role) {
			http.Error(w, "forbidden", 403)
			return
		}
		operations := []socOperation{}
		if incident != "" {
			for i := len(j.Operations) - 1; i >= 0 && len(operations) < 100; i-- {
				if j.Operations[i].Change.IncidentID == incident {
					operations = append(operations, j.Operations[i])
				}
			}
		}
		writeJSON(w, map[string]any{"status": socStatusFor(j, p, writable), "incidents": result, "tickets": tickets, "tickets_truncated": truncated, "recent_incident_operations": operations})
		return
	}
	if store == nil {
		if a.socFenced || (initializeRequested && !initialize) {
			socError(w, errSecurityHistory)
			return
		}
		socError(w, errSOCConflict)
		return
	}
	actor := policyReviewActor(who(r))
	if prior, exists := p.Operations[c.OperationID]; exists {
		if prior.Actor != actor || !sameSOCChange(prior.Change, c) {
			socError(w, errSOCConflict)
			return
		}
		if !a.policyReviewIdentity(r, role) {
			http.Error(w, "forbidden", 403)
			return
		}
		// Return the original receipt only after the retained image is re-synced
		// and independently re-observed under the existing workflow lock.
		if e := store.confirmRetainedJournal(); e != nil {
			a.socFenced = true
			socError(w, e)
			return
		}
		if !a.policyReviewIdentity(r, role) {
			http.Error(w, "forbidden", 403)
			return
		}
		if r.Context().Err() != nil || a.srv.rt.Load() != rt || runtimeRestoreGuard(a.socOutbox) != nil {
			socError(w, errSecurityHistory)
			return
		}
		// replayed means returning a prior receipt, never replaying its mutation.
		writeJSON(w, map[string]any{"status": socStatusFor(j, p, writable), "receipt": prior, "ticket": p.Tickets[c.IncidentID], "replayed": true, "admin_audit_durable_this_response": false})
		return
	}
	// In-process uncertainty never admits an absent operation, even when the
	// currently observed journal is clean. Only the exact receipt path above
	// is available, and it leaves the fence in force.
	if a.socFenced || !linkedAuditOK {
		socError(w, errSecurityHistory)
		return
	}
	if *c.Expected != uint64(len(j.Operations)) || len(j.Operations) >= socOperationLimit || (c.Action != "disable" && len(j.Operations) >= socOperationLimit-1) {
		socError(w, errSOCConflict)
		return
	}
	now := time.Now().UTC()
	if len(j.Operations) > 0 && now.Before(j.Operations[len(j.Operations)-1].At) {
		socError(w, errSOCConflict)
		return
	}
	// Creation is admitted only from one unambiguous visible local incident. No
	// caller-supplied incident, arbitrary event, or external webhook may create it.
	if c.Action == "create" {
		q := auditSearchQuery{kind: "incident", incidentID: c.IncidentID, limit: 2, securityHistory: true, masked: true, correlationOnly: true}
		found, e := a.srv.securityHistory.search(r.Context(), q, now)
		if e != nil {
			socError(w, e)
			return
		}
		if found.Matched != 1 || len(found.Events) != 1 || found.Events[0].IncidentID != c.IncidentID {
			socError(w, errSOCConflict)
			return
		}
	}
	auditID, err := newDeliveryEventID()
	if err != nil || !validDeliveryEventID(auditID) {
		socError(w, errSecurityHistory)
		return
	}
	op := socOperation{Change: c, Actor: actor, At: now, Revision: uint64(len(j.Operations) + 1), AuditEventID: auditID}
	if e = p.apply(op); e != nil {
		socError(w, e)
		return
	}
	// Reserve one ordinary record before committing the journal. This is
	// capacity admission, not an Audit intent or filesystem durability proof.
	if reservation == nil {
		reservation, e = a.audit.reserveAuditWrites(1)
		if e != nil {
			socError(w, errSecurityHistory)
			return
		}
	}
	if e = store.confirmRetainedJournal(); e != nil {
		a.socFenced = true
		socError(w, e)
		return
	}
	j.Operations = append(j.Operations, op)
	if e = store.commit(j, func() bool {
		return r.Context().Err() == nil && a.policyReviewIdentity(r, role) && a.srv.rt.Load() == rt && (settings || !rt.cfg.HA.Enabled) && runtimeRestoreGuard(a.socOutbox) == nil
	}); e != nil {
		// Any uncertain commit fences this process. Do not retry automatically.
		a.socFenced = true
		socError(w, e)
		return
	}
	if !a.socCommitAudit(op, reservation) || confirmLinkedSOCAudit(r.Context(), a.audit, j) != nil {
		a.socFenced = true
		// Journal may already be committed. Never report a refusal as proof of
		// non-dispatch, roll back, or append a replacement terminal on retry.
		socError(w, errSecurityHistory)
		return
	}
	if !a.policyReviewIdentity(r, role) {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.Context().Err() != nil || a.srv.rt.Load() != rt || runtimeRestoreGuard(a.socOutbox) != nil {
		socError(w, errSecurityHistory)
		return
	}
	writeJSON(w, map[string]any{"status": socStatusFor(j, p, writable), "receipt": op, "ticket": p.Tickets[c.IncidentID], "replayed": false, "admin_audit_durable_this_response": true})
}

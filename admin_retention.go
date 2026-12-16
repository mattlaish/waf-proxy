package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func retentionHTTPError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, errRetentionInput):
		http.Error(w, "invalid retention request", 400)
	case errors.Is(e, errRetentionConflict):
		http.Error(w, "retention revision conflict or limit", 409)
	case errors.Is(e, errRetentionDenied):
		http.Error(w, "retention authorization changed", 403)
	default:
		http.Error(w, "retention governance unavailable or busy", 503)
	}
}
func (a *adminServer) handleRetentionGovernance(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	role := roleReviewer
	if r.Method == http.MethodPost {
		role = roleAdmin
	}
	if !a.policyReviewIdentity(r, role) {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.URL.RawQuery == "pending=1" {
		a.handleRetentionPending(w, r)
		return
	}
	if a.srv == nil || r.URL.RawQuery != "" {
		if a.srv == nil {
			retentionHTTPError(w, errSecurityHistory)
		} else {
			retentionHTTPError(w, errRetentionInput)
		}
		return
	}
	h := a.srv.securityHistory
	var v retentionView
	var e error
	switch r.Method {
	case http.MethodGet:
		v, e = h.retentionState(r.Context(), time.Now().UTC())
	case http.MethodPost:
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			retentionHTTPError(w, errRetentionInput)
			return
		}
		c, err := decodeRetentionChange(raw)
		if err != nil {
			retentionHTTPError(w, err)
			return
		}
		// Serialize with existing configuration transaction; no HA mutation authority.
		a.srv.applyMu.Lock()
		defer a.srv.applyMu.Unlock()
		rt := a.srv.rt.Load()
		if rt == nil || rt.cfg.HA.Enabled || rt.cfg.HA.SyncConfig || !a.policyReviewIdentity(r, roleAdmin) {
			retentionHTTPError(w, errRetentionDenied)
			return
		}
		// The governance journal remains the authoritative mutation receipt.
		// Preserve existing memory-only operation; reserve persistent projection
		// capacity before committing when configured, without claiming two-store atomicity.
		var reservation *auditWriteReservation
		requested := false
		if a.audit != nil {
			a.audit.persistMu.Lock()
			requested = a.audit.persistenceRequested
			a.audit.persistMu.Unlock()
			if requested {
				reservation, e = a.audit.reserveAuditWrites(1)
				if e != nil {
					retentionHTTPError(w, e)
					return
				}
				defer a.audit.releaseAuditWrites(reservation)
			}
		}
		eventID, idErr := newDeliveryEventID()
		if requested && idErr != nil {
			retentionHTTPError(w, errSecurityHistory)
			return
		}
		actor := policyReviewActor(who(r))
		v, e = h.changeRetention(r.Context(), c, actor, time.Now().UTC(), func() bool { return a.policyReviewIdentity(r, roleAdmin) })
		if e == nil {
			v.AuditProjection = "unavailable"
			if a.audit != nil {
				entry := a.audit.addCapacityEntry(actor, "retention_governance."+c.Action, fmt.Sprintf("revision=%d head=%s", len(v.Revisions), v.Head), eventID, idErr, reservation)
				v.AuditEventID = entry.EventID
				switch {
				case entry.Durable && !entry.Truncated:
					v.AuditProjection = "durable_write_confirmed"
				case requested:
					v.AuditProjection = "unconfirmed"
				default:
					v.AuditProjection = "memory_only"
				}
			}
		}
	default:
		http.Error(w, "method not allowed", 405)
		return
	}
	if e != nil {
		retentionHTTPError(w, e)
		return
	}
	if !a.policyReviewIdentity(r, role) {
		http.Error(w, "authorization changed", 403)
		return
	}
	writeJSON(w, v)
}
func (a *adminServer) handleRetentionImpact(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.policyReviewIdentity(r, roleReviewer) {
		http.Error(w, "forbidden", 403)
		return
	}
	if a.srv == nil {
		retentionHTTPError(w, errSecurityHistory)
		return
	}
	if len(r.URL.RawQuery) > 64 {
		retentionHTTPError(w, errRetentionInput)
		return
	}
	q, e := url.ParseQuery(r.URL.RawQuery)
	days := 0
	if e != nil || len(q) > 1 {
		retentionHTTPError(w, errRetentionInput)
		return
	}
	if len(q) > 0 {
		v := q["days"]
		if len(v) != 1 {
			retentionHTTPError(w, errRetentionInput)
			return
		}
		days, e = strconv.Atoi(v[0])
		if e != nil || !retentionDaysValid(days) || strconv.Itoa(days) != v[0] {
			retentionHTTPError(w, errRetentionInput)
			return
		}
	}
	v, e := a.srv.securityHistory.retentionSimulation(r.Context(), days, time.Now().UTC())
	if e != nil {
		retentionHTTPError(w, e)
		return
	}
	if !a.policyReviewIdentity(r, roleReviewer) {
		http.Error(w, "authorization changed", 403)
		return
	}
	writeJSON(w, v)
}

// R14: inventory is read-only, export is a separately audited disclosure.
func (a *adminServer) handlePreservationInventory(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.policyReviewIdentity(r, roleReviewer) {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.URL.RawQuery != "" {
		retentionHTTPError(w, errRetentionInput)
		return
	}
	if a.srv == nil {
		retentionHTTPError(w, errSecurityHistory)
		return
	}
	v, e := a.srv.securityHistory.preservationInventory(r.Context(), time.Now().UTC())
	if e != nil {
		retentionHTTPError(w, e)
		return
	}
	if !a.policyReviewIdentity(r, roleReviewer) {
		http.Error(w, "authorization changed", 403)
		return
	}
	writeJSON(w, v)
}
func (a *adminServer) handlePreservationExport(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	if r.URL.RawQuery != "" {
		retentionHTTPError(w, errRetentionInput)
		return
	}
	if a.srv == nil {
		retentionHTTPError(w, errSecurityHistory)
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil {
		retentionHTTPError(w, errRetentionInput)
		return
	}
	q, e := decodePreservationRequest(raw)
	if e != nil {
		retentionHTTPError(w, e)
		return
	}
	if !a.preservationMu.TryLock() {
		retentionHTTPError(w, errSecurityHistory)
		return
	}
	defer a.preservationMu.Unlock()
	// Serialize policy changes and export admission, not network delivery.
	a.srv.applyMu.Lock()
	bundle, m, e := func() ([]byte, preservationManifest, error) {
		defer a.srv.applyMu.Unlock()
		rt := a.srv.rt.Load()
		if rt == nil || rt.cfg.HA.Enabled || rt.cfg.HA.SyncConfig || !a.policyReviewIdentity(r, roleAdmin) {
			return nil, preservationManifest{}, errRetentionDenied
		}
		b, m, e := a.srv.securityHistory.preservationExport(r.Context(), q, policyReviewActor(who(r)), time.Now().UTC())
		if e != nil {
			return nil, m, e
		}
		if r.Context().Err() != nil || !a.policyReviewIdentity(r, roleAdmin) {
			return nil, m, errRetentionDenied
		}
		// This is a durable authorization-to-disclose receipt, not a claim of delivery.
		if e = a.srv.securityHistory.prepareReceipt(m, preservationSHA(b), a.audit, func() bool { return r.Context().Err() == nil && a.policyReviewIdentity(r, roleAdmin) }); e != nil {
			return nil, m, e
		}

		return b, m, nil
	}()
	if e != nil {
		retentionHTTPError(w, e)
		return
	}
	if r.Context().Err() != nil || !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "authorization changed", 403)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"waf-preservation-segment-%d.zip\"", m.Segment.Index))
	w.Header().Set("X-WAF-Preservation-SHA256", preservationSHA(bundle))
	w.Header().Set("Content-Length", strconv.Itoa(len(bundle)))
	_, _ = w.Write(bundle)
}

// Exact historical lookup and explicit single-actor local assertion. No upload.
func (a *adminServer) handlePreservationReceipt(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	if a.srv == nil {
		retentionHTTPError(w, errSecurityHistory)
		return
	}
	h := a.srv.securityHistory
	if r.Method == http.MethodGet {
		q, e := url.ParseQuery(r.URL.RawQuery)
		if e == nil && len(r.URL.RawQuery) <= 256 && len(q) == 3 && len(q["reconcile"]) == 1 && q.Get("reconcile") == "1" && len(q["bundle_sha256"]) == 1 && len(q["event_id"]) == 1 && scopeDigest(q.Get("bundle_sha256")) && validDeliveryEventID(q.Get("event_id")) {
			v, e := h.reconcileAuditReport(r.Context(), a.audit, auditReconcileRequest{Bundle: q.Get("bundle_sha256"), EventID: q.Get("event_id")}, policyReviewActor(who(r)), false, func() bool { return a.policyReviewIdentity(r, roleAdmin) })
			if e != nil {
				retentionHTTPError(w, e)
				return
			}
			if !a.policyReviewIdentity(r, roleAdmin) {
				retentionHTTPError(w, errRetentionDenied)
				return
			}
			writeJSON(w, v)
			return
		}
		if e == nil && r.URL.RawQuery == "orphans=1" {
			v, e := h.auditOrphanView(r.Context(), a.audit)
			if e != nil {
				retentionHTTPError(w, e)
				return
			}
			if !a.policyReviewIdentity(r, roleAdmin) {
				retentionHTTPError(w, errRetentionDenied)
				return
			}
			writeJSON(w, v)
			return
		}
		if e == nil && r.URL.RawQuery == "capacity=1" {
			v, e := h.receiptCapacityView()
			if e != nil {
				retentionHTTPError(w, e)
				return
			}
			if !a.policyReviewIdentity(r, roleAdmin) {
				retentionHTTPError(w, errRetentionDenied)
				return
			}
			writeJSON(w, v)
			return
		}
		if e != nil || len(r.URL.RawQuery) > 100 || len(q) != 1 || len(q["bundle_sha256"]) != 1 || !scopeDigest(q.Get("bundle_sha256")) {
			retentionHTTPError(w, errRetentionInput)
			return
		}
		p, found, e := h.findReceipt(q.Get("bundle_sha256"))
		if e != nil {
			retentionHTTPError(w, e)
			return
		}
		if !a.policyReviewIdentity(r, roleAdmin) {
			retentionHTTPError(w, errRetentionDenied)
			return
		}
		if !found {
			http.Error(w, "receipt not found", 404)
			return
		}
		writeJSON(w, p)
		return
	}
	if r.Method == http.MethodPost && len(r.URL.RawQuery) == len("external=1&bundle_sha256=")+64 && strings.HasPrefix(r.URL.RawQuery, "external=1&bundle_sha256=") {
		bundle := strings.TrimPrefix(r.URL.RawQuery, "external=1&bundle_sha256=")
		if !scopeDigest(bundle) {
			retentionHTTPError(w, errRetentionInput)
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		if e != nil {
			retentionHTTPError(w, errRetentionInput)
			return
		}
		q, e := decodeExternalPreservationRequest(raw)
		if e != nil {
			retentionHTTPError(w, e)
			return
		}
		a.srv.applyMu.Lock()
		defer a.srv.applyMu.Unlock()
		rt := a.srv.rt.Load()
		if rt == nil || rt.cfg.HA.Enabled || rt.cfg.HA.SyncConfig || !a.policyReviewIdentity(r, roleAdmin) {
			retentionHTTPError(w, errRetentionDenied)
			return
		}
		v, e := h.recordExternalSignature(bundle, q, policyReviewActor(who(r)), a.audit, func() bool { return r.Context().Err() == nil && a.policyReviewIdentity(r, roleAdmin) })
		if e != nil {
			retentionHTTPError(w, e)
			return
		}
		if !a.policyReviewIdentity(r, roleAdmin) {
			retentionHTTPError(w, errRetentionDenied)
			return
		}
		writeJSON(w, v)
		return
	}
	if r.Method == http.MethodPost && r.URL.RawQuery == "reconcile=1" {
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if e != nil {
			retentionHTTPError(w, errRetentionInput)
			return
		}
		q, e := decodeAuditReconcile(raw)
		if e != nil {
			retentionHTTPError(w, e)
			return
		}
		a.srv.applyMu.Lock()
		defer a.srv.applyMu.Unlock()
		rt := a.srv.rt.Load()
		if rt == nil || rt.cfg.HA.Enabled || rt.cfg.HA.SyncConfig || !a.policyReviewIdentity(r, roleAdmin) {
			retentionHTTPError(w, errRetentionDenied)
			return
		}
		v, e := h.reconcileAuditReport(r.Context(), a.audit, q, policyReviewActor(who(r)), true, func() bool { return a.policyReviewIdentity(r, roleAdmin) })
		if e != nil {
			retentionHTTPError(w, e)
			return
		}
		if !a.policyReviewIdentity(r, roleAdmin) {
			retentionHTTPError(w, errRetentionDenied)
			return
		}
		writeJSON(w, v)
		return
	}
	if r.Method != http.MethodPost || r.URL.RawQuery != "" {
		retentionHTTPError(w, errRetentionInput)
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	if e != nil {
		retentionHTTPError(w, errRetentionInput)
		return
	}
	q, e := decodeReceiptRequest(raw)
	if e != nil {
		retentionHTTPError(w, e)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	rt := a.srv.rt.Load()
	if rt == nil || rt.cfg.HA.Enabled || rt.cfg.HA.SyncConfig || !a.policyReviewIdentity(r, roleAdmin) {
		retentionHTTPError(w, errRetentionDenied)
		return
	}
	p, e := h.reportReceipt(q, policyReviewActor(who(r)), a.audit, func() bool { return r.Context().Err() == nil && a.policyReviewIdentity(r, roleAdmin) })
	if e != nil {
		retentionHTTPError(w, e)
		return
	}
	if !a.policyReviewIdentity(r, roleAdmin) {
		retentionHTTPError(w, errRetentionDenied)
		return
	}
	writeJSON(w, p)
}

// Existing retention route and global named governance authority. Exact
// observation and explicit predecessor disposition; no publication/replay.
func (a *adminServer) handleRetentionPending(w http.ResponseWriter, r *http.Request) {
	if a.srv == nil || !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	var request *retentionPendingRequest
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if e != nil {
			retentionHTTPError(w, errRetentionInput)
			return
		}
		q, e := decodeRetentionPending(raw)
		if e != nil {
			retentionHTTPError(w, e)
			return
		}
		request = &q
	default:
		http.Error(w, "method not allowed", 405)
		return
	}
	if !a.srv.applyMu.TryLock() {
		retentionHTTPError(w, errSecurityHistory)
		return
	}
	defer a.srv.applyMu.Unlock()
	authorized := func() bool {
		rt := a.srv.rt.Load()
		return r.Context().Err() == nil && rt != nil && !rt.cfg.HA.Enabled && !rt.cfg.HA.SyncConfig && a.policyReviewIdentity(r, roleAdmin)
	}
	if !authorized() {
		retentionHTTPError(w, errRetentionDenied)
		return
	}
	v, id, e := a.srv.securityHistory.retentionPending(r.Context(), request, policyReviewActor(who(r)), a.audit, authorized)
	if e != nil {
		retentionHTTPError(w, e)
		return
	}
	if !authorized() {
		retentionHTTPError(w, errRetentionDenied)
		return
	}
	writeJSON(w, struct {
		retentionPendingView
		AuditEventID string `json:"audit_event_id,omitempty"`
	}{v, id})
}

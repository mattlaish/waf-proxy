package main

import (
	"fmt"
	"net/http"
)

// The selector is an exact runtime-local identity, not a user, address or
// application session. Never select by path, peer or a caller-chosen reason.
type wsTerminateRequest struct {
	RuntimeEpoch string `json:"runtime_epoch"`
	SessionID    string `json:"session_id"`
}

func (l *wsLifecycle) terminationTarget(req wsTerminateRequest) *wsSession {
	if l == nil || !validDeliveryEventID(req.RuntimeEpoch) || !validDeliveryEventID(req.SessionID) {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.draining || l.epoch != req.RuntimeEpoch {
		return nil
	}
	for s := range l.active {
		if s.id != req.SessionID {
			continue
		}
		s.mu.Lock()
		eligible := !s.stopped && s.frontend != nil && s.backend != nil && validDeliveryEventID(s.startEvent)
		s.mu.Unlock()
		if eligible {
			return s
		}
		return nil
	}
	return nil
}

// This is a narrow local lifecycle action, not a policy apply or a grant of
// network/peer authority. Policy changes still retire the whole old runtime.
func (a *adminServer) handleWebSocketTerminate(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.reviewIdentity(r, roleAdmin) {
		http.Error(w, "named global OIDC MFA admin required", 403)
		return
	}
	var req wsTerminateRequest
	if !reviewJSON(w, r, &req, 1024) {
		return
	}
	if !validDeliveryEventID(req.RuntimeEpoch) || !validDeliveryEventID(req.SessionID) {
		http.Error(w, "invalid runtime/session selector", 400)
		return
	}
	if a.srv == nil || a.audit == nil || !a.srv.applyMu.TryLock() {
		http.Error(w, "session management unavailable or busy", 503)
		return
	}
	defer a.srv.applyMu.Unlock()
	authorized := func() bool { return r.Context().Err() == nil && a.reviewIdentity(r, roleAdmin) }
	if !authorized() {
		http.Error(w, "authorization changed", 403)
		return
	}
	rt := a.srv.rt.Load()
	if rt == nil || a.srv.draining.Load() {
		http.Error(w, "runtime unavailable or draining", 503)
		return
	}
	s := rt.wsLifecycle.terminationTarget(req)
	if s == nil {
		http.Error(w, "session no longer eligible; refresh inventory", 409)
		return
	}
	reservation, err := a.audit.reserveAuditWrites(2)
	if err != nil {
		http.Error(w, "session operation not performed; audit capacity unavailable", 503)
		return
	}
	defer a.audit.releaseAuditWrites(reservation)
	intentID, idErr := newDeliveryEventID()
	terminalID, terminalErr := newDeliveryEventID()
	if idErr != nil || terminalErr != nil || !validDeliveryEventID(intentID) || !validDeliveryEventID(terminalID) || intentID == terminalID {
		http.Error(w, "session operation not performed; audit identity unavailable", 503)
		return
	}
	if !authorized() {
		http.Error(w, "authorization changed", 403)
		return
	}
	selector := fmt.Sprintf("runtime=%s session=%s endpoint=%s admission_event=%s", req.RuntimeEpoch, req.SessionID, s.endpoint, s.startEvent)
	intent := a.audit.addCapacityEntry(who(r).user, "websocket.terminate.intent", selector, intentID, idErr, reservation)
	if !intent.Durable || intent.Truncated || intent.EventID != intentID {
		http.Error(w, "session operation not performed; durable intent unavailable", 503)
		return
	}
	// A natural end or policy retirement can race the intent. Record the actual
	// local decision, never fabricate a peer close acknowledgement.
	status := 409
	outcome := "NOT_REQUESTED_SESSION_CHANGED"
	if !authorized() {
		status = 403
		outcome = "NOT_REQUESTED_AUTHORIZATION_CHANGED"
	} else if a.srv.rt.Load() == rt && !a.srv.draining.Load() && rt.wsLifecycle.terminationTarget(req) == s && s.stopIf(wsEndOperator, true) {
		status = 200
		outcome = "LOCAL_STOP_REQUESTED"
	}
	terminal := a.audit.addCapacityEntry(who(r).user, "websocket.terminate", fmt.Sprintf("intent=%s %s outcome=%s peer_close_verified=false copy_join_verified=false", intentID, selector, outcome), terminalID, terminalErr, reservation)
	if !terminal.Durable || terminal.Truncated || terminal.EventID != terminalID {
		http.Error(w, "local termination may have been requested; audit outcome unconfirmed; refresh inventory without retry", 503)
		return
	}
	if status != 200 {
		http.Error(w, "session termination not requested; "+outcome, status)
		return
	}
	writeJSON(w, map[string]any{"runtime_epoch": req.RuntimeEpoch, "session_id": req.SessionID, "outcome": outcome, "audit_event_id": terminalID, "admin_audit_durable_this_response": true, "peer_close_verified": false, "copy_join_verified": false})
}

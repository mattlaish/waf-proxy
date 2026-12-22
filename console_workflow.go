package main

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

var errDeliveryConfigChanged = errors.New("active delivery settings changed; review the current destination and test again")

type deliveryTestRequest struct {
	ExpectedGeneration *uint64 `json:"expected_generation"`
	ExpectedToken      string  `json:"expected_token"`
}

func decodeDeliveryTest(w http.ResponseWriter, r *http.Request) (*deliveryTestRequest, bool) {
	if r.Body == nil || r.ContentLength == 0 {
		return &deliveryTestRequest{}, true
	} // compatibility for existing clients
	var input deliveryTestRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		http.Error(w, "invalid delivery test request", 400)
		return nil, false
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "invalid delivery test request", 400)
		return nil, false
	}
	return &input, true
}

func (a *adminServer) handleNotifyHandle(w http.ResponseWriter, r *http.Request) {
	a.handleNotificationAuditMutation(w, r, "notification.handled")
}

// Re-observe the existing authenticated global Reviewer+ authority after
// waiting for applyMu or audit I/O. Do not delegate a new role or route.
func (a *adminServer) notificationMutationAuthorized(r *http.Request) bool {
	id := who(r)
	if r.Context().Err() != nil || roleRank(id.role) < roleRank(roleReviewer) || len(r.Header.Values("Authorization")) != 1 {
		return false
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return false
	}
	if id.method == "break_glass" {
		if subtle.ConstantTimeCompare([]byte(token), []byte(a.token)) != 1 || (a.scopeRequired && strings.HasPrefix(token, scopeServicePrefix)) {
			return false
		}
	} else {
		if a.sessions == nil {
			return false
		}
		sess, found := a.sessions.lookup(token)
		if !found || sess.user != id.user || sess.role != id.role || sess.method != id.method || sess.accountID != id.accountID || (a.oidcRequired && (sess.method != "oidc_mfa" || !a.oidc.correctOrigin(r))) {
			return false
		}
		if sess.method == "password" && a.srv != nil {
			rt := a.srv.rt.Load()
			if rt == nil {
				return false
			}
			found := false
			for _, u := range rt.cfg.Users {
				if u.Username == sess.user && u.AccountID == sess.accountID && u.Role == sess.role && !u.Disabled {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	fresh, ok := a.scopeIdentity(id, r)
	return ok && scopeRouteAllowed(fresh, scopeGlobal, r.Method)
}

// Notification review flags and dismissal are process-local, not a durable
// transaction store. The original Audit is the durable management evidence;
// record a selector intent before changing the list and the actual matched
// count afterwards. A missing terminal is not proof that nothing happened.
func (a *adminServer) handleNotificationAuditMutation(w http.ResponseWriter, r *http.Request, action string) {
	id, all, ok := decodeIDReq(w, r)
	if !ok {
		return
	}
	if action == "notification.handled" {
		all = false // preserve the original single-item handle operation
	}
	if a.srv == nil || a.srv.notify == nil || a.audit == nil {
		http.Error(w, "notification management unavailable", 503)
		return
	}
	if !a.srv.applyMu.TryLock() {
		http.Error(w, "notification management busy", 503)
		return
	}
	defer a.srv.applyMu.Unlock()
	if !a.notificationMutationAuthorized(r) {
		http.Error(w, "authorization changed", 403)
		return
	}
	reservation, err := a.audit.reserveAuditWrites(2)
	if err != nil {
		http.Error(w, "notification operation not performed; durable audit capacity unavailable", 503)
		return
	}
	defer a.audit.releaseAuditWrites(reservation)
	if !a.notificationMutationAuthorized(r) {
		http.Error(w, "authorization changed", 403)
		return
	}
	selector := fmt.Sprintf("local_id=%d all=%t state=process_local", id, all)
	intentID, idErr := newDeliveryEventID()
	terminalID, terminalErr := newDeliveryEventID()
	if idErr != nil || terminalErr != nil || !validDeliveryEventID(intentID) || !validDeliveryEventID(terminalID) || intentID == terminalID {
		http.Error(w, "notification operation not performed; audit identity unavailable", 503)
		return
	}
	actor := policyReviewActor(who(r))
	intent := a.audit.addCapacityEntry(actor, action+".intent", selector, intentID, idErr, reservation)
	if !intent.Durable || intent.Truncated || intent.EventID != intentID || intent.Detail != selector {
		http.Error(w, "notification operation not performed; durable audit intent unavailable", 503)
		return
	}
	if !a.notificationMutationAuthorized(r) {
		detail := "intent=" + intentID + " " + selector + " outcome=authorization_changed"
		terminal := a.audit.addCapacityEntry(actor, action+".not_performed", detail, terminalID, terminalErr, reservation)
		if !terminal.Durable || terminal.Truncated || terminal.EventID != terminalID || terminal.Detail != detail {
			http.Error(w, "notification not performed; durable refusal evidence uncertain", 503)
			return
		}
		http.Error(w, "authorization changed; notification operation not performed", 403)
		return
	}
	matched := 0
	switch action {
	case "notification.read":
		matched = a.srv.notify.markRead(id, all)
	case "notification.dismiss":
		matched = a.srv.notify.dismiss(id, all)
	case "notification.handled":
		if a.srv.notify.markHandled(id) {
			matched = 1
		}
	default:
		http.Error(w, "unsupported notification operation", 400)
		return
	}
	detail := fmt.Sprintf("intent=%s %s matched=%d", intent.EventID, selector, matched)
	terminal := a.audit.addCapacityEntry(actor, action, detail, terminalID, terminalErr, reservation)
	if !terminal.Durable || terminal.Truncated || terminal.EventID != terminalID || terminal.Detail != detail {
		http.Error(w, "notification operation executed against local list; durable audit outcome unconfirmed; refresh before retry", 503)
		return
	}
	if action == "notification.handled" && matched == 0 {
		http.Error(w, "notification no longer available", 404)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "matched": matched, "state": "process_local", "admin_audit_durable_this_response": true, "audit_event_id": terminal.EventID})
}

// Shared operator-only delivery test authority. The existing Apply lock keeps
// the confirmed active generation stable through the bounded transport call.
// The attempt is a synthetic test, never a policy commit or receiver proof.
func (a *adminServer) runReviewedDeliveryTest(w http.ResponseWriter, r *http.Request, kind string,
	observe func() (uint64, string, bool), send func(*deliveryTestRequest, string) error, stats func() map[string]any) {
	var in deliveryTestRequest
	if !a.requireNamedGovernance(w, r, roleOperator) {
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid delivery test selector", 400)
		return
	}
	if !reviewJSON(w, r, &in, 1024) {
		return
	}
	if in.ExpectedGeneration == nil || in.ExpectedToken == "" || len(in.ExpectedToken) > 256 {
		http.Error(w, "exact active generation and token required", 400)
		return
	}
	if a.srv == nil || a.audit == nil || !a.srv.applyMu.TryLock() {
		http.Error(w, "delivery test unavailable or busy", 503)
		return
	}
	defer a.srv.applyMu.Unlock()
	if !a.policyReviewIdentity(r, roleOperator) || r.Context().Err() != nil {
		http.Error(w, "named operator required", 403)
		return
	}
	generation, token, enabled := observe()
	if !enabled {
		http.Error(w, "no active destination", 400)
		return
	}
	if generation != *in.ExpectedGeneration || token != in.ExpectedToken {
		http.Error(w, "active delivery target changed", 409)
		return
	}
	reservation, err := a.audit.reserveAuditWrites(2)
	if err != nil {
		http.Error(w, "durable audit capacity unavailable", 503)
		return
	}
	defer a.audit.releaseAuditWrites(reservation)
	intentID, e1 := newDeliveryEventID()
	terminalID, e2 := newDeliveryEventID()
	if e1 != nil || e2 != nil || intentID == terminalID {
		http.Error(w, "audit identity unavailable", 503)
		return
	}
	actor := policyReviewActor(who(r))
	detail := fmt.Sprintf("generation=%d target_token_sha256=%s synthetic=true", generation, reviewHash([]byte(token)))
	if !a.policyReviewIdentity(r, roleOperator) || r.Context().Err() != nil {
		http.Error(w, "authorization changed", 403)
		return
	}
	intent := a.audit.addCapacityEntry(actor, kind+".test.intent", detail, intentID, nil, reservation)
	if !intent.Durable || intent.Truncated {
		http.Error(w, "delivery test not performed; audit intent uncertain", 503)
		return
	}
	state := "not_dispatched"
	if g, t, on := observe(); on && g == generation && t == token &&
		a.policyReviewIdentity(r, roleOperator) && r.Context().Err() == nil {
		// Transport failure may be a lost response, not proof of non-delivery.
		state = "transport_unconfirmed"
		if send(&in, intentID) == nil {
			state = "transport_accepted"
		}
	}
	terminal := a.audit.addCapacityEntry(actor, kind+".test.outcome",
		"intent="+intentID+" "+detail+" state="+state, terminalID, nil, reservation)
	setJSONSecurityHeaders(w)
	out := map[string]any{"ok": state == "transport_accepted" && terminal.Durable && !terminal.Truncated,
		"source": "active", "receipt_verified": false, "external_index_verified": false,
		"intent_event_id": intentID, "transport_state": state, "admin_audit_durable_this_response": terminal.Durable && !terminal.Truncated}
	if !terminal.Durable || terminal.Truncated {
		out["ok"] = false
		out["state"] = "outcome_uncertain"
		w.WriteHeader(503)
	} else {
		out["audit_event_id"] = terminalID
		if state == "not_dispatched" {
			w.WriteHeader(409)
		} else if state != "transport_accepted" {
			w.WriteHeader(502)
		}
	}
	out["delivery"] = stats()
	_ = json.NewEncoder(w).Encode(out)
}

func (a *adminServer) handleNotifyTest(w http.ResponseWriter, r *http.Request) {
	if a.srv == nil || a.srv.notify == nil {
		http.Error(w, "delivery unavailable", 503)
		return
	}
	n := a.srv.notify
	observe := func() (uint64, string, bool) {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.delivery.current(), n.delivery.configToken(), n.cfg.WebhookURL != ""
	}
	a.runReviewedDeliveryTest(w, r, "notification.webhook", observe, func(in *deliveryTestRequest, eventID string) error {
		n.mu.Lock()
		cfg, generation, token := n.cfg, n.delivery.current(), n.delivery.configToken()
		n.mu.Unlock()
		if generation != *in.ExpectedGeneration || token != in.ExpectedToken || cfg.WebhookURL == "" {
			return errDeliveryConfigChanged
		}
		_, err := n.sendWebhook(cfg.WebhookURL, cfg.WebhookKind, notification{
			EventID: eventID, Level: "info", Kind: "test", Title: "WAF delivery test",
			Body: "Operator-requested transport test; not an attack or confirmed ticket."}, cfg, generation)
		return err
	}, n.webhookDeliveryStats)
}

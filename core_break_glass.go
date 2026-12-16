package main

// Explicit, process-local emergency authority. Separate credential namespace
// and route catalogue: a grant is NEVER a regular admin session or OIDC actor.
import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const breakGlassMaxTTL = 30 * time.Minute

type breakGlassGrant struct {
	id, actor, accountID, passwordHash string
	tokenHash                          [32]byte
	expires                            time.Time
	timer                              *time.Timer
}

func (a *adminServer) configureBreakGlass(pinned, tls bool, addr string) {
	account, present := os.LookupEnv("WAF_BREAK_GLASS_ACCOUNT_ID")
	if !present {
		return
	}
	// Reserve the selected account from routine login even when activation
	// configuration is refused. No remote management listener enrollment.
	if !validLocalAccountID(account) {
		a.log.Error("break-glass account identity invalid")
		return
	}
	a.breakGlassAccount = account
	host, _, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	a.breakGlassEnabled = pinned && len(a.token) >= 32 && !strings.HasPrefix(a.token, "wafbg_") && tls && err == nil && ip != nil && ip.IsLoopback()
	if !a.breakGlassEnabled {
		a.log.Error("break-glass requires pinned master and literal loopback native TLS listener")
	}
}

func (a *adminServer) registerBreakGlass(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/admin/break-glass/activate", a.handleBreakGlassActivate)
	mux.HandleFunc("GET /api/admin/break-glass/status", a.handleBreakGlassStatus)
	mux.HandleFunc("GET /api/admin/break-glass/disposition", a.handleBreakGlassDisposition)
	mux.HandleFunc("POST /api/admin/break-glass/reconcile", a.handleBreakGlassReconcile)
	mux.HandleFunc("POST /api/admin/break-glass/revoke-session", a.handleBreakGlassRevokeSession)
	mux.HandleFunc("POST /api/admin/break-glass/revoke", a.handleBreakGlassRevoke)
}

func (a *adminServer) breakGlassLocal(r *http.Request) bool {
	if !a.breakGlassEnabled || a.srv == nil || !a.srv.adminTLS || r.TLS == nil {
		return false
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	ip := net.ParseIP(h)
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if err != nil || ip == nil || !ip.IsLoopback() || !ok || local == nil {
		return false
	}
	h, _, err = net.SplitHostPort(local.String())
	ip = net.ParseIP(h)
	if err != nil || ip == nil || !ip.IsLoopback() {
		return false
	}
	// Native console clients only; not a browser or reverse-proxy contract.
	for key := range r.Header {
		k := strings.ToLower(key)
		if k == "origin" || k == "referer" || k == "forwarded" || k == "via" || strings.HasPrefix(k, "x-forwarded-") || strings.HasPrefix(k, "sec-fetch-") {
			return false
		}
	}
	return true
}

func breakGlassBearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(h, "Bearer ")
}

func validBreakGlassTicket(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func validBreakGlassReason(s string) bool {
	switch s {
	case "idp_unavailable", "session_incident", "transaction_recovery":
		return true
	}
	return false
}

// Caller holds applyMu. The account is provisioned through the existing
// managed configuration/identity migration, not a new credential database.
func (a *adminServer) breakGlassAccountLocked() (UserConfig, bool) {
	rt := a.srv.rt.Load()
	if rt == nil || a.srv.draining.Load() {
		return UserConfig{}, false
	}
	for _, u := range rt.cfg.Users {
		if u.AccountID == a.breakGlassAccount && validLocalAccountID(u.AccountID) && !u.Disabled && u.Role == roleAdmin {
			return u, true
		}
	}
	return UserConfig{}, false
}

// Invalidate before the audit; no audit failure may restore a grant.
func (a *adminServer) clearBreakGlassLocked(g *breakGlassGrant, action string) bool {
	if g == nil || a.breakGlassGrant != g {
		return false
	}
	a.breakGlassGrant = nil
	if g.timer != nil {
		g.timer.Stop()
	}
	if a.audit == nil {
		return false
	}
	detail := "grant=" + g.id
	entry := a.audit.addEntry(g.actor, "break_glass."+action, detail)
	return entry.User == g.actor && validBreakGlassAudit(entry, "break_glass."+action, detail)
}

func (a *adminServer) activeBreakGlassLocked(now time.Time) *breakGlassGrant {
	g := a.breakGlassGrant
	if g == nil {
		return nil
	}
	if !now.Before(g.expires) {
		a.clearBreakGlassLocked(g, "expired")
		return nil
	}
	u, ok := a.breakGlassAccountLocked()
	if !ok || u.AccountID != g.accountID || u.PasswordHash != g.passwordHash {
		a.clearBreakGlassLocked(g, "identity_revoked")
		return nil
	}
	return g
}

func (a *adminServer) authorizedBreakGlassLocked(r *http.Request) *breakGlassGrant {
	if !a.breakGlassLocal(r) || r.Context().Err() != nil {
		return nil
	}
	token := breakGlassBearer(r)
	if !strings.HasPrefix(token, "wafbg_") || len(token) != 49 {
		return nil
	}
	g := a.activeBreakGlassLocked(time.Now())
	digest := sha256.Sum256([]byte(token))
	if g == nil || subtle.ConstantTimeCompare(g.tokenHash[:], digest[:]) != 1 {
		return nil
	}
	return g
}

// Caller holds applyMu. The existing writer is the sole persistence authority.
// A ring entry, a truncated row or an unmatched identity is not evidence.
func (a *adminServer) breakGlassWriteEvidence(actor, action, detail, id string, reservation *auditWriteReservation) bool {
	if a.audit == nil || reservation == nil || !validDeliveryEventID(id) {
		return false
	}
	entry := a.audit.addCapacityEntry(actor, action, detail, id, nil, reservation)
	return entry.EventID == id && entry.User == actor && validBreakGlassAudit(entry, action, detail)
}

func (a *adminServer) breakGlassObservationAudit(r *http.Request, g *breakGlassGrant, action, detail string) (string, bool) {
	reservation, err := a.audit.reserveAuditWrites(1)
	if err != nil {
		return "", false
	}
	defer a.audit.releaseAuditWrites(reservation)
	id, err := newDeliveryEventID()
	if err != nil || a.authorizedBreakGlassLocked(r) != g || !a.breakGlassWriteEvidence(g.actor, action, detail, id, reservation) || a.authorizedBreakGlassLocked(r) != g {
		return "", false
	}
	return id, true
}

func (a *adminServer) handleBreakGlassActivate(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	token := breakGlassBearer(r)
	if !a.breakGlassLocal(r) || r.URL.RawQuery != "" || token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(a.token)) != 1 {
		http.Error(w, "emergency activation unavailable", 403)
		return
	}
	var in struct {
		Password string `json:"password"`
		Reason   string `json:"reason"`
		Ticket   string `json:"ticket"`
	}
	if !reviewJSON(w, r, &in, 4096) {
		return
	}
	if len(in.Password) < 1 || len(in.Password) > 1024 || !validBreakGlassReason(in.Reason) || !validBreakGlassTicket(in.Ticket) {
		http.Error(w, "invalid emergency activation request", 400)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if a.activeBreakGlassLocked(time.Now()) != nil {
		http.Error(w, "one emergency grant already active; renewal unavailable", 409)
		return
	}
	keys := loginAttemptKeys(r, "break-glass:"+a.breakGlassAccount)
	now := time.Now()
	if ok, _ := a.loginLimiter.allow(keys, now); !ok {
		http.Error(w, "emergency authentication throttled", 429)
		return
	}
	u, ok := a.breakGlassAccountLocked()
	if !ok || !verifyPassword(in.Password, u.PasswordHash) {
		a.loginLimiter.failure(keys, now)
		if a.audit != nil {
			a.audit.add("recovery:"+a.breakGlassAccount, "break_glass.authentication_refused", "")
		}
		http.Error(w, "emergency authentication refused", 403)
		return
	}
	// Reserve ordinary Audit capacity for the activation and a known refusal
	// after admission. Neither capacity nor an intent grants any authority.
	reservation, reserveErr := a.audit.reserveAuditWrites(2)
	if reserveErr != nil {
		http.Error(w, "emergency activation audit capacity unavailable", 503)
		return
	}
	defer a.audit.releaseAuditWrites(reservation)
	id, err := newDeliveryEventID()
	activationID, activationErr := newDeliveryEventID()
	refusalID, refusalErr := newDeliveryEventID()
	secret, e := oidcRandom()
	if err != nil || activationErr != nil || refusalErr != nil || activationID == refusalID || e != nil || len(secret) != 43 || r.Context().Err() != nil {
		http.Error(w, "emergency activation unavailable", 503)
		return
	}
	bearer := "wafbg_" + secret
	expires := time.Now().Add(breakGlassMaxTTL)
	g := &breakGlassGrant{id: id, actor: "recovery:" + u.AccountID, accountID: u.AccountID, passwordHash: u.PasswordHash, tokenHash: sha256.Sum256([]byte(bearer)), expires: expires}
	detail := fmt.Sprintf("grant=%s reason=%s ticket=%s expires=%s", id, in.Reason, in.Ticket, expires.UTC().Format(time.RFC3339Nano))
	if !a.breakGlassWriteEvidence(g.actor, "break_glass.activated", detail, activationID, reservation) {
		http.Error(w, "emergency activation audit unavailable or uncertain", 503)
		return
	}
	w.Header().Set("X-WAF-Audit-Event-ID", activationID)
	if !time.Now().Before(expires) || r.Context().Err() != nil {
		// No bearer is published. Preserve a separate observation, rather than
		// rewriting the admitted activation record. Failure still grants nothing.
		refusal := "grant=" + g.id + " activation_event_id=" + activationID
		if a.breakGlassWriteEvidence(g.actor, "break_glass.activation_not_issued", refusal, refusalID, reservation) {
			w.Header().Set("X-WAF-Audit-Event-ID", refusalID)
		}
		http.Error(w, "emergency grant not issued", 503)
		return
	}
	a.breakGlassGrant = g
	a.loginLimiter.success(keys)
	g.timer = time.AfterFunc(time.Until(expires), func() {
		a.srv.applyMu.Lock()
		defer a.srv.applyMu.Unlock()
		if a.breakGlassGrant == g {
			a.clearBreakGlassLocked(g, "expired")
		}
	})
	writeJSON(w, map[string]any{"token": bearer, "grant_id": id, "actor": g.actor, "expires_at": expires.UTC(), "renewable": false, "scope": "emergency_only", "audit_event_id": activationID})
}

func (a *adminServer) handleBreakGlassStatus(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.breakGlassLocal(r) || r.URL.RawQuery != "" {
		http.Error(w, "emergency status unavailable", 403)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	g := a.authorizedBreakGlassLocked(r)
	if g == nil {
		http.Error(w, "emergency grant unavailable", 403)
		return
	}
	eventID, ok := a.breakGlassObservationAudit(r, g, "break_glass.status_observed", "grant="+g.id)
	if !ok {
		http.Error(w, "emergency status evidence unavailable", 503)
		return
	}
	w.Header().Set("X-WAF-Audit-Event-ID", eventID)
	writeJSON(w, map[string]any{"grant_id": g.id, "actor": g.actor, "expires_at": g.expires.UTC(), "audit_durable": true, "audit_event_id": eventID, "renewable": false, "scope": "status_disposition_local_oidc_revocation_exact_review_recovery", "ha_sync_authority": false, "policy_publish_authority": false})
}

func (a *adminServer) handleBreakGlassDisposition(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.breakGlassLocal(r) {
		http.Error(w, "emergency diagnostics unavailable", 403)
		return
	}
	// ParseQuery errors must not be silently discarded.
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 1 || len(q["version"]) != 1 || !validDeliveryEventID(q.Get("version")) {
		http.Error(w, "exact version required", 400)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	g := a.authorizedBreakGlassLocked(r)
	if g == nil {
		http.Error(w, "emergency grant unavailable", 403)
		return
	}
	o, err := observeReviewDisposition(r.Context(), a.audit, a.srv.configPath, q.Get("version"))
	if err != nil {
		http.Error(w, "emergency evidence unavailable", 503)
		return
	}
	eventID, ok := a.breakGlassObservationAudit(r, g, "break_glass.disposition_observed", "grant="+g.id+" version="+q.Get("version"))
	if !ok {
		http.Error(w, "emergency evidence unavailable", 503)
		return
	}
	w.Header().Set("X-WAF-Audit-Event-ID", eventID)
	writeJSON(w, o)
}

func (a *adminServer) handleBreakGlassRevokeSession(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.breakGlassLocal(r) || r.URL.RawQuery != "" {
		http.Error(w, "emergency revocation unavailable", 403)
		return
	}
	var in struct {
		User string `json:"user"`
	}
	if !reviewJSON(w, r, &in, 4096) {
		return
	}
	if !scopeOIDCUser(in.User) {
		http.Error(w, "exact OIDC identity required", 400)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	g := a.authorizedBreakGlassLocked(r)
	if g == nil {
		http.Error(w, "emergency grant unavailable", 403)
		return
	}
	// The existing emergency lane requires durable evidence before dispatch.
	// Reserve its two records, not a new capacity or a persistent session.
	reservation, err := a.audit.reserveAuditWrites(2)
	if err != nil {
		http.Error(w, "emergency revocation audit capacity unavailable; use existing protective revocation", 503)
		return
	}
	defer a.audit.releaseAuditWrites(reservation)
	intentID, intentErr := newDeliveryEventID()
	terminalID, terminalErr := newDeliveryEventID()
	if intentErr != nil || terminalErr != nil || intentID == terminalID || a.authorizedBreakGlassLocked(r) != g {
		http.Error(w, "emergency revocation not dispatched", 503)
		return
	}
	detail := "grant=" + g.id + " user=" + in.User
	if !a.breakGlassWriteEvidence(g.actor, "break_glass.revoke_session_intent", detail, intentID, reservation) {
		http.Error(w, "emergency revocation intent unavailable; use existing protective revocation", 503)
		return
	}
	w.Header().Set("X-WAF-Audit-Intent-ID", intentID)
	terminalDetail := detail + " intent_event_id=" + intentID
	if a.authorizedBreakGlassLocked(r) != g {
		if a.breakGlassWriteEvidence(g.actor, "break_glass.revoke_session_not_dispatched", terminalDetail, terminalID, reservation) {
			w.Header().Set("X-WAF-Audit-Event-ID", terminalID)
		}
		http.Error(w, "emergency revocation not dispatched", 503)
		return
	}
	// The helper always invalidates the existing local sessions first. A
	// subsequent review or audit failure cannot restore them. New logins and
	// IdP-wide revocation are outside this observation.
	action := "break_glass.revoke_session_completed"
	revokeEntry, revokeErr := a.revokeOIDCIdentityLocked(identity{user: g.actor, accountID: g.accountID, method: "emergency_recovery"}, in.User)
	if revokeErr != nil {
		action = "break_glass.revoke_session_uncertain"
	}
	terminalDetail += " local_sessions_revocation_performed=true"
	if validLocalOIDCRevocationAudit(revokeEntry, g.actor, in.User) {
		terminalDetail += " local_revocation_event_id=" + revokeEntry.EventID
	}
	confirmed := a.breakGlassWriteEvidence(g.actor, action, terminalDetail, terminalID, reservation)
	if confirmed {
		w.Header().Set("X-WAF-Audit-Event-ID", terminalID)
	}
	if revokeErr != nil || !confirmed {
		http.Error(w, "local session revocation performed; review or durable audit outcome unconfirmed", 503)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "scope": "local_sessions_only", "grant_id": g.id, "intent_event_id": intentID, "audit_event_id": terminalID})
}

func (a *adminServer) handleBreakGlassRevoke(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.breakGlassLocal(r) || r.URL.RawQuery != "" {
		http.Error(w, "emergency grant unavailable", 403)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	g := a.authorizedBreakGlassLocked(r)
	if g == nil {
		http.Error(w, "emergency grant unavailable", 403)
		return
	}
	if !a.clearBreakGlassLocked(g, "revoked") {
		http.Error(w, "grant revoked; durable audit unavailable", 503)
		return
	}
	writeJSON(w, map[string]any{"revoked": true})
}

const breakGlassReviewReconciled = "policy_review.emergency_outcome_reconciled"

func validBreakGlassActor(actor string) bool {
	return strings.HasPrefix(actor, "recovery:") && validLocalAccountID(strings.TrimPrefix(actor, "recovery:"))
}

// Restricted to the new recovery audit types. Never accepted as a proposal,
// approver, OIDC subject, scope-policy principal, service or HA peer.
func validBreakGlassAudit(e auditEntry, action, detail string) bool {
	t, err := time.Parse(time.RFC3339Nano, e.CreatedAt)
	return err == nil && !t.IsZero() && t.UTC().Format(time.RFC3339Nano) == e.CreatedAt &&
		validDeliveryEventID(e.EventID) && validBreakGlassActor(e.User) && e.Durable &&
		!e.Truncated && e.Action == action && e.Detail == detail && len(e.Time) == 19
}

func (a *adminServer) handleBreakGlassReconcile(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.breakGlassLocal(r) || r.URL.RawQuery != "" {
		http.Error(w, "emergency recovery unavailable", 403)
		return
	}
	var in struct {
		Version    string `json:"version"`
		Target     string `json:"target_sha256"`
		IntentSHA  string `json:"intent_sha256"`
		TerminalID string `json:"terminal_event_id"`
	}
	if !reviewJSON(w, r, &in, 4096) {
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	g := a.authorizedBreakGlassLocked(r)
	if g == nil {
		http.Error(w, "emergency grant unavailable", 403)
		return
	}
	// Same recovery engine and all existing state/evidence constraints.
	// Does not authorize new policy dispatch or emergency exception activation.
	authorized := func() bool {
		return a.authorizedBreakGlassLocked(r) == g && a.coreReviewStoreReady()
	}
	a.reconcileReviewOutcomeAuthorized(w, r, in.Version, in.Target, in.IntentSHA, in.TerminalID, authorized, g.actor, g.id)
}

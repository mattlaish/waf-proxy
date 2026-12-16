package main

// Management-only OIDC relying party. Never uses API identity policy state.
// Deliberately supports a single pinned HTTPS provider, code+S256, RS256 and
// client_secret_basic. No implicit flow, discovery, refresh or cookie API auth.
import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const oidcCallbackPath = "/auth/oidc/callback"
const oidcStateCookie = "__Host-waf-oidc"
const oidcMaxPending = 256
const oidcLoginTTL = 5 * time.Minute

type adminOIDCConfig struct {
	Issuer                string            `json:"issuer"`
	AuthorizationEndpoint string            `json:"authorization_endpoint"`
	TokenEndpoint         string            `json:"token_endpoint"`
	JWKSURI               string            `json:"jwks_uri"`
	RedirectURI           string            `json:"redirect_uri"`
	ClientID              string            `json:"client_id"`
	RequiredACR           string            `json:"required_acr"`
	GroupRoles            map[string]string `json:"group_roles"`
}
type oidcAttempt struct {
	nonce, verifier, browser string
	created                  time.Time
}
type adminOIDC struct {
	cfg                  adminOIDCConfig
	secret, origin, host string
	client               *http.Client
	mu                   sync.Mutex
	pending              map[string]oidcAttempt
	exchanges            chan struct{}
}

func oidcHTTPS(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return nil, errors.New("invalid pinned HTTPS URL")
	}
	return u, nil
}
func newAdminOIDC(raw, secret string) (*adminOIDC, error) {
	if len(raw) == 0 || len(raw) > 32<<10 || len(secret) == 0 || len(secret) > 4096 {
		return nil, errors.New("invalid OIDC configuration or missing client secret")
	}
	if err := validateBoundedAPIJSON([]byte(raw), false, 16, 256); err != nil {
		return nil, errors.New("invalid OIDC configuration JSON")
	}
	// Exact field names, not encoding/json's case-insensitive struct aliases.
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &fields) != nil || len(fields) != 8 {
		return nil, errors.New("invalid OIDC configuration fields")
	}
	for _, k := range []string{"issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "redirect_uri", "client_id", "required_acr", "group_roles"} {
		if _, ok := fields[k]; !ok {
			return nil, errors.New("invalid OIDC configuration fields")
		}
	}
	var c adminOIDCConfig
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil {
		return nil, errors.New("invalid OIDC configuration values")
	}
	for _, v := range []string{c.Issuer, c.AuthorizationEndpoint, c.TokenEndpoint, c.JWKSURI, c.RedirectURI} {
		if _, err := oidcHTTPS(v); err != nil {
			return nil, err
		}
	}
	redirect, _ := oidcHTTPS(c.RedirectURI)
	if redirect.Path != oidcCallbackPath || redirect.RawPath != "" || c.RedirectURI != "https://"+redirect.Host+oidcCallbackPath {
		return nil, errors.New("invalid exact OIDC callback URI")
	}
	if strings.TrimSpace(c.ClientID) != c.ClientID || c.ClientID == "" || len(c.ClientID) > 512 || strings.TrimSpace(c.RequiredACR) != c.RequiredACR || c.RequiredACR == "" || len(c.RequiredACR) > 512 || len(c.GroupRoles) == 0 || len(c.GroupRoles) > 128 {
		return nil, errors.New("invalid OIDC client, ACR or role mapping")
	}
	for g, r := range c.GroupRoles {
		if strings.TrimSpace(g) != g || g == "" || len(g) > 512 || !validRole(r) {
			return nil, errors.New("invalid OIDC group mapping")
		}
	}
	tr := &http.Transport{MaxIdleConns: 8, MaxIdleConnsPerHost: 4, MaxConnsPerHost: 8, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 32 << 10}
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &adminOIDC{cfg: c, secret: secret, origin: "https://" + redirect.Host, host: redirect.Host, client: client, pending: map[string]oidcAttempt{}, exchanges: make(chan struct{}, 8)}, nil
}
func oidcRandom() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func oidcEqual(a, b string) bool {
	return a != "" && b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
func (o *adminOIDC) correctOrigin(r *http.Request) bool {
	return o != nil && r.TLS != nil && r.Host == o.host
}
func oidcHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
}
func oidcCookie(w http.ResponseWriter, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: oidcStateCookie, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func (o *adminOIDC) begin(now time.Time) (string, string, error) {
	state, e := oidcRandom()
	if e != nil {
		return "", "", e
	}
	nonce, e := oidcRandom()
	if e != nil {
		return "", "", e
	}
	verifier, e := oidcRandom()
	if e != nil {
		return "", "", e
	}
	browser, e := oidcRandom()
	if e != nil {
		return "", "", e
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for s, p := range o.pending {
		if !now.Before(p.created.Add(oidcLoginTTL)) {
			delete(o.pending, s)
		}
	}
	if len(o.pending) >= oidcMaxPending {
		return "", "", errors.New("OIDC admission full")
	}
	o.pending[state] = oidcAttempt{nonce: nonce, verifier: verifier, browser: browser, created: now}
	challenge := sha256.Sum256([]byte(verifier))
	u, _ := url.Parse(o.cfg.AuthorizationEndpoint)
	u.RawQuery = url.Values{"response_type": {"code"}, "response_mode": {"query"}, "client_id": {o.cfg.ClientID}, "redirect_uri": {o.cfg.RedirectURI}, "scope": {"openid"}, "state": {state}, "nonce": {nonce}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"}, "acr_values": {o.cfg.RequiredACR}, "max_age": {"300"}}.Encode()
	return u.String(), browser, nil
}
func (o *adminOIDC) consume(state, browser string, now time.Time) (oidcAttempt, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	p, ok := o.pending[state]
	if !ok || !oidcEqual(browser, p.browser) {
		return oidcAttempt{}, errors.New("invalid OIDC transaction")
	}
	delete(o.pending, state)
	if !now.Before(p.created.Add(oidcLoginTTL)) {
		return oidcAttempt{}, errors.New("expired OIDC transaction")
	}
	return p, nil
}
func (o *adminOIDC) request(ctx context.Context, method, endpoint string, form url.Values, limit int64) ([]byte, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, errors.New("OIDC request invalid")
	}
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(url.QueryEscape(o.cfg.ClientID), url.QueryEscape(o.secret))
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, errors.New("OIDC provider unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("OIDC provider rejected request")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, errors.New("OIDC response incomplete or oversized")
	}
	if validateBoundedAPIJSON(raw, false, 32, 256) != nil {
		return nil, errors.New("OIDC response JSON invalid")
	}
	return raw, nil
}
func oidcStringList(v any, max int) ([]string, bool) {
	a, ok := v.([]any)
	if !ok || len(a) == 0 || len(a) > max {
		return nil, false
	}
	out := make([]string, 0, len(a))
	seen := map[string]bool{}
	for _, v := range a {
		s, ok := v.(string)
		if !ok || s == "" || len(s) > 512 || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, true
}
func oidcTokenHash(value string) string {
	h := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(h[:16])
}
func (o *adminOIDC) validateClaims(c map[string]any, p oidcAttempt, now time.Time, code, access string) (string, string, time.Time, error) {
	deny := func() (string, string, time.Time, error) {
		return "", "", time.Time{}, errors.New("OIDC claims or MFA policy rejected")
	}
	if c["iss"] != o.cfg.Issuer || c["nonce"] != p.nonce || c["acr"] != o.cfg.RequiredACR {
		return deny()
	}
	// Single intended audience only. No cross-client token acceptance.
	aud, ok := c["aud"].(string)
	if !ok {
		a, ok := oidcStringList(c["aud"], 1)
		if !ok {
			return deny()
		}
		aud = a[0]
	}
	if aud != o.cfg.ClientID {
		return deny()
	}
	if azp, exists := c["azp"]; exists && azp != o.cfg.ClientID {
		return deny()
	}
	if typ, exists := c["at_hash"]; exists && (access == "" || typ != oidcTokenHash(access)) {
		return deny()
	}
	if typ, exists := c["c_hash"]; exists && typ != oidcTokenHash(code) {
		return deny()
	}
	exp, ok, e := numericDate(c, "exp")
	if e != nil || !ok || !now.Before(exp) {
		return deny()
	}
	iat, ok, e := numericDate(c, "iat")
	if e != nil || !ok || iat.Before(p.created.Add(-time.Minute)) || iat.After(now.Add(time.Minute)) || !iat.Before(exp) {
		return deny()
	}
	auth, ok, e := numericDate(c, "auth_time")
	if e != nil || !ok || auth.Before(now.Add(-5*time.Minute)) || auth.After(now.Add(time.Minute)) || auth.After(iat.Add(time.Minute)) {
		return deny()
	}
	if nbf, ok, e := numericDate(c, "nbf"); e != nil || (ok && now.Before(nbf)) {
		return deny()
	}
	amr, ok := oidcStringList(c["amr"], 32)
	if !ok || !stringSliceContains(amr, "mfa") {
		return deny()
	}
	groups, ok := oidcStringList(c["groups"], 256)
	if !ok {
		return deny()
	}
	role := ""
	for _, g := range groups {
		if mapped := o.cfg.GroupRoles[g]; mapped != "" {
			if role != "" && role != mapped {
				return deny()
			}
			role = mapped
		}
	}
	sub, ok := c["sub"].(string)
	if !ok || len(sub) == 0 || len(sub) > 255 || role == "" {
		return deny()
	}
	for _, r := range sub {
		if r < 33 || r > 126 {
			return deny()
		}
	}
	h := sha256.Sum256([]byte(o.cfg.Issuer + "\x00" + sub))
	user := oidcUserPrefix + hex.EncodeToString(h[:])
	deadline := now.Add(oidcSessionTTL)
	if exp.Before(deadline) {
		deadline = exp
	}
	return user, role, deadline, nil
}
func (o *adminOIDC) exchange(ctx context.Context, p oidcAttempt, code string) (string, string, time.Time, error) {
	fail := func() (string, string, time.Time, error) {
		return "", "", time.Time{}, errors.New("OIDC token verification failed")
	}
	raw, e := o.request(ctx, http.MethodPost, o.cfg.TokenEndpoint, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {o.cfg.RedirectURI}, "code_verifier": {p.verifier}}, 128<<10)
	if e != nil {
		return fail()
	}
	var response map[string]any
	if json.Unmarshal(raw, &response) != nil {
		return fail()
	}
	token, ok := response["id_token"].(string)
	if !ok || len(token) > apiIdentityMaxTokenBytes {
		return fail()
	}
	access, _ := response["access_token"].(string)
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fail()
	}
	for _, seg := range parts[:2] {
		b, e := base64.RawURLEncoding.Strict().DecodeString(seg)
		if e != nil || validateBoundedAPIJSON(b, false, 16, 256) != nil {
			return fail()
		}
	}
	jwt, e := parseJWT(token)
	if e != nil || jwt.Header["alg"] != "RS256" || jwt.Kid == "" || len(jwt.Kid) > 512 {
		return fail()
	}
	for _, k := range []string{"jku", "jwk", "x5u", "x5c", "crit"} {
		if _, ok := jwt.Header[k]; ok {
			return fail()
		}
	}
	if typ, ok := jwt.Header["typ"]; ok && typ != "JWT" {
		return fail()
	}
	raw, e = o.request(ctx, http.MethodGet, o.cfg.JWKSURI, nil, apiIdentityMaxJWKSBytes)
	if e != nil {
		return fail()
	}
	// parseJWKS uses structs: require unambiguous case-insensitive field names
	// at root and in each JWK; reject aliases instead of trusting last member.
	var doc map[string]json.RawMessage
	if decodeUniqueGraphQLJSON(raw, &doc, true) != nil {
		return fail()
	}
	var keysRaw []json.RawMessage
	if json.Unmarshal(doc["keys"], &keysRaw) != nil {
		return fail()
	}
	for _, k := range keysRaw {
		if validateBoundedAPIJSON(k, true, 16, 256) != nil {
			return fail()
		}
	}
	keys, e := parseJWKS(raw)
	if e != nil {
		return fail()
	}
	key, e := selectJWTKey(&jwksKeySet{Keys: keys}, jwt.Kid, "RS256")
	if e != nil {
		return fail()
	}
	pub, ok := key.Key.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < 2048 || pub.N.BitLen() > 4096 || verifyJWTSignature(jwt, key) != nil {
		return fail()
	}
	return o.validateClaims(jwt.Claims, p, time.Now(), code, access)
}

// Configuration is immutable for the process lifetime. An invalid requested
// setup disables local password login as well, without stopping the data plane.
func (a *adminServer) configureOIDC(pinnedToken bool, adminTLS bool) {
	raw, exists := os.LookupEnv("WAF_ADMIN_OIDC_CONFIG")
	secret, secretSet := os.LookupEnv("WAF_ADMIN_OIDC_CLIENT_SECRET")
	a.oidcRequired = exists || secretSet
	if !a.oidcRequired {
		return
	}
	if !pinnedToken || len(a.token) < 32 || !adminTLS {
		a.log.Error("admin OIDC unavailable: pinned emergency token and native TLS required")
		return
	}
	o, e := newAdminOIDC(raw, secret)
	if e != nil {
		a.log.Error("admin OIDC configuration rejected")
		return
	}
	a.oidc = o
}
func (a *adminServer) handleOIDCStatus(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	writeJSON(w, map[string]any{"enabled": a.oidc.correctOrigin(r) && (!a.scopeRequired || a.scopePolicy != nil), "required": a.oidcRequired || a.scopeRequired, "local_password": !a.oidcRequired && !a.scopeRequired})
}
func (a *adminServer) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	o := a.oidc
	if !o.correctOrigin(r) || r.Header.Get("Origin") != o.origin {
		http.Error(w, "OIDC unavailable or invalid origin", http.StatusForbidden)
		return
	}
	location, browser, e := o.begin(time.Now())
	if e != nil {
		a.audit.add("(oidc)", "oidc.admission.refused", "")
		http.Error(w, "OIDC login temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	oidcCookie(w, browser, int(oidcLoginTTL.Seconds()))
	http.Redirect(w, r, location, http.StatusSeeOther)
}
func (a *adminServer) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	o := a.oidc
	deny := func() {
		a.audit.add("(oidc)", "oidc.login.refused", "")
		http.Error(w, "OIDC login refused; return to console and sign in again", http.StatusUnauthorized)
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !o.correctOrigin(r) || len(r.URL.RawQuery) > 8192 {
		deny()
		return
	}
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil {
		deny()
		return
	}
	for _, v := range q {
		if len(v) != 1 {
			deny()
			return
		}
	}
	cookie, e := r.Cookie(oidcStateCookie)
	if e != nil {
		deny()
		return
	}
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == oidcStateCookie {
			count++
		}
	}
	if count != 1 {
		deny()
		return
	}
	p, e := o.consume(q.Get("state"), cookie.Value, time.Now())
	if e != nil {
		deny()
		return
	}
	oidcCookie(w, "", -1)
	if q.Has("error") || q.Has("id_token") || q.Has("access_token") || q.Get("code") == "" || len(q.Get("code")) > 4096 || (q.Has("iss") && q.Get("iss") != o.cfg.Issuer) {
		deny()
		return
	}
	select {
	case o.exchanges <- struct{}{}:
		defer func() { <-o.exchanges }()
	default:
		http.Error(w, "OIDC exchange capacity exhausted", http.StatusServiceUnavailable)
		return
	}
	user, role, expiry, e := o.exchange(r.Context(), p, q.Get("code"))
	if e != nil || !a.scopeOIDCAllowed(user) {
		deny()
		return
	}
	scriptNonce, e := oidcRandom()
	if e != nil {
		deny()
		return
	}
	token, e := a.sessions.createOIDC(user, role, expiry)
	if e != nil {
		deny()
		return
	}
	a.audit.add(user, "oidc.login", "role="+role+"; mfa=provider_asserted")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+scriptNonce+"'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	// Token is local CSPRNG base64url, never an IdP token, never in a URL.
	// The existing console uses sessionStorage + explicit Bearer, not cookie auth.
	quoted, _ := json.Marshal(token)
	fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>WAF sign in</title><script nonce=\"%s\">history.replaceState(null,'','/');sessionStorage.setItem('waf_token',%s);location.replace('/');</script><noscript>JavaScript required. Return to console to sign in.</noscript>", scriptNonce, quoted)
}
func (a *adminServer) handleOIDCRevoke(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if r.TLS == nil {
		http.Error(w, "TLS required", http.StatusForbidden)
		return
	}
	var req struct {
		User string `json:"user"`
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil || decodeUniqueGraphQLJSON(raw, &req, true) != nil || !strings.HasPrefix(req.User, oidcUserPrefix) || len(req.User) != len(oidcUserPrefix)+64 {
		http.Error(w, "invalid OIDC identity", http.StatusBadRequest)
		return
	}
	if _, e := hex.DecodeString(strings.TrimPrefix(req.User, oidcUserPrefix)); e != nil || req.User != strings.ToLower(req.User) {
		http.Error(w, "invalid OIDC identity", http.StatusBadRequest)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	// Preserve existing break-glass revocation authority; revalidate any
	// session-based administrator after waiting behind a concurrent apply.
	id := who(r)
	if id.method != "break_glass" {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		sess, ok := a.sessions.lookup(token)
		fresh, allowed := a.scopeIdentity(id, r)
		if !ok || sess.user != id.user || sess.role != id.role || sess.method != id.method || !allowed || fresh.scope != scopeGlobal || roleRank(sess.role) < roleRank(roleAdmin) {
			http.Error(w, "administrator session unavailable", 403)
			return
		}
	}
	entry, err := a.revokeOIDCIdentityLocked(who(r), req.User)
	if validLocalOIDCRevocationAudit(entry, who(r).user, req.User) {
		w.Header().Set("X-WAF-Audit-Event-ID", entry.EventID)
	}
	if err != nil {
		// Existing protective revocation is never conditional on Audit capacity.
		http.Error(w, err.Error(), 503)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "scope": "local_sessions_only", "audit_event_id": entry.EventID})
}

func validLocalOIDCRevocationAudit(entry auditEntry, actor, target string) bool {
	return entry.Durable && !entry.Truncated && validDeliveryEventID(entry.EventID) && entry.User == actor && entry.Action == "oidc.session.revoke" && entry.Detail == target
}

// Caller holds applyMu and has independently authorized this protective action.
// Preserve the local revocation event even when review closure fails. Its
// existing action means local revocation, not successful review closure or
// provider-wide revocation. Never resurrect a session after an I/O failure.
func (a *adminServer) revokeOIDCIdentityLocked(id identity, target string) (auditEntry, error) {
	a.sessions.revokeOIDC(target)
	var reviewErr error
	if a.review.State == "pending" && a.review.Author == target {
		p := a.review
		a.review.State = "author_revoked"
		j, err := openReviewJournal(a.srv.configPath)
		if err != nil {
			reviewErr = errors.New("sessions revoked; review history unavailable")
		} else {
			defer j.close()
			if !a.reviewAudit(id, "author_revoked", p) || j.closeProposal(p, id.user, "author_revoked") != nil {
				reviewErr = errors.New("sessions revoked; review history unavailable")
			}
		}
	}
	var entry auditEntry
	if a.audit != nil {
		entry = a.audit.addEntry(id.user, "oidc.session.revoke", target)
	}
	if !validLocalOIDCRevocationAudit(entry, id.user, target) {
		if reviewErr != nil {
			return entry, errors.New("sessions revoked; review history and durable audit unavailable")
		}
		return entry, errors.New("sessions revoked; durable audit unavailable")
	}
	return entry, reviewErr
}

type enterprisePreflightResult struct {
	Ready              bool     `json:"ready"`
	ActivationVerified bool     `json:"activation_verified"`
	AuditConfigured    bool     `json:"audit_configured"`
	Mode               string   `json:"mode"`
	OIDCConfigured     bool     `json:"oidc_configured"`
	OIDCRequired       bool     `json:"oidc_required"`
	ScopeRequired      bool     `json:"scope_required"`
	ScopePolicyValid   bool     `json:"scope_policy_valid"`
	ReviewJournalReady bool     `json:"review_journal_ready"`
	AuditDurable       bool     `json:"audit_durable"`
	Blockers           []string `json:"blockers,omitempty"`
}

func (a *adminServer) enterpriseActivationPreflight() enterprisePreflightResult {
	res := enterprisePreflightResult{
		Mode:             "standalone_local",
		OIDCConfigured:   a.oidc != nil,
		OIDCRequired:     a.oidcRequired,
		ScopeRequired:    a.scopeRequired,
		ScopePolicyValid: a.scopePolicy != nil,
		AuditConfigured:  a.audit != nil && a.audit.isDurable(),
	}
	if a.scopeRequired || a.oidcRequired {
		res.Mode = "enterprise_oidc"
	}
	if a.oidc == nil {
		res.Blockers = append(res.Blockers, "oidc_provider_not_configured")
	} else if len(a.oidc.cfg.GroupRoles) == 0 {
		res.Blockers = append(res.Blockers, "oidc_role_mapping_missing")
	}
	if a.scopePolicy == nil {
		res.Blockers = append(res.Blockers, "admin_scope_policy_missing_or_invalid")
	}
	// Do not initialize or lock/create a journal from a read-only GET.
	// Configuration presence and local audit capacity are not a durable
	// transaction rehearsal or external IdP/MFA qualification.
	if a.srv == nil || strings.TrimSpace(a.srv.configPath) == "" {
		res.Blockers = append(res.Blockers, "config_path_unconfigured")
	}
	if !res.AuditConfigured {
		res.Blockers = append(res.Blockers, "durable_audit_not_configured_or_capacity_unavailable")
	}
	res.Blockers = append(res.Blockers,
		"review_journal_rehearsal_not_run",
		"external_idp_mfa_not_verified",
		"legacy_account_migration_not_approved",
		"break_glass_contract_not_approved")
	res.Ready = false
	res.ActivationVerified = false
	return res
}

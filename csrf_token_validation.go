package main

// E12.2: cooperative application-issued proof. This is not application
// authentication. The application must issue only for its own current, valid
// session and enforce its session and route semantics on receipt.
import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const csrfProofMaxTTL int64 = 300
const csrfProofMaxForm = 64 * 1024
const csrfProofMaxReplay = 4096

type csrfValidationConfig struct {
	SafeMethodsReviewed     bool                           `json:"safe_methods_reviewed"`
	SessionContractReviewed bool                           `json:"session_cookie_contract_reviewed,omitempty"`
	Keys                    []csrfPublicKey                `json:"keys"`
	RevokedSessions         []applicationSessionRevocation `json:"revoked_sessions,omitempty"`
}
type csrfPublicKey struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
	From      int64  `json:"not_before_unix,omitempty"`
	Until     int64  `json:"expires_at_unix,omitempty"`
}

// Zero/zero is the legacy unscheduled public key contract; no expiry claim.
func (k csrfPublicKey) validWindow() bool {
	return (k.From == 0 && k.Until == 0) || (k.From > 0 && k.Until > k.From && k.Until-k.From <= 31536000)
}
func (k csrfPublicKey) acceptsWindow(iat, exp int64) bool {
	return k.validWindow() && ((k.From == 0 && k.Until == 0) || (iat >= k.From && exp <= k.Until))
}
func (k csrfPublicKey) currentAt(now int64) bool {
	return k.validWindow() && ((k.From == 0 && k.Until == 0) || (now >= k.From && now < k.Until))
}

type csrfRuntimeKey struct {
	config csrfPublicKey
	public ed25519.PublicKey
}

func csrfB64(raw string, size int) ([]byte, bool) {
	if len(raw) != base64.RawURLEncoding.EncodedLen(size) {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	return b, err == nil && len(b) == size && base64.RawURLEncoding.EncodeToString(b) == raw
}
func validateCSRFValidation(s SiteConfig, p *csrfContractConfig) error {
	if p.Mode == "DETECT" {
		if p.Validation != nil {
			return errors.New("DETECT cannot configure CSRF enforcement keys")
		}
		return nil
	}
	if p.Mode != "ENFORCE" || p.Validation == nil || !p.Validation.SafeMethodsReviewed || !csrfName(s.Name) || !s.PreserveHost || len(s.Hostnames) != 1 || (s.AIMode != "" && s.AIMode != "off") {
		return errors.New("CSRF enforcement requires reviewed safe methods, exact single host, preserve_host, and AI off")
	}
	if len(p.Validation.Keys) == 0 || len(p.Validation.Keys) > 2 {
		return errors.New("CSRF validation requires one or two application public keys")
	}
	if _, err := compileApplicationSessionRevocations(p.Validation.RevokedSessions, csrfSessionRevocationNames(p)); err != nil {
		return err
	}
	ids, keys := map[string]bool{}, map[string]bool{}
	for _, k := range p.Validation.Keys {
		b, ok := csrfB64(k.PublicKey, ed25519.PublicKeySize)
		if !csrfName(k.ID) || !ok || bytes.Equal(b, make([]byte, ed25519.PublicKeySize)) || ids[k.ID] || keys[k.PublicKey] || !k.validWindow() {
			return errors.New("invalid or duplicate CSRF public key")
		}
		ids[k.ID], keys[k.PublicKey] = true, true
	}
	for _, r := range p.Routes {
		if strings.EqualFold(r.SessionCookie, oidcStateCookie) || strings.EqualFold(r.SessionCookie, signalCookie) {
			return errors.New("CSRF cannot bind WAF internal cookies")
		}
		if r.Method == "GET" || r.Session != "APPLICATION_COOKIE" || (r.Flow != "SESSION_ACTION" && r.Flow != "SPA" && r.Flow != "API") {
			return errors.New("CSRF enforcement supports only cookie-bound unsafe session/SPA/API routes")
		}
		if r.TokenCarrier != "HEADER" && r.TokenCarrier != "FORM" {
			return errors.New("CSRF enforcement requires header or form token")
		}
		if r.TokenCarrier == "FORM" && !csrfName(r.TokenFormField) {
			return errors.New("CSRF enforcement form field required")
		}
		if r.TokenCarrier != "FORM" && r.TokenFormField != "" {
			return errors.New("unexpected CSRF form field")
		}
	}
	return nil
}

type csrfTokenVerifier struct {
	site, target, host, epoch string
	routes                    map[string]csrfRouteContract
	keys                      map[string]csrfRuntimeKey
	revokedSessions           applicationSessionRevocations
	mu                        sync.Mutex
	used                      map[[16]byte]int64
	highWater                 int64
	accepted, rejected        uint64
}

func newCSRFTokenVerifier(site string, p *csrfContractConfig) (*csrfTokenVerifier, error) {
	u, ok := csrfOrigin(p.TargetOrigin)
	if !ok || p.Mode != "ENFORCE" || p.Validation == nil {
		return nil, errors.New("invalid CSRF validation binding")
	}
	revocations, err := compileApplicationSessionRevocations(p.Validation.RevokedSessions, csrfSessionRevocationNames(p))
	if err != nil {
		return nil, err
	}
	var epoch [32]byte
	if _, err := rand.Read(epoch[:]); err != nil {
		return nil, errors.New("CSRF epoch unavailable")
	}
	v := &csrfTokenVerifier{site: site, target: p.TargetOrigin, host: u.Host, epoch: base64.RawURLEncoding.EncodeToString(epoch[:]), routes: map[string]csrfRouteContract{}, keys: map[string]csrfRuntimeKey{}, used: map[[16]byte]int64{}, revokedSessions: revocations}
	for _, r := range p.Routes {
		r.AllowedOrigins = append([]string(nil), r.AllowedOrigins...)
		v.routes[r.Method+" "+r.Path] = r
	}
	for _, k := range p.Validation.Keys {
		b, ok := csrfB64(k.PublicKey, ed25519.PublicKeySize)
		if !ok || !k.validWindow() {
			return nil, errors.New("invalid CSRF validation key")
		}
		v.keys[k.ID] = csrfRuntimeKey{k, ed25519.PublicKey(b)}
	}
	return v, nil
}
func csrfProofMessage(site, target, epoch, method, path, cookie, kid, issued, expiry, nonce string) []byte {
	// All fields are canonical ASCII; cookie is represented only by its digest.
	d := sha256.Sum256([]byte(cookie))
	return []byte(strings.Join([]string{"WAF-CSRF-E12.2-V1", site, target, epoch, method, path, hex.EncodeToString(d[:]), kid, issued, expiry, nonce}, "\n"))
}
func csrfProofCookie(r *http.Request, name string) (string, bool) {
	vals := r.Header.Values("Cookie")
	if len(vals) == 0 || len(vals) > 16 {
		return "", false
	}
	total := 0
	found := ""
	seen := map[string]bool{}
	for _, raw := range vals {
		total += len(raw)
		if total > csrfHeaderLimit {
			return "", false
		}
		cookies, err := http.ParseCookie(raw)
		if err != nil {
			return "", false
		}
		for _, c := range cookies {
			if seen[strings.ToLower(c.Name)] {
				return "", false
			}
			seen[strings.ToLower(c.Name)] = true
			if c.Name == name {
				found = c.Value
			}
		}
	}
	// Require an application-owned opaque cookie represented as URL-safe ASCII.
	if len(found) < 16 || len(found) > 512 {
		return "", false
	}
	for _, c := range found {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return "", false
		}
	}
	return found, true
}
func csrfProofForm(r *http.Request, field string) (string, [32]byte, bool) {
	var zero [32]byte
	ct, s := csrfOne(r.Header, "Content-Type")
	if s != "PRESENT" {
		return "", zero, false
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil || mt != "application/x-www-form-urlencoded" || len(params) != 0 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.Body == nil || r.ContentLength <= 0 || r.ContentLength > csrfProofMaxForm {
		return "", zero, false
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, csrfProofMaxForm+1))
	_ = r.Body.Close()
	if err != nil || int64(len(b)) != r.ContentLength || len(b) > csrfProofMaxForm {
		return "", zero, false
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.GetBody = nil
	// Preserve original bytes. Reject ambiguous/duplicate fields and malformed encoding.
	q, err := url.ParseQuery(string(b))
	if err != nil || len(q) > 128 {
		return "", zero, false
	}
	names := map[string]bool{}
	for k, vs := range q {
		folded := strings.ToLower(k)
		if names[folded] || !csrfName(k) || len(vs) != 1 || strings.EqualFold(k, "_method") || strings.EqualFold(k, "method_override") {
			return "", zero, false
		}
		names[folded] = true
	}
	vs := q[field]
	if len(vs) != 1 || len(vs[0]) == 0 || len(vs[0]) > 512 {
		return "", zero, false
	}
	return vs[0], sha256.Sum256(b), true
}
func csrfProofTransport(r *http.Request, host string) bool {
	if r.TLS == nil || r.Host != host || r.URL == nil || r.URL.IsAbs() || r.URL.RawPath != "" || !csrfLiteralPath(r.URL.Path) || r.URL.EscapedPath() != r.URL.Path || r.URL.Opaque != "" || r.URL.Fragment != "" || r.RequestURI != r.URL.RequestURI() || len(r.Trailer) != 0 {
		return false
	}
	for _, h := range []string{"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method", "X-Original-URL", "X-Rewrite-URL", "Upgrade", "Trailer", "Idempotency-Key", "X-Idempotency-Key"} {
		if len(r.Header.Values(h)) != 0 {
			return false
		}
	}
	// No nominated hop-by-hop security headers or protocol switching.
	for _, line := range r.Header.Values("Connection") {
		for _, part := range strings.Split(line, ",") {
			switch strings.ToLower(strings.TrimSpace(part)) {
			case "close", "keep-alive":
			default:
				return false
			}
		}
	}
	return true
}
func csrfProofSafe(r *http.Request) bool {
	return r.Method == "GET" || r.Method == "HEAD" || r.Method == "OPTIONS"
}

type csrfProofReceipt struct {
	verifier       *csrfTokenVerifier
	method, path   string
	proof, form    [32]byte
	nonce          [16]byte
	issued, expiry int64
	consumed       atomic.Bool
}
type csrfProofContextKey struct{}

func (v *csrfTokenVerifier) check(r *http.Request, now time.Time) (*csrfProofReceipt, bool) {
	if !csrfProofTransport(r, v.host) || r.Context().Err() != nil {
		return nil, false
	}
	if csrfProofSafe(r) {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			return nil, false
		}
		// Some existing middleware wraps an empty body; confirm it is empty.
		if r.Body != nil && r.Body != http.NoBody {
			b, err := io.ReadAll(io.LimitReader(r.Body, 1))
			_ = r.Body.Close()
			if err != nil || len(b) != 0 {
				return nil, false
			}
			r.Body = http.NoBody
			r.GetBody = nil
		}
		return nil, true
	}
	c, ok := v.routes[r.Method+" "+r.URL.Path]
	if !ok || r.URL.RawQuery != "" || r.URL.ForceQuery || r.RequestURI != r.URL.Path {
		return nil, false
	}
	source := csrfSource(r, c.AllowedOrigins)
	if source != "ORIGIN_LISTED" && source != "REFERER_LISTED" {
		return nil, false
	}
	if csrfFetch(r) == "INVALID" {
		return nil, false
	}
	cookie, ok := csrfProofCookie(r, c.SessionCookie)
	if !ok || v.revokedSessions.revoked(v.site, v.target, c.SessionCookie, cookie) {
		return nil, false
	}
	var token string
	var form [32]byte
	if c.TokenCarrier == "HEADER" {
		var st string
		token, st = csrfOne(r.Header, c.TokenHeader)
		if st != "PRESENT" {
			return nil, false
		}
	} else {
		token, form, ok = csrfProofForm(r, c.TokenFormField)
		if !ok {
			return nil, false
		}
	}
	if len(token) > 512 {
		return nil, false
	}
	p := strings.Split(token, ".")
	if len(p) != 5 {
		return nil, false
	}
	key, ok := v.keys[p[0]]
	if !ok {
		return nil, false
	}
	iat, e1 := strconv.ParseInt(p[1], 10, 64)
	exp, e2 := strconv.ParseInt(p[2], 10, 64)
	n := now.Unix()
	if e1 != nil || e2 != nil || strconv.FormatInt(iat, 10) != p[1] || strconv.FormatInt(exp, 10) != p[2] || iat <= 0 || iat > n || exp <= n || exp <= iat || exp-iat > csrfProofMaxTTL || !key.config.acceptsWindow(iat, exp) || !key.config.currentAt(n) {
		return nil, false
	}
	nonce, ok := csrfB64(p[3], 16)
	if !ok {
		return nil, false
	}
	sig, ok := csrfB64(p[4], ed25519.SignatureSize)
	if !ok {
		return nil, false
	}
	msg := csrfProofMessage(v.site, v.target, v.epoch, r.Method, r.URL.Path, cookie, p[0], p[1], p[2], p[3])
	if !ed25519.Verify(key.public, msg, sig) {
		return nil, false
	}
	receipt := &csrfProofReceipt{verifier: v, method: r.Method, path: r.URL.Path, proof: sha256.Sum256([]byte(token)), form: form, issued: iat, expiry: exp}
	copy(receipt.nonce[:], nonce)
	return receipt, true
}
func (v *csrfTokenVerifier) reserve(p *csrfProofReceipt, now int64) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if now < v.highWater || p.issued > now || p.expiry <= now {
		return false
	}
	v.highWater = now
	for n, exp := range v.used {
		if exp <= now {
			delete(v.used, n)
		}
	}
	if _, ok := v.used[p.nonce]; ok || len(v.used) >= csrfProofMaxReplay {
		return false
	}
	v.used[p.nonce] = p.expiry
	return true
}
func (v *csrfTokenVerifier) deny(w http.ResponseWriter) {
	v.mu.Lock()
	csrfInc(&v.rejected)
	v.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "application CSRF proof refused", http.StatusForbidden)
}
func (v *csrfTokenVerifier) capture(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := v.check(r, time.Now())
		if !ok {
			v.deny(w)
			return
		}
		if p != nil {
			if !v.reserve(p, time.Now().Unix()) {
				v.deny(w)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), csrfProofContextKey{}, p))
		}
		next.ServeHTTP(w, r)
	})
}
func (v *csrfTokenVerifier) forward(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := r.Context().Value(csrfProofContextKey{}).(*csrfProofReceipt)
		q, ok := v.check(r, time.Now())
		if !ok {
			v.deny(w)
			return
		}
		if q == nil {
			if p != nil {
				v.deny(w)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		if p == nil || p.verifier != v || p.method != q.method || p.path != q.path || p.proof != q.proof || p.form != q.form || p.nonce != q.nonce || p.issued != q.issued || p.expiry != q.expiry || !p.consumed.CompareAndSwap(false, true) {
			v.deny(w)
			return
		}
		v.mu.Lock()
		now := time.Now().Unix()
		valid := now >= v.highWater && now >= p.issued && now < p.expiry && v.used[p.nonce] == p.expiry
		if valid {
			v.highWater = now
			csrfInc(&v.accepted)
		}
		v.mu.Unlock()
		if !valid || r.Context().Err() != nil {
			v.deny(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}
func (v *csrfTokenVerifier) report() map[string]any {
	v.mu.Lock()
	defer v.mu.Unlock()
	ids := make([]string, 0, len(v.keys))
	active := make([]string, 0, len(v.keys))
	unscheduled := make([]string, 0, len(v.keys))
	now := time.Now().Unix()
	for id, key := range v.keys {
		ids = append(ids, id)
		if now >= v.highWater && key.config.currentAt(now) {
			active = append(active, id)
		}
		if key.config.From == 0 && key.config.Until == 0 {
			unscheduled = append(unscheduled, id)
		}
	}
	sort.Strings(ids)
	sort.Strings(active)
	sort.Strings(unscheduled)
	return map[string]any{"active_key_ids": active, "configured_key_ids": ids, "legacy_unscheduled_key_ids": unscheduled, "mode": "ENFORCE", "token_validation": "APPLICATION_ED25519_COOKIE_ACTION_PROOF", "runtime_epoch": v.epoch, "accepted_at_forward_gate": v.accepted, "refused_checks": v.rejected, "replay_capacity": csrfProofMaxReplay, "max_ttl_seconds": csrfProofMaxTTL, "revoked_session_count": len(v.revokedSessions), "session_revocation_scope": "UNSAFE_APPLICATION_PROOF_ONLY", "session_authenticated_by_waf": false, "full_protection_enabled": false}
}

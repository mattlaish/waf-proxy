package main

// E13.2: application-issued sidecar signature. This is not authentication or
// replay prevention. Only the application may issue proof for its valid state.
import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const cookieIntegrityTTL int64 = 3600

type cookieIntegrityConfig struct {
	Cookie          string                         `json:"cookie"`
	Sidecar         string                         `json:"sidecar"`
	IssuerReviewed  bool                           `json:"issuer_reviewed"`
	ScopeReviewed   bool                           `json:"scope_reviewed"`
	Bootstrap       []cookieBootstrapRoute         `json:"bootstrap"`
	Keys            []cookieIntegrityKey           `json:"keys"`
	RevokedSessions []applicationSessionRevocation `json:"revoked_sessions,omitempty"`
}
type cookieBootstrapRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}
type cookieIntegrityKey struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
	From      int64  `json:"not_before_unix"`
	Until     int64  `json:"expires_at_unix"`
}

func cookiePathMatches(scope, path string) bool {
	return path == scope || (strings.HasPrefix(path, scope) && (strings.HasSuffix(scope, "/") || path[len(scope)] == '/'))
}

func validateCookieIntegrity(c Config, s SiteConfig, p *cookieContractConfig) error {
	if p.Mode == "DETECT" {
		if p.Integrity != nil {
			return errors.New("DETECT cannot configure cookie integrity")
		}
		return nil
	}
	q := p.Integrity
	if p.Mode != "ENFORCE" || q == nil || !q.IssuerReviewed || !q.ScopeReviewed || !csrfName(s.Name) || !s.PreserveHost || (s.AIMode != "" && s.AIMode != "off") || (s.CSRFContract != nil && s.CSRFContract.Mode == "ENFORCE") {
		return errors.New("cookie integrity requires reviewed issuer/scope, preserve_host, AI off and no CSRF enforcement co-binding")
	}
	var a, b *cookieRuleContract
	for i := range p.Cookies {
		r := &p.Cookies[i]
		if r.Name == q.Cookie {
			a = r
		}
		if r.Name == q.Sidecar {
			b = r
		}
	}
	if a == nil || b == nil || a == b || !strings.HasPrefix(b.Name, "__Secure-") {
		return errors.New("cookie integrity requires distinct declared primary and __Secure- sidecar")
	}
	for _, r := range []*cookieRuleContract{a, b} {
		if r.Domain != "" || r.Ownership != "SERVER" || r.ValuePolicy != "OPAQUE" || !r.Secure || !r.HTTPOnly || r.Lifetime != "SESSION" || (r.SameSite != "LAX" && r.SameSite != "STRICT") {
			return errors.New("cookie integrity requires host-only secure HttpOnly opaque server session cookies")
		}
	}
	if a.Purpose != "SESSION" || b.Purpose != "INTEGRATION" || a.Path != b.Path || a.SameSite != b.SameSite {
		return errors.New("cookie integrity pair must share exact scope and SameSite")
	}
	if len(q.Bootstrap) == 0 || len(q.Bootstrap) > 8 || len(q.Keys) == 0 || len(q.Keys) > 2 {
		return errors.New("cookie integrity requires bounded explicit bootstrap and keys")
	}
	routes := map[cookieBootstrapRoute]bool{}
	for _, r := range q.Bootstrap {
		if (r.Method != "GET" && r.Method != "POST") || !csrfLiteralPath(r.Path) || !cookiePathMatches(a.Path, r.Path) || routes[r] {
			return errors.New("invalid cookie bootstrap route")
		}
		routes[r] = true
	}
	if _, err := compileApplicationSessionRevocations(q.RevokedSessions, map[string]bool{q.Cookie: true}); err != nil {
		return err
	}
	ids, pubs := map[string]bool{}, map[string]bool{}
	for _, k := range q.Keys {
		raw, ok := csrfB64(k.PublicKey, ed25519.PublicKeySize)
		if !ok || bytes.Equal(raw, make([]byte, ed25519.PublicKeySize)) || !csrfName(k.ID) || ids[k.ID] || pubs[k.PublicKey] || k.From <= 0 || k.Until <= k.From || k.Until-k.From > 31536000 {
			return errors.New("invalid cookie integrity key or validity interval")
		}
		ids[k.ID], pubs[k.PublicKey] = true, true
	}
	// Purpose and site separation for known configured cooperative keys. Actual
	// private-key custody and reuse outside this configuration require review.
	for _, other := range c.Sites {
		if other.CSRFContract != nil && other.CSRFContract.Validation != nil {
			for _, k := range other.CSRFContract.Validation.Keys {
				if pubs[k.PublicKey] {
					return errors.New("cookie integrity key reused for CSRF")
				}
			}
		}
		if other.SignalObservation != nil && other.SignalObservation.Bot != nil {
			for _, k := range other.SignalObservation.Bot.Keys {
				if pubs[k.PublicKey] {
					return errors.New("cookie integrity key reused for bot proof")
				}
			}
		}
		if other.Name != s.Name && other.CookieContract != nil && other.CookieContract.Integrity != nil {
			for _, k := range other.CookieContract.Integrity.Keys {
				if pubs[k.PublicKey] {
					return errors.New("cookie integrity key reused across sites")
				}
			}
		}
	}
	return nil
}

type cookieIntegrityVerifier struct {
	site, target, host, scope, name, sidecar string
	bootstrap                                map[cookieBootstrapRoute]bool
	keys                                     map[string]cookieIntegrityRuntimeKey
	revokedSessions                          applicationSessionRevocations
	invalidRevocations                       bool
	mu                                       sync.Mutex
	latest                                   int64
	counts                                   map[string]uint64
}
type cookieIntegrityRuntimeKey struct {
	config cookieIntegrityKey
	public ed25519.PublicKey
}

func newCookieIntegrityVerifier(site string, p *cookieContractConfig) *cookieIntegrityVerifier {
	u, _ := csrfOrigin(p.TargetOrigin)
	q := p.Integrity
	v := &cookieIntegrityVerifier{site: site, target: p.TargetOrigin, host: u.Host, name: q.Cookie, sidecar: q.Sidecar, bootstrap: map[cookieBootstrapRoute]bool{}, keys: map[string]cookieIntegrityRuntimeKey{}, counts: map[string]uint64{}}
	var err error
	v.revokedSessions, err = compileApplicationSessionRevocations(q.RevokedSessions, map[string]bool{q.Cookie: true})
	v.invalidRevocations = err != nil
	for _, r := range p.Cookies {
		if r.Name == q.Cookie {
			v.scope = r.Path
		}
	}
	for _, r := range q.Bootstrap {
		v.bootstrap[r] = true
	}
	for _, k := range q.Keys {
		b, _ := csrfB64(k.PublicKey, ed25519.PublicKeySize)
		v.keys[k.ID] = cookieIntegrityRuntimeKey{k, ed25519.PublicKey(b)}
	}
	return v
}

// Signed bytes are LF-separated canonical ASCII fields, no trailing LF.
// Domain separation is independent from CSRF and bot proofs.
func cookieIntegrityMessage(site, target, scope, name, sidecar, value, kid, iat, exp string) []byte {
	d := sha256.Sum256([]byte(value))
	return []byte(strings.Join([]string{"WAF-COOKIE-E13.2-V1", site, target, scope, name, sidecar, hex.EncodeToString(d[:]), kid, iat, exp}, "\n"))
}
func cookieIntegrityValue(v string) bool {
	if len(v) < 16 || len(v) > 512 {
		return false
	}
	for _, c := range v {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Preserve absence versus invalid, and reject duplicate/case variant selected
// names, quoted selected values and ambiguous headers; never reserialize.
func (v *cookieIntegrityVerifier) pair(r *http.Request) (value, proof string, present, valid bool) {
	lines := r.Header.Values("Cookie")
	if !cookieHeaderBound(lines, 16, cookieRequestLimit) {
		return "", "", false, false
	}
	a, b := false, false
	for _, line := range lines {
		if _, err := http.ParseCookie(line); err != nil {
			return "", "", false, false
		}
		for _, part := range strings.Split(line, ";") {
			n, x, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				return "", "", false, false
			}
			if n != strings.TrimSpace(n) {
				return "", "", false, false
			}
			if strings.EqualFold(n, v.name) {
				if n != v.name || a || !cookieIntegrityValue(x) {
					return "", "", false, false
				}
				a = true
				value = x
			}
			if strings.EqualFold(n, v.sidecar) {
				if n != v.sidecar || b || len(x) == 0 || len(x) > 512 {
					return "", "", false, false
				}
				b = true
				proof = x
			}
		}
	}
	if a != b {
		return "", "", false, false
	}
	return value, proof, a, true
}
func (v *cookieIntegrityVerifier) verify(r *http.Request, now time.Time) string {
	if v.invalidRevocations {
		return "REFUSED_REVOCATION_CONFIG"
	}
	if r.ProtoMajor != 1 || r.ProtoMinor != 1 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || len(r.Header.Values("Trailer")) != 0 || r.TLS == nil || r.Host != v.host || r.URL == nil || r.URL.RawPath != "" || !csrfLiteralPath(r.URL.Path) || r.RequestURI != r.URL.RequestURI() || r.Method == "CONNECT" || len(r.Header.Values("Upgrade")) != 0 {
		return "REFUSED_SCOPE"
	}
	for _, line := range r.Header.Values("Connection") {
		for _, name := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(name), "Cookie") || strings.EqualFold(strings.TrimSpace(name), "Host") || strings.EqualFold(strings.TrimSpace(name), "Upgrade") {
				return "REFUSED_SCOPE"
			}
		}
	}
	value, proof, present, valid := v.pair(r)
	if !valid {
		return "REFUSED_PAIR"
	}
	inScope := cookiePathMatches(v.scope, r.URL.Path)
	if !inScope {
		if present {
			return "REFUSED_SCOPE"
		}
		return "OUTSIDE_SCOPE"
	}
	if !present {
		if r.URL.RawQuery == "" && !r.URL.ForceQuery && v.bootstrap[cookieBootstrapRoute{r.Method, r.URL.Path}] {
			return "BOOTSTRAP_ABSENT_PAIR"
		}
		return "REFUSED_PAIR"
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 4 {
		return "REFUSED_PROOF"
	}
	k, ok := v.keys[parts[0]]
	iat, e1 := strconv.ParseInt(parts[1], 10, 64)
	exp, e2 := strconv.ParseInt(parts[2], 10, 64)
	sig, valid := csrfB64(parts[3], ed25519.SignatureSize)
	n := now.Unix()
	if !ok || !valid || e1 != nil || e2 != nil || strconv.FormatInt(iat, 10) != parts[1] || strconv.FormatInt(exp, 10) != parts[2] || iat < k.config.From || exp > k.config.Until || iat <= 0 || exp <= iat || exp-iat > cookieIntegrityTTL || iat > n || n >= exp {
		return "REFUSED_PROOF"
	}
	if !ed25519.Verify(k.public, cookieIntegrityMessage(v.site, v.target, v.scope, v.name, v.sidecar, value, parts[0], parts[1], parts[2]), sig) {
		return "REFUSED_PROOF"
	}
	if v.revokedSessions.revoked(v.site, v.target, v.name, value) {
		return "REFUSED_REVOKED_SESSION"
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if n < v.latest {
		return "REFUSED_CLOCK"
	}
	v.latest = n
	return "VERIFIED_SIGNATURE"
}
func (v *cookieIntegrityVerifier) admit(w http.ResponseWriter, r *http.Request) bool {
	result := v.verify(r, time.Now())
	v.mu.Lock()
	cookieCount(v.counts, result)
	v.mu.Unlock()
	switch result {
	case "VERIFIED_SIGNATURE", "BOOTSTRAP_ABSENT_PAIR", "OUTSIDE_SCOPE":
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "cookie integrity verification failed", http.StatusForbidden)
	return false
}
func (v *cookieIntegrityVerifier) report() map[string]any {
	v.mu.Lock()
	defer v.mu.Unlock()
	counts := map[string]uint64{}
	for k, n := range v.counts {
		counts[k] = n
	}
	now := time.Now().Unix()
	configured, active := make([]string, 0, len(v.keys)), make([]string, 0, len(v.keys))
	for id, k := range v.keys {
		configured = append(configured, id)
		if now >= v.latest && now >= k.config.From && now < k.config.Until {
			active = append(active, id)
		}
	}
	sort.Strings(configured)
	sort.Strings(active)
	return map[string]any{"configured_key_ids": configured, "active_key_ids": active, "contract": "APPLICATION_ED25519_SIDECAR_V1", "cookie": v.name, "sidecar": v.sidecar, "path": v.scope, "counts": counts, "key_count": len(v.keys), "max_proof_ttl_seconds": cookieIntegrityTTL, "revoked_session_count": len(v.revokedSessions), "session_revocation_scope": "PRESENT_SIGNED_PAIR_IN_SCOPE", "application_session_verified": false, "replay_prevention": false, "theft_prevention": false, "server_issuer_integration_verified": false}
}

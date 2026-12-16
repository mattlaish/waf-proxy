package main

// E13.1: application cookie metadata contract, not authentication, integrity
// verification or cookie rewriting. Admin cookies remain outside this module.
import (
	"context"
	"errors"
	"net/http"
	"net/http/httputil"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const cookieContractMaxSites = 8
const cookieContractMaxRules = 32
const cookieRequestLimit = 8192
const cookieResponseLimit = 32768
const cookieResponseCount = 32

type cookieContractConfig struct {
	Mode         string                 `json:"mode"`
	TargetOrigin string                 `json:"target_origin"`
	Cookies      []cookieRuleContract   `json:"cookies"`
	Integrity    *cookieIntegrityConfig `json:"integrity,omitempty"`
}
type cookieRuleContract struct {
	Name               string `json:"name"`
	Domain             string `json:"domain,omitempty"` // empty means host-only; not a wildcard
	Path               string `json:"path"`
	Ownership          string `json:"ownership"` // SERVER, CLIENT, THIRD_PARTY
	Purpose            string `json:"purpose"`
	ValuePolicy        string `json:"value_policy"` // OPAQUE or APPLICATION_MUTABLE
	Secure             bool   `json:"secure"`
	HTTPOnly           bool   `json:"http_only"`
	SameSite           string `json:"same_site"` // LAX, STRICT, NONE, OMITTED
	Lifetime           string `json:"lifetime"`  // SESSION or BOUNDED_PERSISTENT
	MaxLifetimeSeconds int64  `json:"max_lifetime_seconds,omitempty"`
}

func validateCookieContracts(c Config) error {
	names := map[string]int{}
	for _, s := range c.Sites {
		names[s.Name]++
	}
	n := 0
	for _, s := range c.Sites {
		p := s.CookieContract
		if p == nil {
			continue
		}
		n++
		u, ok := csrfOrigin(p.TargetOrigin)
		if !ok || (p.Mode != "DETECT" && p.Mode != "ENFORCE") || n > cookieContractMaxSites || c.HA.Enabled || s.Name == "" || names[s.Name] != 1 || len(s.Hostnames) != 1 || s.Hostnames[0] != u.Hostname() || len(p.Cookies) == 0 || len(p.Cookies) > cookieContractMaxRules {
			return errors.New("cookie contract requires bounded standalone exact HTTPS site and supported mode")
		}
		for _, other := range c.Sites {
			if other.Name != s.Name {
				for _, h := range other.Hostnames {
					if normalizeHost(h) == u.Hostname() {
						return errors.New("cookie contract hostname must be unique")
					}
				}
			}
		}
		seen := map[string]bool{}
		for _, r := range p.Cookies {
			// Cookie names are case-sensitive on the wire. Refuse ambiguous reviewed
			// names; this version allows only one declared scope per name per site.
			key := strings.ToLower(r.Name)
			if !csrfName(r.Name) || seen[key] || strings.EqualFold(r.Name, oidcStateCookie) || strings.EqualFold(r.Name, signalCookie) || !csrfLiteralPath(r.Path) || (r.Domain != "" && r.Domain != u.Hostname()) {
				return errors.New("invalid cookie name or exact domain/path scope")
			}
			seen[key] = true
			switch r.Ownership {
			case "SERVER", "CLIENT", "THIRD_PARTY":
			default:
				return errors.New("invalid cookie ownership")
			}
			switch r.Purpose {
			case "SESSION", "PREFERENCE", "CSRF", "INTEGRATION", "OTHER":
			default:
				return errors.New("invalid cookie purpose")
			}
			if r.ValuePolicy != "OPAQUE" && r.ValuePolicy != "APPLICATION_MUTABLE" {
				return errors.New("invalid cookie value policy")
			}
			if r.Ownership == "CLIENT" && (r.HTTPOnly || r.ValuePolicy != "APPLICATION_MUTABLE") {
				return errors.New("client writable cookie contract conflicts with attributes")
			}
			switch r.SameSite {
			case "LAX", "STRICT", "OMITTED":
			case "NONE":
				if !r.Secure {
					return errors.New("SameSite None requires Secure")
				}
			default:
				return errors.New("invalid cookie SameSite contract")
			}
			if strings.HasPrefix(r.Name, "__Host-") && (!r.Secure || r.Domain != "" || r.Path != "/") {
				return errors.New("invalid Host prefix contract")
			}
			if strings.HasPrefix(r.Name, "__Secure-") && !r.Secure {
				return errors.New("invalid Secure prefix contract")
			}
			switch r.Lifetime {
			case "SESSION":
				if r.MaxLifetimeSeconds != 0 {
					return errors.New("unexpected session cookie lifetime")
				}
			case "BOUNDED_PERSISTENT":
				if r.MaxLifetimeSeconds < 1 || r.MaxLifetimeSeconds > 34560000 {
					return errors.New("invalid persistent cookie lifetime")
				}
			default:
				return errors.New("invalid cookie lifetime contract")
			}
		}
		if err := validateCookieIntegrity(c, s, p); err != nil {
			return err
		}
	}
	return nil
}

type cookieRuleStats struct {
	rule   cookieRuleContract
	counts map[string]uint64
}
type cookieObserver struct {
	site, target, host string
	mu                 sync.Mutex
	rules              []cookieRuleStats
	counts             map[string]uint64
	verifier           *cookieIntegrityVerifier
}
type cookieObservationKey struct{}

func newCookieObserver(site string, p *cookieContractConfig) *cookieObserver {
	u, _ := csrfOrigin(p.TargetOrigin)
	o := &cookieObserver{site: site, target: p.TargetOrigin, host: u.Host, counts: map[string]uint64{}}
	for _, r := range p.Cookies {
		o.rules = append(o.rules, cookieRuleStats{r, map[string]uint64{}})
	}
	if p.Mode == "ENFORCE" {
		o.verifier = newCookieIntegrityVerifier(site, p)
	}
	return o
}
func cookieCount(m map[string]uint64, k string) { v := m[k]; csrfInc(&v); m[k] = v }
func cookieHeaderBound(lines []string, maxCount, maxBytes int) bool {
	if len(lines) > maxCount {
		return false
	}
	remaining := maxBytes
	for _, v := range lines {
		if len(v) > remaining {
			return false
		}
		remaining -= len(v)
	}
	return true
}

// Observed at the shared proxy boundary, not every incoming or blocked request.
// No body reads, no cookie/header alteration, no new decision or exemption.
func (o *cookieObserver) observeRequest(r *http.Request) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if r.TLS == nil || r.Host != o.host {
		cookieCount(o.counts, "REQUEST_TRANSPORT_UNVERIFIED")
		return false
	}
	cookieCount(o.counts, "PROXY_REQUEST_ATTEMPT")
	lines := r.Header.Values("Cookie")
	if !cookieHeaderBound(lines, 16, cookieRequestLimit) {
		cookieCount(o.counts, "REQUEST_BUDGET_EXCEEDED")
		return true
	}
	counts := map[string]int{}
	for _, line := range lines {
		cs, err := http.ParseCookie(line)
		if err != nil {
			cookieCount(o.counts, "REQUEST_COOKIE_INVALID")
			return true
		}
		for _, c := range cs {
			counts[c.Name]++
		}
	}
	for i := range o.rules {
		s := &o.rules[i]
		n := counts[s.rule.Name]
		switch {
		case n == 0:
			cookieCount(s.counts, "REQUEST_ABSENT")
		case n == 1:
			cookieCount(s.counts, "REQUEST_PRESENT")
		default:
			cookieCount(s.counts, "REQUEST_DUPLICATE")
		}
		for name := range counts {
			if name != s.rule.Name && strings.EqualFold(name, s.rule.Name) {
				cookieCount(s.counts, "REQUEST_CASE_VARIANT")
				break
			}
		}
	}
	return true
}

// Parse one Set-Cookie header, never split on commas. Go's parser tolerates
// invalid and repeated attributes, so examine syntax explicitly as well.
// Unsupported extensions are classified as unassessed, not proven compliant.
func cookieSetMetadata(line string) (*http.Cookie, map[string]string, bool) {
	c, err := http.ParseSetCookie(line)
	if err != nil {
		return nil, nil, false
	}
	parts := strings.Split(line, ";")
	attrs := map[string]string{}
	valid := !strings.ContainsAny(c.Value, ", ")
	for _, part := range parts[1:] {
		k, v, has := strings.Cut(strings.TrimSpace(part), "=")
		k = strings.ToLower(k)
		if _, exists := attrs[k]; exists {
			valid = false
		}
		attrs[k] = v
		switch k {
		case "secure", "httponly":
			if has {
				valid = false
			}
		case "domain", "path":
			if !has || v == "" {
				valid = false
			}
		case "samesite":
			if !has || (!strings.EqualFold(v, "lax") && !strings.EqualFold(v, "strict") && !strings.EqualFold(v, "none")) {
				valid = false
			}
		case "max-age":
			x, e := strconv.Atoi(v)
			if !has || e != nil || strconv.Itoa(x) != v || (x <= 0 && c.MaxAge != -1) || (x > 0 && c.MaxAge != x) {
				valid = false
			}
		case "expires":
			if !has || c.Expires.IsZero() {
				valid = false
			}
		default:
			valid = false
		}
	}
	if len(c.Unparsed) != 0 || c.Domain != attrs["domain"] || c.Path != attrs["path"] {
		valid = false
	}
	return c, attrs, valid
}
func cookieSameSite(c *http.Cookie, attrs map[string]string) string {
	if _, ok := attrs["samesite"]; !ok {
		return "OMITTED"
	}
	switch c.SameSite {
	case http.SameSiteLaxMode:
		return "LAX"
	case http.SameSiteStrictMode:
		return "STRICT"
	case http.SameSiteNoneMode:
		return "NONE"
	}
	return "UNKNOWN"
}
func cookieAssess(s *cookieRuleStats, c *http.Cookie, attrs map[string]string, now time.Time) {
	if attrs["domain"] != s.rule.Domain || attrs["path"] != s.rule.Path {
		cookieCount(s.counts, "RESPONSE_SCOPE_MISMATCH")
		return
	}
	// A deletion is an observed intent, not evidence a browser removed a cookie.
	// Max-Age overrides Expires; only inspect lifetime if not a deletion.
	_, hasAge := attrs["max-age"]
	_, hasExpiry := attrs["expires"]
	if (hasAge && c.MaxAge < 0) || (!hasAge && hasExpiry && !c.Expires.After(now)) {
		cookieCount(s.counts, "RESPONSE_DELETE_INTENT")
		return
	}
	mismatch := false
	if c.Secure != s.rule.Secure || c.HttpOnly != s.rule.HTTPOnly || cookieSameSite(c, attrs) != s.rule.SameSite {
		cookieCount(s.counts, "RESPONSE_ATTRIBUTE_MISMATCH")
		mismatch = true
	}
	lifetimeOK := false
	if s.rule.Lifetime == "SESSION" {
		lifetimeOK = !hasAge && !hasExpiry
	} else {
		max := time.Duration(s.rule.MaxLifetimeSeconds) * time.Second
		if hasAge {
			lifetimeOK = c.MaxAge > 0 && int64(c.MaxAge) <= s.rule.MaxLifetimeSeconds
		} else if hasExpiry {
			d := c.Expires.Sub(now)
			lifetimeOK = d > 0 && d <= max
		}
	}
	if !lifetimeOK {
		cookieCount(s.counts, "RESPONSE_LIFETIME_MISMATCH")
		mismatch = true
	}
	if !mismatch {
		cookieCount(s.counts, "RESPONSE_METADATA_MATCH")
	}
}
func (o *cookieObserver) observeResponse(resp *http.Response, now time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if resp.Request == nil || resp.Request.Context().Value(cookieObservationKey{}) != o {
		cookieCount(o.counts, "RESPONSE_SCOPE_UNVERIFIED")
		return
	}
	cookieCount(o.counts, "PROXY_RESPONSE_OBSERVED")
	lines := resp.Header.Values("Set-Cookie")
	if !cookieHeaderBound(lines, cookieResponseCount, cookieResponseLimit) {
		cookieCount(o.counts, "RESPONSE_BUDGET_EXCEEDED")
		return
	}
	seen := map[string]int{}
	for _, line := range lines {
		c, attrs, ok := cookieSetMetadata(line)
		if c == nil {
			cookieCount(o.counts, "RESPONSE_COOKIE_INVALID")
			continue
		}
		for i := range o.rules {
			s := &o.rules[i]
			if c.Name != s.rule.Name {
				continue
			}
			seen[c.Name]++
			if !ok {
				cookieCount(s.counts, "RESPONSE_UNASSESSED_ATTRIBUTES")
				continue
			}
			cookieAssess(s, c, attrs, now)
		}
	}
	for i := range o.rules {
		s := &o.rules[i]
		if seen[s.rule.Name] > 1 {
			cookieCount(s.counts, "RESPONSE_MULTIPLE_SAME_NAME")
		}
	}
}
func (o *cookieObserver) bindProxy(p *httputil.ReverseProxy) http.Handler {
	previous := p.ModifyResponse
	p.ModifyResponse = func(resp *http.Response) error {
		if previous != nil {
			if err := previous(resp); err != nil {
				return err
			}
		}
		o.observeResponse(resp, time.Now())
		return nil
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o.observeRequest(r) {
			r = r.WithContext(context.WithValue(r.Context(), cookieObservationKey{}, o))
		}
		if o.verifier != nil && !o.verifier.admit(w, r) {
			return
		}
		p.ServeHTTP(w, r)
	})
}
func (o *cookieObserver) report() map[string]any {
	o.mu.Lock()
	defer o.mu.Unlock()
	copyCounts := func(m map[string]uint64) map[string]uint64 {
		out := map[string]uint64{}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	rows := make([]map[string]any, 0, len(o.rules))
	for _, s := range o.rules {
		rows = append(rows, map[string]any{"contract": s.rule, "counts": copyCounts(s.counts)})
	}
	out := map[string]any{"site": o.site, "target_origin": o.target, "mode": "DETECT", "counts": copyCounts(o.counts), "cookies": rows, "integrity_verified": false, "rewrites_enabled": false, "browser_scope_verified": false}
	if o.verifier != nil {
		out["mode"] = "ENFORCE"
		out["integrity_validation_configured"] = true
		out["integrity"] = o.verifier.report()
	}
	return out
}
func (a *adminServer) handleCookieContract(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.reviewIdentity(r, roleReviewer) {
		http.Error(w, "named global OIDC MFA reviewer required", http.StatusForbidden)
		return
	}
	rt := a.srv.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", http.StatusServiceUnavailable)
		return
	}
	rows := make([]map[string]any, 0, len(rt.cookieObservers))
	mode := "OBSERVATION_ONLY"
	for _, o := range rt.cookieObservers {
		if o.verifier != nil {
			mode = "OBSERVATION_OR_OPT_IN_SIGNATURE_VALIDATION"
		}
		rows = append(rows, o.report())
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["site"].(string) < rows[j]["site"].(string) })
	writeJSON(w, map[string]any{"application": map[string]any{"configured": len(rows) > 0, "full_protection_enabled": false, "integrity_verified": false, "mode": mode, "sites": rows}, "admin_api": map[string]any{"application_contract_applies": false, "contract": "EXISTING_ADMIN_OIDC_STATE_COOKIE_AND_BEARER_AUTH", "full_protection_claimed": false}})
}

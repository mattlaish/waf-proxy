package main

// E12.1 application-side contract and passive observation only. Admin API
// authentication/authorization, OIDC state, and mutation policy are separate.
import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const csrfMaxSites = 8
const csrfMaxRoutes = 32
const csrfMaxOrigins = 8
const csrfHeaderLimit = 8192

type csrfContractConfig struct {
	Mode         string                `json:"mode"`
	TargetOrigin string                `json:"target_origin"`
	Routes       []csrfRouteContract   `json:"routes"`
	Validation   *csrfValidationConfig `json:"validation,omitempty"`
}
type csrfRouteContract struct {
	Method         string   `json:"method"`
	Path           string   `json:"path"`
	Flow           string   `json:"flow"`
	Session        string   `json:"session"`
	SessionCookie  string   `json:"session_cookie,omitempty"`
	AllowedOrigins []string `json:"allowed_origins"`
	TokenCarrier   string   `json:"token_carrier"`
	TokenHeader    string   `json:"token_header,omitempty"`
	TokenFormField string   `json:"token_form_field,omitempty"`
}

// Conservative canonical HTTPS DNS origin only. No wildcard, credentials,
// path, trailing slash, IDNA conversion, default-port alias, or IP literal.
func csrfOrigin(raw string) (*url.URL, bool) {
	if len(raw) == 0 || len(raw) > 512 {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || raw != "https://"+u.Host {
		return nil, false
	}
	h := u.Hostname()
	if len(h) > 253 || h != strings.ToLower(h) || !strings.Contains(h, ".") {
		return nil, false
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return nil, false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return nil, false
			}
		}
	}
	// DNS only; an all-numeric final label is not admitted.
	last := h[strings.LastIndex(h, ".")+1:]
	alpha := false
	for _, c := range last {
		if c >= 'a' && c <= 'z' {
			alpha = true
		}
	}
	if !alpha {
		return nil, false
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 || n == 443 || strconv.Itoa(n) != p || u.Host != h+":"+p {
			return nil, false
		}
	} else if u.Host != h {
		return nil, false
	}
	return u, true
}
func csrfLiteralPath(p string) bool {
	if len(p) == 0 || len(p) > 256 || p[0] != '/' || strings.Contains(p, "//") {
		return false
	}
	for _, c := range p {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/-_.~", c)) {
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}
func csrfName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func validateCSRFContracts(c Config) error {
	names := map[string]int{}
	for _, s := range c.Sites {
		names[s.Name]++
	}
	n := 0
	for _, s := range c.Sites {
		p := s.CSRFContract
		if p == nil {
			continue
		}
		n++
		u, ok := csrfOrigin(p.TargetOrigin)
		if !ok || (p.Mode != "DETECT" && p.Mode != "ENFORCE") || n > csrfMaxSites || c.HA.Enabled || s.Name == "" || names[s.Name] != 1 || len(p.Routes) == 0 || len(p.Routes) > csrfMaxRoutes {
			return errors.New("CSRF contract requires bounded standalone contract and exact HTTPS origin")
		}
		if err := validateCSRFValidation(s, p); err != nil {
			return err
		}
		if p.Mode == "ENFORCE" {
			if err := validateCSRFApplicationTrust(c, s, p); err != nil {
				return err
			}
		}
		if p.Mode == "ENFORCE" {
			for _, other := range c.Sites {
				if other.Name != s.Name {
					for _, h := range other.Hostnames {
						if normalizeHost(h) == u.Hostname() {
							return errors.New("CSRF enforcement hostname must be unique")
						}
					}
				}
			}
		}
		found := false
		for _, h := range s.Hostnames {
			if h == u.Hostname() {
				found = true
			}
		}
		if !found {
			return errors.New("CSRF origin requires exact site hostname")
		}
		seen := map[string]bool{}
		for _, r := range p.Routes {
			switch r.Method {
			case "GET", "POST", "PUT", "PATCH", "DELETE":
			default:
				return errors.New("unsupported CSRF contract method")
			}
			if !csrfLiteralPath(r.Path) || seen[r.Method+" "+r.Path] {
				return errors.New("invalid or duplicate CSRF route")
			}
			seen[r.Method+" "+r.Path] = true
			switch r.Flow {
			case "SESSION_ACTION", "SPA", "API", "LOGIN", "SSO_CALLBACK", "CROSS_SITE_INTEGRATION":
			default:
				return errors.New("invalid CSRF flow")
			}
			if r.Method == "GET" && r.Flow != "SSO_CALLBACK" && r.Flow != "LOGIN" {
				return errors.New("GET contract limited to login/callback observation")
			}
			switch r.Session {
			case "APPLICATION_COOKIE":
				if !csrfName(r.SessionCookie) {
					return errors.New("invalid session cookie hint")
				}
			case "APPLICATION_MANAGED", "PRE_SESSION", "EXPLICIT_BEARER_UNVERIFIED":
				if r.SessionCookie != "" {
					return errors.New("unexpected session cookie hint")
				}
			default:
				return errors.New("invalid application session contract")
			}
			if r.Flow == "LOGIN" && r.Session != "PRE_SESSION" {
				return errors.New("login requires pre-session contract")
			}
			if len(r.AllowedOrigins) == 0 || len(r.AllowedOrigins) > csrfMaxOrigins {
				return errors.New("CSRF origin list limit")
			}
			origins := map[string]bool{}
			for _, o := range r.AllowedOrigins {
				if _, ok := csrfOrigin(o); !ok || origins[o] {
					return errors.New("invalid or duplicate initiator origin")
				}
				origins[o] = true
			}
			if r.TokenFormField != "" && (p.Mode != "ENFORCE" || r.TokenCarrier != "FORM") {
				return errors.New("unexpected CSRF form field")
			}
			switch r.TokenCarrier {
			case "HEADER":
				// Restrict to dedicated X-... CSRF header, not Authorization/Cookie or
				// any WAF internal header. Presence only, never contents or validation.
				h := http.CanonicalHeaderKey(r.TokenHeader)
				if !csrfName(h) || h != r.TokenHeader || !strings.HasPrefix(h, "X-") || strings.HasPrefix(h, "X-Waf-") || !strings.Contains(strings.ToLower(h), "csrf") {
					return errors.New("invalid dedicated CSRF header")
				}
			case "FORM", "APPLICATION_MANAGED", "NOT_APPLICABLE_REVIEW_REQUIRED":
				if r.TokenHeader != "" {
					return errors.New("unexpected token header")
				}
			default:
				return errors.New("invalid CSRF token carrier")
			}
		}
	}
	return nil
}

type csrfRouteStats struct {
	contract csrfRouteContract
	counts   map[string]uint64
}
type csrfObserver struct {
	site, target, host   string
	mu                   sync.Mutex
	routes               []csrfRouteStats
	unmatched, transport uint64
	verifier             *csrfTokenVerifier
}

func newCSRFObserver(site string, p *csrfContractConfig) *csrfObserver {
	u, _ := csrfOrigin(p.TargetOrigin)
	o := &csrfObserver{site: site, target: p.TargetOrigin, host: u.Host}
	for _, r := range p.Routes {
		r.AllowedOrigins = append([]string(nil), r.AllowedOrigins...)
		o.routes = append(o.routes, csrfRouteStats{contract: r, counts: map[string]uint64{}})
	}
	return o
}
func csrfInc(n *uint64) {
	if *n != ^uint64(0) {
		*n++
	}
}
func csrfOne(h http.Header, name string) (string, string) {
	v := h.Values(name)
	if len(v) == 0 {
		return "", "MISSING"
	}
	if len(v) != 1 || len(v[0]) == 0 || len(v[0]) > csrfHeaderLimit || strings.TrimSpace(v[0]) != v[0] {
		return "", "INVALID"
	}
	return v[0], "PRESENT"
}
func csrfSource(r *http.Request, allowed []string) string {
	origin, os := csrfOne(r.Header, "Origin")
	ref, rs := csrfOne(r.Header, "Referer")
	if os == "INVALID" || rs == "INVALID" {
		return "INVALID"
	}
	if os == "PRESENT" {
		if origin == "null" {
			return "OPAQUE"
		}
		if _, ok := csrfOrigin(origin); !ok {
			return "INVALID"
		}
	}
	if rs == "PRESENT" {
		u, e := url.Parse(ref)
		if e != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
			return "INVALID"
		}
		ref = "https://" + u.Host
		if _, ok := csrfOrigin(ref); !ok {
			return "INVALID"
		}
	}
	if os == "PRESENT" && rs == "PRESENT" && origin != ref {
		return "CONFLICT"
	}
	source := origin
	basis := "ORIGIN"
	if os == "MISSING" {
		source = ref
		basis = "REFERER"
	}
	if source == "" {
		return "MISSING"
	}
	for _, a := range allowed {
		if a == source {
			return basis + "_LISTED"
		}
	}
	return basis + "_UNLISTED"
}
func csrfFetch(r *http.Request) string {
	v, s := csrfOne(r.Header, "Sec-Fetch-Site")
	if s != "PRESENT" {
		return s
	}
	switch v {
	case "same-origin":
		return "SAME_ORIGIN"
	case "same-site":
		return "SAME_SITE"
	case "cross-site":
		return "CROSS_SITE"
	case "none":
		return "NONE"
	default:
		return "INVALID"
	}
}
func csrfFetchField(r *http.Request, name string, allowed ...string) string {
	v, status := csrfOne(r.Header, name)
	if status != "PRESENT" {
		return status
	}
	for _, a := range allowed {
		if v == a {
			return strings.ToUpper(a)
		}
	}
	return "OTHER_OR_INVALID"
}
func csrfSessionHint(r *http.Request, c csrfRouteContract) string {
	if c.Session != "APPLICATION_COOKIE" {
		return "UNVERIFIED_CONTRACT"
	}
	// Bound Cookie header parsing. Count names only; never retain values.
	values := r.Header.Values("Cookie")
	if len(values) > 16 {
		return "INVALID"
	}
	total := 0
	for _, v := range values {
		if len(v) > csrfHeaderLimit-total {
			return "INVALID"
		}
		total += len(v)
	}
	count := 0
	empty := false
	for _, v := range r.Cookies() {
		if v.Name == c.SessionCookie {
			count++
			empty = empty || v.Value == ""
		}
	}
	if count == 0 {
		return "MISSING"
	}
	if count != 1 || empty {
		return "AMBIGUOUS"
	}
	return "PRESENT_UNVERIFIED"
}
func csrfTokenHint(r *http.Request, c csrfRouteContract) string {
	if c.TokenCarrier != "HEADER" {
		return "NOT_INSPECTED"
	}
	_, s := csrfOne(r.Header, c.TokenHeader)
	if s == "PRESENT" {
		return "PRESENT_UNVERIFIED"
	}
	return s
}
func (o *csrfObserver) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.observe(r)
		next.ServeHTTP(w, r)
	})
}
func (o *csrfObserver) observe(r *http.Request) {
	// Exact direct TLS request authority. Forwarded headers are never used.
	if r.TLS == nil || r.Host != o.host {
		o.mu.Lock()
		csrfInc(&o.transport)
		o.mu.Unlock()
		return
	}
	// Do not guess how the application decodes escaped paths or query actions.
	idx := -1
	if r.URL != nil && !r.URL.IsAbs() && r.URL.RawPath == "" && r.URL.EscapedPath() == r.URL.Path {
		for i := range o.routes {
			c := o.routes[i].contract
			if c.Method == r.Method && c.Path == r.URL.Path {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		o.mu.Lock()
		csrfInc(&o.unmatched)
		o.mu.Unlock()
		return
	}
	c := o.routes[idx].contract
	keys := []string{"TOTAL", "SOURCE_" + csrfSource(r, c.AllowedOrigins), "FETCH_" + csrfFetch(r), "MODE_" + csrfFetchField(r, "Sec-Fetch-Mode", "navigate", "cors", "no-cors", "same-origin", "websocket"), "DEST_" + csrfFetchField(r, "Sec-Fetch-Dest", "document", "empty", "iframe", "image", "script", "style", "worker"), "USER_" + csrfFetchField(r, "Sec-Fetch-User", "?1"), "SESSION_" + csrfSessionHint(r, c), "TOKEN_" + csrfTokenHint(r, c)}
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, k := range keys {
		n := o.routes[idx].counts[k]
		csrfInc(&n)
		o.routes[idx].counts[k] = n
	}
}
func (o *csrfObserver) report() map[string]any {
	o.mu.Lock()
	defer o.mu.Unlock()
	rows := make([]map[string]any, 0, len(o.routes))
	for _, r := range o.routes {
		counts := map[string]uint64{}
		for k, v := range r.counts {
			counts[k] = v
		}
		rows = append(rows, map[string]any{"method": r.contract.Method, "path": r.contract.Path, "flow": r.contract.Flow, "session_contract": r.contract.Session, "token_carrier": r.contract.TokenCarrier, "allowed_origins": append([]string(nil), r.contract.AllowedOrigins...), "counts": counts})
	}
	out := map[string]any{"site": o.site, "target_origin": o.target, "mode": "DETECT", "full_protection_enabled": false, "session_binding_verified": false, "token_validation": "NOT_ENABLED", "unmatched": o.unmatched, "transport_unverified": o.transport, "routes": rows}
	if o.verifier != nil {
		out["mode"] = "ENFORCE"
		out["token_validation"] = "APPLICATION_ED25519_COOKIE_ACTION_PROOF"
		out["validation"] = o.verifier.report()
	}
	return out
}
func (a *adminServer) handleCSRFContract(w http.ResponseWriter, r *http.Request) {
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
	rows := make([]map[string]any, 0, len(rt.csrfObservers))
	for _, o := range rt.csrfObservers {
		rows = append(rows, o.report())
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["site"].(string) < rows[j]["site"].(string) })
	writeJSON(w, map[string]any{"application": map[string]any{"full_protection_enabled": false, "mode": "PER_SITE_CONTRACT", "configured": len(rows) > 0, "sites": rows}, "admin_api": map[string]any{"contract": "EXISTING_ADMIN_BEARER_RBAC_OIDC_AND_MUTATION_POLICY", "application_contract_applies": false, "full_protection_claimed": false}})
}

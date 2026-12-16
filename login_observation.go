package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// An explicitly approved application contract, never an inferred authorization
// or credential verdict. The reserved response header is consumed at the proxy.
const loginOutcomeHeader = "X-WAF-Login-Outcome"
const loginWindow = 15 * time.Minute
const loginMaxSites = 32
const loginMaxPairs = 1024
const loginMaxValue = 512

var loginFieldName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
var loginExactPath = regexp.MustCompile(`^/[A-Za-z0-9_./~-]{0,255}$`)

type loginObservationConfig struct {
	Path          string `json:"path"`
	AccountField  string `json:"account_field"`
	SessionCookie string `json:"session_cookie,omitempty"`
	// Required affirmative acknowledgement of the backend's authoritative, non-reflected contract.
	BackendContractConfirmed bool `json:"backend_contract_confirmed"`
}

func validateLoginObservations(c Config) error {
	pools := map[string]bool{}
	for _, p := range c.Pools {
		pools[p.Name] = p.Scheme == "https"
	}
	count := 0
	names := map[string]int{}
	for _, s := range c.Sites {
		names[s.Name]++
	}
	for _, s := range c.Sites {
		v := s.LoginObservation
		if v == nil {
			continue
		}
		count++
		if count > loginMaxSites || s.Name == "" || names[s.Name] != 1 || c.HA.Enabled || !pools[s.Pool] {
			return errors.New("login observation requires standalone HTTPS backend and at most 32 enabled sites")
		}
		if !v.BackendContractConfirmed || !loginExactPath.MatchString(v.Path) || strings.Contains(v.Path, "//") || strings.Contains(v.Path, "/../") || strings.HasSuffix(v.Path, "/..") || strings.Contains(v.Path, "/./") || strings.HasSuffix(v.Path, "/.") || !loginFieldName.MatchString(v.AccountField) || (v.SessionCookie != "" && !loginFieldName.MatchString(v.SessionCookie)) {
			return errors.New("invalid login observation contract")
		}
		switch strings.ToLower(v.AccountField) {
		case "password", "passwd", "pwd", "token", "access_token", "refresh_token", "secret", "authorization", "otp", "pin":
			return errors.New("credential field cannot be an account field")
		}
	}
	return nil
}

type loginPair struct {
	Account string `json:"account"`
	Source  string `json:"source"`
	Session string `json:"session,omitempty"`
}
type loginCounts struct {
	Success uint64 `json:"success"`
	Failure uint64 `json:"failure"`
	Unknown uint64 `json:"unknown"`
}

func (c *loginCounts) add(outcome string) {
	switch outcome {
	case "SUCCESS":
		c.Success++
	case "FAILURE":
		c.Failure++
	default:
		c.Unknown++
	}
}

type loginRow struct {
	loginPair
	loginCounts
}
type loginGroup struct {
	ID       string `json:"id"`
	Distinct int    `json:"distinct"`
	Failures uint64 `json:"failures"`
}
type loginReport struct {
	Site            string       `json:"site"`
	WindowStart     time.Time    `json:"window_start"`
	WindowEnd       time.Time    `json:"window_end"`
	Ready           bool         `json:"ready"`
	Counts          loginCounts  `json:"counts"`
	Uncorrelated    uint64       `json:"uncorrelated"`
	CapacityDropped uint64       `json:"capacity_dropped"`
	ExpiredInFlight uint64       `json:"expired_in_flight"`
	Pairs           int          `json:"pairs"`
	Rows            []loginRow   `json:"rows,omitempty"`
	Accounts        []loginGroup `json:"accounts_multiple_sources,omitempty"`
	Sources         []loginGroup `json:"sources_multiple_accounts,omitempty"`
}
type loginObserver struct {
	mu                             sync.Mutex
	site                           string
	cfg                            loginObservationConfig
	start                          time.Time
	key                            [32]byte
	generation                     uint64
	ready, closed                  bool
	pairs                          map[loginPair]loginCounts
	counts                         loginCounts
	uncorrelated, dropped, expired uint64
}

func newLoginObserver(site string, cfg loginObservationConfig) *loginObserver {
	return &loginObserver{site: site, cfg: cfg}
}
func (o *loginObserver) resetLocked(now time.Time) {
	clear(o.key[:])
	o.start = now
	o.generation++
	o.pairs = make(map[loginPair]loginCounts)
	o.counts = loginCounts{}
	o.uncorrelated = 0
	o.dropped = 0
	o.expired = 0
	_, err := rand.Read(o.key[:])
	o.ready = err == nil
	if !o.ready {
		clear(o.key[:])
	}
}
func (o *loginObserver) refreshLocked(now time.Time) {
	if !o.closed && (o.start.IsZero() || now.Sub(o.start) >= loginWindow) {
		o.resetLocked(now)
	}
}
func (o *loginObserver) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	o.ready = false
	clear(o.key[:])
	o.pairs = nil
	o.counts = loginCounts{}
	o.uncorrelated = 0
	o.dropped = 0
	o.expired = 0
}
func (o *loginObserver) pseudonym(purpose, value string) string {
	h := hmac.New(sha256.New, o.key[:])
	h.Write([]byte("waf-login-v1\x00" + purpose + "\x00" + o.site + "\x00" + value))
	return hex.EncodeToString(h.Sum(nil)[:16])
}
func loginValueOK(s string) bool {
	if len(s) == 0 || len(s) > loginMaxValue || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}
func loginAccount(r *http.Request, field string) string {
	cap := requestCaptureFromRequest(r)
	if cap == nil || cap.bodyTruncated || len(cap.bodyPrefix) == 0 || !utf8.Valid(cap.bodyPrefix) || len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Content-Type")) != 1 {
		return ""
	}
	ct, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || (params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8")) {
		return ""
	}
	var account string
	switch ct {
	case "application/x-www-form-urlencoded":
		// Reject ambiguous or malformed encodings, not just duplicate target names.
		values, e := url.ParseQuery(string(cap.bodyPrefix))
		if e != nil || len(values[field]) != 1 {
			return ""
		}
		account = values[field][0]
	case "application/json":
		d := json.NewDecoder(bytes.NewReader(cap.bodyPrefix))
		t, e := d.Token()
		if e != nil || t != json.Delim('{') {
			return ""
		}
		seen := map[string]bool{}
		for d.More() {
			t, e = d.Token()
			k, ok := t.(string)
			if e != nil || !ok || seen[k] {
				return ""
			}
			seen[k] = true
			var v json.RawMessage
			if d.Decode(&v) != nil {
				return ""
			}
			if k == field {
				if len(v) == 0 || v[0] != '"' || json.Unmarshal(v, &account) != nil {
					return ""
				}
			}
		}
		t, e = d.Token()
		if e != nil || t != json.Delim('}') || d.Decode(new(any)) != io.EOF {
			return ""
		}
	default:
		return ""
	}
	if !loginValueOK(account) {
		return ""
	}
	return account
}
func loginSession(r *http.Request, name string) string {
	if name == "" {
		return ""
	}
	var value string
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == name {
			count++
			value = c.Value
		}
	}
	if count != 1 || !loginValueOK(value) {
		return ""
	}
	return value
}
func loginSource(r *http.Request) string {
	d, ok := clientIdentityFromContext(r.Context())
	if !ok || d.Decision != "ACCEPTED" || (d.TrustedProxy && d.ResolvedClientIP == d.RemoteAddr) {
		return ""
	}
	a, err := netip.ParseAddr(d.ResolvedClientIP)
	if err != nil || a.Zone() != "" {
		return ""
	}
	return a.Unmap().String()
}

type loginAttemptKey struct{}
type observedLoginAttempt struct {
	pair       loginPair
	generation uint64
	correlated bool
	once       sync.Once
}

func (o *loginObserver) begin(r *http.Request, now time.Time) *observedLoginAttempt {
	if r.Method != http.MethodPost || r.URL.Path != o.cfg.Path || r.URL.EscapedPath() != o.cfg.Path {
		return nil
	}
	account, source, session := loginAccount(r, o.cfg.AccountField), loginSource(r), loginSession(r, o.cfg.SessionCookie)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refreshLocked(now)
	if o.closed {
		return nil
	}
	a := &observedLoginAttempt{generation: o.generation}
	if o.ready && account != "" && source != "" {
		a.correlated = true
		a.pair.Account = o.pseudonym("account", account)
		a.pair.Source = o.pseudonym("source", source)
		if session != "" {
			a.pair.Session = o.pseudonym("session", session)
		}
	}
	return a
}
func (o *loginObserver) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := o.begin(r, time.Now()); a != nil {
			r = r.WithContext(context.WithValue(r.Context(), loginAttemptKey{}, a))
		}
		next.ServeHTTP(w, r)
	})
}
func (o *loginObserver) record(r *http.Request, outcome string, now time.Time) {
	if r == nil {
		return
	}
	a, _ := r.Context().Value(loginAttemptKey{}).(*observedLoginAttempt)
	if a == nil {
		return
	}
	recorded := false
	a.once.Do(func() {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.refreshLocked(now)
		if o.closed {
			return
		}
		if a.generation != o.generation {
			o.expired++
			return
		}
		o.counts.add(outcome)
		recorded = true
		if !a.correlated {
			o.uncorrelated++
			return
		}
		c, ok := o.pairs[a.pair]
		if !ok && len(o.pairs) >= loginMaxPairs {
			o.dropped++
			return
		}
		c.add(outcome)
		o.pairs[a.pair] = c
	})
	if recorded {
		recordRiskLogin(r, a, outcome, now)
	}
}
func (o *loginObserver) response(resp *http.Response, now time.Time) {
	values := resp.Header.Values(loginOutcomeHeader)
	resp.Header.Del(loginOutcomeHeader)
	outcome := "UNKNOWN"
	// Actual authenticated upstream TLS and exactly one application marker. A 200,
	// redirect, client header, JWT or cookie is never sufficient.
	if resp.StatusCode >= 200 && resp.StatusCode <= 599 && resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Scheme == "https" && resp.TLS != nil && len(resp.TLS.VerifiedChains) > 0 && len(values) == 1 {
		switch values[0] {
		case "success":
			outcome = "SUCCESS"
		case "failure":
			outcome = "FAILURE"
		}
	}
	o.record(resp.Request, outcome, now)
}
func (o *loginObserver) report(now time.Time, detail bool) loginReport {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refreshLocked(now)
	out := loginReport{Site: o.site, WindowStart: o.start.UTC(), WindowEnd: o.start.Add(loginWindow).UTC(), Ready: o.ready, Counts: o.counts, Uncorrelated: o.uncorrelated, CapacityDropped: o.dropped, ExpiredInFlight: o.expired, Pairs: len(o.pairs)}
	if !detail {
		return out
	}
	type group struct {
		ids      map[string]bool
		failures uint64
	}
	accounts, sources := map[string]*group{}, map[string]*group{}
	add := func(m map[string]*group, id, other string, n uint64) {
		g := m[id]
		if g == nil {
			g = &group{ids: map[string]bool{}}
			m[id] = g
		}
		g.ids[other] = true
		g.failures += n
	}
	for p, c := range o.pairs {
		out.Rows = append(out.Rows, loginRow{p, c})
		if c.Failure > 0 {
			add(accounts, p.Account, p.Source, c.Failure)
			add(sources, p.Source, p.Account, c.Failure)
		}
	}
	sort.Slice(out.Rows, func(i, j int) bool {
		a, b := out.Rows[i], out.Rows[j]
		if a.Account != b.Account {
			return a.Account < b.Account
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.Session < b.Session
	})
	groups := func(m map[string]*group) []loginGroup {
		var r []loginGroup
		for id, g := range m {
			if len(g.ids) > 1 {
				r = append(r, loginGroup{id, len(g.ids), g.failures})
			}
		}
		sort.Slice(r, func(i, j int) bool {
			if r[i].Distinct != r[j].Distinct {
				return r[i].Distinct > r[j].Distinct
			}
			return r[i].ID < r[j].ID
		})
		return r
	}
	out.Accounts = groups(accounts)
	out.Sources = groups(sources)
	return out
}
func (a *adminServer) handleLoginObservation(w http.ResponseWriter, r *http.Request) {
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
	name := r.URL.Query().Get("site")
	now := time.Now()
	if name != "" {
		o := rt.loginObservers[name]
		if o == nil {
			http.Error(w, "observation not enabled", http.StatusNotFound)
			return
		}
		writeJSON(w, o.report(now, true))
		return
	}
	rows := make([]loginReport, 0, len(rt.loginObservers))
	for _, o := range rt.loginObservers {
		rows = append(rows, o.report(now, false))
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Site < rows[j].Site })
	writeJSON(w, rows)
}

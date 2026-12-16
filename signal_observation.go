package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"waf-proxy/internal/tlsfront"
)

// E09.1 is observation only. No signal in this file grants authentication,
// ownership, authorization, rate-limit exemptions or permission to block.
const signalCookie = "__Host-WAF-Observation"
const signalPrivacyHeader = "X-WAF-Observation-Privacy"
const signalWindow = 15 * time.Minute
const signalMaxSites = 32

// Optional per-site contract. A non-nil configuration enables aggregate source
// observation; the cookie needs a separate affirmative opt-in and exact host.
type signalObservationConfig struct {
	FirstPartyCookie bool                        `json:"first_party_cookie"`
	RiskAggregation  bool                        `json:"risk_aggregation,omitempty"`
	Challenge        *observationChallengeConfig `json:"challenge,omitempty"`
	Bot              *botObservationConfig       `json:"bot,omitempty"`
}

var signalDNSName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

func validateSignalObservations(c Config) error {
	names := map[string]int{}
	hosts := map[string]int{}
	for _, site := range c.Sites {
		names[site.Name]++
		for _, host := range site.Hostnames {
			hosts[normalizeHost(host)]++
		}
	}
	count := 0
	botCount := 0
	for _, site := range c.Sites {
		v := site.SignalObservation
		if v == nil {
			continue
		}
		if err := validateBotObservation(site); err != nil {
			return err
		}
		if v.Bot != nil {
			botCount++
			if botCount > botMaxSites {
				return errors.New("bot observation site limit")
			}
		}
		if err := validateObservationChallenge(site); err != nil {
			return err
		}
		count++
		if count > signalMaxSites || site.Name == "" || names[site.Name] != 1 || c.HA.Enabled {
			return errors.New("signal observation requires uniquely named standalone sites (max 32)")
		}
		if !v.FirstPartyCookie {
			continue
		}
		if len(site.Hostnames) != 1 || !siteTLSEnabled(site) || tlsfront.FrontendEnabled(c.TLSAcceleration) {
			return errors.New("first-party observation requires one exact hostname on direct Go TLS")
		}
		host := normalizeHost(site.Hostnames[0])
		if len(host) > 253 || !signalDNSName.MatchString(host) || hosts[host] != 1 {
			return errors.New("first-party observation requires a unique exact DNS hostname")
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return errors.New("first-party observation hostname cannot be an IP")
		}
		for _, other := range c.Sites {
			if other.Name == site.Name || other.Listen == site.Listen {
				continue
			}
			for _, raw := range other.Hostnames {
				pattern := normalizeHost(raw)
				if pattern == "*" || pattern == host || (strings.HasPrefix(pattern, "*.") && strings.HasSuffix(host, pattern[1:])) {
					return errors.New("first-party observation hostname is also routed by another listener")
				}
			}
		}

	}
	return nil
}

// Fixed schema: no IP, raw header, TLS fingerprint, account, UA, or cookie
// value in the report. Transport observations describe the peer/hop only.
type signalSource string

const (
	signalDirectTLS      signalSource = "DIRECT_PEER_TLS"
	signalLocalFrontend  signalSource = "LOCAL_TLS_FRONTEND"
	signalTrustedProxy   signalSource = "TRUSTED_PROXY_HOP"
	signalAmbiguousProxy signalSource = "AMBIGUOUS_PROXY_HOP"
	signalPlainPeer      signalSource = "PLAIN_PEER"
	signalUnknown        signalSource = "UNKNOWN"
)

type signalEvidence struct {
	Schema   int          `json:"schema"`
	Source   signalSource `json:"source"`
	Trust    string       `json:"trust"`
	Identity string       `json:"identity"`
	// Ephemeral correlation hint for future separately authorized consumers only.
	// Never serialized or exported; not an authenticated device/person.
	hint string
}

func classifySignal(r *http.Request) signalEvidence {
	v := signalEvidence{Schema: 1, Source: signalUnknown, Trust: "UNAVAILABLE", Identity: "MISSING"}
	d, ok := clientIdentityFromContext(r.Context())
	if !ok {
		return v
	}
	if d.Decision != "ACCEPTED" {
		v.Trust = "REJECTED_FORWARDING"
		return v
	}
	if originalRequestScheme(r) == "https" {
		v.Source, v.Trust = signalLocalFrontend, "LOCAL_FRONTEND_REPORTED_HOP"
		return v
	}
	if d.TrustedProxy {
		if d.Source != "X_FORWARDED_FOR" || d.ResolvedClientIP == d.RemoteAddr || loginSource(r) == "" {
			v.Source, v.Trust = signalAmbiguousProxy, "UNAVAILABLE"
		} else {
			v.Source, v.Trust = signalTrustedProxy, "CONFIGURED_PROXY_CHAIN"
		}
		return v
	}
	if d.Source != "REMOTE_ADDR" || loginSource(r) == "" {
		return v
	}
	if r.TLS != nil && r.TLS.HandshakeComplete {
		v.Source, v.Trust = signalDirectTLS, "OBSERVED_SOCKET_TLS"
	} else {
		v.Source, v.Trust = signalPlainPeer, "OBSERVED_SOCKET_PEER"
	}
	return v
}

// Privacy input can only reduce observation; any unexpected/duplicate value
// opts out rather than allowing a client to increase its trust.
func signalPrivacyRequested(r *http.Request) bool {
	for _, name := range []string{"Sec-GPC", "DNT"} {
		values := r.Header.Values(name)
		if len(values) != 0 && (len(values) != 1 || values[0] != "0") {
			return true
		}
	}
	return len(r.Header.Values(signalPrivacyHeader)) != 0
}

// Remove only the reserved observation cookie, without parsing/re-encoding
// unrelated application cookies. Multiple instances never validate.
func stripSignalCookie(r *http.Request) (string, int) {
	values := r.Header.Values("Cookie")
	var out []string
	var token string
	count := 0
	for _, raw := range values {
		var keep []string
		for _, part := range strings.Split(raw, ";") {
			name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
			if strings.TrimSpace(name) == signalCookie {
				count++
				token = value
				continue
			}
			keep = append(keep, part)
		}
		if len(keep) > 0 && strings.TrimSpace(strings.Join(keep, ";")) != "" {
			out = append(out, strings.Join(keep, ";"))
		}
	}
	if count > 0 {
		r.Header.Del("Cookie")
		for _, v := range out {
			r.Header.Add("Cookie", v)
		}
	}
	return token, count
}

type signalObserver struct {
	mu                                                      sync.Mutex
	site, host                                              string
	cookie                                                  bool
	start                                                   time.Time
	key                                                     [32]byte
	generation                                              uint64
	ready, closed                                           bool
	sources                                                 map[signalSource]uint64
	trusts                                                  map[string]uint64
	identities                                              map[string]uint64
	issued, deleted                                         uint64
	riskEnabled, riskLoginConfigured, riskSessionConfigured bool
	risk                                                    *riskWindowState
	challengeMode                                           string
	challenges                                              *challengeWindow
}
type signalReport struct {
	Schema           int                     `json:"schema"`
	Site             string                  `json:"site"`
	FirstPartyCookie bool                    `json:"first_party_cookie"`
	Ready            bool                    `json:"ready"`
	WindowStart      time.Time               `json:"window_start"`
	WindowEnd        time.Time               `json:"window_end"`
	Sources          map[signalSource]uint64 `json:"sources"`
	Trusts           map[string]uint64       `json:"trusts"`
	Identities       map[string]uint64       `json:"identities"`
	Issued           uint64                  `json:"issued"`
	Deleted          uint64                  `json:"delete_headers_emitted"`
	Risk             *riskReport             `json:"risk,omitempty"`
	Challenge        *challengeReport        `json:"challenge,omitempty"`
}

func newSignalObserver(site SiteConfig) *signalObserver {
	o := &signalObserver{site: site.Name, cookie: site.SignalObservation.FirstPartyCookie}
	o.riskEnabled = site.SignalObservation.RiskAggregation
	if site.SignalObservation.Challenge != nil {
		o.challengeMode = site.SignalObservation.Challenge.Mode
	}
	o.riskLoginConfigured = site.LoginObservation != nil
	o.riskSessionConfigured = site.LoginObservation != nil && site.LoginObservation.SessionCookie != ""
	if o.cookie {
		o.host = normalizeHost(site.Hostnames[0])
	}
	return o
}
func (o *signalObserver) refreshLocked(now time.Time) {
	if o.closed || (!o.start.IsZero() && now.Sub(o.start) < signalWindow) {
		return
	}
	clear(o.key[:])
	o.generation++
	o.start = now
	o.sources = make(map[signalSource]uint64)
	o.trusts = make(map[string]uint64)
	o.identities = make(map[string]uint64)
	o.issued = 0
	o.deleted = 0
	if o.riskEnabled {
		o.risk = &riskWindowState{rows: make(map[string]*riskCounter)}
	}
	if o.challengeMode != "" {
		o.challenges = &challengeWindow{pending: make(map[[32]byte]challengeRecord)}
	}
	o.ready = false
	if o.cookie {
		_, err := rand.Read(o.key[:])
		o.ready = err == nil
		if !o.ready {
			clear(o.key[:])
		}
	}
}
func (o *signalObserver) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	o.ready = false
	clear(o.key[:])
	o.sources = nil
	o.trusts = nil
	o.identities = nil
	o.risk = nil
	o.challenges = nil
	o.issued = 0
	o.deleted = 0
}
func (o *signalObserver) mac(purpose string, data []byte) []byte {
	h := hmac.New(sha256.New, o.key[:])
	h.Write([]byte("waf-signal-v1\x00" + purpose + "\x00" + o.site + "\x00" + o.host + "\x00"))
	h.Write(data)
	return h.Sum(nil)
}
func (o *signalObserver) verifyLocked(token string, now time.Time) (string, bool) {
	if !o.ready || o.closed || len(token) != 75 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != 56 || binary.BigEndian.Uint64(raw[16:24]) != uint64(o.start.Add(signalWindow).Unix()) || now.Unix() >= int64(binary.BigEndian.Uint64(raw[16:24])) || !hmac.Equal(raw[24:], o.mac("cookie", raw[:24])) {
		return "", false
	}
	return hex.EncodeToString(o.mac("correlation", raw[:16])[:16]), true
}
func (o *signalObserver) issueLocked(now time.Time) (*http.Cookie, bool) {
	if !o.ready || o.closed {
		return nil, false
	}
	end := o.start.Add(signalWindow)
	if now.Before(o.start) {
		now = o.start
	}
	seconds := int(end.Sub(now) / time.Second)
	if seconds <= 0 {
		return nil, false
	}
	var raw [56]byte
	if _, err := rand.Read(raw[:16]); err != nil {
		return nil, false
	}
	binary.BigEndian.PutUint64(raw[16:24], uint64(end.Unix()))
	copy(raw[24:], o.mac("cookie", raw[:24]))
	return &http.Cookie{Name: signalCookie, Value: base64.RawURLEncoding.EncodeToString(raw[:]), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: seconds, Expires: end.UTC()}, true
}
func (o *signalObserver) directHost(r *http.Request, v signalEvidence) bool {
	// No browser identifier issued via CDN/LB or local frontend without a
	// separately approved origin contract. TLS/SNI is a hop observation, not identity.
	return o.cookie && v.Source == signalDirectTLS && r.TLS != nil && normalizeHost(r.Host) == o.host && normalizeHost(r.TLS.ServerName) == o.host
}

type signalAttemptKey struct{}
type signalAttempt struct {
	owner                        *signalObserver
	evidence                     signalEvidence
	generation                   uint64
	eligible, privacy, hadCookie bool
	riskID                       string
	riskSerial                   uint64
}

func signalEvidenceFromRequest(r *http.Request) (signalEvidence, bool) {
	a, ok := r.Context().Value(signalAttemptKey{}).(*signalAttempt)
	if !ok || a == nil {
		return signalEvidence{}, false
	}
	a.owner.mu.Lock()
	defer a.owner.mu.Unlock()
	a.owner.refreshLocked(time.Now())
	if a.owner.closed || a.generation != a.owner.generation {
		return signalEvidence{}, false
	}
	return a.evidence, true
}
func (o *signalObserver) begin(r *http.Request, now time.Time) *signalAttempt {
	v := classifySignal(r)
	privacy := signalPrivacyRequested(r)
	// Reserve only on opted-in sites. Never forward the feature's private token.
	token, count := stripSignalCookie(r)
	r.Header.Del(signalPrivacyHeader)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refreshLocked(now)
	if o.closed {
		return nil
	}
	a := &signalAttempt{owner: o, evidence: v, generation: o.generation, eligible: o.directHost(r, v), privacy: privacy, hadCookie: count > 0}
	switch {
	case privacy:
		if a.eligible && count == 1 {
			o.deleteRiskLocked(token, now)
			if hint, ok := o.verifyLocked(token, now); ok {
				o.deleteChallengesLocked(hint)
			}
		}
		a.evidence.Source = signalUnknown
		a.evidence.Trust = "PRIVACY_OPT_OUT"
		a.evidence.Identity = "OPT_OUT"
	case !a.eligible:
		a.evidence.Identity = "UNAVAILABLE"
	case !o.ready:
		a.evidence.Identity = "KEY_UNAVAILABLE"
	case count == 0:
		a.evidence.Identity = "MISSING"
	case count != 1:
		a.evidence.Identity = "INVALID"
	default:
		if hint, ok := o.verifyLocked(token, now); ok {
			a.evidence.Identity = "FIRST_PARTY_SIGNED_HINT"
			a.evidence.hint = hint
		} else {
			a.evidence.Identity = "INVALID"
		}
	}
	// Privacy requests are not included in transport correlation/observation;
	// only a fixed anonymous opt-out counter remains.
	if !privacy {
		o.sources[v.Source]++
		o.trusts[v.Trust]++
	}
	o.identities[a.evidence.Identity]++
	if o.challengeMode == "" || r.URL.Path != challengePath {
		o.observeRiskLocked(a, r, now)
	}
	return a
}
func (o *signalObserver) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := o.begin(r, time.Now()); a != nil {
			r = r.WithContext(context.WithValue(r.Context(), signalAttemptKey{}, a))
		}
		next.ServeHTTP(w, r)
	})
}
func signalResponse(resp *http.Response, now time.Time) {
	if resp.Request == nil {
		return
	}
	a, _ := resp.Request.Context().Value(signalAttemptKey{}).(*signalAttempt)
	if a == nil {
		return
	}
	// Do not accept a backend-set cookie in the reserved namespace.
	if values := resp.Header.Values("Set-Cookie"); len(values) > 0 {
		resp.Header.Del("Set-Cookie")
		for _, v := range values {
			name, _, _ := strings.Cut(v, "=")
			if strings.TrimSpace(name) != signalCookie {
				resp.Header.Add("Set-Cookie", v)
			}
		}
	}
	o := a.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refreshLocked(now)
	if o.closed || !a.eligible {
		return
	}
	var c *http.Cookie
	if a.privacy {
		if a.hadCookie {
			c = &http.Cookie{Name: signalCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0).UTC()}
			o.deleted++
		}
	} else if a.generation == o.generation && (a.evidence.Identity == "MISSING" || a.evidence.Identity == "INVALID") {
		// Only a normal HTML document response, never issue on login POST, API,
		// error, redirect, interim response, or protocol upgrade.
		ct, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if resp.Request.Method == http.MethodGet && resp.StatusCode == http.StatusOK && err == nil && ct == "text/html" {
			if issued, ok := o.issueLocked(now); ok {
				c = issued
				o.issued++
			}
		}
	}
	if c != nil {
		resp.Header.Add("Set-Cookie", c.String())
		resp.Header.Set("Cache-Control", "private, no-store")
	}
}
func (o *signalObserver) report(now time.Time, detail ...bool) signalReport {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refreshLocked(now)
	v := signalReport{Schema: 1, Site: o.site, FirstPartyCookie: o.cookie, Ready: o.ready, WindowStart: o.start.UTC(), WindowEnd: o.start.Add(signalWindow).UTC(), Sources: map[signalSource]uint64{}, Identities: map[string]uint64{}, Trusts: map[string]uint64{}, Issued: o.issued, Deleted: o.deleted}
	v.Challenge = o.challengeReportLocked(now)
	v.Risk = o.riskReportLocked(len(detail) > 0 && detail[0])
	for k, n := range o.sources {
		v.Sources[k] = n
	}
	for k, n := range o.trusts {
		v.Trusts[k] = n
	}
	for k, n := range o.identities {
		v.Identities[k] = n
	}
	return v
}
func (a *adminServer) handleSignalObservation(w http.ResponseWriter, r *http.Request) {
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
	now := time.Now()
	if name := r.URL.Query().Get("site"); name != "" {
		o := rt.signalObservers[name]
		if o == nil {
			http.Error(w, "observation not enabled", http.StatusNotFound)
			return
		}
		writeJSON(w, o.report(now, true))
		return
	}
	rows := make([]signalReport, 0, len(rt.signalObservers))
	for _, o := range rt.signalObservers {
		rows = append(rows, o.report(now))
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Site < rows[j].Site })
	writeJSON(w, rows)
}

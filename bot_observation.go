package main

// E08.3: explicit machine-key possession observation, never an authentication
// or enforcement grant. No UA allowlists, remote identity lookup or IP identity.
import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const botProofHeader = "X-WAF-Bot-Proof"
const botExporterLabel = "EXPORTER-WAF-BOT-OBSERVATION-v1"
const botMaxSites = 8
const botMaxKeys = 16
const botMaxProofs = 4096
const botVerifyBudget = 512 // per aligned 10-second bucket, per site
const botProofTTL = 30 * time.Second
const botContractTTL = 30 * 24 * time.Hour

var botIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,48}$`)
var botPathPattern = regexp.MustCompile(`^/[a-zA-Z0-9/_.~-]{0,255}$`)

type botObservationConfig struct {
	Mode                string         `json:"mode"`
	ProofHeaderReserved bool           `json:"proof_header_reserved"`
	Keys                []botKeyConfig `json:"keys"`
}
type botKeyConfig struct {
	ID            string            `json:"id"`
	PublicKey     string            `json:"public_key"`
	Provider      string            `json:"provider"`
	TrustRef      string            `json:"trust_ref"`
	ReviewRef     string            `json:"review_ref"`
	AuthorizedUse string            `json:"authorized_use"`
	From          int64             `json:"not_before_unix"`
	Until         int64             `json:"expires_at_unix"`
	Revoked       bool              `json:"revoked,omitempty"`
	Paths         []string          `json:"paths"`
	Peak10s       uint32            `json:"review_peak_10s"`
	Exception     *botRateException `json:"rate_review_exception,omitempty"`
}
type botRateException struct {
	Paths     []string `json:"paths"`
	Until     int64    `json:"expires_at_unix"`
	ReviewRef string   `json:"review_ref"`
	Revoked   bool     `json:"revoked,omitempty"`
}

func botDecode(s string, n int) ([]byte, bool) {
	if len(s) != base64.RawURLEncoding.EncodedLen(n) {
		return nil, false
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, e == nil && len(b) == n && base64.RawURLEncoding.EncodeToString(b) == s
}
func botPathOK(s string) bool {
	return botPathPattern.MatchString(s) && path.Clean(s) == s && s != challengePath
}
func botPathsOK(paths []string, allowed map[string]bool) bool {
	if len(paths) == 0 || len(paths) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range paths {
		if !botPathOK(p) || seen[p] || (allowed != nil && !allowed[p]) {
			return false
		}
		seen[p] = true
	}
	return true
}
func validateBotObservation(site SiteConfig) error {
	v := site.SignalObservation
	if v == nil || v.Bot == nil {
		return nil
	}
	p := v.Bot
	if !p.ProofHeaderReserved || !feedSafeRef(site.Name) || !v.FirstPartyCookie || !v.RiskAggregation || (p.Mode != "LEARN" && p.Mode != "DETECT") || len(p.Keys) == 0 || len(p.Keys) > botMaxKeys {
		return errors.New("bot observation requires direct TLS signal/risk opt-in, LEARN or DETECT and bounded keys")
	}
	// Existing signal validation owns unique hostname, topology and HA constraints.
	if site.AIMode != "" && site.AIMode != "off" {
		return errors.New("bot observation requires site AI off")
	}
	seen := map[string]bool{}
	pubs := map[string]bool{}
	for _, k := range p.Keys {
		_, ok := botDecode(k.PublicKey, ed25519.PublicKeySize)
		if !botIDPattern.MatchString(k.ID) || seen[k.ID] || pubs[k.PublicKey] || !ok || !feedSafeRef(k.Provider) || !feedSafeRef(k.TrustRef) || !feedSafeRef(k.ReviewRef) || k.AuthorizedUse != "LOCAL_BOT_OBSERVATION" || k.From <= 0 || k.Until <= k.From || k.Until-k.From > int64(botContractTTL/time.Second) || k.Peak10s == 0 || k.Peak10s > botVerifyBudget || !botPathsOK(k.Paths, nil) {
			return errors.New("invalid reviewed bot key or crawler scope")
		}
		seen[k.ID] = true
		pubs[k.PublicKey] = true
		if x := k.Exception; x != nil {
			allowed := map[string]bool{}
			for _, p := range k.Paths {
				allowed[p] = true
			}
			if !botPathsOK(x.Paths, allowed) || x.Until <= k.From || x.Until > k.Until || !feedSafeRef(x.ReviewRef) {
				return errors.New("invalid expiring crawler review exception")
			}
		}
	}
	return nil
}

// A changed active key/exception must be live at both review points. Removing
// or revoking a key/exception never requires the old authorization to be live.
func reviewBotChanges(current, candidate Config, now time.Time) error {
	if siteLifecycleChanged(current, candidate) {
		if exactSiteLifecycleDelta(current, candidate) {
			return nil
		}
		return errors.New("invalid site lifecycle transition")
	}
	if len(current.Sites) != len(candidate.Sites) {
		return errors.New("site inventory changed")
	}
	for i, s := range candidate.Sites {
		if current.Sites[i].Name != s.Name {
			return errors.New("site inventory changed")
		}
		var old, new *botObservationConfig
		if a := current.Sites[i].SignalObservation; a != nil {
			old = a.Bot
		}
		if a := s.SignalObservation; a != nil {
			new = a.Bot
		}
		if new == nil || reflect.DeepEqual(old, new) {
			continue
		}
		prev := map[string]botKeyConfig{}
		if old != nil {
			for _, k := range old.Keys {
				prev[k.ID] = k
			}
		}
		for _, k := range new.Keys {
			prior, exists := prev[k.ID]
			if k.Revoked || exists && reflect.DeepEqual(prior, k) {
				continue
			}
			if exists && prior.Exception != nil {
				before, after := prior, k
				before.Exception, after.Exception = nil, nil
				if reflect.DeepEqual(before, after) {
					if k.Exception == nil {
						continue
					}
					if k.Exception.Revoked {
						x, y := *prior.Exception, *k.Exception
						x.Revoked, y.Revoked = false, false
						if reflect.DeepEqual(x, y) {
							continue
						}
					}
				}
			}
			if now.Unix() < k.From || now.Unix() >= k.Until {
				return errors.New("changed bot credential is not currently live")
			}
			if x := k.Exception; x != nil && !x.Revoked && (!exists || !reflect.DeepEqual(prior.Exception, x)) && now.Unix() >= x.Until {
				return errors.New("changed crawler exception expired")
			}
		}
	}
	return nil
}

type botProof struct {
	id               string
	timestamp        int64
	nonce, signature []byte
}

func parseBotProof(raw string) (botProof, bool) {
	if len(raw) > 200 {
		return botProof{}, false
	}
	p := strings.Split(raw, ".")
	if len(p) != 4 || !botIDPattern.MatchString(p[0]) {
		return botProof{}, false
	}
	ts, e := strconv.ParseInt(p[1], 10, 64)
	if e != nil || ts <= 0 || strconv.FormatInt(ts, 10) != p[1] {
		return botProof{}, false
	}
	nonce, ok := botDecode(p[2], 16)
	sig, ok2 := botDecode(p[3], ed25519.SignatureSize)
	return botProof{p[0], ts, nonce, sig}, ok && ok2
}

// Site/host/method/target/timestamp/nonce are canonical newline-free fields.
// The exporter binds proof to the same TLS connection, not a person or device.
func botMessage(site, host, method, target string, p botProof, exporter []byte) []byte {
	return []byte(strings.Join([]string{"waf-bot-observation-v1", site, host, method, target, p.id, strconv.FormatInt(p.timestamp, 10), base64.RawURLEncoding.EncodeToString(p.nonce), base64.RawURLEncoding.EncodeToString(exporter)}, "\n"))
}
func botHasPath(paths []string, p string) bool {
	for _, x := range paths {
		if x == p {
			return true
		}
	}
	return false
}

type botRuntimeKey struct {
	cfg     botKeyConfig
	pub     ed25519.PublicKey
	counter riskCounter
}
type botObserver struct {
	mu                     sync.Mutex
	site, host, mode       string
	keys                   map[string]*botRuntimeKey
	nonces                 map[[32]byte]int64
	counts                 map[string]uint64
	start                  time.Time
	wallHigh, verifyBucket int64
	verifies               uint32
	closed, clockInvalid   bool
	threat                 *threatPolicyObserver
}

func newBotObserver(s SiteConfig, t *threatPolicyObserver) *botObserver {
	p := s.SignalObservation.Bot
	o := &botObserver{site: s.Name, host: normalizeHost(s.Hostnames[0]), mode: p.Mode, keys: map[string]*botRuntimeKey{}, nonces: map[[32]byte]int64{}, counts: map[string]uint64{}, threat: t}
	for _, k := range p.Keys {
		b, _ := botDecode(k.PublicKey, ed25519.PublicKeySize)
		o.keys[k.ID] = &botRuntimeKey{cfg: k, pub: ed25519.PublicKey(b)}
	}
	return o
}
func (o *botObserver) inc(k string) {
	if o.counts[k] != ^uint64(0) {
		o.counts[k]++
	}
}
func (o *botObserver) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	o.keys = nil
	o.nonces = nil
	o.counts = nil
}
func (o *botObserver) advance(now time.Time) bool {
	sec := now.Unix()
	if o.closed || o.clockInvalid {
		return false
	}
	if sec < o.wallHigh {
		o.clockInvalid = true
		o.nonces = nil
		return false
	}
	o.wallHigh = sec
	if o.start.IsZero() || now.Sub(o.start) >= signalWindow {
		o.start = now
		for _, k := range o.keys {
			k.counter = riskCounter{}
		}
	}
	b := sec / 10
	if b != o.verifyBucket {
		o.verifyBucket = b
		o.verifies = 0
	}
	return true
}

// No disk/network. Invalid proof cannot become trusted via User-Agent. A
// global per-site verification budget and bounded replay state limit CPU/memory.
func (o *botObserver) verifyLocked(p botProof, method, target string, exporter []byte, now time.Time) (string, *botRuntimeKey) {
	if !o.advance(now) {
		return "UNAVAILABLE", nil
	}
	k := o.keys[p.id]
	sec := now.Unix()
	if k == nil {
		return "UNKNOWN_KEY", nil
	}
	if k.cfg.Revoked || sec < k.cfg.From || sec >= k.cfg.Until {
		return "KEY_EXPIRED_OR_REVOKED", nil
	}
	if p.timestamp > sec || sec-p.timestamp >= int64(botProofTTL/time.Second) {
		return "PROOF_EXPIRED_OR_FUTURE", nil
	}
	if len(exporter) != 32 || (method != http.MethodGet && method != http.MethodHead) || !botHasPath(k.cfg.Paths, target) {
		return "OUTSIDE_REVIEWED_SCOPE", nil
	}
	// Key-scoped nonce. Repeated copies never get another observation in this
	// generation. Keep live entries even when the observation window rotates.
	n := sha256.Sum256(append([]byte(p.id+"\x00"), p.nonce...))
	if until, ok := o.nonces[n]; ok && until > sec {
		return "REPLAY_REFUSED", nil
	}
	if o.verifies >= botVerifyBudget {
		return "VERIFY_BUDGET_EXHAUSTED", nil
	}
	o.verifies++
	if !ed25519.Verify(k.pub, botMessage(o.site, o.host, method, target, p, exporter), p.signature) {
		return "INVALID_SIGNATURE", nil
	}
	if len(o.nonces) >= botMaxProofs {
		for n, until := range o.nonces {
			if until <= sec {
				delete(o.nonces, n)
			}
		}
		if len(o.nonces) >= botMaxProofs {
			return "REPLAY_CAPACITY_EXHAUSTED", nil
		}
	}
	o.nonces[n] = p.timestamp + int64(botProofTTL/time.Second)
	k.counter.observe(now, o.start, "", false)
	return "VERIFIED_KEY_POSSESSION", k
}

// Advisory exception concerns this module's crawler rate review only. It
// cannot suppress E09.2 reasons, E08.2 challenge or E10.2 match observations.
func botAdvice(mode string, peak, threshold uint32, exception bool, threat, risk string) string {
	if mode != "DETECT" {
		return "LEARN_ONLY"
	}
	if risk == "REVIEW_SUGGESTED" || risk == "REVIEW_CHALLENGE_AND_BACKOFF" || threat == "INTELLIGENCE_MATCH_NOT_ATTACK" {
		return "REVIEW_EXISTING_SIGNAL"
	}
	if peak < threshold {
		return "NO_CRAWLER_THRESHOLD_OBSERVED"
	}
	if exception && threat == "NO_MATCH_OBSERVED" {
		return "CRAWLER_RATE_REVIEW_EXCEPTION_ONLY"
	}
	return "REVIEW_CRAWLER_RATE"
}
func botRisk(r *http.Request, now time.Time) string {
	a, _ := r.Context().Value(signalAttemptKey{}).(*signalAttempt)
	if a == nil || a.privacy {
		return "RISK_HINT_UNAVAILABLE"
	}
	o := a.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refreshLocked(time.Now())
	if o.closed || o.generation != a.generation || o.risk == nil {
		return "RISK_HINT_UNAVAILABLE"
	}
	row := o.risk.rows[a.riskID]
	if row == nil || row.serial != a.riskSerial || row.Saturated {
		return "RISK_HINT_UNAVAILABLE"
	}
	if challengeSuggestion(o.challengeMode, row.riskMetrics, true) == "REVIEW_CHALLENGE_AND_BACKOFF" {
		return "REVIEW_CHALLENGE_AND_BACKOFF"
	}
	result, _, _ := riskExplain(row.riskMetrics, true, o.riskLoginConfigured, o.riskSessionConfigured)
	return result
}
func (o *botObserver) threatStatus(r *http.Request, now time.Time) string {
	if o.threat == nil {
		return "THREAT_NOT_CONFIGURED"
	}
	t := o.threat
	ip, ok := threatRequestSource(r)
	t.mu.Lock()
	defer t.mu.Unlock()
	now = time.Now()
	if t.closed || !t.checkClockLocked(now) {
		return "UNAVAILABLE"
	}
	d := t.index.decide(now, ip, ok)
	if d.ASNMissing && d.Status == "NO_MATCH_OBSERVED" {
		return "ASN_MAPPING_MISSING"
	}
	return d.Status
}
func (o *botObserver) observe(r *http.Request, values []string, now time.Time) {
	a, _ := r.Context().Value(signalAttemptKey{}).(*signalAttempt)
	if signalPrivacyRequested(r) || (a != nil && a.privacy) {
		o.mu.Lock()
		defer o.mu.Unlock()
		if !o.closed {
			o.inc("PRIVACY_OPT_OUT")
		}
		return
	}
	status := "MISSING_PROOF"
	var p botProof
	var parsed bool
	var exporter []byte
	if len(values) > 0 {
		status = "MALFORMED_PROOF"
		if len(values) == 1 {
			p, parsed = parseBotProof(values[0])
		}
	}
	if parsed {
		status = "TRANSPORT_OR_REQUEST_NOT_APPLICABLE"
		if a != nil && a.eligible && a.evidence.Source == signalDirectTLS && r.TLS != nil && r.TLS.Version == tls.VersionTLS13 && r.Host == o.host && normalizeHost(r.TLS.ServerName) == o.host && (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.ContentLength == 0 && len(r.TransferEncoding) == 0 && r.URL != nil && r.URL.RawQuery == "" && !r.URL.ForceQuery && r.URL.RawPath == "" && r.RequestURI == r.URL.Path && botPathOK(r.URL.Path) {
			if b, e := r.TLS.ExportKeyingMaterial(botExporterLabel, nil, 32); e == nil {
				exporter = b
			}
		}
	}
	var peak, threshold uint32
	var exception, verified bool
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return
	}
	if len(exporter) == 32 {
		now = time.Now()
		var k *botRuntimeKey
		status, k = o.verifyLocked(p, r.Method, r.URL.Path, exporter, now)
		if k != nil {
			verified = true
			peak, threshold = k.counter.Peak10s, k.cfg.Peak10s
			if x := k.cfg.Exception; x != nil {
				exception = !x.Revoked && now.Unix() < x.Until && botHasPath(x.Paths, r.URL.Path)
			}
		}
	}
	o.inc(status)
	o.mu.Unlock()
	if verified {
		threat, risk := o.threatStatus(r, now), botRisk(r, now)
		advice := botAdvice(o.mode, peak, threshold, exception, threat, risk)
		o.mu.Lock()
		if !o.closed {
			o.inc("THREAT_" + threat)
			o.inc("RISK_" + risk)
			o.inc(advice)
		}
		o.mu.Unlock()
	}
}
func (o *botObserver) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values(botProofHeader)
		r.Header.Del(botProofHeader)
		o.observe(r, values, time.Now())
		next.ServeHTTP(w, r)
	})
}
func (o *botObserver) report(now time.Time) map[string]any {
	o.mu.Lock()
	defer o.mu.Unlock()
	now = time.Now()
	ready := o.advance(now)
	for n, until := range o.nonces {
		if until <= now.Unix() {
			delete(o.nonces, n)
		}
	}
	counts := map[string]uint64{}
	for k, v := range o.counts {
		counts[k] = v
	}
	keys := []map[string]any{}
	for id, k := range o.keys {
		status := "LIVE_REVIEWED_KEY"
		if !ready {
			status = "UNAVAILABLE"
		} else if k.cfg.Revoked {
			status = "REVOKED"
		} else if now.Unix() < k.cfg.From || now.Unix() >= k.cfg.Until {
			status = "EXPIRED_OR_NOT_YET_VALID"
		}
		x := k.cfg.Exception
		var exceptionUntil int64
		exceptionStatus := "NOT_CONFIGURED"
		if x != nil {
			exceptionUntil = x.Until
			exceptionStatus = "EXPIRED_OR_REVOKED"
			if status == "LIVE_REVIEWED_KEY" && !x.Revoked && now.Unix() < x.Until {
				exceptionStatus = "REVIEW_ONLY_CONFIGURED"
			}
		}
		keys = append(keys, map[string]any{"id": id, "provider": k.cfg.Provider, "status": status, "expires_at_unix": k.cfg.Until, "scope_count": len(k.cfg.Paths), "review_peak_10s": k.cfg.Peak10s, "observed_requests": k.counter.Requests, "observed_peak_10s": k.counter.Peak10s, "exception": exceptionStatus, "exception_expires_at_unix": exceptionUntil})
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i]["id"].(string) < keys[j]["id"].(string) })
	return map[string]any{"site": o.site, "mode": o.mode, "schema": 1, "rule_version": "e083-bot-observation-v1", "ready": ready, "window_start": o.start, "keys": keys, "counts": counts, "enforcement": false, "verify_budget_10s": botVerifyBudget, "replay_capacity": botMaxProofs, "replay_entries": len(o.nonces)}
}
func (a *adminServer) handleBotObservation(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.reviewIdentity(r, roleReviewer) {
		http.Error(w, "named global OIDC MFA reviewer required", 403)
		return
	}
	rt := a.srv.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	rows := make([]map[string]any, 0, len(rt.botObservers))
	for _, o := range rt.botObservers {
		rows = append(rows, o.report(time.Now()))
	}
	sort.Slice(rows, func(i, j int) bool { return fmt.Sprint(rows[i]["site"]) < fmt.Sprint(rows[j]["site"]) })
	writeJSON(w, rows)
}

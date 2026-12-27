package main

// E08.2 opt-in WAF data-plane CAPTCHA protection against DDoS floods and login
// retry brute-force, supporting two selectable providers:
//   - "self":   built-in waf-proxy HMAC-SHA256 + SHA-256 Proof-of-Work challenge (no external calls)
//   - "google": Google reCAPTCHA v2/v3 siteverify API (requires site_key & secret_key)
// Disabled by default (nil config).

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	captchaProviderSelf      = "self"
	captchaProviderGoogle    = "google"
	googleRecaptchaVerifyURL = "https://www.google.com/recaptcha/api/siteverify"
	captchaDefaultEndpoint   = "/.well-known/waf-captcha-verify"
	captchaPassCookieName    = "__waf_captcha_pass"
	captchaMaxNonces         = 65536
	captchaMaxNoncesPerIP    = 64  // per client (IPv4 address or IPv6 /64)
	captchaMaxNoncesPerRange = 256 // shared by an IPv4 /24
	captchaMaxVerifyPerIPMin = 10  // per client
	captchaMaxVerifyPerRange = 60  // per IPv4 /24 per minute
	captchaRangeTriggerScale = 8   // an IPv4 /24 is challenged after 8x the per-client trigger
	captchaMaxGooglePerSec   = 50
	captchaAuditCooldown     = 60 * time.Second
	captchaMaxClients        = 8192
	captchaDefaultTTL        = 180
	captchaDefaultDiff       = 12
	captchaDefaultTimeout    = 5
	captchaDefaultWindow     = 60
	captchaDefaultPassTTL    = 900
)

type loginCaptchaConfig struct {
	Enabled              bool     `json:"enabled"`
	Provider             string   `json:"provider"`                          // "self" or "google"
	SiteKey              string   `json:"site_key,omitempty"`                // google only
	SecretKey            string   `json:"secret_key,omitempty"`              // google secret or self HMAC key (hex/plain)
	MinScore             float64  `json:"min_score,omitempty"`               // google reCAPTCHA v3 optional (0..1)
	DifficultyBits       int      `json:"difficulty_bits,omitempty"`         // self PoW leading zero bits (1..20, default 12)
	TTLSeconds           int      `json:"ttl_seconds,omitempty"`             // self challenge TTL (30..600, default 180)
	TimeoutSeconds       int      `json:"timeout_seconds,omitempty"`         // google HTTP timeout (1..15, default 5)
	Paths                []string `json:"paths,omitempty"`                   // optional path prefixes (empty = all site paths)
	TriggerAfterRequests int      `json:"trigger_after_requests,omitempty"`  // 0 = always challenge; >0 = challenge after N req/window
	TriggerWindowSeconds int      `json:"trigger_window_seconds,omitempty"`  // 1..3600, default 60 when trigger_after_requests > 0
	PassCookieTTLSeconds int      `json:"pass_cookie_ttl_seconds,omitempty"` // 60..86400, default 900
	ChallengeEndpoint    string   `json:"challenge_endpoint,omitempty"`      // default "/.well-known/waf-captcha-verify"
}

func validateLoginCaptcha(c *loginCaptchaConfig) error {
	if c == nil || !c.Enabled {
		return nil
	}
	switch c.Provider {
	case captchaProviderSelf:
		if len(c.SecretKey) < 16 {
			return errors.New("self captcha requires secret_key of at least 16 bytes")
		}
		if c.DifficultyBits != 0 && (c.DifficultyBits < 1 || c.DifficultyBits > 20) {
			return errors.New("self captcha difficulty_bits must be between 1 and 20")
		}
		if c.TTLSeconds != 0 && (c.TTLSeconds < 30 || c.TTLSeconds > 600) {
			return errors.New("self captcha ttl_seconds must be between 30 and 600")
		}
	case captchaProviderGoogle:
		if strings.TrimSpace(c.SiteKey) == "" || strings.TrimSpace(c.SecretKey) == "" {
			return errors.New("google captcha requires both site_key and secret_key")
		}
		if c.MinScore < 0 || c.MinScore > 1 {
			return errors.New("google captcha min_score must be between 0 and 1")
		}
		if c.TimeoutSeconds != 0 && (c.TimeoutSeconds < 1 || c.TimeoutSeconds > 15) {
			return errors.New("google captcha timeout_seconds must be between 1 and 15")
		}
	default:
		return errors.New("captcha provider must be \"self\" or \"google\"")
	}
	if c.TriggerAfterRequests < 0 || c.TriggerAfterRequests > 100000 {
		return errors.New("captcha trigger_after_requests must be between 0 and 100000")
	}
	if c.TriggerWindowSeconds != 0 && (c.TriggerWindowSeconds < 1 || c.TriggerWindowSeconds > 3600) {
		return errors.New("captcha trigger_window_seconds must be between 1 and 3600")
	}
	if c.PassCookieTTLSeconds != 0 && (c.PassCookieTTLSeconds < 60 || c.PassCookieTTLSeconds > 86400) {
		return errors.New("captcha pass_cookie_ttl_seconds must be between 60 and 86400")
	}
	for _, p := range c.Paths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("captcha path %q must start with /", p)
		}
	}
	if c.ChallengeEndpoint != "" {
		if !strings.HasPrefix(c.ChallengeEndpoint, "/") {
			return errors.New("captcha challenge_endpoint must start with /")
		}
		if c.ChallengeEndpoint == challengePath {
			return errors.New("captcha challenge_endpoint conflicts with observation challenge path")
		}
	}
	return nil
}

func validateSiteCaptchas(c Config) error {
	for _, sc := range c.Sites {
		if err := validateLoginCaptcha(sc.LoginCaptcha); err != nil {
			return fmt.Errorf("site %q: %w", sc.Name, err)
		}
	}
	return nil
}

type selfCaptchaChallenge struct {
	Nonce      string `json:"nonce"`
	IssuedAt   int64  `json:"issued_at"`
	Difficulty int    `json:"difficulty"`
	Signature  string `json:"signature"`
}

type captchaResponse struct {
	// Used when provider == "self"
	Nonce      string `json:"nonce,omitempty"`
	IssuedAt   int64  `json:"issued_at,omitempty"`
	Difficulty int    `json:"difficulty,omitempty"`
	Signature  string `json:"signature,omitempty"`
	Solution   string `json:"solution,omitempty"`
	// Used when provider == "google"
	Token string `json:"token,omitempty"`
}

type captchaResult struct {
	OK       bool    `json:"ok"`
	Provider string  `json:"provider"`
	Score    float64 `json:"score,omitempty"`
	Reason   string  `json:"reason,omitempty"`
}

type captchaClientWindow struct {
	count int
	reset time.Time
}

type captchaVerifier struct {
	site      string
	cfg       loginCaptchaConfig
	verifyURL string
	client    *http.Client
	now       func() time.Time
	audit     *atomic.Pointer[auditLog]

	// Limits key clients by captchaClientKey (IPv6 /64, IPv4 address) with an
	// extra IPv4 /24 layer; full tables evict their oldest entries.
	mu          sync.Mutex
	used        *captchaNonceCache  // replay guard for "self"
	clients     *captchaWindowTable // client -> trigger request counter
	ranges      *captchaWindowTable // IPv4 /24 -> trigger request counter
	verifyIP    *captchaWindowTable // client -> POST verify rate limit
	verifyRange *captchaWindowTable // IPv4 /24 -> POST verify rate limit
	googleWin   captchaClientWindow // global outbound Google siteverify cap/sec
	lastAudit   map[string]time.Time

	challenged atomic.Uint64
	verified   atomic.Uint64
	failed     atomic.Uint64
}

func newCaptchaVerifier(cfg loginCaptchaConfig) (*captchaVerifier, error) {
	if err := validateLoginCaptcha(&cfg); err != nil {
		return nil, err
	}
	if cfg.Provider == captchaProviderSelf {
		if cfg.DifficultyBits == 0 {
			cfg.DifficultyBits = captchaDefaultDiff
		}
		if cfg.TTLSeconds == 0 {
			cfg.TTLSeconds = captchaDefaultTTL
		}
	}
	if cfg.TimeoutSeconds == 0 {
		cfg.TimeoutSeconds = captchaDefaultTimeout
	}
	if cfg.TriggerWindowSeconds == 0 {
		cfg.TriggerWindowSeconds = captchaDefaultWindow
	}
	if cfg.PassCookieTTLSeconds == 0 {
		cfg.PassCookieTTLSeconds = captchaDefaultPassTTL
	}
	if cfg.ChallengeEndpoint == "" {
		cfg.ChallengeEndpoint = captchaDefaultEndpoint
	}
	return &captchaVerifier{
		cfg:         cfg,
		verifyURL:   googleRecaptchaVerifyURL,
		client:      &http.Client{Timeout: time.Duration(cfg.TimeoutSeconds) * time.Second},
		now:         time.Now,
		used:        newCaptchaNonceCache(captchaMaxNonces),
		clients:     newCaptchaWindowTable(captchaMaxClients),
		ranges:      newCaptchaWindowTable(captchaMaxClients),
		verifyIP:    newCaptchaWindowTable(captchaMaxClients),
		verifyRange: newCaptchaWindowTable(captchaMaxClients),
		lastAudit:   map[string]time.Time{},
	}, nil
}

func (v *captchaVerifier) Provider() string { return v.cfg.Provider }
func (v *captchaVerifier) recordAudit(action, detail string) {
	if v == nil {
		return
	}
	switch action {
	case "captcha.challenged":
		v.challenged.Add(1)
	case "captcha.verified":
		v.verified.Add(1)
	case "captcha.failed":
		v.failed.Add(1)
	}
	if v.audit == nil {
		return
	}
	now := v.now()
	v.mu.Lock()
	if last, ok := v.lastAudit[action]; ok && now.Sub(last) < captchaAuditCooldown {
		v.mu.Unlock()
		return
	}
	v.lastAudit[action] = now
	v.mu.Unlock()
	if al := v.audit.Load(); al != nil {
		al.add("(captcha)", action, detail)
	}
}

func (v *captchaVerifier) allowVerify(clientIP string, now time.Time) bool {
	key, rng := captchaClientKey(clientIP), captchaRangeKey(clientIP)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.verifyIP.count(key, now) >= captchaMaxVerifyPerIPMin {
		return false
	}
	if rng != "" && v.verifyRange.count(rng, now) >= captchaMaxVerifyPerRange {
		return false
	}
	if v.cfg.Provider == captchaProviderGoogle {
		if !now.Before(v.googleWin.reset) {
			v.googleWin = captchaClientWindow{count: 0, reset: now.Add(time.Second)}
		}
		if v.googleWin.count >= captchaMaxGooglePerSec {
			return false
		}
		v.googleWin.count++
	}
	v.verifyIP.add(key, now, time.Minute)
	if rng != "" {
		v.verifyRange.add(rng, now, time.Minute)
	}
	return true
}

func (v *captchaVerifier) SiteKey() string { return v.cfg.SiteKey }

func (v *captchaVerifier) signSelf(nonce string, issuedAt int64, difficulty int) string {
	mac := hmac.New(sha256.New, []byte(v.cfg.SecretKey))
	mac.Write([]byte("waf-self-captcha-v1|" + nonce + "|" + strconv.FormatInt(issuedAt, 10) + "|" + strconv.Itoa(difficulty)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (v *captchaVerifier) signPass(clientIP string, expires int64) string {
	mac := hmac.New(sha256.New, []byte(v.cfg.SecretKey))
	// Bound to the client key so IPv6 privacy-address rotation inside one /64
	// keeps a valid pass.
	mac.Write([]byte("waf-captcha-pass-v2|" + v.site + "|" + captchaClientKey(clientIP) + "|" + strconv.FormatInt(expires, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (v *captchaVerifier) issuePassCookie(clientIP string, now time.Time, secure bool) *http.Cookie {
	exp := now.Unix() + int64(v.cfg.PassCookieTTLSeconds)
	sig := v.signPass(clientIP, exp)
	return &http.Cookie{
		Name:     captchaPassCookieName,
		Value:    strconv.FormatInt(exp, 10) + "." + sig,
		Path:     "/",
		MaxAge:   v.cfg.PassCookieTTLSeconds,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}

func (v *captchaVerifier) validPassCookie(r *http.Request, clientIP string, now time.Time) bool {
	c, err := r.Cookie(captchaPassCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || now.Unix() > exp {
		return false
	}
	want := v.signPass(clientIP, exp)
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(parts[1])), []byte(want)) == 1
}

// IssueSelfChallenge creates a signed built-in PoW challenge (provider == "self").
func (v *captchaVerifier) IssueSelfChallenge(now time.Time) (selfCaptchaChallenge, error) {
	if v == nil || !v.cfg.Enabled || v.cfg.Provider != captchaProviderSelf {
		return selfCaptchaChallenge{}, errors.New("self captcha provider is not enabled")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return selfCaptchaChallenge{}, err
	}
	nonce := hex.EncodeToString(raw[:])
	ts := now.Unix()
	return selfCaptchaChallenge{
		Nonce:      nonce,
		IssuedAt:   ts,
		Difficulty: v.cfg.DifficultyBits,
		Signature:  v.signSelf(nonce, ts, v.cfg.DifficultyBits),
	}, nil
}

func hasLeadingZeroBits(sum [32]byte, bits int) bool {
	full := bits / 8
	rem := bits % 8
	for i := 0; i < full; i++ {
		if sum[i] != 0 {
			return false
		}
	}
	if rem > 0 {
		mask := byte(0xff << (8 - rem))
		if sum[full]&mask != 0 {
			return false
		}
	}
	return true
}

func (v *captchaVerifier) Verify(ctx context.Context, resp captchaResponse, remoteIP string, now time.Time) captchaResult {
	if v == nil || !v.cfg.Enabled {
		return captchaResult{OK: true, Provider: "disabled"}
	}
	switch v.cfg.Provider {
	case captchaProviderSelf:
		return v.verifySelf(resp, remoteIP, now)
	case captchaProviderGoogle:
		return v.verifyGoogle(ctx, resp.Token, remoteIP)
	default:
		return captchaResult{OK: false, Provider: v.cfg.Provider, Reason: "unsupported_provider"}
	}
}

func (v *captchaVerifier) verifySelf(resp captchaResponse, remoteIP string, now time.Time) captchaResult {
	if resp.Nonce == "" || resp.Signature == "" || resp.Solution == "" || resp.Difficulty != v.cfg.DifficultyBits {
		return captchaResult{OK: false, Provider: captchaProviderSelf, Reason: "malformed_challenge"}
	}
	if len(resp.Solution) > 128 {
		return captchaResult{OK: false, Provider: captchaProviderSelf, Reason: "malformed_challenge"}
	}
	ts := now.Unix()
	if resp.IssuedAt <= 0 || ts < resp.IssuedAt-30 || ts > resp.IssuedAt+int64(v.cfg.TTLSeconds) {
		return captchaResult{OK: false, Provider: captchaProviderSelf, Reason: "expired_challenge"}
	}
	wantSig := v.signSelf(resp.Nonce, resp.IssuedAt, resp.Difficulty)
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(resp.Signature)), []byte(wantSig)) != 1 {
		return captchaResult{OK: false, Provider: captchaProviderSelf, Reason: "invalid_signature"}
	}
	sum := sha256.Sum256([]byte(resp.Nonce + ":" + resp.Solution))
	if !hasLeadingZeroBits(sum, resp.Difficulty) {
		return captchaResult{OK: false, Provider: captchaProviderSelf, Reason: "invalid_pow"}
	}
	key, rng := "", ""
	if remoteIP != "" {
		key, rng = captchaClientKey(remoteIP), captchaRangeKey(remoteIP)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.used.prune(ts)
	if v.used.seen(resp.Nonce) {
		return captchaResult{OK: false, Provider: captchaProviderSelf, Reason: "replayed_challenge"}
	}
	if key != "" && v.used.perKey[key] >= captchaMaxNoncesPerIP {
		return captchaResult{OK: false, Provider: captchaProviderSelf, Reason: "rate_limited"}
	}
	if rng != "" && v.used.perRange[rng] >= captchaMaxNoncesPerRange {
		return captchaResult{OK: false, Provider: captchaProviderSelf, Reason: "rate_limited"}
	}
	v.used.add(resp.Nonce, captchaUsedNonce{expiry: resp.IssuedAt + int64(v.cfg.TTLSeconds), key: key, rng: rng})
	return captchaResult{OK: true, Provider: captchaProviderSelf}
}

func (v *captchaVerifier) verifyGoogle(ctx context.Context, token, remoteIP string) captchaResult {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 4096 {
		return captchaResult{OK: false, Provider: captchaProviderGoogle, Reason: "missing_token"}
	}
	form := url.Values{}
	form.Set("secret", v.cfg.SecretKey)
	form.Set("response", token)
	if remoteIP != "" {
		form.Set("remoteip", remoteIP)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return captchaResult{OK: false, Provider: captchaProviderGoogle, Reason: "request_error"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := v.client.Do(req)
	if err != nil {
		return captchaResult{OK: false, Provider: captchaProviderGoogle, Reason: "provider_unreachable"}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return captchaResult{OK: false, Provider: captchaProviderGoogle, Reason: "provider_http_error"}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16<<10))
	if err != nil {
		return captchaResult{OK: false, Provider: captchaProviderGoogle, Reason: "provider_read_error"}
	}
	var body struct {
		Success bool    `json:"success"`
		Score   float64 `json:"score"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return captchaResult{OK: false, Provider: captchaProviderGoogle, Reason: "provider_bad_json"}
	}
	if !body.Success {
		return captchaResult{OK: false, Provider: captchaProviderGoogle, Score: body.Score, Reason: "verification_failed"}
	}
	if v.cfg.MinScore > 0 && body.Score < v.cfg.MinScore {
		return captchaResult{OK: false, Provider: captchaProviderGoogle, Score: body.Score, Reason: "score_below_threshold"}
	}
	return captchaResult{OK: true, Provider: captchaProviderGoogle, Score: body.Score}
}

func (v *captchaVerifier) matchPath(path string) bool {
	if len(v.cfg.Paths) == 0 {
		return true
	}
	for _, prefix := range v.cfg.Paths {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func (v *captchaVerifier) shouldChallenge(clientIP string, now time.Time) bool {
	if v.cfg.TriggerAfterRequests <= 0 {
		return true
	}
	win := time.Duration(v.cfg.TriggerWindowSeconds) * time.Second
	key, rng := captchaClientKey(clientIP), captchaRangeKey(clientIP)
	v.mu.Lock()
	defer v.mu.Unlock()
	over := v.clients.add(key, now, win) > v.cfg.TriggerAfterRequests
	if rng != "" && v.ranges.add(rng, now, win) > v.cfg.TriggerAfterRequests*captchaRangeTriggerScale {
		over = true
	}
	return over
}

func captchaClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func captchaSafeReturnTo(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return "/"
	}
	return raw
}

func captchaWantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json") ||
		strings.Contains(r.Header.Get("Content-Type"), "application/json")
}

// wrap protects a WAF site handler against DDoS floods and login retry bursts.
// Unverified requests are challenged with the configured provider ("self" or
// "google") before reaching Coraza, AI, or the upstream backend.
func (v *captchaVerifier) wrap(siteName string, next http.Handler) http.Handler {
	if v == nil || !v.cfg.Enabled {
		return next
	}
	v.site = siteName
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := v.now()
		clientIP := captchaClientIP(r)
		if r.URL.Path == v.cfg.ChallengeEndpoint {
			v.serveChallengeEndpoint(w, r, clientIP, now)
			return
		}
		if !v.matchPath(r.URL.Path) || v.validPassCookie(r, clientIP, now) || !v.shouldChallenge(clientIP, now) {
			next.ServeHTTP(w, r)
			return
		}
		v.writeChallengeResponse(w, r, now)
	})
}

func (v *captchaVerifier) serveChallengeEndpoint(w http.ResponseWriter, r *http.Request, clientIP string, now time.Time) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		payload := map[string]any{
			"provider":   v.cfg.Provider,
			"verify_url": v.cfg.ChallengeEndpoint,
		}
		if v.cfg.Provider == captchaProviderSelf {
			ch, err := v.IssueSelfChallenge(now)
			if err != nil {
				http.Error(w, "challenge unavailable", http.StatusServiceUnavailable)
				return
			}
			payload["challenge"] = ch
		} else {
			payload["site_key"] = v.cfg.SiteKey
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	case http.MethodPost:
		var resp captchaResponse
		returnTo := "/"
		ct := r.Header.Get("Content-Type")
		if strings.Contains(ct, "application/json") {
			var body struct {
				captchaResponse
				ReturnTo string `json:"return_to,omitempty"`
			}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&body); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			resp = body.captchaResponse
			returnTo = captchaSafeReturnTo(body.ReturnTo)
		} else {
			r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			issuedAt, _ := strconv.ParseInt(r.FormValue("issued_at"), 10, 64)
			diff, _ := strconv.Atoi(r.FormValue("difficulty"))
			tok := r.FormValue("token")
			if tok == "" {
				tok = r.FormValue("g-recaptcha-response")
			}
			resp = captchaResponse{
				Nonce:      r.FormValue("nonce"),
				IssuedAt:   issuedAt,
				Difficulty: diff,
				Signature:  r.FormValue("signature"),
				Solution:   r.FormValue("solution"),
				Token:      tok,
			}
			returnTo = captchaSafeReturnTo(r.FormValue("return_to"))
		}
		if !v.allowVerify(clientIP, now) {
			v.recordAudit("captcha.failed", "site="+v.site+" provider="+v.cfg.Provider+" remote="+clientIP+" reason=rate_limited")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(captchaResult{OK: false, Provider: v.cfg.Provider, Reason: "rate_limited"})
			return
		}
		res := v.Verify(r.Context(), resp, clientIP, now)
		if !res.OK {
			v.recordAudit("captcha.failed", "site="+v.site+" provider="+v.cfg.Provider+" remote="+clientIP+" reason="+res.Reason)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(res)
			return
		}
		v.recordAudit("captcha.verified", "site="+v.site+" provider="+v.cfg.Provider+" remote="+clientIP)
		http.SetCookie(w, v.issuePassCookie(clientIP, now, r.TLS != nil))
		if captchaWantsJSON(r) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(res)
			return
		}
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (v *captchaVerifier) writeChallengeResponse(w http.ResponseWriter, r *http.Request, now time.Time) {
	v.recordAudit("captcha.challenged", "site="+v.site+" provider="+v.cfg.Provider+" remote="+captchaClientIP(r)+" path="+r.URL.Path)
	w.Header().Set("Cache-Control", "no-store")
	if captchaWantsJSON(r) || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		payload := map[string]any{
			"error":      "captcha_required",
			"provider":   v.cfg.Provider,
			"verify_url": v.cfg.ChallengeEndpoint,
		}
		if v.cfg.Provider == captchaProviderSelf {
			if ch, err := v.IssueSelfChallenge(now); err == nil {
				payload["challenge"] = ch
			}
		} else {
			payload["site_key"] = v.cfg.SiteKey
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(payload)
		return
	}

	returnTo := html.EscapeString(captchaSafeReturnTo(r.URL.RequestURI()))
	endpoint := html.EscapeString(v.cfg.ChallengeEndpoint)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	if v.cfg.Provider == captchaProviderGoogle {
		siteKey := html.EscapeString(v.cfg.SiteKey)
		fmt.Fprintf(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Security Check</title><script src="https://www.google.com/recaptcha/api.js" async defer></script></head><body><h2>Security Verification Required</h2><form method="POST" action="%s"><input type="hidden" name="return_to" value="%s"><div class="g-recaptcha" data-sitekey="%s"></div><button type="submit">Continue</button></form></body></html>`, endpoint, returnTo, siteKey)
		return
	}
	ch, err := v.IssueSelfChallenge(now)
	if err != nil {
		fmt.Fprint(w, "Security verification unavailable.")
		return
	}
	fmt.Fprintf(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Security Check</title></head><body><h2>Verifying your browser...</h2><form id="f" method="POST" action="%s"><input type="hidden" name="return_to" value="%s"><input type="hidden" name="nonce" value="%s"><input type="hidden" name="issued_at" value="%d"><input type="hidden" name="difficulty" value="%d"><input type="hidden" name="signature" value="%s"><input type="hidden" name="solution" id="sol"></form><script>(async()=>{const n=%q,d=%d,enc=new TextEncoder();for(let i=0;;i++){const s=String(i);const h=new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(n+":"+s)));let ok=true;for(let b=0;b<Math.floor(d/8);b++){if(h[b]!==0){ok=false;break;}}const rem=d%%8;if(ok&&rem>0&&(h[Math.floor(d/8)]&(0xff<<(8-rem)))!==0)ok=false;if(ok){document.getElementById("sol").value=s;document.getElementById("f").submit();return;}}})();</script></body></html>`, endpoint, returnTo, html.EscapeString(ch.Nonce), ch.IssuedAt, ch.Difficulty, html.EscapeString(ch.Signature), ch.Nonce, ch.Difficulty)
}

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// E08.2: voluntary possession challenge only; never a human/authentication
// proof, exemption, or request-path enforcement. Explicitly reserved path.
const challengePath = "/.well-known/waf-observation-challenge"
const challengeTTL = 90 * time.Second
const challengeCapacity = 128
const challengeIssueBudget = 512
const challengeBodyLimit = 1024

type observationChallengeConfig struct {
	Mode             string `json:"mode"`
	EndpointReserved bool   `json:"endpoint_reserved"`
}

func validateObservationChallenge(site SiteConfig) error {
	v := site.SignalObservation
	if v == nil || v.Challenge == nil {
		return nil
	}
	c := v.Challenge
	if (c.Mode != "LEARN" && c.Mode != "DETECT") || !c.EndpointReserved || !v.FirstPartyCookie || !v.RiskAggregation {
		return errors.New("challenge requires LEARN or DETECT, reserved endpoint, direct TLS signed hint and risk aggregation")
	}
	if site.AIMode != "" && site.AIMode != "off" {
		return errors.New("voluntary challenge requires site AI mode off; no challenge token is sent to an AI provider")
	}
	if site.LoginObservation != nil && site.LoginObservation.Path == challengePath {
		return errors.New("challenge endpoint conflicts with login observation")
	}
	return nil
}

type challengeRecord struct {
	hint           string
	ready, expires time.Time
	delay          time.Duration
}
type challengeWindow struct {
	pending                                            map[[32]byte]challengeRecord
	issued, redeemed, refused, early, expired, deleted uint32
	saturated                                          bool
}
type challengeReport struct {
	Mode        string `json:"mode"`
	Endpoint    string `json:"endpoint"`
	Pending     int    `json:"pending"`
	Capacity    int    `json:"capacity"`
	IssueBudget int    `json:"issue_budget"`
	Issued      uint32 `json:"issued"`
	Redeemed    uint32 `json:"redeemed"`
	Refused     uint32 `json:"refused"`
	Early       uint32 `json:"early"`
	Expired     uint32 `json:"expired"`
	Deleted     uint32 `json:"privacy_deleted"`
	Saturated   bool   `json:"counter_saturated"`
}

func (o *signalObserver) sweepChallengesLocked(now time.Time) {
	if o.challenges == nil {
		return
	}
	for k, v := range o.challenges.pending {
		if !now.Before(v.expires) {
			delete(o.challenges.pending, k)
			riskIncrement(&o.challenges.expired, &o.challenges.saturated)
		}
	}
}
func (o *signalObserver) deleteChallengesLocked(hint string) {
	if o.challenges == nil || hint == "" {
		return
	}
	for k, v := range o.challenges.pending {
		if v.hint == hint {
			delete(o.challenges.pending, k)
			riskIncrement(&o.challenges.deleted, &o.challenges.saturated)
		}
	}
}
func (o *signalObserver) challengeReportLocked(now time.Time) *challengeReport {
	v := o.challenges
	if v == nil {
		return nil
	}
	o.sweepChallengesLocked(now)
	return &challengeReport{Mode: o.challengeMode, Endpoint: challengePath, Pending: len(v.pending), Capacity: challengeCapacity, IssueBudget: challengeIssueBudget, Issued: v.issued, Redeemed: v.redeemed, Refused: v.refused, Early: v.early, Expired: v.expired, Deleted: v.deleted, Saturated: v.saturated}
}

// No recommendation from site totals, unlinked or saturated individual counters. Never
// changes normal requests. DETECT's multiple observed reasons are not proof
// of attack; LEARN records evidence without suggesting actions.
func challengeSuggestion(mode string, m riskMetrics, linked bool) string {
	if mode == "LEARN" {
		return "LEARN_ONLY"
	}
	if mode != "DETECT" || !linked || m.Saturated {
		return "NO_INDIVIDUAL_ACTION_SUGGESTED"
	}
	if m.LoginFailure >= 5 && (m.Peak10s >= 30 || (m.SourceChanges >= 2 && m.SessionChanges >= 2)) {
		return "REVIEW_CHALLENGE_AND_BACKOFF"
	}
	return "NO_INDIVIDUAL_ACTION_SUGGESTED"
}

type challengeResult struct {
	Status     string `json:"status"`
	Token      string `json:"token,omitempty"`
	RetryAfter int    `json:"retry_after_seconds,omitempty"`
	ExpiresIn  int    `json:"expires_in_seconds,omitempty"`
}

func challengeSeconds(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return int((d + time.Second - 1) / time.Second)
}
func (o *signalObserver) challengeKey(raw []byte) (k [32]byte) {
	copy(k[:], o.mac("challenge-possession-v1", raw))
	return
}

// One lock owns issuance, expiry, binding and consumption. No network calls,
// sleeps, raw token persistence or retry of a consumed transaction.
func (o *signalObserver) challengeOperation(a *signalAttempt, action, token string, now time.Time) (int, challengeResult) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refreshLocked(now)
	v := o.challenges
	if v == nil || a == nil || a.owner != o || a.generation != o.generation || !a.eligible || a.privacy || !o.ready || o.closed {
		return http.StatusForbidden, challengeResult{Status: "CHALLENGE_UNAVAILABLE"}
	}
	o.sweepChallengesLocked(now)
	reject := func(code int, status string) (int, challengeResult) {
		riskIncrement(&v.refused, &v.saturated)
		return code, challengeResult{Status: status}
	}
	hint := a.evidence.hint
	if action == "issue" {
		if token != "" {
			return reject(400, "INVALID_REQUEST")
		}
		if len(v.pending) >= challengeCapacity || v.issued >= challengeIssueBudget {
			return reject(503, "CHALLENGE_CAPACITY_UNAVAILABLE")
		}
		delay := 2 * time.Second
		if hint != "" && o.risk != nil {
			id := fmt.Sprintf("%x", o.mac("risk-display-v1", []byte(hint))[:16])
			if row := o.risk.rows[id]; row != nil && challengeSuggestion(o.challengeMode, row.riskMetrics, true) == "REVIEW_CHALLENGE_AND_BACKOFF" {
				delay = 5 * time.Second
			}
		}
		end := now.Add(challengeTTL)
		if epochEnd := o.start.Add(signalWindow); epochEnd.Before(end) {
			end = epochEnd
		}
		if !end.After(now.Add(delay + time.Second)) {
			return reject(503, "CHALLENGE_WINDOW_ENDING")
		}
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return reject(503, "CHALLENGE_UNAVAILABLE")
		}
		k := o.challengeKey(raw[:])
		if _, exists := v.pending[k]; exists {
			return reject(503, "CHALLENGE_UNAVAILABLE")
		}
		v.pending[k] = challengeRecord{hint: hint, ready: now.Add(delay), expires: end, delay: delay}
		riskIncrement(&v.issued, &v.saturated)
		return 200, challengeResult{Status: "CHALLENGE_ISSUED", Token: base64.RawURLEncoding.EncodeToString(raw[:]), RetryAfter: challengeSeconds(delay), ExpiresIn: int(end.Sub(now) / time.Second)}
	}
	if action != "redeem" || len(token) != 43 {
		return reject(400, "INVALID_REQUEST")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != 32 {
		return reject(400, "INVALID_REQUEST")
	}
	k := o.challengeKey(raw)
	c, ok := v.pending[k]
	if !ok || c.hint != hint {
		return reject(409, "CHALLENGE_INVALID_EXPIRED_OR_USED")
	}
	if now.Before(c.ready) {
		riskIncrement(&v.early, &v.saturated)
		// Only the voluntary transaction is backed off. Never delay a worker
		// or an ordinary login request. Repeated early submissions may expire
		// this token, but cannot extend its original validity.
		c.delay *= 2
		if c.delay > 8*time.Second {
			c.delay = 8 * time.Second
		}
		next := now.Add(c.delay)
		if next.After(c.ready) {
			c.ready = next
		}
		if !c.ready.Before(c.expires) {
			delete(v.pending, k)
			return reject(409, "CHALLENGE_INVALID_EXPIRED_OR_USED")
		}
		v.pending[k] = c
		return 429, challengeResult{Status: "RETRY_LATER", Token: token, RetryAfter: challengeSeconds(c.ready.Sub(now)), ExpiresIn: int(c.expires.Sub(now) / time.Second)}
	}
	delete(v.pending, k)
	riskIncrement(&v.redeemed, &v.saturated)
	return 200, challengeResult{Status: "POSSESSION_OBSERVED_NOT_AUTHORIZATION"}
}

// Reserve this path only on sites explicitly configured for the feature.
// Installed inside the existing Coraza/policy/rate pipeline, not a bypass.
func observationChallengeWrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != challengePath {
			next.ServeHTTP(w, r)
			return
		}
		a, _ := r.Context().Value(signalAttemptKey{}).(*signalAttempt)
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		reply := func(code int, result challengeResult) {
			if result.RetryAfter > 0 {
				w.Header().Set("Retry-After", fmt.Sprint(result.RetryAfter))
			}
			if r.Header.Get("Accept") == "application/json" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(code)
				_ = json.NewEncoder(w).Encode(result)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(code)
			fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Voluntary WAF challenge</title><h1>Voluntary WAF challenge</h1><p>%s</p><p>This does not authenticate you, prove that you are human, or change application access.</p>", html.EscapeString(result.Status))
			if result.Token != "" {
				fmt.Fprintf(w, "<p>Wait %d seconds before submitting; expires in %d seconds.</p><form method=\"post\" action=\"%s\"><input type=\"hidden\" name=\"action\" value=\"redeem\"><input type=\"hidden\" name=\"token\" value=\"%s\"><button type=\"submit\">Return challenge</button></form>", result.RetryAfter, result.ExpiresIn, challengePath, html.EscapeString(result.Token))
			} else if result.Status == "CHALLENGE_READY" {
				fmt.Fprintf(w, "<form method=\"post\" action=\"%s\"><input type=\"hidden\" name=\"action\" value=\"issue\"><button type=\"submit\">Request challenge</button></form>", challengePath)
			}
			fmt.Fprint(w, "</html>")
		}
		if a != nil && a.privacy && a.eligible {
			// Reuse the existing privacy deletion response path for the
			// locally generated response; never mint a cookie here.
			signalResponse(&http.Response{Request: r, Header: w.Header()}, time.Now())
		}
		if a == nil || !a.eligible || a.privacy || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			reply(403, challengeResult{Status: "CHALLENGE_UNAVAILABLE"})
			return
		}
		// Browser-origin hints only restrict this optional endpoint. They are not
		// used as client identity or authorization, and non-browser clients may omit.
		origins := r.Header.Values("Origin")
		fetch := r.Header.Values("Sec-Fetch-Site")
		if len(origins) > 1 || (len(origins) == 1 && !strings.EqualFold(origins[0], "https://"+r.Host)) || len(fetch) > 1 || (len(fetch) == 1 && fetch[0] != "same-origin" && fetch[0] != "none") {
			reply(403, challengeResult{Status: "CHALLENGE_UNAVAILABLE"})
			return
		}
		if r.Method == http.MethodGet {
			reply(200, challengeResult{Status: "CHALLENGE_READY"})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			reply(405, challengeResult{Status: "METHOD_NOT_ALLOWED"})
			return
		}
		ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || ct != "application/x-www-form-urlencoded" || r.Body == nil || r.ContentLength > challengeBodyLimit {
			reply(400, challengeResult{Status: "INVALID_REQUEST"})
			return
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, challengeBodyLimit+1))
		if err != nil || len(b) > challengeBodyLimit {
			reply(400, challengeResult{Status: "INVALID_REQUEST"})
			return
		}
		form, err := url.ParseQuery(string(b))
		if err != nil || len(form["action"]) != 1 || len(form["token"]) > 1 {
			reply(400, challengeResult{Status: "INVALID_REQUEST"})
			return
		}
		for k := range form {
			if k != "action" && k != "token" {
				reply(400, challengeResult{Status: "INVALID_REQUEST"})
				return
			}
		}
		code, result := a.owner.challengeOperation(a, form.Get("action"), form.Get("token"), time.Now())
		reply(code, result)
	})
}

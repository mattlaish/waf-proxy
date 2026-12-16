package main

import (
	"errors"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

// R4 intentionally permits only one exact-path, exact-method CRS argument
// target exception per site. An expiry is not a scheduled full-config rollback.
const maxReviewExceptionTTL = time.Hour
const maxEmergencyExceptionTTL = 15 * time.Minute
const maxReviewExceptionSites = 4

type reviewException struct {
	Path      string `json:"path"`
	Method    string `json:"method"`
	RuleID    int    `json:"rule_id"`
	Target    string `json:"target"`
	ExpiresAt string `json:"expires_at"`
	Ticket    string `json:"ticket"`
	Reason    string `json:"reason"`
}
type reviewEmergency struct {
	Ticket string `json:"ticket"`
	Reason string `json:"reason"`
}

var reviewTicketPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var reviewPathPattern = regexp.MustCompile(`^/[A-Za-z0-9_./-]{1,255}$`)
var reviewTargetPattern = regexp.MustCompile(`^ARGS:[A-Za-z0-9_.-]{1,64}$`)

func validReviewReason(ticket, reason string) bool {
	if !reviewTicketPattern.MatchString(ticket) || len(reason) > 240 || strings.TrimSpace(reason) == "" || !utf8.ValidString(reason) {
		return false
	}
	for _, r := range reason {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
func (e *reviewException) expiry() (time.Time, error) {
	if e == nil {
		return time.Time{}, errors.New("missing exception")
	}
	t, err := time.Parse(time.RFC3339, e.ExpiresAt)
	if err != nil || t.UTC().Format(time.RFC3339) != e.ExpiresAt {
		return time.Time{}, errors.New("canonical UTC expiry required")
	}
	return t, nil
}
func (e *reviewException) validate() error {
	if e == nil {
		return nil
	}
	if !reviewPathPattern.MatchString(e.Path) || path.Clean(e.Path) != e.Path || !reviewTargetPattern.MatchString(e.Target) || e.RuleID < 920000 || e.RuleID > 944999 || !validReviewReason(e.Ticket, e.Reason) {
		return errors.New("invalid bounded temporary exception")
	}
	switch e.Method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		return errors.New("invalid exception method")
	}
	_, err := e.expiry()
	return err
}
func sameReviewException(a, b *reviewException) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// The gate is exclusively created by the reviewed decision path, and published
// only after durable applied outcome. A restart or ordinary runtime build has no
// gate. A superseding runtime revokes the old gate. No time-driven writes.
type exceptionLease struct {
	spec              reviewException
	wallDeadline      time.Time
	monotonicDeadline time.Time
	expired           atomic.Bool
}
type exceptionActivation struct {
	enabled atomic.Bool
	leases  map[string]*exceptionLease
}

func newExceptionActivation(changes map[string]reviewException, now time.Time) *exceptionActivation {
	g := &exceptionActivation{leases: make(map[string]*exceptionLease, len(changes))}
	for site, e := range changes {
		t, err := e.expiry()
		if err != nil {
			continue
		}
		g.leases[site] = &exceptionLease{spec: e, wallDeadline: t, monotonicDeadline: now.Add(t.Sub(now))}
	}
	return g
}
func (g *exceptionActivation) revoke() {
	if g != nil {
		g.enabled.Store(false)
	}
}
func (g *exceptionActivation) active(site string, now time.Time) bool {
	if g == nil || !g.enabled.Load() {
		return false
	}
	l := g.leases[site]
	if l == nil || l.expired.Load() {
		return false
	}
	if !now.Before(l.wallDeadline) || !now.Before(l.monotonicDeadline) {
		l.expired.Store(true)
		return false
	}
	return !l.expired.Load() && g.enabled.Load()
}
func (g *exceptionActivation) matches(site string, e *reviewException) bool {
	return g != nil && g.leases[site] != nil && sameReviewException(&g.leases[site].spec, e)
}
func (g *exceptionActivation) wrap(site string, baseline, exception http.Handler) http.Handler {
	return g.wrapAt(site, baseline, exception, time.Now)
}
func (g *exceptionActivation) wrapAt(site string, baseline, exception http.Handler, clock func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l := g.leases[site]
		if l != nil && r.URL != nil && r.Method == l.spec.Method && r.URL.Path == l.spec.Path && r.URL.EscapedPath() == l.spec.Path && g.active(site, clock()) {
			exception.ServeHTTP(w, r)
			return
		}
		baseline.ServeHTTP(w, r)
	})
}

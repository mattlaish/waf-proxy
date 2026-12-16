//go:build e053component

package main

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func exceptionFixture(now time.Time) reviewException {
	return reviewException{Path: "/login", Method: "POST", RuleID: 942100, Target: "ARGS:password", ExpiresAt: now.UTC().Add(5 * time.Minute).Format(time.RFC3339), Ticket: "INC-123", Reason: "誤擋處置"}
}
func TestE053ExceptionAdmission(t *testing.T) {
	now := time.Now()
	e := exceptionFixture(now)
	if err := e.validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*reviewException){
		"path wildcard": func(v *reviewException) { v.Path = "/login*" }, "root": func(v *reviewException) { v.Path = "/" }, "dot segment": func(v *reviewException) { v.Path = "/x/../login" }, "encoded": func(v *reviewException) { v.Path = "/log%69n" }, "method": func(v *reviewException) { v.Method = "*" }, "rule": func(v *reviewException) { v.RuleID = 949110 }, "target": func(v *reviewException) { v.Target = "ARGS" }, "ticket": func(v *reviewException) { v.Ticket = "bad\nlog" }, "reason": func(v *reviewException) { v.Reason = " " }, "expiry": func(v *reviewException) { v.ExpiresAt = "tomorrow" }, "noncanonical expiry": func(v *reviewException) { v.ExpiresAt = "2026-12-08T10:00:00+00:00" },
	} {
		t.Run(name, func(t *testing.T) {
			v := e
			mut(&v)
			if v.validate() == nil {
				t.Fatal("accepted invalid exception")
			}
		})
	}
	cfg := e052Config()
	cfg.EngineMode = "On"
	c, _ := cloneConfig(cfg)
	c.Sites[0].TemporaryException = &e
	t.Run("bounded review", func(t *testing.T) {
		g, err := reviewExceptionChanges(cfg, c, nil, now)
		if err != nil || len(g) != 1 {
			t.Fatal(g, err)
		}
		g, err = reviewExceptionChanges(c, c, nil, now)
		if err != nil || len(g) != 0 {
			t.Fatal("retained metadata revived", g, err)
		}
	})
	t.Run("expiry at boundary", func(t *testing.T) {
		d, _ := e.expiry()
		if _, err := reviewExceptionChanges(cfg, c, nil, d); err == nil {
			t.Fatal("expired admitted")
		}
	})
	t.Run("overlong and emergency limit", func(t *testing.T) {
		v := e
		v.ExpiresAt = now.UTC().Add(30 * time.Minute).Format(time.RFC3339)
		d, _ := cloneConfig(c)
		d.Sites[0].TemporaryException = &v
		if _, err := reviewExceptionChanges(cfg, d, &reviewEmergency{"INC-123", "reason"}, now); err == nil {
			t.Fatal("emergency too long")
		}
		v.ExpiresAt = now.UTC().Add(2 * time.Hour).Format(time.RFC3339)
		if _, err := reviewExceptionChanges(cfg, d, nil, now); err == nil {
			t.Fatal("normal too long")
		}
	})
	t.Run("no mixed edits", func(t *testing.T) {
		d, _ := cloneConfig(c)
		d.Policies[0].ParanoiaLevel = 4
		if _, err := reviewExceptionChanges(cfg, d, nil, now); err == nil {
			t.Fatal("mixed edits")
		}
		if _, err := reviewExceptionChanges(cfg, cfg, &reviewEmergency{"INC-1", "reason"}, now); err == nil {
			t.Fatal("empty emergency")
		}
	})
	t.Run("weak baseline", func(t *testing.T) {
		base, _ := cloneConfig(cfg)
		base.EngineMode = "DetectionOnly"
		d, _ := cloneConfig(base)
		d.Sites[0].TemporaryException = &e
		if _, err := reviewExceptionChanges(base, d, nil, now); err == nil {
			t.Fatal("weak baseline")
		}
	})
	t.Run("remove without reactivation", func(t *testing.T) {
		g, err := reviewExceptionChanges(c, cfg, &reviewEmergency{"INC-123", "remove"}, now)
		if err != nil || len(g) != 0 {
			t.Fatal(g, err)
		}
	})
}
func TestE053ExceptionRequestGate(t *testing.T) {
	now := time.Now()
	e := exceptionFixture(now)
	deadline, _ := e.expiry()
	g := newExceptionActivation(map[string]reviewException{"a": e}, now)
	baseline := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) })
	exception := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	clock := now
	h := g.wrapAt("a", baseline, exception, func() time.Time { return clock })
	req := func(h http.Handler, method, p string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, "https://a.invalid"+p, nil))
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d", method, p, w.Code, want)
		}
	}
	t.Run("uncommitted gate", func(t *testing.T) { req(h, "POST", "/login", 403) })
	g.enabled.Store(true)
	t.Run("exact path and method", func(t *testing.T) {
		req(h, "POST", "/login?x=y", 204)
		req(h, "GET", "/login", 403)
		req(h, "POST", "/login/child", 403)
		req(h, "POST", "/log%69n", 403)
		req(h, "POST", "/x/../login", 403)
		req(g.wrapAt("b", baseline, exception, func() time.Time { return clock }), "POST", "/login", 403)
	})
	t.Run("deadline and rollback", func(t *testing.T) {
		clock = deadline.Add(-time.Nanosecond)
		req(h, "POST", "/login", 204)
		clock = deadline
		req(h, "POST", "/login", 403)
		clock = now
		req(h, "POST", "/login", 403)
	})
	t.Run("revoked grant", func(t *testing.T) {
		g2 := newExceptionActivation(map[string]reviewException{"a": e}, now)
		g2.enabled.Store(true)
		h2 := g2.wrapAt("a", baseline, exception, func() time.Time { return now })
		req(h2, "POST", "/login", 204)
		g2.revoke()
		req(h2, "POST", "/login", 403)
	})
}
func TestE053EmergencyHTTP(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := e052Config()
	cfg.EngineMode = "On"
	s := &server{configPath: filepath.Join(t.TempDir(), "config.json")}
	s.rt.Store(&runtimeState{cfg: cfg})
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: log, scopeRequired: true, scopePolicy: &adminScopePolicy{GlobalOIDC: []string{e052User("a"), e052User("d"), e052User("e")}}, oidc: &adminOIDC{host: "admin.invalid"}}
	if err := a.audit.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), log); err != nil {
		t.Fatal(err)
	}
	defer a.audit.persistLock.Close()
	author, _ := a.sessions.createOIDC(e052User("a"), roleOperator, time.Now().Add(time.Minute))
	reviewer, _ := a.sessions.createOIDC(e052User("d"), roleReviewer, time.Now().Add(time.Minute))
	admin, _ := a.sessions.createOIDC(e052User("e"), roleAdmin, time.Now().Add(time.Minute))
	h := a.handler()
	request := func(method, p, token string, body any, want int) []byte {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "https://admin.invalid"+p, strings.NewReader(string(b)))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d: %s", method, p, w.Code, want, w.Body)
		}
		return w.Body.Bytes()
	}
	submit := func(e *reviewException, emergency bool) policyReview {
		t.Helper()
		cfg := s.rt.Load().cfg
		b, _ := json.Marshal(cfg)
		p := policyProjection(cfg)
		p.Sites[0].TemporaryException = e
		body := map[string]any{"base_sha256": reviewHash(b), "policy": p}
		if emergency {
			body["emergency"] = &reviewEmergency{"INC-123", "緊急處置"}
		}
		var result policyReview
		token := author
		if emergency {
			request("POST", "/api/policy-review", author, body, 403)
			token = admin
		}
		if err := json.Unmarshal(request("POST", "/api/policy-review", token, body, 200), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	decide := func(p policyReview, token string, want int) {
		t.Helper()
		request("POST", "/api/policy-review/decision", token, map[string]string{"version": p.Version, "target_sha256": p.Target, "action": "apply"}, want)
	}
	e := exceptionFixture(time.Now())
	p := submit(&e, true)
	t.Run("no bypass and single named administrator", func(t *testing.T) {
		decide(p, a.token, 403)
		decide(p, reviewer, 403)
		decide(p, author, 403)
		if s.reviewApplyCalls != 0 {
			t.Fatal("dispatch")
		}
		s.reviewApplyHook = func(g *exceptionActivation) {
			if g.active("a", time.Now()) {
				t.Fatal("grant active before outcome")
			}
		}
		decide(p, admin, 200)
		s.reviewApplyHook = nil
		if !s.rt.Load().reviewExceptions.active("a", time.Now()) || s.reviewApplyCalls != 1 {
			t.Fatal("not activated")
		}
		decide(p, admin, 409)
	})
	t.Run("durable emergency history", func(t *testing.T) {
		var r struct {
			Snapshot reviewHistoryEntry `json:"snapshot"`
		}
		if err := json.Unmarshal(request("GET", "/api/policy-review/history?version="+p.Version, reviewer, nil, 200), &r); err != nil || r.Snapshot.Proposal.Emergency == nil || r.Snapshot.Proposal.Emergency.Ticket != "INC-123" || r.Snapshot.Actor != e052User("e") || r.Snapshot.State != "applied" {
			t.Fatal(r, err)
		}
	})
	t.Run("restart does not rearm", func(t *testing.T) {
		old := s.rt.Load()
		old.reviewExceptions.revoke()
		s.rt.Store(&runtimeState{cfg: old.cfg})
		a.review = policyReview{}
		decide(p, admin, 409)
		if s.rt.Load().reviewExceptions.active("a", time.Now()) {
			t.Fatal("resurrected")
		}
		b := request("GET", "/api/policy-review", reviewer, nil, 200)
		if !strings.Contains(string(b), "inactive_requires_new_review") {
			t.Fatal(string(b))
		}
	})
	t.Run("normal exception and emergency withdrawal by review", func(t *testing.T) {
		e.Reason = "new review"
		p = submit(&e, false)
		decide(p, author, 200)
		if !s.rt.Load().reviewExceptions.active("a", time.Now()) {
			t.Fatal("inactive")
		}
		old := s.rt.Load().reviewExceptions
		p = submit(nil, true)
		decide(p, admin, 200)
		if old.active("a", time.Now()) || s.rt.Load().reviewExceptions.active("a", time.Now()) {
			t.Fatal("grant remains")
		}
	})
	t.Run("failed apply does not activate", func(t *testing.T) {
		s.reviewApplyErr = errors.New("injected failure")
		p = submit(&e, true)
		decide(p, admin, 503)
		if s.rt.Load().reviewExceptions.active("a", time.Now()) {
			t.Fatal("uncertain grant activated")
		}
	})
	t.Run("outcome failure leaves new runtime inactive", func(t *testing.T) {
		// Independent fresh fixture journal, not recovery of the prior failed attempt.
		s.configPath = filepath.Join(t.TempDir(), "config.json")
		a.review = policyReview{}
		s.reviewApplyErr = nil
		p = submit(&e, true)
		s.reviewApplyHook = func(g *exceptionActivation) {
			if g.active("a", time.Now()) {
				t.Fatal("early activation")
			}
			if err := os.WriteFile(filepath.Join(s.configPath+".policy-review", p.Version+".outcome.json"), []byte("collision"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		decide(p, admin, 503)
		s.reviewApplyHook = nil
		if s.rt.Load().reviewExceptions.active("a", time.Now()) {
			t.Fatal("activated without terminal receipt")
		}
		request("GET", "/api/policy-review", reviewer, nil, 200)
	})

}

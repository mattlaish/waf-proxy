//go:build e053component

package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestE053HistoryLifecycle(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := e052Config()
	cfg.EngineMode = "DetectionOnly"
	s := &server{configPath: filepath.Join(t.TempDir(), "config.json")}
	s.rt.Store(&runtimeState{cfg: cfg})
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: log, scopeRequired: true, scopePolicy: &adminScopePolicy{GlobalOIDC: []string{e052User("a"), e052User("d")}}, oidc: &adminOIDC{host: "admin.invalid"}}
	if err := a.audit.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), log); err != nil {
		t.Fatal(err)
	}
	defer a.audit.persistLock.Close()
	author, _ := a.sessions.createOIDC(e052User("a"), roleOperator, time.Now().Add(time.Minute))
	reviewer, _ := a.sessions.createOIDC(e052User("d"), roleReviewer, time.Now().Add(time.Minute))
	h := a.handler()
	request := func(method, path, token string, body any, want int) []byte {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "https://admin.invalid"+path, strings.NewReader(string(b)))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, want, w.Body)
		}
		return w.Body.Bytes()
	}
	history := func(id string) map[string]any {
		t.Helper()
		path := "/api/policy-review/history"
		if id != "" {
			path += "?version=" + id
		}
		var result map[string]any
		if err := json.Unmarshal(request("GET", path, reviewer, nil, 200), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	state := func(id, want string) {
		t.Helper()
		r := history(id)
		if r["snapshot"].(map[string]any)["state"] != want {
			t.Fatalf("history state want %s got %#v", want, r["snapshot"])
		}
	}
	submit := func(replace *policyReview) policyReview {
		t.Helper()
		base, _ := json.Marshal(s.rt.Load().cfg)
		projection := policyProjection(s.rt.Load().cfg)
		if projection.EngineMode == "On" {
			projection.EngineMode = "DetectionOnly"
		} else {
			projection.EngineMode = "On"
		}
		in := map[string]any{"base_sha256": reviewHash(base), "policy": projection}
		if replace != nil {
			in["replace_version"] = replace.Version
			in["replace_target_sha256"] = replace.Target
		}
		var p policyReview
		if err := json.Unmarshal(request("POST", "/api/policy-review", author, in, 200), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	decide := func(p policyReview, actor, action string, want int) {
		t.Helper()
		request("POST", "/api/policy-review/decision", actor, map[string]string{"version": p.Version, "target_sha256": p.Target, "action": action}, want)
	}
	t.Run("authorization", func(t *testing.T) {
		request("GET", "/api/policy-review/history", a.token, nil, 403)
		request("GET", "/api/policy-review/history?version=../etc", reviewer, nil, 400)
	})
	t.Run("legacy receipt", func(t *testing.T) {
		j, err := openReviewJournal(s.configPath)
		if err != nil {
			t.Fatal(err)
		}
		p := newPolicyReview(strings.Repeat("f", 32), e052User("a"), []byte("old"), []byte("new"), []byte("old snapshot"), []byte("new snapshot"), time.Now())
		digest, err := j.begin(p, e052User("d"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err = j.finish(p.Version, digest, "applied"); err != nil {
			t.Fatal(err)
		}
		j.close()
		r := history("")
		v := r["versions"].([]any)[0].(map[string]any)
		if v["has_snapshot"] != false || v["state"] != "applied" {
			t.Fatal(v)
		}
		request("GET", "/api/policy-review/history?version="+p.Version, reviewer, nil, 404)
	})
	t.Run("replacement and rejection", func(t *testing.T) {
		p := submit(nil)
		state(p.Version, "pending")
		next := submit(&p)
		if p.Version == next.Version {
			t.Fatal("same version")
		}
		state(p.Version, "replaced")
		decide(p, reviewer, "approve", 409)
		decide(next, author, "reject", 409)
		decide(next, reviewer, "reject", 200)
		state(next.Version, "rejected")
		decide(next, reviewer, "approve", 409)
	})
	t.Run("withdrawal", func(t *testing.T) {
		p := submit(nil)
		decide(p, reviewer, "withdraw", 403)
		decide(p, author, "withdraw", 200)
		state(p.Version, "withdrawn")
	})
	t.Run("restart invalidates pending", func(t *testing.T) {
		p := submit(nil)
		a.review = policyReview{}
		state(p.Version, "inactive")
		decide(p, reviewer, "approve", 409)
		if s.reviewApplyCalls != 0 {
			t.Fatal("unexpected dispatch")
		}
	})
	t.Run("applied snapshot survives reset", func(t *testing.T) {
		p := submit(nil)
		decide(p, reviewer, "approve", 200)
		state(p.Version, "applied")
		a.review = policyReview{}
		r := history(p.Version)["snapshot"].(map[string]any)
		proposal := r["proposal"].(map[string]any)
		if r["state"] != "applied" || r["actor"] != e052User("d") || proposal["base_sha256"] != p.Base || proposal["target_sha256"] != p.Target || proposal["before"].(map[string]any)["engine_mode"] != "DetectionOnly" || proposal["after"].(map[string]any)["engine_mode"] != "On" {
			t.Fatal(r)
		}
		if s.reviewApplyCalls != 1 {
			t.Fatal("wrong dispatch count")
		}
	})
	t.Run("missing snapshot denies dispatch", func(t *testing.T) {
		p := submit(nil)
		if err := os.Remove(filepath.Join(s.configPath+".policy-review", p.Version+".proposal.json")); err != nil {
			t.Fatal(err)
		}
		decide(p, reviewer, "approve", 503)
		if s.reviewApplyCalls != 1 {
			t.Fatal("dispatched without snapshot")
		}
		a.review = policyReview{}
	})
	t.Run("author revocation", func(t *testing.T) {
		p := submit(nil)
		request("POST", "/api/admin/oidc/revoke", a.token, map[string]string{"user": e052User("a")}, 200)
		state(p.Version, "author_revoked")
		decide(p, reviewer, "approve", 409)
		author, _ = a.sessions.createOIDC(e052User("a"), roleOperator, time.Now().Add(time.Minute))
	})
	t.Run("linked snapshot tampering fences journal", func(t *testing.T) {
		p := submit(nil)
		decide(p, reviewer, "approve", 200)
		path := filepath.Join(s.configPath+".policy-review", p.Version+".proposal.json")
		var stored policyReview
		if _, err := reviewJournalReadBounded(path, &stored, reviewHistoryMaxRecord); err != nil {
			t.Fatal(err)
		}
		stored.Author = e052User("d")
		b, _ := json.Marshal(stored)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		r := history(p.Version)
		if r["journal_healthy"] != false || r["snapshot"].(map[string]any)["state"] != "journal_unverified" {
			t.Fatal(r)
		}
		if j, err := openReviewJournal(s.configPath); err == nil {
			j.close()
			t.Fatal("tampered history admitted")
		}
	})
}

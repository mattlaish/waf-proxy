package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Owner decision 2026-12-23: the console's everyday operational actions work
// again for the role that owns them, a viewer is still refused, and applying
// a suggested rule exclusion directly stays fenced (it goes through review).
func TestCoreOperationalActionsAdmitted(t *testing.T) {
	a, _ := r33LocalGovernanceFixture(t)
	// The stores production main always creates for these handlers.
	a.srv.learn, a.srv.maps, a.srv.signals, a.srv.ai = newLearnStore(), newSiteMaps(5000), newSignalStore(), testAIEngine()
	h := withTestTLS(a.handler())
	login := func(user string) string {
		body, _ := json.Marshal(map[string]string{"username": user, "password": "StrongPass#2026"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(body)))
		var r struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &r)
		if r.Token == "" {
			t.Fatalf("login %s: %d %s", user, rec.Code, rec.Body)
		}
		return r.Token
	}
	call := func(tok, method, path, body string) (int, string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		h.ServeHTTP(rec, req)
		return rec.Code, strings.TrimSpace(rec.Body.String())
	}
	const fenced = "direct mutation unavailable"
	// The same IP blocked on two sites: unblocking one must leave the other.
	for _, site := range []string{"site-a", "site-b"} {
		a.srv.ai.addBlock(blockEntry{IP: "203.0.113.9", Site: site, Expires: time.Now().Add(time.Hour)})
	}
	cases := []struct {
		user, method, path, body string
		want                     int
	}{
		{"bob", "POST", "/api/learn/clear?site=site-a", "{}", 200},                        // reviewer
		{"bob", "POST", "/api/sitemap/clear?site=site-a", "{}", 200},                      // reviewer
		{"alice", "POST", "/api/ai/unblock", `{"ip":"203.0.113.9","site":"site-a"}`, 200}, // operator
		{"alice", "POST", "/api/ai/test", "{}", 400},                                      // reaches handler: AI disabled
		{"alice", "POST", "/api/crawl", `{"site":"nope"}`, 404},                           // reaches handler: unknown site
	}
	for _, c := range cases {
		code, body := call(login(c.user), c.method, c.path, c.body)
		if code != c.want || strings.Contains(body, fenced) {
			t.Errorf("%s %s as %s: %d %q, want %d from the handler", c.method, c.path, c.user, code, body, c.want)
		}
	}
	if _, ok := a.srv.ai.isBlocked("site-a", "203.0.113.9"); ok {
		t.Error("site-a block not lifted")
	}
	if _, ok := a.srv.ai.isBlocked("site-b", "203.0.113.9"); !ok {
		t.Error("unblocking site-a lifted the block on site-b")
	}
	// No site, a bad IP, or no such block: refused, and nothing else changes.
	for body, want := range map[string]int{`{"ip":"203.0.113.9"}`: 400, `{"ip":"203.0.113.9","site":""}`: 400, `{"ip":"not-an-ip","site":"site-b"}`: 400, `{"ip":"203.0.113.9","site":"site-a"}`: 404} {
		if code, _ := call(login("alice"), "POST", "/api/ai/unblock", body); code != want {
			t.Errorf("unblock %s: %d, want %d", body, code, want)
		}
	}
	if _, ok := a.srv.ai.isBlocked("site-b", "203.0.113.9"); !ok {
		t.Error("a refused unblock lifted the block on site-b")
	}
	unblockAudited := false
	for _, e := range a.audit.list(1000) {
		unblockAudited = unblockAudited || e.Action == "ai.unblock" && e.Detail == "site=site-a ip=203.0.113.9 removed=1"
	}
	if !unblockAudited {
		t.Error("unblock audit lacks site, IP and count")
	}
	// Viewer refused by role on every one of them.
	viewer := testLiveSession(a, "vera", roleViewer)
	for _, c := range cases {
		if code, _ := call(viewer, c.method, c.path, c.body); code != 403 {
			t.Errorf("viewer %s %s: %d, want 403", c.method, c.path, code)
		}
	}
	// A suggested exclusion still cannot bypass Policy Review.
	if code, body := call(login("carol"), "POST", "/api/notifications/apply", `{"id":1}`); code != 403 || !strings.Contains(body, fenced) {
		t.Errorf("direct notification apply as admin: %d %q, want fenced 403", code, body)
	}
	// Each admitted action left an audit entry.
	for _, action := range []string{"learner.clear", "sitemap.clear", "ai.unblock"} {
		found := false
		for _, e := range a.audit.list(1000) {
			found = found || e.Action == action
		}
		if !found {
			t.Errorf("no audit entry %s", action)
		}
	}
}

package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFleetInventoryNamedScopeAndMetadata(t *testing.T) {
	user := oidcUserPrefix + strings.Repeat("a", 64)
	s := &server{}
	s.rt.Store(&runtimeState{cfg: Config{EngineMode: "DetectionOnly"}})
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), scopeRequired: true, scopePolicy: &adminScopePolicy{GlobalOIDC: []string{user}}, oidc: &adminOIDC{host: "admin.invalid"}}
	token, err := a.sessions.createOIDC(user, roleReviewer, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	call := func(tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://admin.invalid/api/fleet/inventory", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		a.handler().ServeHTTP(w, r)
		return w
	}
	if w := call(a.token); w.Code != 403 {
		t.Fatalf("break-glass: %d", w.Code)
	}
	w := call(token)
	if w.Code != 200 {
		t.Fatalf("named: %d", w.Code)
	}
	var m map[string]any
	if json.Unmarshal(w.Body.Bytes(), &m) != nil || m["health"] != "UNKNOWN" || m["health_qualified"] != false || m["central_dependency"] != false || m["audit_state"] != "unavailable" {
		t.Fatal("metadata")
	}
	if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), user) || strings.Contains(w.Body.String(), token) {
		t.Fatal("privacy")
	}
	for _, k := range []string{"active", "config", "policy", "author", "before", "after"} {
		if _, ok := m[k]; ok {
			t.Fatal("unexpected projection", k)
		}
	}
}

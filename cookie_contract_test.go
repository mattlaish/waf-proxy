package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"reflect"
	"strings"
	"testing"
	"time"
)

func e131Config() Config {
	return Config{Sites: []SiteConfig{{Name: "app", Hostnames: []string{"app.example.test"}, CookieContract: &cookieContractConfig{Mode: "DETECT", TargetOrigin: "https://app.example.test", Cookies: []cookieRuleContract{
		{Name: "app_session", Path: "/", Ownership: "SERVER", Purpose: "SESSION", ValuePolicy: "OPAQUE", Secure: true, HTTPOnly: true, SameSite: "LAX", Lifetime: "SESSION"},
		{Name: "pref", Path: "/", Ownership: "CLIENT", Purpose: "PREFERENCE", ValuePolicy: "APPLICATION_MUTABLE", Secure: true, SameSite: "LAX", Lifetime: "BOUNDED_PERSISTENT", MaxLifetimeSeconds: 3600},
		{Name: "integration", Domain: "app.example.test", Path: "/integration", Ownership: "THIRD_PARTY", Purpose: "INTEGRATION", ValuePolicy: "APPLICATION_MUTABLE", Secure: true, SameSite: "NONE", Lifetime: "SESSION"},
	}}}}}
}
func TestE131ContractValidation(t *testing.T) {
	if err := validateCookieContracts(Config{}); err != nil {
		t.Fatal(err)
	}
	if err := validateCookieContracts(e131Config()); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Sites[0].CookieContract.Mode = "ENFORCE" },
		func(c *Config) { c.Sites[0].CookieContract.Cookies[0].Domain = "example.test" },
		func(c *Config) { c.Sites[0].CookieContract.Cookies[0].Path = "/a/../b" },
		func(c *Config) { c.Sites[0].CookieContract.Cookies[1].Name = "APP_SESSION" },
		func(c *Config) { c.Sites[0].CookieContract.Cookies[0].Name = oidcStateCookie },
		func(c *Config) { c.Sites[0].CookieContract.Cookies[0].Name = signalCookie },
		func(c *Config) { c.Sites[0].CookieContract.Cookies[1].HTTPOnly = true },
		func(c *Config) { c.Sites[0].CookieContract.Cookies[2].Secure = false },
		func(c *Config) {
			c.Sites[0].CookieContract.Cookies[0].Name = "__Host-app"
			c.Sites[0].CookieContract.Cookies[0].Domain = "app.example.test"
		},
		func(c *Config) { c.HA.Enabled = true },
		func(c *Config) {
			c.Sites = append(c.Sites, SiteConfig{Name: "other", Hostnames: []string{"app.example.test"}})
		},
	} {
		c := e131Config()
		change(&c)
		if validateCookieContracts(c) == nil {
			t.Fatal("invalid cookie contract accepted")
		}
	}
}
func TestE131PolicyProjection(t *testing.T) {
	c := e131Config()
	p := policyProjection(c)
	if !reflect.DeepEqual(p.Sites[0].CookieContract, c.Sites[0].CookieContract) {
		t.Fatal("contract lost")
	}
	c.Sites[0].CookieContract = nil
	b, _ := json.Marshal(policyProjection(c))
	if bytes.Contains(b, []byte("cookie_contract")) {
		t.Fatal("legacy projection changed")
	}
}
func e131Counts(o *cookieObserver, i int) map[string]uint64 {
	return o.report()["cookies"].([]map[string]any)[i]["counts"].(map[string]uint64)
}
func e131Response(o *cookieObserver, headers ...string) *http.Response {
	r := httptest.NewRequest("GET", "https://app.example.test/", nil)
	r = r.WithContext(context.WithValue(r.Context(), cookieObservationKey{}, o))
	h := http.Header{}
	for _, v := range headers {
		h.Add("Set-Cookie", v)
	}
	return &http.Response{Request: r, Header: h}
}
func TestE131RequestDuplicateAndScope(t *testing.T) {
	o := newCookieObserver("app", e131Config().Sites[0].CookieContract)
	r := httptest.NewRequest("GET", "https://app.example.test/", nil)
	r.Header.Add("Cookie", "app_session=secret-one; pref=secret-two")
	r.Header.Add("Cookie", "app_session=secret-three; APP_SESSION=secret-four")
	original := r.Header.Clone()
	if !o.observeRequest(r) || !reflect.DeepEqual(original, r.Header) {
		t.Fatal("request changed")
	}
	if e131Counts(o, 0)["REQUEST_DUPLICATE"] != 1 || e131Counts(o, 0)["REQUEST_CASE_VARIANT"] != 1 || e131Counts(o, 1)["REQUEST_PRESENT"] != 1 || e131Counts(o, 2)["REQUEST_ABSENT"] != 1 {
		t.Fatal("cookie observations incorrect")
	}
	r.Header.Set("Cookie", "pref="+strings.Repeat("a", cookieRequestLimit))
	o.observeRequest(r)
	r.TLS = nil
	o.observeRequest(r)
	counts := o.report()["counts"].(map[string]uint64)
	if counts["REQUEST_BUDGET_EXCEEDED"] != 1 || counts["REQUEST_TRANSPORT_UNVERIFIED"] != 1 {
		t.Fatal("missing uncertainty")
	}
	b, _ := json.Marshal(o.report())
	if bytes.Contains(b, []byte("secret-")) {
		t.Fatal("raw cookie retained")
	}
}
func TestE131ResponseMetadataAndDeletion(t *testing.T) {
	o := newCookieObserver("app", e131Config().Sites[0].CookieContract)
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	resp := e131Response(o, "app_session=login-secret; Path=/; Secure; HttpOnly; SameSite=Lax", "pref=client-secret; Path=/; Secure; SameSite=Lax; Max-Age=60", "integration=partner-secret; Domain=app.example.test; Path=/integration; Secure; SameSite=None", "unknown=leave-me; Path=/; Partitioned")
	before := resp.Header.Clone()
	o.observeResponse(resp, now)
	if !reflect.DeepEqual(before, resp.Header) {
		t.Fatal("Set-Cookie changed")
	}
	for i := 0; i < 3; i++ {
		if e131Counts(o, i)["RESPONSE_METADATA_MATCH"] != 1 {
			t.Fatal("metadata not observed")
		}
	}
	resp = e131Response(o, "app_session=; Path=/; Max-Age=0", "pref=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "integration=other; Domain=app.example.test; Path=/wrong; Secure; SameSite=None")
	o.observeResponse(resp, now)
	if e131Counts(o, 0)["RESPONSE_DELETE_INTENT"] != 1 || e131Counts(o, 1)["RESPONSE_DELETE_INTENT"] != 1 || e131Counts(o, 2)["RESPONSE_SCOPE_MISMATCH"] != 1 {
		t.Fatal("deletion/scope confusion")
	}
	b, _ := json.Marshal(o.report())
	if bytes.Contains(b, []byte("secret")) || bytes.Contains(b, []byte("leave-me")) {
		t.Fatal("raw response data retained")
	}
}
func TestE131AmbiguousAndUnsupportedMetadata(t *testing.T) {
	o := newCookieObserver("app", e131Config().Sites[0].CookieContract)
	now := time.Now()
	o.observeResponse(e131Response(o, "app_session=a; Path=/; Path=/x; Secure; HttpOnly; SameSite=Lax", "app_session=b; Path=/; Secure; HttpOnly; SameSite=Lax; Partitioned", "app_session=c; Path=/; SameSite=Strict", "pref=abc; Path=/; Secure; SameSite=Lax; Max-Age=99999999999999999999999", "pref=abc; Path=/; Secure; SameSite=Lax; Max-Age=7200"), now)
	counts := e131Counts(o, 0)
	if counts["RESPONSE_UNASSESSED_ATTRIBUTES"] != 2 || counts["RESPONSE_MULTIPLE_SAME_NAME"] != 1 || counts["RESPONSE_ATTRIBUTE_MISMATCH"] != 1 || counts["RESPONSE_METADATA_MATCH"] != 0 {
		t.Fatal("ambiguous metadata marked matching")
	}
	if e131Counts(o, 1)["RESPONSE_UNASSESSED_ATTRIBUTES"] != 1 || e131Counts(o, 1)["RESPONSE_LIFETIME_MISMATCH"] != 1 {
		t.Fatal("lifetime errors missing")
	}
	resp := e131Response(o, "pref="+strings.Repeat("b", cookieResponseLimit))
	o.observeResponse(resp, now)
	resp.Request = httptest.NewRequest("GET", "https://app.example.test/", nil)
	o.observeResponse(resp, now)
	global := o.report()["counts"].(map[string]uint64)
	if global["RESPONSE_SCOPE_UNVERIFIED"] != 1 || global["RESPONSE_BUDGET_EXCEEDED"] != 1 {
		t.Fatal("missing uncertainty")
	}
}

// Authored real loopback fixture, deliberately NOT_RUN in Implementation First.
func TestE131ProxyLoginLogoutNoRewrite(t *testing.T) {
	values := []string{"app_session=login-secret; Path=/; Secure; HttpOnly; SameSite=Lax", "unknown=untouched; Domain=other.example.test; Path=/x; Partitioned", "app_session=; Path=/; Max-Age=0"}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "app_session=previous; pref=mutable" {
			t.Error("cookie changed before backend")
		}
		for _, v := range values {
			w.Header().Add("Set-Cookie", v)
		}
		w.WriteHeader(202)
		_, _ = io.WriteString(w, "unchanged body")
	}))
	defer backend.Close()
	// Existing proxy contract uses Rewrite; the fixture sets only the upstream URL.
	target, err := http.NewRequest("GET", backend.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(target.URL) }, ModifyResponse: func(resp *http.Response) error { resp.Header.Set("X-Existing", "yes"); return nil }}
	o := newCookieObserver("app", e131Config().Sites[0].CookieContract)
	h := o.bindProxy(p)
	r := httptest.NewRequest("POST", "https://app.example.test/login", strings.NewReader("opaque body"))
	r.Header.Set("Cookie", "app_session=previous; pref=mutable")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 202 || w.Body.String() != "unchanged body" || w.Header().Get("X-Existing") != "yes" || !reflect.DeepEqual(w.Header().Values("Set-Cookie"), values) {
		t.Fatal("proxy semantics changed")
	}
	if e131Counts(o, 0)["RESPONSE_METADATA_MATCH"] != 1 || e131Counts(o, 0)["RESPONSE_DELETE_INTENT"] != 1 {
		t.Fatal("response observer was not reached")
	}
}
func TestE131AdminBoundary(t *testing.T) {
	s := &server{}
	s.rt.Store(&runtimeState{cookieObservers: map[string]*cookieObserver{}})
	id := oidcUserPrefix + strings.Repeat("a", 64)
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), scopeRequired: true, scopePolicy: &adminScopePolicy{GlobalOIDC: []string{id}}, oidc: &adminOIDC{host: "admin.invalid"}}
	reviewer, err := a.sessions.createOIDC(id, roleReviewer, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	mux := a.handler()
	for _, tc := range []struct {
		token string
		code  int
	}{{"", 401}, {a.token, 403}, {reviewer, 200}} {
		r := httptest.NewRequest("GET", "https://admin.invalid/api/security/cookie-contract", nil)
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatalf("status %d", w.Code)
		}
		if tc.code == 200 && (!strings.Contains(w.Body.String(), `"integrity_verified":false`) || !strings.Contains(w.Body.String(), `"application_contract_applies":false`) || w.Header().Get("Cache-Control") != "no-store") {
			t.Fatal("admin separation missing")
		}
	}
}

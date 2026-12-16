package main

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func e121Config() Config {
	p := &csrfContractConfig{Mode: "DETECT", TargetOrigin: "https://app.example.test", Routes: []csrfRouteContract{
		{Method: "POST", Path: "/profile", Flow: "SPA", Session: "APPLICATION_COOKIE", SessionCookie: "session", AllowedOrigins: []string{"https://app.example.test"}, TokenCarrier: "HEADER", TokenHeader: "X-Csrf-Token"},
		{Method: "POST", Path: "/login", Flow: "LOGIN", Session: "PRE_SESSION", AllowedOrigins: []string{"https://app.example.test"}, TokenCarrier: "FORM"},
		{Method: "GET", Path: "/callback", Flow: "SSO_CALLBACK", Session: "APPLICATION_MANAGED", AllowedOrigins: []string{"https://idp.example.test"}, TokenCarrier: "APPLICATION_MANAGED"},
		{Method: "POST", Path: "/api", Flow: "API", Session: "EXPLICIT_BEARER_UNVERIFIED", AllowedOrigins: []string{"https://app.example.test"}, TokenCarrier: "NOT_APPLICABLE_REVIEW_REQUIRED"},
		{Method: "POST", Path: "/integration", Flow: "CROSS_SITE_INTEGRATION", Session: "APPLICATION_MANAGED", AllowedOrigins: []string{"https://partner.example.test"}, TokenCarrier: "APPLICATION_MANAGED"},
	}}
	return Config{Sites: []SiteConfig{{Name: "app", Hostnames: []string{"app.example.test"}, CSRFContract: p}}}
}
func TestE121ContractValidation(t *testing.T) {
	if err := validateCSRFContracts(Config{}); err != nil {
		t.Fatal(err)
	}
	if err := validateCSRFContracts(e121Config()); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Sites[0].CSRFContract.Mode = "ENFORCE" },
		func(c *Config) { c.Sites[0].CSRFContract.TargetOrigin = "https://app.example.test/" },
		func(c *Config) { c.Sites[0].CSRFContract.TargetOrigin = "https://other.example.test" },
		func(c *Config) { c.Sites[0].CSRFContract.Routes[0].Path = "/a/%62" },
		func(c *Config) { c.Sites[0].CSRFContract.Routes[0].TokenHeader = "Authorization" },
		func(c *Config) { c.Sites[0].CSRFContract.Routes[0].AllowedOrigins = []string{"https://*.example.test"} },
		func(c *Config) { p := c.Sites[0].CSRFContract; p.Routes = append(p.Routes, p.Routes[0]) },
		func(c *Config) { c.Sites[0].CSRFContract.Routes[1].Session = "APPLICATION_MANAGED" },
		func(c *Config) { c.HA.Enabled = true },
	} {
		c := e121Config()
		change(&c)
		if validateCSRFContracts(c) == nil {
			t.Fatal("invalid contract accepted")
		}
	}
}
func TestE121PolicyProjectionAndDefaultOmission(t *testing.T) {
	c := e121Config()
	p := policyProjection(c)
	if p.Sites[0].CSRFContract == nil {
		t.Fatal("lost contract")
	}
	c.Sites[0].CSRFContract = nil
	b, _ := json.Marshal(policyProjection(c))
	if strings.Contains(string(b), "csrf_contract") {
		t.Fatal("changed legacy omitted projection")
	}
}
func TestE121OriginAndMetadata(t *testing.T) {
	for _, tc := range []struct{ o, ref, want string }{{"https://app.example.test", "", "ORIGIN_LISTED"}, {"", "https://app.example.test/path?secret=secret", "REFERER_LISTED"}, {"https://other.example.test", "", "ORIGIN_UNLISTED"}, {"null", "", "OPAQUE"}, {"https://app.example.test", "https://other.example.test/", "CONFLICT"}, {"", "", "MISSING"}, {"https://app.example.test https://other.example.test", "", "INVALID"}} {
		r := httptest.NewRequest("POST", "https://app.example.test/profile", nil)
		if tc.o != "" {
			r.Header.Set("Origin", tc.o)
		}
		if tc.ref != "" {
			r.Header.Set("Referer", tc.ref)
		}
		if got := csrfSource(r, []string{"https://app.example.test"}); got != tc.want {
			t.Fatalf("%q != %q", got, tc.want)
		}
	}
	r := httptest.NewRequest("POST", "https://app.example.test/profile", nil)
	r.Header.Add("Origin", "https://app.example.test")
	r.Header.Add("Origin", "https://app.example.test")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if csrfSource(r, nil) != "INVALID" || csrfFetch(r) != "CROSS_SITE" {
		t.Fatal("ambiguous origin or fetch metadata")
	}
}
func e121AppRequest(method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, path, body)
	r.Host = "app.example.test"
	r.TLS = &tls.ConnectionState{}
	return r
}
func TestE121FlowsNoMutationOrProtectionClaim(t *testing.T) {
	c := e121Config()
	o := newCSRFObserver("app", c.Sites[0].CSRFContract)
	calls := 0
	h := o.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		b, _ := io.ReadAll(r.Body)
		if string(b) != "secret-body" || r.Header.Get("X-Csrf-Token") != "secret-token" {
			t.Error("request changed")
		}
		w.WriteHeader(202)
	}))
	for _, rc := range c.Sites[0].CSRFContract.Routes {
		r := e121AppRequest(rc.Method, rc.Path, strings.NewReader("secret-body"))
		r.Header.Set("Origin", rc.AllowedOrigins[0])
		r.Header.Set("Cookie", "session=secret-cookie")
		r.Header.Set("X-Csrf-Token", "secret-token")
		r.Header.Set("Referer", rc.AllowedOrigins[0]+"/secret-ref")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 202 {
			t.Fatal("observation changed decision")
		}
	}
	if calls != 5 {
		t.Fatal(calls)
	}
	report := o.report()
	b, _ := json.Marshal(report)
	if strings.Contains(string(b), "secret-") || report["full_protection_enabled"] != false || report["session_binding_verified"] != false {
		t.Fatal("privacy or protection claim")
	}
	for _, row := range report["routes"].([]map[string]any) {
		if row["counts"].(map[string]uint64)["TOTAL"] != 1 {
			t.Fatal("missing route observation")
		}
	}
}
func TestE121UnknownTransportDuplicateSessionAndToken(t *testing.T) {
	c := e121Config()
	o := newCSRFObserver("app", c.Sites[0].CSRFContract)
	rc := c.Sites[0].CSRFContract.Routes[0]
	r := httptest.NewRequest("POST", "https://app.example.test/profile", nil)
	r.Header.Set("Cookie", "session=a; session=b")
	r.Header.Add("X-Csrf-Token", "a")
	r.Header.Add("X-Csrf-Token", "b")
	if csrfSessionHint(r, rc) != "AMBIGUOUS" || csrfTokenHint(r, rc) != "INVALID" {
		t.Fatal("ambiguous hints")
	}
	o.observe(httptest.NewRequest("POST", "http://app.example.test/profile", nil))
	o.observe(e121AppRequest("POST", "/%70rofile", nil))
	v := o.report()
	if v["transport_unverified"] != uint64(1) || v["unmatched"] != uint64(1) {
		t.Fatal("incorrect exact scope")
	}
}
func TestE121AdminContractSeparated(t *testing.T) {
	s := &server{}
	s.rt.Store(&runtimeState{csrfObservers: map[string]*csrfObserver{}})
	reviewerID := oidcUserPrefix + strings.Repeat("a", 64)
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), scopeRequired: true, scopePolicy: &adminScopePolicy{GlobalOIDC: []string{reviewerID}}, oidc: &adminOIDC{host: "admin.invalid"}}
	reviewer, e := a.sessions.createOIDC(reviewerID, roleReviewer, time.Now().Add(time.Minute))
	if e != nil {
		t.Fatal(e)
	}
	mux := a.handler()
	for _, tc := range []struct {
		token  string
		status int
	}{{"", 401}, {a.token, 403}, {reviewer, 200}} {
		r := httptest.NewRequest("GET", "https://admin.invalid/api/security/csrf-contract", nil)
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("status %d", w.Code)
		}
		if tc.status == 200 && (!strings.Contains(w.Body.String(), `"full_protection_enabled":false`) || !strings.Contains(w.Body.String(), `"application_contract_applies":false`) || w.Header().Get("Cache-Control") != "no-store") {
			t.Fatal("diagnostic boundary")
		}
	}
}

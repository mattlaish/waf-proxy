package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// This fixture uses the production buildRuntime/listener and real loopback HTTP
// upstream. It is not a substitute for a business GraphQL executor or real IdP.
func TestEnterpriseE021ApplicationProxy(t *testing.T) {
	type receipt struct{ method, path, body, auth string }
	received := make(chan receipt, 128)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", 400)
			return
		}
		received <- receipt{r.Method, r.URL.RequestURI(), string(body), r.Header.Get("Authorization")}
		w.WriteHeader(204)
	}))
	defer backend.Close()
	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	pn, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &server{log: log, notify: newNotifier(log), metrics: newMetrics(), access: newAccessRing(256), matches: newMatchRing(32), syslog: newSyslogEngine(log), ai: &aiEngine{}, apiOps: newAPIOperationStore(), schema: newSchemaStore(), contracts: newContractStore(), positiveSchema: newPositiveSchemaStore(), identity: newAPIIdentityStore(), graphql: newGraphQLStore()}
	s.graphql.start()
	defer s.graphql.stopAndDrain()
	cfg := defaultConfig()
	cfg.Sites[0].Listen = "127.0.0.1:18080"
	cfg.Sites[0].Hostnames = []string{"api.example.test"}
	cfg.Sites[0].AIMode = "off"
	cfg.EngineMode = "On"
	cfg.Nodes[0].Host = host
	cfg.Pools[0].Members[0].Port = pn
	cfg.Pools[0].Monitor.Type = "none"
	rules := filepath.Join(t.TempDir(), "pilot.conf")
	if err := os.WriteFile(rules, []byte("SecRuleEngine On\nSecRequestBodyAccess On\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Policies[0].RulesPath = rules
	cfg.Policies[0].ParanoiaLevel = 0
	rt, err := s.buildRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()
	s.rt.Store(rt)
	proxy := httptest.NewServer(newListenerManager(s, log).buildServer(cfg.Sites[0].Listen, false, cfg).Handler)
	defer proxy.Close()
	client := proxy.Client()
	client.Timeout = 5 * time.Second
	send := func(t *testing.T, method, path, ct, body, token string, status int, forward bool) {
		t.Helper()
		req, err := http.NewRequest(method, proxy.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "api.example.test"
		req.Header.Set("Content-Type", ct)
		req.Header.Set("X-Tenant", "tenant-a")
		auth := ""
		if token != "" {
			auth = "Bearer " + token
			req.Header.Set("Authorization", auth)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("status %d want %d for %s %s", resp.StatusCode, status, method, path)
		}
		select {
		case got := <-received:
			if !forward || got != (receipt{method, path, body, auth}) {
				t.Fatalf("unexpected upstream receipt method=%s path=%s body match=%v auth match=%v", got.method, got.path, got.body == body, got.auth == auth)
			}
		default:
			if forward {
				t.Fatal("expected upstream receipt absent")
			}
		}
	}
	oldKey, newKey := newAPI5JWTFixture("old", 11), newAPI5JWTFixture("new", 12)
	var phase atomic.Int32
	s.identity.fetchJWKS = func(_ context.Context, endpoint string) ([]byte, error) {
		if endpoint != api5Issuer().JWKSURL {
			return nil, errors.New("unexpected issuer")
		}
		switch phase.Load() {
		case 0:
			return oldKey.jwks(), nil
		case 1:
			return newKey.jwks(), nil
		default:
			return nil, errors.New("synthetic issuer unavailable")
		}
	}
	// Learn from actual requests that reach the upstream, then compare OpenAPI.
	payment := "/api/payment/12345?region=eu"
	good := `{"amount":12,"currency":"TWD"}`
	bad := `{"amount":"twelve","currency":"GBP","unexpected":true}`
	version, err := s.contracts.importDocument("payments", "checkout", apiSecurityIntegrationContract)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < int(schemaCandidateMinSamples); i++ {
		send(t, "POST", payment, "application/json", bad, oldKey.token(t, api5Claims()), 204, true)
	}
	version, ops, ok := s.contracts.latestVersion(version.ContractID)
	if !ok {
		t.Fatal("missing contract")
	}
	observed := s.apiOps.snapshot()
	bindings := matchContractOperations(version, ops, observed)
	events := driftAgainstLearnedSchema(version.ContractID, version, ops, bindings, s.schema, observed)
	seen := map[string]bool{}
	for _, event := range events {
		seen[event.Type] = true
	}
	for _, kind := range []string{"TYPE_DRIFT", "ENUM_DRIFT", "UNKNOWN_FIELD", "MISSING_REQUIRED_FIELD"} {
		if !seen[kind] {
			t.Fatalf("missing observed drift %s", kind)
		}
	}
	candidate, op := api4ReviewedCandidate("default", "POST", "/api/payment/12345")
	_, _ = api4PromoteForTest(t, s.positiveSchema, candidate, op, positiveSchemaUnknownAllow)
	if _, err := s.positiveSchema.setMode(op.ID, positiveSchemaModeDetect, "tester", "fixture detect", 422); err != nil {
		t.Fatal(err)
	}
	if _, err := s.identity.upsertIssuer(api5Issuer(), "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.identity.upsertPolicy(APIIdentityPolicy{OperationID: op.ID, IssuerID: "corp", Mode: apiIdentityModeDetect, RequireAuth: true, RequiredScopes: []string{"payment.write"}}, "tester", func(id string) bool { return id == op.ID }); err != nil {
		t.Fatal(err)
	}
	token := oldKey.token(t, api5Claims())
	t.Run("detect-invalid-schema-and-token-forward", func(t *testing.T) { send(t, "POST", payment, "application/json", bad, "invalid", 204, true) })
	if _, err := s.positiveSchema.setMode(op.ID, positiveSchemaModeEnforce, "tester", "fixture review", 422); err != nil {
		t.Fatal(err)
	}
	if _, err := s.identity.setPolicyMode(op.ID, apiIdentityModeEnforce, "tester", "fixture review"); err != nil {
		t.Fatal(err)
	}
	t.Run("valid-rest", func(t *testing.T) { send(t, "POST", payment, "application/json", good, token, 204, true) })
	t.Run("schema-type-denied", func(t *testing.T) { send(t, "POST", payment, "application/json", bad, token, 422, false) })
	t.Run("rest-duplicate-denied", func(t *testing.T) {
		send(t, "POST", payment, "application/json", `{"amount":12,"amount":13,"currency":"TWD"}`, token, 422, false)
	})
	t.Run("rest-array-over-budget", func(t *testing.T) {
		send(t, "POST", payment, "application/json", `{"amount":12,"currency":"TWD","extra":[1,2,3,4,5,6,7,8,9]}`, token, 422, false)
	})
	t.Run("missing-token", func(t *testing.T) { send(t, "POST", payment, "application/json", good, "", 401, false) })
	t.Run("invalid-signature", func(t *testing.T) {
		badKey := newAPI5JWTFixture("old", 13)
		send(t, "POST", payment, "application/json", good, badKey.token(t, api5Claims()), 401, false)
	})
	t.Run("wrong-issuer", func(t *testing.T) {
		claims := api5Claims()
		claims["iss"] = "https://wrong.example.test"
		send(t, "POST", payment, "application/json", good, oldKey.token(t, claims), 401, false)
	})
	t.Run("key-rotation", func(t *testing.T) {
		phase.Store(1)
		token = newKey.token(t, api5Claims())
		send(t, "POST", payment, "application/json", good, token, 204, true)
		send(t, "POST", payment, "application/json", good, oldKey.token(t, api5Claims()), 401, false)
	})
	t.Run("issuer-unavailable-after-cache-expiry", func(t *testing.T) {
		phase.Store(2)
		rp, ok := s.identity.runtimePolicy(op.ID)
		if !ok || rp.Issuer == nil {
			t.Fatal("issuer missing")
		}
		keys := rp.Issuer.keys.Load()
		if keys == nil {
			t.Fatal("missing key cache")
		}
		expired := *keys
		expired.ExpiresAt = time.Now().Add(-time.Second)
		rp.Issuer.keys.Store(&expired)
		send(t, "POST", payment, "application/json", good, token, 503, false)
	})
	endpoint := apiOperationID("default", "POST", "/graphql")
	contract, err := s.graphql.upsertSchemaContract("pilot", endpoint, `type Query { viewer: User } type User { id: ID! name: String }`, "tester")
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.graphql.upsertPolicy(GraphQLPolicy{EndpointOperationID: endpoint, SchemaContractID: contract.ID, MaxDepth: 2, MaxComplexity: 3, BlockStatus: 422}, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.graphql.setMode(p.ID, graphqlModeDetect, "tester", "fixture detect"); err != nil {
		t.Fatal(err)
	}
	deep := `{"query":"{ viewer { id { extra } } }"}`
	normal := `{"query":"{ viewer { id } }"}`
	t.Run("graphql-detect", func(t *testing.T) { send(t, "POST", "/graphql", "application/json", deep, "", 204, true) })
	if _, err := s.graphql.setMode(p.ID, graphqlModeEnforce, "tester", "fixture review"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, ct, body string
		status         int
		forward        bool
	}{
		{"valid-graphql", "application/json", normal, 204, true}, {"graphql-raw", "application/graphql", "{ viewer { id } }", 204, true}, {"depth", "application/json", deep, 422, false}, {"complexity", "application/json", `{"query":"{ a:viewer { id } b:viewer { id } }"}`, 422, false}, {"unknown-schema-field", "application/json", `{"query":"{ viewer { secret } }"}`, 422, false}, {"malformed", "application/json", `{"query":`, 422, false}, {"trailing-json", "application/json", normal + `{}`, 422, false}, {"duplicate-query", "application/json", `{"query":"{viewer{id}}","query":"{viewer{name}}"}`, 422, false}, {"unsupported-media", "text/plain", "{viewer{id}}", 422, false},
	} {
		t.Run(tc.name, func(t *testing.T) { send(t, "POST", "/graphql", tc.ct, tc.body, "", tc.status, tc.forward) })
	}
	t.Run("other-endpoint-not-enrolled", func(t *testing.T) { send(t, "POST", "/other", "text/plain", "ordinary content", "", 204, true) })
}

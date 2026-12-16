package main

import (
	"strings"
	"testing"
	"time"
)

func TestCoreReviewedListenerBoundary(t *testing.T) {
	c := defaultConfig()
	c.Sites[0].Listen = "192.0.2.10:8080"
	c.Sites[0].Hostnames = []string{"old.example.invalid"}
	c.EngineMode = "On"
	if !lifecycleListenTemplate(c.Sites[0].Listen, "192.0.2.10:8443") || lifecycleListenTemplate(c.Sites[0].Listen, "0.0.0.0:8443") || lifecycleListenTemplate(c.Sites[0].Listen, "192.0.2.11:8443") {
		t.Fatal("listener template boundary")
	}
	p := policyProjection(c)
	entry := p.SiteInventory.Sites[0]
	entry.Name = "__new_site__"
	entry.Listen = "192.0.2.10:8443"
	entry.Hostnames = []string{"new.example.invalid"}
	p.SiteInventory.Sites = append(p.SiteInventory.Sites, entry)
	if err := materializeSiteGeneration(c, &p); err != nil {
		t.Fatal(err)
	}
	n, err := reviewCandidate(c, p)
	if err != nil || !exactSiteLifecycleDelta(c, n) {
		t.Fatal(err)
	}
	s := &server{adminListen: "192.0.2.20:9090", adminTLS: true}
	if err = s.reviewedListenerBoundary(c, n); err != nil {
		t.Fatal(err)
	}
	s.adminListen = "192.0.2.10:9090"
	if s.reviewedListenerBoundary(c, n) == nil {
		t.Fatal("management separation bypass")
	}
}
func TestCoreProtectedSiteRetirement(t *testing.T) {
	c := defaultConfig()
	c.EngineMode = "On"
	c.Sites[0].Hostnames = []string{"old.example.invalid"}
	c.Sites[0].PagePolicies = []PagePolicy{{Path: "/admin", Match: "exact", Action: "deny", DenyStatus: 403}}
	other := c.Sites[0]
	other.Name = "other"
	other.Hostnames = []string{"other.example.invalid"}
	c.Sites = append(c.Sites, other)
	p := policyProjection(c)
	p.SiteInventory.Sites = p.SiteInventory.Sites[1:]
	n, e := reviewCandidate(c, p)
	if e != nil || len(n.RetiredSiteNames) != 1 || n.RetiredSiteNames[0] != c.Sites[0].Name {
		t.Fatal(e)
	}
	c.Sites[1].Hostnames = []string{"*"}
	p = policyProjection(c)
	p.SiteInventory.Sites = p.SiteInventory.Sites[1:]
	target, _ := cloneConfig(c)
	if _, e = applyReviewedSiteInventory(c, &target, p); e == nil {
		t.Fatal("fallback retirement allowed")
	}
}
func TestCoreGraphQLPendingExactDigest(t *testing.T) {
	s := newGraphQLStore()
	now := time.Now().UTC()
	base := s.coreSnapshotLocked()
	endpoint := strings.Repeat("a", 32)
	q := coreGraphQLRequest{Name: "fixture", Endpoint: endpoint, SDL: "type Query { hello: String }"}
	v, e := coreGraphQLCandidate(base, q, "schema", e052User("b"), now)
	if e != nil {
		t.Fatal(e)
	}
	p := coreGraphQLPending{Kind: "schema", Phase: "prepared", Actor: e052User("b"), IntentID: strings.Repeat("c", 32), BaseSHA: coreGraphQLStateDigest(base), ResultSHA: coreGraphQLStateDigest(v), InputSHA: strings.Repeat("d", 64), Endpoint: endpoint, Binding: strings.Repeat("e", 64)}
	base.Pending = &p
	if validateCoreGraphQLPending(base) != nil {
		t.Fatal("prepared marker")
	}
	p.Phase = "published"
	v.Pending = &p
	if validateCoreGraphQLPending(v) != nil {
		t.Fatal("published marker")
	}
	v.Contracts[0].Name = "changed"
	if validateCoreGraphQLPending(v) == nil {
		t.Fatal("changed state accepted")
	}
}
func TestCoreGraphQLAuthoringCannotShadowEnforcement(t *testing.T) {
	s := newGraphQLStore()
	endpoint := strings.Repeat("a", 32)
	p, e := s.upsertPolicy(GraphQLPolicy{EndpointOperationID: endpoint}, e052User("b"))
	if e != nil {
		t.Fatal(e)
	}
	s.policies[p.ID].Mode = graphqlModeEnforce
	q := coreGraphQLRequest{Policy: &GraphQLPolicy{EndpointOperationID: endpoint, OperationName: "other"}}
	if _, e = coreGraphQLCandidate(s.coreSnapshotLocked(), q, "policy", e052User("b"), time.Now().UTC()); e == nil {
		t.Fatal("new LEARN can shadow ENFORCE")
	}
}
func TestCoreScopedOperationExportIsolation(t *testing.T) {
	s := newAPIOperationStore()
	for _, name := range []string{"a", "b"} {
		id := apiOperationID(name, "GET", "/resource")
		s.ops[id] = &apiOperation{ID: id, Site: name, Method: "GET", Path: "/resource", Samples: 1, RawPathExamples: []string{"/private"}}
	}
	rows, e := s.scopedOperationRows("a")
	if e != nil || len(rows) != 1 || rows[0].ID != apiOperationID("a", "GET", "/resource") {
		t.Fatal(e)
	}
}

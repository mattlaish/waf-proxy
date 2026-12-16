package main

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCoreReviewedTLSRotationIsolation(t *testing.T) {
	c := defaultConfig()
	c.SiteLifecycleVersion = 1
	s := &c.Sites[0]
	s.Name = "site-" + strings.Repeat("a", 32)
	s.Hostnames = []string{"example.invalid.test"}
	s.TLSLeafSHA256 = strings.Repeat("b", 64)
	s.TLSCert, s.TLSKey = rotationMaterial(s.TLSLeafSHA256)
	p := policyProjection(c)
	p.SiteInventory.Sites[0].TLSLeafSHA256 = strings.Repeat("c", 64)
	next, err := cloneConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := applyReviewedTLSRotation(c, &next, p)
	if err != nil || !changed || !exactSiteLifecycleDelta(c, next) {
		t.Fatal("isolated rotation refused", err)
	}
	_, oldGrant, ok := siteScopeBinding(c, s.Name)
	_, newGrant, ok2 := siteScopeBinding(next, s.Name)
	if !ok || !ok2 || oldGrant == newGrant {
		t.Fatal("old scoped binding survived credential change")
	}
	p.EngineMode = "Off"
	next, _ = cloneConfig(c)
	if _, err = applyReviewedTLSRotation(c, &next, p); err == nil {
		t.Fatal("combined policy change admitted")
	}
}
func TestCoreNewSiteRestrictedProtection(t *testing.T) {
	c := defaultConfig()
	c.EngineMode = "On"
	c.Sites[0].Hostnames = []string{"old.example.invalid"}
	p := policyProjection(c)
	entry := p.SiteInventory.Sites[0]
	entry.Name = "__new_site__"
	entry.Hostnames = []string{"new.example.invalid"}
	p.SiteInventory.Sites = append(p.SiteInventory.Sites, entry)
	p.Sites = append(p.Sites, reviewSitePolicy{Name: "__new_site__", Policy: c.Sites[0].Policy, EngineMode: c.Sites[0].EngineMode, PagePolicies: []PagePolicy{{Path: "/restricted", Match: "exact", Action: "deny", DenyStatus: 403, Source: "manual"}}})
	if err := materializeSiteGeneration(c, &p); err != nil {
		t.Fatal(err)
	}
	next, _ := cloneConfig(c)
	changed, err := applyReviewedSiteInventory(c, &next, p)
	if err != nil || !changed || len(next.Sites[1].PagePolicies) != 1 {
		t.Fatal("restricted site refused", err)
	}
	p.Sites[1].PagePolicies[0].Mode = "Off"
	next, _ = cloneConfig(c)
	if _, err = applyReviewedSiteInventory(c, &next, p); err == nil {
		t.Fatal("weakening policy admitted")
	}
}
func TestCoreGraphQLReviewedMaintenance(t *testing.T) {
	s := newGraphQLStore()
	op := strings.Repeat("a", 32)
	actor := e052User("b")
	p, err := s.upsertPolicy(GraphQLPolicy{EndpointOperationID: op}, actor)
	if err != nil {
		t.Fatal(err)
	}
	q := coreGraphQLRequest{Action: "detect", TargetID: p.ID, Endpoint: op}
	next, err := coreGraphQLCandidate(s.coreSnapshotLocked(), q, "policy_detect", actor, time.Now().UTC())
	if err != nil || next.Policies[0].Mode != graphqlModeDetect || s.policies[p.ID].Mode != graphqlModeLearn {
		t.Fatal("detached detection transition refused", err)
	}
	s.policies[p.ID].Mode = graphqlModeEnforce
	if _, err = coreGraphQLCandidate(s.coreSnapshotLocked(), q, "policy_detect", actor, time.Now().UTC()); err == nil {
		t.Fatal("ENFORCE downgrade admitted")
	}
}
func TestCorePositivePendingExactSnapshot(t *testing.T) {
	s := newPositiveSchemaStore()
	v := s.coreSnapshotLocked()
	p := corePositivePending{Phase: "prepared", Actor: e052User("b"), IntentID: strings.Repeat("a", 32), BaseSHA: corePositiveStateDigest(v), InputSHA: strings.Repeat("b", 64), ResultSHA: strings.Repeat("c", 64), OperationID: strings.Repeat("d", 32), CandidateID: strings.Repeat("e", 32), CandidateSHA: strings.Repeat("f", 64), Binding: strings.Repeat("1", 64)}
	v.Pending = &p
	if validateCorePositiveState(v) != nil {
		t.Fatal("prepared base refused")
	}
	v.Violations = append(v.Violations, PositiveSchemaViolation{ID: "changed"})
	if validateCorePositiveState(v) == nil {
		t.Fatal("altered prepared state admitted")
	}
}
func TestCoreIdentityExistingIssuerDetectOnly(t *testing.T) {
	s := newAPIIdentityStore()
	actor := e052User("b")
	op := strings.Repeat("a", 32)
	// Synthetic configuration only. No external JWKS call is part of authoring.
	issuer, err := s.upsertIssuer(JWTIssuerConfig{ID: "fixture", Name: "fixture", Issuer: "https://issuer.example.invalid", JWKSURL: "https://issuer.example.invalid/keys", Audiences: []string{"fixture"}, Enabled: true}, actor)
	if err != nil {
		t.Fatal(err)
	}
	base := s.coreSnapshotLocked()
	q := coreIdentityRequest{Policy: APIIdentityPolicy{IssuerID: issuer.ID, RequireAuth: true}}
	v, err := coreIdentityCandidate(base, q, op, actor)
	if err != nil || v.Policies[op].Mode != apiIdentityModeDetect || !reflect.DeepEqual(base.Issuers, v.Issuers) || len(s.policies) != 0 {
		t.Fatal("detached DETECT authoring refused", err)
	}
	prior := v.Policies[op]
	prior.Mode = apiIdentityModeEnforce
	v.Policies[op] = prior
	if _, err = coreIdentityCandidate(v, q, op, actor); err == nil {
		t.Fatal("ENFORCE edit admitted")
	}
}

func TestCorePositiveNewProfileDoesNotReplaceDeployment(t *testing.T) {
	s := newPositiveSchemaStore()
	candidate, op := api4ReviewedCandidate("checkout", "POST", "/api/payment/123")
	q := corePositiveRequest{UnknownFields: "allow", BlockStatus: 422}
	first, profile, err := corePositiveCandidate(s.coreSnapshotLocked(), candidate, op, q, e052User("b"))
	if err != nil || first.Deployments[op.ID].Mode != positiveSchemaModeLearn || len(s.profiles) != 0 {
		t.Fatal("first profile", err)
	}
	d := first.Deployments[op.ID]
	d.Mode = positiveSchemaModeEnforce
	first.Deployments[op.ID] = d
	second, p, err := corePositiveCandidate(first, candidate, op, q, e052User("b"))
	if err != nil || p.ID == profile.ID || !reflect.DeepEqual(second.Deployments[op.ID], d) {
		t.Fatal("existing enforcement changed", err)
	}
	candidate.Review.Source = "openai"
	if _, _, err = corePositiveCandidate(first, candidate, op, q, e052User("b")); err == nil {
		t.Fatal("AI-only approval accepted")
	}
}
func TestCoreScopedProtectionMetadataIsolation(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	s := &server{identity: newAPIIdentityStore(), positiveSchema: newPositiveSchemaStore(), graphql: newGraphQLStore()}
	s.identity.policies[a] = APIIdentityPolicy{OperationID: a, Mode: apiIdentityModeDetect}
	s.identity.policies[b] = APIIdentityPolicy{OperationID: b, Mode: apiIdentityModeEnforce}
	s.positiveSchema.deployments[a] = PositiveSchemaDeployment{OperationID: a, Mode: positiveSchemaModeLearn, ProfileVersionID: "own"}
	s.positiveSchema.deployments[b] = PositiveSchemaDeployment{OperationID: b, Mode: positiveSchemaModeEnforce, ProfileVersionID: "other"}
	rows := []scopedAPIOperationRow{{ID: a}}
	s.scopedProtectionMetadata(rows)
	if rows[0].IdentityMode != apiIdentityModeDetect || rows[0].PositiveProfileID != "own" {
		t.Fatal("selected operation not projected")
	}
	s.identity.corePending = &coreIdentityPending{}
	rows = []scopedAPIOperationRow{{ID: a}}
	s.scopedProtectionMetadata(rows)
	if rows[0].IdentityMode != "" {
		t.Fatal("pending authority exposed as settled")
	}
}

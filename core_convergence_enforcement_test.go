package main

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCoreReviewedPositiveEnforcement(t *testing.T) {
	base, op := coreLifecycleFixture()
	actor := e052User("c")
	now := time.Now().UTC()
	q := corePositiveLifecycleRequest{Mode: positiveSchemaModeEnforce, BlockStatus: 422, Reason: "explicit reviewed promotion"}
	if _, _, err := corePositiveLifecycleCandidate(base, q, "mode", op, "", actor, now); err == nil {
		t.Fatal("LEARN skipped DETECT")
	}
	d := base.Deployments[op]
	d.Mode = positiveSchemaModeDetect
	base.Deployments[op] = d
	next, _, err := corePositiveLifecycleCandidate(base, q, "mode", op, "", actor, now)
	if err != nil || next.Deployments[op].Mode != positiveSchemaModeEnforce || base.Deployments[op].Mode != positiveSchemaModeDetect {
		t.Fatal("reviewed promotion", err)
	}
	restored, _, err := corePositiveLifecycleCandidate(next, corePositiveLifecycleRequest{Reason: "explicit rollback"}, "rollback", op, "", actor, now)
	if err != nil || restored.Deployments[op].Mode != positiveSchemaModeDetect || restored.Deployments[op].ProfileVersionID != d.ProfileVersionID {
		t.Fatal("exact rollback", err)
	}
	q.Mode = positiveSchemaModeLearn
	if _, _, err = corePositiveLifecycleCandidate(next, q, "mode", op, "", actor, now); err == nil {
		t.Fatal("ENFORCE skipped DETECT")
	}
}
func TestCorePositiveEnforcementExceptionFence(t *testing.T) {
	base, op := coreLifecycleFixture()
	actor := e052User("c")
	now := time.Now().UTC()
	d := base.Deployments[op]
	d.Mode = positiveSchemaModeDetect
	base.Deployments[op] = d
	withException, _, err := corePositiveLifecycleCandidate(base, corePositiveLifecycleRequest{ProfileVersionID: d.ProfileVersionID, Reason: "reviewed exception", ViolationType: "ENUM_MISMATCH", Field: "body|currency", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}, "exception", op, "", actor, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = corePositiveLifecycleCandidate(withException, corePositiveLifecycleRequest{Mode: positiveSchemaModeEnforce, BlockStatus: d.BlockStatus, Reason: "review"}, "mode", op, "", actor, now); err == nil {
		t.Fatal("enabled exception admitted at promotion")
	}
}
func TestCoreGraphQLEnforcementIsolation(t *testing.T) {
	g := newGraphQLStore()
	actor := e052User("b")
	op := strings.Repeat("a", 32)
	now := time.Now().UTC()
	p, err := g.upsertPolicy(GraphQLPolicy{EndpointOperationID: op}, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.setMode(p.ID, graphqlModeDetect, actor, "detect"); err != nil {
		t.Fatal(err)
	}
	q := coreGraphQLRequest{Action: "enforce", Endpoint: op, TargetID: p.ID, Reason: "reviewed promotion"}
	base := g.coreSnapshotLocked()
	next, err := coreGraphQLCandidate(base, q, "policy_enforce", actor, now)
	if err != nil || next.Policies[0].Mode != graphqlModeEnforce || base.Policies[0].Mode != graphqlModeDetect {
		t.Fatal("promotion", err)
	}
	q.Action = "return_detect"
	q.Reason = "explicit return to detection"
	restored, err := coreGraphQLCandidate(next, q, "policy_return_detect", actor, now)
	if err != nil || restored.Policies[0].Mode != graphqlModeDetect {
		t.Fatal("return", err)
	}
	if _, err = g.upsertPolicy(GraphQLPolicy{EndpointOperationID: op, OperationName: "Other"}, actor); err != nil {
		t.Fatal(err)
	}
	q.Action = "enforce"
	if _, err = coreGraphQLCandidate(g.coreSnapshotLocked(), q, "policy_enforce", actor, now); err == nil {
		t.Fatal("ambiguous endpoint admitted")
	}
}
func TestCoreGraphQLExplicitDetectEdit(t *testing.T) {
	g := newGraphQLStore()
	actor := e052User("b")
	op := strings.Repeat("a", 32)
	p, err := g.upsertPolicy(GraphQLPolicy{EndpointOperationID: op}, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.setMode(p.ID, graphqlModeDetect, actor, "detect"); err != nil {
		t.Fatal(err)
	}
	base := g.coreSnapshotLocked()
	policy := GraphQLPolicy{EndpointOperationID: op, MaxDepth: 4, Reason: "reviewed limit update"}
	if _, err = coreGraphQLCandidate(base, coreGraphQLRequest{Policy: &policy}, "policy", actor, time.Now().UTC()); err == nil {
		t.Fatal("implicit DETECT edit")
	}
	next, err := coreGraphQLCandidate(base, coreGraphQLRequest{Action: "edit_detect", Endpoint: op, TargetID: p.ID, Policy: &policy}, "policy_edit_detect", actor, time.Now().UTC())
	if err != nil || next.Policies[0].Mode != graphqlModeLearn || next.Policies[0].MaxDepth != 4 {
		t.Fatal("reviewed edit", err)
	}
}
func TestCoreIdentityReviewedModeAndCache(t *testing.T) {
	s := newAPIIdentityStore()
	actor := e052User("b")
	op := strings.Repeat("a", 32)
	now := time.Now().UTC()
	issuer, err := s.upsertIssuer(JWTIssuerConfig{ID: "fixture", Name: "fixture", Issuer: "https://issuer.example.invalid", JWKSURL: "https://issuer.example.invalid/keys", Audiences: []string{"fixture"}, Enabled: true}, actor)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.upsertPolicy(APIIdentityPolicy{OperationID: op, IssuerID: issuer.ID, RequireAuth: true}, actor, func(id string) bool { return id == op })
	if err != nil {
		t.Fatal(err)
	}
	base := s.coreSnapshotLocked()
	q := coreIdentityRequest{Action: "enforce", Reason: "reviewed promotion"}
	if coreIdentityFreshKeys(s, base.Policies[op], now) {
		t.Fatal("empty cache accepted")
	}
	next, err := coreIdentityCandidate(base, q, op, actor)
	if err != nil || next.Policies[op].Mode != apiIdentityModeEnforce || !reflect.DeepEqual(base.Issuers, next.Issuers) {
		t.Fatal("detached mode", err)
	}
	q.Action = "detect"
	restored, err := coreIdentityCandidate(next, q, op, actor)
	if err != nil || restored.Policies[op].Mode != apiIdentityModeDetect {
		t.Fatal("reviewed return", err)
	}
	rt := s.runtimes[issuer.ID]
	rt.keys.Store(&jwksKeySet{FetchedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)})
	if coreIdentityFreshKeys(s, base.Policies[op], now) {
		t.Fatal("empty key set accepted")
	}
}

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCoreCompletionEnforcedFieldException(t *testing.T) {
	base, op := coreLifecycleFixture()
	d := base.Deployments[op]
	d.Mode = positiveSchemaModeEnforce
	base.Deployments[op] = d
	now := time.Now().UTC()
	q := corePositiveLifecycleRequest{ProfileVersionID: d.ProfileVersionID, Reason: "reviewed temporary field exception", ViolationType: "ENUM_MISMATCH", Field: "body|currency", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	next, _, err := corePositiveLifecycleCandidate(base, q, "exception", op, "", e052User("c"), now)
	if err != nil || len(next.Exceptions) != 1 || next.Deployments[op].Mode != positiveSchemaModeEnforce || len(base.Exceptions) != 0 {
		t.Fatal("exact exception", err)
	}
	q.ViolationType = "MALFORMED_BODY"
	if _, _, err = corePositiveLifecycleCandidate(base, q, "exception", op, "", e052User("c"), now); err == nil {
		t.Fatal("transport exception allowed")
	}
}
func TestCoreCompletionExactHistoricalEnforcementRollback(t *testing.T) {
	base, op := coreLifecycleFixture()
	d := base.Deployments[op]
	d.Mode = positiveSchemaModeDetect
	old := positiveSchemaProfileID(op, 2)
	d.History = []PositiveSchemaDeploymentRevision{{ProfileVersionID: old, Mode: positiveSchemaModeEnforce, BlockStatus: d.BlockStatus}}
	base.Deployments[op] = d
	next, _, err := corePositiveLifecycleCandidate(base, corePositiveLifecycleRequest{Reason: "reviewed historical rollback"}, "rollback", op, "", e052User("c"), time.Now().UTC())
	if err != nil || next.Deployments[op].Mode != positiveSchemaModeEnforce || next.Deployments[op].ProfileVersionID != old {
		t.Fatal("exact prior version", err)
	}
}
func TestCoreCompletionNamedGraphQLFallback(t *testing.T) {
	s := newGraphQLStore()
	op := strings.Repeat("a", 32)
	actor := e052User("b")
	fallback, e := s.upsertPolicy(GraphQLPolicy{EndpointOperationID: op}, actor)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.setMode(fallback.ID, graphqlModeDetect, actor, "reviewed"); e != nil {
		t.Fatal(e)
	}
	if _, e = s.setMode(fallback.ID, graphqlModeEnforce, actor, "reviewed"); e != nil {
		t.Fatal(e)
	}
	named, e := s.upsertPolicy(GraphQLPolicy{EndpointOperationID: op, OperationName: "Example"}, actor)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.setMode(named.ID, graphqlModeDetect, actor, "reviewed"); e != nil {
		t.Fatal(e)
	}
	next, e := coreGraphQLCandidate(s.coreSnapshotLocked(), coreGraphQLRequest{Action: "enforce", Endpoint: op, TargetID: named.ID, Reason: "reviewed named mode"}, "policy_enforce", actor, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	for _, p := range next.Policies {
		if (p.ID == fallback.ID || p.ID == named.ID) && p.Mode != graphqlModeEnforce {
			t.Fatal("policy changed unexpectedly")
		}
	}
	if _, e = coreGraphQLCandidate(next, coreGraphQLRequest{Action: "return_detect", Endpoint: op, TargetID: fallback.ID, Reason: "reviewed"}, "policy_return_detect", actor, time.Now().UTC()); e == nil {
		t.Fatal("shared fallback change accepted")
	}
}
func TestCoreCompletionIssuerStageIsolation(t *testing.T) {
	s := newAPIIdentityStore()
	base := s.coreSnapshotLocked()
	actor := e052User("b")
	q := coreIssuerStageRequest{Reason: "stage disabled fixture", Issuer: JWTIssuerConfig{ID: "fixture", Name: "fixture", Issuer: "https://issuer.example.invalid", JWKSURL: "https://issuer.example.invalid/keys", Audiences: []string{"fixture"}}}
	next, e := coreIssuerStageCandidate(base, q, actor)
	if e != nil || next.Issuers["fixture"].Enabled || len(base.Issuers) != 0 {
		t.Fatal("disabled stage", e)
	}
	q.Issuer.Enabled = true
	if _, e = coreIssuerStageCandidate(next, q, actor); e == nil {
		t.Fatal("new trust activation accepted")
	}
}
func TestCoreCompletionReservedMarkerExactBase(t *testing.T) {
	base, op := coreLifecycleFixture()
	h := corePositiveStateDigest(base)
	profile := base.Profiles[base.Deployments[op].ProfileVersionID]
	base.Pending = &corePositivePending{Kind: "mode", Phase: "reserved", Actor: e052User("c"), IntentID: strings.Repeat("b", 32), BaseSHA: h, ResultSHA: strings.Repeat("c", 64), InputSHA: strings.Repeat("d", 64), OperationID: op, CandidateID: profile.CandidateID, CandidateSHA: investigationHash(profile), Binding: strings.Repeat("e", 64)}
	if e := validateCorePositiveState(base); e != nil {
		t.Fatal("reserved exact base", e)
	}
	base.Pending.BaseSHA = strings.Repeat("f", 64)
	if e := validateCorePositiveState(base); e == nil {
		t.Fatal("altered base admitted")
	}
}
func TestCoreCompletionOutboxBusyRefusal(t *testing.T) {
	o := &notificationOutbox{}
	o.mu.Lock()
	defer o.mu.Unlock()
	if e := o.tryAppend(outboxRecord{}); e == nil {
		t.Fatal("busy admitted")
	}
}
func TestCoreCompletionLegacyGraphRefusal(t *testing.T) {
	s := newAPIIdentityStore()
	base := s.coreSnapshotLocked()
	base.Version = 1
	op := strings.Repeat("a", 32)
	base.Policies[op] = APIIdentityPolicy{OperationID: op, IssuerID: "missing", Mode: apiIdentityModeDetect}
	raw, e := json.Marshal(base)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	if e = os.WriteFile(filepath.Join(dir, "api-identity.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = verifyPackageAPIStateDir(dir); e == nil {
		t.Fatal("dangling captured issuer accepted")
	}
}

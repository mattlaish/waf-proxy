package main

import (
	"reflect"
	"testing"
)

// Deferred candidate-only cases. No JWKS fetch or real trust qualification.
func TestCoreIssuerLocalRetirementExactFields(t *testing.T) {
	actor := e052User("b")
	base := newAPIIdentityStore().coreSnapshotLocked()
	old, err := normalizeIssuerConfig(JWTIssuerConfig{ID: "fixture", Name: "Fixture", Issuer: "https://issuer.example.invalid", JWKSURL: "https://issuer.example.invalid/keys", Audiences: []string{"fixture"}, AllowedAlgs: []string{"RS256"}, ClockSkewSec: 27, CacheTTLSec: 1200, SubjectClaim: "profile.subject", ClientClaim: "profile.client", Enabled: true}, actor, nil)
	if err != nil {
		t.Fatal(err)
	}
	base.Issuers[old.ID] = old
	q := coreIssuerStageRequest{Retire: true, Reason: "retire unused local fixture", Issuer: JWTIssuerConfig{ID: old.ID}}
	next, err := coreIssuerStageCandidate(base, q, actor)
	if err != nil {
		t.Fatal(err)
	}
	got := next.Issuers[old.ID]
	expected := old
	expected.Enabled = false
	expected.UpdatedAt = got.UpdatedAt
	expected.UpdatedBy = actor
	if !reflect.DeepEqual(got, expected) || !reflect.DeepEqual(base.Issuers[old.ID], old) {
		t.Fatal("retirement changed trust fields or source")
	}
	if _, err = coreIssuerStageCandidate(next, q, actor); err == nil {
		t.Fatal("already retired issuer accepted")
	}
	bad := q
	bad.Issuer.JWKSURL = "https://other.example.invalid/keys"
	if _, err = coreIssuerStageCandidate(base, bad, actor); err == nil {
		t.Fatal("retirement accepted caller trust fields")
	}
	bad = q
	bad.Issuer.ID = "missing"
	if _, err = coreIssuerStageCandidate(base, bad, actor); err == nil {
		t.Fatal("missing issuer accepted")
	}
	op := "0123456789abcdef0123456789abcdef"
	base.Policies[op] = APIIdentityPolicy{OperationID: op, IssuerID: old.ID, Mode: apiIdentityModeDetect}
	if _, err = coreIssuerStageCandidate(base, q, actor); err == nil {
		t.Fatal("referenced issuer retirement accepted")
	}
	base.Policies[op] = APIIdentityPolicy{OperationID: op, IssuerID: old.ID, Mode: apiIdentityModeEnforce}
	if _, err = coreIssuerStageCandidate(base, q, actor); err == nil {
		t.Fatal("enforced issuer retirement accepted")
	}
}

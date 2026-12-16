package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func coreLifecycleFixture() (positiveSchemaStateFile, string) {
	s := newPositiveSchemaStore()
	op := strings.Repeat("a", 32)
	for i := 1; i <= 2; i++ {
		id := positiveSchemaProfileID(op, i)
		s.profiles[id] = PositiveSchemaProfileVersion{ID: id, OperationID: op, CandidateID: strings.Repeat("b", 32), CandidateVersion: i, Version: i, Fields: []PositiveSchemaField{{Location: "body", Path: "currency"}}, UnknownFields: "allow"}
		s.versionsByOperation[op] = append(s.versionsByOperation[op], id)
	}
	s.deployments[op] = PositiveSchemaDeployment{OperationID: op, ProfileVersionID: positiveSchemaProfileID(op, 1), Mode: positiveSchemaModeLearn, BlockStatus: 422}
	return s.coreSnapshotLocked(), op
}
func TestCorePositiveReviewedLifecycle(t *testing.T) {
	base, op := coreLifecycleFixture()
	actor := e052User("c")
	now := time.Now().UTC()
	q := corePositiveLifecycleRequest{ProfileVersionID: positiveSchemaProfileID(op, 2), Reason: "reviewed activation"}
	next, _, err := corePositiveLifecycleCandidate(base, q, "activate", op, "", actor, now)
	if err != nil || next.Deployments[op].ProfileVersionID != q.ProfileVersionID || base.Deployments[op].ProfileVersionID == q.ProfileVersionID {
		t.Fatal("activation isolation", err)
	}
	restored, _, err := corePositiveLifecycleCandidate(next, corePositiveLifecycleRequest{Reason: "reviewed rollback"}, "rollback", op, "", actor, now)
	if err != nil || restored.Deployments[op].ProfileVersionID != base.Deployments[op].ProfileVersionID {
		t.Fatal("rollback", err)
	}
	d := base.Deployments[op]
	d.Mode = positiveSchemaModeEnforce
	base.Deployments[op] = d
	if _, _, err = corePositiveLifecycleCandidate(base, q, "activate", op, "", actor, now); err == nil {
		t.Fatal("active ENFORCE mutated")
	}
}
func TestCorePositiveBoundedException(t *testing.T) {
	base, op := coreLifecycleFixture()
	actor := e052User("c")
	now := time.Now().UTC()
	q := corePositiveLifecycleRequest{ProfileVersionID: positiveSchemaProfileID(op, 1), Reason: "reviewed exception", ViolationType: "ENUM_MISMATCH", Field: "body|currency", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	next, _, err := corePositiveLifecycleCandidate(base, q, "exception", op, "", actor, now)
	if err != nil || len(next.Exceptions) != 1 || len(base.Exceptions) != 0 {
		t.Fatal("exception isolation", err)
	}
	q.Field = ""
	if _, _, err = corePositiveLifecycleCandidate(base, q, "exception", op, "", actor, now); err == nil {
		t.Fatal("global exception admitted")
	}
}
func TestCorePositiveLifecycleMarkerCompatibility(t *testing.T) {
	base, op := coreLifecycleFixture()
	p := corePositivePending{Kind: "activate", Phase: "prepared", Actor: e052User("b"), IntentID: strings.Repeat("a", 32), BaseSHA: corePositiveStateDigest(base), ResultSHA: strings.Repeat("c", 64), InputSHA: strings.Repeat("d", 64), OperationID: op, CandidateID: strings.Repeat("b", 32), CandidateSHA: strings.Repeat("e", 64), Binding: strings.Repeat("f", 64)}
	base.Pending = &p
	raw, err := json.Marshal(base)
	if err != nil || packageDecodeAPIState("api-positive-schema.json", raw) != nil {
		t.Fatal("typed marker refused", err)
	}
	p.Kind = "unknown"
	if validateCorePositiveState(base) == nil {
		t.Fatal("unknown marker kind admitted")
	}
}
func TestCoreReferencedProfileExactStrengthening(t *testing.T) {
	c := defaultConfig()
	old := Profile{Name: "custom-safe", Label: "Custom", Mode: "On", ParanoiaLevel: 1, RelaxFamilies: []string{"sqli"}}
	c.Profiles = []Profile{old}
	c.Sites[0].PagePolicies = []PagePolicy{old.toPagePolicy("/app")}
	target, _ := cloneConfig(c)
	next := old
	next.ParanoiaLevel = 2
	next.RelaxFamilies = nil
	p := policyProjection(c)
	*p.ProfileInventory = []Profile{next}
	p.Sites[0].PagePolicies = []PagePolicy{next.toPagePolicy("/app")}
	changed, err := applyReviewedProfiles(c, &target, p)
	if err != nil || !changed || !reflect.DeepEqual(target.Sites[0].PagePolicies, p.Sites[0].PagePolicies) {
		t.Fatal("exact bound update", err)
	}
	target, _ = cloneConfig(c)
	p.Sites[0].PagePolicies = c.Sites[0].PagePolicies
	if _, err = applyReviewedProfiles(c, &target, p); err == nil {
		t.Fatal("implicit bound update admitted")
	}
}
func TestCoreIdentityAndGraphQLDetectMaintenance(t *testing.T) {
	actor := e052User("b")
	op := strings.Repeat("a", 32)
	s := newAPIIdentityStore()
	s.issuers["fixture"] = JWTIssuerConfig{ID: "fixture", Enabled: true}
	s.policies[op] = APIIdentityPolicy{OperationID: op, IssuerID: "fixture", Mode: apiIdentityModeDetect}
	base := s.coreSnapshotLocked()
	next, err := coreIdentityCandidate(base, coreIdentityRequest{Action: "delete"}, op, actor)
	if err != nil || len(next.Policies) != 0 || len(base.Policies) != 1 || !reflect.DeepEqual(base.Issuers, next.Issuers) {
		t.Fatal("identity detect removal", err)
	}
	p := base.Policies[op]
	p.Mode = apiIdentityModeEnforce
	base.Policies[op] = p
	if _, err = coreIdentityCandidate(base, coreIdentityRequest{Action: "delete"}, op, actor); err == nil {
		t.Fatal("enforced identity removal admitted")
	}
	g := newGraphQLStore()
	gp, err := g.upsertPolicy(GraphQLPolicy{EndpointOperationID: op}, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.setMode(gp.ID, graphqlModeDetect, actor, "reviewed detect"); err != nil {
		t.Fatal(err)
	}
	gv, err := coreGraphQLCandidate(g.coreSnapshotLocked(), coreGraphQLRequest{Action: "delete", Endpoint: op, TargetID: gp.ID}, "policy_delete", actor, time.Now().UTC())
	if err != nil || len(gv.Policies) != 0 || len(g.policies) != 1 {
		t.Fatal("GraphQL detect removal", err)
	}
}

// Deferred source definition: no runtime or qualification claim.
func TestCoreReviewedEquivalentProfileRetirement(t *testing.T) {
	c := defaultConfig()
	prior := Profile{Name: "custom-prior", Label: "Prior", Mode: "On", ParanoiaLevel: 2}
	next := prior
	next.Name, next.Label = "custom-retained", "Retained"
	c.Profiles = []Profile{prior, next}
	c.Sites[0].PagePolicies = []PagePolicy{prior.toPagePolicy("/app"), prior.toPagePolicy("/other")}
	candidate := func() reviewPolicySet {
		p := policyProjection(c)
		*p.ProfileInventory = []Profile{next}
		p.Sites[0].PagePolicies = []PagePolicy{next.toPagePolicy("/app"), next.toPagePolicy("/other")}
		return p
	}
	p := candidate()
	target, err := cloneConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := applyReviewedProfiles(c, &target, p)
	if err != nil || !changed || len(target.Profiles) != 1 || !reflect.DeepEqual(target.Sites[0].PagePolicies, p.Sites[0].PagePolicies) || len(c.Profiles) != 2 || c.Sites[0].PagePolicies[0].Source != "profile:custom-prior" {
		t.Fatal("equivalent retirement isolation", err)
	}
	for _, scenario := range []string{"missing-reference", "changed-tuning", "changed-path", "ha", "drifted-row"} {
		base, err := cloneConfig(c)
		if err != nil {
			t.Fatal(err)
		}
		p = candidate()
		switch scenario {
		case "missing-reference":
			p.Sites[0].PagePolicies[1] = prior.toPagePolicy("/other")
		case "changed-tuning":
			p.Sites[0].PagePolicies[0].ParanoiaLevel = 1
		case "changed-path":
			p.Sites[0].PagePolicies[1] = next.toPagePolicy("/different")
		case "ha":
			base.HA.Enabled = true
		case "drifted-row":
			base.Sites[0].PagePolicies[0].Note = "manual edit"
		}
		target, err = cloneConfig(base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = applyReviewedProfiles(base, &target, p); err == nil {
			t.Fatal("unexpected admission", scenario)
		}
	}
}

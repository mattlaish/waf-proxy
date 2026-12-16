package main

import (
	"strings"
	"testing"
	"time"
)

// Deferred: exercise the exact detached candidate authority, not a live endpoint.
func TestCoreGraphQLNamedAdvisoryLifecycle(t *testing.T) {
	g := newGraphQLStore()
	actor := e052User("b")
	op := strings.Repeat("a", 32)
	now := time.Now().UTC()
	fallback, err := g.upsertPolicy(GraphQLPolicy{EndpointOperationID: op, MaxDepth: 3}, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.setMode(fallback.ID, graphqlModeDetect, actor, "reviewed"); err != nil {
		t.Fatal(err)
	}
	fallback, err = g.setMode(fallback.ID, graphqlModeEnforce, actor, "reviewed")
	if err != nil {
		t.Fatal(err)
	}
	named, err := g.upsertPolicy(GraphQLPolicy{EndpointOperationID: op, OperationName: "Existing", MaxDepth: 4}, actor)
	if err != nil {
		t.Fatal(err)
	}
	base := g.coreSnapshotLocked()
	q := coreGraphQLRequest{Action: "detect", Endpoint: op, TargetID: named.ID}
	next, err := coreGraphQLCandidate(base, q, "policy_detect", actor, now)
	if err != nil || !coreGraphQLNamedAdvisoryIsolation(base, next, op, named.ID, graphqlModeDetect) {
		t.Fatal("isolated named detect", err)
	}
	if coreGraphQLStateDigest(base) != coreGraphQLStateDigest(g.coreSnapshotLocked()) {
		t.Fatal("live state changed")
	}

	edit := GraphQLPolicy{EndpointOperationID: op, OperationName: "Existing", MaxDepth: 5, Reason: "reviewed named limit"}
	editReq := coreGraphQLRequest{Action: "edit_detect", Endpoint: op, TargetID: named.ID, Policy: &edit}
	edited, err := coreGraphQLCandidate(next, editReq, "policy_edit_detect", actor, now)
	if err != nil || !coreGraphQLNamedAdvisoryIsolation(next, edited, op, named.ID, graphqlModeLearn) {
		t.Fatal("isolated named edit", err)
	}
	for _, p := range edited.Policies {
		if p.ID == named.ID && p.MaxDepth != 5 {
			t.Fatal("edit not applied")
		}
	}
	if _, err = coreGraphQLCandidate(next, coreGraphQLRequest{Action: "detect", Endpoint: op, TargetID: fallback.ID}, "policy_detect", actor, now); err == nil {
		t.Fatal("fallback changed")
	}
	edit.OperationName = "NewShadow"
	if _, err = coreGraphQLCandidate(next, editReq, "policy_edit_detect", actor, now); err == nil {
		t.Fatal("new shadow admitted")
	}
	if _, err = coreGraphQLCandidate(next, coreGraphQLRequest{Policy: &GraphQLPolicy{EndpointOperationID: op, OperationName: "NewShadow"}}, "policy", actor, now); err == nil {
		t.Fatal("new policy admitted")
	}
	if _, err = coreGraphQLCandidate(next, coreGraphQLRequest{Action: "delete", Endpoint: op, TargetID: named.ID}, "policy_delete", actor, now); err == nil {
		t.Fatal("deletion guard changed")
	}
	changed := edited
	changed.Policies = append([]GraphQLPolicy(nil), edited.Policies...)
	for i := range changed.Policies {
		if changed.Policies[i].ID == fallback.ID {
			changed.Policies[i].MaxDepth++
		}
	}
	if coreGraphQLNamedAdvisoryIsolation(next, changed, op, named.ID, graphqlModeLearn) {
		t.Fatal("modified fallback accepted")
	}
}

// Deferred: repeated review of an existing named LEARN policy must not
// change the enforced fallback or create a policy identity.
func TestCoreGraphQLExistingNamedLearnEdit(t *testing.T) {
	g := newGraphQLStore()
	actor := e052User("b")
	op := strings.Repeat("a", 32)
	now := time.Now().UTC()
	fallback, err := g.upsertPolicy(GraphQLPolicy{EndpointOperationID: op, MaxDepth: 3}, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = g.setMode(fallback.ID, graphqlModeDetect, actor, "reviewed"); err != nil {
		t.Fatal(err)
	}
	if _, err = g.setMode(fallback.ID, graphqlModeEnforce, actor, "reviewed"); err != nil {
		t.Fatal(err)
	}
	named, err := g.upsertPolicy(GraphQLPolicy{EndpointOperationID: op, OperationName: "Existing", MaxDepth: 4}, actor)
	if err != nil {
		t.Fatal(err)
	}
	base := g.coreSnapshotLocked()
	edit := GraphQLPolicy{EndpointOperationID: op, OperationName: "Existing", MaxDepth: 3, Reason: "reviewed named limit"}
	q := coreGraphQLRequest{Action: "edit_learn", Endpoint: op, TargetID: named.ID, Policy: &edit}
	next, err := coreGraphQLCandidate(base, q, "policy_edit_learn", actor, now)
	if err != nil || !coreGraphQLNamedAdvisoryIsolation(base, next, op, named.ID, graphqlModeLearn) {
		t.Fatal("isolated named learn edit", err)
	}
	found := false
	for _, p := range next.Policies {
		if p.ID == named.ID {
			found = p.MaxDepth == 3 && p.Mode == graphqlModeLearn
		}
	}
	if !found || coreGraphQLStateDigest(base) != coreGraphQLStateDigest(g.coreSnapshotLocked()) {
		t.Fatal("candidate not isolated")
	}
	edit.OperationName = "NewShadow"
	if _, err = coreGraphQLCandidate(base, q, "policy_edit_learn", actor, now); err == nil {
		t.Fatal("new identity admitted")
	}
	edit.OperationName = "Existing"
	if _, err = g.setMode(named.ID, graphqlModeDetect, actor, "reviewed"); err != nil {
		t.Fatal(err)
	}
	if _, err = coreGraphQLCandidate(g.coreSnapshotLocked(), q, "policy_edit_learn", actor, now); err == nil {
		t.Fatal("wrong predecessor mode admitted")
	}
}

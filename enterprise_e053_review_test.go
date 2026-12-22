package main

import (
	"testing"
	"time"
)

func TestE053ReviewVersionIdentityExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	p := newPolicyReview("v1", "author", []byte("base"), []byte("target"), nil, nil, now)
	cases := []struct {
		name, version, target, actor, action string
		at                                   time.Time
		allow                                bool
	}{
		{"independent", "v1", p.Target, "reviewer", "approve", now, true}, {"self", "v1", p.Target, "author", "approve", now, false}, {"self-reject", "v1", p.Target, "author", "reject", now, false}, {"wrong-version", "v0", p.Target, "reviewer", "approve", now, false}, {"wrong-digest", "v1", p.Base, "reviewer", "approve", now, false}, {"expiry-boundary", "v1", p.Target, "reviewer", "approve", p.Expires, false}, {"before-expiry", "v1", p.Target, "reviewer", "approve", p.Expires.Add(-time.Nanosecond), true}, {"withdraw-author", "v1", p.Target, "author", "withdraw", now, true}, {"withdraw-other", "v1", p.Target, "reviewer", "withdraw", now, false}, {"reject-reviewer", "v1", p.Target, "reviewer", "reject", now, true}, {"replace-author", "v1", p.Target, "author", "replace", now, true}, {"replace-other", "v1", p.Target, "reviewer", "replace", now, false}, {"unknown-action", "v1", p.Target, "reviewer", "force", now, false}}
	cases = append(cases,
		struct {
			name, version, target, actor, action string
			at                                   time.Time
			allow                                bool
		}{"self-apply", "v1", p.Target, "author", "apply", now, true},
		struct {
			name, version, target, actor, action string
			at                                   time.Time
			allow                                bool
		}{"other-apply", "v1", p.Target, "reviewer", "apply", now, false},
		struct {
			name, version, target, actor, action string
			at                                   time.Time
			allow                                bool
		}{"expired-self-apply", "v1", p.Target, "author", "apply", p.Expires, false})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if (p.check(c.version, c.target, c.actor, c.action, c.at) == nil) != c.allow {
				t.Fatal("unexpected decision")
			}
		})
	}
	for _, state := range []string{"consumed", "rejected", "withdrawn", "applied", "author_revoked", "apply_failed_or_uncertain", "applied_audit_uncertain"} {
		t.Run(state, func(t *testing.T) {
			q := p
			q.State = state
			if q.check(p.Version, p.Target, "reviewer", "approve", now) == nil {
				t.Fatal("terminal replay")
			}
		})
	}
	q := newPolicyReview("v2", "author", []byte("base"), []byte("target"), nil, nil, now)
	if q.check(p.Version, p.Target, "reviewer", "approve", now) == nil {
		t.Fatal("ABA replacement admitted")
	}
}
func TestE053ReviewCopiesAndBinds(t *testing.T) {
	b := []byte(`{"a":1}`)
	p := newPolicyReview("v", "a", b, b, b, b, time.Now())
	b[5] = '2'
	if string(p.Before) != `{"a":1}` || string(p.After) != `{"a":1}` || p.Base != reviewHash([]byte(`{"a":1}`)) {
		t.Fatal("mutable snapshot")
	}
}
func TestE053MutationDefaultDeny(t *testing.T) {
	for _, p := range []string{"PUT /api/config", "DELETE /api/config", "POST /api/reload", "POST /api/learn/apply", "POST /api/notifications/apply", "POST /api/pagepolicy/upsert", "PUT /api/ha/peer-config", "POST /api/update/rollback", "POST /api/new-unreviewed", ""} {
		if policyReviewMutationAllowed("POST", p) || policyReviewMutationAllowed("PUT", p) || policyReviewMutationAllowed("DELETE", p) {
			t.Fatalf("allowed %s", p)
		}
	}
	// Later reviewed lanes deliberately admit these routes through the fence;
	// each handler re-checks named identity, exact binding and review state:
	// scoped virtual patch (bound site/page digest), HA resume (typed peer
	// lane), account prepare (two-step review), GraphQL policy authoring.
	for _, p := range []string{"POST /api/scoped/virtual-patch", "POST /api/ha/sync", "POST /api/users/update", "POST /api/security/graphql/policies"} {
		if !policyReviewMutationAllowed("POST", p) || policyReviewMutationAllowed("PUT", p) {
			t.Fatalf("reviewed lane %s not admitted exactly", p)
		}
	}
	for _, p := range []string{"POST /api/policy-review", "POST /api/policy-review/decision", "POST /api/logout", "POST /api/admin/oidc/revoke", "POST /api/notifications/read", "POST /api/notifications/handle", "POST /api/notifications/dismiss"} {
		if !policyReviewMutationAllowed("POST", p) || policyReviewMutationAllowed("PUT", p) {
			t.Fatalf("incorrect %s", p)
		}
	}
}

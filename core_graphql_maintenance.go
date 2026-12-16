package main

import (
	"errors"
	"reflect"
)

// The new shared-endpoint lane is limited to an existing named advisory
// policy underneath an unchanged enforced fallback. No new policy is admitted.
func coreGraphQLNamedAdvisoryUnderEnforcement(base graphqlStateFile, endpoint, targetID, mode string) bool {
	var target, fallback GraphQLPolicy
	for _, p := range base.Policies {
		if p.EndpointOperationID != endpoint {
			continue
		}
		if p.ID == targetID {
			target = p
		}
		if fallback.ID == "" || graphqlFallbackPolicyBetter(p, fallback) {
			fallback = p
		}
	}
	return target.ID != "" && target.OperationName != "" && target.Mode == mode && fallback.ID != target.ID && fallback.Mode == graphqlModeEnforce
}

func coreGraphQLNamedAdvisoryIsolation(base, next graphqlStateFile, endpoint, targetID, nextMode string) bool {
	if len(base.Policies) != len(next.Policies) || !reflect.DeepEqual(base.Contracts, next.Contracts) {
		return false
	}
	prior := make(map[string]GraphQLPolicy, len(base.Policies))
	var oldFallback, newFallback GraphQLPolicy
	for _, p := range base.Policies {
		prior[p.ID] = p
		if p.EndpointOperationID == endpoint && (oldFallback.ID == "" || graphqlFallbackPolicyBetter(p, oldFallback)) {
			oldFallback = p
		}
	}
	found := false
	for _, p := range next.Policies {
		old, ok := prior[p.ID]
		if !ok {
			return false
		}
		if p.ID == targetID {
			if p.EndpointOperationID != endpoint || p.OperationName == "" || p.OperationName != old.OperationName || p.Mode != nextMode {
				return false
			}
			found = true
		} else if !reflect.DeepEqual(old, p) {
			return false
		}
		if p.EndpointOperationID == endpoint && (newFallback.ID == "" || graphqlFallbackPolicyBetter(p, newFallback)) {
			newFallback = p
		}
	}
	return found && oldFallback.Mode == graphqlModeEnforce && oldFallback.ID != targetID && reflect.DeepEqual(oldFallback, newFallback)
}

// A named advisory policy can be retired under a real, unchanged ENFORCE
// catch-all. This removes an advisory override; it cannot remove or replace
// the enforced policy or affect any sibling identity or schema.
func coreGraphQLNamedAdvisoryRetirement(base, next graphqlStateFile, endpoint, targetID string) bool {
	if len(next.Policies)+1 != len(base.Policies) || !reflect.DeepEqual(base.Contracts, next.Contracts) {
		return false
	}
	prior := make(map[string]GraphQLPolicy, len(base.Policies))
	var target, catchAll GraphQLPolicy
	for _, p := range base.Policies {
		prior[p.ID] = p
		if p.EndpointOperationID != endpoint {
			continue
		}
		if p.ID == targetID {
			target = p
		}
		if p.OperationName == "" && p.Mode == graphqlModeEnforce {
			catchAll = p
		}
	}
	if target.ID == "" || target.OperationName == "" || (target.Mode != graphqlModeLearn && target.Mode != graphqlModeDetect) || catchAll.ID == "" {
		return false
	}
	delete(prior, targetID)
	for _, p := range next.Policies {
		old, ok := prior[p.ID]
		if !ok || !reflect.DeepEqual(old, p) {
			return false
		}
		delete(prior, p.ID)
	}
	return len(prior) == 0
}

// Maintenance on a detached candidate only. Keep the existing enforcement
// selection intact: reviewed mode changes may act on a named policy only
// without changing other policies or the shared conservative fallback.
func coreGraphQLMaintain(tmp *graphqlStore, base graphqlStateFile, q coreGraphQLRequest, kind, actor string) error {
	bad := errors.New("GraphQL maintenance refused")
	if q.Policy != nil || q.Name != "" || q.SDL != "" || q.TargetID == "" {
		return bad
	}
	if kind == "schema_delete" {
		if q.Action != "delete" {
			return bad
		}
		for _, c := range base.Contracts {
			if c.ID == q.TargetID && c.EndpointOperationID == q.Endpoint {
				_, err := tmp.deleteSchemaContract(c.ID)
				return err
			}
		}
		return bad
	}
	if kind == "policy_enforce" || kind == "policy_return_detect" {
		if !coreEnforcementReason(q.Reason) {
			return bad
		}
		count := 0
		var target, beforeFallback GraphQLPolicy
		for _, p := range base.Policies {
			if p.EndpointOperationID == q.Endpoint {
				count++
				if beforeFallback.ID == "" || graphqlFallbackPolicyBetter(p, beforeFallback) {
					beforeFallback = p
				}
				if p.ID == q.TargetID {
					target = p
				}
			}
		}
		// Single named policies are already supported by the existing selector.
		// In a shared endpoint, never change the conservative fallback winner
		// or its mode through a named-policy-only review.
		if target.ID == "" || (count > 1 && (target.OperationName == "" || beforeFallback.ID == target.ID)) {
			return bad
		}
		mode := graphqlModeEnforce
		if kind == "policy_enforce" {
			if q.Action != "enforce" || target.Mode != graphqlModeDetect {
				return bad
			}
		} else {
			if q.Action != "return_detect" || target.Mode != graphqlModeEnforce {
				return bad
			}
			mode = graphqlModeDetect
		}
		if count > 1 {
			changed := target
			changed.Mode = mode
			if graphqlFallbackPolicyBetter(changed, beforeFallback) {
				return bad
			}
		}
		_, err := tmp.setMode(target.ID, mode, actor, q.Reason)
		return err
	}
	if kind == "policy_detect" && q.Action == "detect" && coreGraphQLNamedAdvisoryUnderEnforcement(base, q.Endpoint, q.TargetID, graphqlModeLearn) {
		if _, err := tmp.setMode(q.TargetID, graphqlModeDetect, actor, "reviewed transition to detection"); err != nil {
			return err
		}
		if !coreGraphQLNamedAdvisoryIsolation(base, tmp.coreSnapshotLocked(), q.Endpoint, q.TargetID, graphqlModeDetect) {
			return bad
		}
		return nil
	}
	// The reviewed retirement lane operates only when the actual unnamed
	// enforced policy remains intact. A conservative fallback derived from a
	// named policy alone does not establish a catch-all runtime policy.
	if kind == "policy_delete" && q.Action == "delete" && coreEnforcementReason(q.Reason) {
		for _, p := range base.Policies {
			if p.ID != q.TargetID || p.EndpointOperationID != q.Endpoint || p.OperationName == "" || (p.Mode != graphqlModeLearn && p.Mode != graphqlModeDetect) {
				continue
			}
			for _, c := range base.Policies {
				if c.EndpointOperationID != q.Endpoint || c.OperationName != "" || c.Mode != graphqlModeEnforce {
					continue
				}
				if _, err := tmp.deletePolicy(p.ID); err != nil {
					return err
				}
				if !coreGraphQLNamedAdvisoryRetirement(base, tmp.coreSnapshotLocked(), q.Endpoint, q.TargetID) {
					return bad
				}
				return nil
			}
		}
	}
	for _, p := range base.Policies {
		if p.EndpointOperationID == q.Endpoint && p.Mode == graphqlModeEnforce {
			return bad
		}
	}
	for _, p := range base.Policies {
		if p.ID != q.TargetID || p.EndpointOperationID != q.Endpoint {
			continue
		}
		if p.Mode != graphqlModeLearn && p.Mode != graphqlModeDetect {
			return bad
		}
		if kind == "policy_delete" && q.Action == "delete" {
			_, err := tmp.deletePolicy(p.ID)
			return err
		}
		if kind == "policy_detect" && q.Action == "detect" && p.Mode == graphqlModeLearn {
			_, err := tmp.setMode(p.ID, graphqlModeDetect, actor, "reviewed transition to detection")
			return err
		}
	}
	return bad
}

// A schema replacement can reset its explicitly bound advisory policies, but
// may not change the selected conservative fallback for other policy owners.
// No changes to the parser, runtime selector or enforcement transition rules.
func coreGraphQLSchemaReplacementIsolation(base, next graphqlStateFile, endpoint, schemaID string) bool {
	if len(base.Policies) != len(next.Policies) || len(base.Contracts) != len(next.Contracts) {
		return false
	}
	old := make(map[string]GraphQLPolicy, len(base.Policies))
	var before, after GraphQLPolicy
	unbound := false
	for _, p := range base.Policies {
		old[p.ID] = p
		if p.EndpointOperationID != endpoint {
			continue
		}
		if p.SchemaContractID != schemaID {
			unbound = true
		}
		if before.ID == "" || graphqlFallbackPolicyBetter(p, before) {
			before = p
		}
	}
	for _, p := range next.Policies {
		prior, ok := old[p.ID]
		if !ok {
			return false
		}
		delete(old, p.ID)
		if prior.SchemaContractID == schemaID {
			if prior.EndpointOperationID != endpoint || prior.Mode == graphqlModeEnforce {
				return false
			}
			if !reflect.DeepEqual(prior, p) {
				if p.Mode != graphqlModeLearn {
					return false
				}
				expected := prior
				expected.Mode, expected.UpdatedAt, expected.UpdatedBy, expected.Reason = p.Mode, p.UpdatedAt, p.UpdatedBy, p.Reason
				if !reflect.DeepEqual(expected, p) {
					return false
				}
			}
		} else if !reflect.DeepEqual(prior, p) {
			return false
		}
		if p.EndpointOperationID == endpoint && (after.ID == "" || graphqlFallbackPolicyBetter(p, after)) {
			after = p
		}
	}
	if len(old) != 0 {
		return false
	}
	return !unbound || (before.ID == after.ID && before.Mode == after.Mode)
}

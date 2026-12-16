package main

import (
	"errors"
	"reflect"
)

// Same-count edits keep their existing policy names and rule file paths.
// Inventory changes are isolated: one exact unused clone or one unused
// removal. A subsequent ordinary reviewed projection can tune/bind it.
// This does not grant permission to introduce a new SecLang source or edit
// topology, credentials, HA, or independent API state stores.
func validateReviewedPolicyInventory(current Config, next reviewPolicySet) error {
	old := make(map[string]PolicyConfig, len(current.Policies))
	for _, p := range current.Policies {
		old[p.Name] = p
	}
	seen := make(map[string]bool, len(next.Policies))
	added, removed := 0, 0
	unchanged := true
	for _, p := range next.Policies {
		if seen[p.Name] {
			return errors.New("duplicate policy name")
		}
		seen[p.Name] = true
		if prior, ok := old[p.Name]; ok {
			if prior.RulesPath != p.RulesPath {
				return errors.New("rules path changed")
			}
			if !reflect.DeepEqual(prior, p) {
				unchanged = false
			}
			continue
		}
		added++
		if !scopeName(p.Name) || len(next.Policies) > 128 {
			return errors.New("invalid policy inventory addition")
		}
		clone := false
		for _, prior := range current.Policies {
			q := p
			q.Name = prior.Name
			if reflect.DeepEqual(q, prior) {
				clone = true
				break
			}
		}
		if !clone {
			return errors.New("new policy must clone an existing policy exactly")
		}
	}
	for name := range old {
		if !seen[name] {
			removed++
			for _, site := range current.Sites {
				if site.Policy == name {
					return errors.New("cannot remove bound policy")
				}
			}
		}
	}
	if added+removed == 0 {
		return nil
	}
	before := policyProjection(current)
	if current.HA.Enabled || added+removed != 1 || !unchanged || next.EngineMode != before.EngineMode || !reflect.DeepEqual(next.Sites, before.Sites) || (next.RuntimeSettings != nil && !reflect.DeepEqual(next.RuntimeSettings, before.RuntimeSettings)) {
		return errors.New("inventory change must be isolated")
	}
	return nil
}

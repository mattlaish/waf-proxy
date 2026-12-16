package main

import "reflect"

// Version 3 adds only isolated tuning of existing named policies. Paths,
// inventory, bindings, raw rules and all node-local state stay unchanged.
// The ordered names and rule paths remain in the shared context pin.
func haPeerNamedTuning(p []PolicyConfig) []haTransferPolicy {
	out := make([]haTransferPolicy, 0, len(p))
	for _, x := range p {
		exclusions := x.Exclusions
		if len(exclusions) == 0 {
			exclusions = nil
		}
		out = append(out, haTransferPolicy{x.Name, x.ParanoiaLevel, x.RequestBodyLimit,
			x.ResponseBodyInspection, x.ResponseBodyLimit, exclusions})
	}
	return out
}
func haPeerPolicyPins(p []PolicyConfig) []PolicyConfig {
	out := make([]PolicyConfig, 0, len(p))
	for _, x := range p {
		out = append(out, PolicyConfig{Name: x.Name, RulesPath: x.RulesPath})
	}
	return out
}
func haPeerValidTuning(rows []haTransferPolicy) bool {
	if len(rows) == 0 || len(rows) > 128 {
		return false
	}
	seen := map[string]bool{}
	for _, row := range rows {
		if !scopeName(row.Name) || seen[row.Name] {
			return false
		}
		seen[row.Name] = true
	}
	return true
}
func haPeerApplyNamedTuning(c *Config, rows []haTransferPolicy) bool {
	if c == nil || !haPeerValidTuning(rows) || len(c.Policies) != len(rows) {
		return false
	}
	for i, row := range rows {
		x := &c.Policies[i]
		if x.Name != row.Name {
			return false
		}
		x.ParanoiaLevel, x.RequestBodyLimit = row.ParanoiaLevel, row.RequestBodyLimit
		x.ResponseBodyInspection, x.ResponseBodyLimit = row.ResponseBodyInspection, row.ResponseBodyLimit
		x.Exclusions = row.Exclusions
	}
	return true
}
func haPeerNamedTuningOnly(before, after Config) bool {
	if !haPeerLaneConfig(before.HA) || before.HA != after.HA ||
		len(before.Sites) == 0 || len(before.Sites) > 128 ||
		!haPeerValidTuning(haPeerNamedTuning(after.Policies)) ||
		reflect.DeepEqual(before.Policies, after.Policies) {
		return false
	}
	a, e1 := cloneConfig(before)
	b, e2 := cloneConfig(after)
	if e1 != nil || e2 != nil {
		return false
	}
	for _, site := range a.Sites {
		if site.TemporaryException != nil {
			return false
		}
	}
	a.Policies, b.Policies = haPeerPolicyPins(a.Policies), haPeerPolicyPins(b.Policies)
	return reflect.DeepEqual(a, b) && validateReviewedPolicyInventory(before, policyProjection(after)) == nil
}

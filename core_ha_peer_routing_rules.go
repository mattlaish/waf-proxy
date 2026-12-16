package main

import "reflect"

// V4 changes traffic settings among existing endpoint identities only. Never
// transfer backend TLS material, hosts, ports, monitors or node inventory.
func haPeerRoutingPins(in []PoolConfig) []PoolConfig {
	out := append([]PoolConfig(nil), in...)
	for i := range out {
		out[i].LBMethod = ""
		out[i].Members = append([]MemberConfig(nil), out[i].Members...)
		for k := range out[i].Members {
			out[i].Members[k].Weight = 0
		}
	}
	return out
}
func haPeerValidRouting(v *reviewRouting, rows []haPeerPage) bool {
	if v == nil || len(v.Pools) == 0 || len(v.Pools) > 128 || len(v.Sites) != len(rows) {
		return false
	}
	seen := map[string]bool{}
	for _, p := range v.Pools {
		if !scopeName(p.Name) || seen[p.Name] || !validLBMethod(p.LBMethod) || len(p.Weights) == 0 || len(p.Weights) > 64 {
			return false
		}
		seen[p.Name] = true
		for _, w := range p.Weights {
			if w < 1 || w > 100 {
				return false
			}
		}
	}
	for i, s := range v.Sites {
		if s.Name != rows[i].Site || !seen[s.Pool] {
			return false
		}
	}
	return true
}
func haPeerApplyRouting(before Config, target *Config, v *reviewRouting) bool {
	if !haPeerValidRouting(v, haPeerPages(before)) {
		return false
	}
	p := policyProjection(before)
	p.Routing = v
	return applyReviewedRouting(before, target, p) == nil
}
func haPeerRoutingOnly(before, after Config) bool {
	if !haPeerLaneConfig(before.HA) || before.HA != after.HA || !reviewedRoutingChanged(before, after) {
		return false
	}
	c, e := cloneConfig(before)
	return e == nil && haPeerApplyRouting(before, &c, reviewedRouting(after)) && reflect.DeepEqual(c, after)
}

// V5 is one isolated managed rule version change. All sites carry actual
// loaded rule pins; legacy pins are checked against the retained predecessor
// and never replaced by a candidate-supplied claim of current runtime state.
func haPeerRuleOnly(before, after Config) bool {
	if !haPeerLaneConfig(before.HA) || before.HA != after.HA || len(before.Sites) == 0 || len(before.Sites) > 128 || len(before.Sites) != len(after.Sites) {
		return false
	}
	a, e := cloneConfig(before)
	b, f := cloneConfig(after)
	if e != nil || f != nil {
		return false
	}
	changes := 0
	for i := range a.Sites {
		if a.Sites[i].Name != b.Sites[i].Name || a.Sites[i].TemporaryException != nil || b.Sites[i].TemporaryException != nil {
			return false
		}
		if !reflect.DeepEqual(a.Sites[i].RuleVersion, b.Sites[i].RuleVersion) {
			if b.Sites[i].RuleVersion == nil || !validRuleVersion(b.Sites[i].RuleVersion) {
				return false
			}
			changes++
		}
		a.Sites[i].RuleVersion = nil
		b.Sites[i].RuleVersion = nil
	}
	return changes == 1 && reflect.DeepEqual(a, b)
}
func haPeerRulePages(rt *runtimeState, c Config) []haPeerPage {
	if rt == nil || len(c.Sites) != len(rt.cfg.Sites) {
		return nil
	}
	out := haPeerPagesFor(c, 5)
	for i, s := range c.Sites {
		old := rt.cfg.Sites[i]
		pin, ok := rt.ruleSnapshots[s.Name]
		if s.Name != old.Name || !ok || !validRuleSnapshot(pin) || (old.RuleVersion != nil && old.RuleVersion.Current != pin) {
			return nil
		}
		if s.RuleVersion != nil {
			if !validRuleVersion(s.RuleVersion) {
				return nil
			}
			out[i].RulesSHA = s.RuleVersion.Current.SHA
		} else {
			out[i].RulesSHA = pin.SHA
		}
	}
	return out
}

// Reconstruct the exact v5 base and target from immutable original human
// snapshots and the already reserved pins. The changed legacy site's pin is
// the approved Previous snapshot, not the new Current snapshot.
func haPeerOriginalRulePages(before, after, reserved []haPeerPage) bool {
	if len(before) == 0 || len(before) != len(after) || len(after) != len(reserved) {
		return false
	}
	changes := 0
	for i := range before {
		b, a, r := &before[i], &after[i], reserved[i]
		if b.Site != a.Site || a.Site != r.Site || !validHADigest(r.RulesSHA) || !reflect.DeepEqual(a.RuleVersion, r.RuleVersion) {
			return false
		}
		a.RulesSHA = r.RulesSHA
		if !reflect.DeepEqual(b.RuleVersion, a.RuleVersion) {
			changes++
			if a.RuleVersion == nil || !validRuleVersion(a.RuleVersion) || a.RulesSHA != a.RuleVersion.Current.SHA {
				return false
			}
			b.RulesSHA = a.RuleVersion.Previous.SHA
			if b.RuleVersion != nil && b.RuleVersion.Current != a.RuleVersion.Previous {
				return false
			}
		} else {
			b.RulesSHA = r.RulesSHA
		}
	}
	return changes == 1
}

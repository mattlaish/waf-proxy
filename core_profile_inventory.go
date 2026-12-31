package main

import (
	"errors"
	"reflect"
	"strings"
	"unicode/utf8"
)

func reviewedProfiles(c Config) *[]Profile {
	p := append(make([]Profile, 0, len(c.Profiles)), c.Profiles...)
	return &p
}
func reviewProfilesChanged(a, b Config) bool {
	return !reflect.DeepEqual(reviewedProfiles(a), reviewedProfiles(b))
}
func reviewAdminOnlyChanged(a, b Config) bool {
	return !reflect.DeepEqual(a.Users, b.Users) || reviewedRoutingChanged(a, b) || reviewProfilesChanged(a, b) || siteLifecycleChanged(a, b) || reviewUploadPolicyChanged(a, b) || reviewServiceSettingsChanged(a, b)
}
func reviewPagePolicyOnlyChanged(a, b Config) bool {
	if reviewAdminOnlyChanged(a, b) {
		return false
	}
	pa, pb := policyProjection(a), policyProjection(b)
	if len(pa.Sites) != len(pb.Sites) {
		return false
	}
	for i := range pa.Sites {
		pa.Sites[i].PagePolicies = nil
		pb.Sites[i].PagePolicies = nil
	}
	return reflect.DeepEqual(pa, pb)
}
func validReviewedProfile(p Profile) bool {
	if p.BuiltIn || !coreContractName(p.Name) || len(p.Name) > 64 || p.Mode != "On" || p.ParanoiaLevel < 0 || p.ParanoiaLevel > 4 || len(p.Label) == 0 || len(p.Label) > 128 || len(p.Description) > 512 || !utf8.ValidString(p.Label) || !utf8.ValidString(p.Description) {
		return false
	}
	for _, v := range []string{p.Label, p.Description} {
		for _, c := range v {
			if c < 32 || c == 127 || c == '\uFFFD' {
				return false
			}
		}
	}
	seen := map[string]bool{}
	for _, f := range p.RelaxFamilies {
		if seen[f] || len(crsFamilyRanges[f]) == 0 {
			return false
		}
		seen[f] = true
	}
	return true
}
func applyReviewedProfiles(current Config, target *Config, p reviewPolicySet) (bool, error) {
	if p.ProfileInventory == nil || reflect.DeepEqual(p.ProfileInventory, reviewedProfiles(current)) {
		return false, nil
	}
	bad := func() (bool, error) { return true, errors.New("isolated custom profile inventory refused") }
	before := policyProjection(current)
	if (current.HA.Enabled && !haPeerLaneConfig(current.HA)) || len(*p.ProfileInventory) > 128 || p.EngineMode != before.EngineMode || !reflect.DeepEqual(p.Policies, before.Policies) || p.RuntimeSettings != nil && !reflect.DeepEqual(p.RuntimeSettings, before.RuntimeSettings) || p.Routing != nil && !reflect.DeepEqual(p.Routing, before.Routing) || p.Topology != nil && !reflect.DeepEqual(p.Topology, before.Topology) || p.SiteInventory != nil && !reflect.DeepEqual(p.SiteInventory, before.SiteInventory) {
		return bad()
	}
	used := map[string]bool{}
	for _, s := range current.Sites {
		if s.TemporaryException != nil {
			return bad()
		}
		for _, row := range s.PagePolicies {
			if strings.HasPrefix(row.Source, "profile:") {
				used[strings.TrimPrefix(row.Source, "profile:")] = true
			}
		}
	}
	builtins := map[string]bool{}
	for _, x := range builtinProfiles() {
		builtins[x.Name] = true
	}
	old := map[string]Profile{}
	for _, x := range current.Profiles {
		if _, ok := old[x.Name]; ok {
			return bad()
		}
		old[x.Name] = x
	}
	seen := map[string]bool{}
	changes := 0
	for _, x := range *p.ProfileInventory {
		if seen[x.Name] {
			return bad()
		}
		seen[x.Name] = true
		if prior, ok := old[x.Name]; ok && reflect.DeepEqual(prior, x) {
			continue
		}
		if builtins[x.Name] || !validReviewedProfile(x) {
			return bad()
		}
		if used[x.Name] {
			prior, ok := old[x.Name]
			if !ok || !applyReferencedProfileStrengthening(target, prior, x) {
				return bad()
			}
		}
		changes++
	}
	expected := []string{}
	var retiredReferenced *Profile
	for _, x := range current.Profiles {
		if !seen[x.Name] {
			if builtins[x.Name] {
				return bad()
			}
			if used[x.Name] {
				// A referenced profile can be retired only as one isolated,
				// standalone replacement by an existing equivalent profile.
				if current.HA.Enabled || retiredReferenced != nil || !validReviewedProfile(x) {
					return bad()
				}
				retired := x
				retiredReferenced = &retired
			}
			changes++
			continue
		}
		expected = append(expected, x.Name)
	}
	if changes != 1 {
		return bad()
	}
	for _, x := range *p.ProfileInventory {
		if _, ok := old[x.Name]; !ok {
			expected = append(expected, x.Name)
		}
	}
	for i, x := range *p.ProfileInventory {
		if expected[i] != x.Name {
			return bad()
		}
	}
	if retiredReferenced != nil && !applyEquivalentProfileRetirement(target, *retiredReferenced, p) {
		return bad()
	}
	target.Profiles = append([]Profile(nil), (*p.ProfileInventory)...)
	// All affected rows must be explicitly present in the reviewed projection.
	// No implicit update of manual, delegated or drifted policy rows.
	if !reflect.DeepEqual(p.Sites, policyProjection(*target).Sites) {
		return bad()
	}
	return true, nil
}

func applyReferencedProfileStrengthening(target *Config, prior, next Profile) bool {
	// Inherited PL=0 has no monotonic ordering. Only explicit PL and On
	// with no newly relaxed rule families are eligible for in-place update.
	if !validReviewedProfile(prior) || prior.Mode != "On" || prior.ParanoiaLevel < 1 || next.ParanoiaLevel < prior.ParanoiaLevel {
		return false
	}
	allowed := map[string]bool{}
	for _, f := range prior.RelaxFamilies {
		allowed[f] = true
	}
	for _, f := range next.RelaxFamilies {
		if !allowed[f] {
			return false
		}
	}
	count := 0
	for i := range target.Sites {
		for j, row := range target.Sites[i].PagePolicies {
			if row.Source != "profile:"+prior.Name {
				continue
			}
			if !reflect.DeepEqual(row, prior.toPagePolicy(row.Path)) || !scopedDenyPath(row.Path) {
				return false
			}
			count++
			if count > 128 {
				return false
			}
			target.Sites[i].PagePolicies[j] = next.toPagePolicy(row.Path)
		}
	}
	return count > 0
}

// Retire a referenced custom profile only when every affected row explicitly
// selects the same retained equivalent profile. Neither tuning nor the set of
// covered paths can change. The ordinary reviewed candidate still owns the
// complete projection check, configuration validation and publication.
func applyEquivalentProfileRetirement(target *Config, prior Profile, p reviewPolicySet) bool {
	if p.ProfileInventory == nil || len(p.Sites) != len(target.Sites) {
		return false
	}
	var replacement string
	count := 0
	for i := range target.Sites {
		site := &target.Sites[i]
		proposed := p.Sites[i]
		if proposed.Name != site.Name || len(proposed.PagePolicies) != len(site.PagePolicies) {
			return false
		}
		for j, row := range site.PagePolicies {
			if row.Source != "profile:"+prior.Name {
				continue
			}
			count++
			if count > 128 || !scopedDenyPath(row.Path) || !reflect.DeepEqual(row, prior.toPagePolicy(row.Path)) {
				return false
			}
			nextRow := proposed.PagePolicies[j]
			if !strings.HasPrefix(nextRow.Source, "profile:") {
				return false
			}
			name := strings.TrimPrefix(nextRow.Source, "profile:")
			if name == prior.Name || replacement != "" && replacement != name {
				return false
			}
			next, exists := profileByName(*p.ProfileInventory, name)
			oldNext, retained := profileByName(target.Profiles, name)
			if !exists || !retained || !validReviewedProfile(next) || !reflect.DeepEqual(oldNext, next) {
				return false
			}
			// Only profile identity and descriptive metadata may differ.
			equivalent := next
			equivalent.Name, equivalent.Label, equivalent.Description = prior.Name, prior.Label, prior.Description
			if !reflect.DeepEqual(prior, equivalent) || !reflect.DeepEqual(nextRow, next.toPagePolicy(row.Path)) {
				return false
			}
			replacement = name
			site.PagePolicies[j] = next.toPagePolicy(row.Path)
		}
	}
	return count > 0
}

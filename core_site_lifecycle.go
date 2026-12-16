package main

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"time"
)

// Generation is the non-reusable site name itself. This is important because
// existing history, observations and delegated grants are keyed by site name.
// Legacy names are preserved; a new site must use a fresh random 128-bit ID.
// Retirement is a persistent config fact, not deletion of historical evidence.
type reviewSiteInventoryEntry struct {
	Name          string   `json:"name"`
	Listen        string   `json:"listen"`
	Hostnames     []string `json:"hostnames"`
	Pool          string   `json:"pool"`
	Policy        string   `json:"policy"`
	PreserveHost  bool     `json:"preserve_host"`
	TLSLeafSHA256 string   `json:"tls_leaf_sha256,omitempty"`
}
type reviewSiteInventory struct {
	Sites []reviewSiteInventoryEntry `json:"sites"`
}

func reviewedSiteInventory(c Config) *reviewSiteInventory {
	v := &reviewSiteInventory{Sites: make([]reviewSiteInventoryEntry, 0, len(c.Sites))}
	for _, s := range c.Sites {
		v.Sites = append(v.Sites, reviewSiteInventoryEntry{s.Name, s.Listen, s.Hostnames, s.Pool, s.Policy, s.PreserveHost, s.TLSLeafSHA256})
	}
	return v
}
func generatedSiteName(s string) bool {
	return strings.HasPrefix(s, "site-") && validDeliveryEventID(strings.TrimPrefix(s, "site-"))
}
func validateSiteLifecycleState(c Config) error {
	if c.SiteLifecycleVersion != 0 && c.SiteLifecycleVersion != 1 || c.SiteLifecycleVersion == 0 && len(c.RetiredSiteNames) != 0 || len(c.RetiredSiteNames) > 4096 {
		return errors.New("site lifecycle state refused")
	}
	seen := map[string]bool{}
	for _, n := range c.RetiredSiteNames {
		if !scopeName(n) || seen[n] {
			return errors.New("invalid retired site identity")
		}
		seen[n] = true
	}
	for _, s := range c.Sites {
		if seen[s.Name] {
			return errors.New("duplicate or retired site identity")
		}
		seen[s.Name] = true
		if s.TLSLeafSHA256 != "" {
			_, certOK := lifecycleTLSRelative(s.TLSCert)
			_, keyOK := lifecycleTLSRelative(s.TLSKey)
			if c.SiteLifecycleVersion != 1 || !generatedSiteName(s.Name) || !scopeDigest(s.TLSLeafSHA256) || !certOK || !keyOK || s.TLSKeyProvider.Configured() || !nativeLifecycleAllowed(c) || !exactLifecycleHosts(s) {
				return errors.New("reviewed TLS generation refused")
			}
		}
	}
	return nil
}
func siteLifecycleChanged(a, b Config) bool {
	if !reflect.DeepEqual(a.RetiredSiteNames, b.RetiredSiteNames) || a.SiteLifecycleVersion != b.SiteLifecycleVersion || len(a.Sites) != len(b.Sites) {
		return true
	}
	for i := range a.Sites {
		if a.Sites[i].TLSLeafSHA256 != b.Sites[i].TLSLeafSHA256 {
			return true
		}
	}
	return false
}

// New generation inherits only an existing basic native site template. No
// application secrets, exceptions, managed IP or provider material is cloned.
func simpleLifecycleSite(c Config, s SiteConfig) bool {
	mode := s.EngineMode
	if mode == "" {
		mode = c.EngineMode
	}
	if mode != "On" || s.Listen == "" || !exactLifecycleHosts(s) || !nativeLifecycleAllowed(c) {
		return false
	}
	if (s.TLSCert == "") != (s.TLSKey == "") {
		return false
	}
	if s.TLSCert != "" {
		_, a := lifecycleTLSRelative(s.TLSCert)
		_, b := lifecycleTLSRelative(s.TLSKey)
		if !a || !b {
			return false
		}
	}
	plain := SiteConfig{Name: s.Name, Listen: s.Listen, Hostnames: s.Hostnames, Pool: s.Pool, Policy: s.Policy, PreserveHost: s.PreserveHost, EngineMode: s.EngineMode, AIMode: s.AIMode, TLSCert: s.TLSCert, TLSKey: s.TLSKey, TLSLeafSHA256: s.TLSLeafSHA256}
	return (s.AIMode == "" || s.AIMode == "off") && reflect.DeepEqual(s, plain)
}

// Retirement is removal of one exact identity, not reassignment of its
// protection or grants. Refuse any wildcard fallback on its listener.
func lifecycleRetirable(c Config, s SiteConfig) bool {
	if !nativeLifecycleAllowed(c) || !exactLifecycleHosts(s) || s.ManageIP || s.TLSKeyProvider.Configured() || s.TemporaryException != nil {
		return false
	}
	for _, other := range c.Sites {
		if other.Listen == s.Listen && !exactLifecycleHosts(other) {
			return false
		}
	}
	return true
}
func applyReviewedSiteInventory(current Config, target *Config, p reviewPolicySet) (bool, error) {
	v := p.SiteInventory
	if v == nil {
		return false, nil
	}
	if sameSiteInventoryNames(current, v) {
		return applyReviewedTLSRotation(current, target, p)
	}
	bad := func() (bool, error) { return true, errors.New("isolated site lifecycle refused") }
	before := policyProjection(current)
	if p.ProfileInventory != nil && !reflect.DeepEqual(p.ProfileInventory, before.ProfileInventory) {
		return bad()
	}
	if current.HA.Enabled || !nativeLifecycleAllowed(current) || !current.reviewExceptionRuntimeAllowed() || p.EngineMode != before.EngineMode || !reflect.DeepEqual(p.Policies, before.Policies) || p.RuntimeSettings != nil && !reflect.DeepEqual(p.RuntimeSettings, before.RuntimeSettings) || validateSiteLifecycleState(current) != nil || len(v.Sites) < 1 || len(v.Sites) > 128 {
		return bad()
	}
	for _, s := range current.Sites {
		if s.TemporaryException != nil {
			return bad()
		}
	}
	old := map[string]SiteConfig{}
	oldEntries := map[string]reviewSiteInventoryEntry{}
	for i, s := range current.Sites {
		old[s.Name] = s
		oldEntries[s.Name] = before.SiteInventory.Sites[i]
	}
	seen := map[string]bool{}
	retired := map[string]bool{}
	for _, n := range current.RetiredSiteNames {
		retired[n] = true
	}
	next := make([]SiteConfig, 0, len(v.Sites))
	added, removed := 0, 0
	for _, entry := range v.Sites {
		if seen[entry.Name] || retired[entry.Name] {
			return bad()
		}
		seen[entry.Name] = true
		if s, ok := old[entry.Name]; ok {
			if !reflect.DeepEqual(entry, oldEntries[entry.Name]) {
				return bad()
			}
			next = append(next, s)
			continue
		}
		if !generatedSiteName(entry.Name) || len(entry.Hostnames) != 1 {
			return bad()
		}
		// Exact new hostname must not overlap any current hostname on any listener;
		// refuse wildcards on the affected listener rather than shadow a route.
		for _, prior := range current.Sites {
			for _, h := range prior.Hostnames {
				if normalizeHost(h) == normalizeHost(entry.Hostnames[0]) || prior.Listen == entry.Listen && strings.Contains(h, "*") {
					return bad()
				}
			}
			if prior.Listen == entry.Listen && !exactLifecycleHosts(prior) {
				return bad()
			}
		}
		template, err := lifecycleTemplate(current, entry)
		if err != nil {
			return bad()
		}
		s := *template
		if !simpleLifecycleSite(current, s) || (s.TLSCert != "" && !scopeDigest(s.TLSLeafSHA256)) || (s.TLSCert == "" && s.TLSLeafSHA256 != "") {
			return bad()
		}
		// A new generation may carry an explicitly reviewed, restrictive
		// page-denial set. Never copy delegated rows or application credentials.
		for _, row := range p.Sites {
			if row.Name != s.Name {
				continue
			}
			expected := reviewSitePolicy{Name: s.Name, Policy: s.Policy, EngineMode: s.EngineMode, PagePolicies: row.PagePolicies}
			if !reflect.DeepEqual(row, expected) || len(row.PagePolicies) > 64 {
				return bad()
			}
			paths := map[string]bool{}
			for _, page := range row.PagePolicies {
				if !scopedDenyPath(page.Path) || paths[page.Path] || !reflect.DeepEqual(page, PagePolicy{Path: page.Path, Match: "exact", Action: "deny", DenyStatus: 403, Source: "manual"}) {
					return bad()
				}
				paths[page.Path] = true
			}
			s.PagePolicies = append([]PagePolicy(nil), row.PagePolicies...)
		}
		// Existing listener protocol may not change or mix HTTP and TLS.
		for _, prior := range current.Sites {
			if prior.Listen == s.Listen && (prior.TLSCert != "") != (s.TLSCert != "") {
				return bad()
			}
		}
		next = append(next, s)
		added++
	}
	names := append([]string(nil), current.RetiredSiteNames...)
	expected := []string{}
	for _, s := range current.Sites {
		if seen[s.Name] {
			expected = append(expected, s.Name)
			continue
		}
		if !lifecycleRetirable(current, s) || len(names) >= 4096 {
			return bad()
		}
		names = append(names, s.Name)
		removed++
	}
	if added+removed != 1 {
		return bad()
	}
	for _, s := range next {
		if _, ok := old[s.Name]; !ok {
			expected = append(expected, s.Name)
		}
	}
	for i, s := range next {
		if expected[i] != s.Name {
			return bad()
		}
	}
	target.Sites = next
	target.SiteLifecycleVersion = 1
	target.RetiredSiteNames = names
	after := policyProjection(*target)
	if !reflect.DeepEqual(p.Sites, before.Sites) && !reflect.DeepEqual(p.Sites, after.Sites) || p.Routing != nil && !reflect.DeepEqual(p.Routing, before.Routing) && !reflect.DeepEqual(p.Routing, after.Routing) || p.Topology != nil && !reflect.DeepEqual(p.Topology, before.Topology) && !reflect.DeepEqual(p.Topology, after.Topology) {
		return bad()
	}
	return true, validateSiteLifecycleState(*target)
}
func exactSiteLifecycleDelta(before, after Config) bool {
	if !siteLifecycleChanged(before, after) {
		return false
	}
	p := policyProjection(after)
	copy, err := cloneConfig(before)
	if err != nil {
		return false
	}
	changed, err := applyReviewedSiteInventory(before, &copy, p)
	return changed && err == nil && reflect.DeepEqual(copy, after)
}

// Only submit may mint a new generation; decision reconstructs the exact
// journaled target. A caller cannot choose or reuse a generation identifier.
func materializeSiteGeneration(current Config, p *reviewPolicySet) error {
	if p.SiteInventory == nil {
		return nil
	}
	known := map[string]bool{}
	for _, s := range current.Sites {
		known[s.Name] = true
	}
	for _, n := range current.RetiredSiteNames {
		known[n] = true
	}
	for i := range p.SiteInventory.Sites {
		v := &p.SiteInventory.Sites[i]
		if known[v.Name] {
			continue
		}
		if v.Name != "__new_site__" || v.TLSLeafSHA256 != "" {
			return errors.New("new site requires server generation")
		}
		id, err := newDeliveryEventID()
		if err != nil || known["site-"+id] {
			return errors.New("site generation unavailable")
		}
		v.Name = "site-" + id
		// Bind an optional explicit new-site protection row to the minted
		// identity; caller-supplied generation IDs are still refused.
		found := false
		for j := range p.Sites {
			if p.Sites[j].Name != "__new_site__" {
				continue
			}
			if found {
				return errors.New("duplicate new site policy")
			}
			found = true
			p.Sites[j].Name = v.Name
		}
		template, e := lifecycleTemplate(current, *v)
		if e != nil {
			return e
		}
		if template.TLSCert != "" {
			root, e := os.OpenRoot("/etc/waf")
			if e != nil {
				return e
			}
			cert, e := lifecycleTLSLoad(root, *template)
			root.Close()
			if e != nil {
				return e
			}
			pin, e := lifecycleTLSLeaf(cert, v.Hostnames, time.Now())
			if e != nil {
				return e
			}
			v.TLSLeafSHA256 = pin
		}
		known[v.Name] = true
	}
	return nil
}

func sameSiteInventoryNames(c Config, v *reviewSiteInventory) bool {
	if v == nil || len(v.Sites) != len(c.Sites) {
		return false
	}
	for i, s := range c.Sites {
		if s.Name != v.Sites[i].Name {
			return false
		}
	}
	return true
}

package main

import (
	"errors"
	"net"
	"reflect"
	"strings"
)

// Explicit global-admin inventory projection. No listener, credential, HA or
// rule-source edits. Existing routing projection remains readable for old
// proposals; the canonical successor includes both consistent projections.
type reviewTopologyInventory struct {
	Nodes []NodeConfig        `json:"nodes"`
	Pools []PoolConfig        `json:"pools"`
	Sites []reviewSiteRouting `json:"sites"`
}

func reviewedTopology(c Config) *reviewTopologyInventory {
	return &reviewTopologyInventory{Nodes: c.Nodes, Pools: c.Pools, Sites: reviewedRouting(c).Sites}
}
func topologyChanged(a, b Config) bool {
	return !reflect.DeepEqual(reviewedTopology(a), reviewedTopology(b))
}
func coreNodeHost(s string) bool {
	if ip := net.ParseIP(s); ip != nil {
		return ip.To4() != nil && ip.String() == s
	}
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	numeric := true
	for _, c := range s {
		if !(c == '.' || c >= '0' && c <= '9') {
			numeric = false
		}
	}
	if numeric {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func poolInventoryTemplate(a, b PoolConfig) bool {
	a.Name, b.Name = "", ""
	a.Members, b.Members = nil, nil
	a.LBMethod, b.LBMethod = "", ""
	return reflect.DeepEqual(a, b)
}
func applyReviewedTopology(current Config, target *Config, p reviewPolicySet) (bool, error) {
	v := p.Topology
	if v == nil || reflect.DeepEqual(v, reviewedTopology(current)) {
		return false, nil
	}
	before := policyProjection(current)
	refuse := func() (bool, error) { return true, errors.New("isolated topology inventory refused") }
	if current.HA.Enabled {
		if !haPeerLaneConfig(current.HA) {
			return refuse()
		}
		if p.Routing != nil {
			check, e := cloneConfig(current)
			if e == nil && applyReviewedRouting(current, &check, p) == nil &&
				!reflect.DeepEqual(reviewedRouting(current), p.Routing) &&
				reflect.DeepEqual(v, reviewedTopology(check)) {
				target.Pools = check.Pools
				for i := range target.Sites {
					target.Sites[i].Pool = check.Sites[i].Pool
				}
				return true, nil
			}
		}
		// The v6 lane uses the same isolated inventory validator below.
		// Receiver admission independently checks the exact base and local
		// pool templates; no transport or trust fields come from the peer.
	}
	if p.EngineMode != before.EngineMode || !reflect.DeepEqual(p.Policies, before.Policies) || !reflect.DeepEqual(p.Sites, before.Sites) || (p.RuntimeSettings != nil && !reflect.DeepEqual(p.RuntimeSettings, before.RuntimeSettings)) {
		return refuse()
	}
	for _, s := range current.Sites {
		if s.TemporaryException != nil {
			return refuse()
		}
	}
	if len(v.Nodes) > 128 || len(v.Pools) > 128 || len(v.Sites) != len(current.Sites) || v.Nodes == nil || v.Pools == nil {
		return refuse()
	}
	oldNodes := map[string]NodeConfig{}
	for _, n := range current.Nodes {
		oldNodes[n.Name] = n
	}
	used := map[string]bool{}
	for _, q := range current.Pools {
		for _, m := range q.Members {
			used[m.Node] = true
		}
	}
	newNodes := map[string]NodeConfig{}
	changes := 0
	for _, n := range v.Nodes {
		if _, exists := newNodes[n.Name]; exists {
			return refuse()
		}
		newNodes[n.Name] = n
		if old, ok := oldNodes[n.Name]; !ok || old != n {
			if !scopeName(n.Name) || !coreNodeHost(n.Host) || used[n.Name] {
				return refuse()
			}
			changes++
		}
	}
	for k := range oldNodes {
		if _, ok := newNodes[k]; !ok {
			if used[k] {
				return refuse()
			}
			changes++
		}
	}
	oldPools := map[string]PoolConfig{}
	for _, q := range current.Pools {
		oldPools[q.Name] = q
	}
	newPools := map[string]PoolConfig{}
	for _, q := range v.Pools {
		if _, exists := newPools[q.Name]; exists {
			return refuse()
		}
		newPools[q.Name] = q
		old, ok := oldPools[q.Name]
		if ok && reflect.DeepEqual(old, q) {
			continue
		}
		if !scopeName(q.Name) || !validLBMethod(q.LBMethod) || len(q.Members) == 0 || len(q.Members) > 64 {
			return refuse()
		}
		template := false
		if ok {
			template = poolInventoryTemplate(old, q)
		} else {
			for _, t := range current.Pools {
				if poolInventoryTemplate(t, q) {
					template = true
					break
				}
			}
		}
		if !template {
			return refuse()
		}
		seen := map[struct {
			N string
			P int
		}]bool{}
		for _, m := range q.Members {
			k := struct {
				N string
				P int
			}{m.Node, m.Port}
			if _, ok := newNodes[m.Node]; !ok || m.Port < 1 || m.Port > 65535 || m.Weight < 1 || m.Weight > 100 || seen[k] {
				return refuse()
			}
			seen[k] = true
		}
		changes++
	}
	for k := range oldPools {
		if _, ok := newPools[k]; !ok {
			for _, s := range current.Sites {
				if s.Pool == k {
					return refuse()
				}
			}
			changes++
		}
	}
	for i, s := range v.Sites {
		old := current.Sites[i]
		if s.Name != old.Name {
			return refuse()
		}
		if s.Pool != old.Pool {
			q, ok := newPools[s.Pool]
			prev, ok2 := oldPools[old.Pool]
			if !ok || !ok2 || !poolInventoryTemplate(prev, q) {
				return refuse()
			}
			changes++
		}
		target.Sites[i].Pool = s.Pool
	}
	if changes != 1 {
		return refuse()
	}
	// Preserve existing resource order (new inventory appended; deletion shifts
	// only its own position). No reorder-only or mixed review.
	nodeNames := []string{}
	for _, n := range current.Nodes {
		if _, ok := newNodes[n.Name]; ok {
			nodeNames = append(nodeNames, n.Name)
		}
	}
	for _, n := range v.Nodes {
		if _, ok := oldNodes[n.Name]; !ok {
			nodeNames = append(nodeNames, n.Name)
		}
	}
	for i, n := range v.Nodes {
		if nodeNames[i] != n.Name {
			return refuse()
		}
	}
	poolNames := []string{}
	for _, q := range current.Pools {
		if _, ok := newPools[q.Name]; ok {
			poolNames = append(poolNames, q.Name)
		}
	}
	for _, q := range v.Pools {
		if _, ok := oldPools[q.Name]; !ok {
			poolNames = append(poolNames, q.Name)
		}
	}
	for i, q := range v.Pools {
		if poolNames[i] != q.Name {
			return refuse()
		}
	}
	target.Nodes = v.Nodes
	target.Pools = v.Pools
	if p.Routing != nil && !reflect.DeepEqual(p.Routing, before.Routing) && !reflect.DeepEqual(p.Routing, reviewedRouting(*target)) {
		return refuse()
	}
	return true, nil
}

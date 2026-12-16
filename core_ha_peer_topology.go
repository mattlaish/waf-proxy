package main

import "reflect"

// V6 shares inventory identity and memberships, not backend trust,
// transport, monitor, listener or credential settings. Pool templates
// must already exist on both nodes and match the approved digest.
type haPeerTopologyPool struct {
	Name        string         `json:"name"`
	LBMethod    string         `json:"lb_method"`
	Members     []MemberConfig `json:"members"`
	TemplateSHA string         `json:"template_sha256"`
}
type haPeerTopology struct {
	Nodes []NodeConfig         `json:"nodes"`
	Pools []haPeerTopologyPool `json:"pools"`
	Sites []reviewSiteRouting  `json:"sites"`
}

func haPeerPoolTemplateSHA(q PoolConfig) string {
	q.Name, q.LBMethod = "", ""
	q.Members = nil
	return haPeerHash(q)
}
func haPeerTopologyProjection(v *reviewTopologyInventory) *haPeerTopology {
	if v == nil || v.Nodes == nil || v.Pools == nil || v.Sites == nil {
		return nil
	}
	out := &haPeerTopology{
		Nodes: append([]NodeConfig{}, v.Nodes...),
		Pools: make([]haPeerTopologyPool, 0, len(v.Pools)),
		Sites: append([]reviewSiteRouting{}, v.Sites...),
	}
	for _, q := range v.Pools {
		out.Pools = append(out.Pools, haPeerTopologyPool{q.Name, q.LBMethod, append([]MemberConfig{}, q.Members...), haPeerPoolTemplateSHA(q)})
	}
	return out
}
func haPeerValidTopology(v *haPeerTopology, rows []haPeerPage) bool {
	if v == nil || v.Nodes == nil || v.Pools == nil || len(v.Nodes) > 128 || len(v.Pools) > 128 ||
		len(v.Sites) != len(rows) || len(v.Sites) == 0 {
		return false
	}
	nodes, pools := map[string]bool{}, map[string]bool{}
	for _, n := range v.Nodes {
		if !scopeName(n.Name) || !coreNodeHost(n.Host) || nodes[n.Name] {
			return false
		}
		nodes[n.Name] = true
	}
	for _, q := range v.Pools {
		if !scopeName(q.Name) || pools[q.Name] || !validLBMethod(q.LBMethod) ||
			!validHADigest(q.TemplateSHA) || len(q.Members) == 0 || len(q.Members) > 64 {
			return false
		}
		pools[q.Name] = true
		seen := map[struct {
			N string
			P int
		}]bool{}
		for _, m := range q.Members {
			k := struct {
				N string
				P int
			}{m.Node, m.Port}
			if !nodes[m.Node] || m.Port < 1 || m.Port > 65535 || m.Weight < 1 || m.Weight > 100 || seen[k] {
				return false
			}
			seen[k] = true
		}
	}
	for i, s := range v.Sites {
		if s.Name != rows[i].Site || !pools[s.Pool] {
			return false
		}
	}
	return true
}
func haPeerApplyTopology(before Config, target *Config, v *haPeerTopology) bool {
	if !haPeerValidTopology(v, haPeerPages(before)) {
		return false
	}
	p := policyProjection(before)
	p.Topology = &reviewTopologyInventory{Nodes: v.Nodes, Pools: make([]PoolConfig, 0, len(v.Pools)), Sites: v.Sites}
	for _, q := range v.Pools {
		var template PoolConfig
		found := false
		// Existing names must keep their own exact template. New names
		// must clone a pre-existing local template; no peer-supplied trust.
		for _, old := range before.Pools {
			if old.Name == q.Name {
				if haPeerPoolTemplateSHA(old) != q.TemplateSHA {
					return false
				}
				template, found = old, true
				break
			}
		}
		if !found {
			for _, old := range before.Pools {
				if haPeerPoolTemplateSHA(old) == q.TemplateSHA {
					template, found = old, true
					break
				}
			}
		}
		if !found {
			return false
		}
		template.Name, template.LBMethod = q.Name, q.LBMethod
		template.Members = append([]MemberConfig{}, q.Members...)
		p.Topology.Pools = append(p.Topology.Pools, template)
	}
	changed, e := applyReviewedTopology(before, target, p)
	return changed && e == nil && reflect.DeepEqual(haPeerTopologyProjection(reviewedTopology(*target)), v)
}
func haPeerTopologyOnly(before, after Config) bool {
	if !haPeerLaneConfig(before.HA) || before.HA != after.HA || !topologyChanged(before, after) {
		return false
	}
	c, e := cloneConfig(before)
	return e == nil && haPeerApplyTopology(before, &c, haPeerTopologyProjection(reviewedTopology(after))) && reflect.DeepEqual(c, after)
}

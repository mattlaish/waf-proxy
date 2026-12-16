package main

import (
	"errors"
	"reflect"
)

// Only routing among already reviewed endpoint identities. Never expose TLS
// material or give this projection authority over nodes, listeners or paths.
type reviewPoolTraffic struct {
	Name     string `json:"name"`
	LBMethod string `json:"lb_method"`
	Weights  []int  `json:"weights"`
}
type reviewSiteRouting struct {
	Name string `json:"name"`
	Pool string `json:"pool"`
}
type reviewRouting struct {
	Pools []reviewPoolTraffic `json:"pools"`
	Sites []reviewSiteRouting `json:"sites"`
}

func reviewedRouting(c Config) *reviewRouting {
	v := &reviewRouting{Pools: make([]reviewPoolTraffic, 0, len(c.Pools)), Sites: make([]reviewSiteRouting, 0, len(c.Sites))}
	for _, p := range c.Pools {
		t := reviewPoolTraffic{Name: p.Name, LBMethod: p.LBMethod, Weights: make([]int, 0, len(p.Members))}
		for _, m := range p.Members {
			t.Weights = append(t.Weights, m.Weight)
		}
		v.Pools = append(v.Pools, t)
	}
	for _, s := range c.Sites {
		v.Sites = append(v.Sites, reviewSiteRouting{s.Name, s.Pool})
	}
	return v
}
func reviewedRoutingChanged(a, b Config) bool {
	return topologyChanged(a, b) || !reflect.DeepEqual(reviewedRouting(a), reviewedRouting(b))
}

// Compare complete pool identity including transport, monitor, TLS, endpoint
// order and membership, ignoring only name, LB method and weights.
func sameRoutingPool(a, b PoolConfig) bool {
	a.Name, b.Name = "", ""
	a.LBMethod, b.LBMethod = "", ""
	a.Members = append([]MemberConfig(nil), a.Members...)
	b.Members = append([]MemberConfig(nil), b.Members...)
	for i := range a.Members {
		a.Members[i].Weight = 0
	}
	for i := range b.Members {
		b.Members[i].Weight = 0
	}
	return reflect.DeepEqual(a, b)
}
func applyReviewedRouting(current Config, target *Config, p reviewPolicySet) error {
	before := policyProjection(current)
	if p.Routing == nil || reflect.DeepEqual(p.Routing, before.Routing) {
		return nil
	}
	if (current.HA.Enabled && !haPeerLaneConfig(current.HA)) || p.EngineMode != before.EngineMode || !reflect.DeepEqual(p.Policies, before.Policies) || !reflect.DeepEqual(p.Sites, before.Sites) || (p.RuntimeSettings != nil && !reflect.DeepEqual(p.RuntimeSettings, before.RuntimeSettings)) {
		return errors.New("routing review must be isolated and standalone")
	}
	for _, s := range current.Sites {
		if s.TemporaryException != nil {
			return errors.New("routing review requires no temporary exceptions")
		}
	}
	if len(p.Routing.Pools) != len(current.Pools) || len(p.Routing.Sites) != len(current.Sites) {
		return errors.New("complete routing inventory required")
	}
	changes := 0
	for i, v := range p.Routing.Pools {
		old := before.Routing.Pools[i]
		if v.Name != old.Name || len(v.Weights) != len(old.Weights) {
			return errors.New("pool identity changed")
		}
		if reflect.DeepEqual(v, old) {
			continue
		}
		if !scopeName(v.Name) || !validLBMethod(v.LBMethod) || len(v.Weights) > 64 {
			return errors.New("invalid reviewed traffic settings")
		}
		for j, w := range v.Weights {
			if w < 1 || w > 100 {
				return errors.New("reviewed weight outside limit")
			}
			target.Pools[i].Members[j].Weight = w
		}
		target.Pools[i].LBMethod = v.LBMethod
		changes++
	}
	for i, v := range p.Routing.Sites {
		old := before.Routing.Sites[i]
		if old.Name != v.Name {
			return errors.New("site identity changed")
		}
		if v.Pool == old.Pool {
			continue
		}
		var a, b *PoolConfig
		for j := range current.Pools {
			q := &current.Pools[j]
			if q.Name == old.Pool {
				a = q
			}
			if q.Name == v.Pool {
				b = q
			}
		}
		if a == nil || b == nil || !scopeName(v.Name) || !scopeName(v.Pool) || !sameRoutingPool(*a, *b) {
			return errors.New("site rebind requires identical backend identity")
		}
		target.Sites[i].Pool = v.Pool
		changes++
	}
	if changes != 1 {
		return errors.New("review one routing resource at a time")
	}
	return nil
}

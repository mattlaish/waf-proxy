package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Source definitions, not executed in this delivery.
func TestR33HAPeerTopologyTemplateLifecycle(t *testing.T) {
	c := Config{HA: HAConfig{Enabled: true, SyncConfig: true, PeerTransactions: true, Role: "primary",
		PeerURL: "https://peer.example:9090", PeerToken: strings.Repeat("a", 32),
		NodeID: strings.Repeat("1", 32), PeerNodeID: strings.Repeat("2", 32), PeerCertSHA256: strings.Repeat("3", 64)},
		Nodes: []NodeConfig{{Name: "node1", Host: "backend.example"}},
		Pools: []PoolConfig{{Name: "pool1", Scheme: "https", LBMethod: "round_robin", Members: []MemberConfig{{Node: "node1", Port: 443, Weight: 1}},
			BackendTLS: BackendTLSConfig{CAFiles: []string{"/etc/waf/backend-ca.pem"}}}},
		Sites: []SiteConfig{{Name: "site1", Pool: "pool1", Listen: "127.0.0.1:8443"}}}
	next, e := cloneConfig(c)
	if e != nil {
		t.Fatal(e)
	}
	next.Nodes = append(next.Nodes, NodeConfig{Name: "node2", Host: "other.example"})
	if haPeerPolicyVersion(c, next) != 6 {
		t.Fatal("isolated node creation not represented in v6")
	}
	v := haPeerTopologyProjection(reviewedTopology(next))
	raw, e := json.Marshal(v)
	if e != nil || strings.Contains(string(raw), "backend-ca.pem") {
		t.Fatal("template material exposed")
	}
	receiver, e := cloneConfig(c)
	if e != nil {
		t.Fatal(e)
	}
	if !haPeerApplyTopology(c, &receiver, v) || !reflect.DeepEqual(receiver, next) {
		t.Fatal("exact inventory transition not reproduced")
	}
	v.Pools[0].TemplateSHA = strings.Repeat("f", 64)
	receiver, e = cloneConfig(c)
	if e != nil {
		t.Fatal(e)
	}
	if haPeerApplyTopology(c, &receiver, v) {
		t.Fatal("unknown local template accepted")
	}
}

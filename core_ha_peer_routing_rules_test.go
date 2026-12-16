package main

import (
	"reflect"
	"testing"
)

func TestR33HAPeerRoutingPinsRetainEndpoints(t *testing.T) {
	before := []PoolConfig{{Name: "pool", Scheme: "https", LBMethod: "round_robin", Members: []MemberConfig{{Node: "node1", Port: 443, Weight: 1}}}}
	next := append([]PoolConfig(nil), before...)
	next[0].Members = append([]MemberConfig(nil), before[0].Members...)
	next[0].Members[0].Weight = 5
	next[0].LBMethod = "least_conn"
	if !reflect.DeepEqual(haPeerRoutingPins(before), haPeerRoutingPins(next)) || before[0].Members[0].Weight != 1 {
		t.Fatal("traffic pins changed or input mutated")
	}
	next[0].Members[0].Port = 8443
	if reflect.DeepEqual(haPeerRoutingPins(before), haPeerRoutingPins(next)) {
		t.Fatal("endpoint drift omitted")
	}
}

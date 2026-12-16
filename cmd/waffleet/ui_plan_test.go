//go:build linux

package main

import (
	"encoding/json"
	"net/url"
	"reflect"
	"testing"
)

func TestFleetUIPlanSelectionDeferred(t *testing.T) {
	p := plan{Schema: "waf.fleet.plan.v1", BatchSize: 2, Nodes: []node{sampleNode("a"), sampleNode("b"), sampleNode("c")}}
	original, _ := json.Marshal(p)
	d := hash(original)
	v := url.Values{"base": {d}, "batch": {"1"}, "pick": {"c", "a"}}
	selected, digest, err := selectUIPlan(p, d, v, "edit")
	if err != nil || selected.BatchSize != 1 || !reflect.DeepEqual(selected.Nodes, []node{p.Nodes[0], p.Nodes[2]}) || digest == d {
		t.Fatal("selection changed authority or failed")
	}
	exact, _ := json.MarshalIndent(selected, "", "  ")
	if digest != hash(append(exact, '\n')) {
		t.Fatal("not exact plan digest")
	}
	v.Set("batch", "2")
	v["pick"] = []string{"c", "b", "a"}
	whole, same, err := selectUIPlan(p, d, v, "apply")
	if err != nil || same != d || !reflect.DeepEqual(whole, p) {
		t.Fatal("unchanged plan lost original bytes identity")
	}
	for _, tc := range []url.Values{
		{"base": {hash([]byte("other"))}, "batch": {"1"}, "pick": {"a"}},
		{"base": {d}, "batch": {"0"}, "pick": {"a"}},
		{"base": {d}, "batch": {"5"}, "pick": {"a"}},
		{"base": {d}, "batch": {"01"}, "pick": {"a"}},
		{"base": {d}, "batch": {"1"}, "pick": {"a", "a"}},
		{"base": {d}, "batch": {"1"}, "pick": {"unknown"}},
		{"base": {d}, "batch": {"1"}, "pick": {"A"}},
		{"base": {d}, "batch": {"1"}},
		{},
	} {
		if _, _, err := selectUIPlan(p, d, tc, "apply"); err == nil {
			t.Fatal("invalid or stale selection accepted")
		}
	}
}

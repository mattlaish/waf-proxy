package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// Authored for later qualification only; never executed in this delivery.
func TestFleetPreparedTargetPinsDeferred(t *testing.T) {
	after, target := []byte(`{"engine_mode":"On"}`), []byte(`{"config":"fixture"}`)
	p, c := reviewHash(after), reviewHash(target)
	if !fleetTargetMatches("", "", after, target) || !fleetTargetMatches(p, c, after, target) {
		t.Fatal("compatible or exact prepared target refused")
	}
	for _, pair := range [][2]string{{p, ""}, {"", c}, {strings.Repeat("a", 64), c}, {p, strings.Repeat("b", 64)}} {
		if fleetTargetMatches(pair[0], pair[1], after, target) {
			t.Fatal("incorrect or incomplete target accepted")
		}
	}
	route := "POST /api/fleet/policy-prepare"
	if !policyReviewMutationAllowed("POST", route) || policyReviewMutationAllowed("PUT", route) {
		t.Fatal("route boundary")
	}
	a := &adminServer{}
	w := httptest.NewRecorder()
	a.handleFleetPolicyPrepare(w, httptest.NewRequest("POST", "https://admin.invalid/api/fleet/policy-prepare", nil))
	if w.Code != 403 {
		t.Fatal("unavailable authority accepted")
	}
}

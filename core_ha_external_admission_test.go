package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Deferred source fixtures only: no native controller, VIP or failover proof.
func TestHAExternalGrantGenerationAndExpiry(t *testing.T) {
	now := time.Unix(1800000000, 0)
	e := &haAdmissionEvidence{Generation: strings.Repeat("a", 32), RuntimeSHA: strings.Repeat("b", 64), validFrom: now.Add(-time.Hour), validUntil: now.Add(time.Hour)}
	good := haExternalGrant{Version: 1, Generation: e.Generation, RuntimeSHA: e.RuntimeSHA, Issued: now.Unix() - 1, Expires: now.Unix() + 59}
	for _, tc := range []struct {
		name   string
		change func(*haExternalGrant)
		want   bool
	}{
		{"valid", func(*haExternalGrant) {}, true},
		{"prior_generation", func(g *haExternalGrant) { g.Generation = strings.Repeat("c", 32) }, false},
		{"different_digest", func(g *haExternalGrant) { g.RuntimeSHA = strings.Repeat("d", 64) }, false},
		{"expired", func(g *haExternalGrant) { g.Expires = now.Unix() }, false},
		{"future_issue", func(g *haExternalGrant) { g.Issued = now.Unix() + 1 }, false},
		{"too_long", func(g *haExternalGrant) { g.Expires++ }, false},
		{"wrong_version", func(g *haExternalGrant) { g.Version = 2 }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := good
			tc.change(&g)
			b, err := json.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			if got := haGrantValid(b, e, now); got != tc.want {
				t.Fatalf("admission=%v, want %v", got, tc.want)
			}
		})
	}
	b, _ := json.Marshal(good)
	for _, raw := range []string{strings.Replace(string(b), `"version":1`, `"version":1,"version":1`, 1), strings.Replace(string(b), `"version":1`, `"Version":1`, 1), string(b) + `{}`, strings.Repeat(" ", haExternalGrantMaxBytes+1)} {
		if haGrantValid([]byte(raw), e, now) {
			t.Fatal("ambiguous or oversized grant admitted")
		}
	}
	e.validUntil = now
	if haGrantValid(b, e, now) {
		t.Fatal("expired loaded certificate admitted")
	}
}

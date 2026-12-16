package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Source fixtures only. No external controller or native rejoin is exercised.
func TestHAReviewedRejoinBaselineAndTransfer(t *testing.T) {
	now := time.Unix(1800000000, 0)
	digest := strings.Repeat("a", 64)
	cert := strings.Repeat("b", 64)
	e := &haAdmissionEvidence{RuntimeSHA: digest, validFrom: now.Add(-time.Hour), validUntil: now.Add(time.Hour), Sites: []haAdmissionSite{{Name: "shop", RulesSHA: digest, ChainSHA: []string{cert}}}}
	good := `{"version":1,"runtime_sha256":"` + digest + `"}`
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{good, true}, {strings.Replace(good, digest, cert, 1), false}, {strings.Replace(good, `"version":1`, `"version":2`, 1), false}, {strings.Replace(good, `"version":1`, `"version":1,"version":1`, 1), false}, {good + `{}`, false}, {`{}`, false},
	} {
		if haRejoinBaselineValid([]byte(tc.raw), e) != tc.want {
			t.Fatal("unexpected baseline outcome")
		}
	}
	rt := &runtimeState{cfg: Config{HA: HAConfig{Enabled: true, RequireExternalAdmission: true}, EngineMode: "On", Policies: []PolicyConfig{{Name: "base", RulesPath: "/private/local.rules", ParanoiaLevel: 2}}, Sites: []SiteConfig{{Name: "shop", Hostnames: []string{"shop.example"}, Pool: "pool", Policy: "base", TLSKey: "/private/local.key"}}}, haAdmission: e, ruleSnapshots: map[string]ruleSnapshot{"shop": {SHA: digest}}}
	if buildHAPolicyTransfer(rt, now) != nil {
		t.Fatal("uncommitted export")
	}
	rt.haAdmissionCommitted.Store(true)
	p := buildHAPolicyTransfer(rt, now)
	if p == nil || len(p.Sites) != 1 || p.Sites[0].ChainSHA[0] != cert {
		t.Fatal("missing captured site evidence")
	}
	raw, err := json.Marshal(p)
	if err != nil || strings.Contains(string(raw), "/private/") || strings.Contains(string(raw), "rules_path") {
		t.Fatal("local file path leaked")
	}
	rt.cfg.HA.SyncConfig = true
	if buildHAPolicyTransfer(rt, now) != nil {
		t.Fatal("remote sync mode exported")
	}
}

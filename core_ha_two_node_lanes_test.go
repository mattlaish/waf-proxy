package main

import (
	"fmt"
	"testing"
)

// Each typed peer lane carried over the real wire between two real nodes:
// the primary publishes one reviewed change through the shipping routes,
// the dispatcher selects the lane, and the secondary applies exactly it.
type haTwoLaneCase struct {
	name   string
	lane   int
	user   string
	mutate func(rt *runtimeState, p *reviewPolicySet)
	check  func(primary, secondary Config) error
	opt    func(*Config)
}

func haTwoLaneCases() []haTwoLaneCase {
	return []haTwoLaneCase{
		{"lane2-engine-modes", 2, "olivia",
			func(_ *runtimeState, p *reviewPolicySet) { p.EngineMode = "On"; p.Sites[0].EngineMode = "On" },
			func(pc, sc Config) error {
				if sc.EngineMode != "On" || sc.Sites[0].EngineMode != "On" {
					return fmt.Errorf("modes not applied: global=%q site=%q", sc.EngineMode, sc.Sites[0].EngineMode)
				}
				return nil
			}, nil},
		{"lane3-named-tuning", 3, "olivia",
			func(_ *runtimeState, p *reviewPolicySet) {
				p.Policies = append([]PolicyConfig(nil), p.Policies...)
				p.Policies[0].ParanoiaLevel = 2
			},
			func(pc, sc Config) error {
				if sc.Policies[0].ParanoiaLevel != 2 || sc.Policies[0].RulesPath != pc.Policies[0].RulesPath {
					return fmt.Errorf("tuning not applied: paranoia=%d", sc.Policies[0].ParanoiaLevel)
				}
				return nil
			}, nil},
		{"lane4-routing", 4, "adele",
			func(_ *runtimeState, p *reviewPolicySet) {
				r := *p.Routing
				r.Pools = append([]reviewPoolTraffic(nil), r.Pools...)
				r.Pools[0].LBMethod = "least_conn"
				p.Routing = &r
			},
			func(pc, sc Config) error {
				if sc.Pools[0].LBMethod != "least_conn" {
					return fmt.Errorf("routing not applied: %q", sc.Pools[0].LBMethod)
				}
				return nil
			}, nil},
		{"lane5-rule-version", 5, "adele",
			func(rt *runtimeState, p *reviewPolicySet) {
				cur := rt.cfg
				prev := rt.ruleSnapshots[cur.Sites[0].Name]
				next := e012VersionSnapshot(prev.Text + "SecRule REQUEST_URI \"@contains lanefive\" \"id:9201,phase:1,deny,log\"\n")
				raw := e012VersionEvidence(prev, next)
				p.Sites[0].RuleVersion = &siteRuleVersion{Current: next, Previous: prev, ContextSHA: ruleContext(cur, cur.Sites[0]),
					ReportSHA: reviewHash([]byte(raw)), Report: raw, Action: "update"}
			},
			func(pc, sc Config) error {
				if sc.Sites[0].RuleVersion == nil || pc.Sites[0].RuleVersion == nil || sc.Sites[0].RuleVersion.Current.SHA != pc.Sites[0].RuleVersion.Current.SHA {
					return fmt.Errorf("rule version not applied")
				}
				return nil
			}, nil},
		{"lane6-topology", 6, "adele",
			func(_ *runtimeState, p *reviewPolicySet) {
				t := *p.Topology
				t.Nodes = append(append([]NodeConfig(nil), t.Nodes...), NodeConfig{Name: "app2", Host: "127.0.0.2"})
				p.Topology = &t
			},
			func(pc, sc Config) error {
				if len(sc.Nodes) != 2 || sc.Nodes[1].Name != "app2" || sc.Nodes[1].Host != "127.0.0.2" {
					return fmt.Errorf("topology not applied: %+v", sc.Nodes)
				}
				return nil
			}, nil},
		{"lane7-runtime-timeouts", 7, "olivia",
			func(_ *runtimeState, p *reviewPolicySet) {
				rs := *p.RuntimeSettings
				rs.ReadTimeoutSec += 7
				rs.BackendTimeoutSec += 3
				p.RuntimeSettings = &rs
			},
			func(pc, sc Config) error {
				if sc.ReadTimeoutSec != pc.ReadTimeoutSec || sc.BackendTimeoutSec != pc.BackendTimeoutSec {
					return fmt.Errorf("timeouts differ: primary %d/%d secondary %d/%d", pc.ReadTimeoutSec, pc.BackendTimeoutSec, sc.ReadTimeoutSec, sc.BackendTimeoutSec)
				}
				return nil
			}, nil},
		{name: "lane8-upload-policy", lane: 8, user: "adele",
			opt: func(c *Config) {
				c.UploadScanning = &uploadScanningConfig{Site: c.Sites[0].Name, Socket: "/run/clamav/clamd.ctl", UID: 997, ReviewManaged: true,
					ApprovedLocalContract: true, MaxBytes: 1024, TimeoutSeconds: 10, MaxSignatureAgeHours: 48, Quarantine: true, QuarantineTTLSeconds: 600}
				c.Sites[0].UploadPolicy = &uploadSitePolicy{Mode: "ENFORCE", MaxBytes: 512, TimeoutSeconds: 10}
			},
			mutate: func(_ *runtimeState, p *reviewPolicySet) {
				p.Sites[0].UploadPolicy = &uploadSitePolicy{Mode: "OFF", MaxBytes: 256, TimeoutSeconds: 5, Quarantine: true, QuarantineTTLSeconds: 300}
			},
			check: func(pc, sc Config) error {
				if sc.Sites[0].UploadPolicy == nil || *sc.Sites[0].UploadPolicy != *pc.Sites[0].UploadPolicy || sc.Sites[0].UploadPolicy.Mode != "OFF" {
					return fmt.Errorf("upload policy not applied: %+v", sc.Sites[0].UploadPolicy)
				}
				if sc.UploadScanning == nil || sc.UploadScanning.Socket != "/run/clamav/clamd.ctl" {
					return fmt.Errorf("secondary scanner boundary changed")
				}
				if pc.Sites[0].UploadPolicy.Mode != "OFF" {
					return fmt.Errorf("primary did not apply its own change")
				}
				return nil
			}},
	}
}

func TestR33HATwoNodeLanesOverTheWire(t *testing.T) {
	for _, tc := range haTwoLaneCases() {
		t.Run(tc.name, func(t *testing.T) {
			pair := haTwoNodePairWith(t, "", tc.opt)
			pri, sec := pair.primary, pair.secondary
			secBefore := sec.a.srv.rt.Load().cfg
			rt := pri.a.srv.rt.Load()
			id := haTwoPublishAs(t, pri, tc.user, func(p *reviewPolicySet) { tc.mutate(rt, p) })
			want := fmt.Sprintf("confirmed/v%d", tc.lane)
			if !haTwoWait(func() bool { return haTwoSenderState(t, pri, id) == want }) {
				t.Fatalf("sender state %q, want %s", haTwoSenderState(t, pri, id), want)
			}
			pc, sc := pri.a.srv.rt.Load().cfg, sec.a.srv.rt.Load().cfg
			if err := tc.check(pc, sc); err != nil {
				t.Fatal(err)
			}
			if sc.HA != secBefore.HA || sc.Sites[0].Listen != secBefore.Sites[0].Listen || len(sc.Users) != len(secBefore.Users) {
				t.Fatal("secondary node-local state changed")
			}
			if haPeerCurrent(pri.a.srv.rt.Load(), tc.lane) != haPeerCurrent(sec.a.srv.rt.Load(), tc.lane) {
				t.Fatal("nodes disagree on the lane digest after confirmation")
			}
			if !haTwoAuditHas(sec, "ha_peer.applied") || !haTwoAuditHas(pri, "ha_peer.confirmed") {
				t.Fatal("audit trail incomplete")
			}
			if tc.lane == haPeerUploadVersion {
				// Both nodes drained for the mode change and then resumed admission.
				for name, n := range map[string]*haTwoNode{"primary": pri, "secondary": sec} {
					g := n.a.srv.uploadGate.forSite(sc.Sites[0].Name)
					if g == nil || g.drain == nil {
						t.Fatalf("%s upload gate missing", name)
					}
					if held, active := g.drain.observe(); held || active != 0 {
						t.Fatalf("%s upload admission still held after apply (held=%v active=%d)", name, held, active)
					}
				}
			}
		})
	}
}

// Owner decision 2026-12-23: OFF means no scanning at any time. A node that
// starts with OFF set directly in its config serves at once (no startup
// hold), and a reviewed OFF -> ENFORCE change still works on both nodes.
func TestR33HATwoNodeUploadOffAtStartupServesAndCanEnforce(t *testing.T) {
	pair := haTwoNodePairWith(t, "", func(c *Config) {
		c.UploadScanning = &uploadScanningConfig{Site: c.Sites[0].Name, Socket: "/run/clamav/clamd.ctl", UID: 997, ReviewManaged: true,
			ApprovedLocalContract: true, MaxBytes: 1024, TimeoutSeconds: 10, MaxSignatureAgeHours: 48}
		c.Sites[0].UploadPolicy = &uploadSitePolicy{Mode: "OFF", MaxBytes: 512, TimeoutSeconds: 10}
	})
	pri, sec := pair.primary, pair.secondary
	site := pri.a.srv.rt.Load().cfg.Sites[0].Name
	for name, n := range map[string]*haTwoNode{"primary": pri, "secondary": sec} {
		g := n.a.srv.uploadGate.forSite(site)
		if g == nil || g.drain == nil {
			t.Fatalf("%s upload gate missing", name)
		}
		if held, _ := g.drain.observe(); held {
			t.Fatalf("%s: site held at startup although upload scanning is OFF", name)
		}
		if runtimeUploadGate(g, n.a.srv.rt.Load().cfg.Sites[0].UploadPolicy) != nil {
			t.Fatalf("%s: OFF site still scans uploads", name)
		}
	}
	id := haTwoPublishAs(t, pri, "adele", func(p *reviewPolicySet) {
		p.Sites[0].UploadPolicy = &uploadSitePolicy{Mode: "ENFORCE", MaxBytes: 512, TimeoutSeconds: 10}
	})
	if !haTwoWait(func() bool { return haTwoSenderState(t, pri, id) == "confirmed/v8" }) {
		t.Fatalf("OFF -> ENFORCE not confirmed: %q", haTwoSenderState(t, pri, id))
	}
	for name, n := range map[string]*haTwoNode{"primary": pri, "secondary": sec} {
		if p := n.a.srv.rt.Load().cfg.Sites[0].UploadPolicy; p == nil || p.Mode != "ENFORCE" {
			t.Fatalf("%s did not switch to ENFORCE: %+v", name, p)
		}
		if held, active := n.a.srv.uploadGate.forSite(site).drain.observe(); held || active != 0 {
			t.Fatalf("%s left held after the transition", name)
		}
	}
}

package main

import "reflect"

// HA peer lane 7: reviewed shared runtime settings.
//
// Listener read/idle timeouts, the backend timeout and passive discovery are
// shared protection intent (they are part of sharedConfigForPeer and the HA
// digest), but no typed lane carried them, so a reviewed change to them was
// refused on an HA pair. This lane replicates exactly those four values.
//
// The two durable ingress switches in the same review form
// (durable_notification_ingress, durable_security_history_ingress) select
// node-local storage behaviour and remain standalone-only.
const haPeerRuntimeVersion = 7

type haPeerRuntime struct {
	ReadTimeoutSec          int  `json:"read_timeout_sec"`
	IdleTimeoutSec          int  `json:"idle_timeout_sec"`
	BackendTimeoutSec       int  `json:"backend_timeout_sec"`
	PassiveDiscoveryEnabled bool `json:"passive_discovery_enabled"`
}

func haPeerRuntimeOf(c Config) *haPeerRuntime {
	return &haPeerRuntime{c.ReadTimeoutSec, c.IdleTimeoutSec, c.BackendTimeoutSec, c.PassiveDiscoveryEnabled}
}

func haPeerSetRuntime(c *Config, r haPeerRuntime) {
	c.ReadTimeoutSec, c.IdleTimeoutSec, c.BackendTimeoutSec, c.PassiveDiscoveryEnabled =
		r.ReadTimeoutSec, r.IdleTimeoutSec, r.BackendTimeoutSec, r.PassiveDiscoveryEnabled
}

func haPeerValidRuntime(r *haPeerRuntime) bool {
	return r != nil && validateListenerTimeouts(r.ReadTimeoutSec, r.IdleTimeoutSec, r.BackendTimeoutSec, false) == nil
}

// haPeerRuntimeOnly reports whether after differs from before only in the
// four shared runtime settings, with at least one real change, on an
// unchanged site inventory without temporary exceptions.
func haPeerRuntimeOnly(before, after Config) bool {
	if !haPeerLaneConfig(before.HA) || before.HA != after.HA || len(before.Sites) == 0 || len(before.Sites) > 128 ||
		reflect.DeepEqual(haPeerRuntimeOf(before), haPeerRuntimeOf(after)) || !haPeerValidRuntime(haPeerRuntimeOf(after)) {
		return false
	}
	for _, s := range before.Sites {
		if s.TemporaryException != nil {
			return false
		}
	}
	a, e1 := cloneConfig(before)
	b, e2 := cloneConfig(after)
	if e1 != nil || e2 != nil {
		return false
	}
	haPeerSetRuntime(&b, *haPeerRuntimeOf(a))
	return reflect.DeepEqual(a, b)
}

// haPeerValidRuntimeRow: the first row carries the runtime values, later rows
// carry none, and no other lane's extension appears anywhere.
func haPeerValidRuntimeRow(i int, row haPeerPage) bool {
	if row.SiteMode != nil || row.GlobalMode != nil || row.Profiles != nil || row.PolicyTuning != nil ||
		row.Routing != nil || row.Topology != nil || row.RuleVersion != nil || row.RulesSHA != "" {
		return false
	}
	if i == 0 {
		return haPeerValidRuntime(row.Runtime)
	}
	return row.Runtime == nil
}

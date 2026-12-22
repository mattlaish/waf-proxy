package main

import (
	"encoding/json"
	"errors"
	"reflect"
)

// The optional nested projection is backward compatible with historical
// canonical review snapshots. Omission preserves all current values. It
// deliberately excludes topology, arbitrary rule paths, secrets and HA.
type reviewRuntimeSettings struct {
	ReadTimeoutSec                int   `json:"read_timeout_sec"`
	IdleTimeoutSec                int   `json:"idle_timeout_sec"`
	BackendTimeoutSec             int   `json:"backend_timeout_sec"`
	PassiveDiscoveryEnabled       bool  `json:"passive_discovery_enabled"`
	DurableNotificationIngress    bool  `json:"durable_notification_ingress"`
	DurableSecurityHistoryIngress *bool `json:"durable_security_history_ingress,omitempty"`
}

func (v *reviewRuntimeSettings) UnmarshalJSON(raw []byte) error {
	if !exactScopeFields(raw, "read_timeout_sec", "idle_timeout_sec", "backend_timeout_sec", "passive_discovery_enabled", "durable_notification_ingress") && !exactScopeFields(raw, "read_timeout_sec", "idle_timeout_sec", "backend_timeout_sec", "passive_discovery_enabled", "durable_notification_ingress", "durable_security_history_ingress") {
		return errors.New("complete runtime settings required")
	}
	type plain reviewRuntimeSettings
	var out plain
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	*v = reviewRuntimeSettings(out)
	return nil
}
func reviewedRuntimeSettings(c Config) *reviewRuntimeSettings {
	return &reviewRuntimeSettings{c.ReadTimeoutSec, c.IdleTimeoutSec, c.BackendTimeoutSec, c.PassiveDiscoveryEnabled, c.Notify.DurableIngress, &c.DurableSecurityHistoryIngress}
}
func reviewedRuntimeSettingsChanged(a, b Config) bool {
	return !reflect.DeepEqual(reviewedRuntimeSettings(a), reviewedRuntimeSettings(b))
}
func applyReviewedRuntimeSettings(current Config, target *Config, next reviewPolicySet) error {
	if next.RuntimeSettings == nil || reflect.DeepEqual(next.RuntimeSettings, reviewedRuntimeSettings(current)) {
		return nil
	}
	before := policyProjection(current)
	// An isolated settings review cannot combine with policy/rule/exception
	// changes. Existing rule pins are required by the normal apply authority.
	if next.EngineMode != before.EngineMode || !reflect.DeepEqual(next.Policies, before.Policies) || !reflect.DeepEqual(next.Sites, before.Sites) {
		return errors.New("runtime settings change must be isolated")
	}
	// On an HA pair only the shared values (timeouts, passive discovery) may
	// change; they replicate through HA peer lane 7. The durable ingress
	// switches select node-local storage behaviour and stay standalone-only.
	if current.HA.Enabled {
		if !haPeerLaneConfig(current.HA) {
			return errors.New("runtime settings on HA require typed peer transactions")
		}
		v := next.RuntimeSettings
		if v.DurableNotificationIngress != current.Notify.DurableIngress ||
			(v.DurableSecurityHistoryIngress != nil && *v.DurableSecurityHistoryIngress != current.DurableSecurityHistoryIngress) {
			return errors.New("durable ingress settings are standalone-only")
		}
	}
	for _, site := range current.Sites {
		if site.TemporaryException != nil {
			return errors.New("runtime settings require no configured temporary exception")
		}
	}
	v := next.RuntimeSettings
	if err := validateListenerTimeouts(v.ReadTimeoutSec, v.IdleTimeoutSec, v.BackendTimeoutSec, false); err != nil {
		return err
	}
	target.ReadTimeoutSec = v.ReadTimeoutSec
	target.IdleTimeoutSec = v.IdleTimeoutSec
	target.BackendTimeoutSec = v.BackendTimeoutSec
	target.PassiveDiscoveryEnabled = v.PassiveDiscoveryEnabled
	target.Notify.DurableIngress = v.DurableNotificationIngress
	if v.DurableSecurityHistoryIngress != nil {
		target.DurableSecurityHistoryIngress = *v.DurableSecurityHistoryIngress
	}
	return nil
}

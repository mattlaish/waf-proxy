package main

import (
	"encoding/json"
	"net/http"
	"time"
)

// Fleet inventory is a local, authenticated metadata projection. It is not a
// registration service, heartbeat, external attestation or remote write path.
func (a *adminServer) handleFleetInventory(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if !a.reviewIdentity(r, roleReviewer) {
		http.Error(w, "named global OIDC MFA reviewer required", 403)
		return
	}
	rt := s.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	config, e1 := json.Marshal(rt.cfg)
	policy, e2 := json.Marshal(policyProjection(rt.cfg))
	if e1 != nil || e2 != nil {
		http.Error(w, "inventory unavailable", 503)
		return
	}
	health := "ALL_REPORTED_UP_NOT_QUALIFIED"
	if len(rt.pools) == 0 {
		health = "UNKNOWN"
	}
	for _, p := range rt.pools {
		if p == nil || len(p.members) == 0 || (p.monitor.Type != "tcp" && p.monitor.Type != "http") {
			if health != "REPORTED_DOWN" {
				health = "UNKNOWN"
			}
			continue
		}
		if p.healthyCount() != len(p.members) {
			health = "REPORTED_DOWN"
		}
	}
	auditState, _ := a.audit.persistenceStats()["state"].(string)
	// Never project the complete config, policy content, raw audit errors,
	// backend addresses, token, or proposal author.
	p := a.review
	own := p.Author != "" && p.Author == who(r).user
	pending := p.State == "pending" && time.Now().Before(p.Expires)
	writeJSON(w, map[string]any{
		"schema":  "waf.fleet.inventory.v1",
		"version": buildVersion, "commit": buildCommit,
		"config_sha256": reviewHash(config), "policy_sha256": reviewHash(policy),
		"health": health, "health_qualified": false,
		"audit_state": auditState, "ha_enabled": rt.cfg.HA.Enabled,
		"review": map[string]any{"version": p.Version, "base_sha256": p.Base, "target_sha256": p.Target,
			"state": p.State, "pending": pending, "own": own, "emergency": p.Emergency != nil,
			"can_apply": pending && own && p.Emergency == nil && a.reviewIdentity(r, roleOperator)},
		"package_lifecycle": "LOCAL_GUARDED_ONLY", "central_dependency": false,
	})
}

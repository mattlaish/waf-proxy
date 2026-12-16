package main

import (
	"encoding/json"
	"net/http"
	"reflect"
	"time"
)

// Only the established policy projection's editable policy fields. No topology,
// credentials, runtime settings, new site generation, or emergency authority.
const fleetDraftLimit = 1 << 20

type fleetPolicyDraft struct {
	EngineMode string             `json:"engine_mode"`
	Policies   []PolicyConfig     `json:"policies"`
	Sites      []reviewSitePolicy `json:"sites"`
}

func fleetEditable(c Config) fleetPolicyDraft {
	p := policyProjection(c)
	return fleetPolicyDraft{p.EngineMode, p.Policies, p.Sites}
}
func fleetTargetMatches(policy, config string, after, target []byte) bool {
	return policy == "" && config == "" || scopeDigest(policy) && scopeDigest(config) && policy == reviewHash(after) && config == reviewHash(target)
}

type fleetPrepareRequest struct {
	Version    string            `json:"version"`
	Commit     string            `json:"commit"`
	BaseConfig string            `json:"base_config_sha256"`
	BasePolicy string            `json:"base_policy_sha256"`
	Draft      *fleetPolicyDraft `json:"draft,omitempty"`
}
type fleetPrepareReply struct {
	Schema       string          `json:"schema"`
	Version      string          `json:"version"`
	Commit       string          `json:"commit"`
	BaseConfig   string          `json:"base_config_sha256"`
	BasePolicy   string          `json:"base_policy_sha256"`
	Before       json.RawMessage `json:"before"`
	After        json.RawMessage `json:"after,omitempty"`
	TargetConfig string          `json:"target_config_sha256,omitempty"`
	TargetPolicy string          `json:"target_policy_sha256,omitempty"`
}

// A separately authorized, non-staging calculation against the exact active
// node. Only the bounded audit observation is persisted. Never opens the review
// journal, creates a proposal, changes the config or prepares a runtime.
func (a *adminServer) handleFleetPolicyPrepare(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || !a.reviewIdentity(r, roleOperator) {
		http.Error(w, "forbidden", 403)
		return
	}
	var req fleetPrepareRequest
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "invalid query", 400)
		return
	}
	if !reviewJSON(w, r, &req, fleetDraftLimit+4096) {
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.reviewIdentity(r, roleOperator) {
		http.Error(w, "forbidden", 403)
		return
	}
	rt := a.srv.rt.Load()
	if rt == nil || rt.cfg.HA.Enabled || a.audit.persistenceStats()["state"] != "ready" || a.review.State == "pending" || a.review.Emergency != nil {
		http.Error(w, "preparation unavailable", 503)
		return
	}
	switch a.review.State {
	case "", "applied", "withdrawn", "rejected", "replaced":
	default:
		http.Error(w, "prior review unresolved", 503)
		return
	}
	base, e1 := json.Marshal(rt.cfg)
	policy, e2 := json.Marshal(policyProjection(rt.cfg))
	before, e3 := json.Marshal(fleetEditable(rt.cfg))
	if e1 != nil || e2 != nil || e3 != nil || len(before) > fleetDraftLimit || len(policy) > stagePreparationProjectionLimit {
		http.Error(w, "projection unavailable", 503)
		return
	}
	if req.Version != buildVersion || req.Commit != buildCommit || req.BaseConfig != reviewHash(base) || req.BasePolicy != reviewHash(policy) {
		http.Error(w, "base changed", 409)
		return
	}
	out := fleetPrepareReply{Schema: "waf.fleet.policy-prepare.v1", Version: buildVersion, Commit: buildCommit, BaseConfig: req.BaseConfig, BasePolicy: req.BasePolicy, Before: before}
	if req.Draft != nil {
		// Existing site identities and exception/rule custody remain node-local.
		old := fleetEditable(rt.cfg)
		if len(req.Draft.Sites) != len(old.Sites) {
			http.Error(w, "site inventory refused", 422)
			return
		}
		for i, site := range req.Draft.Sites {
			if site.Name != old.Sites[i].Name || !reflect.DeepEqual(site.TemporaryException, old.Sites[i].TemporaryException) || !reflect.DeepEqual(site.RuleVersion, old.Sites[i].RuleVersion) {
				http.Error(w, "special review requires node-local workflow", 422)
				return
			}
		}
		p := reviewPolicySet{EngineMode: req.Draft.EngineMode, Policies: req.Draft.Policies, Sites: req.Draft.Sites}
		c, ok := a.checkedReviewCandidate(w, r, rt, p, nil, time.Now())
		if !ok {
			return
		}
		after, e1 := json.Marshal(policyProjection(c))
		target, e2 := json.Marshal(c)
		edit, e3 := json.Marshal(fleetEditable(c))
		if e1 != nil || e2 != nil || e3 != nil || len(edit) > fleetDraftLimit || len(after) > stagePreparationProjectionLimit || reviewHash(target) == out.BaseConfig || reviewHash(after) == out.BasePolicy {
			http.Error(w, "no bounded reviewable change", 422)
			return
		}
		out.After = edit
		out.TargetConfig = reviewHash(target)
		out.TargetPolicy = reviewHash(after)
	}
	// Record only exact digests, not policy content or credentials. Audit
	// admission is checked before returning any projection to the workstation.
	if !a.audit.add(who(r).user, "fleet.policy_prepare", "base="+out.BaseConfig+" base_policy="+out.BasePolicy+" target="+out.TargetConfig+" target_policy="+out.TargetPolicy) {
		http.Error(w, "durable audit unavailable", 503)
		return
	}
	writeJSON(w, out)
}

const stagePreparationProjectionLimit = 4 << 20

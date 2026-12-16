//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
)

// Stage is distinct from apply. Each node receives only its explicitly pinned
// policy projection through the existing node-local review submission authority.
// It never replaces an active pending proposal, sends a decision or resumes.
const stageFileLimit = 4 << 20
const stageAggregateLimit = 16 << 20

type stageSpec struct {
	Prepared     bool   `json:"independent_preparation,omitempty"`
	PolicyFile   string `json:"policy_file"`
	PolicySHA    string `json:"policy_sha256"`
	TargetPolicy string `json:"expected_target_policy_sha256"`
	TargetConfig string `json:"expected_target_config_sha256"`
}

func validStageSpec(n node) bool {
	s := n.Stage
	return s != nil && filepath.IsAbs(s.PolicyFile) && filepath.Clean(s.PolicyFile) == s.PolicyFile && s.PolicyFile != n.TokenFile && hex64.MatchString(s.PolicySHA) && hex64.MatchString(s.TargetPolicy) && hex64.MatchString(s.TargetConfig) && s.TargetConfig != n.ExpectedConfig && s.TargetPolicy != n.ExpectedPolicy
}
func loadStagePolicies(p plan) (map[string][]byte, error) {
	out := make(map[string][]byte, len(p.Nodes))
	total := 0
	for _, n := range p.Nodes {
		if n.Proposal != nil || !validStageSpec(n) {
			return nil, errors.New("stage-only plan required")
		}
		for _, peer := range p.Nodes {
			if n.Stage.PolicyFile == peer.TokenFile {
				return nil, errors.New("policy cannot be a credential file")
			}
		}
		b, e := privateRead(n.Stage.PolicyFile, stageFileLimit)
		if e != nil || hash(b) != n.Stage.PolicySHA {
			return nil, errors.New("private policy digest mismatch")
		}
		trimmed := bytes.TrimSpace(b)
		d := json.NewDecoder(bytes.NewReader(trimmed))
		d.UseNumber()
		if len(trimmed) == 0 || trimmed[0] != '{' || jsonTree(d, 0) != nil || d.Decode(new(any)) != io.EOF {
			return nil, errors.New("invalid policy projection")
		}
		total += len(b)
		if total > stageAggregateLimit {
			return nil, errors.New("aggregate policy limit")
		}
		out[n.ID] = b
	}
	return out, nil
}
func stagePreflight(n node, v inventory) bool {
	if !validStageSpec(n) || n.Proposal != nil || v.HA || v.Audit != "ready" || v.Health != "ALL_REPORTED_UP_NOT_QUALIFIED" || v.Version != n.ExpectedVersion || v.Commit != n.ExpectedCommit || v.Config != n.ExpectedConfig || v.Policy != n.ExpectedPolicy || v.Review.Pending || v.Review.Emergency {
		return false
	}
	// Do not stage through unresolved or unknown prior review states. Expired
	// pending records are left to the node-local handler's expiry authority.
	switch v.Review.State {
	case "", "pending", "applied", "withdrawn", "rejected", "replaced":
		return true
	}
	return false
}
func stageReadback(n node, v inventory, p proposal) bool {
	return validStageSpec(n) && !v.HA && v.Audit == "ready" && v.Health == "ALL_REPORTED_UP_NOT_QUALIFIED" && v.Version == n.ExpectedVersion && v.Commit == n.ExpectedCommit && v.Config == n.ExpectedConfig && v.Policy == n.ExpectedPolicy && v.Review.Pending && v.Review.Own && v.Review.CanApply && !v.Review.Emergency && v.Review.State == "pending" && v.Review.Version == p.Version && v.Review.Base == p.Base && v.Review.Target == p.Target
}
func parseStageResponse(n node, raw []byte) (proposal, error) {
	var v struct {
		Version   string          `json:"version"`
		Base      string          `json:"base_sha256"`
		Target    string          `json:"target_sha256"`
		Author    string          `json:"author"`
		Expires   string          `json:"expires_at"`
		State     string          `json:"state"`
		Before    json.RawMessage `json:"before"`
		After     json.RawMessage `json:"after"`
		Emergency json.RawMessage `json:"emergency,omitempty"`
	}
	if !validStageSpec(n) || strict(raw, &v) != nil || !hex32.MatchString(v.Version) || v.State != "pending" || v.Base != n.ExpectedConfig || v.Target != n.Stage.TargetConfig || len(v.Emergency) != 0 || len(v.After) == 0 || hash(v.After) != n.Stage.TargetPolicy {
		return proposal{}, errors.New("staged proposal uncertain or target mismatch")
	}
	return proposal{Version: v.Version, Base: v.Base, Target: v.Target}, nil
}
func submitStage(n node, token string, policy []byte) (proposal, error) {
	if !validStageSpec(n) || hash(policy) != n.Stage.PolicySHA {
		return proposal{}, errors.New("stage policy changed")
	}
	// No replacement, emergency, or apply fields can be supplied by the plan.
	in := struct {
		Base                 string          `json:"base_sha256"`
		Policy               json.RawMessage `json:"policy"`
		ExpectedTargetPolicy string          `json:"expected_target_policy_sha256,omitempty"`
		ExpectedTargetConfig string          `json:"expected_target_config_sha256,omitempty"`
	}{Base: n.ExpectedConfig, Policy: policy}
	if n.Stage.Prepared {
		in.ExpectedTargetPolicy = n.Stage.TargetPolicy
		in.ExpectedTargetConfig = n.Stage.TargetConfig
	}
	b, e := json.Marshal(in)
	if e != nil {
		return proposal{}, e
	}
	raw, e := request(n, token, http.MethodPost, stagePath, b)
	if e != nil {
		return proposal{}, e
	}
	return parseStageResponse(n, raw)
}
func stagePlan(p plan, digest, root string, ts map[string]string, policies map[string][]byte, read func(node, string) (inventory, error), send func(node, string, []byte) (proposal, error)) (err error) {
	// Enforce exact pinned source bytes before creating any intent or sending.
	for _, n := range p.Nodes {
		if n.Proposal != nil || !validStageSpec(n) || hash(policies[n.ID]) != n.Stage.PolicySHA {
			return errors.New("stage contract unavailable")
		}
	}
	d, e := runDir(root, digest)
	if e != nil {
		return e
	}
	completed := 0
	defer func() {
		if err != nil {
			_ = record(d, "paused.json", map[string]any{"state": "STAGE_PAUSED_RECONCILE_OFFLINE", "completed_readbacks": completed, "selected": len(p.Nodes), "at_utc": now()})
		}
	}()
	selected := make([]map[string]any, 0, len(p.Nodes))
	for i, n := range p.Nodes {
		selected = append(selected, map[string]any{"index": i, "batch": i / p.BatchSize, "node": n.ID, "origin": n.Origin, "leaf_sha256": n.Cert, "expected_version": n.ExpectedVersion, "expected_commit": n.ExpectedCommit, "expected_policy_sha256": n.ExpectedPolicy, "expected_config_sha256": n.ExpectedConfig, "policy_file_sha256": n.Stage.PolicySHA, "expected_target_policy_sha256": n.Stage.TargetPolicy, "expected_target_config_sha256": n.Stage.TargetConfig})
	}
	if e = record(d, "plan.json", map[string]any{"mode": "stage", "plan_sha256": digest, "batch_size": p.BatchSize, "nodes": selected, "at_utc": now()}); e != nil {
		return e
	}
	for start := 0; start < len(p.Nodes); start += p.BatchSize {
		end := min(start+p.BatchSize, len(p.Nodes))
		for i := start; i < end; i++ {
			n := p.Nodes[i]
			v, e := read(n, ts[n.ID])
			if e != nil || !stagePreflight(n, v) {
				_ = record(d, fmt.Sprintf("%02d-preflight-refused.json", i), result{Node: n.ID, State: "STAGE_PREFLIGHT_REFUSED", At: now()})
				return errors.New("stage batch paused before dispatch")
			}
		}
		for i := start; i < end; i++ {
			n := p.Nodes[i]
			v, e := read(n, ts[n.ID])
			if e != nil || !stagePreflight(n, v) {
				_ = record(d, fmt.Sprintf("%02d-preflight-refused.json", i), result{Node: n.ID, State: "STAGE_PREFLIGHT_REFUSED", At: now()})
				return errors.New("stage batch paused before dispatch")
			}
			if e = record(d, fmt.Sprintf("%02d-intent.json", i), summary(n, v, "STAGE_DISPATCH_INTENT")); e != nil {
				return errors.New("stage journal unavailable")
			}
			pr, e := send(n, ts[n.ID], policies[n.ID])
			if e != nil || !hex32.MatchString(pr.Version) || pr.Base != n.ExpectedConfig || pr.Target != n.Stage.TargetConfig {
				_ = record(d, fmt.Sprintf("%02d-outcome.json", i), result{Node: n.ID, State: "STAGE_DISPATCH_UNCERTAIN", At: now()})
				return errors.New("stage uncertain; do not retry")
			}
			after, e := read(n, ts[n.ID])
			if e != nil || !stageReadback(n, after, pr) {
				_ = record(d, fmt.Sprintf("%02d-outcome.json", i), result{Node: n.ID, State: "STAGED_READBACK_UNVERIFIED", Proposal: &pr, At: now()})
				return errors.New("stage readback unverified; do not retry")
			}
			out := summary(n, after, "NODE_STAGED_READBACK_MATCHED")
			out.Proposal = &pr
			if e = record(d, fmt.Sprintf("%02d-outcome.json", i), out); e != nil {
				return errors.New("stage outcome journal unavailable; do not retry")
			}
			completed++
		}
	}
	return record(d, "completion.json", map[string]any{"state": "ALL_SELECTED_NODE_STAGES_MATCHED_NOT_APPLIED", "completed": completed, "selected": len(p.Nodes), "fleet_atomic": false, "health_qualified": false, "activation_approved": false, "at_utc": now()})
}

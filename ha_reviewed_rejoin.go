package main

// E04.1: a portable, local-reviewed protection-intent transfer and a separate
// external baseline check. Neither is replication of live state or fencing.
import (
	"bytes"
	"encoding/json"
	"time"
)

const haTransferMaxBytes = 1 << 20

// The reference file is owned by the same trusted external root authority as
// the permit, but has an independent lifecycle: do not derive it from the
// joining node. It is a consistency pin, not authenticated peer provenance.
type haRejoinBaseline struct {
	Version    int    `json:"version"`
	RuntimeSHA string `json:"runtime_sha256"`
}

func haRejoinBaselineValid(raw []byte, e *haAdmissionEvidence) bool {
	if e == nil || !validHADigest(e.RuntimeSHA) || len(raw) == 0 || len(raw) > haExternalGrantMaxBytes {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 2 || fields["version"] == nil || fields["runtime_sha256"] == nil {
		return false
	}
	var b haRejoinBaseline
	return decodeHAJSON(bytes.NewReader(raw), &b) == nil && b.Version == 1 && b.RuntimeSHA == e.RuntimeSHA
}

func haRejoinBaselineMatches(rt *runtimeState) bool {
	if rt == nil || !rt.cfg.HA.RequireRejoinBaseline || rt.haAdmission == nil || !rt.haAdmissionCommitted.Load() {
		return false
	}
	raw, err := readHAExternalBaseline()
	return err == nil && haRejoinBaselineValid(raw, rt.haAdmission)
}

// Explicit portable data only. Do not transfer local paths, certificates,
// secrets, routing, profiles, managed rules, exceptions or runtime sessions.
type haTransferPolicy struct {
	Name                   string            `json:"name"`
	ParanoiaLevel          int               `json:"paranoia_level"`
	RequestBodyLimit       int               `json:"request_body_limit"`
	ResponseBodyInspection string            `json:"response_body_inspection"`
	ResponseBodyLimit      int               `json:"response_body_limit"`
	Exclusions             []PolicyExclusion `json:"exclusions"`
}
type haTransferSite struct {
	Name         string       `json:"name"`
	Hostnames    []string     `json:"hostnames"`
	Pool         string       `json:"pool"`
	Policy       string       `json:"policy"`
	PreserveHost bool         `json:"preserve_host"`
	RulesSHA     string       `json:"rules_sha256"`
	ChainSHA     []string     `json:"certificate_chain_sha256"`
	EngineMode   string       `json:"engine_mode"`
	PagePolicies []PagePolicy `json:"page_policies"`
}
type haPolicyTransfer struct {
	Version    int                `json:"version"`
	EngineMode string             `json:"engine_mode"`
	RuntimeSHA string             `json:"runtime_sha256"`
	Policies   []haTransferPolicy `json:"policies"`
	Sites      []haTransferSite   `json:"sites"`
}

// Called under existing review serialization. A held traffic permit is fine:
// an independently committed standby can prepare a local reviewed proposal.
// No transfer is made from an uncommitted or incompatible runtime.
func buildHAPolicyTransfer(rt *runtimeState, now time.Time) *haPolicyTransfer {
	if rt == nil || !rt.cfg.HA.Enabled || rt.cfg.HA.SyncConfig || !rt.cfg.HA.RequireExternalAdmission || !rt.haAdmissionCommitted.Load() || rt.haAdmission == nil || !validHADigest(rt.haAdmission.RuntimeSHA) || now.Before(rt.haAdmission.validFrom) || !now.Before(rt.haAdmission.validUntil) || len(rt.cfg.Sites) == 0 || len(rt.cfg.Sites) > 128 || len(rt.cfg.Policies) == 0 || len(rt.cfg.Policies) > 128 {
		return nil
	}
	p := &haPolicyTransfer{Version: 1, EngineMode: rt.cfg.EngineMode, RuntimeSHA: rt.haAdmission.RuntimeSHA}
	for _, x := range rt.cfg.Policies {
		p.Policies = append(p.Policies, haTransferPolicy{x.Name, x.ParanoiaLevel, x.RequestBodyLimit, x.ResponseBodyInspection, x.ResponseBodyLimit, x.Exclusions})
	}
	for _, s := range rt.cfg.Sites {
		if s.TemporaryException != nil || s.RuleVersion != nil {
			return nil
		}
		snap, ok := rt.ruleSnapshots[s.Name]
		if !ok || !validHADigest(snap.SHA) {
			return nil
		}
		var chain []string
		for _, evidence := range rt.haAdmission.Sites {
			if evidence.Name == s.Name && evidence.RulesSHA == snap.SHA {
				chain = evidence.ChainSHA
				break
			}
		}
		if len(chain) == 0 || len(chain) > 16 {
			return nil
		}
		for _, digest := range chain {
			if !validHADigest(digest) {
				return nil
			}
		}
		p.Sites = append(p.Sites, haTransferSite{s.Name, s.Hostnames, s.Pool, s.Policy, s.PreserveHost, snap.SHA, chain, s.EngineMode, s.PagePolicies})
	}
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > haTransferMaxBytes {
		return nil
	}
	return p
}

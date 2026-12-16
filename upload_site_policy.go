package main

import (
	"errors"
	"reflect"
	"time"
)

// Explicitly opted-in, site-scoped policy. The scanner identity, allowlist,
// signature freshness, global slots, custody cap and BLOCK failure mode stay
// under the original local startup contract. OFF is an explicitly reviewed or locally configured state.
type uploadSitePolicy struct {
	Mode                 string `json:"mode"`
	MaxBytes             int    `json:"max_bytes"`
	TimeoutSeconds       int    `json:"timeout_seconds"`
	Quarantine           bool   `json:"quarantine"`
	QuarantineTTLSeconds int    `json:"quarantine_ttl_seconds"`
}

type uploadSitePolicyRow struct {
	Site              string           `json:"site"`
	Policy            uploadSitePolicy `json:"policy"`
	MaxBytes          int              `json:"max_bytes_ceiling"`
	QuarantineAllowed bool             `json:"quarantine_allowed"`
	TTLSeconds        int              `json:"quarantine_ttl_ceiling"`
	Explicit          bool             `json:"explicit"`
	AdmissionHeld     bool             `json:"admission_held"`
	ActiveRequests    int              `json:"active_requests"`
}

func validateUploadSitePolicies(c Config) error {
	boot := c.UploadScanning
	allowed := map[string]bool{}
	if boot != nil && boot.ReviewManaged {
		names, err := uploadConfiguredSites(boot)
		if err != nil {
			return err
		}
		for _, name := range names {
			allowed[name] = true
		}
	}
	for _, s := range c.Sites {
		p := s.UploadPolicy
		if p == nil {
			continue
		}
		if !allowed[s.Name] || (p.Mode != "OFF" && p.Mode != "ENFORCE") || p.MaxBytes <= 0 || p.MaxBytes > boot.MaxBytes || p.TimeoutSeconds <= 0 || p.TimeoutSeconds > int(uploadGateTimeout/time.Second) || (!p.Quarantine && p.QuarantineTTLSeconds != 0) || (p.Quarantine && (!boot.Quarantine || p.QuarantineTTLSeconds <= 0 || p.QuarantineTTLSeconds > boot.QuarantineTTLSeconds)) {
			return errors.New("upload site policy exceeds approved local boundary")
		}
	}
	return nil
}

func uploadPolicyInventory(c Config) []uploadSitePolicyRow {
	out := make([]uploadSitePolicyRow, 0)
	boot := c.UploadScanning
	if boot == nil {
		return out
	}
	names, err := uploadConfiguredSites(boot)
	if err != nil {
		return out
	}
	for _, name := range names {
		for _, s := range c.Sites {
			if s.Name != name {
				continue
			}
			p := uploadSitePolicy{Mode: "ENFORCE", MaxBytes: boot.MaxBytes, TimeoutSeconds: int(uploadGateTimeout / time.Second), Quarantine: boot.Quarantine, QuarantineTTLSeconds: boot.QuarantineTTLSeconds}
			if s.UploadPolicy != nil {
				p = *s.UploadPolicy
			}
			out = append(out, uploadSitePolicyRow{Site: name, Policy: p, MaxBytes: boot.MaxBytes, QuarantineAllowed: boot.Quarantine, TTLSeconds: boot.QuarantineTTLSeconds, Explicit: s.UploadPolicy != nil})
		}
	}
	return out
}

func reviewUploadPolicyChanged(a, b Config) bool {
	old := map[string]*uploadSitePolicy{}
	for _, s := range a.Sites {
		if s.UploadPolicy != nil {
			old[s.Name] = s.UploadPolicy
		}
	}
	for _, s := range b.Sites {
		if !reflect.DeepEqual(old[s.Name], s.UploadPolicy) {
			return true
		}
		delete(old, s.Name)
	}
	return len(old) != 0
}

// Do not silently remove an explicit contract when an older client omits it.
// Explicit mode transitions use the existing admin-only review path and
// cross-runtime admission drain. All policy edits remain isolated.
func reviewUploadPolicyChanges(a, b Config) error {
	if !reviewUploadPolicyChanged(a, b) {
		return nil
	}
	if err := validateUploadSitePolicies(b); err != nil {
		return err
	}
	before, err := cloneConfig(a)
	if err != nil {
		return err
	}
	after, err := cloneConfig(b)
	if err != nil {
		return err
	}
	if len(before.Sites) != len(after.Sites) {
		return errors.New("upload review must be isolated")
	}
	for i := range before.Sites {
		old, next := &before.Sites[i], &after.Sites[i]
		if old.Name != next.Name {
			return errors.New("upload site identity changed")
		}
		if !reflect.DeepEqual(old.UploadPolicy, next.UploadPolicy) && next.UploadPolicy == nil {
			return errors.New("implicit upload policy reset requires offline review")
		}
		old.UploadPolicy = nil
		next.UploadPolicy = nil
	}
	if !reflect.DeepEqual(before, after) {
		return errors.New("upload review must be isolated")
	}
	return nil
}

func runtimeUploadGate(boot *uploadScanGate, p *uploadSitePolicy) *uploadScanGate {
	if boot == nil || p == nil {
		return boot
	}
	if p.Mode != "ENFORCE" {
		return nil
	}
	copyPolicy := *p
	return &uploadScanGate{site: boot.site, drain: boot.drain, scanner: boot.scanner, slot: boot.slot, failure: boot.failure, limits: &copyPolicy}
}
func (g *uploadScanGate) maxEntityBytes() int {
	if g.limits != nil {
		return g.limits.MaxBytes
	}
	return g.scanner.maxBytes
}
func (g *uploadScanGate) entityTimeout() time.Duration {
	if g.limits != nil {
		return time.Duration(g.limits.TimeoutSeconds) * time.Second
	}
	return uploadGateTimeout
}
func (g *uploadScanGate) effectiveFailurePolicy() uploadFailurePolicy {
	if g.limits != nil {
		return uploadFailurePolicy{mode: uploadBlock, quarantine: g.limits.Quarantine, ttl: time.Duration(g.limits.QuarantineTTLSeconds) * time.Second}
	}
	return g.failure.policy
}

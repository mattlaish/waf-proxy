package main

import (
	"errors"
	"reflect"
)

// Rotation uses a separately staged, content-addressed native pair. The API
// accepts only the leaf digest, never a caller-selected filesystem path or key.
// No certificate is issued, uploaded, overwritten or deleted by this operation.
func rotationMaterial(pin string) (string, string) {
	return "/etc/waf/tls/" + pin + ".crt", "/etc/waf/tls/" + pin + ".key"
}

func applyReviewedTLSRotation(current Config, target *Config, p reviewPolicySet) (bool, error) {
	before := policyProjection(current)
	if p.SiteInventory == nil {
		return false, nil
	}
	changed := -1
	for i, entry := range p.SiteInventory.Sites {
		if entry.TLSLeafSHA256 != before.SiteInventory.Sites[i].TLSLeafSHA256 {
			if changed >= 0 {
				return true, errors.New("one TLS rotation per review")
			}
			changed = i
		}
	}
	if changed < 0 {
		return false, nil
	}
	bad := func() (bool, error) { return true, errors.New("isolated native TLS rotation refused") }
	if current.HA.Enabled || !nativeLifecycleAllowed(current) || !current.reviewExceptionRuntimeAllowed() || validateSiteLifecycleState(current) != nil {
		return bad()
	}
	for _, s := range current.Sites {
		if s.TemporaryException != nil {
			return bad()
		}
	}
	old := current.Sites[changed]
	pin := p.SiteInventory.Sites[changed].TLSLeafSHA256
	if old.TLSLeafSHA256 == "" || !scopeDigest(pin) || old.ManageIP || old.TLSKeyProvider.Configured() {
		return bad()
	}
	cert, key := rotationMaterial(pin)
	if cert == old.TLSCert || key == old.TLSKey {
		return bad()
	}
	// Only the selected leaf and its deterministic staged paths may change.
	next := old
	next.TLSLeafSHA256, next.TLSCert, next.TLSKey = pin, cert, key
	target.Sites[changed] = next
	expected := policyProjection(*target)
	if !reflect.DeepEqual(p, expected) {
		return bad()
	}
	return true, validateSiteLifecycleState(*target)
}

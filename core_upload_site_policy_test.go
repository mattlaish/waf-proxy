package main

import (
	"net/http"
	"testing"
	"time"
)

// Deferred source fixtures only. They do not qualify a live engine or review.
func TestE11ReviewedUploadSitePolicyBoundary(t *testing.T) {
	c := Config{UploadScanning: &uploadScanningConfig{Site: "alpha", ReviewManaged: true, MaxBytes: 1024, Quarantine: true, QuarantineTTLSeconds: 600}, Sites: []SiteConfig{{Name: "alpha", UploadPolicy: &uploadSitePolicy{Mode: "OFF", MaxBytes: 512, TimeoutSeconds: 10}}, {Name: "other"}}}
	if err := validateUploadSitePolicies(c); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		mutate  func(*Config)
		allowed bool
	}{
		{"enable", func(v *Config) { v.Sites[0].UploadPolicy.Mode = "ENFORCE" }, true},
		{"legacy omitted explicit", func(v *Config) { v.Sites[0].UploadPolicy = nil }, false},
		{"not allowlisted", func(v *Config) {
			v.Sites[1].UploadPolicy = &uploadSitePolicy{Mode: "ENFORCE", MaxBytes: 1, TimeoutSeconds: 1}
		}, false},
		{"larger than ceiling", func(v *Config) { v.Sites[0].UploadPolicy.Mode = "ENFORCE"; v.Sites[0].UploadPolicy.MaxBytes = 1025 }, false},
		{"unapproved custody", func(v *Config) {
			v.Sites[0].UploadPolicy.Mode = "ENFORCE"
			v.Sites[0].UploadPolicy.Quarantine = true
			v.Sites[0].UploadPolicy.QuarantineTTLSeconds = 601
		}, false},
		{"mixed edit", func(v *Config) { v.Sites[0].UploadPolicy.Mode = "ENFORCE"; v.Sites[1].Pool = "other" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next, err := cloneConfig(c)
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(&next)
			if (reviewUploadPolicyChanges(c, next) == nil) != tc.allowed {
				t.Fatal("unexpected policy admission")
			}
		})
	}
	enabled, err := cloneConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	enabled.Sites[0].UploadPolicy.Mode = "ENFORCE"
	if reviewUploadPolicyChanges(enabled, c) != nil || !reviewAdminOnlyChanged(enabled, c) || !reviewAdminOnlyChanged(c, enabled) {
		t.Fatal("explicit deactivation or administrator authority")
	}
}
func TestE11ReviewedUploadRuntimePolicy(t *testing.T) {
	boot := e113Gate(t, uploadFailurePolicy{quarantine: true, ttl: time.Hour}, e113Engine(true, scannerClean), true)
	off := &uploadSitePolicy{Mode: "OFF", MaxBytes: 8, TimeoutSeconds: 1}
	if runtimeUploadGate(boot, off) != nil || runtimeUploadGate(boot, nil) != boot {
		t.Fatal("activation or legacy compatibility")
	}
	on := *off
	on.Mode = "ENFORCE"
	gate := runtimeUploadGate(boot, &on)
	if gate == boot || gate.slot != boot.slot || gate.scanner != boot.scanner || gate.failure != boot.failure || gate.maxEntityBytes() != 8 || gate.entityTimeout() != time.Second || gate.effectiveFailurePolicy().quarantine {
		t.Fatal("runtime policy or shared authority")
	}
	on.MaxBytes = 1024
	e113Request(t, gate, []byte("123456789"), "application/octet-stream", http.StatusRequestEntityTooLarge, uploadBlocked)
	e113Request(t, gate, []byte("fixture"), "application/octet-stream", http.StatusNoContent, uploadScanned)
}

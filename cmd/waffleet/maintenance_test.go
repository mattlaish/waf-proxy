//go:build linux

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// Authored regression only; not executed in this development delivery.
func TestMaintenanceNativeReceiptBinding(t *testing.T) {
	pin := strings.Repeat("a", 64)
	backup := strings.Repeat("b", 64)
	pkg := strings.Repeat("c", 64)
	x := maintenanceItem{Node: node{ID: "Node-A"}, Spec: maintenanceNode{ApprovalSHA: pin}, Approval: packageApproval{Backup: backup, Package: pkg}}
	exit := 0
	r := nativePackageReceipt{Schema: 1, Status: "PACKAGE_TARGET_OBSERVED_NO_ACTIVATION", Activation: "NOT_RUN", Scope: "fixed_protected_paths", DB: "not_proven", Approval: pin, Backup: backup, Package: pkg, Stage: "/var/lib/waf-maintenance/.waf-package-preflight-fixture", Exit: &exit, Log: pin}
	raw, _ := json.Marshal(r)
	ev := maintenanceEvidence{Schema: "waf.fleet.maintenance.evidence.v1", Plan: pin, Batch: 1, Receipts: []maintenanceReceiptPin{{Node: "Node-A", SHA: hash(raw)}}}
	manifest, _ := json.Marshal(ev)
	if !validMaintenanceEvidence(manifest, [][]byte{raw}, pin, 1, []maintenanceItem{x}) {
		t.Fatal("exact receipt refused")
	}
	r.Exit = nil
	raw, _ = json.Marshal(r)
	ev.Receipts[0].SHA = hash(raw)
	manifest, _ = json.Marshal(ev)
	if validMaintenanceEvidence(manifest, [][]byte{raw}, pin, 1, []maintenanceItem{x}) {
		t.Fatal("missing native exit accepted")
	}
}

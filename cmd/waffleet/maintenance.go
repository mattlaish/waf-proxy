//go:build linux

package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Maintenance coordinates an operator handoff, never native package execution.
// Node-local root, backup, compatibility and external fencing remain authoritative.
type maintenancePlan struct {
	Schema       string            `json:"schema"`
	InventorySHA string            `json:"inventory_sha256"`
	BatchSize    int               `json:"batch_size"`
	Nodes        []maintenanceNode `json:"nodes"`
}
type maintenanceNode struct {
	ID            string `json:"id"`
	ApprovalFile  string `json:"approval_file"`
	ApprovalSHA   string `json:"approval_sha256"`
	TargetVersion string `json:"target_runtime_version"`
	TargetCommit  string `json:"target_runtime_commit"`
}
type packageApproval struct {
	Schema       int               `json:"schema"`
	Format       string            `json:"format"`
	Operation    string            `json:"operation"`
	Predecessor  string            `json:"predecessor_version"`
	Target       string            `json:"target_version"`
	Architecture string            `json:"architecture"`
	Backup       string            `json:"backup_manifest_sha256"`
	Package      string            `json:"package_sha256"`
	Files        map[string]string `json:"target_files"`
	Review       string            `json:"compatibility_review"`
}

var packageLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}$`)
var packageMembers = []string{"usr/bin/waf-proxy", "usr/bin/wafctl", "usr/bin/waf-tlsfront", "usr/sbin/waf-doctor", "usr/sbin/waf-offline-maintenance", "usr/sbin/waf-setup-interfaces", "usr/lib/systemd/system/waf-proxy.service", "usr/lib/systemd/system/waf-tls-frontend.service"}

func validPackageApproval(a packageApproval) bool {
	if a.Schema != 1 || (a.Format != "deb" && a.Format != "rpm") || (a.Operation != "upgrade" && a.Operation != "rollback") || !packageLabel.MatchString(a.Predecessor) || !packageLabel.MatchString(a.Target) || a.Predecessor == a.Target || !packageLabel.MatchString(a.Architecture) || !hex64.MatchString(a.Backup) || !hex64.MatchString(a.Package) || len(a.Files) != len(packageMembers) || len(a.Review) == 0 || len(a.Review) > 1024 || strings.TrimSpace(a.Review) == "" {
		return false
	}
	for _, k := range packageMembers {
		if !hex64.MatchString(a.Files[k]) {
			return false
		}
	}
	return true
}

type maintenanceItem struct {
	Node     node
	Spec     maintenanceNode
	Approval packageApproval
	Batch    int
}
type maintenanceRow struct {
	ID, Current, Target, Package, Format, Architecture, Operation, Approval, Backup, Review, State string
	Batch                                                                                          int
}
type maintenanceView struct {
	Digest string
	Rows   []maintenanceRow
	Next   int
	State  string
}
type maintenanceRun struct {
	Schema        string   `json:"schema"`
	Plan          string   `json:"plan_sha256"`
	Batch         int      `json:"batch"`
	Evidence      string   `json:"evidence_sha256"`
	EvidenceBytes []byte   `json:"evidence_bytes,omitempty"`
	ReceiptBytes  [][]byte `json:"receipt_bytes,omitempty"`
	State         string   `json:"state"`
	Rows          []result `json:"rows"`
}
type maintenanceEvidence struct {
	Schema   string                  `json:"schema"`
	Plan     string                  `json:"plan_sha256"`
	Batch    int                     `json:"batch"`
	Receipts []maintenanceReceiptPin `json:"receipts"`
}
type maintenanceReceiptPin struct {
	Node string `json:"node"`
	SHA  string `json:"sha256"`
}
type nativePackageReceipt struct {
	Schema     int    `json:"schema"`
	Status     string `json:"status"`
	Activation string `json:"activation"`
	Scope      string `json:"state_scope"`
	DB         string `json:"package_manager_database_recovery"`
	Approval   string `json:"approval_sha256"`
	Backup     string `json:"backup_manifest_sha256"`
	Package    string `json:"package_sha256"`
	Stage      string `json:"stage"`
	Exit       *int   `json:"native_manager_exit"`
	Log        string `json:"manager_log_sha256"`
}

func validNativeReceipt(r nativePackageReceipt, a maintenanceItem) bool {
	return r.Schema == 1 && r.Status == "PACKAGE_TARGET_OBSERVED_NO_ACTIVATION" && r.Activation == "NOT_RUN" && r.Scope == "fixed_protected_paths" && r.DB == "not_proven" && r.Approval == a.Spec.ApprovalSHA && r.Backup == a.Approval.Backup && r.Package == a.Approval.Package && r.Exit != nil && *r.Exit == 0 && hex64.MatchString(r.Log) && filepath.IsAbs(r.Stage) && filepath.Clean(r.Stage) == r.Stage && filepath.Dir(r.Stage) == "/var/lib/waf-maintenance" && strings.HasPrefix(filepath.Base(r.Stage), ".waf-package-preflight-")
}
func loadMaintenance(path, inventoryPath string) (maintenancePlan, plan, []maintenanceItem, string, error) {
	var m maintenancePlan
	refuse := errors.New("private maintenance plan or approval unavailable")
	b, e := privateRead(path, 128<<10)
	p, d, pe := loadPlan(inventoryPath, false)
	if e != nil || pe != nil || strict(b, &m) != nil || m.Schema != "waf.fleet.maintenance.v1" || m.InventorySHA != d || m.BatchSize < 1 || m.BatchSize > 4 || len(m.Nodes) < 1 || len(m.Nodes) > 16 {
		return m, p, nil, "", refuse
	}
	byID := map[string]node{}
	for _, n := range p.Nodes {
		if n.Stage != nil || n.Proposal != nil {
			return m, p, nil, "", refuse
		}
		byID[n.ID] = n
	}
	var items []maintenanceItem
	seen := map[string]bool{}
	pins := map[string]bool{}
	for i, n := range m.Nodes {
		src, ok := byID[n.ID]
		if !ok || seen[n.ID] || pins[n.ApprovalSHA] || !hex64.MatchString(n.ApprovalSHA) || !filepath.IsAbs(n.ApprovalFile) || filepath.Clean(n.ApprovalFile) != n.ApprovalFile || !packageLabel.MatchString(n.TargetVersion) || !packageLabel.MatchString(n.TargetCommit) || (n.TargetVersion == src.ExpectedVersion && n.TargetCommit == src.ExpectedCommit) {
			return m, p, nil, "", refuse
		}
		raw, e := privateRead(n.ApprovalFile, 65536)
		var a packageApproval
		if e != nil || hash(raw) != n.ApprovalSHA || strict(raw, &a) != nil || !validPackageApproval(a) {
			return m, p, nil, "", refuse
		}
		seen[n.ID] = true
		pins[n.ApprovalSHA] = true
		items = append(items, maintenanceItem{src, n, a, i/m.BatchSize + 1})
	}
	return m, p, items, hash(b), nil
}
func maintenanceMatches(a maintenanceItem, v inventory, target bool) bool {
	version, commit := a.Node.ExpectedVersion, a.Node.ExpectedCommit
	if target {
		version, commit = a.Spec.TargetVersion, a.Spec.TargetCommit
	}
	return !v.HA && !v.Review.Pending && !v.Review.Emergency && v.Audit == "ready" && v.Health == "ALL_REPORTED_UP_NOT_QUALIFIED" && v.Version == version && v.Commit == commit && v.Config == a.Node.ExpectedConfig && v.Policy == a.Node.ExpectedPolicy
}
func validMaintenanceEvidence(raw []byte, receipts [][]byte, digest string, batch int, items []maintenanceItem) bool {
	var ev maintenanceEvidence
	if strict(raw, &ev) != nil || ev.Schema != "waf.fleet.maintenance.evidence.v1" || ev.Plan != digest || ev.Batch != batch || len(ev.Receipts) != len(items) || len(receipts) != len(items) {
		return false
	}
	for i, x := range items {
		var r nativePackageReceipt
		pin := ev.Receipts[i]
		b := receipts[i]
		if pin.Node != x.Node.ID || !hex64.MatchString(pin.SHA) || hash(b) != pin.SHA || strict(b, &r) != nil || !validNativeReceipt(r, x) {
			return false
		}
	}
	return true
}
func maintenanceRecord(dir, digest string, batch int, kind string, items []maintenanceItem) (maintenanceRun, bool, error) {
	var r maintenanceRun
	b, e := privateRead(filepath.Join(dir, fmt.Sprintf("batch-%02d-%s.json", batch, kind)), 512<<10)
	if os.IsNotExist(e) {
		return r, false, nil
	}
	if e != nil || strict(b, &r) != nil || r.Schema != "waf.fleet.maintenance.journal.v1" || r.Plan != digest || r.Batch != batch || len(r.Rows) != len(items) {
		return r, false, errors.New("maintenance journal inconsistent")
	}
	for i, x := range items {
		if r.Rows[i].Node != x.Node.ID {
			return r, false, errors.New("maintenance journal node mismatch")
		}
	}
	if kind == "release" {
		if r.State != "HANDOFF_ONLY" || r.Evidence != "" || len(r.EvidenceBytes) != 0 || len(r.ReceiptBytes) != 0 {
			return r, false, errors.New("invalid release")
		}
	} else if !hex64.MatchString(r.Evidence) || hash(r.EvidenceBytes) != r.Evidence || !validMaintenanceEvidence(r.EvidenceBytes, r.ReceiptBytes, digest, batch, items) || (r.State != "READBACK_MATCHED_NOT_QUALIFIED" && r.State != "PAUSED") {
		return r, false, errors.New("invalid outcome")
	}
	for i, row := range r.Rows {
		if kind == "release" || r.State == "READBACK_MATCHED_NOT_QUALIFIED" {
			if !row.Observed || row.Review == nil || row.HA == nil || !maintenanceMatches(items[i], inventory{Version: row.Version, Commit: row.Commit, Config: row.Config, Policy: row.Policy, Health: row.Health, Audit: row.Audit, HA: *row.HA, Review: *row.Review}, kind != "release") {
				return r, false, errors.New("journal observation mismatch")
			}
		}
	}
	return r, true, nil
}
func maintenanceBatch(items []maintenanceItem, b int) []maintenanceItem {
	var out []maintenanceItem
	for _, x := range items {
		if x.Batch == b {
			out = append(out, x)
		}
	}
	return out
}
func (u *fleetUI) maintenance(p *uiPage, v url.Values) {
	_, base, items, d, e := loadMaintenance(u.paths["maintenance"], u.paths["inventory"])
	if e != nil {
		p.Message = e.Error()
		return
	}
	view := &maintenanceView{Digest: d, State: "Awaiting exact batch handoff approval"}
	p.Maintenance = view
	for _, x := range items {
		a := x.Approval
		view.Rows = append(view.Rows, maintenanceRow{ID: x.Node.ID, Current: x.Node.ExpectedVersion + " / " + x.Node.ExpectedCommit, Target: x.Spec.TargetVersion + " / " + x.Spec.TargetCommit, Package: a.Package, Format: a.Format + " " + a.Predecessor + " → " + a.Target, Architecture: a.Architecture, Operation: a.Operation, Approval: x.Spec.ApprovalSHA, Backup: a.Backup, Review: a.Review, State: "NOT_RELEASED", Batch: x.Batch})
	}
	if !uiDir(u.journal) || !uiDir(u.maintenanceReceipts) {
		p.Message = "Private maintenance journal or receipt directory unavailable."
		return
	}
	dir := filepath.Join(u.journal, d)
	if _, e = os.Lstat(dir); e == nil && !uiDir(dir) || e != nil && !os.IsNotExist(e) {
		p.Message = "Maintenance journal custody refused."
		return
	}
	next := 0
	released := false
	blocked := false
	for batch := 1; batch <= items[len(items)-1].Batch; batch++ {
		xs := maintenanceBatch(items, batch)
		rel, hasRel, err := maintenanceRecord(dir, d, batch, "release", xs)
		out, hasOut, err2 := maintenanceRecord(dir, d, batch, "outcome", xs)
		if err != nil || err2 != nil || (hasOut && !hasRel) || ((next != 0 || blocked) && (hasRel || hasOut)) {
			p.Message = "Inconsistent batch journal; manual review required."
			return
		}
		if hasRel {
			for i := range view.Rows {
				if view.Rows[i].Batch == batch {
					view.Rows[i].State = rel.State
				}
			}
			for _, r := range rel.Rows {
				p.Rows = append(p.Rows, uiResultRow(r, "HANDOFF_ONLY"))
			}
		}
		if hasOut {
			for i := range view.Rows {
				if view.Rows[i].Batch == batch {
					view.Rows[i].State = out.State
				}
			}
			for _, r := range out.Rows {
				p.Rows = append(p.Rows, uiResultRow(r, "LOCAL_RECEIPT_REVIEW"))
			}
			if out.State == "PAUSED" {
				blocked = true
			}
		}
		if next == 0 && !hasOut {
			next = batch
			released = hasRel
		}
	}
	if v.Get("action") == "maintenance-observe" {
		if v.Get("base") != d {
			p.Message = "Private plan changed; reopen the plan."
			return
		}
		ts, err := tokens(base)
		if err != nil {
			p.Message = "Distinct node credentials unavailable."
			return
		}
		for _, x := range items {
			obs, err := observe(x.Node, ts[x.Node.ID])
			if err != nil {
				p.Rows = append(p.Rows, uiResultRow(result{Node: x.Node.ID, State: "UNKNOWN", At: now()}, "FRESH_READ_ONLY"))
				continue
			}
			state := "NEITHER_EXACT_RUNTIME_MATCH"
			if maintenanceMatches(x, obs, false) {
				state = "PREDECESSOR_RUNTIME_MATCHED"
			} else if maintenanceMatches(x, obs, true) {
				state = "TARGET_RUNTIME_MATCHED"
			}
			p.Rows = append(p.Rows, uiResultRow(summary(x.Node, obs, state), "FRESH_READ_ONLY"))
		}
		p.Message = "Fresh observations only; no handoff, package identity or compatibility proof inferred."
	}
	if blocked {
		view.State = "PAUSED — independent local review required"
		return
	}
	if next == 0 {
		view.State = "All batches have matched observations; not qualified or activation approved"
		return
	}
	view.Next = next
	if released {
		view.State = "Handoff retained; awaiting reviewed native receipts and fresh node readback"
	}
	action := v.Get("action")
	if action == "preview" || action == "maintenance-observe" {
		return
	}
	if action != "maintenance-release" && action != "maintenance-confirm" {
		p.Message = "Maintenance action refused."
		return
	}
	if v.Get("base") != d || v.Get("batch") != strconv.Itoa(next) || (action == "maintenance-release" && (released || v.Get("approval") != d)) || (action == "maintenance-confirm" && (!released || !hex64.MatchString(v.Get("approval")))) {
		p.Message = "Exact next-batch approval required; no handoff."
		return
	}
	ts, err := tokens(base)
	if err != nil {
		p.Message = "Distinct node credentials unavailable."
		return
	}
	xs := maintenanceBatch(items, next)
	rr := maintenanceRun{Schema: "waf.fleet.maintenance.journal.v1", Plan: d, Batch: next, State: "HANDOFF_ONLY"}
	target := action == "maintenance-confirm"
	if target {
		raw, err := privateRead(filepath.Join(u.maintenanceReceipts, fmt.Sprintf("batch-%02d.json", next)), 8192)
		if err != nil || hash(raw) != v.Get("approval") {
			p.Message = "Exact reviewed receipt manifest required; no next batch."
			return
		}
		for _, x := range xs {
			b, err := privateRead(filepath.Join(u.maintenanceReceipts, x.Node.ID+".json"), 16384)
			if err != nil {
				p.Message = "Native target receipt unavailable; no next batch."
				return
			}
			rr.ReceiptBytes = append(rr.ReceiptBytes, b)
		}
		if !validMaintenanceEvidence(raw, rr.ReceiptBytes, d, next, xs) {
			p.Message = "Native target receipt inconsistent; no next batch."
			return
		}
		rr.Evidence = hash(raw)
		rr.EvidenceBytes = raw
		rr.State = "READBACK_MATCHED_NOT_QUALIFIED"
	}
	failed := false
	for _, x := range xs {
		obs, err := observe(x.Node, ts[x.Node.ID])
		if err != nil {
			failed = true
			rr.Rows = append(rr.Rows, result{Node: x.Node.ID, State: "UNKNOWN", At: now()})
			continue
		}
		state := "OBSERVATION_MATCHED_NOT_QUALIFIED"
		if !maintenanceMatches(x, obs, target) {
			failed = true
			state = "OBSERVATION_MISMATCH"
		}
		rr.Rows = append(rr.Rows, summary(x.Node, obs, state))
	}
	for _, r := range rr.Rows {
		p.Rows = append(p.Rows, uiResultRow(r, "FRESH_READ_ONLY"))
	}
	if failed && !target {
		p.Message = "Batch preflight refused; no handoff recorded."
		return
	}
	if failed {
		rr.State = "PAUSED"
	}
	if _, err = os.Lstat(dir); os.IsNotExist(err) {
		if target {
			p.Message = "Missing handoff journal."
			return
		}
		dir, err = runDir(u.journal, d)
		if err != nil {
			p.Message = "Journal unavailable."
			return
		}
	} else if err != nil || !uiDir(dir) {
		p.Message = "Journal unavailable."
		return
	}
	kind := "release"
	if target {
		kind = "outcome"
	}
	if err = record(dir, fmt.Sprintf("batch-%02d-%s.json", next, kind), rr); err != nil {
		p.Message = "Journal result uncertain; inspect independently, do not repeat."
		return
	}
	p.Message = "Recorded " + rr.State + ". Reopen plan for current batch state. No package command was sent."
	view.Next = 0
	view.State = rr.State
}

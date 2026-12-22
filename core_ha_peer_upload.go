package main

import "reflect"

// HA peer lane 8: reviewed per-site upload scanning policy.
//
// Owner decision (2026-12-22): keep HA upload scanning simple. Each node scans
// with its own local ClamAV under its own approved local boundary
// (UploadScanning, node-local and never replicated). Only each site's reviewed
// uploadSitePolicy (mode, size and timeout limits, quarantine settings) is
// shared. There is no scanner, verdict or quarantine sharing:
//   - a node whose scanner is missing, broken or out of date fails closed and
//     blocks uploads on that node;
//   - an upload in flight when a node fails is lost; the client retries and
//     the other node scans it again from scratch;
//   - quarantined files stay on the node that quarantined them;
//   - a node whose local boundary cannot hold the shared policy refuses it,
//     and the mismatch is reported.
const haPeerUploadVersion = 8

// haPeerMaxVersion is the highest typed peer lane this node understands.
const haPeerMaxVersion = haPeerUploadVersion

// haPeerUpload wraps one site's policy so that a lane-8 row is distinguishable
// from other lanes even when the site has no upload policy.
type haPeerUpload struct {
	Policy *uploadSitePolicy `json:"policy,omitempty"`
}

func haPeerUploadOfSite(s SiteConfig) *haPeerUpload { return &haPeerUpload{Policy: s.UploadPolicy} }

// haPeerUploadOnly reports whether after differs from before only in the
// upload policy of existing sites, with at least one real change.
func haPeerUploadOnly(before, after Config) bool {
	if !haPeerLaneConfig(before.HA) || before.HA != after.HA || len(before.Sites) == 0 || len(before.Sites) > 128 || len(before.Sites) != len(after.Sites) {
		return false
	}
	a, e1 := cloneConfig(before)
	b, e2 := cloneConfig(after)
	if e1 != nil || e2 != nil {
		return false
	}
	changed := false
	for i := range a.Sites {
		if a.Sites[i].Name != b.Sites[i].Name || a.Sites[i].TemporaryException != nil || b.Sites[i].TemporaryException != nil {
			return false
		}
		if !reflect.DeepEqual(a.Sites[i].UploadPolicy, b.Sites[i].UploadPolicy) {
			changed = true
		}
		a.Sites[i].UploadPolicy, b.Sites[i].UploadPolicy = nil, nil
	}
	return changed && reflect.DeepEqual(a, b)
}

func haPeerValidUploadRow(row haPeerPage) bool {
	return row.Upload != nil && row.Runtime == nil && row.SiteMode == nil && row.GlobalMode == nil && row.Profiles == nil &&
		row.PolicyTuning == nil && row.Routing == nil && row.Topology == nil && row.RuleVersion == nil && row.RulesSHA == ""
}

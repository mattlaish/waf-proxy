package main

// The approved peer namespace uses the existing review lock, immutable writer,
// bounded canonical reader and exact Config readback. It is a distinct typed
// authority, never a fabricated human proposal. The currently supported
// replication lanes retain v1 page policy compatibility and add v2 typed modes and profiles.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	haPeerNamespace       = "peer-v1"
	haPeerMaxTransactions = 1024
	haPeerMaxPayload      = 1 << 20
	haPeerMaxRecord       = 4096
	haPeerMaxBytes        = 512 << 20
)

var errHAPeerState = errors.New("HA peer transaction state unavailable or uncertain")

type haPeerPage struct {
	Site         string              `json:"site"`
	Pages        []PagePolicy        `json:"pages"`
	SiteMode     *string             `json:"site_mode,omitempty"`
	GlobalMode   *string             `json:"global_mode,omitempty"`
	Profiles     *[]Profile          `json:"profiles,omitempty"`
	PolicyTuning *[]haTransferPolicy `json:"policy_tuning,omitempty"`
	Routing      *reviewRouting      `json:"routing,omitempty"`
	Topology     *haPeerTopology     `json:"topology,omitempty"`
	RuleVersion  *siteRuleVersion    `json:"rule_version,omitempty"`
	RulesSHA     string              `json:"rules_sha256,omitempty"`
	// Lane 7 only, first row: reviewed shared runtime settings.
	Runtime *haPeerRuntime `json:"runtime,omitempty"`
	// Lane 8 only, every row: the site's reviewed upload scanning policy.
	Upload *haPeerUpload `json:"upload,omitempty"`
}

type haPeerProof struct {
	Version       int    `json:"version"`
	ID            string `json:"transaction_id"`
	Source        string `json:"source_node_id"`
	Target        string `json:"target_node_id"`
	Author        string `json:"origin_author"`
	Reviewer      string `json:"origin_reviewer"`
	Method        string `json:"origin_method"`
	Authorization string `json:"origin_authorization"`
	ProposalSHA   string `json:"proposal_sha256"`
	IntentSHA     string `json:"intent_sha256"`
	ContextSHA    string `json:"shared_context_sha256"`
	BaseDigest    string `json:"base_sha256"`
	TargetDigest  string `json:"target_sha256"`
	PayloadSHA    string `json:"payload_sha256"`
}
type haPeerMessage struct {
	Proof            haPeerProof  `json:"proof"`
	OriginOutcomeSHA string       `json:"origin_outcome_sha256"`
	Pages            []haPeerPage `json:"pages"`
}
type haPeerReservation struct {
	Direction        string      `json:"direction"`
	Proof            haPeerProof `json:"proof"`
	LocalBase        string      `json:"local_base_sha256"`
	LocalTarget      string      `json:"local_target_sha256"`
	OriginOutcomeSHA string      `json:"origin_outcome_sha256,omitempty"`
	At               time.Time   `json:"at"`
}
type haPeerAttempt struct {
	ReservationSHA   string    `json:"reservation_sha256"`
	OriginOutcomeSHA string    `json:"origin_outcome_sha256"`
	AuditEventID     string    `json:"intent_event_id,omitempty"`
	At               time.Time `json:"at"`
}
type haPeerTerminal struct {
	ReservationSHA     string    `json:"reservation_sha256"`
	AttemptSHA         string    `json:"attempt_sha256"`
	State              string    `json:"state"`
	ReceiptSHA         string    `json:"peer_receipt_sha256,omitempty"`
	OriginalOutcomeSHA string    `json:"original_outcome_sha256,omitempty"`
	DispositionActor   string    `json:"disposition_actor,omitempty"`
	DispositionTicket  string    `json:"disposition_ticket,omitempty"`
	DispositionReason  string    `json:"disposition_reason,omitempty"`
	AuditEventID       string    `json:"terminal_event_id"`
	At                 time.Time `json:"at"`
}
type haPeerRecord struct {
	Reservation       haPeerReservation
	ReservationSHA    string
	Attempt           *haPeerAttempt
	AttemptSHA        string
	Terminal          *haPeerTerminal
	TerminalSHA       string
	RejoinIntent      *haPeerRejoinIntent
	RejoinIntentSHA   string
	RejoinTerminal    *haPeerRejoinTerminal
	RejoinTerminalSHA string
}
type haPeerAck struct {
	Version       int    `json:"version"`
	Source        string `json:"source_node_id"`
	Target        string `json:"target_node_id"`
	Role          string `json:"role"`
	ID            string `json:"transaction_id"`
	ProofSHA      string `json:"proof_sha256,omitempty"`
	OutcomeSHA    string `json:"origin_outcome_sha256,omitempty"`
	State         string `json:"state"`
	TargetDigest  string `json:"target_sha256,omitempty"`
	CurrentDigest string `json:"current_sha256"`
	ReceiptSHA    string `json:"receipt_sha256,omitempty"`
}

func haPeerLaneConfig(c HAConfig) bool {
	u, e := url.Parse(c.PeerURL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") || u.ForceQuery || u.Opaque != "" {
		return false
	}
	return c.Enabled && c.SyncConfig && c.PeerTransactions &&
		!c.RequireExternalAdmission && !c.RequireRejoinBaseline &&
		(c.Role == "primary" || c.Role == "secondary") &&
		validDeliveryEventID(c.NodeID) && validDeliveryEventID(c.PeerNodeID) &&
		c.NodeID != c.PeerNodeID && validHADigest(c.PeerCertSHA256) &&
		haDedicatedToken(c.PeerToken)
}
func haDedicatedToken(v string) bool {
	if len(v) < 32 || len(v) > 256 || strings.HasPrefix(v, scopeServicePrefix) {
		return false
	}
	for _, c := range v {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}
func (a *adminServer) haPeerReady(c HAConfig) bool {
	if a == nil || a.srv == nil || !a.srv.adminTLS || a.srv.draining.Load() ||
		a.srv.configPath == "" || !haPeerLaneConfig(c) || !a.haPeerTokenPinned ||
		!haDedicatedToken(a.haPeerToken) || a.haPeerToken == a.token ||
		c.PeerToken == a.token || c.PeerToken == a.haPeerToken {
		return false
	}
	// Legacy unapproved receipt bytes are evidence, never imported.
	_, err := os.Lstat(a.srv.configPath + ".ha-sync.json")
	return os.IsNotExist(err)
}
func haPeerPageOnly(before, after Config) bool {
	if !haPeerLaneConfig(before.HA) || before.HA != after.HA ||
		len(before.Sites) == 0 || len(before.Sites) > 128 || len(before.Sites) != len(after.Sites) {
		return false
	}
	a, e1 := cloneConfig(before)
	b, e2 := cloneConfig(after)
	if e1 != nil || e2 != nil || reflect.DeepEqual(a, b) {
		return false
	}
	for i := range a.Sites {
		if a.Sites[i].Name != b.Sites[i].Name || a.Sites[i].TemporaryException != nil || b.Sites[i].TemporaryException != nil {
			return false
		}
		a.Sites[i].PagePolicies, b.Sites[i].PagePolicies = nil, nil
	}
	return reflect.DeepEqual(a, b)
}
func haPeerPages(c Config) []haPeerPage {
	out := make([]haPeerPage, 0, len(c.Sites))
	for _, s := range c.Sites {
		pages := s.PagePolicies
		if len(pages) == 0 {
			pages = nil
		}
		out = append(out, haPeerPage{Site: s.Name, Pages: pages})
	}
	return out
}
func haPeerProjectionPages(raw []byte) ([]haPeerPage, error) {
	var p reviewPolicySet
	if json.Unmarshal(raw, &p) != nil || p.Sites == nil {
		return nil, errHAPeerState
	}
	out := make([]haPeerPage, 0, len(p.Sites))
	for _, s := range p.Sites {
		pages := s.PagePolicies
		if len(pages) == 0 {
			pages = nil
		}
		out = append(out, haPeerPage{Site: s.Name, Pages: pages})
	}
	return out, nil
}

// Version 2 includes only explicit permanent engine modes and custom profile
// inventory, not rules, topology, TLS, application keys or local state.
func haPeerPolicyVersion(before, after Config) int {
	if haPeerPageOnly(before, after) {
		return 1
	}
	if haPeerNamedTuningOnly(before, after) {
		return 3
	}
	if haPeerRoutingOnly(before, after) {
		return 4
	}
	if haPeerRuleOnly(before, after) {
		return 5
	}
	if haPeerTopologyOnly(before, after) {
		return 6
	}
	if haPeerRuntimeOnly(before, after) {
		return haPeerRuntimeVersion
	}
	if haPeerUploadOnly(before, after) {
		return haPeerUploadVersion
	}
	if !haPeerLaneConfig(before.HA) || before.HA != after.HA ||
		len(before.Sites) == 0 || len(before.Sites) > 128 || len(before.Sites) != len(after.Sites) {
		return 0
	}
	a, e1 := cloneConfig(before)
	b, e2 := cloneConfig(after)
	if e1 != nil || e2 != nil || reflect.DeepEqual(a, b) {
		return 0
	}
	a.EngineMode, b.EngineMode = "", ""
	a.Profiles, b.Profiles = nil, nil
	for i := range a.Sites {
		if a.Sites[i].Name != b.Sites[i].Name || a.Sites[i].TemporaryException != nil || b.Sites[i].TemporaryException != nil {
			return 0
		}
		a.Sites[i].PagePolicies, b.Sites[i].PagePolicies = nil, nil
		a.Sites[i].EngineMode, b.Sites[i].EngineMode = "", ""
	}
	if !reflect.DeepEqual(a, b) {
		return 0
	}
	if reviewProfilesChanged(before, after) {
		// Reuse the original one-profile, referenced-strengthening validator.
		// It independently derives the allowed page changes, then compares all sites.
		check, err := cloneConfig(before)
		if err != nil {
			return 0
		}
		ok, err := applyReviewedProfiles(before, &check, policyProjection(after))
		if !ok || err != nil || !reflect.DeepEqual(check, after) {
			return 0
		}
	}
	return 2
}
func haPeerPolicyOnly(before, after Config) bool { return haPeerPolicyVersion(before, after) != 0 }
func haPeerPagesFor(c Config, version int) []haPeerPage {
	out := haPeerPages(c)
	if version == haPeerUploadVersion {
		for i := range out {
			out[i].Upload = haPeerUploadOfSite(c.Sites[i])
		}
		return out
	}
	if version == haPeerRuntimeVersion && len(out) > 0 {
		out[0].Runtime = haPeerRuntimeOf(c)
		return out
	}
	if version == 6 && len(out) > 0 {
		out[0].Topology = haPeerTopologyProjection(reviewedTopology(c))
		return out
	}
	if version == 4 && len(out) > 0 {
		out[0].Routing = reviewedRouting(c)
		return out
	}
	if version == 5 {
		for i := range out {
			out[i].RuleVersion = c.Sites[i].RuleVersion
		}
		return out
	}
	if version == 3 && len(out) > 0 {
		rows := haPeerNamedTuning(c.Policies)
		out[0].PolicyTuning = &rows
		return out
	}
	if version != 2 {
		return out
	}
	for i := range out {
		mode := c.Sites[i].EngineMode
		out[i].SiteMode = &mode
	}
	if len(out) > 0 {
		mode := c.EngineMode
		out[0].GlobalMode = &mode
		out[0].Profiles = reviewedProfiles(c)
	}
	return out
}
func haPeerProjectionPagesFor(raw []byte, version int) ([]haPeerPage, error) {
	out, err := haPeerProjectionPages(raw)
	if err == nil && version == haPeerUploadVersion {
		var p reviewPolicySet
		if json.Unmarshal(raw, &p) != nil || len(p.Sites) != len(out) {
			return nil, errHAPeerState
		}
		for i := range out {
			out[i].Upload = &haPeerUpload{Policy: p.Sites[i].UploadPolicy}
		}
		return out, nil
	}
	if err == nil && version == haPeerRuntimeVersion {
		var p reviewPolicySet
		if json.Unmarshal(raw, &p) != nil || len(out) == 0 || p.RuntimeSettings == nil {
			return nil, errHAPeerState
		}
		v := p.RuntimeSettings
		out[0].Runtime = &haPeerRuntime{v.ReadTimeoutSec, v.IdleTimeoutSec, v.BackendTimeoutSec, v.PassiveDiscoveryEnabled}
		return out, nil
	}
	if err == nil && version == 6 {
		var p reviewPolicySet
		if json.Unmarshal(raw, &p) != nil || len(out) == 0 {
			return nil, errHAPeerState
		}
		out[0].Topology = haPeerTopologyProjection(p.Topology)
		if !haPeerValidTopology(out[0].Topology, out) {
			return nil, errHAPeerState
		}
		return out, nil
	}
	if err == nil && (version == 4 || version == 5) {
		var p reviewPolicySet
		if json.Unmarshal(raw, &p) != nil || len(out) == 0 {
			return nil, errHAPeerState
		}
		if version == 4 {
			if p.Routing == nil {
				return nil, errHAPeerState
			}
			out[0].Routing = p.Routing
		} else {
			for i := range out {
				out[i].RuleVersion = p.Sites[i].RuleVersion
			}
		}
		return out, nil
	}
	if err == nil && version == 3 {
		var p reviewPolicySet
		if json.Unmarshal(raw, &p) != nil || len(p.Policies) == 0 || len(out) == 0 {
			return nil, errHAPeerState
		}
		rows := haPeerNamedTuning(p.Policies)
		out[0].PolicyTuning = &rows
		return out, nil
	}
	if err != nil || version != 2 {
		return out, err
	}
	var p reviewPolicySet
	if json.Unmarshal(raw, &p) != nil || p.ProfileInventory == nil || len(out) == 0 {
		return nil, errHAPeerState
	}
	for i := range out {
		mode := p.Sites[i].EngineMode
		out[i].SiteMode = &mode
	}
	out[0].GlobalMode = &p.EngineMode
	out[0].Profiles = p.ProfileInventory
	return out, nil
}
func haPeerMode(v string, inherit bool) bool {
	return v == "On" || v == "DetectionOnly" || v == "Off" || (inherit && v == "")
}
func haPeerHash(v any) string {
	b, e := json.Marshal(v)
	if e != nil {
		return ""
	}
	return reviewHash(b)
}
func haPeerContext(rt *runtimeState, version int) string {
	if rt == nil || len(rt.cfg.Sites) == 0 || len(rt.cfg.Sites) > 128 {
		return ""
	}
	c := sharedConfigForPeer(rt.cfg)
	if version == haPeerRuntimeVersion {
		haPeerSetRuntime(&c, haPeerRuntime{}) // pinned by the exact v7 base/target projection
	}
	if version == 6 {
		c.Nodes, c.Pools = nil, nil // pinned by the exact v6 base/target projection
	}
	if version == 4 {
		c.Pools = haPeerRoutingPins(c.Pools)
	}
	if version == 3 {
		c.Policies = haPeerPolicyPins(c.Policies)
	}
	if version == 2 {
		c.EngineMode = ""
		c.Profiles = nil
	}
	type pin struct {
		Site string
		SHA  string
	}
	pins := make([]pin, 0, len(c.Sites))
	for i := range c.Sites {
		s := &c.Sites[i]
		if s.TemporaryException != nil {
			return ""
		}
		snap, ok := rt.ruleSnapshots[s.Name]
		if !ok || !validRuleSnapshot(snap) {
			return ""
		}
		if version == 5 {
			s.RuleVersion = nil
		} else {
			pins = append(pins, pin{s.Name, snap.SHA})
		}
		if version == 4 || version == 6 {
			s.Pool = ""
		}
		s.PagePolicies = nil
		if version == 2 {
			s.EngineMode = ""
		}
		if version == haPeerUploadVersion {
			s.UploadPolicy = nil // pinned by the exact v8 base/target projection
		}
		s.TLSLeafSHA256 = "" // deliberately node-local, like TLS paths and bind addresses
	}
	return haPeerHash(struct {
		Config Config
		Rules  []pin
	}{c, pins})
}
func haPeerDigest(ctx string, pages []haPeerPage) string {
	if !validHADigest(ctx) {
		return ""
	}
	return haPeerHash(struct {
		Context string
		Pages   []haPeerPage
	}{ctx, pages})
}
func haPeerMethod(actor string) string {
	if validLocalReviewActor(actor) {
		return "password"
	}
	if scopeOIDCUser(actor) {
		return "oidc_mfa"
	}
	return ""
}
func (p haPeerProof) valid() bool {
	if (p.Version < 1 || p.Version > haPeerMaxVersion) || !validDeliveryEventID(p.ID) || !validDeliveryEventID(p.Source) ||
		!validDeliveryEventID(p.Target) || p.Source == p.Target || p.Method == "" ||
		p.Method != haPeerMethod(p.Author) || p.Method != haPeerMethod(p.Reviewer) ||
		len(p.Author) > 256 || len(p.Reviewer) > 256 || p.BaseDigest == p.TargetDigest {
		return false
	}
	if p.Authorization == "single_actor" {
		if p.Author != p.Reviewer {
			return false
		}
	} else if p.Authorization != "" || p.Author == p.Reviewer {
		return false
	}
	for _, d := range []string{p.ProposalSHA, p.IntentSHA, p.ContextSHA, p.BaseDigest, p.TargetDigest, p.PayloadSHA} {
		if !validHADigest(d) {
			return false
		}
	}
	return true
}
func haPeerValidPages(p haPeerProof, pages []haPeerPage) bool {
	if !p.valid() || len(pages) == 0 || len(pages) > 128 || haPeerHash(pages) != p.PayloadSHA ||
		haPeerDigest(p.ContextSHA, pages) != p.TargetDigest {
		return false
	}
	seen := map[string]bool{}
	for i, row := range pages {
		if p.Version == haPeerUploadVersion {
			if !haPeerValidUploadRow(row) || !scopeName(row.Site) || seen[row.Site] {
				return false
			}
			seen[row.Site] = true
			continue
		}
		if row.Upload != nil {
			return false
		}
		if p.Version == haPeerRuntimeVersion {
			if !haPeerValidRuntimeRow(i, row) || !scopeName(row.Site) || seen[row.Site] {
				return false
			}
			seen[row.Site] = true
			continue
		}
		if row.Runtime != nil {
			return false
		}
		if p.Version != 4 && row.Routing != nil || p.Version != 5 && (row.RuleVersion != nil || row.RulesSHA != "") || p.Version != 6 && row.Topology != nil {
			return false
		}
		if p.Version == 4 || p.Version == 5 || p.Version == 6 {
			if row.SiteMode != nil || row.GlobalMode != nil || row.Profiles != nil || row.PolicyTuning != nil {
				return false
			}
			if p.Version == 4 && (i == 0 && !haPeerValidRouting(row.Routing, pages) || i != 0 && row.Routing != nil) {
				return false
			}
			if p.Version == 6 && (i == 0 && !haPeerValidTopology(row.Topology, pages) || i != 0 && row.Topology != nil) {
				return false
			}
			if p.Version == 5 && (!validHADigest(row.RulesSHA) || row.RuleVersion != nil && (!validRuleVersion(row.RuleVersion) || row.RulesSHA != row.RuleVersion.Current.SHA)) {
				return false
			}
		} else if p.Version == 3 {
			if row.SiteMode != nil || row.GlobalMode != nil || row.Profiles != nil ||
				(i == 0 && (row.PolicyTuning == nil || !haPeerValidTuning(*row.PolicyTuning))) ||
				(i != 0 && row.PolicyTuning != nil) {
				return false
			}
		} else if row.PolicyTuning != nil {
			return false
		} else if p.Version == 1 {
			if row.SiteMode != nil || row.GlobalMode != nil || row.Profiles != nil {
				return false
			}
		} else {
			if row.SiteMode == nil || !haPeerMode(*row.SiteMode, true) {
				return false
			}
			if i == 0 {
				if row.GlobalMode == nil || !haPeerMode(*row.GlobalMode, false) || row.Profiles == nil || len(*row.Profiles) > 128 {
					return false
				}
			} else if row.GlobalMode != nil || row.Profiles != nil {
				return false
			}
		}
		if !scopeName(row.Site) || seen[row.Site] {
			return false
		}
		seen[row.Site] = true
	}
	b, e := json.Marshal(pages)
	return e == nil && len(b) <= haPeerMaxPayload
}
func (m haPeerMessage) valid() bool {
	b, e := json.Marshal(m)
	return e == nil && len(b) <= haPeerMaxPayload && validHADigest(m.OriginOutcomeSHA) && haPeerValidPages(m.Proof, m.Pages)
}
func (j *reviewJournal) peerDir() string { return filepath.Join(j.dir, haPeerNamespace) }
func (j *reviewJournal) peerRead(id, suffix string, v any, limit int64) ([]byte, error) {
	if !validDeliveryEventID(id) {
		return nil, errHAPeerState
	}
	return reviewJournalReadBounded(filepath.Join(j.peerDir(), id+"."+suffix+".json"), v, limit)
}
func (j *reviewJournal) peerWrite(id, suffix string, v any, limit int) (string, error) {
	if j.lock == nil || !validDeliveryEventID(id) {
		return "", errHAPeerState
	}
	if err := os.Mkdir(j.peerDir(), 0700); err != nil && !os.IsExist(err) {
		return "", err
	}
	st, err := os.Lstat(j.peerDir())
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) ||
		syncDeliveryDir(j.dir) != nil {
		return "", errHAPeerState
	}
	sub := &reviewJournal{dir: j.peerDir(), lock: j.lock}
	digest, err := sub.writeBounded(id+"."+suffix+".json", v, limit)
	if err != nil {
		return "", err
	}
	// Readback uses the same protected observation as the normal journal.
	var raw json.RawMessage
	b, err := j.peerRead(id, suffix, &raw, int64(limit))
	if err != nil || reviewHash(b) != digest {
		return "", errHAPeerState
	}
	return digest, nil
}
func (j *reviewJournal) readHAPeerRecords() (map[string]haPeerRecord, error) {
	result := map[string]haPeerRecord{}
	st, err := os.Lstat(j.peerDir())
	if os.IsNotExist(err) {
		return result, nil
	}
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) {
		return nil, errHAPeerState
	}
	f, err := os.Open(j.peerDir())
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(6*haPeerMaxTransactions + 1)
	if (err != nil && err != io.EOF) || len(entries) > 6*haPeerMaxTransactions {
		return nil, errHAPeerState
	}
	inventory := map[string]map[string]bool{}
	var budget int64
	for _, e := range entries {
		id, suffix, ok := strings.Cut(e.Name(), ".")
		if !ok || !validDeliveryEventID(id) {
			return nil, errHAPeerState
		}
		switch suffix {
		case "payload.json", "reserve.json", "attempt.json", "terminal.json", "rejoin-intent.json", "rejoin-terminal.json":
		default:
			return nil, errHAPeerState
		}
		info, err := os.Lstat(filepath.Join(j.peerDir(), e.Name()))
		limit := int64(haPeerMaxRecord)
		if suffix == "payload.json" {
			limit = haPeerMaxPayload
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !deliverySingleLink(info) ||
			!securityHistoryOwned(info) || info.Size() <= 0 || info.Size() > limit {
			return nil, errHAPeerState
		}
		if inventory[id] == nil {
			inventory[id] = map[string]bool{}
			budget += 3 * haPeerMaxRecord // reserve full metadata/attempt/terminal budget
		}
		if (suffix == "rejoin-intent.json" || suffix == "rejoin-terminal.json") &&
			!inventory[id]["rejoin-intent.json"] && !inventory[id]["rejoin-terminal.json"] {
			budget += 2 * haPeerMaxRecord
		}
		inventory[id][suffix] = true
		if suffix == "payload.json" {
			budget += info.Size()
		}
		if budget > haPeerMaxBytes || len(inventory) > haPeerMaxTransactions {
			return nil, errHAPeerState
		}
	}
	pending := 0
	for id, names := range inventory {
		if !names["payload.json"] || !names["reserve.json"] {
			return nil, errHAPeerState
		}
		var rec haPeerRecord
		raw, e := j.peerRead(id, "reserve", &rec.Reservation, haPeerMaxRecord)
		r := rec.Reservation
		if e != nil || r.Proof.ID != id || !r.Proof.valid() || !validHADigest(r.LocalBase) ||
			!validHADigest(r.LocalTarget) || r.LocalBase == r.LocalTarget || r.At.IsZero() ||
			(r.Direction != "sender" && r.Direction != "receiver") {
			return nil, errHAPeerState
		}
		if (r.Direction == "sender" && r.OriginOutcomeSHA != "") ||
			(r.Direction == "receiver" && !validHADigest(r.OriginOutcomeSHA)) {
			return nil, errHAPeerState
		}
		rec.ReservationSHA = reviewHash(raw)
		var pages []haPeerPage
		if _, e = j.peerRead(id, "payload", &pages, haPeerMaxPayload); e != nil || !haPeerValidPages(r.Proof, pages) {
			return nil, errHAPeerState
		}
		if r.Direction == "sender" {
			if _, e = j.haPeerOriginal(r, pages, false); e != nil {
				return nil, e
			}
		}
		if names["attempt.json"] {
			var at haPeerAttempt
			b, e := j.peerRead(id, "attempt", &at, haPeerMaxRecord)
			if e != nil || at.ReservationSHA != rec.ReservationSHA || !validHADigest(at.OriginOutcomeSHA) ||
				at.At.IsZero() || at.At.Before(r.At) {
				return nil, errHAPeerState
			}
			if r.Direction == "receiver" {
				if at.OriginOutcomeSHA != r.OriginOutcomeSHA || !validDeliveryEventID(at.AuditEventID) {
					return nil, errHAPeerState
				}
			} else {
				outcome, e := j.haPeerOriginal(r, pages, true)
				if e != nil || at.OriginOutcomeSHA != outcome || at.AuditEventID != "" {
					return nil, errHAPeerState
				}
			}
			rec.Attempt, rec.AttemptSHA = &at, reviewHash(b)
		}
		if names["terminal.json"] {
			var terminal haPeerTerminal
			b, e := j.peerRead(id, "terminal", &terminal, haPeerMaxRecord)
			if e != nil || terminal.ReservationSHA != rec.ReservationSHA ||
				!validDeliveryEventID(terminal.AuditEventID) || terminal.At.IsZero() ||
				terminal.At.Before(r.At) {
				return nil, errHAPeerState
			}
			if terminal.State == "reconciled_predecessor" {
				if r.Direction != "receiver" || haPeerMethod(terminal.DispositionActor) == "" ||
					len(terminal.DispositionActor) > 256 || !validReviewReason(terminal.DispositionTicket, terminal.DispositionReason) {
					return nil, errHAPeerState
				}
			} else if terminal.DispositionActor != "" || terminal.DispositionTicket != "" || terminal.DispositionReason != "" {
				return nil, errHAPeerState
			}
			if terminal.State == "not_dispatched" {
				outcome, e := j.haPeerCancelledOutcome(r, pages)
				if r.Direction != "sender" || rec.Attempt != nil || terminal.AttemptSHA != "" ||
					terminal.ReceiptSHA != "" || e != nil || terminal.OriginalOutcomeSHA != outcome {
					return nil, errHAPeerState
				}
			} else {
				if rec.Attempt == nil || terminal.AttemptSHA != rec.AttemptSHA ||
					terminal.At.Before(rec.Attempt.At) || terminal.OriginalOutcomeSHA != "" {
					return nil, errHAPeerState
				}
				if r.Direction == "sender" {
					if (terminal.State != "confirmed" && terminal.State != "peer_predecessor") || !validHADigest(terminal.ReceiptSHA) {
						return nil, errHAPeerState
					}
				} else if (terminal.State != "applied" && terminal.State != "reconciled_applied" && terminal.State != "reconciled_predecessor") ||
					terminal.ReceiptSHA != "" || terminal.AuditEventID == rec.Attempt.AuditEventID {
					return nil, errHAPeerState
				}
			}
			rec.Terminal, rec.TerminalSHA = &terminal, reviewHash(b)
		} else {
			pending++
		}
		if names["rejoin-intent.json"] || names["rejoin-terminal.json"] {
			if e := j.readHAPeerRejoin(&rec, names); e != nil {
				return nil, e
			}
		}
		result[id] = rec
	}
	if pending > 1 || haPeerTransactionSlots(result) > haPeerMaxTransactions {
		return nil, errHAPeerState
	}
	repairIDs := map[string]bool{}
	for _, rec := range result {
		id := ""
		if rec.RejoinIntent != nil {
			id = rec.RejoinIntent.ID
		} else if rec.RejoinTerminal != nil {
			id = rec.RejoinTerminal.ID
		}
		if id != "" {
			if _, exists := result[id]; exists || repairIDs[id] {
				return nil, errHAPeerState
			}
			repairIDs[id] = true
		}
	}
	return result, nil
}
func (j *reviewJournal) confirmHAPeerRecord(rec haPeerRecord) bool {
	id := rec.Reservation.Proof.ID
	expected := map[string]string{"payload": rec.Reservation.Proof.PayloadSHA, "reserve": rec.ReservationSHA}
	if rec.Attempt != nil {
		expected["attempt"] = rec.AttemptSHA
	}
	if rec.Terminal != nil {
		expected["terminal"] = rec.TerminalSHA
	}
	if rec.RejoinIntent != nil {
		expected["rejoin-intent"] = rec.RejoinIntentSHA
	}
	if rec.RejoinTerminal != nil {
		expected["rejoin-terminal"] = rec.RejoinTerminalSHA
	}
	for suffix, digest := range expected {
		path := filepath.Join(j.peerDir(), id+"."+suffix+".json")
		st, e := os.Lstat(path)
		if e != nil || !syncAuditSegment(path, st) {
			return false
		}
		var raw json.RawMessage
		limit := int64(haPeerMaxRecord)
		if suffix == "payload" {
			limit = haPeerMaxPayload
		}
		b, e := j.peerRead(id, suffix, &raw, limit)
		named, n := os.Lstat(path)
		if e != nil || n != nil || reviewHash(b) != digest || !sameAuditHistoryObservation(st, named) {
			return false
		}
	}
	return syncDeliveryDir(j.peerDir()) == nil && syncDeliveryDir(j.dir) == nil
}

// Read-only observation: no journal or lock creation on GET.
func readHAPeerJournal(configPath string) (*reviewJournal, error) {
	dir, e := filepath.Abs(configPath + ".policy-review")
	if e != nil {
		return nil, e
	}
	st, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		return &reviewJournal{dir: dir}, nil
	}
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) {
		return nil, errHAPeerState
	}
	lock, e := lockExistingEvidence(filepath.Join(dir, "journal.lock"))
	if e != nil {
		return nil, e
	}
	return &reviewJournal{dir: dir, lock: lock}, nil
}
func closeHAPeerRead(j *reviewJournal) {
	if j.lock != nil {
		j.close()
	}
}
func haPeerObserveConfig(path string, c Config) bool {
	raw, e := json.MarshalIndent(c, "", "  ")
	if e != nil {
		return false
	}
	raw = append(raw, '\n')
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !securityHistoryOwned(st) {
		return false
	}
	b, e := packageReadState(path, packageAPIStateMax, false)
	named, n := os.Lstat(path)
	return e == nil && n == nil && sameAuditHistoryObservation(st, named) && bytes.Equal(raw, b)
}

// A durable disposition is not necessarily a converged policy. Keep the
// divergence fence after a receiver proves the predecessor instead of target.
func haPeerDivergent(rec haPeerRecord) bool {
	return rec.Terminal != nil && (rec.Terminal.State == "reconciled_predecessor" || rec.Terminal.State == "peer_predecessor")
}
func (j *reviewJournal) checkHAPeerSettled() error {
	records, e := j.readHAPeerRecords()
	if e != nil {
		return e
	}
	for _, r := range records {
		if haPeerFenceHeld(r) || (j.lock != nil && !j.confirmHAPeerRecord(r)) {
			return errHAPeerState
		}
	}
	return nil
}
func (j *reviewJournal) reserveHAPeer(r haPeerReservation, pages []haPeerPage) error {
	records, e := j.readHAPeerRecords()
	if e != nil || haPeerTransactionSlots(records) >= haPeerMaxTransactions || !haPeerValidPages(r.Proof, pages) {
		return errHAPeerState
	}
	var budget int64
	for id, rec := range records {
		if id == r.Proof.ID || haPeerFenceHeld(rec) ||
			(rec.RejoinIntent != nil && rec.RejoinIntent.ID == r.Proof.ID) ||
			(rec.RejoinTerminal != nil && rec.RejoinTerminal.ID == r.Proof.ID) {
			return errHAPeerState
		}
		st, e := os.Lstat(filepath.Join(j.peerDir(), id+".payload.json"))
		if e != nil {
			return e
		}
		budget += st.Size() + haPeerRecordMetadataBudget(rec)
	}
	b, e := json.Marshal(pages)
	if e != nil || budget+int64(len(b))+3*haPeerMaxRecord > haPeerMaxBytes {
		return errHAPeerState
	}
	// The record and payload are immutable. A partial/orphan file is a
	// custody fault, not an absent transaction or an invitation to retry.
	if _, e = j.peerWrite(r.Proof.ID, "payload", pages, haPeerMaxPayload); e != nil {
		return e
	}
	_, e = j.peerWrite(r.Proof.ID, "reserve", r, haPeerMaxRecord)
	return e
}

// Validate the original human intent and snapshot rather than treating a
// newly generated transaction ID or a matching live digest as approval.
func (j *reviewJournal) haPeerOriginal(r haPeerReservation, pages []haPeerPage, terminal bool) (string, error) {
	p := r.Proof
	var proposal policyReview
	raw, e := reviewJournalReadBounded(filepath.Join(j.dir, p.ID+".proposal.json"), &proposal, reviewHistoryMaxRecord)
	if e != nil || !validReviewSnapshot(proposal, p.ID) || proposal.Emergency != nil ||
		reviewHash(raw) != p.ProposalSHA || proposal.Author != p.Author ||
		proposal.Base != r.LocalBase || proposal.Target != r.LocalTarget {
		return "", errHAPeerState
	}
	before, e1 := haPeerProjectionPagesFor(proposal.Before, p.Version)
	after, e2 := haPeerProjectionPagesFor(proposal.After, p.Version)
	if p.Version == 5 && (e1 != nil || e2 != nil || !haPeerOriginalRulePages(before, after, pages)) {
		return "", errHAPeerState
	}
	if e1 != nil || e2 != nil || haPeerHash(after) != haPeerHash(pages) || haPeerDigest(p.ContextSHA, before) != p.BaseDigest {
		return "", errHAPeerState
	}
	var in reviewIntent
	raw, e = reviewJournalRead(filepath.Join(j.dir, p.ID+".intent.json"), &in)
	if e != nil || reviewHash(raw) != p.IntentSHA || in.Version != p.ID ||
		in.ProposalSHA != p.ProposalSHA || in.Base != r.LocalBase || in.Target != r.LocalTarget ||
		in.Author != p.Author || in.Reviewer != p.Reviewer || in.Authorization != p.Authorization ||
		!validReviewIntentAuthorization(in) || in.At.IsZero() || !in.At.Before(in.Expires) ||
		!in.Expires.Equal(proposal.Expires) || in.Before != reviewHash(proposal.Before) ||
		in.After != reviewHash(proposal.After) {
		return "", errHAPeerState
	}
	if !terminal {
		return "", nil
	}
	var out reviewOutcome
	raw, e = reviewJournalRead(filepath.Join(j.dir, p.ID+".outcome.json"), &out)
	if e != nil || out.IntentSHA != p.IntentSHA || out.State != "applied" || out.At.IsZero() || out.At.Before(in.At) {
		return "", errHAPeerState
	}
	if j.lock != nil {
		path := filepath.Join(j.dir, p.ID+".outcome.json")
		st, e := os.Lstat(path)
		if e != nil || !syncAuditSegment(path, st) || syncDeliveryDir(j.dir) != nil {
			return "", errHAPeerState
		}
		var observed reviewOutcome
		b, e := reviewJournalRead(path, &observed)
		if e != nil || !bytes.Equal(b, raw) {
			return "", errHAPeerState
		}
	}
	return reviewHash(raw), nil
}
func (j *reviewJournal) haPeerCancelledOutcome(r haPeerReservation, pages []haPeerPage) (string, error) {
	if _, e := j.haPeerOriginal(r, pages, false); e != nil {
		return "", e
	}
	path := filepath.Join(j.dir, r.Proof.ID+".outcome.json")
	var out reviewOutcome
	b, e := reviewJournalRead(path, &out)
	if e != nil || out.IntentSHA != r.Proof.IntentSHA || out.State != "not_dispatched" || out.At.IsZero() {
		return "", errHAPeerState
	}
	if j.lock != nil {
		st, e := os.Lstat(path)
		if e != nil || !syncAuditSegment(path, st) || syncDeliveryDir(j.dir) != nil {
			return "", errHAPeerState
		}
		var again reviewOutcome
		latest, e := reviewJournalRead(path, &again)
		if e != nil || !bytes.Equal(latest, b) {
			return "", errHAPeerState
		}
	}
	return reviewHash(b), nil
}
func (a *adminServer) cancelHAPeerSender(j *reviewJournal, rt *runtimeState, id string) error {
	records, e := j.readHAPeerRecords()
	rec, ok := records[id]
	if e != nil || !ok || rec.Reservation.Direction != "sender" || rec.Attempt != nil || rec.Terminal != nil ||
		!j.confirmHAPeerRecord(rec) || !confirmReviewConfig(a.srv.configPath, rt.cfg, rec.Reservation.LocalBase) {
		return errHAPeerState
	}
	var pages []haPeerPage
	if _, e = j.peerRead(id, "payload", &pages, haPeerMaxPayload); e != nil {
		return e
	}
	outcome, e := j.haPeerCancelledOutcome(rec.Reservation, pages)
	if e != nil || a.audit == nil {
		return errHAPeerState
	}
	event := a.audit.addEntry("system:ha_peer", "ha_peer.not_dispatched", haPeerAuditDetail(rec))
	if !event.Durable {
		return errHAPeerState
	}
	term := haPeerTerminal{ReservationSHA: rec.ReservationSHA, State: "not_dispatched",
		OriginalOutcomeSHA: outcome, AuditEventID: event.EventID, At: time.Now().UTC()}
	_, e = j.peerWrite(id, "terminal", term, haPeerMaxRecord)
	return e
}

func (a *adminServer) reserveHAPeerSender(j *reviewJournal, rt *runtimeState, c Config, p policyReview, intentSHA string) (haPeerMessage, error) {
	version := haPeerPolicyVersion(rt.cfg, c)
	if !a.haPeerReady(c.HA) || version == 0 || !confirmReviewConfig(a.srv.configPath, rt.cfg, p.Base) {
		return haPeerMessage{}, errHAPeerState
	}
	var in reviewIntent
	raw, e := reviewJournalRead(filepath.Join(j.dir, p.Version+".intent.json"), &in)
	if e != nil || reviewHash(raw) != intentSHA {
		return haPeerMessage{}, errHAPeerState
	}
	ctx, pages := haPeerContext(rt, version), haPeerPagesFor(c, version)
	basePages := haPeerPagesFor(rt.cfg, version)
	if version == 5 {
		basePages = haPeerRulePages(rt, rt.cfg)
		pages = haPeerRulePages(rt, c)
		if len(basePages) == 0 || len(pages) == 0 {
			return haPeerMessage{}, errHAPeerState
		}
	}
	proof := haPeerProof{Version: version, ID: p.Version, Source: c.HA.NodeID, Target: c.HA.PeerNodeID,
		Author: in.Author, Reviewer: in.Reviewer, Method: haPeerMethod(in.Author), Authorization: in.Authorization,
		ProposalSHA: in.ProposalSHA, IntentSHA: intentSHA, ContextSHA: ctx,
		BaseDigest: haPeerDigest(ctx, basePages), TargetDigest: haPeerDigest(ctx, pages), PayloadSHA: haPeerHash(pages)}
	r := haPeerReservation{Direction: "sender", Proof: proof, LocalBase: p.Base, LocalTarget: p.Target, At: time.Now().UTC()}
	if _, e = j.haPeerOriginal(r, pages, false); e != nil || !haPeerValidPages(proof, pages) {
		return haPeerMessage{}, errHAPeerState
	}
	// Reserve the full wire budget before local publication; outcome hash is
	// fixed-width, but not asserted until the real terminal exists. The same
	// message, with the placeholder outcome, is what the standby prepares.
	m := haPeerMessage{proof, strings.Repeat("0", 64), pages}
	if !m.valid() {
		return haPeerMessage{}, errHAPeerState
	}
	return m, j.reserveHAPeer(r, pages)
}

// This is a dedicated, local state observation, not a traffic/fencing proof.
func haPeerCurrent(rt *runtimeState, version int) string {
	if rt == nil {
		return ""
	}
	pages := haPeerPagesFor(rt.cfg, version)
	if version == 5 {
		pages = haPeerRulePages(rt, rt.cfg)
		if len(pages) == 0 {
			return ""
		}
	}
	return haPeerDigest(haPeerContext(rt, version), pages)
}
func haPeerAckFor(rt *runtimeState, id string, rec *haPeerRecord, version int) haPeerAck {
	c := rt.cfg.HA
	out := haPeerAck{Version: version, Source: c.PeerNodeID, Target: c.NodeID, Role: c.Role, ID: id, State: "absent", CurrentDigest: haPeerCurrent(rt, version)}
	if rec == nil {
		return out
	}
	r := rec.Reservation
	out.ProofSHA = haPeerHash(r.Proof)
	out.OutcomeSHA = r.OriginOutcomeSHA
	out.TargetDigest = r.Proof.TargetDigest
	out.State = "reserved"
	if rec.Attempt != nil {
		out.State = "uncertain"
	}
	if rec.Terminal != nil {
		out.State = rec.Terminal.State
		out.ReceiptSHA = rec.TerminalSHA
	}
	return out
}
func (a *adminServer) handleHAPeerTransactionStatus(w http.ResponseWriter, r *http.Request) {
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e == nil && q.Has("rejoin") {
		a.handleHAPeerRejoinStatus(w, r, q)
		return
	}
	id := q.Get("transaction_id")
	version := 1
	if len(q) == 2 && len(q["projection_version"]) == 1 {
		switch q.Get("projection_version") {
		case "2":
			version = 2
		case "3":
			version = 3
		case "4":
			version = 4
		case "5":
			version = 5
		case "6":
			version = 6
		case "7":
			version = haPeerRuntimeVersion
		case "8":
			version = haPeerUploadVersion
		}
	}
	if e != nil || (version == 1 && len(q) != 1) || (version != 1 && len(q) != 2) || len(q["transaction_id"]) != 1 || !validDeliveryEventID(id) {
		http.Error(w, "invalid peer transaction selector", 400)
		return
	}
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil || !a.haPeerReady(rt.cfg.HA) || rt.cfg.HA.Role != "secondary" {
		http.Error(w, "peer transaction unavailable", 503)
		return
	}
	j, e := readHAPeerJournal(s.configPath)
	if e != nil {
		http.Error(w, "peer journal unavailable", 503)
		return
	}
	defer closeHAPeerRead(j)
	records, e := j.readHAPeerRecords()
	if e != nil {
		http.Error(w, "peer journal uncertain", 503)
		return
	}
	var rec *haPeerRecord
	if x, ok := records[id]; ok {
		if x.Reservation.Proof.Version != version || x.Reservation.Direction != "receiver" || x.Reservation.Proof.Source != rt.cfg.HA.PeerNodeID ||
			x.Reservation.Proof.Target != rt.cfg.HA.NodeID {
			http.Error(w, "peer binding conflict", 409)
			return
		}
		if !j.confirmHAPeerRecord(x) || (x.Terminal != nil && !a.haPeerCompletedAudit(r.Context(), x)) {
			http.Error(w, "peer receipt durability or audit linkage uncertain", 503)
			return
		}
		rec = &x
	}
	out := haPeerAckFor(rt, id, rec, version)
	if !haPeerObserveConfig(s.configPath, rt.cfg) || !validHADigest(out.CurrentDigest) {
		http.Error(w, "peer readback unavailable", 503)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, out)
}
func haPeerCandidate(rt *runtimeState, m haPeerMessage) (Config, error) {
	if !m.valid() || m.Proof.ContextSHA != haPeerContext(rt, m.Proof.Version) || m.Proof.BaseDigest != haPeerCurrent(rt, m.Proof.Version) ||
		len(m.Pages) != len(rt.cfg.Sites) {
		return Config{}, errHAConflict
	}
	c, e := cloneConfig(rt.cfg)
	if e != nil {
		return Config{}, e
	}
	for i, row := range m.Pages {
		if c.Sites[i].Name != row.Site {
			return Config{}, errHAConflict
		}
		c.Sites[i].PagePolicies = row.Pages
		if m.Proof.Version == 2 {
			c.Sites[i].EngineMode = *row.SiteMode
		}
		if m.Proof.Version == 5 {
			c.Sites[i].RuleVersion = row.RuleVersion
		}
		if m.Proof.Version == haPeerUploadVersion {
			c.Sites[i].UploadPolicy = row.Upload.Policy
		}
	}
	if m.Proof.Version == 2 {
		c.EngineMode = *m.Pages[0].GlobalMode
		c.Profiles = append([]Profile(nil), (*m.Pages[0].Profiles)...)
	}
	if m.Proof.Version == 3 && !haPeerApplyNamedTuning(&c, *m.Pages[0].PolicyTuning) {
		return Config{}, errHAConflict
	}
	if m.Proof.Version == 4 && !haPeerApplyRouting(rt.cfg, &c, m.Pages[0].Routing) {
		return Config{}, errHAConflict
	}
	if m.Proof.Version == 6 && !haPeerApplyTopology(rt.cfg, &c, m.Pages[0].Topology) {
		return Config{}, errHAConflict
	}
	if m.Proof.Version == haPeerRuntimeVersion {
		haPeerSetRuntime(&c, *m.Pages[0].Runtime)
	}
	targetPages := haPeerPagesFor(c, m.Proof.Version)
	if m.Proof.Version == 5 {
		targetPages = haPeerRulePages(rt, c)
		if len(targetPages) == 0 {
			return Config{}, errHAConflict
		}
	}
	if haPeerPolicyVersion(rt.cfg, c) != m.Proof.Version || c.validate() != nil || reviewRuleChanges(rt, c) != nil ||
		reviewBotChanges(rt.cfg, c, time.Now()) != nil || reviewThreatPolicyChanges(rt.cfg, c, time.Now()) != nil ||
		reviewApplicationSessionRevocations(rt.cfg, c) != nil || reviewUploadPolicyChanges(rt.cfg, c) != nil ||
		haPeerDigest(m.Proof.ContextSHA, targetPages) != m.Proof.TargetDigest {
		return Config{}, errHAConflict
	}
	return c, nil
}
func haPeerAuditActor(p haPeerProof) string { return "peer:" + p.Source }
func haPeerAuditDetail(rec haPeerRecord) string {
	return fmt.Sprintf("transaction=%s reservation=%s proof=%s", rec.Reservation.Proof.ID, rec.ReservationSHA, haPeerHash(rec.Reservation.Proof))
}

// Prove the exact retained intent rather than inventing it after restart.
func haPeerRetainedIntent(ctx context.Context, a *auditLog, rec haPeerRecord) bool {
	if a == nil || rec.Attempt == nil || !a.persistMu.TryLock() {
		return false
	}
	defer a.persistMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	count := 0
	var foundPath string
	observed := map[string]os.FileInfo{}
	e := a.scanAuditEvidence(ctx, true, func(path string, raw []byte) error {
		var row auditEntry
		if json.Unmarshal(raw, &row) != nil {
			return errHAPeerState
		}
		if row.EventID != rec.Attempt.AuditEventID {
			return nil
		}
		count++
		canonical, err := json.Marshal(row)
		if count != 1 || err != nil || !bytes.Equal(canonical, raw) || !row.Durable || row.Truncated ||
			row.User != haPeerAuditActor(rec.Reservation.Proof) || row.Action != "ha_peer.intent" ||
			row.Detail != haPeerAuditDetail(rec) {
			return errHAPeerState
		}
		foundPath = path
		return nil
	}, func(path string, st os.FileInfo) { observed[path] = st })
	return e == nil && count == 1 && foundPath != "" && syncAuditSegment(foundPath, observed[foundPath]) &&
		syncDeliveryDir(filepath.Dir(foundPath)) == nil
}

func (a *adminServer) handleHAPeerTransaction(w http.ResponseWriter, r *http.Request) {
	var m haPeerMessage
	if r.URL.RawQuery != "" || decodeHAJSON(r.Body, &m) != nil || !m.valid() {
		http.Error(w, "invalid peer transaction", 400)
		return
	}
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil || !a.haPeerReady(rt.cfg.HA) || rt.cfg.HA.Role != "secondary" ||
		m.Proof.Source != rt.cfg.HA.PeerNodeID || m.Proof.Target != rt.cfg.HA.NodeID ||
		a.review.State == "apply_failed_or_uncertain" || a.review.State == "applied_audit_uncertain" ||
		(a.review.State == "pending" && time.Now().Before(a.review.Expires)) {
		http.Error(w, "peer transaction not admitted", 409)
		return
	}
	j, e := lockReviewJournal(s.configPath)
	if e != nil {
		http.Error(w, "peer journal unavailable", 503)
		return
	}
	defer j.close()
	if j.checkRecordsExcept("") != nil {
		http.Error(w, "local journal unresolved", 503)
		return
	}
	records, e := j.readHAPeerRecords()
	if e != nil {
		http.Error(w, "peer journal unresolved", 503)
		return
	}
	id := m.Proof.ID
	rec, exists := records[id]
	if exists {
		if rec.Reservation.Direction != "receiver" || rec.Reservation.Proof != m.Proof ||
			rec.Reservation.OriginOutcomeSHA != m.OriginOutcomeSHA {
			http.Error(w, "peer transaction conflict", 409)
			return
		}
		if rec.Terminal != nil {
			if !j.confirmHAPeerRecord(rec) || !haPeerObserveConfig(s.configPath, rt.cfg) || !a.haPeerCompletedAudit(r.Context(), rec) {
				http.Error(w, "retained receipt or audit linkage unavailable", 503)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, haPeerAckFor(rt, id, &rec, m.Proof.Version))
			return
		}
	}
	var reserve haPeerReservation
	if !exists {
		c, e := haPeerCandidate(rt, m)
		base, target := haPeerHash(rt.cfg), haPeerHash(c)
		if e != nil || !confirmReviewConfig(s.configPath, rt.cfg, base) {
			http.Error(w, "peer base or candidate conflict", 409)
			return
		}
		reserve = haPeerReservation{Direction: "receiver", Proof: m.Proof, LocalBase: base, LocalTarget: target, OriginOutcomeSHA: m.OriginOutcomeSHA, At: time.Now().UTC()}
	}
	// Reserve capacity before any new reservation or dispatch. A terminal
	// observation of an existing attempted transaction only needs one slot.
	var capacity *auditWriteReservation
	if !exists || rec.Terminal == nil {
		if a.audit == nil {
			http.Error(w, "peer audit unavailable", 503)
			return
		}
		slots := 2
		if rec.Attempt != nil {
			slots = 1
		}
		capacity, e = a.audit.reserveAuditWrites(slots)
		if e != nil {
			http.Error(w, "peer audit capacity unavailable; no new apply", 503)
			return
		}
		defer a.audit.releaseAuditWrites(capacity)
	}
	if !exists {
		if j.reserveHAPeer(reserve, m.Pages) != nil {
			http.Error(w, "peer reservation unavailable", 503)
			return
		}
		records, e = j.readHAPeerRecords()
		if e != nil {
			http.Error(w, "peer reservation uncertain", 503)
			return
		}
		rec = records[id]
	}
	if !j.confirmHAPeerRecord(rec) {
		http.Error(w, "peer reservation durability uncertain", 503)
		return
	}
	state := "applied"
	if rec.Attempt != nil {
		// An interrupted dispatch never replays Apply. Exact durable target
		// and retained intent allow a distinct reconciliation observation.
		if haPeerCurrent(rt, m.Proof.Version) != m.Proof.TargetDigest ||
			!confirmReviewConfig(s.configPath, rt.cfg, rec.Reservation.LocalTarget) ||
			!haPeerRetainedIntent(r.Context(), a.audit, rec) {
			http.Error(w, "peer transaction uncertain; reconciliation required", 503)
			return
		}
		state = "reconciled_applied"
	} else {
		c, e := haPeerCandidate(rt, m)
		if e != nil || !confirmReviewConfig(s.configPath, rt.cfg, rec.Reservation.LocalBase) ||
			haPeerHash(c) != rec.Reservation.LocalTarget || !a.haPeerReady(rt.cfg.HA) || r.Context().Err() != nil {
			http.Error(w, "peer predecessor changed", 409)
			return
		}
		// An upload mode change quiesces the affected sites on this node too,
		// exactly as on the primary. Nothing is written before the drain, so a
		// busy refusal is safely retried by the sender.
		uploadDrains, e := s.holdUploadModeChanges(rt.cfg, c)
		if e != nil {
			http.Error(w, "peer upload admission busy", 503)
			return
		}
		if !waitUploadDrains(r.Context(), uploadDrains) {
			releaseUploadDrains(uploadDrains)
			http.Error(w, "peer upload drain incomplete", 503)
			return
		}
		event, e := newDeliveryEventID()
		if e != nil {
			releaseUploadDrains(uploadDrains)
			http.Error(w, "peer intent unavailable", 503)
			return
		}
		attempt := haPeerAttempt{ReservationSHA: rec.ReservationSHA, OriginOutcomeSHA: m.OriginOutcomeSHA, AuditEventID: event, At: time.Now().UTC()}
		digest, e := j.peerWrite(id, "attempt", attempt, haPeerMaxRecord)
		if e != nil {
			releaseUploadDrains(uploadDrains)
			http.Error(w, "peer attempt uncertain", 503)
			return
		}
		rec.Attempt, rec.AttemptSHA = &attempt, digest
		intentDetail := haPeerAuditDetail(rec)
		intent := a.audit.addCapacityEntry(haPeerAuditActor(m.Proof), "ha_peer.intent", intentDetail, event, nil, capacity)
		if !intent.Durable || intent.Truncated || intent.EventID != event || intent.Detail != intentDetail || !j.confirmHAPeerRecord(rec) {
			releaseUploadDrains(uploadDrains)
			http.Error(w, "peer intent audit uncertain", 503)
			return
		}
		rt.haAdmissionCommitted.Store(false)
		if s.applyHAPeerReviewedLocked(c) != nil {
			// Upload admission stays held (fail closed) until reconciled.
			http.Error(w, "peer apply uncertain", 503)
			return
		}
		rt = s.rt.Load()
		if rt == nil || haPeerCurrent(rt, m.Proof.Version) != m.Proof.TargetDigest ||
			!confirmReviewConfig(s.configPath, rt.cfg, rec.Reservation.LocalTarget) {
			http.Error(w, "peer target readback uncertain", 503)
			return
		}
		releaseUploadDrains(uploadDrains)
	}
	if a.audit == nil {
		http.Error(w, "peer terminal unavailable", 503)
		return
	}
	terminalID, idErr := newDeliveryEventID()
	if idErr != nil || terminalID == rec.Attempt.AuditEventID {
		http.Error(w, "peer terminal identity unavailable", 503)
		return
	}
	detail := haPeerAuditDetail(rec)
	event := a.audit.addCapacityEntry(haPeerAuditActor(m.Proof), "ha_peer."+state, detail, terminalID, idErr, capacity)
	if !event.Durable || event.Truncated || event.EventID != terminalID || event.Detail != detail {
		http.Error(w, "peer terminal audit uncertain", 503)
		return
	}
	term := haPeerTerminal{ReservationSHA: rec.ReservationSHA, AttemptSHA: rec.AttemptSHA, State: state, AuditEventID: event.EventID, At: time.Now().UTC()}
	digest, e := j.peerWrite(id, "terminal", term, haPeerMaxRecord)
	if e != nil {
		http.Error(w, "peer terminal persistence uncertain", 503)
		return
	}
	rec.Terminal, rec.TerminalSHA = &term, digest
	if !j.confirmHAPeerRecord(rec) || !a.haPeerCompletedAudit(r.Context(), rec) {
		http.Error(w, "peer terminal evidence uncertain", 503)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, haPeerAckFor(rt, id, &rec, m.Proof.Version))
}

// Outbound HTTPS uses normal CA/hostname verification AND a configured leaf
// pin before credentials are transmitted. No redirect, proxy, or arbitrary URL.
// haPeerTestRoots is nil in production (system roots). Only in-process
// two-node tests set it, so a test CA can be verified; the leaf pin and
// hostname checks still apply.
var haPeerTestRoots *x509.CertPool

func haPeerClient(c HAConfig) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: haPeerTestRoots, VerifyConnection: func(cs tls.ConnectionState) error {
		if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
			return errHAPeerState
		}
		sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
		if hex.EncodeToString(sum[:]) != c.PeerCertSHA256 {
			return errHAPeerState
		}
		return nil
	}}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func haPeerRequest(ctx context.Context, client *http.Client, c HAConfig, method, path string, body []byte, s *server) (haPeerAck, error) {
	var out haPeerAck
	req, e := http.NewRequestWithContext(ctx, method, trimSlash(c.PeerURL)+path, bytes.NewReader(body))
	if e != nil {
		return out, e
	}
	req.Header.Set("Authorization", "Bearer "+c.PeerToken)
	req.Header.Set("X-WAF-HA-Sync", "v2")
	req.Header.Set("Content-Type", "application/json")
	if s != nil {
		req.Header.Set(haEpochHeader, strconv.FormatUint(s.haLocalEpoch(), 10))
	}
	resp, e := client.Do(req)
	if e != nil {
		return out, e
	}
	defer resp.Body.Close()
	if s != nil {
		// A newer peer epoch makes this node step down before anything else.
		if pe, ok := parseHAEpoch(resp.Header.Get(haEpochHeader)); ok && pe > 0 {
			_, _ = s.haReconcileRole(pe)
		}
	}
	if resp.StatusCode != 200 || decodeHAReply(resp.Body, &out) != nil || (out.Version < 1 || out.Version > haPeerMaxVersion) ||
		out.Role != "secondary" || out.Source != c.NodeID || out.Target != c.PeerNodeID ||
		!validHADigest(out.CurrentDigest) {
		return haPeerAck{}, errHAPeerState
	}
	return out, nil
}
func haPeerAckMatches(m haPeerMessage, ack haPeerAck) bool {
	return ack.ID == m.Proof.ID && ack.ProofSHA == haPeerHash(m.Proof) &&
		ack.OutcomeSHA == m.OriginOutcomeSHA && ack.TargetDigest == m.Proof.TargetDigest
}
func (a *adminServer) prepareHAPeerDispatch(id string) (HAConfig, haPeerMessage, haPeerRecord, error) {
	var c HAConfig
	var m haPeerMessage
	var rec haPeerRecord
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil || !a.haPeerReady(rt.cfg.HA) || rt.cfg.HA.Role != "primary" {
		return c, m, rec, errHAPeerState
	}
	c = rt.cfg.HA
	j, e := lockReviewJournal(s.configPath)
	if e != nil {
		return c, m, rec, e
	}
	defer j.close()
	if j.checkRecordsExcept("") != nil {
		return c, m, rec, errHAPeerState
	}
	records, e := j.readHAPeerRecords()
	if e != nil {
		return c, m, rec, e
	}
	var ok bool
	rec, ok = records[id]
	if !ok || rec.Terminal != nil || rec.Reservation.Direction != "sender" ||
		rec.Reservation.Proof.Source != c.NodeID || rec.Reservation.Proof.Target != c.PeerNodeID {
		return c, m, rec, errHAPeerState
	}
	if rec.Attempt == nil && haPeerCurrent(rt, rec.Reservation.Proof.Version) == rec.Reservation.Proof.BaseDigest &&
		confirmReviewConfig(s.configPath, rt.cfg, rec.Reservation.LocalBase) {
		// Only an original, durable not_dispatched outcome permits cancellation.
		// No network is invoked for a cancelled or still ambiguous predecessor.
		_ = a.cancelHAPeerSender(j, rt, id)
		return c, m, rec, errHAPeerState
	}
	if haPeerCurrent(rt, rec.Reservation.Proof.Version) != rec.Reservation.Proof.TargetDigest ||
		!confirmReviewConfig(s.configPath, rt.cfg, rec.Reservation.LocalTarget) {
		return c, m, rec, errHAPeerState
	}
	var pages []haPeerPage
	if _, e = j.peerRead(id, "payload", &pages, haPeerMaxPayload); e != nil {
		return c, m, rec, e
	}
	outcome, e := j.haPeerOriginal(rec.Reservation, pages, true)
	if e != nil {
		return c, m, rec, e
	}
	m = haPeerMessage{rec.Reservation.Proof, outcome, pages}
	if !m.valid() {
		return c, m, rec, errHAPeerState
	}
	if !j.confirmHAPeerRecord(rec) {
		return c, m, rec, errHAPeerState
	}
	if rec.Attempt == nil {
		attempt := haPeerAttempt{ReservationSHA: rec.ReservationSHA, OriginOutcomeSHA: outcome, At: time.Now().UTC()}
		digest, e := j.peerWrite(id, "attempt", attempt, haPeerMaxRecord)
		if e != nil {
			return c, m, rec, e
		}
		rec.Attempt, rec.AttemptSHA = &attempt, digest
	}
	return c, m, rec, nil
}
func (a *adminServer) dispatchHAPeer(id string) {
	s := a.srv
	if s.ha == nil || !s.ha.peerDispatchMu.TryLock() {
		return
	}
	defer s.ha.peerDispatchMu.Unlock()
	c, m, rec, e := a.prepareHAPeerDispatch(id)
	if e != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	client := haPeerClient(c)
	defer client.CloseIdleConnections()
	// Always query the exact ID first, including the first send and every
	// restart/retry. Only the same immutable payload may be sent afterward.
	path := "/api/ha/peer-status?transaction_id=" + url.QueryEscape(id)
	if m.Proof.Version != 1 {
		path += fmt.Sprintf("&projection_version=%d", m.Proof.Version)
	}
	ack, e := haPeerRequest(ctx, client, c, "GET", path, nil, s)
	if e != nil || ack.ID != id || ack.Version != m.Proof.Version {
		return
	}
	switch ack.State {
	case "absent":
		if ack.ProofSHA != "" || ack.OutcomeSHA != "" || ack.ReceiptSHA != "" || ack.CurrentDigest != m.Proof.BaseDigest {
			return
		}
	case "reserved", "uncertain":
		if !haPeerAckMatches(m, ack) || (ack.CurrentDigest != m.Proof.BaseDigest && ack.CurrentDigest != m.Proof.TargetDigest) {
			return
		}
	case "applied", "reconciled_applied", "reconciled_predecessor":
		if !haPeerAckMatches(m, ack) {
			return
		}
	default:
		return
	}
	if rt := s.rt.Load(); rt == nil || rt.cfg.HA.Role != "primary" {
		return // stepped down on a newer peer epoch: never send
	}
	if ack.State != "applied" && ack.State != "reconciled_applied" && ack.State != "reconciled_predecessor" {
		body, e := json.Marshal(m)
		if e != nil {
			return
		}
		ack, e = haPeerRequest(ctx, client, c, "PUT", "/api/ha/peer-config", body, s)
		if e != nil {
			return
		}
	}
	state := "confirmed"
	expected := m.Proof.TargetDigest
	if ack.State == "reconciled_predecessor" {
		state = "peer_predecessor"
		expected = m.Proof.BaseDigest
	}
	if ack.Version != m.Proof.Version || !haPeerAckMatches(m, ack) ||
		(ack.State != "applied" && ack.State != "reconciled_applied" && ack.State != "reconciled_predecessor") ||
		ack.CurrentDigest != expected || !validHADigest(ack.ReceiptSHA) {
		return
	}
	// The network is outside Apply. Revalidate all local durable authority
	// and current target after the observation before accepting the receipt.
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil || rt.cfg.HA != c || !a.haPeerReady(c) ||
		haPeerCurrent(rt, m.Proof.Version) != m.Proof.TargetDigest || !confirmReviewConfig(s.configPath, rt.cfg, rec.Reservation.LocalTarget) {
		return
	}
	j, e := lockReviewJournal(s.configPath)
	if e != nil {
		return
	}
	defer j.close()
	if j.checkRecordsExcept("") != nil {
		return
	}
	records, e := j.readHAPeerRecords()
	current, ok := records[id]
	if e != nil || !ok || current.Terminal != nil || current.ReservationSHA != rec.ReservationSHA || current.AttemptSHA != rec.AttemptSHA ||
		!j.confirmHAPeerRecord(current) {
		return
	}
	if a.audit == nil {
		return
	}
	event := a.audit.addEntry("system:ha_peer", "ha_peer."+state, haPeerAuditDetail(rec)+" receipt="+ack.ReceiptSHA)
	if !event.Durable {
		return
	}
	term := haPeerTerminal{ReservationSHA: rec.ReservationSHA, AttemptSHA: rec.AttemptSHA, State: state,
		ReceiptSHA: ack.ReceiptSHA, AuditEventID: event.EventID, At: time.Now().UTC()}
	_, _ = j.peerWrite(id, "terminal", term, haPeerMaxRecord) // failure retains an unresolved/invalid ledger; never publish success from memory
}

type haPeerDispositionInput struct {
	ID             string `json:"transaction_id"`
	ReservationSHA string `json:"reservation_sha256"`
	BaseSHA        string `json:"base_sha256"`
	Ticket         string `json:"ticket"`
	Reason         string `json:"reason"`
}

// Explicit local administrator disposition of an interrupted receiver attempt.
// This records what is currently proven, not whether it ever dispatched.
func (a *adminServer) handleHAPeerPredecessor(w http.ResponseWriter, r *http.Request) {
	if !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "named administrator required", 403)
		return
	}
	var in haPeerDispositionInput
	if !reviewJSON(w, r, &in, 4096) {
		return
	}
	if !validDeliveryEventID(in.ID) || !validHADigest(in.ReservationSHA) || !validHADigest(in.BaseSHA) ||
		!validReviewReason(in.Ticket, in.Reason) {
		http.Error(w, "exact transaction, reservation, base and reason required", 400)
		return
	}
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil || !a.policyReviewIdentity(r, roleAdmin) || !a.haPeerReady(rt.cfg.HA) ||
		rt.cfg.HA.Role != "secondary" || a.review.State == "apply_failed_or_uncertain" ||
		a.review.State == "applied_audit_uncertain" || (a.review.State == "pending" && time.Now().Before(a.review.Expires)) {
		http.Error(w, "peer disposition unavailable", 409)
		return
	}
	j, e := lockReviewJournal(s.configPath)
	if e != nil {
		http.Error(w, "peer journal unavailable", 503)
		return
	}
	defer j.close()
	if j.checkRecordsExcept("") != nil {
		http.Error(w, "local journal unresolved", 503)
		return
	}
	records, e := j.readHAPeerRecords()
	rec, ok := records[in.ID]
	p := rec.Reservation.Proof
	if e != nil || !ok || rec.Reservation.Direction != "receiver" ||
		p.Source != rt.cfg.HA.PeerNodeID || p.Target != rt.cfg.HA.NodeID ||
		rec.ReservationSHA != in.ReservationSHA || p.BaseDigest != in.BaseSHA ||
		rec.Attempt == nil || rec.Terminal != nil || !j.confirmHAPeerRecord(rec) ||
		haPeerCurrent(rt, p.Version) != p.BaseDigest ||
		!confirmReviewConfig(s.configPath, rt.cfg, rec.Reservation.LocalBase) ||
		!haPeerRetainedIntent(r.Context(), a.audit, rec) {
		http.Error(w, "exact predecessor and retained intent not established", 409)
		return
	}
	actor := policyReviewActor(who(r))
	if haPeerMethod(actor) == "" || !a.policyReviewIdentity(r, roleAdmin) || r.Context().Err() != nil {
		http.Error(w, "administrator authority changed", 403)
		return
	}
	// Hash the bounded exact operator input instead of projecting free text
	// into notification/Syslog. Preserve the input in the protected receipt.
	event := a.audit.addEntry(actor, "ha_peer.reconciled_predecessor", haPeerAuditDetail(rec)+" disposition="+haPeerHash(in))
	if !event.Durable || event.Truncated {
		http.Error(w, "disposition audit uncertain", 503)
		return
	}
	term := haPeerTerminal{ReservationSHA: rec.ReservationSHA, AttemptSHA: rec.AttemptSHA,
		State: "reconciled_predecessor", AuditEventID: event.EventID, At: time.Now().UTC(),
		DispositionActor: actor, DispositionTicket: in.Ticket, DispositionReason: in.Reason}
	digest, e := j.peerWrite(in.ID, "terminal", term, haPeerMaxRecord)
	if e != nil {
		http.Error(w, "disposition persistence uncertain", 503)
		return
	}
	rec.Terminal, rec.TerminalSHA = &term, digest
	if !j.confirmHAPeerRecord(rec) {
		http.Error(w, "disposition durability uncertain", 503)
		return
	}
	setJSONSecurityHeaders(w)
	writeJSON(w, map[string]any{"transaction_id": in.ID, "state": term.State, "divergence_fence": true, "receipt_sha256": digest})
}

// Observe a retained successful transaction and the exact live local target.
// Caller holds Apply, but no network operation runs under that lock.
func (a *adminServer) haPeerVerifySnapshot(ctx context.Context, id, reserve string) (HAConfig, haPeerMessage, haPeerRecord, error) {
	var c HAConfig
	var m haPeerMessage
	var rec haPeerRecord
	s := a.srv
	rt := s.rt.Load()
	if rt == nil || !a.haPeerReady(rt.cfg.HA) || rt.cfg.HA.Role != "primary" {
		return c, m, rec, errHAPeerState
	}
	c = rt.cfg.HA
	j, e := readHAPeerJournal(s.configPath)
	if e != nil {
		return c, m, rec, e
	}
	defer closeHAPeerRead(j)
	if j.checkRecordsExcept("") != nil {
		return c, m, rec, errHAPeerState
	}
	records, e := j.readHAPeerRecords()
	rec, ok := records[id]
	p := rec.Reservation.Proof
	if e != nil || !ok || rec.ReservationSHA != reserve || rec.Reservation.Direction != "sender" ||
		rec.Terminal == nil || rec.Terminal.State != "confirmed" || rec.Attempt == nil ||
		p.Source != c.NodeID || p.Target != c.PeerNodeID || !j.confirmHAPeerRecord(rec) || !a.haPeerCompletedAudit(ctx, rec) ||
		haPeerCurrent(rt, p.Version) != p.TargetDigest ||
		!confirmReviewConfig(s.configPath, rt.cfg, rec.Reservation.LocalTarget) {
		return c, m, rec, errHAPeerState
	}
	var pages []haPeerPage
	if _, e = j.peerRead(id, "payload", &pages, haPeerMaxPayload); e != nil {
		return c, m, rec, e
	}
	outcome, e := j.haPeerOriginal(rec.Reservation, pages, true)
	if e != nil || outcome != rec.Attempt.OriginOutcomeSHA {
		return c, m, rec, errHAPeerState
	}
	m = haPeerMessage{p, outcome, pages}
	if !m.valid() {
		return c, m, rec, errHAPeerState
	}
	return c, m, rec, nil
}
func (a *adminServer) handleHAPeerVerify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID                string `json:"transaction_id"`
		ReservationSHA    string `json:"reservation_sha256"`
		RejoinTerminalSHA string `json:"rejoin_terminal_sha256,omitempty"`
	}
	if !a.policyReviewIdentity(r, roleOperator) {
		http.Error(w, "named operator required", 403)
		return
	}
	if !reviewJSON(w, r, &in, 1024) {
		return
	}
	if !validDeliveryEventID(in.ID) || !validHADigest(in.ReservationSHA) {
		http.Error(w, "exact transaction selector required", 400)
		return
	}
	if in.RejoinTerminalSHA != "" {
		if !validHADigest(in.RejoinTerminalSHA) {
			http.Error(w, "exact rejoin terminal required", 400)
			return
		}
		a.verifyCompletedHAPeerRejoin(w, r, in.ID, in.ReservationSHA, in.RejoinTerminalSHA)
		return
	}
	s := a.srv
	if s.ha == nil || !s.ha.peerDispatchMu.TryLock() {
		http.Error(w, "peer operation busy", 503)
		return
	}
	defer s.ha.peerDispatchMu.Unlock()
	s.applyMu.Lock()
	if !a.policyReviewIdentity(r, roleOperator) {
		s.applyMu.Unlock()
		http.Error(w, "authorization changed", 403)
		return
	}
	c, m, rec, e := a.haPeerVerifySnapshot(r.Context(), in.ID, in.ReservationSHA)
	s.applyMu.Unlock()
	if e != nil {
		http.Error(w, "exact local committed target unavailable", 409)
		return
	}
	client := haPeerClient(c)
	defer client.CloseIdleConnections()
	path := "/api/ha/peer-status?transaction_id=" + url.QueryEscape(in.ID)
	if m.Proof.Version != 1 {
		path += fmt.Sprintf("&projection_version=%d", m.Proof.Version)
	}
	ack, e := haPeerRequest(r.Context(), client, c, "GET", path, nil, s)
	if e != nil {
		http.Error(w, "peer readback unavailable", 503)
		return
	}
	observed := time.Now().UTC()
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if !a.policyReviewIdentity(r, roleOperator) || r.Context().Err() != nil {
		http.Error(w, "authorization changed", 403)
		return
	}
	c2, m2, rec2, e := a.haPeerVerifySnapshot(r.Context(), in.ID, in.ReservationSHA)
	if e != nil || c2 != c || m2.Proof != m.Proof || m2.OriginOutcomeSHA != m.OriginOutcomeSHA || rec2.TerminalSHA != rec.TerminalSHA {
		http.Error(w, "local observation changed", 409)
		return
	}
	matched := ack.Version == m.Proof.Version && haPeerAckMatches(m, ack) &&
		(ack.State == "applied" || ack.State == "reconciled_applied") &&
		ack.CurrentDigest == m.Proof.TargetDigest && ack.ReceiptSHA == rec.Terminal.ReceiptSHA
	if a.audit == nil || !a.audit.add(policyReviewActor(who(r)), "ha_peer.verify_readback",
		fmt.Sprintf("transaction=%s reservation=%s exact_match=%t", in.ID, in.ReservationSHA, matched)) {
		http.Error(w, "verification audit unavailable", 503)
		return
	}
	setJSONSecurityHeaders(w)
	// This is an ordered pair of observations, not an atomic snapshot or
	// a retained convergence claim, nor a traffic ownership proof.
	if !matched {
		w.WriteHeader(409)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"transaction_id": in.ID, "exact_match": matched,
		"peer_observed_at": observed, "local_rechecked_at": time.Now().UTC(), "atomic_snapshot": false, "traffic_ownership_verified": false})
}

func (a *adminServer) handleHAPeerResume(w http.ResponseWriter, r *http.Request) {
	switch r.URL.RawQuery {
	case "action=prepare_rejoin", "action=apply_rejoin", "action=confirm_rejoin":
		a.handleHAPeerRejoin(w, r)
		return
	}
	if r.URL.RawQuery == "action=verify_readback" {
		a.handleHAPeerVerify(w, r)
		return
	}
	if r.URL.RawQuery == "action=reconcile_predecessor" {
		a.handleHAPeerPredecessor(w, r)
		return
	}
	if r.URL.RawQuery != "" || !a.policyReviewIdentity(r, roleOperator) {
		http.Error(w, "named operator required", 403)
		return
	}
	s := a.srv
	s.applyMu.Lock()
	rt := s.rt.Load()
	if rt == nil || !a.haPeerReady(rt.cfg.HA) || rt.cfg.HA.Role != "primary" || !a.policyReviewIdentity(r, roleOperator) {
		s.applyMu.Unlock()
		http.Error(w, "peer resume unavailable", 409)
		return
	}
	j, e := lockReviewJournal(s.configPath)
	if e != nil {
		s.applyMu.Unlock()
		http.Error(w, "peer journal unavailable", 503)
		return
	}
	id := ""
	if j.checkRecordsExcept("") == nil {
		records, e := j.readHAPeerRecords()
		if e == nil {
			for k, x := range records {
				if x.Terminal == nil && x.Reservation.Direction == "sender" {
					id = k
				}
			}
		}
	}
	j.close()
	if id == "" || a.audit == nil || !a.audit.add(policyReviewActor(who(r)), "ha_peer.resume_requested", "transaction="+id) {
		s.applyMu.Unlock()
		http.Error(w, "no admissible pending peer transaction", 409)
		return
	}
	s.applyMu.Unlock()
	go a.dispatchHAPeerWithRetry(id)
	setJSONSecurityHeaders(w)
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{"transaction_id": id, "state": "readback_requested"})
}

// Operator status never upgrades a historical ACK into current convergence.
// The typed journal distinguishes a retained predecessor disposition from a
// target confirmation. Neither is a fresh observation of the remote node.
func haPeerRetainedDisposition(rec haPeerRecord) (string, string) {
	if rec.Terminal == nil {
		return "", ""
	}
	p := rec.Reservation.Proof
	if rec.RejoinTerminal != nil {
		if rec.Reservation.Direction == "sender" && rec.RejoinTerminal.State == "rejoin_confirmed" {
			return "peer_target_confirmed", p.TargetDigest
		}
		if rec.Reservation.Direction == "receiver" && (rec.RejoinTerminal.State == "rejoin_applied" || rec.RejoinTerminal.State == "rejoin_reconciled_applied") {
			return "local_target_applied", p.TargetDigest
		}
		return "", ""
	}
	if rec.Reservation.Direction == "sender" {
		switch rec.Terminal.State {
		case "confirmed":
			return "peer_target_confirmed", p.TargetDigest
		case "peer_predecessor":
			return "peer_predecessor_observed", p.BaseDigest
		case "not_dispatched":
			return "not_dispatched", ""
		}
	} else if rec.Reservation.Direction == "receiver" {
		switch rec.Terminal.State {
		case "applied", "reconciled_applied":
			return "local_target_applied", p.TargetDigest
		case "reconciled_predecessor":
			return "local_predecessor_observed", p.BaseDigest
		}
	}
	return "", ""
}

func (a *adminServer) observeHAPeerState(out *haState) {
	s := a.srv
	// Legacy polling uses a different digest. Even a busy local journal
	// must not make that digest appear to be a typed transaction result.
	if rt := s.rt.Load(); rt != nil && rt.cfg.HA.PeerTransactions {
		out.SyncState = "journal_observation_unavailable"
		out.LocalDigest, out.PeerDigest, out.AckDigest = "", "", ""
		out.LocalCommitted, out.Converged, out.Uncertain = false, false, true
	}
	if !s.applyMu.TryLock() {
		return
	}
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil || !a.haPeerReady(rt.cfg.HA) {
		return
	}
	j, e := readHAPeerJournal(s.configPath)
	if e != nil {
		out.SyncState = "journal_unavailable"
		return
	}
	defer closeHAPeerRead(j)
	records, e := j.readHAPeerRecords()
	if e != nil {
		out.SyncState = "journal_uncertain"
		out.Uncertain = true
		return
	}
	out.SyncState = "no_retained_transaction"
	out.Uncertain = false
	out.LocalDigest = ""
	out.PeerDigest = ""
	out.AckDigest = ""
	out.LocalCommitted = false
	out.Converged = false
	var latest *haPeerRecord
	for _, r := range records {
		if r.Reservation.Direction == "sender" && (rt.cfg.HA.Role != "primary" ||
			r.Reservation.Proof.Source != rt.cfg.HA.NodeID || r.Reservation.Proof.Target != rt.cfg.HA.PeerNodeID) ||
			r.Reservation.Direction == "receiver" && (rt.cfg.HA.Role != "secondary" ||
				r.Reservation.Proof.Target != rt.cfg.HA.NodeID || r.Reservation.Proof.Source != rt.cfg.HA.PeerNodeID) {
			out.SyncState = "binding_conflict"
			out.Uncertain = true
			return
		}
		if latest == nil || (haPeerFenceHeld(r) && !haPeerFenceHeld(*latest)) ||
			(haPeerFenceHeld(r) == haPeerFenceHeld(*latest) && (r.Reservation.At.After(latest.Reservation.At) ||
				(r.Reservation.At.Equal(latest.Reservation.At) && r.Reservation.Proof.ID > latest.Reservation.Proof.ID))) {
			v := r
			latest = &v
		}
	}
	if latest == nil {
		return
	}
	rec := *latest
	if !j.confirmHAPeerRecord(rec) {
		out.SyncState = "journal_uncertain"
		out.Uncertain = true
		return
	}
	out.LastTransactionID = rec.Reservation.Proof.ID
	out.PeerReservationSHA = rec.ReservationSHA
	out.PeerBaseDigest = rec.Reservation.Proof.BaseDigest
	out.PeerTargetDigest = rec.Reservation.Proof.TargetDigest
	out.PeerTerminalSHA = rec.TerminalSHA
	out.PeerRejoinPlanSHA = ""
	out.PeerRejoinTerminalSHA = rec.RejoinTerminalSHA
	out.PeerRejoinCandidate = haPeerDivergent(rec) && rec.RejoinTerminal == nil
	if rec.RejoinIntent != nil {
		out.PeerRejoinPlanSHA = rec.RejoinIntent.PlanSHA
	}
	out.PeerPredecessorCandidate = rec.Reservation.Direction == "receiver" && rec.Attempt != nil && rec.Terminal == nil &&
		haPeerCurrent(rt, rec.Reservation.Proof.Version) == rec.Reservation.Proof.BaseDigest &&
		haPeerObserveConfig(s.configPath, rt.cfg)
	out.LocalDigest = haPeerCurrent(rt, rec.Reservation.Proof.Version)
	// Legacy health polling uses a different projection; don't compare it.
	out.PeerDigest = ""
	out.Converged = false
	if rec.Reservation.Direction == "sender" {
		var pages []haPeerPage
		if _, e := j.peerRead(out.LastTransactionID, "payload", &pages, haPeerMaxPayload); e == nil {
			_, e = j.haPeerOriginal(rec.Reservation, pages, true)
			out.LocalCommitted = e == nil && out.LocalDigest == rec.Reservation.Proof.TargetDigest &&
				haPeerHash(rt.cfg) == rec.Reservation.LocalTarget && haPeerObserveConfig(s.configPath, rt.cfg)
		}
	} else {
		disposition, _ := haPeerRetainedDisposition(rec)
		out.LocalCommitted = disposition == "local_target_applied" && !haPeerFenceHeld(rec) && out.LocalDigest == rec.Reservation.Proof.TargetDigest &&
			haPeerHash(rt.cfg) == rec.Reservation.LocalTarget && haPeerObserveConfig(s.configPath, rt.cfg)
	}
	if rec.Terminal != nil {
		out.RetainedDisposition, out.RetainedDispositionSHA = haPeerRetainedDisposition(rec)
		out.SyncState = rec.Terminal.State + "_retained"
		if rec.RejoinTerminal != nil {
			out.SyncState = rec.RejoinTerminal.State + "_retained"
		}
		if haPeerFenceHeld(rec) {
			out.Uncertain = true
		} else if out.RetainedDisposition == "peer_target_confirmed" {
			out.AckDigest = out.RetainedDispositionSHA
		}
	} else {
		out.SyncState = "reserved"
		if rec.Attempt != nil {
			out.SyncState = "uncertain"
			out.Uncertain = true
		}
	}
}

// On-demand local journal inventory for a named global administrator. This
// is a typed read observation, not a durable readback, peer ACK or apply path.
func (a *adminServer) handleHAPeerInventory(w http.ResponseWriter, r *http.Request) {
	if a.srv == nil || !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	s := a.srv
	if !s.applyMu.TryLock() {
		http.Error(w, "peer journal busy", 503)
		return
	}
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil || !a.haPeerReady(rt.cfg.HA) || !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "peer journal unavailable", 503)
		return
	}
	j, err := readHAPeerJournal(s.configPath)
	if err != nil {
		http.Error(w, "peer journal unavailable", 503)
		return
	}
	defer closeHAPeerRead(j)
	records, err := j.readHAPeerRecords()
	if err != nil {
		http.Error(w, "peer journal uncertain", 503)
		return
	}
	type row struct {
		ID             string    `json:"transaction_id"`
		Version        int       `json:"projection_version"`
		Direction      string    `json:"direction"`
		At             time.Time `json:"reserved_at"`
		State          string    `json:"state"`
		Fence          bool      `json:"fence_held"`
		Reservation    string    `json:"reservation_sha256"`
		Target         string    `json:"target_sha256"`
		Terminal       string    `json:"terminal_sha256,omitempty"`
		RejoinTerminal string    `json:"rejoin_terminal_sha256,omitempty"`
	}
	rows := make([]row, 0, len(records))
	for _, rec := range records {
		p := rec.Reservation.Proof
		direction := rec.Reservation.Direction
		c := rt.cfg.HA
		if !(direction == "sender" && c.Role == "primary" && p.Source == c.NodeID && p.Target == c.PeerNodeID || direction == "receiver" && c.Role == "secondary" && p.Source == c.PeerNodeID && p.Target == c.NodeID) {
			http.Error(w, "peer journal binding conflict", 409)
			return
		}
		x := row{ID: p.ID, Version: p.Version, Direction: direction, At: rec.Reservation.At, State: "reserved", Fence: haPeerFenceHeld(rec), Reservation: rec.ReservationSHA, Target: p.TargetDigest, Terminal: rec.TerminalSHA}
		if rec.Attempt != nil {
			x.State = "uncertain"
		}
		if rec.Terminal != nil {
			x.State = rec.Terminal.State + "_retained"
		}
		if rec.RejoinIntent != nil && rec.RejoinTerminal == nil {
			x.State = "rejoin_intent_retained"
		}
		if rec.RejoinTerminal != nil {
			x.State = rec.RejoinTerminal.State + "_retained"
			x.RejoinTerminal = rec.RejoinTerminalSHA
		}
		rows = append(rows, x)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Fence != rows[j].Fence {
			return rows[i].Fence
		}
		if rows[i].At.Equal(rows[j].At) {
			return rows[i].ID < rows[j].ID
		}
		return rows[i].At.After(rows[j].At)
	})
	if r.Context().Err() != nil || !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "peer journal observation unavailable", 503)
		return
	}
	writeJSON(w, map[string]any{"coverage": "local_typed_journal_observation", "transactions": rows, "current_convergence_verified": false, "external_fencing_verified": false})
}

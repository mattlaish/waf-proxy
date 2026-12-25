package main

// HA v2: one configured primary publishes shared protection intent; the
// secondary checks a digest precondition under the durable Apply lock.
// Reachability and roles are advisory, never a fencing or VIP authority.
// No runtime state, credentials or local network bindings are replicated.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type HAConfig struct {
	Enabled                  bool   `json:"enabled"`
	Role                     string `json:"role"`       // primary | secondary — configured sync authority
	PeerURL                  string `json:"peer_url"`   // e.g. https://10.0.0.6:9090
	PeerToken                string `json:"peer_token"` // dedicated HA token of the peer (masked on read)
	SyncConfig               bool   `json:"sync_config"`
	PeerTransactions         bool   `json:"peer_transactions,omitempty"`
	NodeID                   string `json:"node_id,omitempty"`
	PeerNodeID               string `json:"peer_node_id,omitempty"`
	PeerCertSHA256           string `json:"peer_cert_sha256,omitempty"`
	RequireExternalAdmission bool   `json:"require_external_admission,omitempty"`
	RequireRejoinBaseline    bool   `json:"require_rejoin_baseline,omitempty"`
}

func defaultHAConfig() HAConfig {
	return HAConfig{Role: "primary", SyncConfig: true}
}

func (c HAConfig) validate() error {
	if c.PeerTransactions && !haPeerLaneConfig(c) {
		return errors.New("HA peer transactions require explicit independent node IDs, dedicated peer TLS pin and enabled sync without external rejoin/admission")
	}
	if c.RequireRejoinBaseline && (!c.Enabled || !c.RequireExternalAdmission || c.SyncConfig) {
		return errors.New("HA rejoin baseline requires external admission with remote sync disabled")
	}
	if !c.Enabled {
		return nil
	}
	if c.Role != "primary" && c.Role != "secondary" {
		return fmt.Errorf("ha: role must be primary or secondary")
	}
	if c.PeerURL == "" {
		return fmt.Errorf("ha: peer_url is required when enabled")
	}
	u, err := url.Parse(c.PeerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("ha: peer_url must be an https origin without userinfo, query, fragment, or path")
	}
	if c.SyncConfig && strings.TrimSpace(c.PeerToken) == "" {
		return fmt.Errorf("ha: peer_token is required when sync_config is enabled")
	}
	return nil
}

type haState struct {
	SyncState                string               `json:"sync_state"`
	AckDigest                string               `json:"ack_digest,omitempty"`
	PeerUp                   bool                 `json:"peer_up"`
	Role                     string               `json:"role"`      // active | standby | uncertain | solo
	LastSync                 string               `json:"last_sync"` // result text
	LastSeen                 time.Time            `json:"last_seen"`
	LastError                string               `json:"last_error,omitempty"`
	PeerState                string               `json:"peer_state"`
	PeerRole                 string               `json:"peer_role,omitempty"`
	PeerSyncEnabled          bool                 `json:"peer_sync_enabled"`
	PeerDigest               string               `json:"peer_digest,omitempty"`
	LocalDigest              string               `json:"local_digest,omitempty"`
	RejoinBaseline           string               `json:"rejoin_baseline,omitempty"`
	LocalCommitted           bool                 `json:"local_committed,omitempty"`
	Converged                bool                 `json:"converged,omitempty"`
	Uncertain                bool                 `json:"uncertain,omitempty"`
	LastTransactionID        string               `json:"last_transaction_id,omitempty"`
	PeerReservationSHA       string               `json:"peer_reservation_sha256,omitempty"`
	PeerBaseDigest           string               `json:"peer_base_sha256,omitempty"`
	PeerTargetDigest         string               `json:"peer_target_sha256,omitempty"`
	PeerTerminalSHA          string               `json:"peer_terminal_sha256,omitempty"`
	RetainedDisposition      string               `json:"retained_disposition,omitempty"`
	RetainedDispositionSHA   string               `json:"retained_disposition_sha256,omitempty"`
	PeerRejoinPlanSHA        string               `json:"peer_rejoin_plan_sha256,omitempty"`
	PeerRejoinTerminalSHA    string               `json:"peer_rejoin_terminal_sha256,omitempty"`
	PeerRejoinCandidate      bool                 `json:"peer_rejoin_candidate,omitempty"`
	PeerPredecessorCandidate bool                 `json:"peer_predecessor_candidate,omitempty"`
	ExternalAdmission        string               `json:"external_admission,omitempty"`
	AdmissionEvidence        *haAdmissionEvidence `json:"admission_evidence,omitempty"`
}

type haEngine struct {
	// Epoch hooks set by the server (nil in tests that build a bare engine).
	epochOut func() uint64
	epochIn  func(uint64)
	// storeSync pulls synced store settings on the standby (nil in tests).
	storeSync func(context.Context)
	mu        sync.Mutex
	cfg       HAConfig
	state     haState
	client    *http.Client
	log       *slog.Logger
	notify    *notifier

	peerDispatchMu sync.Mutex
	syncMu         sync.Mutex
	syncRunning    bool
	syncPending    *haSyncJob
	generation     uint64
	syncBase       string
	cancelSync     context.CancelFunc
}

type haSyncJob struct {
	peerURL      string
	peerToken    string
	config       Config
	generation   uint64
	txID         string
	sourceNodeID string
	originAuthor string
	originMethod string
}

func newHAEngine(log *slog.Logger, n *notifier) *haEngine {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil // management peer credentials never use environment proxy routing
	return &haEngine{
		cfg:    defaultHAConfig(),
		state:  haState{Role: "solo", PeerState: "disabled", SyncState: "disabled"},
		client: &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		log:    log,
		notify: n,
	}
}

func (h *haEngine) configure(c HAConfig) {
	h.syncMu.Lock()
	defer h.syncMu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cfg == c {
		return
	}
	h.generation++
	h.syncPending = nil
	h.syncBase = ""
	if h.cancelSync != nil {
		h.cancelSync()
		h.cancelSync = nil
	}
	h.cfg = c
	h.state = haState{Role: "solo", PeerState: "disabled", SyncState: "disabled"}
	if c.Enabled {
		h.state = haState{Role: "uncertain", PeerState: "unknown", SyncState: "disabled"}
		if c.SyncConfig {
			h.state.SyncState = "not_acknowledged"
			if c.Role == "secondary" {
				h.state.SyncState = "receiver"
			}
		}
	}
}

func (h *haEngine) snapshotCfg() HAConfig {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cfg
}

func (h *haEngine) status() haState {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := h.state
	out.LocalCommitted, out.Converged = false, false
	out.AckDigest, out.LastTransactionID = "", ""
	if h.cfg.Enabled && h.cfg.SyncConfig {
		out.SyncState = "blocked_unqualified"
	}
	if out.PeerUp && time.Since(out.LastSeen) > 15*time.Second {
		out.Role, out.PeerState, out.PeerUp = "uncertain", "unknown", false
		out.PeerRole, out.PeerDigest, out.PeerSyncEnabled = "", "", false
	}
	return out
}

// run polls peer health and updates role until ctx is cancelled.
func (h *haEngine) run(ctx context.Context) {
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.tick(ctx)
		}
	}
}

// A two-node health observation cannot prove exclusive ownership. Never
// promote a secondary (or claim an active primary) solely on a failed probe.
type haPeerStatus struct {
	Version              int    `json:"version"`
	Role                 string `json:"role"`
	SyncEnabled          bool   `json:"sync_enabled"`
	Digest               string `json:"digest"`
	TransactionID        string `json:"transaction_id,omitempty"`
	TransactionState     string `json:"transaction_state,omitempty"`
	TransactionCommitted bool   `json:"transaction_committed,omitempty"`
}

func haObservedRole(local string, peer haPeerStatus, ok bool) (string, string) {
	if !ok {
		return "uncertain", "unreachable"
	}
	if peer.Version != haSyncEnvelopeVersion || (peer.Role != "primary" && peer.Role != "secondary") || peer.Role == local {
		return "uncertain", "conflict"
	}
	if local == "primary" {
		return "active", "compatible"
	}
	return "standby", "compatible"
}

func (h *haEngine) tick(ctx context.Context) {
	h.syncMu.Lock()
	cfg, generation := h.snapshotCfg(), h.generation
	h.syncMu.Unlock()
	if !cfg.Enabled {
		return
	}
	if h.epochIn != nil {
		h.epochIn(0) // adopt a new local claim from the failover tool
	}
	peer, ok := h.pingPeer(ctx, cfg)
	if h.storeSync != nil && ok {
		h.storeSync(ctx)
	}
	role, state := haObservedRole(cfg.Role, peer, ok)
	if strings.TrimSpace(cfg.PeerToken) == "" {
		state = "unknown"
	}
	h.syncMu.Lock()
	defer h.syncMu.Unlock()
	if generation != h.generation {
		return
	}
	h.mu.Lock()
	previous := h.state.PeerState
	h.state.PeerUp, h.state.Role, h.state.PeerState = ok, role, state
	h.state.PeerRole, h.state.PeerDigest, h.state.PeerSyncEnabled = "", "", false
	if ok {
		h.state.LastSeen = time.Now()
		h.state.PeerRole = peer.Role
		h.state.PeerDigest = peer.Digest
		h.state.PeerSyncEnabled = peer.SyncEnabled
	}
	h.mu.Unlock()
	if previous != state && h.notify != nil {
		h.notify.push(notifyPeer, "warn", "HA peer observation changed", "peer state="+state+"; advisory role="+role+"; external fencing required", "ha_peer", "", nil)
	}
}

func (h *haEngine) pingPeer(ctx context.Context, cfg HAConfig) (haPeerStatus, bool) {
	var peer haPeerStatus
	if strings.TrimSpace(cfg.PeerToken) == "" {
		return peer, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, trimSlash(cfg.PeerURL)+"/api/ha/peer-status", nil)
	if err != nil {
		return peer, false
	}
	req.Header.Set("Authorization", "Bearer "+cfg.PeerToken)
	req.Header.Set("X-WAF-HA-Sync", "v2")
	if h.epochOut != nil {
		req.Header.Set(haEpochHeader, strconv.FormatUint(h.epochOut(), 10))
	}
	client := h.client
	if cfg.PeerTransactions {
		if !haPeerLaneConfig(cfg) {
			return peer, false
		}
		client = haPeerClient(cfg)
		defer client.CloseIdleConnections()
	}
	resp, err := client.Do(req)
	if err != nil {
		return peer, false
	}
	defer resp.Body.Close()
	if h.epochIn != nil {
		if pe, ok := parseHAEpoch(resp.Header.Get(haEpochHeader)); ok && pe > 0 {
			h.epochIn(pe)
		}
	}
	if resp.StatusCode != http.StatusOK || decodeHAReply(resp.Body, &peer) != nil || !validHADigest(peer.Digest) {
		return haPeerStatus{}, false
	}
	return peer, true
}

type haSyncEnvelope struct {
	Version       int    `json:"version"`
	TransactionID string `json:"transaction_id,omitempty"`
	SchemaVersion int    `json:"schema_version,omitempty"`
	SourceNodeID  string `json:"source_node_id,omitempty"`
	OriginAuthor  string `json:"origin_author,omitempty"`
	OriginMethod  string `json:"origin_method,omitempty"`
	BaseDigest    string `json:"base_digest"`
	TargetDigest  string `json:"target_digest"`
	Config        Config `json:"config"`
}

const haSyncEnvelopeVersion = 2

var errHAConflict = errors.New("HA config conflict: reconcile shared baseline locally")

func decodeHAReply(r io.Reader, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r, 4097))
	if err != nil || len(raw) > 4096 {
		return errors.New("oversized or invalid HA reply")
	}
	return decodeHAJSON(bytes.NewReader(raw), dst)
}
func decodeHAJSON(r io.Reader, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 {
		return errors.New("oversized or invalid HA JSON")
	}
	if err := validateBoundedAPIJSON(raw, false, 64, 0); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("invalid trailing HA JSON")
	}
	return nil
}

// Shared protection intent only. Operational identities, egress destinations,
// credentials, local bind/keys and hardware settings stay with the receiver.
func sharedConfigForPeer(cfg Config) Config {
	out := Config{EngineMode: cfg.EngineMode, RequestBodyLimit: cfg.RequestBodyLimit,
		ReadTimeoutSec: cfg.ReadTimeoutSec, IdleTimeoutSec: cfg.IdleTimeoutSec, BackendTimeoutSec: cfg.BackendTimeoutSec,
		PassiveDiscoveryEnabled: cfg.PassiveDiscoveryEnabled, L7Abuse: cfg.L7Abuse, CIDRPolicy: cfg.CIDRPolicy,
		Nodes: cfg.Nodes, Pools: cfg.Pools, Policies: cfg.Policies, Profiles: cfg.Profiles,
		Sites: append([]SiteConfig(nil), cfg.Sites...)}
	for i := range out.Sites {
		site := &out.Sites[i]
		site.Listen, site.TLSCert, site.TLSKey = "", "", ""
		site.TLSKeyProvider = SiteConfig{}.TLSKeyProvider
		site.ManageIP, site.ManageInterface, site.ManagePrefixLen = false, "", 0
	}
	return out
}

func mergePeerConfig(local, incoming Config) Config {
	incoming = sharedConfigForPeer(incoming)
	incoming.HA = local.HA
	incoming.Users = local.Users
	incoming.AI, incoming.Notify, incoming.Syslog = local.AI, local.Notify, local.Syslog
	incoming.Notify.ClearWebhook = false
	incoming.Rules, incoming.TrustedProxyCIDRs = local.Rules, local.TrustedProxyCIDRs
	incoming.HSM, incoming.TLSAcceleration, incoming.VectorAcceleration = local.HSM, local.TLSAcceleration, local.VectorAcceleration
	incoming.LegacyListen = local.LegacyListen
	byName := make(map[string]SiteConfig, len(local.Sites))
	for _, site := range local.Sites {
		byName[site.Name] = site
	}
	for i := range incoming.Sites {
		site := &incoming.Sites[i]
		old := byName[site.Name]
		site.Listen, site.TLSCert, site.TLSKey = old.Listen, old.TLSCert, old.TLSKey
		site.TLSKeyProvider = old.TLSKeyProvider
		site.ManageIP, site.ManageInterface, site.ManagePrefixLen = old.ManageIP, old.ManageInterface, old.ManagePrefixLen
	}
	return incoming
}

func haDigest(cfg Config) string {
	body, err := json.Marshal(sharedConfigForPeer(cfg))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
func validHADigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && s == strings.ToLower(s)
}

// Called inside the existing server Apply serialization lock. An identical
// target is an idempotent acknowledgement, not another runtime rebuild.
func prepareHAPeerConfig(local Config, env haSyncEnvelope) (Config, bool, error) {
	if !local.HA.Enabled || !local.HA.SyncConfig || local.HA.Role != "secondary" || env.Version != haSyncEnvelopeVersion {
		return Config{}, false, errHAConflict
	}
	// Reject rather than accept/echo fields outside the v2 projection.
	raw, rawErr := json.Marshal(env.Config)
	projected, projectedErr := json.Marshal(sharedConfigForPeer(env.Config))
	if rawErr != nil || projectedErr != nil || !bytes.Equal(raw, projected) {
		return Config{}, false, errHAConflict
	}
	current, target := haDigest(local), haDigest(env.Config)
	if !validHADigest(env.BaseDigest) || !validHADigest(env.TargetDigest) || target != env.TargetDigest {
		return Config{}, false, errHAConflict
	}
	if current == target {
		return local, false, nil
	}
	if current != env.BaseDigest {
		return Config{}, false, errHAConflict
	}
	// Site membership changes need local staging on both nodes; never copy NIC,
	// certificates or bind addresses as a side effect of a policy update.
	names := make(map[string]bool, len(local.Sites))
	for _, site := range local.Sites {
		names[site.Name] = true
	}
	if len(local.Sites) != len(env.Config.Sites) {
		return Config{}, false, errHAConflict
	}
	for _, site := range env.Config.Sites {
		if !names[site.Name] {
			return Config{}, false, errHAConflict
		}
		delete(names, site.Name)
	}
	merged := mergePeerConfig(local, env.Config)
	if haDigest(merged) != target {
		return Config{}, false, errHAConflict
	}
	return merged, true, nil
}

// Only a configured primary may send. Seed CAS from the pre-Apply shared
// digest. A manual retry uses the retained base; after restart, it cannot
// blindly overwrite a divergent peer (manual baseline reconciliation required).
// Remote policy publication is intentionally held until a separately approved
// peer transaction has durable provenance and recovery on both nodes.
func (h *haEngine) pushConfig(cfg Config, previous ...Config) bool {
	return false
}

type haSyncReceipt struct {
	Digest        string `json:"digest"`
	TransactionID string `json:"transaction_id,omitempty"`
	Idempotent    bool   `json:"idempotent,omitempty"`
}

func (h *haEngine) sendSyncJob(job haSyncJob) {
	// Retain the original test seam without permitting network dispatch.
	// No job has approved durable publication authority in this candidate.
}

type haSyncRecord struct {
	TransactionID string    `json:"transaction_id"`
	BaseDigest    string    `json:"base_digest"`
	TargetDigest  string    `json:"target_digest"`
	OriginAuthor  string    `json:"origin_author,omitempty"`
	OriginMethod  string    `json:"origin_method,omitempty"`
	State         string    `json:"state"`
	LastError     string    `json:"last_error,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (h *haEngine) configurePersistence(configPath string) error {
	if strings.TrimSpace(configPath) == "" {
		return nil
	}
	// This format was not approved. Observe existence only; never parse,
	// create, migrate, overwrite, delete or trust a prior receipt file.
	_, err := os.Lstat(configPath + ".ha-sync.json")
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return errors.New("unapproved HA receipt path cannot be observed")
	}
	return errors.New("unapproved HA receipt evidence present; preserve for offline reconciliation")
}

func (h *haEngine) lookupReceipt(txID string) (haSyncRecord, bool) {
	return haSyncRecord{}, false
}

func (h *haEngine) recordReceipt(rec haSyncRecord) error {
	return errors.New("HA receipt persistence not authorized")
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

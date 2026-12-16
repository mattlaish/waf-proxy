package main

import (
	"bytes"
	"context"
	"errors"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"
)

// This is replaceable operational state, not the append-only audit journal.
// Only active incidents are checkpointed; pre-threshold windows are volatile.
const incidentStateMax = 4 << 20
const incidentSiteLimit = 4096

type incidentCheckpointRow struct {
	ID      string    `json:"id"`
	Start   time.Time `json:"start"`
	Last    time.Time `json:"last"`
	Alerted time.Time `json:"alerted"`
	Total   int       `json:"total"`
	Blocks  int       `json:"blocks"`
}
type incidentCheckpoint struct {
	Version int                              `json:"version"`
	Config  string                           `json:"config_digest"`
	High    time.Time                        `json:"observed_at"`
	Active  map[string]incidentCheckpointRow `json:"active"`
}
type incidentStore struct {
	dir, path                   string
	lock                        *os.File
	dirInfo, lockInfo, observed os.FileInfo
	state                       incidentCheckpoint
	failed                      bool
}

func incidentDigest(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
func validIncidentDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func validIncidentCheckpoint(s incidentCheckpoint) bool {
	if s.Version != 1 || s.Active == nil || len(s.Active) > incidentSiteLimit {
		return false
	}
	if s.Config == "" {
		return s.High.IsZero() && len(s.Active) == 0
	}
	if !validIncidentDigest(s.Config) || s.High.IsZero() {
		return false
	}
	ids := map[string]bool{}
	for site, r := range s.Active {
		if site == "" || len(site) > 256 || auditSearchLabel(site) != site || !validDeliveryEventID(r.ID) || ids[r.ID] || r.Start.IsZero() || r.Alerted.Before(r.Start) || r.Last.Before(r.Alerted) || s.High.Before(r.Last) || r.Total <= 0 || r.Blocks < 0 || r.Blocks > r.Total {
			return false
		}
		ids[r.ID] = true
	}
	return true
}
func encodeIncidentCheckpoint(s incidentCheckpoint) ([]byte, error) {
	if !validIncidentCheckpoint(s) {
		return nil, errSecurityHistory
	}
	raw, e := json.Marshal(s)
	if e != nil {
		return nil, e
	}
	sum := sha256.Sum256(raw)
	b, e := json.Marshal(outboxEnvelope{State: raw, SHA256: hex.EncodeToString(sum[:])})
	if len(b) > incidentStateMax {
		return nil, errSecurityHistory
	}
	return b, e
}
func readIncidentCheckpoint(path string) (incidentCheckpoint, os.FileInfo, error) {
	var s incidentCheckpoint
	f, e := openAuditHistorySegment(path)
	if e != nil {
		return s, nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !validSecurityHistoryFile(st) || st.Size() > incidentStateMax {
		return s, nil, errSecurityHistory
	}
	raw, e := io.ReadAll(io.LimitReader(f, incidentStateMax+1))
	if e != nil || int64(len(raw)) != st.Size() {
		return s, nil, errSecurityHistory
	}
	after, e := f.Stat()
	named, ne := os.Lstat(path)
	if e != nil || ne != nil || !validSecurityHistoryFile(after) || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(st, named) {
		return s, nil, errSecurityHistory
	}
	var env outboxEnvelope
	if json.Unmarshal(raw, &env) != nil || json.Unmarshal(env.State, &s) != nil {
		return s, nil, errSecurityHistory
	}
	canonical, e := encodeIncidentCheckpoint(s)
	if e != nil || !bytes.Equal(raw, canonical) {
		return s, nil, errSecurityHistory
	}
	return s, st, nil
}
func openIncidentStore(dir string) (*incidentStore, error) {
	if e := checkRetentionHold(filepath.Join(filepath.Dir(dir), "security-event-history")); e != nil {
		return nil, e
	}
	if e := checkRestoreHold(filepath.Dir(dir), dir, filepath.Join(filepath.Dir(dir), "notification-outbox")); e != nil {
		return nil, e
	}
	if !filepath.IsAbs(dir) {
		return nil, errSecurityHistory
	}
	if e := os.Mkdir(dir, 0700); e == nil {
		if e = syncDeliveryDir(filepath.Dir(dir)); e != nil {
			return nil, e
		}
	} else if !os.IsExist(e) {
		return nil, e
	}
	ds, e := os.Lstat(dir)
	if e != nil || !ds.IsDir() || ds.Mode().Perm() != 0700 || !securityHistoryOwned(ds) {
		return nil, errSecurityHistory
	}
	lockPath := filepath.Join(dir, "incident.lock")
	path := filepath.Join(dir, "active.v1")
	_, prior := os.Lstat(lockPath)
	if prior != nil && !os.IsNotExist(prior) {
		return nil, prior
	}
	if os.IsNotExist(prior) {
		if _, e = os.Lstat(path); !os.IsNotExist(e) {
			return nil, errSecurityHistory
		}
	}
	lock, e := lockDeliveryFile(lockPath)
	if e != nil {
		return nil, e
	}
	s := &incidentStore{dir: dir, path: path, lock: lock, dirInfo: ds}
	ok := false
	defer func() {
		if !ok {
			lock.Close()
		}
	}()
	s.lockInfo, e = lock.Stat()
	if e != nil || !s.owns() {
		return nil, errSecurityHistory
	}
	if e := checkRetentionHold(filepath.Join(filepath.Dir(dir), "security-event-history")); e != nil {
		return nil, e
	}
	if e := checkRestoreHold(filepath.Dir(dir), dir, filepath.Join(filepath.Dir(dir), "notification-outbox")); e != nil {
		return nil, e
	}
	if os.IsNotExist(prior) {
		// A lock created without a checkpoint after interruption is deliberately
		// not auto-reinitialized. Never adopt a competing pre-existing checkpoint.
		f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return nil, e
		}
		raw, _ := encodeIncidentCheckpoint(incidentCheckpoint{Version: 1, Active: map[string]incidentCheckpointRow{}})
		e = writeIncidentFile(f, raw)
		if e != nil {
			return nil, e
		}
		if e = syncDeliveryDir(dir); e != nil {
			return nil, e
		}
	}
	s.state, s.observed, e = readIncidentCheckpoint(path)
	if e != nil || !s.owns() || !s.runtimeAllowed() {
		return nil, errSecurityHistory
	}
	ok = true
	return s, nil
}
func writeIncidentFile(f *os.File, raw []byte) error {
	n, e := f.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}
func (s *incidentStore) owns() bool {
	ds, e := os.Lstat(s.dir)
	if e != nil || !ds.IsDir() || ds.Mode().Perm() != 0700 || !securityHistoryOwned(ds) || !os.SameFile(ds, s.dirInfo) {
		return false
	}
	st, e := s.lock.Stat()
	named, ne := os.Lstat(filepath.Join(s.dir, "incident.lock"))
	return e == nil && ne == nil && validSecurityHistoryFile(st) && validSecurityHistoryFile(named) && sameAuditHistoryObservation(s.lockInfo, st) && sameAuditHistoryObservation(st, named)
}
// The existing restore and retention fences apply throughout checkpointing,
// not just during startup. Keep the same managed directory scope.
func (s *incidentStore) runtimeAllowed() bool {
	return s != nil && checkRetentionHold(filepath.Join(filepath.Dir(s.dir), "security-event-history")) == nil &&
		checkRestoreHold(filepath.Dir(s.dir), s.dir, filepath.Join(filepath.Dir(s.dir), "notification-outbox")) == nil
}

// readIncidentCheckpoint already requires the exact canonical encoding.
// Comparing that encoding binds the observed content, not only file metadata.
func incidentCheckpointMatches(actual incidentCheckpoint, expected []byte) bool {
	b, err := encodeIncidentCheckpoint(actual)
	return err == nil && bytes.Equal(b, expected)
}

func (s *incidentStore) check() bool {
	if s == nil || s.failed || !s.owns() || !s.runtimeAllowed() {
		return false
	}
	expected, err := encodeIncidentCheckpoint(s.state)
	if err != nil {
		return false
	}
	actual, st, e := readIncidentCheckpoint(s.path)
	return e == nil && sameAuditHistoryObservation(s.observed, st) && incidentCheckpointMatches(actual, expected) && s.owns() && s.runtimeAllowed()
}

// Caller holds notifier.mu. Reserve the alert time before any notification is
// published; a crash between commit and publication can lose an alert, never
// intentionally replay it. Audit/outbox have independent commit boundaries.
func (s *incidentStore) commit(next incidentCheckpoint) error {
	if !s.check() {
		s.failed = true
		return errSecurityHistory
	}
	s.failed = true
	raw, e := encodeIncidentCheckpoint(next)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(s.dir, ".incident-")
	if e != nil {
		return e
	}
	temp := f.Name()
	defer os.Remove(temp)
	if e = writeIncidentFile(f, raw); e != nil {
		return e
	}
	staged, stage, e := readIncidentCheckpoint(temp)
	if e != nil || !incidentCheckpointMatches(staged, raw) {
		return errSecurityHistory
	}
	oldState, old, e := readIncidentCheckpoint(s.path)
	expected, encodeErr := encodeIncidentCheckpoint(s.state)
	if e != nil || encodeErr != nil || !s.owns() || !s.runtimeAllowed() || !sameAuditHistoryObservation(s.observed, old) || !incidentCheckpointMatches(oldState, expected) {
		return errSecurityHistory
	}
	if e = os.Rename(temp, s.path); e != nil {
		return e
	}
	if e = syncDeliveryDir(s.dir); e != nil {
		return e
	}
	actual, st, e := readIncidentCheckpoint(s.path)
	if e != nil || !s.owns() || !s.runtimeAllowed() || !sameAuditHistoryObservation(stage, st) || !incidentCheckpointMatches(actual, raw) {
		return errSecurityHistory
	}
	s.state, s.observed, s.failed = actual, st, false
	return nil
}
func incidentWindow(c NotifyConfig) time.Duration {
	if c.AttackWindowSeconds == 0 {
		return time.Minute
	}
	return time.Duration(c.AttackWindowSeconds) * time.Second
}

// Called once before initial runtime publication and subsequently before each
// successful live runtime swap. Full config digest is conservative: any change
// invalidates recovery, including changes not represented in siteScopeBinding.
func (n *notifier) configureIncidentRuntime(cfg Config, epoch *auditScopeEpoch, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	changed := cfg.Notify != n.cfg
	if changed {
		n.delivery.invalidate()
		n.attacks = make(map[string]*attackWindow)
	}
	n.cfg = cfg.Notify
	n.attackOn.Store(cfg.Notify.OnAttack)
	if !n.incidentRecovery {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	n.incidentEpoch = epoch
	n.incidentSites = map[string]string{}
	for _, site := range cfg.Sites {
		if _, binding, ok := siteScopeBinding(cfg, site.Name); ok {
			n.incidentSites[site.Name] = binding
		}
	}
	if n.incidentFenced {
		n.attacks = make(map[string]*attackWindow)
		return
	}
	digest, e := incidentDigest(cfg)
	s := n.incidentStore
	if e != nil || epoch == nil || !validDeliveryEventID(epoch.id) || s == nil || !s.check() || now.IsZero() || now.Before(s.state.High) {
		n.fenceIncidentRecovery()
		return
	}
	// Even if the exact config is restored, never import state after a live
	// runtime replacement with changed configuration. Commit the invalidation.
	old := s.state
	next := incidentCheckpoint{Version: 1, Config: digest, High: now.UTC(), Active: map[string]incidentCheckpointRow{}}
	n.attacks = make(map[string]*attackWindow)
	if old.Config == digest && cfg.Notify.OnAttack {
		for site, r := range old.Active {
			if n.incidentSites[site] == "" || !now.Before(r.Last.Add(incidentWindow(cfg.Notify))) {
				continue
			}
			next.Active[site] = r
			n.attacks[site] = &attackWindow{start: r.Start, lastEvent: r.Last, incidentStart: r.Start, alertedAt: r.Alerted, incidentTotal: r.Total, blocks: r.Blocks, incidentID: r.ID}
		}
	}
	if e = s.commit(next); e != nil {
		n.fenceIncidentRecovery()
	}
}
func (n *notifier) fenceIncidentRecovery() {
	n.attacks = make(map[string]*attackWindow)
	if !n.incidentFenced && n.log != nil {
		n.log.Error("active incident recovery unavailable; fresh process-local alert tracking only; WAF enforcement unchanged")
	}
	n.incidentFenced = true
}
func (n *notifier) startIncidentRecovery(dir string) {
	n.incidentRecovery = true
	s, e := openIncidentStore(dir)
	if e != nil {
		n.fenceIncidentRecovery()
		return
	}
	n.incidentStore = s
}
// Keep the original cleanup entry point for existing callers; production
// shutdown records the actual final observation and lock-close outcome.
func (n *notifier) closeIncidentRecovery() {
	_ = n.finishIncidentRecovery(context.Background())
}

func (n *notifier) finishIncidentRecovery(ctx context.Context) error {
	if err := lockCoreIngressUntil(ctx, &n.mu); err != nil {
		return err
	}
	defer n.mu.Unlock()
	var err error
	if n.incidentRecovery && (n.incidentFenced || n.incidentStore == nil || !n.incidentStore.check()) {
		err = errSecurityHistory
	}
	if n.incidentStore != nil {
		err = errors.Join(err, n.incidentStore.lock.Close())
		n.incidentStore = nil
	}
	if n.incidentRecovery {
		n.incidentFenced = true
		n.incidentEpoch = nil
	}
	return err
}

// Only actual live runtime requests can mutate durable state. The stamp is
// private, not an HTTP header. Old runtime completions cannot adopt a new one.
func (n *notifier) incidentAdmit(site string, now time.Time, stamp []auditScopeStamp) bool {
	if !n.incidentRecovery {
		return true
	}
	if len(stamp) != 1 || stamp[0].epoch == nil || stamp[0].epoch != n.incidentEpoch || stamp[0].binding == "" || n.incidentSites[site] != stamp[0].binding {
		n.incidentRefused++
		return false
	}
	if n.incidentFenced {
		return true
	}
	if n.incidentStore == nil || !n.incidentStore.check() {
		n.fenceIncidentRecovery()
		return true
	}
	// A timestamp sampled before a competing request can be older: refuse this
	// observation, not the entire service. The next valid time may proceed.
	if now.IsZero() || now.Before(n.incidentStore.state.High) {
		n.incidentRefused++
		return false
	}
	return true
}
func (n *notifier) checkpointIncident(now time.Time) bool {
	if !n.incidentRecovery || n.incidentFenced {
		return true
	}
	s := n.incidentStore
	next := incidentCheckpoint{Version: 1, Config: s.state.Config, High: now.UTC(), Active: map[string]incidentCheckpointRow{}}
	for site, r := range n.attacks {
		if r.alertedAt.IsZero() || !now.Before(r.lastEvent.Add(incidentWindow(n.cfg))) {
			continue
		}
		next.Active[site] = incidentCheckpointRow{r.incidentID, r.incidentStart.UTC(), r.lastEvent.UTC(), r.alertedAt.UTC(), r.incidentTotal, r.blocks}
	}
	// No durable prethreshold counters or periodic writer. Persist active updates
	// and any expiry that removes a previously checkpointed active incident.
	same := len(next.Active) == len(s.state.Active)
	if same {
		for k, v := range next.Active {
			if s.state.Active[k] != v {
				same = false
				break
			}
		}
	}
	if same {
		return true
	}
	if e := s.commit(next); e != nil {
		n.incidentRefused++
		n.fenceIncidentRecovery()
		return false
	}
	return true
}

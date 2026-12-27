package main

// HA active/standby handover, step 1 (owner decision 2026-12-23).
//
// The failover tool (for example keepalived) runs `waf-proxy -ha-claim-active
// <config>` on the node that takes over the virtual IP. That writes a
// node-local claim with an epoch one higher than any epoch this node has seen
// from itself or its peer. The running server adopts the claim and switches
// its persisted HA role to primary. Every peer request and heartbeat carries
// the sender's epoch in X-WAF-HA-Epoch; a node that learns of a higher peer
// epoch steps down to secondary, and a receiver refuses requests whose epoch
// is below the highest it has seen. With no claim on either side (epoch 0)
// the static configured role is used unchanged.
//
// A network split can still leave both nodes claiming active and publishing
// locally; neither accepts the other's transactions, and on heal the lower
// epoch steps down. A witness is the remedy and stays external.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

const haEpochHeader = "X-WAF-HA-Epoch"

type haActiveClaim struct {
	Version int    `json:"version"`
	NodeID  string `json:"node_id"`
	Epoch   uint64 `json:"epoch"`
	Issued  int64  `json:"issued_unix"`
}

// haEpochState is owned by the running server.
type haEpochState struct {
	Version   int    `json:"version"`
	NodeID    string `json:"node_id"`
	Own       uint64 `json:"own_epoch"`
	PeerSeen  uint64 `json:"peer_epoch_seen"`
	UpdatedAt int64  `json:"updated_unix"`
}

func haClaimPath(configPath string) string { return configPath + ".ha-claim.json" }
func haEpochPath(configPath string) string { return configPath + ".ha-epoch.json" }

var haEpochMu sync.Mutex // guards the epoch state file within one process

func readHAJSON(path string, v any) (bool, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(raw) > 4096 {
		return false, errors.New("HA epoch record too large")
	}
	return true, json.Unmarshal(raw, v)
}

func writeHAJSON(path string, v any) error {
	return atomicWriteJSONMode(path, v, true, 4096)
}

func loadHAEpochState(configPath, nodeID string) (haEpochState, error) {
	var st haEpochState
	ok, err := readHAJSON(haEpochPath(configPath), &st)
	if err != nil {
		return haEpochState{}, err
	}
	if !ok {
		return haEpochState{Version: 1, NodeID: nodeID}, nil
	}
	if st.Version != 1 || st.NodeID != nodeID {
		return haEpochState{}, errors.New("HA epoch state belongs to another node")
	}
	return st, nil
}

// haEffectivePrimary decides the role from epochs. Ties (only possible after
// a split where both claimed the same number) go to the higher node ID, which
// both nodes compute identically.
func haEffectivePrimary(st haEpochState, node, peer string) bool {
	return st.Own > st.PeerSeen || (st.Own == st.PeerSeen && st.Own > 0 && node > peer)
}

// haClaimActive is the failover tool's command. It never contacts the peer.
func haClaimActive(configPath string) (uint64, error) {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return 0, err
	}
	if !haPeerLaneConfig(cfg.HA) {
		return 0, errors.New("active claim requires HA with typed peer transactions")
	}
	haEpochMu.Lock()
	defer haEpochMu.Unlock()
	st, err := loadHAEpochState(configPath, cfg.HA.NodeID)
	if err != nil {
		return 0, err
	}
	var prior haActiveClaim
	if ok, err := readHAJSON(haClaimPath(configPath), &prior); err != nil || ok && (prior.Version != 1 || prior.NodeID != cfg.HA.NodeID) {
		return 0, errors.New("existing HA claim unreadable or for another node")
	}
	next := st.Own
	if st.PeerSeen > next {
		next = st.PeerSeen
	}
	if prior.Epoch > next {
		next = prior.Epoch
	}
	next++
	claim := haActiveClaim{Version: 1, NodeID: cfg.HA.NodeID, Epoch: next, Issued: time.Now().Unix()}
	claimPath := haClaimPath(configPath)
	tmpPath := claimPath + ".tmp"
	if err := writeHAJSON(tmpPath, claim); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	// Set ownership before publishing so a chown failure never leaves an updated claim behind.
	if fi, err := os.Stat(configPath); err == nil {
		if uid, gid, ok := fileOwner(fi); ok {
			if err := os.Chown(tmpPath, uid, gid); err != nil {
				_ = os.Remove(tmpPath)
				return 0, fmt.Errorf("chown HA claim: %w", err)
			}
		}
	}
	if err := os.Rename(tmpPath, claimPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	return next, nil
}

// haLocalEpoch is the epoch this node advertises.
func (s *server) haLocalEpoch() uint64 {
	rt := s.rt.Load()
	if rt == nil || !haPeerLaneConfig(rt.cfg.HA) {
		return 0
	}
	haEpochMu.Lock()
	defer haEpochMu.Unlock()
	st, err := loadHAEpochState(s.configPath, rt.cfg.HA.NodeID)
	if err != nil {
		if s.log != nil {
			s.log.Error("HA epoch state unreadable; advertising 0", "err", err)
		}
		return 0
	}
	return st.Own
}

// haReconcileRole adopts a newer local claim and/or a newer peer epoch, then
// switches the persisted role if the epochs say so. peerEpoch 0 means "no new
// observation". It returns false when the peer epoch is stale (below the
// highest already seen), so a caller refuses the request.
func (s *server) haReconcileRole(peerEpoch uint64) (fresh bool, err error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil || !haPeerLaneConfig(rt.cfg.HA) {
		return true, nil
	}
	c := rt.cfg.HA
	haEpochMu.Lock()
	st, err := loadHAEpochState(s.configPath, c.NodeID)
	if err != nil {
		haEpochMu.Unlock()
		return false, err
	}
	changed := false
	var claim haActiveClaim
	if ok, e := readHAJSON(haClaimPath(s.configPath), &claim); e != nil {
		if s.log != nil {
			s.log.Error("HA active claim unreadable", "err", e)
		}
	} else if ok {
		if claim.Version != 1 || claim.NodeID != c.NodeID {
			if s.log != nil {
				s.log.Warn("HA active claim ignored due to version or node mismatch", "version", claim.Version, "claim_node", claim.NodeID)
			}
		} else if claim.Epoch > st.Own {
			st.Own, changed = claim.Epoch, true
		}
	}
	if peerEpoch != 0 && peerEpoch < st.PeerSeen {
		haEpochMu.Unlock()
		return false, nil
	}
	if peerEpoch > st.PeerSeen {
		st.PeerSeen, changed = peerEpoch, true
	}
	if changed {
		st.Version, st.NodeID, st.UpdatedAt = 1, c.NodeID, time.Now().Unix()
		if err := writeHAJSON(haEpochPath(s.configPath), st); err != nil {
			haEpochMu.Unlock()
			return false, err
		}
	}
	haEpochMu.Unlock()
	if st.Own == 0 && st.PeerSeen == 0 {
		return true, nil // no claims anywhere: static role
	}
	want := "secondary"
	if haEffectivePrimary(st, c.NodeID, c.PeerNodeID) {
		want = "primary"
	}
	if c.Role == want {
		return true, nil
	}
	if err := s.switchHARoleLocked(want); err != nil {
		return true, fmt.Errorf("HA role switch to %s: %w", want, err)
	}
	return true, nil
}

// switchHARoleLocked persists a node-local HA role change and rebuilds the
// runtime with the currently loaded rule bytes pinned. Caller holds applyMu.
func (s *server) switchHARoleLocked(role string) error {
	old := s.rt.Load()
	if old == nil {
		return errors.New("runtime unavailable")
	}
	cfg, err := cloneConfig(old.cfg)
	if err != nil {
		return err
	}
	cfg.HA.Role = role
	if err := cfg.validate(); err != nil {
		return err
	}
	staged, err := stageConfig(s.configPath, cfg)
	if err != nil {
		return err
	}
	defer staged.abort()
	targetPins, rollbackPins, err := ruleTransitionPins(old, cfg)
	if err != nil {
		return err
	}
	if err := s.applyExWithRulePins(cfg, true, targetPins); err != nil {
		return err
	}
	committed, err := staged.commit()
	if err != nil && !committed {
		if rbErr := s.applyExWithRulePins(old.cfg, true, rollbackPins); rbErr != nil {
			return fmt.Errorf("persist role: %v; rollback failed: %v", err, rbErr)
		}
		return err
	}
	if s.ha != nil {
		s.ha.configure(cfg.HA)
	}
	if s.log != nil {
		s.log.Warn("HA role switched by epoch", "role", role)
	}
	return nil
}

func parseHAEpoch(v string) (uint64, bool) {
	if v == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(v, 10, 64)
	return n, err == nil
}

// haEpochExchange handles the epoch carried by an incoming peer request and
// stamps this node's epoch on the response. It returns false after writing a
// refusal.
func (a *adminServer) haEpochExchange(w http.ResponseWriter, r *http.Request) bool {
	if a.srv == nil {
		return true
	}
	vals := r.Header.Values(haEpochHeader)
	e, ok := parseHAEpoch(r.Header.Get(haEpochHeader))
	if len(vals) > 1 || !ok {
		http.Error(w, "invalid HA epoch", http.StatusBadRequest)
		return false
	}
	fresh, err := a.srv.haReconcileRole(e)
	w.Header().Set(haEpochHeader, strconv.FormatUint(a.srv.haLocalEpoch(), 10))
	if err != nil {
		http.Error(w, "HA epoch state unavailable", http.StatusServiceUnavailable)
		return false
	}
	if !fresh {
		http.Error(w, "stale HA epoch", http.StatusConflict)
		return false
	}
	return true
}

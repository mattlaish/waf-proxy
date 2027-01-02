package main

// HA shared TLS session-ticket keys (owner decision 2027-01-01).
//
// On an HA pair with a pinned peer lane and no WAF_TLS_SESSION_TICKET_SECRET,
// the active node generates a random 32-byte ticket key for each rotation
// epoch and keeps the newest keys in a ring. The standby copies the ring over
// the peer lane on each heartbeat, so a client that resumed on one node can
// resume on the other after failover. Both nodes persist the ring 0600 next
// to config.json; after a failover the new active node continues the ring.
//
// Site certificate private keys are not shared: they stay provisioned on each
// node. The standby compares each site's loaded certificate fingerprint with
// the active node's and reports a difference.
//
// Key material is never logged, audited or returned by any API other than the
// authenticated, pinned, epoch-fenced peer endpoint on the active node.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	haTicketRingMaxBytes = 64 << 10
	haTicketRingVersion  = 1
)

type tlsTicketRingEntry struct {
	epoch int64
	key   [32]byte
}

type tlsTicketRingWire struct {
	Epoch int64  `json:"epoch"`
	Key   string `json:"key"`
}

type tlsTicketRingFile struct {
	Version int                 `json:"version"`
	Keys    []tlsTicketRingWire `json:"keys"`
}

// haTicketPeerReply is served only to the authenticated standby.
type haTicketPeerReply struct {
	Version      int                 `json:"version"`
	SHA256       string              `json:"sha256"`
	Keys         []tlsTicketRingWire `json:"keys"`
	Certificates map[string]string   `json:"certificates"`
}

type haTLSParity struct {
	mu         sync.Mutex
	checkedAt  time.Time
	mismatched []string
	onlyPeer   []string
	onlyLocal  []string
	ticketNote string
	reported   string
}

func tlsTicketRingPath(configPath string) string { return configPath + ".tls-ticket-ring.json" }

// enableTicketRing switches m to ring mode and loads any persisted ring.
func (m *tlsSessionTicketManager) enableTicketRing(path string, isPrimary func() bool) error {
	m.ringMode, m.ringPath, m.isPrimary, m.parity = true, path, isPrimary, &haTLSParity{}
	ring, err := readTicketRing(path)
	if err != nil {
		return err
	}
	m.ring = ring
	return nil
}

func readTicketRing(path string) ([]tlsTicketRingEntry, error) {
	st, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("TLS ticket ring file must be a regular file readable only by its owner")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > haTicketRingMaxBytes {
		return nil, errors.New("TLS ticket ring file unreadable")
	}
	var f tlsTicketRingFile
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || f.Version != haTicketRingVersion {
		return nil, errors.New("TLS ticket ring file invalid")
	}
	return decodeTicketRing(f.Keys, defaultTLSSessionTicketRetained)
}

func decodeTicketRing(keys []tlsTicketRingWire, retained int) ([]tlsTicketRingEntry, error) {
	if len(keys) > retained {
		return nil, errors.New("too many ticket keys")
	}
	out := make([]tlsTicketRingEntry, 0, len(keys))
	for i, k := range keys {
		b, err := base64.StdEncoding.DecodeString(k.Key)
		if err != nil || len(b) != 32 || k.Epoch <= 0 {
			return nil, errors.New("invalid ticket key")
		}
		if i > 0 && k.Epoch >= keys[i-1].Epoch {
			return nil, errors.New("ticket keys must be newest first with distinct epochs")
		}
		var e tlsTicketRingEntry
		e.epoch = k.Epoch
		copy(e.key[:], b)
		out = append(out, e)
	}
	return out, nil
}

func encodeTicketRing(ring []tlsTicketRingEntry) []tlsTicketRingWire {
	out := make([]tlsTicketRingWire, 0, len(ring))
	for _, e := range ring {
		out = append(out, tlsTicketRingWire{Epoch: e.epoch, Key: base64.StdEncoding.EncodeToString(e.key[:])})
	}
	return out
}

func ticketRingDigest(ring []tlsTicketRingEntry) string {
	h := sha256.New()
	h.Write([]byte("waf-proxy tls ticket ring v1\x00"))
	for _, e := range ring {
		var b [8]byte
		for i := 0; i < 8; i++ {
			b[i] = byte(uint64(e.epoch) >> (56 - 8*i))
		}
		h.Write(b[:])
		h.Write(e.key[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// writeTicketRing persists the ring atomically with owner-only permissions.
func writeTicketRing(path string, ring []tlsTicketRingEntry) error {
	raw, err := json.Marshal(tlsTicketRingFile{Version: haTicketRingVersion, Keys: encodeTicketRing(ring)})
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tls-ticket-ring-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDeliveryDir(dir)
}

func (m *tlsSessionTicketManager) ringKeysLocked() [][32]byte {
	keys := make([][32]byte, 0, len(m.ring))
	for _, e := range m.ring {
		keys = append(keys, e.key)
	}
	return keys
}

func (m *tlsSessionTicketManager) applyRingLocked() {
	keys := m.ringKeysLocked()
	if len(keys) == 0 {
		return
	}
	for cfg := range m.configs {
		cfg.SetSessionTicketKeys(keys)
	}
	m.epoch = m.ring[0].epoch
}

// rotateRingAt adds a fresh key when the active node's newest key is older
// than the current epoch. The ring is persisted before the key is used.
func (m *tlsSessionTicketManager) rotateRingAt(now time.Time) bool {
	if m.isPrimary == nil || !m.isPrimary() {
		return false
	}
	epoch := m.epochAt(now)
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.ring) > 0 && m.ring[0].epoch >= epoch {
		return false
	}
	var e tlsTicketRingEntry
	e.epoch = epoch
	if _, err := rand.Read(e.key[:]); err != nil {
		return false
	}
	next := append([]tlsTicketRingEntry{e}, m.ring...)
	if len(next) > m.retained {
		next = next[:m.retained]
	}
	if err := writeTicketRing(m.ringPath, next); err != nil {
		return false // keep serving with the previous keys
	}
	m.ring = next
	m.applyRingLocked()
	return true
}

// adoptRing replaces the standby's ring with the active node's copy.
func (m *tlsSessionTicketManager) adoptRing(keys []tlsTicketRingWire, now time.Time) (bool, error) {
	ring, err := decodeTicketRing(keys, m.retained)
	if err != nil {
		return false, err
	}
	if len(ring) == 0 {
		return false, nil
	}
	if ring[0].epoch > m.epochAt(now)+1 {
		return false, errors.New("ticket ring epoch is in the future")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if ticketRingDigest(ring) == ticketRingDigest(m.ring) {
		return false, nil
	}
	if err := writeTicketRing(m.ringPath, ring); err != nil {
		return false, err
	}
	m.ring = ring
	m.applyRingLocked()
	return true, nil
}

func (m *tlsSessionTicketManager) ringSnapshot() ([]tlsTicketRingWire, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return encodeTicketRing(m.ring), ticketRingDigest(m.ring)
}

func (m *tlsSessionTicketManager) ringStatus() map[string]any {
	m.mu.Lock()
	out := map[string]any{
		"mode":                   "ha_synced_ring",
		"enabled":                true,
		"shared":                 true,
		"rotation_seconds":       int64(m.rotation / time.Second),
		"retained_key_count":     m.retained,
		"key_count":              len(m.ring),
		"attached_tls_listeners": len(m.configs),
		"ring_fingerprint":       ticketRingDigest(m.ring)[:16],
	}
	if len(m.ring) > 0 {
		out["current_epoch"] = m.ring[0].epoch
	}
	m.mu.Unlock()
	if p := m.parity; p != nil {
		p.mu.Lock()
		if !p.checkedAt.IsZero() {
			out["peer_parity"] = map[string]any{
				"checked_at":                   p.checkedAt.UTC().Format(time.RFC3339),
				"certificate_mismatch_sites":   append([]string{}, p.mismatched...),
				"sites_only_on_peer":           append([]string{}, p.onlyPeer...),
				"sites_only_on_this_node":      append([]string{}, p.onlyLocal...),
				"ticket_ring_matches_peer":     p.ticketNote == "",
				"ticket_ring_mismatch_details": p.ticketNote,
			}
		}
		p.mu.Unlock()
	}
	return out
}

// runtimeCertificateFingerprints returns each site's loaded leaf
// certificate SHA-256 (public data only).
func runtimeCertificateFingerprints(rt *runtimeState) map[string]string {
	out := map[string]string{}
	if rt == nil {
		return out
	}
	visit := func(sr *siteRuntime) {
		if sr == nil || sr.cert == nil || len(sr.cert.Certificate) == 0 {
			return
		}
		sum := sha256.Sum256(sr.cert.Certificate[0])
		out[sr.cfg.Name] = hex.EncodeToString(sum[:])
	}
	for _, lr := range rt.listeners {
		if lr == nil {
			continue
		}
		visit(lr.catchAll)
		for _, sr := range lr.exact {
			visit(sr)
		}
		for _, sr := range lr.wildcard {
			visit(sr)
		}
	}
	return out
}

// handleHAPeerTicketKeys serves the active node's ticket ring and certificate
// fingerprints to the standby (peer token, pinned TLS, epoch fenced).
func (a *adminServer) handleHAPeerTicketKeys(w http.ResponseWriter, r *http.Request) {
	rt := a.srv.rt.Load()
	m := a.srv.tlsTickets
	if r.URL.RawQuery != "" || rt == nil || !haPeerLaneConfig(rt.cfg.HA) || rt.cfg.HA.Role != "primary" || m == nil || !m.ringMode {
		http.Error(w, "ticket keys unavailable", http.StatusConflict)
		return
	}
	keys, digest := m.ringSnapshot()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, haTicketPeerReply{Version: haTicketRingVersion, SHA256: digest, Keys: keys, Certificates: runtimeCertificateFingerprints(rt)})
}

// haSyncTicketKeys runs on the standby: copy the ring and compare
// certificate fingerprints. It reports whether the local ring changed.
func (a *adminServer) haSyncTicketKeys(ctx context.Context, client *http.Client, c HAConfig) (bool, error) {
	m := a.srv.tlsTickets
	if m == nil || !m.ringMode {
		return false, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, trimSlash(c.PeerURL)+"/api/ha/peer-ticket-keys", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.PeerToken)
	req.Header.Set("X-WAF-HA-Sync", "v2")
	req.Header.Set(haEpochHeader, strconv.FormatUint(a.srv.haLocalEpoch(), 10))
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if pe, ok := parseHAEpoch(resp.Header.Get(haEpochHeader)); ok && pe > 0 {
		if _, rerr := a.srv.haReconcileRole(pe); rerr != nil && a.srv.log != nil {
			a.srv.log.Error("HA epoch reconcile failed", "err", rerr)
		}
	}
	if resp.StatusCode == http.StatusNotFound {
		return false, nil // older active node
	}
	if resp.StatusCode != http.StatusOK {
		return false, errors.New("peer ticket keys unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, haTicketRingMaxBytes+1))
	if err != nil || len(raw) > haTicketRingMaxBytes {
		return false, errors.New("invalid peer ticket key response")
	}
	var reply haTicketPeerReply
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&reply); err != nil || reply.Version != haTicketRingVersion {
		return false, errors.New("invalid peer ticket key json")
	}
	changed, err := m.adoptRing(reply.Keys, time.Now())
	note := ""
	if err != nil {
		note = "peer ring refused: " + err.Error()
	} else if _, local := m.ringSnapshot(); local != reply.SHA256 {
		note = "ring differs after copy"
	}
	if changed && a.audit != nil {
		_, digest := m.ringSnapshot()
		a.audit.add("system:ha_store_sync", "ha.tls_tickets.synced", "ring="+digest[:16]+" source="+c.PeerNodeID)
	}
	a.recordTLSParity(reply.Certificates, note)
	return changed, err
}

func (a *adminServer) recordTLSParity(peer map[string]string, ticketNote string) {
	m := a.srv.tlsTickets
	if m == nil || m.parity == nil {
		return
	}
	mismatched, onlyPeer, onlyLocal := compareTLSParity(runtimeCertificateFingerprints(a.srv.rt.Load()), peer)
	summary := "mismatch=" + strings.Join(mismatched, ",") + " only_peer=" + strings.Join(onlyPeer, ",") + " only_local=" + strings.Join(onlyLocal, ",") + " tickets=" + ticketNote
	p := m.parity
	p.mu.Lock()
	p.checkedAt, p.mismatched, p.onlyPeer, p.onlyLocal, p.ticketNote = time.Now(), mismatched, onlyPeer, onlyLocal, ticketNote
	report := summary != p.reported
	p.reported = summary
	differs := len(mismatched)+len(onlyPeer)+len(onlyLocal) > 0 || ticketNote != ""
	p.mu.Unlock()
	if !report || !differs {
		return
	}
	if a.audit != nil {
		a.audit.add("system:ha_store_sync", "ha.tls_parity.mismatch", summary)
	}
	if a.srv.notify != nil {
		a.srv.notify.push(notifyPeer, "warn", "HA TLS parity differs", "Site certificates or TLS ticket keys differ between the HA nodes: "+summary, "ha_tls_parity", "", nil)
	}
}

// compareTLSParity lists sites whose certificate differs, or that only one
// node serves.
func compareTLSParity(local, peer map[string]string) (mismatched, onlyPeer, onlyLocal []string) {
	for site, fp := range peer {
		if mine, ok := local[site]; !ok {
			onlyPeer = append(onlyPeer, site)
		} else if mine != fp {
			mismatched = append(mismatched, site)
		}
	}
	for site := range local {
		if _, ok := peer[site]; !ok {
			onlyLocal = append(onlyLocal, site)
		}
	}
	sort.Strings(mismatched)
	sort.Strings(onlyPeer)
	sort.Strings(onlyLocal)
	return mismatched, onlyPeer, onlyLocal
}

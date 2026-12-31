package main

// Opt-in local TOTP account management (E05.1).
//
// Every change to an account's second factor is self-service (or the explicit
// break-glass bearer) AND requires fresh proof: the account password plus, when
// TOTP is already active, a current TOTP code or an unused recovery code. A
// session token alone can never enroll, replace, disable, or reset a factor.
// Enrollment is two-step: /enroll returns a pending secret that becomes active
// only after /confirm proves an authenticator produces valid codes for it.
//
// Scope: like local accounts and password hashes (mergePeerConfig keeps each
// node's Users), TOTP enrollment, recovery codes, and the replay guard are
// node-local. They live in totp-recovery-state.json inside the configuration
// directory, which the offline backup image captures with /etc/waf.

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"waf-proxy/internal/totp"
)

const totpPendingTTL = 10 * time.Minute

var totpLoginConfig = totp.Config{Digits: 6, Period: 30, Skew: 1}

type totpEnrollRecord struct {
	Enabled   bool   `json:"enabled"`
	Secret    string `json:"secret,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
}

// An unconfirmed enrollment. Memory only: a restart simply discards it.
type totpPendingEnrollment struct {
	Secret    string // plaintext base32; sealed only when confirmed
	Expires   time.Time
	Requester string // identity that started the enrollment
}

type totpPersistedState struct {
	Version        int                         `json:"version"`
	RecoveryHashes map[string][]string         `json:"recovery_hashes,omitempty"`
	RecoveryGen    map[string]int64            `json:"recovery_gen,omitempty"`
	LastStep       map[string]int64            `json:"last_step,omitempty"`
	Enrolled       map[string]totpEnrollRecord `json:"enrolled,omitempty"`
	// Accounts maps each exported account ID to its username. It is sent
	// only in HA snapshots (never persisted) so a peer whose users were
	// created separately, with different account IDs, can match by name.
	Accounts map[string]string `json:"accounts,omitempty"`
}

// translatePeerTOTPKeys re-keys a peer snapshot to local account IDs. A peer
// key that is already a local account ID is kept; otherwise the peer's
// username for it is looked up among local users. Users are node-local, so
// the same username on both nodes is treated as the same administrator.
// Keys that match no local account are kept unchanged and stay inert.
func translatePeerTOTPKeys(peer totpPersistedState, users []UserConfig) totpPersistedState {
	if len(users) == 0 || len(peer.Accounts) == 0 {
		return peer
	}
	localIDs, byName := map[string]bool{}, map[string]string{}
	for _, u := range users {
		if u.AccountID != "" {
			localIDs[u.AccountID] = true
			byName[u.Username] = u.AccountID
		}
	}
	keyOf := func(k string) string {
		if localIDs[k] {
			return k
		}
		if id, ok := byName[peer.Accounts[k]]; ok && peer.Accounts[k] != "" {
			// A peer that also exports this exact local ID wins.
			if _, direct := peer.Accounts[id]; !direct {
				return id
			}
		}
		return k
	}
	out := totpPersistedState{Version: peer.Version}
	if peer.RecoveryHashes != nil {
		out.RecoveryHashes = map[string][]string{}
		for k, v := range peer.RecoveryHashes {
			out.RecoveryHashes[keyOf(k)] = v
		}
	}
	if peer.RecoveryGen != nil {
		out.RecoveryGen = map[string]int64{}
		for k, v := range peer.RecoveryGen {
			out.RecoveryGen[keyOf(k)] = v
		}
	}
	if peer.LastStep != nil {
		out.LastStep = map[string]int64{}
		for k, v := range peer.LastStep {
			out.LastStep[keyOf(k)] = v
		}
	}
	if peer.Enrolled != nil {
		out.Enrolled = map[string]totpEnrollRecord{}
		for k, v := range peer.Enrolled {
			out.Enrolled[keyOf(k)] = v
		}
	}
	return out
}

// totpAccountRequest is the shared body of the TOTP account endpoints.
type totpAccountRequest struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	TOTPCode     string `json:"totp_code"`
	RecoveryCode string `json:"recovery_code"`
	Code         string `json:"code"` // /confirm: code from the NEW authenticator secret
}

func totpAccountKey(u UserConfig) string {
	if u.AccountID != "" {
		return u.AccountID
	}
	return "legacy:" + strings.ToLower(u.Username)
}

func (a *adminServer) effectiveTOTPLocked(u UserConfig, ukey string) (bool, string) {
	if a.totpEnrolledState != nil {
		if rec, ok := a.totpEnrolledState[ukey]; ok {
			return rec.Enabled, rec.Secret
		}
	}
	return u.TOTPEnabled, u.TOTPSecret
}

// nextTOTPGen returns a generation newer than cur (wall-clock nanoseconds,
// forced monotonic per account).
func nextTOTPGen(cur int64) int64 {
	now := time.Now().UnixNano()
	if now <= cur {
		return cur + 1
	}
	return now
}

// totpStateStore abstracts persistence for TOTP enrollment, recovery-code
// hashes, and replay protection steps so deployments can plug in a shared
// backend instead of the default node-local JSON file.
type totpStateStore interface {
	Load() (totpPersistedState, bool, error)
	Save(totpPersistedState) error
}

type fileTOTPStateStore struct {
	path string
}

// Load returns the persisted state. A final-v11 file (a bare map keyed by
// lowercase username) is returned with Version 1 for the caller to re-key.
func (s *fileTOTPStateStore) Load() (totpPersistedState, bool, error) {
	if s == nil || s.path == "" {
		return totpPersistedState{}, false, nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return totpPersistedState{}, false, nil
		}
		return totpPersistedState{}, false, err
	}
	var st totpPersistedState
	if err := json.Unmarshal(raw, &st); err == nil && st.Version >= 2 {
		return st, true, nil
	}
	var legacy map[string][]string
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return totpPersistedState{}, false, err
	}
	return totpPersistedState{Version: 1, RecoveryHashes: legacy}, true, nil
}

func (s *fileTOTPStateStore) Save(st totpPersistedState) error {
	if s == nil || s.path == "" {
		return nil
	}
	if st.Version < 2 {
		st.Version = 2
	}
	st.Accounts = nil // HA transport only; never persisted
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0600)
	return os.Rename(tmp, s.path)
}

func (a *adminServer) activeTOTPStore() totpStateStore {
	if a.totpStore != nil {
		return a.totpStore
	}
	if a.totpRecoveryFile != "" {
		return &fileTOTPStateStore{path: a.totpRecoveryFile}
	}
	return nil
}

func (a *adminServer) loadTOTPRecoveryState() error {
	store := a.activeTOTPStore()
	if store == nil {
		return nil
	}
	st, ok, err := store.Load()
	if err != nil || !ok {
		return err
	}
	if st.Version < 2 {
		// final-v11 file: re-key by account identity so consumed codes stay
		// consumed; entries for usernames that no longer exist are dropped.
		migrated := map[string][]string{}
		if rt := a.srv.rt.Load(); rt != nil {
			for _, u := range rt.cfg.Users {
				if hashes, found := st.RecoveryHashes[strings.ToLower(u.Username)]; found {
					migrated[totpAccountKey(u)] = hashes
				}
			}
		}
		st = totpPersistedState{Version: 2, RecoveryHashes: migrated}
	}
	a.srv.applyMu.Lock()
	a.totpRecoveryState = st.RecoveryHashes
	a.totpRecoveryGen = st.RecoveryGen
	a.lastTOTPStep = st.LastStep
	a.totpEnrolledState = st.Enrolled
	a.srv.applyMu.Unlock()
	return nil
}

func (a *adminServer) saveTOTPRecoveryStateLocked() error {
	store := a.activeTOTPStore()
	if store == nil {
		return nil
	}
	return store.Save(totpPersistedState{
		Version:        2,
		RecoveryHashes: a.totpRecoveryState,
		RecoveryGen:    a.totpRecoveryGen,
		LastStep:       a.lastTOTPStep,
		Enrolled:       a.totpEnrolledState,
	})
}

// exportTOTPStateSnapshot returns a deep copy of the current TOTP state for
// HA peer replication.
func (a *adminServer) exportTOTPStateSnapshot() totpPersistedState {
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	out := totpPersistedState{Version: 2}
	if len(a.totpRecoveryState) > 0 {
		out.RecoveryHashes = make(map[string][]string, len(a.totpRecoveryState))
		for k, v := range a.totpRecoveryState {
			out.RecoveryHashes[k] = append([]string(nil), v...)
		}
	}
	if len(a.totpRecoveryGen) > 0 {
		out.RecoveryGen = make(map[string]int64, len(a.totpRecoveryGen))
		for k, v := range a.totpRecoveryGen {
			out.RecoveryGen[k] = v
		}
	}
	if len(a.lastTOTPStep) > 0 {
		out.LastStep = make(map[string]int64, len(a.lastTOTPStep))
		for k, v := range a.lastTOTPStep {
			out.LastStep[k] = v
		}
	}
	if len(a.totpEnrolledState) > 0 {
		out.Enrolled = make(map[string]totpEnrollRecord, len(a.totpEnrolledState))
		for k, v := range a.totpEnrolledState {
			out.Enrolled[k] = v
		}
	}
	if rt := a.srv.rt.Load(); rt != nil && len(rt.cfg.Users) > 0 {
		out.Accounts = map[string]string{}
		for _, u := range rt.cfg.Users {
			if u.AccountID != "" {
				out.Accounts[u.AccountID] = u.Username
			}
		}
	}
	return out
}

// mergeTOTPStateSnapshot applies a peer node's TOTP state monotonically:
//   - LastStep takes max(local, peer) so replayed OTP codes stay rejected.
//   - RecoveryHashes: a newer generation (reset/rotation) replaces; the same
//     generation intersects so a code spent on either node stays spent.
//   - Enrolled adopts records missing locally or with a newer UpdatedAt.
//   - A newer generation without hashes propagates an explicit clear.
//
// Direction: the active node (role primary) accepts from the standby only the
// changes that can never weaken login — a higher replay step and codes spent
// within the same generation. Enrollment, rotation, reset and disable flow
// from the active node to the standby, so a standby (or a session on it)
// cannot switch off or replace a factor on the node serving logins.
//
// Encryption: an adopted secret sealed with a different WAF_TOTP_ENCRYPTION_KEY
// is still adopted, so TOTP stays required (login on this node then fails
// closed with decrypt_failed), and the mismatch is logged and audited. A
// plaintext peer secret is sealed with the local key when one is configured.
func (a *adminServer) mergeTOTPStateSnapshot(peer totpPersistedState) (bool, error) {
	fromStandby := false
	if rt := a.srv.rt.Load(); rt != nil {
		fromStandby = rt.cfg.HA.Role == "primary"
		peer = translatePeerTOTPKeys(peer, rt.cfg.Users)
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	a.ensureTOTPMapsLocked()
	changed := false
	var undecryptable []string
	for k, pStep := range peer.LastStep {
		if cur, ok := a.lastTOTPStep[k]; !ok || pStep > cur {
			a.lastTOTPStep[k] = pStep
			changed = true
		}
	}
	for k, pRec := range peer.Enrolled {
		if fromStandby {
			break
		}
		if cur, ok := a.totpEnrolledState[k]; ok && pRec.UpdatedAt <= cur.UpdatedAt {
			continue
		}
		if pRec.Enabled && pRec.Secret != "" {
			if strings.HasPrefix(pRec.Secret, totpEncryptionPrefix) {
				if _, err := decryptTOTPSecret(pRec.Secret); err != nil {
					undecryptable = append(undecryptable, k)
				}
			} else if sealed, err := encryptTOTPSecret(pRec.Secret); err == nil {
				pRec.Secret = sealed
			}
		}
		a.totpEnrolledState[k] = pRec
		changed = true
	}
	for k, pHashes := range peer.RecoveryHashes {
		pGen, lGen := peer.RecoveryGen[k], a.totpRecoveryGen[k]
		localHashes, exists := a.totpRecoveryState[k]
		if fromStandby && (!exists || pGen != lGen) {
			continue // only spent codes of the same generation flow upward
		}
		if !exists || pGen > lGen {
			a.totpRecoveryState[k] = append([]string(nil), pHashes...)
			if pGen > lGen {
				a.totpRecoveryGen[k] = pGen
			}
			changed = true
			continue
		}
		if lGen > pGen {
			continue // local reset is newer; never intersect with a stale set
		}
		peerSet := make(map[string]struct{}, len(pHashes))
		for _, h := range pHashes {
			peerSet[h] = struct{}{}
		}
		inter := make([]string, 0, len(localHashes))
		for _, h := range localHashes {
			if _, ok := peerSet[h]; ok {
				inter = append(inter, h)
			}
		}
		if len(inter) != len(localHashes) {
			a.totpRecoveryState[k] = inter
			changed = true
		}
	}
	for k, pGen := range peer.RecoveryGen {
		if fromStandby {
			break
		}
		if _, inHashes := peer.RecoveryHashes[k]; inHashes {
			continue
		}
		if pGen > a.totpRecoveryGen[k] {
			a.totpRecoveryGen[k] = pGen
			delete(a.totpRecoveryState, k)
			changed = true
		}
	}
	if len(undecryptable) > 0 {
		sort.Strings(undecryptable)
		if a.log != nil {
			a.log.Error("HA TOTP secret cannot be decrypted with this node's WAF_TOTP_ENCRYPTION_KEY; TOTP stays required and login fails closed on this node until both nodes use the same key", "accounts", undecryptable)
		}
		if a.audit != nil {
			a.audit.add("(ha)", "ha.totp.key_mismatch", "accounts="+strings.Join(undecryptable, ","))
		}
	}
	if changed {
		if err := a.saveTOTPRecoveryStateLocked(); err != nil {
			return true, err
		}
	}
	return changed, nil
}

// totpAccountSnapshot captures one account's persisted TOTP state so a failed
// save can be rolled back instead of leaving memory and disk disagreeing.
type totpAccountSnapshot struct {
	key       string
	rec       totpEnrollRecord
	hasRec    bool
	hashes    []string
	hasHashes bool
	step      int64
	hasStep   bool
	gen       int64
	hasGen    bool
}

func (a *adminServer) totpSnapshotLocked(ukey string) totpAccountSnapshot {
	s := totpAccountSnapshot{key: ukey}
	s.rec, s.hasRec = a.totpEnrolledState[ukey]
	s.hashes, s.hasHashes = a.totpRecoveryState[ukey]
	s.step, s.hasStep = a.lastTOTPStep[ukey]
	s.gen, s.hasGen = a.totpRecoveryGen[ukey]
	return s
}

func (a *adminServer) totpRestoreLocked(s totpAccountSnapshot) {
	if s.hasRec {
		a.ensureTOTPMapsLocked()
		a.totpEnrolledState[s.key] = s.rec
	} else {
		delete(a.totpEnrolledState, s.key)
	}
	if s.hasHashes {
		a.ensureTOTPMapsLocked()
		a.totpRecoveryState[s.key] = s.hashes
	} else {
		delete(a.totpRecoveryState, s.key)
	}
	if s.hasStep {
		a.ensureTOTPMapsLocked()
		a.lastTOTPStep[s.key] = s.step
	} else {
		delete(a.lastTOTPStep, s.key)
	}
	if s.hasGen {
		a.ensureTOTPMapsLocked()
		a.totpRecoveryGen[s.key] = s.gen
	} else {
		delete(a.totpRecoveryGen, s.key)
	}
}

func (a *adminServer) ensureTOTPMapsLocked() {
	if a.totpEnrolledState == nil {
		a.totpEnrolledState = map[string]totpEnrollRecord{}
	}
	if a.totpRecoveryState == nil {
		a.totpRecoveryState = map[string][]string{}
	}
	if a.lastTOTPStep == nil {
		a.lastTOTPStep = map[string]int64{}
	}
	if a.totpPending == nil {
		a.totpPending = map[string]totpPendingEnrollment{}
	}
	if a.totpRecoveryGen == nil {
		a.totpRecoveryGen = map[string]int64{}
	}
}

func (a *adminServer) canManageAccountTOTP(r *http.Request, target UserConfig) bool {
	id := who(r)
	if id.accountID != "" && id.accountID == target.AccountID {
		return true
	}
	if id.user != "" && strings.EqualFold(id.user, target.Username) && target.AccountID == "" {
		return true
	}
	// Break-glass bearer token (explicit emergency admin) may manage another account.
	return id.method == "break_glass"
}

func totpRequester(r *http.Request) string {
	id := who(r)
	return id.method + "|" + id.accountID + "|" + strings.ToLower(id.user)
}

func decodeTOTPAccountRequest(w http.ResponseWriter, r *http.Request) (totpAccountRequest, bool) {
	var req totpAccountRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return req, false
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		req.Username = who(r).user
	}
	return req, true
}

// totpTargetLocked resolves and authorizes the target account. Caller holds
// srv.applyMu; on failure the response is written and the lock is RELEASED.
func (a *adminServer) totpTargetLocked(w http.ResponseWriter, r *http.Request, username, action string) (UserConfig, bool) {
	live := a.srv.rt.Load()
	if live == nil {
		a.srv.applyMu.Unlock()
		http.Error(w, "runtime unavailable", http.StatusServiceUnavailable)
		return UserConfig{}, false
	}
	for _, u := range live.cfg.Users {
		if strings.EqualFold(u.Username, username) {
			if !a.canManageAccountTOTP(r, u) {
				a.srv.applyMu.Unlock()
				http.Error(w, "only the account owner or break-glass admin may "+action, http.StatusForbidden)
				return UserConfig{}, false
			}
			return u, true
		}
	}
	a.srv.applyMu.Unlock()
	http.Error(w, "user not found", http.StatusNotFound)
	return UserConfig{}, false
}

// totpThrottledLocked applies the login attempt limiter to factor changes so
// they cannot be used as an unthrottled password/TOTP oracle. Caller holds
// srv.applyMu; when throttled the response is written and the lock RELEASED.
func (a *adminServer) totpThrottledLocked(w http.ResponseWriter, r *http.Request, target UserConfig, now time.Time) bool {
	if a.loginLimiter == nil || who(r).method == "break_glass" {
		return false
	}
	if ok, _ := a.loginLimiter.allow(loginAttemptKeys(r, target.Username), now); ok {
		return false
	}
	a.srv.applyMu.Unlock()
	a.audit.add(who(r).user, "user.totp.throttled", fmt.Sprintf("target=%s remote=%s", target.Username, adminRemoteHost(r)))
	http.Error(w, "too many attempts", http.StatusTooManyRequests)
	return true
}

// totpReauthLocked requires fresh proof for a factor change: the account
// password plus, when TOTP is active, a current TOTP code (replay-guarded) or
// an unused recovery code (consumed). Break-glass is exempt. Caller holds
// srv.applyMu and persists state afterwards.
func (a *adminServer) totpReauthLocked(r *http.Request, target UserConfig, ukey string, req totpAccountRequest, now time.Time) bool {
	if who(r).method == "break_glass" {
		return true
	}
	if target.Disabled || target.PasswordHash == "" || !verifyPassword(req.Password, target.PasswordHash) {
		return false
	}
	enabled, secret := a.effectiveTOTPLocked(target, ukey)
	if !enabled || secret == "" {
		return true
	}
	a.ensureTOTPMapsLocked()
	if strings.TrimSpace(req.RecoveryCode) != "" {
		cur := target.TOTPRecoveryHashes
		if override, ok := a.totpRecoveryState[ukey]; ok {
			cur = override
		}
		rem, ok := consumeTOTPRecoveryCode(cur, req.RecoveryCode)
		if !ok {
			return false
		}
		a.totpRecoveryState[ukey] = rem
		return true
	}
	plain, err := decryptTOTPSecret(secret)
	if err != nil {
		return false
	}
	ok, step, err := totp.Verify(plain, req.TOTPCode, now, a.lastTOTPStep[ukey], totpLoginConfig)
	if err != nil || !ok {
		return false
	}
	a.lastTOTPStep[ukey] = step
	return true
}

// totpReauthFailedLocked records a failed proof and releases the lock.
func (a *adminServer) totpReauthFailedLocked(w http.ResponseWriter, r *http.Request, target UserConfig, action string, now time.Time) {
	a.srv.applyMu.Unlock()
	if a.loginLimiter != nil {
		a.loginLimiter.failure(loginAttemptKeys(r, target.Username), now)
	}
	a.audit.add(who(r).user, "user.totp."+action+"_reauth_failed", fmt.Sprintf("target=%s remote=%s", target.Username, adminRemoteHost(r)))
	http.Error(w, "password and current second factor required", http.StatusUnauthorized)
}

// handleUserTOTPRecoveryReset replaces a local account's one-time TOTP recovery
// codes and returns the new plaintext codes once (only SHA-256 hashes are kept).
func (a *adminServer) handleUserTOTPRecoveryReset(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeTOTPAccountRequest(w, r)
	if !ok {
		return
	}
	plain, hashes, err := generateTOTPRecoveryCodes(8)
	if err != nil {
		http.Error(w, "recovery code generation failed", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	a.srv.applyMu.Lock()
	target, ok := a.totpTargetLocked(w, r, req.Username, "reset TOTP recovery codes")
	if !ok {
		return
	}
	ukey := totpAccountKey(target)
	if enabled, _ := a.effectiveTOTPLocked(target, ukey); !enabled {
		a.srv.applyMu.Unlock()
		http.Error(w, "TOTP is not enabled for this account", http.StatusBadRequest)
		return
	}
	if a.totpThrottledLocked(w, r, target, now) {
		return
	}
	snap := a.totpSnapshotLocked(ukey)
	if !a.totpReauthLocked(r, target, ukey, req, now) {
		a.totpRestoreLocked(snap)
		a.totpReauthFailedLocked(w, r, target, "recovery_reset", now)
		return
	}
	a.ensureTOTPMapsLocked()
	a.totpRecoveryState[ukey] = hashes
	a.totpRecoveryGen[ukey] = nextTOTPGen(a.totpRecoveryGen[ukey])
	if err := a.saveTOTPRecoveryStateLocked(); err != nil {
		a.totpRestoreLocked(snap)
		a.srv.applyMu.Unlock()
		http.Error(w, "failed to persist recovery codes", http.StatusInternalServerError)
		return
	}
	a.srv.applyMu.Unlock()
	if a.loginLimiter != nil {
		a.loginLimiter.success(loginAttemptKeys(r, target.Username))
	}
	a.audit.add(who(r).user, "user.totp.recovery_reset", fmt.Sprintf("target=%s account_id=%s count=%d", target.Username, target.AccountID, len(plain)))
	writeJSON(w, map[string]any{"username": target.Username, "recovery_codes": plain, "remaining": len(plain)})
}

// handleUserTOTPEnroll starts (or restarts) enrollment. It returns a pending
// secret; nothing changes for login until /confirm proves a valid code. When
// TOTP is already active, replacing it requires the current factor.
func (a *adminServer) handleUserTOTPEnroll(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeTOTPAccountRequest(w, r)
	if !ok {
		return
	}
	var secRaw [20]byte
	if _, err := rand.Read(secRaw[:]); err != nil {
		http.Error(w, "totp secret generation failed", http.StatusInternalServerError)
		return
	}
	plainSec := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secRaw[:])
	now := time.Now()
	a.srv.applyMu.Lock()
	target, ok := a.totpTargetLocked(w, r, req.Username, "enroll TOTP")
	if !ok {
		return
	}
	ukey := totpAccountKey(target)
	if a.totpThrottledLocked(w, r, target, now) {
		return
	}
	snap := a.totpSnapshotLocked(ukey)
	if !a.totpReauthLocked(r, target, ukey, req, now) {
		a.totpRestoreLocked(snap)
		a.totpReauthFailedLocked(w, r, target, "enroll", now)
		return
	}
	// Persist any replay-step advance or consumed recovery code from the proof.
	if err := a.saveTOTPRecoveryStateLocked(); err != nil {
		a.totpRestoreLocked(snap)
		a.srv.applyMu.Unlock()
		http.Error(w, "failed to persist TOTP state", http.StatusInternalServerError)
		return
	}
	a.ensureTOTPMapsLocked()
	expires := now.Add(totpPendingTTL)
	a.totpPending[ukey] = totpPendingEnrollment{Secret: plainSec, Expires: expires, Requester: totpRequester(r)}
	a.srv.applyMu.Unlock()
	if a.loginLimiter != nil {
		a.loginLimiter.success(loginAttemptKeys(r, target.Username))
	}
	uri, _ := totp.ProvisioningURI("waf-proxy", target.Username, plainSec, totpLoginConfig)
	a.audit.add(who(r).user, "user.totp.enroll_started", fmt.Sprintf("target=%s account_id=%s", target.Username, target.AccountID))
	writeJSON(w, map[string]any{
		"username":    target.Username,
		"secret":      plainSec,
		"otpauth_url": uri,
		"state":       "pending_confirmation",
		"expires_at":  expires.UTC().Format(time.RFC3339),
		"confirm":     "POST /api/users/totp/confirm with a current code from this secret",
		"scope":       "node_local",
	})
}

// handleUserTOTPConfirm activates a pending enrollment after proving the new
// secret produces valid codes, then issues fresh recovery codes once.
func (a *adminServer) handleUserTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeTOTPAccountRequest(w, r)
	if !ok {
		return
	}
	plainCodes, hashes, err := generateTOTPRecoveryCodes(8)
	if err != nil {
		http.Error(w, "recovery code generation failed", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	a.srv.applyMu.Lock()
	target, ok := a.totpTargetLocked(w, r, req.Username, "confirm TOTP")
	if !ok {
		return
	}
	ukey := totpAccountKey(target)
	pending, exists := a.totpPending[ukey]
	if !exists || !now.Before(pending.Expires) || pending.Requester != totpRequester(r) {
		if exists && !now.Before(pending.Expires) {
			delete(a.totpPending, ukey)
		}
		a.srv.applyMu.Unlock()
		http.Error(w, "no pending TOTP enrollment for this session; start again", http.StatusConflict)
		return
	}
	if a.totpThrottledLocked(w, r, target, now) {
		return
	}
	valid, step, verr := totp.Verify(pending.Secret, req.Code, now, 0, totpLoginConfig)
	if verr != nil || !valid {
		a.totpReauthFailedLocked(w, r, target, "confirm", now)
		return
	}
	stored := pending.Secret
	encrypted := false
	if enc, eerr := encryptTOTPSecret(pending.Secret); eerr == nil {
		stored, encrypted = enc, true
	}
	snap := a.totpSnapshotLocked(ukey)
	a.ensureTOTPMapsLocked()
	a.totpEnrolledState[ukey] = totpEnrollRecord{Enabled: true, Secret: stored, UpdatedAt: nextTOTPGen(a.totpEnrolledState[ukey].UpdatedAt)}
	a.totpRecoveryState[ukey] = hashes
	a.totpRecoveryGen[ukey] = nextTOTPGen(a.totpRecoveryGen[ukey])
	a.lastTOTPStep[ukey] = step // the confirming code cannot be replayed to log in
	if err := a.saveTOTPRecoveryStateLocked(); err != nil {
		a.totpRestoreLocked(snap)
		a.srv.applyMu.Unlock()
		http.Error(w, "failed to persist TOTP enrollment", http.StatusInternalServerError)
		return
	}
	delete(a.totpPending, ukey)
	a.srv.applyMu.Unlock()
	if a.loginLimiter != nil {
		a.loginLimiter.success(loginAttemptKeys(r, target.Username))
	}
	a.audit.add(who(r).user, "user.totp.enrolled", fmt.Sprintf("target=%s account_id=%s encrypted=%t", target.Username, target.AccountID, encrypted))
	writeJSON(w, map[string]any{
		"username":       target.Username,
		"totp_enabled":   true,
		"recovery_codes": plainCodes,
		"encrypted":      encrypted,
		"scope":          "node_local",
	})
}

// handleUserTOTPDisable turns off opt-in TOTP for the account owner after fresh
// proof. TOTP required by config.json (totp_enabled) can only be overridden
// by the break-glass bearer.
func (a *adminServer) handleUserTOTPDisable(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeTOTPAccountRequest(w, r)
	if !ok {
		return
	}
	now := time.Now()
	a.srv.applyMu.Lock()
	target, ok := a.totpTargetLocked(w, r, req.Username, "disable TOTP")
	if !ok {
		return
	}
	ukey := totpAccountKey(target)
	if enabled, _ := a.effectiveTOTPLocked(target, ukey); !enabled {
		a.srv.applyMu.Unlock()
		http.Error(w, "TOTP is not enabled for this account", http.StatusBadRequest)
		return
	}
	breakGlass := who(r).method == "break_glass"
	if target.TOTPEnabled && !breakGlass {
		a.srv.applyMu.Unlock()
		http.Error(w, "TOTP for this account is required by configuration", http.StatusConflict)
		return
	}
	if a.totpThrottledLocked(w, r, target, now) {
		return
	}
	snap := a.totpSnapshotLocked(ukey)
	if !a.totpReauthLocked(r, target, ukey, req, now) {
		a.totpRestoreLocked(snap)
		a.totpReauthFailedLocked(w, r, target, "disable", now)
		return
	}
	a.ensureTOTPMapsLocked()
	a.totpEnrolledState[ukey] = totpEnrollRecord{Enabled: false, UpdatedAt: nextTOTPGen(a.totpEnrolledState[ukey].UpdatedAt)}
	delete(a.totpRecoveryState, ukey)
	a.totpRecoveryGen[ukey] = nextTOTPGen(a.totpRecoveryGen[ukey])
	delete(a.lastTOTPStep, ukey)
	delete(a.totpPending, ukey)
	if err := a.saveTOTPRecoveryStateLocked(); err != nil {
		a.totpRestoreLocked(snap)
		a.srv.applyMu.Unlock()
		http.Error(w, "failed to persist TOTP disable", http.StatusInternalServerError)
		return
	}
	a.srv.applyMu.Unlock()
	if a.loginLimiter != nil {
		a.loginLimiter.success(loginAttemptKeys(r, target.Username))
	}
	a.audit.add(who(r).user, "user.totp.disabled", fmt.Sprintf("target=%s account_id=%s break_glass=%t", target.Username, target.AccountID, breakGlass))
	writeJSON(w, map[string]any{"username": target.Username, "totp_enabled": false})
}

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
	"strings"
	"time"

	"waf-proxy/internal/totp"
)

const totpPendingTTL = 10 * time.Minute

var totpLoginConfig = totp.Config{Digits: 6, Period: 30, Skew: 1}

type totpEnrollRecord struct {
	Enabled bool   `json:"enabled"`
	Secret  string `json:"secret,omitempty"`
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
	LastStep       map[string]int64            `json:"last_step,omitempty"`
	Enrolled       map[string]totpEnrollRecord `json:"enrolled,omitempty"`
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

func (a *adminServer) loadTOTPRecoveryState() error {
	if a.totpRecoveryFile == "" {
		return nil
	}
	raw, err := os.ReadFile(a.totpRecoveryFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var st totpPersistedState
	if err := json.Unmarshal(raw, &st); err == nil && st.Version >= 2 {
		a.srv.applyMu.Lock()
		a.totpRecoveryState = st.RecoveryHashes
		a.lastTOTPStep = st.LastStep
		a.totpEnrolledState = st.Enrolled
		a.srv.applyMu.Unlock()
		return nil
	}
	// Version 1 (final-v11) files were a bare map keyed by lowercase username.
	// Re-key them by account identity so consumed codes stay consumed; entries
	// for usernames that no longer exist are dropped.
	var legacy map[string][]string
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return err
	}
	migrated := map[string][]string{}
	if rt := a.srv.rt.Load(); rt != nil {
		for _, u := range rt.cfg.Users {
			if hashes, ok := legacy[strings.ToLower(u.Username)]; ok {
				migrated[totpAccountKey(u)] = hashes
			}
		}
	}
	a.srv.applyMu.Lock()
	a.totpRecoveryState = migrated
	a.srv.applyMu.Unlock()
	return nil
}

func (a *adminServer) saveTOTPRecoveryStateLocked() error {
	if a.totpRecoveryFile == "" {
		return nil
	}
	st := totpPersistedState{
		Version:        2,
		RecoveryHashes: a.totpRecoveryState,
		LastStep:       a.lastTOTPStep,
		Enrolled:       a.totpEnrolledState,
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(a.totpRecoveryFile), 0700); err != nil {
		return err
	}
	tmp := a.totpRecoveryFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0600)
	return os.Rename(tmp, a.totpRecoveryFile)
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
}

func (a *adminServer) totpSnapshotLocked(ukey string) totpAccountSnapshot {
	s := totpAccountSnapshot{key: ukey}
	s.rec, s.hasRec = a.totpEnrolledState[ukey]
	s.hashes, s.hasHashes = a.totpRecoveryState[ukey]
	s.step, s.hasStep = a.lastTOTPStep[ukey]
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
	a.totpEnrolledState[ukey] = totpEnrollRecord{Enabled: true, Secret: stored}
	a.totpRecoveryState[ukey] = hashes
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
	a.totpEnrolledState[ukey] = totpEnrollRecord{Enabled: false}
	delete(a.totpRecoveryState, ukey)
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

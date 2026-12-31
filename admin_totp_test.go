package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base32"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"waf-proxy/internal/totp"
)

const totpTestPassword = "correct-horse-battery-staple"

type totpTestEnv struct {
	t       *testing.T
	a       *adminServer
	h       http.Handler
	session string
	secret  string
}

// newTOTPTestEnv serves the real admin router with one local viewer "alice"
// whose TOTP state is given by cfgTOTP (config.json-mandated) or nothing.
func newTOTPTestEnv(t *testing.T, cfgTOTP bool) *totpTestEnv {
	t.Helper()
	pw, err := hashPassword(totpTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("0123456789abcdef"))
	u := UserConfig{AccountID: "0123456789abcdef0123456789abcdef", Username: "alice", PasswordHash: pw, Role: roleViewer}
	if cfgTOTP {
		u.TOTPEnabled, u.TOTPSecret = true, secret
	}
	srv := &server{configPath: filepath.Join(dir, "config.json")}
	srv.rt.Store(&runtimeState{cfg: Config{Users: []UserConfig{u}}})
	a := &adminServer{srv: srv, token: "break-glass-token", sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog(),
		log: slog.New(slog.NewTextHandler(io.Discard, nil)), totpRecoveryFile: filepath.Join(dir, "totp-recovery-state.json")}
	tok, err := a.sessions.createLocalWithError("alice", u.AccountID, roleViewer)
	if err != nil {
		t.Fatal(err)
	}
	return &totpTestEnv{t: t, a: a, h: a.handler(), session: tok, secret: secret}
}

func (e *totpTestEnv) post(path, bearer string, body map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	r.TLS = &tls.ConnectionState{}
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func (e *totpTestEnv) login(code string) int {
	body := map[string]string{"username": "alice", "password": totpTestPassword}
	if code != "" {
		body["totp_code"] = code
	}
	return e.post("/api/login", "", body).Code
}

func totpCodeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	c, _, err := totp.Generate(secret, at, totp.Config{Digits: 6, Period: 30, Skew: 1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A stolen session token alone must not weaken or take over the second factor.
func TestTOTPSessionTokenAloneCannotChangeFactor(t *testing.T) {
	e := newTOTPTestEnv(t, false)
	// Enroll and confirm with proper proof first.
	w := e.post("/api/users/totp/enroll", e.session, map[string]string{"password": totpTestPassword})
	if w.Code != 200 {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	var pending struct{ Secret string }
	_ = json.Unmarshal(w.Body.Bytes(), &pending)
	if w := e.post("/api/users/totp/confirm", e.session, map[string]string{"code": totpCodeAt(t, pending.Secret, time.Now().Add(-30*time.Second))}); w.Code != 200 {
		t.Fatalf("confirm: %d %s", w.Code, w.Body)
	}
	for _, path := range []string{"/api/users/totp/disable", "/api/users/totp/enroll", "/api/users/totp/reset-recovery"} {
		// No proof, and password without the current factor, are both refused.
		for _, body := range []map[string]string{{}, {"password": totpTestPassword}, {"password": "wrong", "totp_code": totpCodeAt(t, pending.Secret, time.Now())}} {
			if w := e.post(path, e.session, body); w.Code != http.StatusUnauthorized {
				t.Fatalf("%s with %v must be 401, got %d %s", path, body, w.Code, w.Body)
			}
			lr := httptest.NewRequest("POST", "/", nil)
			lr.RemoteAddr = "127.0.0.1:1"
			e.a.loginLimiter.success(loginAttemptKeys(lr, "alice"))
		}
	}
	if got := e.login(""); got != http.StatusUnauthorized {
		t.Fatalf("TOTP must still be required after refused changes, password-only login got %d", got)
	}
	if got := e.login(totpCodeAt(t, pending.Secret, time.Now())); got != 200 {
		t.Fatalf("login with code failed: %d", got)
	}
}

// Enrollment does not change login until confirmed, and only the session that
// started it can confirm it with a valid code.
func TestTOTPEnrollmentRequiresConfirmation(t *testing.T) {
	e := newTOTPTestEnv(t, false)
	w := e.post("/api/users/totp/enroll", e.session, map[string]string{"password": totpTestPassword})
	if w.Code != 200 {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	var pending struct{ Secret, State string }
	_ = json.Unmarshal(w.Body.Bytes(), &pending)
	if pending.State != "pending_confirmation" {
		t.Fatalf("state %q", pending.State)
	}
	if got := e.login(""); got != 200 {
		t.Fatalf("pending enrollment must not change login, got %d", got)
	}
	if w := e.post("/api/users/totp/confirm", e.session, map[string]string{"code": "000000"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong confirm code must be 401, got %d", w.Code)
	}
	// The break-glass bearer did not start this enrollment and cannot confirm it.
	if w := e.post("/api/users/totp/confirm", "break-glass-token", map[string]string{"username": "alice", "code": totpCodeAt(t, pending.Secret, time.Now())}); w.Code != http.StatusConflict {
		t.Fatalf("confirm from another requester must be 409, got %d", w.Code)
	}
	// An expired pending enrollment cannot be confirmed.
	e.a.srv.applyMu.Lock()
	p := e.a.totpPending["0123456789abcdef0123456789abcdef"]
	p.Expires = time.Now().Add(-time.Second)
	e.a.totpPending["0123456789abcdef0123456789abcdef"] = p
	e.a.srv.applyMu.Unlock()
	if w := e.post("/api/users/totp/confirm", e.session, map[string]string{"code": totpCodeAt(t, pending.Secret, time.Now())}); w.Code != http.StatusConflict {
		t.Fatalf("expired enrollment must be 409, got %d", w.Code)
	}
	if got := e.login(""); got != 200 {
		t.Fatalf("unconfirmed enrollment must leave login unchanged, got %d", got)
	}
}

// TOTP required by config.json cannot be turned off through the API by the
// account owner; the break-glass bearer may, for lost-device recovery.
func TestTOTPConfigRequiredDisableOnlyBreakGlass(t *testing.T) {
	e := newTOTPTestEnv(t, true)
	body := map[string]string{"password": totpTestPassword, "totp_code": totpCodeAt(t, e.secret, time.Now())}
	if w := e.post("/api/users/totp/disable", e.session, body); w.Code != http.StatusConflict {
		t.Fatalf("owner disabling config-required TOTP must be 409, got %d %s", w.Code, w.Body)
	}
	if got := e.login(""); got != http.StatusUnauthorized {
		t.Fatalf("config-required TOTP must stay on, got %d", got)
	}
	if w := e.post("/api/users/totp/disable", "break-glass-token", map[string]string{"username": "alice"}); w.Code != 200 {
		t.Fatalf("break-glass disable: %d %s", w.Code, w.Body)
	}
	if got := e.login(""); got != 200 {
		t.Fatalf("after break-glass disable, password login got %d", got)
	}
}

// Failed proofs count against the login limiter, so the endpoints are not an
// unthrottled password or TOTP oracle.
func TestTOTPReauthFailuresAreThrottled(t *testing.T) {
	e := newTOTPTestEnv(t, false)
	saw429 := false
	for i := 0; i < 20; i++ {
		w := e.post("/api/users/totp/enroll", e.session, map[string]string{"password": "wrong-password"})
		if w.Code == http.StatusTooManyRequests {
			saw429 = true
			break
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i, w.Code)
		}
	}
	if !saw429 {
		t.Fatal("repeated failed proofs were never throttled")
	}
}

// A final-v11 state file (bare map keyed by lowercase username) is re-keyed by
// account identity so already-consumed recovery codes stay consumed.
func TestTOTPLegacyRecoveryStateMigrates(t *testing.T) {
	pw, _ := hashPassword(totpTestPassword)
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("0123456789abcdef"))
	plain, hashes, err := generateTOTPRecoveryCodes(3)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "totp-recovery-state.json")
	legacy, _ := json.Marshal(map[string][]string{"alice": hashes[1:], "ghost": hashes})
	if err := os.WriteFile(stateFile, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := &server{}
	aid := "0123456789abcdef0123456789abcdef"
	srv.rt.Store(&runtimeState{cfg: Config{Users: []UserConfig{{AccountID: aid, Username: "Alice", PasswordHash: pw, Role: roleViewer, TOTPEnabled: true, TOTPSecret: secret, TOTPRecoveryHashes: hashes}}}})
	a := &adminServer{srv: srv, sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), totpRecoveryFile: stateFile}
	if err := a.loadTOTPRecoveryState(); err != nil {
		t.Fatal(err)
	}
	if got := len(a.totpRecoveryState[aid]); got != 2 || len(a.totpRecoveryState) != 1 {
		t.Fatalf("legacy state not re-keyed by account: %+v", a.totpRecoveryState)
	}
	b, _ := json.Marshal(map[string]string{"username": "Alice", "password": totpTestPassword, "recovery_code": plain[0]})
	r := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(b))
	r.RemoteAddr = "127.0.0.1:1"
	w := httptest.NewRecorder()
	a.handleLogin(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("recovery code consumed under v11 must stay consumed, got %d", w.Code)
	}
}

// The active node accepts from the standby only changes that cannot weaken
// login: a higher replay step and codes spent in the same generation. A
// disable, rotation or reset from the standby is ignored on the active node.
func TestTOTPMergeFromStandbyCannotWeakenActive(t *testing.T) {
	store := &memTOTPStateStore{}
	srv := &server{}
	srv.rt.Store(&runtimeState{cfg: Config{HA: HAConfig{Role: "primary"}}})
	a := &adminServer{srv: srv, totpStore: store,
		totpRecoveryState: map[string][]string{"acct-1": {"h1", "h2"}},
		totpRecoveryGen:   map[string]int64{"acct-1": 10},
		lastTOTPStep:      map[string]int64{"acct-1": 100},
		totpEnrolledState: map[string]totpEnrollRecord{"acct-1": {Enabled: true, Secret: "sec-1", UpdatedAt: 10}},
	}
	changed, err := a.mergeTOTPStateSnapshot(totpPersistedState{Version: 2,
		Enrolled:       map[string]totpEnrollRecord{"acct-1": {Enabled: false, UpdatedAt: 99}, "acct-9": {Enabled: true, Secret: "x", UpdatedAt: 99}},
		RecoveryGen:    map[string]int64{"acct-1": 10, "acct-2": 99},
		RecoveryHashes: map[string][]string{"acct-1": {"h1"}},
		LastStep:       map[string]int64{"acct-1": 120},
	})
	if err != nil || !changed {
		t.Fatalf("merge: changed=%v err=%v", changed, err)
	}
	snap := a.exportTOTPStateSnapshot()
	if !snap.Enrolled["acct-1"].Enabled || snap.Enrolled["acct-1"].Secret != "sec-1" {
		t.Fatalf("standby disable must not reach the active node: %+v", snap.Enrolled["acct-1"])
	}
	if _, ok := snap.Enrolled["acct-9"]; ok {
		t.Fatal("standby enrollment must not reach the active node")
	}
	if got := snap.RecoveryHashes["acct-1"]; len(got) != 1 || got[0] != "h1" {
		t.Fatalf("spent code in the same generation must stay spent, got %v", got)
	}
	if snap.LastStep["acct-1"] != 120 {
		t.Fatalf("replay step must advance, got %d", snap.LastStep["acct-1"])
	}
	// A newer-generation reset from the standby is ignored.
	if _, err := a.mergeTOTPStateSnapshot(totpPersistedState{Version: 2,
		RecoveryGen: map[string]int64{"acct-1": 50}, RecoveryHashes: map[string][]string{"acct-1": {"attacker"}}}); err != nil {
		t.Fatal(err)
	}
	if got := a.exportTOTPStateSnapshot().RecoveryHashes["acct-1"]; len(got) != 1 || got[0] != "h1" {
		t.Fatalf("standby reset must not replace active recovery codes, got %v", got)
	}
}

// A peer secret sealed with a different key is still adopted (TOTP stays
// required and login fails closed) and the mismatch is audited; a plaintext
// peer secret is sealed with the local key.
func TestTOTPMergeEncryptionKeyHandling(t *testing.T) {
	t.Setenv(totpEncryptionKeyEnv, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	sealedHere, err := encryptTOTPSecret("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(totpEncryptionKeyEnv, "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100")
	a := &adminServer{srv: &server{}, totpStore: &memTOTPStateStore{}, audit: newAuditLog()}
	if _, err := a.mergeTOTPStateSnapshot(totpPersistedState{Version: 2, Enrolled: map[string]totpEnrollRecord{
		"acct-1": {Enabled: true, Secret: sealedHere, UpdatedAt: 5},
		"acct-2": {Enabled: true, Secret: "JBSWY3DPEHPK3PXP", UpdatedAt: 5},
	}}); err != nil {
		t.Fatal(err)
	}
	snap := a.exportTOTPStateSnapshot()
	if !snap.Enrolled["acct-1"].Enabled {
		t.Fatal("undecryptable peer secret must keep TOTP required (fail closed)")
	}
	if !strings.HasPrefix(snap.Enrolled["acct-2"].Secret, totpEncryptionPrefix) {
		t.Fatalf("plaintext peer secret must be sealed locally, got %q", snap.Enrolled["acct-2"].Secret)
	}
	if plain, err := decryptTOTPSecret(snap.Enrolled["acct-2"].Secret); err != nil || plain != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("locally sealed secret must decrypt: %q %v", plain, err)
	}
	found := false
	for _, e := range a.audit.list(50) {
		if e.Action == "ha.totp.key_mismatch" && strings.Contains(e.Detail, "acct-1") {
			found = true
		}
	}
	if !found {
		t.Fatal("key mismatch must be audited")
	}
}

// Users created separately on each node have different account IDs; TOTP
// state must still meet the same administrator by username.
func TestTOTPMergeMatchesAccountsByUsername(t *testing.T) {
	srv := &server{}
	srv.rt.Store(&runtimeState{cfg: Config{HA: HAConfig{Role: "secondary"}, Users: []UserConfig{{AccountID: "acct-local-alice", Username: "alice"}, {AccountID: "acct-local-bob", Username: "bob"}}}})
	a := &adminServer{srv: srv, totpStore: &memTOTPStateStore{}}
	peer := totpPersistedState{Version: 2,
		Accounts: map[string]string{"acct-peer-alice": "alice", "acct-peer-zed": "zed"},
		Enrolled: map[string]totpEnrollRecord{"acct-peer-alice": {Enabled: true, Secret: "JBSWY3DPEHPK3PXP", UpdatedAt: 5}},
		LastStep: map[string]int64{"acct-peer-alice": 77, "acct-peer-zed": 1},
	}
	if _, err := a.mergeTOTPStateSnapshot(peer); err != nil {
		t.Fatal(err)
	}
	snap := a.exportTOTPStateSnapshot()
	if !snap.Enrolled["acct-local-alice"].Enabled || snap.LastStep["acct-local-alice"] != 77 {
		t.Fatalf("peer alice must land on local alice: %+v", snap)
	}
	if _, ok := snap.Enrolled["acct-peer-alice"]; ok {
		t.Fatal("peer account ID must not be stored when a local user matches")
	}
	if snap.Accounts["acct-local-alice"] != "alice" {
		t.Fatalf("export must name local accounts: %v", snap.Accounts)
	}
	if st := a.totpStore.(*memTOTPStateStore); st.saved == 0 || st.state.Accounts != nil {
		t.Fatalf("state must be saved without account names: saved=%d accounts=%v", st.saved, st.state.Accounts)
	}
	// The file store drops account names even if given them.
	path := filepath.Join(t.TempDir(), "totp.json")
	if err := (&fileTOTPStateStore{path: path}).Save(totpPersistedState{Version: 2, Accounts: map[string]string{"a": "alice"}}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "alice") {
		t.Fatal("file store persisted account names")
	}
}

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"waf-proxy/internal/totp"
)

func TestAdminLoginOptionalTOTP(t *testing.T) {
	pwHash, err := hashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("0123456789abcdef"))

	srv := &server{}
	srv.rt.Store(&runtimeState{cfg: Config{
		Users: []UserConfig{
			{AccountID: "acct_0123456789abcdef0123456789abcdef", Username: "no_mfa", PasswordHash: pwHash, Role: roleAdmin},
			{AccountID: "acct_fedcba9876543210fedcba9876543210", Username: "with_mfa", PasswordHash: pwHash, Role: roleAdmin, TOTPEnabled: true, TOTPSecret: secret},
		},
	}})

	a := &adminServer{
		srv:          srv,
		sessions:     newSessionStore(),
		loginLimiter: newLoginAttemptLimiter(),
		audit:        &auditLog{},
		log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	postLogin := func(payload map[string]string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		r := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(b))
		r.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		a.handleLogin(w, r)
		return w
	}

	// 1. User without TOTP logs in with password alone.
	if w := postLogin(map[string]string{"username": "no_mfa", "password": "correct-horse-battery-staple"}); w.Code != http.StatusOK {
		t.Fatalf("no_mfa login failed: code=%d body=%s", w.Code, w.Body.String())
	}

	// 2. User with TOTP fails without code or with wrong code.
	if w := postLogin(map[string]string{"username": "with_mfa", "password": "correct-horse-battery-staple"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("with_mfa missing totp should fail 401, got %d", w.Code)
	}
	if w := postLogin(map[string]string{"username": "with_mfa", "password": "correct-horse-battery-staple", "totp_code": "000000"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("with_mfa wrong totp should fail 401, got %d", w.Code)
	}

	// 3. Valid TOTP code succeeds.
	code, _, err := totp.Generate(secret, time.Now(), totp.Config{Digits: 6, Period: 30, Skew: 1})
	if err != nil {
		t.Fatal(err)
	}
	if w := postLogin(map[string]string{"username": "with_mfa", "password": "correct-horse-battery-staple", "totp_code": code}); w.Code != http.StatusOK {
		t.Fatalf("with_mfa valid totp failed: code=%d body=%s", w.Code, w.Body.String())
	}

	// 4. Replaying the exact same TOTP code is refused.
	if w := postLogin(map[string]string{"username": "with_mfa", "password": "correct-horse-battery-staple", "totp_code": code}); w.Code != http.StatusUnauthorized {
		t.Fatalf("with_mfa replayed totp should fail 401, got %d", w.Code)
	}
}

func TestAdminLoginTOTPRecoveryCodes(t *testing.T) {
	pwHash, err := hashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("0123456789abcdef"))
	plain, hashes, err := generateTOTPRecoveryCodes(4)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != 4 || len(hashes) != 4 {
		t.Fatalf("unexpected recovery counts: %d %d", len(plain), len(hashes))
	}

	srv := &server{}
	srv.rt.Store(&runtimeState{cfg: Config{
		Users: []UserConfig{
			{AccountID: "acct_0123456789abcdef0123456789abcdef", Username: "no_mfa", PasswordHash: pwHash, Role: roleAdmin},
			{AccountID: "acct_fedcba9876543210fedcba9876543210", Username: "with_mfa", PasswordHash: pwHash, Role: roleAdmin, TOTPEnabled: true, TOTPSecret: secret, TOTPRecoveryHashes: hashes},
		},
	}})
	al := newAuditLog()
	a := &adminServer{
		srv:          srv,
		sessions:     newSessionStore(),
		loginLimiter: newLoginAttemptLimiter(),
		audit:        al,
		log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	postLogin := func(payload map[string]string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		r := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(b))
		r.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		a.handleLogin(w, r)
		return w
	}

	// Wrong recovery code fails.
	if w := postLogin(map[string]string{"username": "with_mfa", "password": "correct-horse-battery-staple", "recovery_code": "0000-0000-00"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong recovery code should fail 401, got %d", w.Code)
	}
	// Valid recovery code succeeds once.
	if w := postLogin(map[string]string{"username": "with_mfa", "password": "correct-horse-battery-staple", "recovery_code": plain[0]}); w.Code != http.StatusOK {
		t.Fatalf("valid recovery code failed: code=%d body=%s", w.Code, w.Body.String())
	}
	if got := len(a.totpRecoveryState["acct_fedcba9876543210fedcba9876543210"]); got != 3 {
		t.Fatalf("expected 3 remaining recovery hashes, got %d", got)
	}
	// Replaying the consumed recovery code fails.
	if w := postLogin(map[string]string{"username": "with_mfa", "password": "correct-horse-battery-staple", "recovery_code": plain[0]}); w.Code != http.StatusUnauthorized {
		t.Fatalf("replayed recovery code should fail 401, got %d", w.Code)
	}

	// Admin reset refuses user without TOTP.
	resetReq := func(user string) *httptest.ResponseRecorder {
		// Fresh proof: password plus an unused recovery code (plain[1]).
		b, _ := json.Marshal(map[string]string{"username": user, "password": "correct-horse-battery-staple", "recovery_code": plain[1]})
		r := httptest.NewRequest(http.MethodPost, "/api/users/totp/reset-recovery", bytes.NewReader(b))
		aid := "acct_fedcba9876543210fedcba9876543210"
		if user == "no_mfa" {
			aid = "acct_0123456789abcdef0123456789abcdef"
		}
		r = r.WithContext(context.WithValue(r.Context(), identityKey, identity{user: user, accountID: aid, role: roleAdmin, method: "password"}))
		w := httptest.NewRecorder()
		a.handleUserTOTPRecoveryReset(w, r)
		return w
	}
	if w := resetReq("no_mfa"); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-TOTP user, got %d", w.Code)
	}
	w := resetReq("with_mfa")
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on recovery reset, got %d body=%s", w.Code, w.Body.String())
	}
	var resetOut struct {
		RecoveryCodes []string `json:"recovery_codes"`
		Remaining     int      `json:"remaining"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resetOut); err != nil || len(resetOut.RecoveryCodes) != 8 || resetOut.Remaining != 8 {
		t.Fatalf("unexpected reset output: %+v err=%v", resetOut, err)
	}
	// handleGetConfig blanks TOTPSecret and TOTPRecoveryHashes.
	gw := httptest.NewRecorder()
	a.handleGetConfig(gw, httptest.NewRequest(http.MethodGet, "/api/config", nil))
	if gw.Code != http.StatusOK || len(gw.Body.Bytes()) == 0 {
		t.Fatalf("handleGetConfig failed: %d", gw.Code)
	}
	if bytes.Contains(gw.Body.Bytes(), []byte(secret)) || bytes.Contains(gw.Body.Bytes(), []byte("totp_recovery_hashes")) {
		t.Fatalf("handleGetConfig leaked TOTP secret or recovery hashes: %s", gw.Body.String())
	}
}

func TestTOTPSecretAtRestEncryption(t *testing.T) {
	const keyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("0123456789abcdef"))

	// Plaintext without prefix passes through even when env var is unset.
	t.Setenv(totpEncryptionKeyEnv, "")
	if got, err := decryptTOTPSecret(secret); err != nil || got != secret {
		t.Fatalf("plaintext passthrough failed: got=%q err=%v", got, err)
	}
	if _, err := encryptTOTPSecret(secret); err == nil {
		t.Fatal("encrypt without key should fail")
	}

	t.Setenv(totpEncryptionKeyEnv, keyHex)
	enc, err := encryptTOTPSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decryptTOTPSecret(enc); err != nil || got != secret {
		t.Fatalf("decrypt round-trip failed: got=%q err=%v", got, err)
	}

	// Fail closed if key is removed or changed.
	t.Setenv(totpEncryptionKeyEnv, "")
	if _, err := decryptTOTPSecret(enc); err == nil {
		t.Fatal("decrypt encrypted secret without key should fail")
	}

	// Login with encrypted TOTPSecret succeeds when key matches.
	t.Setenv(totpEncryptionKeyEnv, keyHex)
	pwHash, err := hashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	srv := &server{}
	srv.rt.Store(&runtimeState{cfg: Config{
		Users: []UserConfig{{AccountID: "acct_0123456789abcdef0123456789abcdef", Username: "enc_user", PasswordHash: pwHash, Role: roleAdmin, TOTPEnabled: true, TOTPSecret: enc}},
	}})
	a := &adminServer{srv: srv, sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	code, _, err := totp.Generate(secret, time.Now(), totp.Config{Digits: 6, Period: 30, Skew: 1})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{"username": "enc_user", "password": "correct-horse-battery-staple", "totp_code": code})
	r := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(b))
	r.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	a.handleLogin(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("login with encrypted TOTP secret failed: code=%d body=%s", w.Code, w.Body.String())
	}
}

func TestTOTPRecoveryStatePersistenceAcrossRestart(t *testing.T) {
	pwHash, err := hashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("0123456789abcdef"))
	plain, hashes, err := generateTOTPRecoveryCodes(3)
	if err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(t.TempDir(), "totp-recovery-state.json")

	makeAdmin := func() *adminServer {
		srv := &server{}
		srv.rt.Store(&runtimeState{cfg: Config{
			Users: []UserConfig{{AccountID: "acct_fedcba9876543210fedcba9876543210", Username: "mfa_u", PasswordHash: pwHash, Role: roleAdmin, TOTPEnabled: true, TOTPSecret: secret, TOTPRecoveryHashes: hashes}},
		}})
		a := &adminServer{srv: srv, sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), totpRecoveryFile: stateFile}
		if err := a.loadTOTPRecoveryState(); err != nil {
			t.Fatal(err)
		}
		return a
	}

	a1 := makeAdmin()
	b, _ := json.Marshal(map[string]string{"username": "mfa_u", "password": "correct-horse-battery-staple", "recovery_code": plain[0]})
	r := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(b))
	r.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	a1.handleLogin(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("first recovery login failed: %d", w.Code)
	}
	fi, err := os.Stat(stateFile)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 recovery state file, err=%v mode=%v", err, fi)
	}

	// Simulated restart loads persisted state and refuses replay of plain[0].
	a2 := makeAdmin()
	r = httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(b))
	r.RemoteAddr = "127.0.0.1:12345"
	w = httptest.NewRecorder()
	a2.handleLogin(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("replayed recovery code after restart should fail 401, got %d", w.Code)
	}
}

func TestTOTPEnrollDisableAndReplayPersistence(t *testing.T) {
	const keyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	t.Setenv(totpEncryptionKeyEnv, keyHex)
	pwHash, err := hashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(t.TempDir(), "totp-recovery-state.json")
	makeAdmin := func() *adminServer {
		srv := &server{}
		srv.rt.Store(&runtimeState{cfg: Config{
			Users: []UserConfig{
				{AccountID: "acct_11111111111111111111111111111111", Username: "alice", PasswordHash: pwHash, Role: roleAdmin},
				{AccountID: "acct_22222222222222222222222222222222", Username: "bob", PasswordHash: pwHash, Role: roleAdmin},
			},
		}})
		a := &adminServer{srv: srv, sessions: newSessionStore(), loginLimiter: newLoginAttemptLimiter(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), totpRecoveryFile: stateFile}
		if err := a.loadTOTPRecoveryState(); err != nil {
			t.Fatal(err)
		}
		return a
	}
	a1 := makeAdmin()

	// Self-service enroll for alice: step 1 returns a pending secret only.
	aliceID := identity{user: "alice", accountID: "acct_11111111111111111111111111111111", role: roleAdmin, method: "password"}
	er := httptest.NewRequest(http.MethodPost, "/api/users/totp/enroll", bytes.NewReader([]byte(`{"username":"alice","password":"correct-horse-battery-staple"}`)))
	er = er.WithContext(context.WithValue(er.Context(), identityKey, aliceID))
	ew := httptest.NewRecorder()
	a1.handleUserTOTPEnroll(ew, er)
	if ew.Code != http.StatusOK {
		t.Fatalf("enroll failed: code=%d body=%s", ew.Code, ew.Body.String())
	}
	var enrolled struct {
		Secret        string   `json:"secret"`
		State         string   `json:"state"`
		Encrypted     bool     `json:"encrypted"`
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(ew.Body.Bytes(), &enrolled); err != nil || enrolled.State != "pending_confirmation" || len(enrolled.RecoveryCodes) != 0 {
		t.Fatalf("unexpected enroll response: %+v err=%v", enrolled, err)
	}
	// Step 2: confirm with a code from the new secret (an earlier step, so a
	// later login code is not a replay of it).
	confirmCode, _, err := totp.Generate(enrolled.Secret, time.Now().Add(-30*time.Second), totp.Config{Digits: 6, Period: 30, Skew: 1})
	if err != nil {
		t.Fatal(err)
	}
	cr := httptest.NewRequest(http.MethodPost, "/api/users/totp/confirm", bytes.NewReader([]byte(`{"username":"alice","code":"`+confirmCode+`"}`)))
	cr = cr.WithContext(context.WithValue(cr.Context(), identityKey, aliceID))
	cw := httptest.NewRecorder()
	a1.handleUserTOTPConfirm(cw, cr)
	if cw.Code != http.StatusOK {
		t.Fatalf("confirm failed: code=%d body=%s", cw.Code, cw.Body.String())
	}
	if err := json.Unmarshal(cw.Body.Bytes(), &enrolled); err != nil || !enrolled.Encrypted || len(enrolled.RecoveryCodes) != 8 {
		t.Fatalf("unexpected confirm response: %+v err=%v", enrolled, err)
	}

	// Bob (routine admin, not break_glass) MUST NOT reset alice's recovery codes.
	rb := httptest.NewRequest(http.MethodPost, "/api/users/totp/reset-recovery", bytes.NewReader([]byte(`{"username":"alice"}`)))
	rb = rb.WithContext(context.WithValue(rb.Context(), identityKey, identity{user: "bob", accountID: "acct_22222222222222222222222222222222", role: roleAdmin, method: "password"}))
	wb := httptest.NewRecorder()
	a1.handleUserTOTPRecoveryReset(wb, rb)
	if wb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when bob resets alice recovery codes, got %d", wb.Code)
	}

	// Alice logs in with generated TOTP code; after simulated restart, replaying same code MUST fail.
	code, _, err := totp.Generate(enrolled.Secret, time.Now(), totp.Config{Digits: 6, Period: 30, Skew: 1})
	if err != nil {
		t.Fatal(err)
	}
	lb, _ := json.Marshal(map[string]string{"username": "alice", "password": "correct-horse-battery-staple", "totp_code": code})
	lr1 := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(lb))
	lr1.RemoteAddr = "127.0.0.1:1234"
	lw1 := httptest.NewRecorder()
	a1.handleLogin(lw1, lr1)
	if lw1.Code != http.StatusOK {
		t.Fatalf("alice enrolled TOTP login failed: %d %s", lw1.Code, lw1.Body.String())
	}

	a2 := makeAdmin()
	lr2 := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(lb))
	lr2.RemoteAddr = "127.0.0.1:1234"
	lw2 := httptest.NewRecorder()
	a2.handleLogin(lw2, lr2)
	if lw2.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code after restart must fail 401, got %d", lw2.Code)
	}

	// Disable TOTP for alice.
	dr := httptest.NewRequest(http.MethodPost, "/api/users/totp/disable", bytes.NewReader([]byte(`{"username":"alice","password":"correct-horse-battery-staple","recovery_code":"`+enrolled.RecoveryCodes[0]+`"}`)))
	dr = dr.WithContext(context.WithValue(dr.Context(), identityKey, identity{user: "alice", accountID: "acct_11111111111111111111111111111111", role: roleAdmin, method: "password"}))
	dw := httptest.NewRecorder()
	a2.handleUserTOTPDisable(dw, dr)
	if dw.Code != http.StatusOK {
		t.Fatalf("disable TOTP failed: %d", dw.Code)
	}
}

type memTOTPStateStore struct {
	state totpPersistedState
	saved int
}

func (m *memTOTPStateStore) Load() (totpPersistedState, bool, error) {
	if m.state.Version == 0 {
		return totpPersistedState{}, false, nil
	}
	return m.state, true, nil
}

func (m *memTOTPStateStore) Save(st totpPersistedState) error {
	m.state = st
	m.saved++
	return nil
}

func TestTOTPStateStoreAndHAMerge(t *testing.T) {
	storeA := &memTOTPStateStore{}
	a := &adminServer{
		srv:       &server{},
		totpStore: storeA,
		totpRecoveryState: map[string][]string{
			"acct-1": {"h1", "h2", "h3"},
		},
		lastTOTPStep: map[string]int64{
			"acct-1": 100,
		},
		totpEnrolledState: map[string]totpEnrollRecord{
			"acct-1": {Enabled: true, Secret: "sec-1"},
		},
	}

	// Peer node spent recovery code "h2", advanced replay step to 105, and enrolled acct-2.
	peer := totpPersistedState{
		Version: 2,
		RecoveryHashes: map[string][]string{
			"acct-1": {"h1", "h3"},
			"acct-2": {"x1"},
		},
		LastStep: map[string]int64{
			"acct-1": 105,
			"acct-2": 200,
		},
		Enrolled: map[string]totpEnrollRecord{
			"acct-1": {Enabled: false, Secret: "should-not-overwrite"},
			"acct-2": {Enabled: true, Secret: "sec-2"},
		},
	}

	changed, err := a.mergeTOTPStateSnapshot(peer)
	if err != nil {
		t.Fatalf("mergeTOTPStateSnapshot: %v", err)
	}
	if !changed || storeA.saved != 1 {
		t.Fatalf("expected changed=true and 1 save, got changed=%t saved=%d", changed, storeA.saved)
	}

	snap := a.exportTOTPStateSnapshot()
	if snap.LastStep["acct-1"] != 105 || snap.LastStep["acct-2"] != 200 {
		t.Fatalf("unexpected LastStep after merge: %+v", snap.LastStep)
	}
	if len(snap.RecoveryHashes["acct-1"]) != 2 || snap.RecoveryHashes["acct-1"][0] != "h1" || snap.RecoveryHashes["acct-1"][1] != "h3" {
		t.Fatalf("expected intersection [h1 h3] for acct-1, got %v", snap.RecoveryHashes["acct-1"])
	}
	if len(snap.RecoveryHashes["acct-2"]) != 1 || snap.RecoveryHashes["acct-2"][0] != "x1" {
		t.Fatalf("expected adopted acct-2 recovery hash, got %v", snap.RecoveryHashes["acct-2"])
	}
	if !snap.Enrolled["acct-1"].Enabled || snap.Enrolled["acct-1"].Secret != "sec-1" {
		t.Fatalf("existing Enrolled record must not be overwritten, got %+v", snap.Enrolled["acct-1"])
	}
	if !snap.Enrolled["acct-2"].Enabled || snap.Enrolled["acct-2"].Secret != "sec-2" {
		t.Fatalf("missing Enrolled record must be adopted, got %+v", snap.Enrolled["acct-2"])
	}

	// Merging the same peer snapshot again must be a no-op.
	changed, err = a.mergeTOTPStateSnapshot(peer)
	if err != nil || changed || storeA.saved != 1 {
		t.Fatalf("expected idempotent second merge, got changed=%t saved=%d err=%v", changed, storeA.saved, err)
	}
}

func TestHAPeerTOTPStateSyncConvergence(t *testing.T) {
	token := "ha-peer-token-0123456789abcdef0123456789abcdef"
	priStore := &memTOTPStateStore{}
	priSrv := &server{}
	pri := &adminServer{
		srv:               priSrv,
		totpStore:         priStore,
		totpRecoveryState: map[string][]string{"acct-1": {"h1", "h2", "h3"}},
		lastTOTPStep:      map[string]int64{"acct-1": 100},
		totpEnrolledState: map[string]totpEnrollRecord{"acct-1": {Enabled: true, Secret: "sec-1"}},
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ha/peer-totp-state" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		pri.handleHAPeerTOTPState(w, r)
	}))
	defer ts.Close()

	certSum := sha256.Sum256(ts.Certificate().Raw)
	certHex := hex.EncodeToString(certSum[:])
	priCfg := HAConfig{
		Enabled:          true,
		SyncConfig:       true,
		PeerTransactions: true,
		Role:             "primary",
		NodeID:           "00000000000000000000000000000001",
		PeerNodeID:       "00000000000000000000000000000002",
		PeerURL:          ts.URL,
		PeerCertSHA256:   certHex,
		PeerToken:        token,
	}
	priSrv.rt.Store(&runtimeState{cfg: Config{HA: priCfg}})

	secStore := &memTOTPStateStore{}
	secSrv := &server{}
	sec := &adminServer{
		srv:               secSrv,
		totpStore:         secStore,
		totpRecoveryState: map[string][]string{"acct-1": {"h1", "h3"}},
		lastTOTPStep:      map[string]int64{"acct-1": 110},
		totpEnrolledState: map[string]totpEnrollRecord{},
	}
	secCfg := priCfg
	secCfg.Role = "secondary"
	secCfg.NodeID = "00000000000000000000000000000002"
	secCfg.PeerNodeID = "00000000000000000000000000000001"

	changed, err := sec.haSyncTOTPState(context.Background(), ts.Client(), secCfg)
	if err != nil {
		t.Fatalf("haSyncTOTPState: %v", err)
	}
	if !changed {
		t.Fatal("expected standby to report changed=true on first sync")
	}

	priSnap := pri.exportTOTPStateSnapshot()
	secSnap := sec.exportTOTPStateSnapshot()
	if priSnap.LastStep["acct-1"] != 110 || secSnap.LastStep["acct-1"] != 110 {
		t.Fatalf("LastStep did not converge to 110: pri=%+v sec=%+v", priSnap.LastStep, secSnap.LastStep)
	}
	if len(priSnap.RecoveryHashes["acct-1"]) != 2 || len(secSnap.RecoveryHashes["acct-1"]) != 2 {
		t.Fatalf("RecoveryHashes did not converge to intersection: pri=%v sec=%v", priSnap.RecoveryHashes, secSnap.RecoveryHashes)
	}
	if !secSnap.Enrolled["acct-1"].Enabled || secSnap.Enrolled["acct-1"].Secret != "sec-1" {
		t.Fatalf("standby did not adopt primary enrollment: %+v", secSnap.Enrolled)
	}

	// Second sync must be idempotent (no further writes on either side).
	changed, err = sec.haSyncTOTPState(context.Background(), ts.Client(), secCfg)
	if err != nil || changed {
		t.Fatalf("expected idempotent second sync, got changed=%t err=%v", changed, err)
	}
	if priStore.saved != 1 || secStore.saved != 1 {
		t.Fatalf("expected exactly 1 save per node, got pri=%d sec=%d", priStore.saved, secStore.saved)
	}
}

func TestTOTPStateMergeRotationAndDisable(t *testing.T) {
	store := &memTOTPStateStore{}
	a := &adminServer{
		srv:               &server{},
		totpStore:         store,
		totpRecoveryState: map[string][]string{"acct-1": {"old1", "old2"}},
		totpRecoveryGen:   map[string]int64{"acct-1": 10},
		totpEnrolledState: map[string]totpEnrollRecord{
			"acct-1": {Enabled: true, Secret: "old-sec", UpdatedAt: 10},
		},
	}

	// Peer rotated secret and reset recovery codes to brand-new set (newer gen 20).
	// Previously this intersected {old1,old2} ∩ {new1,new2} -> [] and ignored the new secret!
	rotated := totpPersistedState{
		Version:        2,
		RecoveryHashes: map[string][]string{"acct-1": {"new1", "new2"}},
		RecoveryGen:    map[string]int64{"acct-1": 20},
		Enrolled:       map[string]totpEnrollRecord{"acct-1": {Enabled: true, Secret: "new-sec", UpdatedAt: 20}},
	}
	changed, err := a.mergeTOTPStateSnapshot(rotated)
	if err != nil || !changed {
		t.Fatalf("expected rotation merge to succeed and change, got changed=%t err=%v", changed, err)
	}
	snap := a.exportTOTPStateSnapshot()
	if snap.Enrolled["acct-1"].Secret != "new-sec" || snap.Enrolled["acct-1"].UpdatedAt != 20 {
		t.Fatalf("expected rotated secret to propagate, got %+v", snap.Enrolled["acct-1"])
	}
	if len(snap.RecoveryHashes["acct-1"]) != 2 || snap.RecoveryHashes["acct-1"][0] != "new1" || snap.RecoveryHashes["acct-1"][1] != "new2" {
		t.Fatalf("expected new recovery codes to replace old set (not empty intersection), got %v", snap.RecoveryHashes["acct-1"])
	}

	// Peer disables TOTP (newer gen 30, RecoveryHashes entry deleted).
	disabled := totpPersistedState{
		Version:     2,
		RecoveryGen: map[string]int64{"acct-1": 30},
		Enrolled:    map[string]totpEnrollRecord{"acct-1": {Enabled: false, UpdatedAt: 30}},
	}
	changed, err = a.mergeTOTPStateSnapshot(disabled)
	if err != nil || !changed {
		t.Fatalf("expected disable merge to succeed and change, got changed=%t err=%v", changed, err)
	}
	snap = a.exportTOTPStateSnapshot()
	if snap.Enrolled["acct-1"].Enabled {
		t.Fatalf("expected TOTP disable to propagate, got %+v", snap.Enrolled["acct-1"])
	}
	if _, exists := snap.RecoveryHashes["acct-1"]; exists {
		t.Fatalf("expected recovery hashes to be cleared on disable propagation, got %v", snap.RecoveryHashes["acct-1"])
	}
}

package main

// Multi-user auth + role-based access + audit trail.
//
// Modeled on the mini-SIEM's RBAC idea, with one deliberate upgrade: passwords
// are stored as PBKDF2-HMAC-SHA256 (iterated, salted) rather than a single
// salted SHA-256 — the correct version of that idea, brute-force resistant,
// and stdlib-only.
//
// The startup admin token remains a break-glass credential (always full admin)
// so you can never lock yourself out. Named users are layered on top for
// day-to-day access and audit attribution. Sessions are in-memory (re-login
// after a restart); a persistence seam exists for later.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ── roles ───────────────────────────────────────────────────────────────

// Role hierarchy: admin > operator > viewer. A higher role satisfies any lower
// requirement. reviewer sits beside operator: it may apply suggestions/page
// policies but not edit global config or manage users.
const (
	roleAdmin    = "admin"
	roleOperator = "operator"
	roleReviewer = "reviewer"
	roleViewer   = "viewer"
)

func roleRank(r string) int {
	switch r {
	case roleAdmin:
		return 4
	case roleOperator:
		return 3
	case roleReviewer:
		return 2
	case roleViewer:
		return 1
	}
	return 0
}

func validRole(r string) bool { return roleRank(r) > 0 }

// capabilities each identity is allowed. Kept explicit so the UI and server
// agree. "review" = apply page policies / profiles / learned suggestions.
func canManageUsers(role string) bool { return role == roleAdmin }
func canEditConfig(role string) bool  { return roleRank(role) >= roleRank(roleOperator) }
func canReview(role string) bool {
	return role == roleReviewer || roleRank(role) >= roleRank(roleOperator)
}

// ── user model ──────────────────────────────────────────────────────────

type UserConfig struct {
	AccountID          string   `json:"account_id,omitempty"` // stable non-reused local account identity
	Username           string   `json:"username"`
	PasswordHash       string   `json:"password_hash"` // pbkdf2$sha256$iter$salt$hash ; masked on read
	Role               string   `json:"role"`
	Disabled           bool     `json:"disabled,omitempty"`
	TOTPEnabled        bool     `json:"totp_enabled,omitempty"`         // optional (opt-in) local RFC 6238 MFA
	TOTPSecret         string   `json:"totp_secret,omitempty"`          // base32 secret; blanked on read
	TOTPRecoveryHashes []string `json:"totp_recovery_hashes,omitempty"` // SHA-256 hex hashes of one-time recovery codes; blanked on read
}

// A local account ID is a fixed, lowercase 128-bit random identity. Legacy
// empty IDs are readable but cannot authorize durable governance.
func validLocalAccountID(id string) bool {
	if !strings.HasPrefix(id, "acct_") || len(id) != 37 {
		return false
	}
	return validDeliveryEventID(strings.TrimPrefix(id, "acct_"))
}

func localReviewActor(id string) string { return "local:" + id }

func validLocalReviewActor(actor string) bool {
	return strings.HasPrefix(actor, "local:") && validLocalAccountID(strings.TrimPrefix(actor, "local:"))
}

// The prefix is the record compatibility discriminator. Old OIDC actor
// strings retain their exact representation; old OIDC-only readers refuse
// new local records rather than treating them as legacy OIDC.
func validPolicyReviewActor(actor string) bool {
	return scopeOIDCUser(actor) || validLocalReviewActor(actor)
}

func samePolicyReviewMethod(a, b string) bool {
	return (scopeOIDCUser(a) && scopeOIDCUser(b)) ||
		(validLocalReviewActor(a) && validLocalReviewActor(b))
}

func (c Config) validateUsers() error {
	seen := map[string]bool{}
	seenIDs := map[string]bool{}
	for i, u := range c.Users {
		if strings.TrimSpace(u.Username) == "" {
			return fmt.Errorf("user %d: username required", i+1)
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u.Username)), oidcUserPrefix) {
			return fmt.Errorf("reserved OIDC username namespace")
		}
		if seen[strings.ToLower(u.Username)] {
			return fmt.Errorf("duplicate user %q", u.Username)
		}
		seen[strings.ToLower(u.Username)] = true
		if u.AccountID != "" {
			if !validLocalAccountID(u.AccountID) || seenIDs[u.AccountID] {
				return fmt.Errorf("invalid or duplicate account_id for user %q", u.Username)
			}
			seenIDs[u.AccountID] = true
		}
		if !validRole(u.Role) {
			return fmt.Errorf("user %q: role must be admin, operator, reviewer, or viewer", u.Username)
		}
		if u.PasswordHash == "" {
			return fmt.Errorf("user %q: password not set", u.Username)
		}
	}
	return nil
}

// ── password hashing (PBKDF2-HMAC-SHA256, stdlib only) ───────────────────

const (
	pbkdf2Iter    = 210000
	pbkdf2MaxIter = 1000000
)

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := func(block int) []byte {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(block))
		mac.Write(b[:])
		u := mac.Sum(nil)
		out := make([]byte, len(u))
		copy(out, u)
		for i := 1; i < iter; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range out {
				out[j] ^= u[j]
			}
		}
		return out
	}
	var dk []byte
	blocks := (keyLen + sha256.Size - 1) / sha256.Size
	for i := 1; i <= blocks; i++ {
		dk = append(dk, prf(i)...)
	}
	return dk[:keyLen]
}

func hashPassword(pw string) (string, error) {
	if len(pw) < 8 {
		return "", fmt.Errorf("password must be at least 8 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2SHA256([]byte(pw), salt, pbkdf2Iter, 32)
	return fmt.Sprintf("pbkdf2$sha256$%d$%s$%s", pbkdf2Iter,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk)), nil
}

func verifyPassword(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "pbkdf2" || parts[1] != "sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[2])
	if err != nil || iter < 1 || iter > pbkdf2MaxIter {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[3])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[4])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(salt) > 64 || len(want) < 16 || len(want) > 64 {
		return false
	}
	got := pbkdf2SHA256([]byte(pw), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ── sessions (in-memory) ────────────────────────────────────────────────

const oidcSessionTTL = 15 * time.Minute
const oidcUserPrefix = "oidc:"

type session struct {
	user      string
	accountID string
	role      string
	expires   time.Time
	method    string
}

type sessionStore struct {
	mu   sync.Mutex
	byID map[string]session
	ttl  time.Duration
}

func newSessionStore() *sessionStore {
	return &sessionStore{byID: map[string]session{}, ttl: 12 * time.Hour}
}

func (s *sessionStore) createWithError(user, role string) (string, error) {
	return s.createLocalWithError(user, "", role)
}

func newLocalAccountID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate account id: %w", err)
	}
	return fmt.Sprintf("acct_%x", b), nil
}

func (s *sessionStore) bindAccountID(id, accountID string) {
	if accountID == "" {
		return
	}
	s.mu.Lock()
	if sess, ok := s.byID[id]; ok {
		sess.accountID = accountID
		s.byID[id] = sess
	}
	s.mu.Unlock()
}

func (s *sessionStore) createLocalWithError(user, accountID, role string) (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate session token: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	s.byID[id] = session{user: user, accountID: accountID, role: role, expires: time.Now().Add(s.ttl), method: "password"}
	s.mu.Unlock()
	return id, nil
}

// OIDC sessions share the existing bearer store and role authority, but have
// their own bounded lifetime and admission cap. Never store IdP tokens.
func (s *sessionStore) createOIDC(user, role string, expiry time.Time) (string, error) {
	now := time.Now()
	if !expiry.After(now) || expiry.After(now.Add(oidcSessionTTL)) || !validRole(role) || !strings.HasPrefix(user, oidcUserPrefix) {
		return "", errors.New("invalid OIDC session")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range s.byID {
		if !now.Before(v.expires) {
			delete(s.byID, k)
		} else if v.method == "oidc_mfa" {
			n++
		}
	}
	if n >= 256 {
		return "", errors.New("OIDC session capacity exhausted")
	}
	s.byID[id] = session{user: user, accountID: user, role: role, expires: expiry, method: "oidc_mfa"}
	return id, nil
}
func (s *sessionStore) revokeOIDC(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.byID {
		if v.method == "oidc_mfa" && v.user == user {
			delete(s.byID, k)
		}
	}
}

// create is retained for test helpers. Production login uses createWithError
// so a CSPRNG failure can never create an empty/predictable authenticated session.
func (s *sessionStore) create(user, role string) string {
	id, _ := s.createWithError(user, role)
	return id
}

func (s *sessionStore) lookup(id string) (session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[id]
	if !ok {
		return session{}, false
	}
	if !time.Now().Before(sess.expires) {
		delete(s.byID, id)
		return session{}, false
	}
	return sess, true
}

func (s *sessionStore) destroy(id string) {
	s.mu.Lock()
	delete(s.byID, id)
	s.mu.Unlock()
}

// revoke drops all sessions for a user (on disable/delete/role change).
func (s *sessionStore) revoke(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.byID {
		if strings.EqualFold(sess.user, user) {
			delete(s.byID, id)
		}
	}
}

// revokeOther drops all sessions for a user except the active token (on password change).
func (s *sessionStore) revokeAccountID(accountID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.byID {
		if sess.method == "password" && sess.accountID == accountID {
			delete(s.byID, id)
		}
	}
}

func (s *sessionStore) revokeOther(user, keepID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.byID {
		if id != keepID && strings.EqualFold(sess.user, user) {
			delete(s.byID, id)
		}
	}
}

// ── bounded local audit trail ───────────────────────────────────────────────

type auditEntry struct {
	EventID   string `json:"event_id,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	Time      string `json:"time"`
	User      string `json:"user"`
	Action    string `json:"action"`
	Detail    string `json:"detail"`
	Durable   bool   `json:"durable"`
	Truncated bool   `json:"truncated,omitempty"`
	Node      string `json:"node,omitempty"` // HA node that wrote the record
}

type auditLog struct {
	mu                   sync.Mutex
	recs                 []auditEntry
	cap                  int
	sink                 func(eventID, user, action, detail string)
	node                 func() string // HA node ID for records; set once at startup
	persistMu            sync.Mutex
	persistPath          string
	persistLock          *os.File
	persistLog           *slog.Logger
	persistenceRequested bool
	persistFailed        uint64
	persisted            uint64
	malformed            uint64
	legacy               uint64
	lastPersistError     string
	auditCatalog         auditCatalog
	auditSealed          map[string]os.FileInfo
	auditCapacityFull    bool
	auditRecoveredOnOpen bool
	writeReservation     *auditWriteReservation
}

func newAuditLog() *auditLog { return &auditLog{cap: 500} }

func (a *auditLog) isDurable() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.persistPath != "" && a.persistLock != nil && !a.auditCapacityFull
}

const adminAuditRotateBytes int64 = 4 << 20
const adminAuditRecordBytes = 64 << 10

// Older releases rotated only before append. Allow a bounded legacy overrun
// when reading, but rotate before each new append, including separator bytes.
const adminAuditLegacyReadBytes = adminAuditRotateBytes + (1 << 20)

func checkedAuditFile(path string) (os.FileInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !deliverySingleLink(st) || st.Size() > adminAuditLegacyReadBytes {
		return nil, errors.New("unsafe or oversized audit file")
	}
	return st, nil
}
func (a *auditLog) configurePersistence(path string, log *slog.Logger) error {
	return a.configurePersistenceWithExpansion(path, log, "")
}

func (a *auditLog) configurePersistenceWithExpansion(path string, log *slog.Logger, expansion string) (err error) {
	a.persistMu.Lock()
	defer a.persistMu.Unlock()
	a.persistenceRequested = true
	a.persistLog = log
	defer func() {
		if err != nil {
			a.lastPersistError = deliveryStorageReason(err)
			a.persistFailed++
		}
	}()
	if a.persistLock != nil {
		return errors.New("audit persistence already configured")
	}
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		return errors.New("audit path must be absolute")
	}
	var lock *os.File
	if expansion != "" {
		if !scopeDigest(expansion) || runtimeRestoreGuard(filepath.Join(filepath.Dir(path), "notification-outbox")) != nil {
			return errAuditCustody
		}
		lock, err = lockExistingAuditCatalog(path + ".lock")
	} else {
		if err = os.MkdirAll(filepath.Dir(path), 0750); err != nil {
			return err
		}
		lock, err = lockDeliveryFile(path + ".lock")
	}
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			lock.Close()
		}
	}()
	if expansion != "" {
		if err = checkAuditExpansionRequest(path, lock, expansion); err != nil {
			return err
		}
	}
	recovered := false
	catalog, err := openAuditCatalog(path, lock, &recovered)
	if err != nil {
		return err
	}
	loaded := make([]auditEntry, 0, a.cap)
	sealed := make(map[string]os.FileInfo)
	observed := make(map[string]os.FileInfo)
	for _, file := range catalog.paths(path) {
		seal := catalog.seal(path, file)
		st, _, e := auditSegmentRead(context.Background(), file, seal, false, func(line []byte) error {
			var entry auditEntry
			if json.Unmarshal(line, &entry) != nil || entry.Time == "" || entry.Action == "" || (entry.EventID != "" && !validDeliveryEventID(entry.EventID)) {
				a.malformed++
				return nil
			}
			if entry.EventID == "" {
				a.legacy++
			}
			entry.Durable = true
			loaded = append(loaded, entry)
			if len(loaded) > a.cap {
				loaded = loaded[len(loaded)-a.cap:]
			}
			return nil
		})
		if e != nil {
			return e
		}
		if !auditSegmentSizeOK(path, file, st) {
			return errAuditCustody
		}
		observed[file] = st
		if seal != "" {
			sealed[file] = st
		}
	}
	if e := auditCatalogNames(path, catalog); e != nil {
		return e
	}
	for file, prior := range sealed {
		st, e := checkedAuditFile(file)
		if e != nil || !sameAuditHistoryObservation(prior, st) {
			return errAuditCustody
		}
	}
	active, e := checkedAuditFile(auditSegmentPath(path, len(catalog.Seals)))
	if e != nil || !auditSegmentSizeOK(path, auditSegmentPath(path, len(catalog.Seals)), active) {
		return errAuditCustody
	}
	if expansion != "" && catalog.Version == 1 {
		catalog, err = expandAuditCatalog(path, lock, catalog, expansion, observed)
		if err != nil {
			return err
		}
	}
	a.auditCapacityFull = len(catalog.Seals)+1 == catalog.segmentLimit() && active.Size() >= adminAuditRotateBytes-coreAuditRecoveryReserve
	a.auditCatalog = catalog
	a.auditRecoveredOnOpen = recovered
	a.auditSealed = sealed
	a.mu.Lock()
	a.recs = loaded
	a.mu.Unlock()
	a.persistPath = path
	a.persistLock = lock
	a.lastPersistError = ""
	ok = true
	return nil
}

// Caller owns persistMu. Failed or uncertain append poisons the current writer;
// restart validates existing bytes and observes malformed records without hiding
// them. Admin mutations still proceed, with explicit degraded audit health.
func (a *auditLog) persist(entry auditEntry, reservation *auditWriteReservation) error {
	if a.persistPath == "" || a.lastPersistError != "" {
		return errors.New("audit persistence unavailable")
	}
	b, err := json.Marshal(entry)
	if err != nil || len(b)+2 > adminAuditRecordBytes {
		return errors.New("audit record exceeds budget")
	}
	if err = a.auditCatalogReady(); err != nil {
		return err
	}
	if err = a.checkAuditSealedObservations(); err != nil {
		return err
	}
	path := a.activeAuditPath()
	st, err := checkedAuditFile(path)
	if err != nil {
		return err
	}
	if !auditSegmentSizeOK(a.persistPath, path, st) {
		return errAuditCustody
	}
	if err = a.admitReservedAuditWrite(path, st, int64(len(b)+2), reservation); err != nil {
		return err
	}
	if len(a.auditCatalog.Seals)+1 == a.auditCatalog.segmentLimit() && !coreAuditRecoveryRecord(entry.Action) && st.Size()+int64(len(b)+2) > adminAuditRotateBytes-coreAuditRecoveryReserve {
		return errAuditCapacity
	}
	if st.Size()+int64(len(b)+2) > adminAuditRotateBytes {
		if err = a.rotateAudit(); err != nil {
			return err
		}
		path = a.activeAuditPath()
		st, err = checkedAuditFile(path)
		if err != nil {
			return err
		}
	}
	if !auditSegmentSizeOK(a.persistPath, path, st) || st.Size()+int64(len(b)+2) > adminAuditRotateBytes {
		return errAuditCustody
	}
	f, err := openSecurityHistoryFile(path)
	if err != nil {
		return err
	}
	before, e := f.Stat()
	if e != nil || !sameAuditHistoryObservation(st, before) || !securityHistoryOwned(before) {
		f.Close()
		return errAuditCustody
	}
	if st.Size() > 0 {
		var tail [1]byte
		if _, e = f.ReadAt(tail[:], st.Size()-1); e != nil {
			f.Close()
			return e
		}
		if tail[0] != '\n' {
			b = append([]byte{'\n'}, b...)
		}
	}
	b = append(b, '\n')
	n, err := f.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		_, err = observeExactAppend(f, path, st, b)
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = syncDeliveryDir(filepath.Dir(a.persistPath))
	}
	if err == nil {
		a.auditCapacityFull = len(a.auditCatalog.Seals)+1 == a.auditCatalog.segmentLimit() && st.Size()+int64(len(b)) >= adminAuditRotateBytes-coreAuditRecoveryReserve
	}
	return err
}
func (a *auditLog) add(user, action, detail string) bool {
	return a.addEntry(user, action, detail).Durable
}
func (a *auditLog) addEntry(user, action, detail string) auditEntry {
	id, idErr := newDeliveryEventID()
	return a.addReservedEntry(user, action, detail, id, idErr)
}

// Internal caller may reserve an event identity before persisting its state
// marker. Only a server-generated ID is passed by the transaction writers.
func (a *auditLog) addReservedEntry(user, action, detail, id string, idErr error) auditEntry {
	return a.addCapacityEntry(user, action, detail, id, idErr, nil)
}

func (a *auditLog) addCapacityEntry(user, action, detail, id string, idErr error, reservation *auditWriteReservation) auditEntry {
	if idErr == nil && !validDeliveryEventID(id) {
		idErr = errors.New("invalid internal audit event identity")
	}
	now := time.Now()
	entry := auditEntry{EventID: id, CreatedAt: now.UTC().Format(time.RFC3339Nano), Time: now.Format("2006-01-02 15:04:05"), User: user, Action: action, Detail: detail, Node: callNode(a.node)}
	// Bound the ring, local record and syslog projection. Preserve event identity.
	for _, field := range []*string{&entry.User, &entry.Action, &entry.Detail} {
		if len(*field) > 8192 {
			*field = strings.ToValidUTF8((*field)[:8192], "?")
			entry.Truncated = true
		}
	}
	if b, _ := json.Marshal(entry); len(b)+2 > adminAuditRecordBytes {
		entry.Detail = "[detail omitted: audit record budget]"
		entry.Truncated = true
	}
	a.persistMu.Lock()
	if a.persistenceRequested {
		if idErr != nil {
			a.persistFailed++
			a.lastPersistError = "audit event ID unavailable"
		} else {
			entry.Durable = true
			if err := a.persist(entry, reservation); err != nil {
				entry.Durable = false
				a.persistFailed++
				if errors.Is(err, errAuditCapacity) {
					a.auditCapacityFull = true
				} else if !errors.Is(err, errAuditReservation) {
					a.lastPersistError = deliveryStorageReason(err)
				}
			} else {
				a.persisted++
			}
		}
		if !entry.Durable && a.persistLog != nil {
			a.persistLog.Error("admin audit persistence failed", "event_id", entry.EventID)
		}
	}
	a.mu.Lock()
	a.recs = append(a.recs, entry)
	if len(a.recs) > a.cap {
		a.recs = a.recs[len(a.recs)-a.cap:]
	}
	sink := a.sink
	a.mu.Unlock()
	a.persistMu.Unlock()
	if sink != nil {
		sink(entry.EventID, entry.User, entry.Action, entry.Detail)
	}
	return entry
}
func (a *auditLog) persistenceStats() map[string]any {
	if a == nil {
		return map[string]any{"state": "unavailable"}
	}
	a.persistMu.Lock()
	defer a.persistMu.Unlock()
	state := "memory_only"
	if a.persistenceRequested {
		state = "ready"
		if a.persistPath == "" || a.lastPersistError != "" {
			state = "storage_error"
		} else if a.auditCapacityFull {
			state = "capacity_exhausted"
		} else if a.malformed > 0 {
			state = "recovered_with_invalid_rows"
		}
	}
	return map[string]any{"state": state, "persisted_this_process": a.persisted, "failed_this_process": a.persistFailed, "malformed_recovered": a.malformed, "legacy_without_id": a.legacy, "last_error": a.lastPersistError, "retention": "non_destructive_bounded_segments", "max_segment_bytes": adminAuditRotateBytes, "segment_limit": a.auditCatalog.segmentLimit() + 1, "writing_segment_limit": a.auditCatalog.segmentLimit(), "capacity_expanded": a.auditCatalog.Version == 2, "sealed_segments": len(a.auditSealed), "capacity_exhausted": a.auditCapacityFull, "terminal_recovery_reserved_bytes": coreAuditRecoveryReserve, "capacity_exhausted_semantics": "ordinary_admission_exhausted_terminal_reserve_may_remain", "physical_deletion": "disabled", "rotation_recovered_on_open": a.auditRecoveredOnOpen}
}
func (a *auditLog) list(limit int) []auditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := len(a.recs)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]auditEntry, limit)
	for i := 0; i < limit; i++ {
		out[i] = a.recs[n-1-i]
	}
	return out
}

// ── TOTP one-time recovery codes ────────────────────────────────────────

func normalizeRecoveryCode(code string) string {
	s := strings.ToUpper(strings.TrimSpace(code))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

func hashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte("waf-totp-recovery-v1|" + normalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}

func generateTOTPRecoveryCodes(count int) ([]string, []string, error) {
	if count <= 0 || count > 20 {
		count = 8
	}
	plain := make([]string, 0, count)
	hashes := make([]string, 0, count)
	for i := 0; i < count; i++ {
		var raw [5]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, nil, err
		}
		h := strings.ToUpper(hex.EncodeToString(raw[:])) // 10 hex chars
		formatted := h[:4] + "-" + h[4:8] + "-" + h[8:]
		plain = append(plain, formatted)
		hashes = append(hashes, hashRecoveryCode(formatted))
	}
	return plain, hashes, nil
}

func consumeTOTPRecoveryCode(hashes []string, code string) ([]string, bool) {
	norm := normalizeRecoveryCode(code)
	if norm == "" || len(hashes) == 0 {
		return hashes, false
	}
	want := hashRecoveryCode(norm)
	match := -1
	for i, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(h)), []byte(want)) == 1 && match == -1 {
			match = i
		}
	}
	if match == -1 {
		return hashes, false
	}
	remaining := make([]string, 0, len(hashes)-1)
	remaining = append(remaining, hashes[:match]...)
	remaining = append(remaining, hashes[match+1:]...)
	return remaining, true
}

// ── Optional AES-256-GCM at-rest encryption for TOTPSecret ──────────────

const (
	totpEncryptionKeyEnv = "WAF_TOTP_ENCRYPTION_KEY"
	totpEncryptionPrefix = "enc:v1:"
)

func loadTOTPEncryptionKey() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv(totpEncryptionKeyEnv))
	if raw == "" {
		return nil, errors.New(totpEncryptionKeyEnv + " is not set")
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New(totpEncryptionKeyEnv + " must be a 32-byte key in hex or base64")
}

// encryptTOTPSecret seals a base32 TOTP secret using AES-256-GCM with the key
// from WAF_TOTP_ENCRYPTION_KEY. Returned strings carry the "enc:v1:" prefix.
func encryptTOTPSecret(plain string) (string, error) {
	plain = strings.TrimSpace(plain)
	if plain == "" {
		return "", errors.New("empty TOTP secret")
	}
	key, err := loadTOTPEncryptionKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), []byte(totpEncryptionPrefix))
	return totpEncryptionPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// decryptTOTPSecret opens an "enc:v1:" TOTP secret using WAF_TOTP_ENCRYPTION_KEY.
// Plaintext secrets without the prefix are returned as-is for backward compatibility.
func decryptTOTPSecret(stored string) (string, error) {
	if !strings.HasPrefix(stored, totpEncryptionPrefix) {
		return stored, nil
	}
	key, err := loadTOTPEncryptionKey()
	if err != nil {
		return "", err
	}
	blob, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, totpEncryptionPrefix))
	if err != nil {
		return "", errors.New("invalid encrypted TOTP secret encoding")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(blob) < ns {
		return "", errors.New("truncated encrypted TOTP secret")
	}
	plain, err := gcm.Open(nil, blob[:ns], blob[ns:], []byte(totpEncryptionPrefix))
	if err != nil {
		return "", errors.New("failed to decrypt TOTP secret")
	}
	return string(plain), nil
}

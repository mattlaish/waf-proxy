package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	outboxCapacity  = 256
	outboxItemBytes = 16 << 10
	outboxFileBytes = 5 << 20
	outboxTTL       = 7 * 24 * time.Hour
)

var errOutboxFull = errors.New("persistent outbox full")
var errOutboxCommitUncertain = errors.New("outbox renamed; directory commit uncertain")

func newDeliveryEventID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func validDeliveryEventID(id string) bool {
	b, err := hex.DecodeString(id)
	return err == nil && len(b) == 16 && hex.EncodeToString(b) == id
}
func webhookPolicyDigest(c NotifyConfig) string {
	// Only a fingerprint is persisted, never the URL or proxy configuration.
	// Treat the private spool as sensitive even without explicit credentials.
	// Admission timing is not delivery destination authority. Preserve prior pins.
	c.DurableIngress = false
	b, _ := json.Marshal(c)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type outboxRecord struct {
	EventID           string           `json:"event_id"`
	Created           time.Time        `json:"created"`
	Next              time.Time        `json:"next"`
	Policy            string           `json:"policy_digest"`
	Level             string           `json:"level"`
	Kind              string           `json:"kind"`
	Title             string           `json:"title"`
	Body              string           `json:"body"`
	Time              string           `json:"time"`
	Attempts          uint64           `json:"attempts"`
	SIEM              *siemExportEvent `json:"siem,omitempty"`
	LastAttemptReason string           `json:"last_attempt_reason,omitempty"`
	Node              string           `json:"node,omitempty"`
}
type outboxOutcome struct {
	EventID    string       `json:"event_id"`
	At         time.Time    `json:"at"`
	Status     string       `json:"status"`
	IncidentID string       `json:"incident_id,omitempty"`
	Receipt    *siemReceipt `json:"receiver_assertion,omitempty"`
	// Local intended payload only, not a receiver assertion. V3 terminal evidence.
	IntendedPayloadSHA256 string `json:"intended_payload_sha256,omitempty"`
}
type outboxState struct {
	Version            int             `json:"version"`
	Records            []outboxRecord  `json:"records"`
	Sent               uint64          `json:"transport_accepted"`
	Terminal           uint64          `json:"terminal_refused"`
	Expired            uint64          `json:"expired"`
	Recent             []outboxOutcome `json:"recent_outcomes,omitempty"`
	ReceiverAssertions uint64          `json:"receiver_assertions,omitempty"`
	ReceiverDuplicates uint64          `json:"receiver_reported_duplicates,omitempty"`
}
type outboxEnvelope struct {
	State  json.RawMessage `json:"state"`
	SHA256 string          `json:"sha256"`
}

func encodeOutbox(s outboxState) ([]byte, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	return json.Marshal(outboxEnvelope{State: b, SHA256: hex.EncodeToString(h[:])})
}
func decodeOutbox(b []byte) (outboxState, error) {
	var env outboxEnvelope
	var s outboxState
	if !exactScopeFields(b, "state", "sha256") || strictOutboxJSON(b, &env) != nil {
		return s, errors.New("invalid outbox envelope")
	}
	h := sha256.Sum256(env.State)
	if hex.EncodeToString(h[:]) != env.SHA256 {
		return s, errors.New("outbox checksum mismatch")
	}
	if err := strictOutboxJSON(env.State, &s); err != nil {
		return s, errors.New("invalid outbox state")
	}
	return s, validateOutboxState(s)
}

// Strict duplicate/unknown field refusal on committed images, in addition to
// the existing checksum. No change to v1/v2/v3 on-disk representation.
func strictOutboxJSON(raw []byte, dst any) error {
	if err := validateBoundedAPIJSON(raw, true, 128, 0); err != nil {
		return err
	}
	var tree any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&tree) != nil || !reviewCanonicalKeys(tree) {
		return errors.New("noncanonical outbox fields")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}

// Used only by the offline package admission checker. Read the committed
// state through the inherited descriptor; do not open the runtime outbox,
// remove state.tmp, acquire its live lock, migrate, or replay anything.
func verifyPackageOutbox(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !deliverySingleLink(st) || !securityHistoryOwned(st) || st.Size() <= 0 || st.Size() > outboxFileBytes {
		return errors.New("invalid package outbox image")
	}
	b, err := io.ReadAll(io.LimitReader(f, outboxFileBytes+1))
	if err != nil || int64(len(b)) != st.Size() {
		return errors.New("invalid package outbox bytes")
	}
	state, err := decodeOutbox(b)
	if err != nil {
		return err
	}
	if err = validateCommittedOutboxState(state); err != nil {
		return err
	}
	end, err := f.Stat()
	if err != nil || !validSecurityHistoryFile(end) || !sameAuditHistoryObservation(st, end) {
		return errors.New("package outbox descriptor changed")
	}
	return nil
}

type notificationOutbox struct {
	mu                   sync.Mutex
	dir                  string
	lock                 *os.File
	dirInfo              os.FileInfo
	lockInfo             os.FileInfo
	committedSHA         [32]byte
	hasCommitted         bool
	state                outboxState
	broken               bool
	lastError            string
	discardedUncommitted bool
	commitUncertain      bool
}

// The dedicated directory is service-owned (0700) under a trusted local parent.
// Only one process can own it. No automatic reset of invalid state is allowed.
func openNotificationOutbox(dir string) (*notificationOutbox, error) {
	if err := runtimeRestoreGuard(dir); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(dir) {
		return nil, errors.New("outbox path must be absolute")
	}
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	} else if err == nil {
		if err = syncDeliveryDir(filepath.Dir(dir)); err != nil {
			return nil, err
		}
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) {
		return nil, errors.New("outbox requires a private regular directory")
	}
	_, priorErr := os.Lstat(filepath.Join(dir, "outbox.lock"))
	if priorErr != nil && !os.IsNotExist(priorErr) {
		return nil, priorErr
	}
	lock, err := lockOutbox(dir)
	if err != nil {
		return nil, err
	}
	lockInfo, err := lock.Stat()
	if err != nil || !validSecurityHistoryFile(lockInfo) {
		lock.Close()
		return nil, errors.New("unsafe outbox lock custody")
	}
	o := &notificationOutbox{dir: dir, lock: lock, dirInfo: st, lockInfo: lockInfo, state: outboxState{Version: 1}}
	ok := false
	defer func() {
		if !ok {
			lock.Close()
		}
	}()
	df, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	entries, err := df.ReadDir(4)
	df.Close()
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(entries) > 3 {
		return nil, errors.New("unexpected outbox entry count")
	}
	for _, e := range entries {
		switch e.Name() {
		case "outbox.lock", "state.json", "state.tmp":
		default:
			return nil, errors.New("unexpected outbox entry")
		}
		st, err := e.Info()
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !deliverySingleLink(st) || !securityHistoryOwned(st) || st.Size() > outboxFileBytes {
			return nil, errors.New("unsafe outbox entry")
		}
	}
	if err := runtimeRestoreGuard(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "state.json")
	_, err = os.Lstat(path)
	if os.IsNotExist(err) {
		if _, pending := os.Lstat(filepath.Join(dir, "state.tmp")); priorErr == nil || !os.IsNotExist(pending) {
			return nil, errors.New("existing outbox state missing; manual recovery required")
		}
		if err = o.commit(o.state); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		b, err := o.readCommittedBytes()
		if err != nil {
			return nil, err
		}
		if o.state, err = decodeOutbox(b); err != nil {
			return nil, err
		}
		if err = validateCommittedOutboxState(o.state); err != nil {
			return nil, err
		}
		o.committedSHA, o.hasCommitted = sha256.Sum256(b), true
	}
	if err := o.checkPredecessor(); err != nil {
		return nil, err
	}
	// Only a validated committed snapshot can authorize discarding uncommitted
	// scratch bytes. A corrupt/missing snapshot retains the scratch evidence.
	// Retrying a pending event remains at-least-once, never receipt proof.
	if err := os.Remove(filepath.Join(dir, "state.tmp")); err == nil {
		o.discardedUncommitted = true
		if err := syncDeliveryDir(dir); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	ok = true
	return o, nil
}
func validateOutboxState(s outboxState) error {
	if (s.Version != 1 && s.Version != 2 && s.Version != 3) || len(s.Records) > outboxCapacity || len(s.Recent) > outboxCapacity || s.ReceiverAssertions > s.Sent || s.ReceiverDuplicates > s.ReceiverAssertions {
		return errors.New("unsupported outbox state")
	}
	if s.Version == 1 && (s.ReceiverAssertions != 0 || s.ReceiverDuplicates != 0) {
		return errors.New("receipt counters require outbox v2")
	}
	seen := make(map[string]bool, len(s.Records))
	for _, r := range s.Records {
		d, e := hex.DecodeString(r.Policy)
		b, _ := json.Marshal(r)
		if !validDeliveryEventID(r.EventID) || seen[r.EventID] || e != nil || len(d) != 32 || r.Created.IsZero() || r.Next.IsZero() || len(b) > outboxItemBytes {
			return errors.New("invalid outbox record")
		}
		if r.SIEM != nil && (s.Version < 2 || !r.SIEM.valid() || r.SIEM.EventID != r.EventID || r.Title != "" || r.Body != "") {
			return errors.New("invalid SIEM outbox projection")
		}
		if r.LastAttemptReason != "" && (r.SIEM == nil || (r.LastAttemptReason != "receipt_missing_or_invalid" && r.LastAttemptReason != "delivery_failed")) {
			return errors.New("invalid outbox attempt reason")
		}
		seen[r.EventID] = true
	}
	for _, r := range s.Recent {
		if !validDeliveryEventID(r.EventID) || seen[r.EventID] || r.At.IsZero() || (r.Status != "transport_accepted" && r.Status != "terminal_refused" && r.Status != "expired") {
			return errors.New("invalid outbox outcome")
		}
		seen[r.EventID] = true
		if r.IncidentID != "" && (s.Version < 2 || !validDeliveryEventID(r.IncidentID)) {
			return errors.New("invalid outbox incident")
		}
		if r.IntendedPayloadSHA256 != "" && (s.Version != 3 || r.Receipt != nil || (r.Status != "expired" && r.Status != "terminal_refused") || !validSIEMReadbackDigest(r.IntendedPayloadSHA256)) {
			return errors.New("invalid outbox terminal payload reference")
		}
		if r.Receipt != nil {
			v := r.Receipt
			digest, err := hex.DecodeString(v.PayloadSHA256)
			if s.Version < 2 || r.Status != "transport_accepted" || v.Schema != siemReceiptSchema || v.EventID != r.EventID || err != nil || len(digest) != 32 || hex.EncodeToString(digest) != v.PayloadSHA256 || (v.Status != "persisted" && v.Status != "already_persisted") {
				return errors.New("invalid outbox receiver assertion")
			}
		}
	}
	return nil
}

// Common persisted-state admission for the live Store and the existing
// offline verifiers. The pure format decoder remains compatible; an image
// with contradictory counters or scheduling cannot become an admitted queue.
func validateCommittedOutboxState(s outboxState) error {
	if err := validateOutboxState(s); err != nil {
		return err
	}
	for _, r := range s.Records {
		if !validIncidentDigest(r.Policy) || r.Next.Before(r.Created) {
			return errors.New("invalid committed outbox schedule or policy digest")
		}
	}
	var accepted, refused, expired, assertions, duplicates uint64
	for _, r := range s.Recent {
		switch r.Status {
		case "transport_accepted":
			accepted++
		case "terminal_refused":
			refused++
		case "expired":
			expired++
		}
		if r.Receipt != nil {
			assertions++
			if r.Receipt.Status == "already_persisted" {
				duplicates++
			}
		}
	}
	if accepted > s.Sent || refused > s.Terminal || expired > s.Expired || assertions > s.ReceiverAssertions || duplicates > s.ReceiverDuplicates {
		return errors.New("committed outbox counters contradict retained outcomes")
	}
	return nil
}

func noteOutboxOutcome(s *outboxState, record outboxRecord, status string, now time.Time, receipt *siemReceipt) {
	// Bounded body-free terminal evidence; the worker also retires aged outcomes.
	if len(s.Recent) >= outboxCapacity {
		s.Recent = append([]outboxOutcome(nil), s.Recent[len(s.Recent)-outboxCapacity+1:]...)
	} else {
		s.Recent = append([]outboxOutcome(nil), s.Recent...)
	}
	v := outboxOutcome{EventID: record.EventID, At: now.UTC(), Status: status, Receipt: receipt}
	if record.SIEM != nil {
		v.IncidentID = record.SIEM.IncidentID
		// Preserve a reference even when delivery could not be confirmed. The
		// projection is already immutable and validated at admission.
		if receipt == nil && (status == "expired" || status == "terminal_refused") {
			if b, err := json.Marshal(record.SIEM); err == nil {
				v.IntendedPayloadSHA256 = siemDigest(b)
				s.Version = 3
			}
		}
	}
	s.Recent = append(s.Recent, v)
}

// Storage diagnostics expose errno/reason, not local paths or event contents.
func deliveryStorageReason(err error) string {
	if err == nil {
		return ""
	}
	var pe *os.PathError
	var le *os.LinkError
	if errors.As(err, &pe) {
		err = pe.Err
	} else if errors.As(err, &le) {
		err = le.Err
	}
	return deliveryErrorReason(err)
}
func syncDeliveryDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// Observe only the existing local writer boundary. Do not replace an image
// that has changed since open/last successful commit, even if it still decodes.
// No new on-disk format or external rollback authority is introduced.
func (o *notificationOutbox) ownsSnapshotDirectory() bool {
	d, err := os.Lstat(o.dir)
	if err != nil || o.dirInfo == nil || !d.IsDir() || d.Mode().Perm() != 0700 || !securityHistoryOwned(d) || !os.SameFile(d, o.dirInfo) || o.lock == nil {
		return false
	}
	st, err := o.lock.Stat()
	named, ne := os.Lstat(filepath.Join(o.dir, "outbox.lock"))
	return err == nil && ne == nil && validSecurityHistoryFile(st) && validSecurityHistoryFile(named) && sameAuditHistoryObservation(o.lockInfo, st) && sameAuditHistoryObservation(st, named)
}

func (o *notificationOutbox) readCommittedBytes() ([]byte, error) {
	path := filepath.Join(o.dir, "state.json")
	st, err := os.Lstat(path)
	if err != nil || !validSecurityHistoryFile(st) {
		return nil, errors.New("outbox state custody unavailable")
	}
	b, err := packageReadState(path, outboxFileBytes, true)
	after, ae := os.Lstat(path)
	if err != nil || ae != nil || !validSecurityHistoryFile(after) || !sameAuditHistoryObservation(st, after) || !o.ownsSnapshotDirectory() {
		return nil, errors.New("outbox state observation changed")
	}
	return b, nil
}

// The read-only console paths must not advertise an old memory snapshot as
// retained evidence. Use the same bounded byte observation as the writer,
// without clearing or changing its fence. Caller holds mu.
func (o *notificationOutbox) committedSnapshotObserved() bool {
	if o.broken || !o.hasCommitted || !o.ownsSnapshotDirectory() || runtimeRestoreGuard(o.dir) != nil {
		return false
	}
	b, err := o.readCommittedBytes()
	return err == nil && sha256.Sum256(b) == o.committedSHA && runtimeRestoreGuard(o.dir) == nil
}

// Caller owns mu (or the exclusive opener). A refusal never discards state
// or scratch evidence and cannot authorize a retry against a stale snapshot.
func (o *notificationOutbox) checkPredecessor() error {
	if !o.ownsSnapshotDirectory() || runtimeRestoreGuard(o.dir) != nil {
		o.broken = true
		o.lastError = "outbox custody unavailable"
		return errors.New(o.lastError)
	}
	if !o.hasCommitted {
		if _, err := os.Lstat(filepath.Join(o.dir, "state.json")); os.IsNotExist(err) {
			return nil
		}
	} else if o.committedSnapshotObserved() {
		return nil
	}
	o.broken = true
	o.lastError = "outbox predecessor changed"
	return errors.New(o.lastError)
}

// Atomic replacement, fsync file and directory. On any uncertain write stop
// delivery, retaining the old or new snapshot for explicit restart validation.
// Caller owns mu (or is the exclusive opener).
func (o *notificationOutbox) commit(s outboxState) error {
	if o.broken {
		return errors.New("outbox storage unavailable")
	}
	if err := validateCommittedOutboxState(s); err != nil {
		return err
	}
	if err := o.checkPredecessor(); err != nil {
		return err
	}
	b, err := encodeOutbox(s)
	if err != nil || len(b) > outboxFileBytes {
		return errOutboxFull
	}
	renamed := false
	tmp := filepath.Join(o.dir, "state.tmp")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err == nil {
		var n int
		n, err = f.Write(b)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}
		if err == nil {
			err = f.Sync()
		}
		if e := f.Close(); err == nil {
			err = e
		}
		if err == nil {
			err = o.checkPredecessor()
		}
		if err == nil {
			err = os.Rename(tmp, filepath.Join(o.dir, "state.json"))
			renamed = err == nil
		}
		if err == nil {
			err = syncDeliveryDir(o.dir)
		}
		if err == nil {
			// A successful rename and fsync do not alone identify the retained
			// snapshot. Read back the exact bytes before releasing the event.
			observed, readErr := o.readCommittedBytes()
			if readErr != nil || runtimeRestoreGuard(o.dir) != nil || !bytes.Equal(observed, b) {
				err = errOutboxCommitUncertain
			} else if _, decodeErr := decodeOutbox(observed); decodeErr != nil {
				err = errOutboxCommitUncertain
			}
		}
	}
	if err != nil {
		o.broken = true
		if o.lastError == "" {
			o.lastError = deliveryStorageReason(err)
		}
		if renamed {
			o.commitUncertain = true
			return errOutboxCommitUncertain
		}
		return errors.New("outbox durable commit failed")
	}
	o.state = s
	o.committedSHA, o.hasCommitted = sha256.Sum256(b), true
	return nil
}
func (o *notificationOutbox) append(r outboxRecord) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.appendLocked(r)
}

func (o *notificationOutbox) tryAppend(r outboxRecord) error {
	if !o.mu.TryLock() {
		return errors.New("outbox admission busy")
	}
	defer o.mu.Unlock()
	return o.appendLocked(r)
}

func (o *notificationOutbox) appendLocked(r outboxRecord) error {
	if o.broken {
		return errors.New("outbox storage unavailable")
	}
	if len(o.state.Records) >= outboxCapacity {
		return errOutboxFull
	}
	s := o.state
	if r.SIEM != nil && s.Version < 2 {
		s.Version = 2
	}
	s.Records = append(append([]outboxRecord(nil), s.Records...), r)
	return o.commit(s)
}
func (o *notificationOutbox) pick(now time.Time, policy string) (outboxRecord, bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.broken {
		return outboxRecord{}, false, errors.New("outbox storage unavailable")
	}
	// A held, empty or not-yet-due queue is also an observation of retained
	// delivery state. Never report normal idle against an unknown predecessor.
	if err := o.checkPredecessor(); err != nil {
		return outboxRecord{}, false, err
	}
	s := o.state
	s.Recent = make([]outboxOutcome, 0, len(o.state.Recent))
	for _, r := range o.state.Recent {
		if now.Before(r.At.Add(outboxTTL)) {
			s.Recent = append(s.Recent, r)
		}
	}
	s.Records = make([]outboxRecord, 0, len(o.state.Records))
	for _, r := range o.state.Records {
		if !now.Before(r.Created.Add(outboxTTL)) {
			s.Expired++
			noteOutboxOutcome(&s, r, "expired", now, nil)
			continue
		}
		s.Records = append(s.Records, r)
	}
	if s.Expired != o.state.Expired || len(s.Recent) != len(o.state.Recent) {
		if err := o.commit(s); err != nil {
			return outboxRecord{}, false, err
		}
	}
	for _, r := range o.state.Records {
		if policy != "" && r.Policy == policy && !now.Before(r.Next) {
			if err := o.checkPredecessor(); err != nil {
				return outboxRecord{}, false, err
			}
			return r, true, nil
		}
	}
	return outboxRecord{}, false, nil
}
func (o *notificationOutbox) complete(id string, now time.Time, retry bool, sendErr error) error {
	return o.completeWithReceipt(id, now, retry, sendErr, nil)
}
func (o *notificationOutbox) completeWithReceipt(id string, now time.Time, retry bool, sendErr error, receipt *siemReceipt) (err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	defer func() {
		if err != nil {
			o.broken = true
			if o.lastError == "" {
				o.lastError = deliveryStorageReason(err)
			}
		}
	}()
	if o.broken {
		return errors.New("outbox storage unavailable")
	}
	s := o.state
	s.Records = append([]outboxRecord(nil), s.Records...)
	for i, r := range s.Records {
		if r.EventID != id {
			continue
		}
		if receipt != nil || (r.SIEM != nil && sendErr == nil) {
			if r.SIEM == nil || sendErr != nil || receipt == nil {
				return errors.New("invalid receiver assertion completion")
			}
			b, e := json.Marshal(r.SIEM)
			if e != nil || !receipt.matches(r.EventID, b) {
				return errors.New("invalid receiver assertion binding")
			}
		}
		if sendErr != nil && retry {
			if r.SIEM != nil {
				r.LastAttemptReason = "delivery_failed"
				if errors.Is(sendErr, errSIEMReceipt) {
					r.LastAttemptReason = "receipt_missing_or_invalid"
				}
			}
			if r.Attempts < ^uint64(0) {
				r.Attempts++
			}
			delay := time.Second << min(r.Attempts-1, 6)
			if delay > time.Minute {
				delay = time.Minute
			}
			r.Next = now.Add(delay)
			s.Records[i] = r
		} else {
			if sendErr == nil {
				s.Sent++
				if receipt != nil {
					s.ReceiverAssertions++
					if receipt.Status == "already_persisted" {
						s.ReceiverDuplicates++
					}
				}
				noteOutboxOutcome(&s, r, "transport_accepted", now, receipt)
			} else {
				s.Terminal++
				noteOutboxOutcome(&s, r, "terminal_refused", now, nil)
			}
			s.Records = append(s.Records[:i], s.Records[i+1:]...)
		}
		return o.commit(s)
	}
	return errors.New("outbox record missing")
}
func (o *notificationOutbox) stats(policy string) map[string]any {
	o.mu.Lock()
	defer o.mu.Unlock()
	held := 0
	for _, r := range o.state.Records {
		if r.Policy != policy {
			held++
		}
	}
	if o.broken {
		// No stale outcome or counters from a snapshot whose last commit is uncertain.
		return map[string]any{"state": "storage_error", "last_error": o.lastError, "snapshot_trusted": false, "receipt_verified": false, "commit_uncertain": o.commitUncertain}
	}
	if !o.committedSnapshotObserved() {
		return map[string]any{"state": "unobserved", "last_error": "outbox committed image unavailable", "snapshot_trusted": false, "receipt_verified": false}
	}
	diagnostics := localSIEMDiagnostics(o.state, policy, time.Now().UTC())
	stats := map[string]any{"state": "ready", "snapshot_trusted": true, "local_diagnostics": diagnostics, "last_error": o.lastError, "durable_pending": len(o.state.Records), "capacity": outboxCapacity, "held_policy_mismatch": held, "transport_accepted": o.state.Sent, "terminal_refused": o.state.Terminal, "expired": o.state.Expired, "retention_seconds": int(outboxTTL.Seconds()), "max_snapshot_bytes": outboxFileBytes, "max_state_and_temp_bytes": 2 * outboxFileBytes, "receipt_verified": false, "discarded_uncommitted_on_open": o.discardedUncommitted, "retained_outcomes": len(o.state.Recent), "receiver_assertions": o.state.ReceiverAssertions, "receiver_reported_duplicates": o.state.ReceiverDuplicates}
	if len(o.state.Recent) > 0 {
		stats["last_outcome"] = o.state.Recent[len(o.state.Recent)-1]
	}
	return stats
}

// Bounded read-only inventory of existing durable records and terminal
// outcomes. It intentionally excludes destination, message, payload and keys.
// A busy/broken snapshot never becomes an empty successful observation.
func (o *notificationOutbox) retainedDeliveryView(policy string) map[string]any {
	if !o.mu.TryLock() {
		return map[string]any{"state": "unobserved", "external_receipt_verified": false}
	}
	defer o.mu.Unlock()
	if !o.committedSnapshotObserved() {
		return map[string]any{"state": "unavailable", "external_receipt_verified": false}
	}
	now := time.Now().UTC()
	pending := make([]map[string]any, 0, len(o.state.Records))
	for _, r := range o.state.Records {
		// This is a local observation, not a reservation, network attempt,
		// or terminal outcome. Expired records remain pending until the
		// original worker durably records their retirement.
		schedule := "eligible_at_observation"
		switch {
		case !now.Before(r.Created.Add(outboxTTL)):
			schedule = "expiry_pending_commit"
		case policy == "" || r.Policy != policy:
			schedule = "held_policy_mismatch"
		case now.Before(r.Next):
			schedule = "waiting_next_attempt"
		}
		pending = append(pending, map[string]any{"event_id": r.EventID, "created_at": r.Created, "next_attempt_at": r.Next, "attempts": r.Attempts, "held_policy_mismatch": r.Policy != policy, "last_attempt_reason": r.LastAttemptReason, "local_schedule": schedule})
	}
	terminal := make([]map[string]any, 0, len(o.state.Recent))
	for i := len(o.state.Recent) - 1; i >= 0; i-- {
		r := o.state.Recent[i]
		assertion := "none"
		if r.Receipt != nil {
			assertion = r.Receipt.Status
		}
		terminal = append(terminal, map[string]any{"event_id": r.EventID, "at": r.At, "status": r.Status, "receiver_assertion": assertion})
	}
	return map[string]any{"state": "observed", "observed_at": now, "pending": pending, "terminal": terminal, "retention_seconds": int(outboxTTL.Seconds()), "external_receipt_verified": false}
}
func (o *notificationOutbox) close() { _ = o.lock.Close() }

// After both existing workers have stopped, observe the committed snapshot
// before giving up the lock. Do not create a new snapshot or retry a send.
func (o *notificationOutbox) finish() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	var err error
	if !o.committedSnapshotObserved() {
		err = errors.New("outbox final committed state unconfirmed")
	}
	return errors.Join(err, o.lock.Close())
}
func outboxRecordFor(job webhookJob, now time.Time) (outboxRecord, error) {
	r := outboxRecord{EventID: job.item.EventID, Created: now.UTC(), Next: now.UTC(), Policy: webhookPolicyDigest(job.policy), Level: job.item.Level, Kind: job.item.Kind, Title: job.item.Title, Body: job.item.Body, Time: job.item.Time, Node: job.item.Node}
	if r.Node != "" && !validNodeLabel(r.Node) {
		return outboxRecord{}, errors.New("invalid outbox node")
	}
	if job.policy.WebhookKind == "siem" {
		e := job.item.SIEM
		if e == nil {
			v := siemEventFor(job.item, now)
			e = &v
		}
		if !e.valid() || e.EventID != r.EventID {
			return outboxRecord{}, errors.New("invalid SIEM outbox admission")
		}
		r.SIEM = e
		r.Title = ""
		r.Body = ""
		r.Kind = e.Kind
		r.Level = e.Level
		r.Time = ""
	}
	b, err := json.Marshal(r)
	if err != nil || len(b) > outboxItemBytes-128 || !validDeliveryEventID(r.EventID) {
		return outboxRecord{}, errors.New("invalid or oversized outbox admission")
	}
	return r, nil
}

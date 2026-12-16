package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
)

// E06.3: node-local ticket adapter. A committed journal operation is the local
// acknowledgement, not a webhook receipt or an external ticket assertion.
// Bound the full replay and refuse capacity rather than evict workflow history.
const socOperationLimit = 4096
const socTicketLimit = 1024
const socStateBytes = 4 << 20

var errSOCConflict = errors.New("SOC revision, operation or capacity conflict")
var errSOCDisabled = errors.New("SOC reader disabled")
var errSOCInput = errors.New("invalid SOC request")

type socChange struct {
	OperationID string  `json:"operation_id"`
	Action      string  `json:"action"`
	IncidentID  string  `json:"incident_id,omitempty"`
	Expected    *uint64 `json:"expected_revision"`
	Reason      string  `json:"reason"`
}

type socOperation struct {
	Change       socChange `json:"change"`
	Actor        string    `json:"actor"`
	At           time.Time `json:"at"`
	Revision     uint64    `json:"revision"`
	AuditEventID string    `json:"audit_event_id,omitempty"`
}
type socTicket struct {
	IncidentID string    `json:"incident_id"`
	TicketID   string    `json:"ticket_id"`
	State      string    `json:"state"`
	Revision   uint64    `json:"revision"`
	UpdatedAt  time.Time `json:"updated_at"`
}
type socJournal struct {
	Version    int            `json:"version"`
	Operations []socOperation `json:"operations"`
}
type socProjection struct {
	Enabled    bool
	Tickets    map[string]socTicket
	Operations map[string]socOperation
}

func validSOCChange(c socChange) bool {
	if !validDeliveryEventID(c.OperationID) || c.Expected == nil {
		return false
	}
	switch c.Action {
	case "enable", "disable":
		return c.IncidentID == "" && c.Reason == "operator_request"
	case "create":
		return validDeliveryEventID(c.IncidentID) && c.Reason == "triage"
	case "acknowledge":
		return validDeliveryEventID(c.IncidentID) && c.Reason == "triage"
	case "resolve":
		return validDeliveryEventID(c.IncidentID) && c.Reason == "investigated"
	case "reopen":
		return validDeliveryEventID(c.IncidentID) && c.Reason == "recurrence"
	}
	return false
}
func (p *socProjection) apply(op socOperation) error {
	c := op.Change
	if !validSOCChange(c) || !validPolicyReviewActor(op.Actor) || op.At.IsZero() || *c.Expected+1 != op.Revision || op.Revision != uint64(len(p.Operations)+1) {
		return errSOCInput
	}
	if _, exists := p.Operations[c.OperationID]; exists {
		return errSOCConflict
	}
	switch c.Action {
	case "enable", "disable":
		enabled := c.Action == "enable"
		if p.Enabled == enabled {
			return errSOCConflict
		}
		p.Enabled = enabled
	default:
		if !p.Enabled {
			return errSOCDisabled
		}
		t, exists := p.Tickets[c.IncidentID]
		switch c.Action {
		case "create":
			if exists || len(p.Tickets) >= socTicketLimit {
				return errSOCConflict
			}
			t = socTicket{IncidentID: c.IncidentID, TicketID: "local:" + c.IncidentID, State: "open"}
		case "acknowledge":
			if !exists || t.State != "open" {
				return errSOCConflict
			}
			t.State = "acknowledged"
		case "resolve":
			if !exists || t.State != "acknowledged" {
				return errSOCConflict
			}
			t.State = "resolved"
		case "reopen":
			if !exists || t.State != "resolved" {
				return errSOCConflict
			}
			t.State = "open"
		}
		t.Revision, t.UpdatedAt = op.Revision, op.At
		p.Tickets[c.IncidentID] = t
	}
	p.Operations[c.OperationID] = op
	return nil
}
func projectSOC(j socJournal) (socProjection, error) {
	p := socProjection{Tickets: map[string]socTicket{}, Operations: map[string]socOperation{}}
	if j.Version != 1 || j.Operations == nil || len(j.Operations) > socOperationLimit {
		return p, errSOCInput
	}
	var last time.Time
	linked := false
	ids := map[string]bool{}
	for _, op := range j.Operations {
		if validLocalReviewActor(op.Actor) && op.AuditEventID == "" {
			return p, errSOCInput
		}
		if op.AuditEventID != "" {
			if !validDeliveryEventID(op.AuditEventID) || ids[op.AuditEventID] {
				return p, errSOCInput
			}
			ids[op.AuditEventID] = true
			linked = true
		} else if linked {
			return p, errSOCInput
		}
		if op.At.Before(last) {
			return p, errSOCInput
		}
		if err := p.apply(op); err != nil {
			return p, err
		}
		last = op.At
	}
	return p, nil
}
func encodeSOC(j socJournal) ([]byte, error) {
	if _, e := projectSOC(j); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(j)
	if e != nil {
		return nil, e
	}
	sum := sha256.Sum256(raw)
	b, e := json.Marshal(outboxEnvelope{State: raw, SHA256: hex.EncodeToString(sum[:])})
	if len(b) > socStateBytes {
		return nil, errSOCConflict
	}
	return b, e
}
func readSOC(path string) (socJournal, os.FileInfo, error) {
	var j socJournal
	f, e := openAuditHistorySegment(path)
	if e != nil {
		return j, nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !validSecurityHistoryFile(st) || st.Size() > socStateBytes {
		return j, nil, errSecurityHistory
	}
	b, e := io.ReadAll(io.LimitReader(f, socStateBytes+1))
	if e != nil || int64(len(b)) != st.Size() {
		return j, nil, errSecurityHistory
	}
	after, e := f.Stat()
	named, ne := os.Lstat(path)
	if e != nil || ne != nil || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(st, named) {
		return j, nil, errSecurityHistory
	}
	var env outboxEnvelope
	if json.Unmarshal(b, &env) != nil || json.Unmarshal(env.State, &j) != nil {
		return j, nil, errSecurityHistory
	}
	canonical, e := encodeSOC(j)
	if e != nil || !bytes.Equal(b, canonical) {
		return j, nil, errSecurityHistory
	}
	return j, st, nil
}

// A request opens the same private node-local state under the existing Linux
// evidence lock primitive. No directory is created by a read or disabled route.
// An interrupted first initialization leaves an unavailable directory, not an
// implicitly reset store. The owner may later adjudicate it offline.
type localTicketAdapter struct {
	dir                         string
	lock                        *os.File
	dirInfo, lockInfo, observed os.FileInfo
	journal                     socJournal
}

func socHolds(dir string) error {
	if !filepath.IsAbs(dir) {
		return errSecurityHistory
	}
	base := filepath.Dir(dir)
	if e := checkRetentionHold(filepath.Join(base, "security-event-history")); e != nil {
		return e
	}
	return checkRestoreHold(base, dir, filepath.Join(base, "notification-outbox"), filepath.Join(base, "active-incidents"))
}
func openLocalTicketAdapter(dir string, initialize bool) (*localTicketAdapter, error) {
	if e := socHolds(dir); e != nil {
		return nil, e
	}
	ds, e := os.Lstat(dir)
	fresh := false
	if os.IsNotExist(e) {
		if !initialize {
			return nil, nil
		}
		if e = os.Mkdir(dir, 0700); e != nil {
			return nil, e
		}
		if e = syncDeliveryDir(filepath.Dir(dir)); e != nil {
			return nil, e
		}
		ds, e = os.Lstat(dir)
		fresh = true
	}
	if e != nil || !ds.IsDir() || ds.Mode().Perm() != 0700 || !securityHistoryOwned(ds) {
		return nil, errSecurityHistory
	}
	lockPath := filepath.Join(dir, "workflow.lock")
	var priorLock os.FileInfo
	if !fresh {
		priorLock, e = os.Lstat(lockPath)
		if e != nil || !validSecurityHistoryFile(priorLock) {
			return nil, errSecurityHistory
		}
	}
	f, e := lockDeliveryFile(lockPath)
	if e != nil {
		return nil, e
	}
	a := &localTicketAdapter{dir: dir, lock: f, dirInfo: ds}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	a.lockInfo, e = f.Stat()
	if e != nil || (!fresh && !sameAuditHistoryObservation(priorLock, a.lockInfo)) || !a.owns() {
		return nil, errSecurityHistory
	}
	path := filepath.Join(dir, "workflow.v1")
	if fresh {
		raw, e := encodeSOC(socJournal{Version: 1, Operations: []socOperation{}})
		if e != nil {
			return nil, e
		}
		out, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return nil, e
		}
		if e = writeIncidentFile(out, raw); e != nil {
			return nil, e
		}
		if e = syncDeliveryDir(dir); e != nil {
			return nil, e
		}
	}
	a.journal, a.observed, e = readSOC(path)
	if e != nil || !a.cleanInventory() {
		return nil, errSecurityHistory
	}
	ok = true
	return a, nil
}
func (a *localTicketAdapter) owns() bool {
	ds, e := os.Lstat(a.dir)
	if e != nil || !ds.IsDir() || ds.Mode().Perm() != 0700 || !securityHistoryOwned(ds) || !os.SameFile(ds, a.dirInfo) {
		return false
	}
	st, e := a.lock.Stat()
	named, ne := os.Lstat(filepath.Join(a.dir, "workflow.lock"))
	return e == nil && ne == nil && validSecurityHistoryFile(st) && validSecurityHistoryFile(named) && sameAuditHistoryObservation(a.lockInfo, st) && sameAuditHistoryObservation(st, named) && socHolds(a.dir) == nil
}
func (a *localTicketAdapter) close() { a.lock.Close() }

// A leftover stage is evidence of interrupted publication, not a receipt.
// Keep it intact and refuse opening/committing until separately adjudicated.
func (a *localTicketAdapter) cleanInventory() bool {
	return a.owns() && a.lockInfo.Size() == 0 && evidenceExactNames(a.dir, map[string]bool{"workflow.lock": true, "workflow.v1": true}) == nil
}

// Reconfirm a retained local operation receipt after an uncertain response or
// restart. A canonical readable journal alone is not a durability barrier.
// Use the existing private file and lock, without replaying an operation or
// rewriting the journal. This does not assert an external ticket or audit row.
func (a *localTicketAdapter) confirmRetainedJournal() error {
	if !a.cleanInventory() {
		return errSecurityHistory
	}
	want, e := encodeSOC(a.journal)
	if e != nil {
		return errSecurityHistory
	}
	path := filepath.Join(a.dir, "workflow.v1")
	matches := func() bool {
		actual, st, e := readSOC(path)
		if e != nil || !sameAuditHistoryObservation(a.observed, st) {
			return false
		}
		got, e := encodeSOC(actual)
		return e == nil && bytes.Equal(want, got) && a.cleanInventory()
	}
	if !matches() || !syncAuditSegment(path, a.observed) || syncDeliveryDir(a.dir) != nil || syncDeliveryDir(filepath.Dir(a.dir)) != nil || !matches() {
		return errSecurityHistory
	}
	return nil
}
func (a *localTicketAdapter) commit(next socJournal, authorized func() bool) error {
	if !a.cleanInventory() || !authorized() {
		return errSecurityHistory
	}
	raw, e := encodeSOC(next)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(a.dir, ".workflow-")
	if e != nil {
		return e
	}
	temp := f.Name()
	// Preserve failed/interrupted staging bytes; successful rename consumes the name.
	// Establish the temporary name before mutation; never delete failed evidence.
	if e = syncDeliveryDir(a.dir); e != nil {
		f.Close()
		return e
	}
	if e = writeIncidentFile(f, raw); e != nil {
		return e
	}
	_, stage, e := readSOC(temp)
	if e != nil {
		return e
	}
	path := filepath.Join(a.dir, "workflow.v1")
	_, old, e := readSOC(path)
	if e != nil || !a.owns() || evidenceExactNames(a.dir, map[string]bool{"workflow.lock": true, "workflow.v1": true, filepath.Base(temp): true}) != nil || !sameAuditHistoryObservation(a.observed, old) || !authorized() {
		return errSecurityHistory
	}
	if e = os.Rename(temp, path); e != nil {
		return e
	}
	if e = syncDeliveryDir(a.dir); e != nil {
		return e
	}
	actual, st, e := readSOC(path)
	if e != nil || !a.cleanInventory() || !sameAuditHistoryObservation(stage, st) {
		return errSecurityHistory
	}
	got, e := encodeSOC(actual)
	if e != nil || !bytes.Equal(raw, got) {
		return errSecurityHistory
	}
	a.journal, a.observed = actual, st
	return nil
}
func sameSOCChange(a, b socChange) bool {
	return a.Expected != nil && b.Expected != nil && *a.Expected == *b.Expected && a.OperationID == b.OperationID && a.Action == b.Action && a.IncidentID == b.IncidentID && a.Reason == b.Reason
}

// Read-only checker for a copied, private full-backup journal. Reuse the
// canonical shipping replay; never initialize, recover or clear a HOLD.
func verifySOCWorkflowImage(dir string) error {
	if !filepath.IsAbs(dir) {
		return errSecurityHistory
	}
	// The offline helper passes a descriptor to the service-owned directory.
	ds, e := os.Stat(dir)
	if e != nil || !ds.IsDir() || ds.Mode().Perm() != 0700 || !securityHistoryOwned(ds) {
		return errSecurityHistory
	}
	if e = evidenceExactNames(dir, map[string]bool{"workflow.lock": true, "workflow.v1": true}); e != nil {
		return errSecurityHistory
	}
	lockPath := filepath.Join(dir, "workflow.lock")
	f, e := lockExistingEvidence(lockPath)
	if e != nil {
		return errSecurityHistory
	}
	defer f.Close()
	ls, e := f.Stat()
	if e != nil || ls.Size() != 0 {
		return errSecurityHistory
	}
	if _, _, e = readSOC(filepath.Join(dir, "workflow.v1")); e != nil {
		return errSecurityHistory
	}
	after, e := os.Stat(dir)
	named, ne := os.Lstat(lockPath)
	if e != nil || ne != nil || !os.SameFile(ds, after) || !sameAuditHistoryObservation(ls, named) {
		return errSecurityHistory
	}
	return evidenceExactNames(dir, map[string]bool{"workflow.lock": true, "workflow.v1": true})
}

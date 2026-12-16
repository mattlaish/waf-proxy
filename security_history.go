package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Separate, local append-only metadata projection. Non-destructive bounded
// segment rollover; no deletion, raw evidence mutation or ambiguous retry.
const securityHistoryCoverage = "local_persistent_security_metadata_only"
const securityHistoryBytes = 32 << 20
const securityHistoryRows = 50000
const securityHistoryQueue = 1024
const securityHistoryLine = 32 << 10

var errSecurityHistory = errors.New("security history unavailable")

// A process-only observation owned by the existing access ring or incident window.
// Never serialized; a missing observation is not a failed write.
type historyAdmissionObservation struct{ state atomic.Uint32 }

func historyAdmissionCode(v eventAdmission) uint32 {
	switch v {
	case admissionVolatile:
		return 1
	case admissionCommitted:
		return 2
	case admissionRefused:
		return 3
	case admissionUncertain:
		return 4
	default:
		return 0
	}
}
func (o *historyAdmissionObservation) finish(v eventAdmission) {
	if o == nil {
		return
	}
	code := historyAdmissionCode(v)
	if code == 1 {
		o.state.CompareAndSwap(0, code)
	} else if code != 0 {
		o.state.Store(code)
	}
}
func (o *historyAdmissionObservation) value() eventAdmission {
	if o == nil {
		return admissionNotApplicable
	}
	switch o.state.Load() {
	case 1:
		return admissionVolatile
	case 2:
		return admissionCommitted
	case 3:
		return admissionRefused
	case 4:
		return admissionUncertain
	default:
		return admissionPending
	}
}
func (h *securityHistory) offerObserved(b securityHistoryBatch, o *historyAdmissionObservation) {
	if o != nil {
		b.complete = o.finish
	}
	result := h.offer(b)
	o.finish(result)
}

type securityHistoryBatch struct {
	Version int                `json:"version"`
	Binding string             `json:"site_binding,omitempty"`
	Epoch   string             `json:"runtime_epoch,omitempty"`
	Events  []auditSearchEvent `json:"events"`
	// Process-local completion for a queued notification; never serialized.
	complete func(eventAdmission) `json:"-"`
}
type securityHistoryHealth struct {
	State                     string              `json:"state"`
	Bytes                     int64               `json:"bytes"`
	ByteLimit                 int                 `json:"byte_limit"`
	Rows                      int                 `json:"rows"`
	RowLimit                  int                 `json:"row_limit"`
	VisibleRows               int                 `json:"visible_rows"`
	OutsideWindow             int                 `json:"outside_visibility_window"`
	DuplicateIdentityRows     int                 `json:"duplicate_identity_rows"`
	MissingRequestIDs         int                 `json:"missing_request_ids"`
	QueueDepth                int                 `json:"queue_depth"`
	QueueCapacity             int                 `json:"queue_capacity"`
	ProcessDropped            uint64              `json:"process_dropped_batches"`
	ProcessRefused            uint64              `json:"process_refused_batches"`
	SyncIngress               bool                `json:"synchronous_ingress"`
	ProcessSyncCommitted      uint64              `json:"process_sync_committed_batches"`
	ProcessAppendUncertain    uint64              `json:"process_append_uncertain_batches"`
	VolatileQueueAdmission    queuedAdmissionView `json:"volatile_queue_admission"`
	PhysicalDeletion          string              `json:"physical_deletion"`
	ExpiredRows               int                 `json:"expired_rows"`
	FutureRows                int                 `json:"future_rows"`
	Segments                  int                 `json:"segments"`
	SegmentLimit              int                 `json:"segment_limit"`
	ArchivedRows              int                 `json:"archived_rows"`
	ArchivedBytes             int64               `json:"archived_bytes"`
	ActiveRows                int                 `json:"active_rows"`
	ActiveBytes               int64               `json:"active_bytes"`
	ActiveRowLimit            int                 `json:"active_row_limit"`
	ActiveByteLimit           int                 `json:"active_byte_limit"`
	ArchiveTransitionReceipts int                 `json:"archive_transition_receipts"`
	ArchiveRecoveredOnOpen    bool                `json:"archive_recovered_on_open"`
	VisibilityHighWater       string              `json:"visibility_high_water"`
}
type securityHistoryRow struct {
	event          auditSearchEvent
	binding, epoch string
}
type securityHistory struct {
	mu                             sync.Mutex
	ingress                        sync.Mutex
	file, lock                     *os.File
	path                           string
	rows                           []securityHistoryRow
	observed                       os.FileInfo
	clock                          historyVisibilityClock
	governance                     *retentionGovernance
	governanceBound, markerKnown   bool
	receiptBound, receiptUncertain bool
	receiptObserved                os.FileInfo
	receiptDigest                  string
	receiptCustodyBound            bool
	receiptCustodyInfo             os.FileInfo
	receiptCustody                 retentionCustody
	archives                       []historyArchiveObservation
	archiveFirst                   int
	archiveRecovered               bool
	archivedRows                   int
	archivedBytes                  int64
	bytes                          int64
	state                          string
	queue                          chan securityHistoryBatch
	done                           chan struct{}
	closed                         bool
	dropped, refused               atomic.Uint64
	syncCommitted, appendUncertain atomic.Uint64
	syncIngress                    atomic.Bool
	queuedAdmission                queuedAdmissionAccounting
	shutdownErr                    error // published before done closes
}

// The existing restore/retention HOLD applies to ordinary live history use.
// This is an observation, not an atomic exclusion against external writers.
func historyRuntimeAllowed(dir string) bool {
	return filepath.IsAbs(dir) && checkRetentionHold(dir) == nil && checkRestoreHold(filepath.Dir(dir), dir) == nil
}

func openSecurityHistory(dir string) (*securityHistory, error) {
	if !historyRuntimeAllowed(dir) {
		return nil, errSecurityHistory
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
		return nil, errSecurityHistory
	}
	lockPath := filepath.Join(dir, "history.lock")
	_, prior := os.Lstat(lockPath)
	if prior != nil && !os.IsNotExist(prior) {
		return nil, prior
	}
	// A missing owner lock beside existing evidence must not silently reset custody.
	if os.IsNotExist(prior) {
		entries, e := os.ReadDir(dir)
		if e != nil {
			return nil, e
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), "events.") {
				return nil, errSecurityHistory
			}
		}
		if _, e := os.Lstat(filepath.Join(dir, "events.jsonl")); !os.IsNotExist(e) {
			return nil, errSecurityHistory
		}
		if _, e := os.Lstat(filepath.Join(dir, historyClockFile)); !os.IsNotExist(e) {
			return nil, errSecurityHistory
		}
	}
	lock, err := lockDeliveryFile(lockPath)
	if err != nil {
		return nil, err
	}
	h := &securityHistory{lock: lock, path: filepath.Join(dir, "events.jsonl"), state: "ready", archiveFirst: -1, queue: make(chan securityHistoryBatch, securityHistoryQueue), done: make(chan struct{})}
	ok := false
	defer func() {
		if !ok {
			if h.file != nil {
				h.file.Close()
			}
			lock.Close()
		}
	}()
	if !historyRuntimeAllowed(dir) {
		return nil, errSecurityHistory
	}
	marker, err := h.clockMarker()
	if err != nil {
		return nil, err
	}
	index := 0
	if marker != "" {
		var valid bool
		index, h.archiveFirst, valid = historyParseMarker(marker)
		if !valid {
			return nil, errSecurityHistory
		}
	}
	if marker != "" {
		index, err = h.recoverArchiveTransition(index)
		if err != nil {
			return nil, err
		}
	}
	if index > 0 {
		if err = h.loadArchives(index); err != nil {
			return nil, err
		}
		h.path = filepath.Join(dir, historySegmentName(index))
	}
	// A missing journal after a prior lock is evidence of loss; never recreate it.
	if _, err = os.Lstat(h.path); os.IsNotExist(err) && os.IsNotExist(prior) {
		h.file, err = os.OpenFile(h.path, os.O_CREATE|os.O_EXCL|os.O_RDWR|os.O_APPEND, 0600)
		if err != nil {
			return nil, err
		}
		if err = h.file.Sync(); err != nil {
			return nil, err
		}
		if err = syncDeliveryDir(dir); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		h.file, err = openSecurityHistoryFile(h.path)
		if err != nil {
			return nil, err
		}
	}
	st, err = h.loadHistoryRows(h.file, h.path)
	if err != nil {
		return nil, err
	}
	if err = historyArchiveInventory(dir, index, h.archiveFirst, false); err != nil {
		return nil, err
	}
	if !h.ownsLock() {
		return nil, errSecurityHistory
	}
	h.bytes = st.Size()
	h.observed = st
	if err = h.initVisibilityClock(); err != nil {
		return nil, err
	}
	if err = h.checkArchiveCustody(); err != nil {
		return nil, err
	}
	// Governance failure is isolated: no policy operation or simulation is allowed.
	h.governance, _ = h.openRetentionCustody(dir)
	if h.receiptBound {
		// Receipt failure must not take healthy history offline.
		_, _, _ = h.loadReceipts(time.Now().UTC(), false)
	}
	if !historyRuntimeAllowed(dir) {
		return nil, errSecurityHistory
	}
	ok = true
	go h.run()
	return h, nil
}
func (h *securityHistory) loadHistoryRows(f *os.File, path string) (os.FileInfo, error) {
	st, err := f.Stat()
	if err != nil || !validSecurityHistoryFile(st) || st.Size() > securityHistoryBytes {
		return nil, errSecurityHistory
	}
	named, err := os.Lstat(path)
	if err != nil || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(st, named) {
		return nil, errSecurityHistory
	}
	if st.Size() > 0 {
		var tail [1]byte
		if _, err = f.ReadAt(tail[:], st.Size()-1); err != nil || tail[0] != '\n' {
			return nil, errSecurityHistory
		}
	}
	if err := scanSecurityHistoryRows(io.NewSectionReader(f, 0, st.Size()), h.addRows); err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !sameAuditHistoryObservation(st, after) {
		return nil, errSecurityHistory
	}
	named, err = os.Lstat(path)
	if err != nil || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(st, named) {
		return nil, errSecurityHistory
	}
	return st, nil
}

// Shared strict segment decoder; caller validates file length, newline and custody.
func scanSecurityHistoryRows(reader io.Reader, accept func(securityHistoryBatch)) error {
	rows := 0
	scan := bufio.NewScanner(reader)
	scan.Buffer(make([]byte, 4096), securityHistoryLine)
	for scan.Scan() {
		var b securityHistoryBatch
		d := json.NewDecoder(bytes.NewReader(scan.Bytes()))
		d.DisallowUnknownFields()
		if d.Decode(&b) != nil || d.Decode(new(any)) != io.EOF || !validSecurityHistoryBatch(b) || rows+len(b.Events) > securityHistoryRows {
			return errSecurityHistory
		}
		rows += len(b.Events)
		accept(b)
	}
	if scan.Err() != nil {
		return errSecurityHistory
	}
	return nil
}
func validSecurityHistoryFile(st os.FileInfo) bool {
	return st != nil && st.Mode().IsRegular() && st.Mode().Perm() == 0600 && deliverySingleLink(st) && securityHistoryOwned(st)
}
func validSecurityHistoryBatch(b securityHistoryBatch) bool {
	if b.Version != 1 || len(b.Events) == 0 || len(b.Events) > 1+auditRequestRuleLimit || len(b.Binding) > 64 {
		return false
	}
	if b.Binding != "" {
		decoded, err := hex.DecodeString(b.Binding)
		if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != b.Binding {
			return false
		}
	}
	if b.Epoch != "" && (!validDeliveryEventID(b.Epoch) || b.Binding == "") {
		return false
	}
	first := b.Events[0]
	if first.Kind != "access" && (b.Binding != "" || b.Epoch != "") {
		return false
	}
	seenRules := map[int]bool{}
	for i, e := range b.Events {
		if e.OccurredAt == nil || e.OccurredAt.IsZero() || e.Site == "" || auditSearchLabel(e.Site) != e.Site || e.Actor != "" || e.Durability != "" || auditSearchIP(e.ClientIP) != e.ClientIP || auditSearchMethod(e.Method) != e.Method || auditSearchLabel(e.Action) != e.Action || auditSearchLabel(e.Severity) != e.Severity {
			return false
		}
		for _, id := range []string{e.RequestID, e.IncidentID, e.EventID} {
			if id != "" && !validDeliveryEventID(id) {
				return false
			}
		}
		switch e.Kind {
		case "access":
			if (e.RequestID != "" && e.CorrelationBasis != "server_request_context") || (e.RequestID == "" && e.CorrelationBasis != "") {
				return false
			}
			if i != 0 || e.EventID != "" || e.RuleID != 0 || e.Action != "" || e.Severity != "" || e.HTTPStatus < 100 || e.HTTPStatus > 999 {
				return false
			}
		case "transaction_match":
			if e.CorrelationBasis != "coraza_transaction_final_observation" || seenRules[e.RuleID] || (e.Severity != "" && severityRank(e.Severity) < 0) {
				return false
			}
			seenRules[e.RuleID] = true
			if i == 0 || first.Kind != "access" || e.RequestID == "" || e.RequestID != first.RequestID || e.IncidentID != first.IncidentID || e.Site != first.Site || e.ClientIP != first.ClientIP || !first.CorazaObserved || e.RuleID <= 0 || e.EventID != "" || e.Method != "" || e.HTTPStatus != 0 || e.Action != "" {
				return false
			}
		case "incident":
			if e.CorrelationBasis != "alert_engine_incident" || e.Severity != "" {
				return false
			}
			if len(b.Events) != 1 || e.IncidentID == "" || e.RequestID != "" || e.EventID != "" || e.Action != "threshold_reached" || e.ClientIP != "" || e.Method != "" || e.RuleID != 0 || e.HTTPStatus != 0 {
				return false
			}
		case "attack_notification":
			if e.CorrelationBasis != "alert_engine_incident" || e.Severity != "" {
				return false
			}
			if len(b.Events) != 1 || e.IncidentID == "" || e.EventID == "" || e.RequestID != "" || e.ClientIP != "" || e.Method != "" || e.RuleID != 0 || e.HTTPStatus != 0 || (e.Action != "block" && e.Action != "match") {
				return false
			}
		default:
			return false
		}
	}
	return true
}
func (h *securityHistory) addRows(b securityHistoryBatch) {
	for _, e := range b.Events {
		h.rows = append(h.rows, securityHistoryRow{e, b.Binding, b.Epoch})
	}
}
func (h *securityHistory) offer(b securityHistoryBatch) (result eventAdmission) {
	if h == nil {
		return admissionRefused
	}
	synchronousAttempt := false
	defer func() { h.queuedAdmission.recordOffer(result, synchronousAttempt) }()
	if !validSecurityHistoryBatch(b) {
		h.refused.Add(1)
		return admissionRefused
	}
	synchronous := h.syncIngress.Load()
	if synchronous {
		if !h.ingress.TryLock() {
			h.dropped.Add(1)
			return admissionRefused
		}
	} else {
		h.ingress.Lock()
	}
	defer h.ingress.Unlock()
	if h.closed {
		h.dropped.Add(1)
		return admissionRefused
	}
	if synchronous {
		synchronousAttempt = true
		result = h.appendWithAdmission(b, true)
		if result == admissionCommitted {
			h.syncCommitted.Add(1)
		}
		return result
	}
	select {
	case h.queue <- b:
		h.queuedAdmission.accepted.Add(1)
		return admissionVolatile
	default:
		h.dropped.Add(1)
		return admissionRefused
	}
}
func (h *securityHistory) run() {
	defer close(h.done)
	defer h.queuedAdmission.finished.Store(true)
	for b := range h.queue {
		result := h.appendWithAdmission(b, false)
		h.queuedAdmission.record(result)
		// Append has released its storage lock. Never call the notifier
		// while holding history storage or ingress authority.
		if b.complete != nil {
			b.complete(result)
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	// Even an empty or completely drained queue is not a receipt for the
	// retained store. Check the existing custody and visibility boundaries
	// while ownership is still held, then close both descriptors.
	st, err := h.file.Stat()
	named, ne := os.Lstat(h.path)
	if (h.state != "ready" && h.state != "capacity_refused") || !historyRuntimeAllowed(filepath.Dir(h.path)) || !h.ownsLock() || err != nil || ne != nil || !validSecurityHistoryFile(st) || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(st, named) || !sameAuditHistoryObservation(h.observed, st) || st.Size() != h.bytes || h.checkArchiveCustody() != nil || h.checkVisibilityClock() != nil {
		h.shutdownErr = errSecurityHistory
	}
	h.shutdownErr = errors.Join(h.shutdownErr, h.file.Close(), h.lock.Close())
	h.state = "closed"
}
func (h *securityHistory) stop(ctx context.Context) error {
	if h == nil {
		return nil
	}
	if err := lockCoreIngressUntil(ctx, &h.ingress); err != nil {
		return err
	}
	if !h.closed {
		h.closed = true
		close(h.queue)
	}
	h.ingress.Unlock()
	select {
	case <-h.done:
		return errors.Join(h.queuedAdmission.drainResult(), h.shutdownErr)
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (h *securityHistory) ownsLock() bool {
	st, err := h.lock.Stat()
	named, e := os.Lstat(filepath.Join(filepath.Dir(h.path), "history.lock"))
	return err == nil && e == nil && validSecurityHistoryFile(st) && validSecurityHistoryFile(named) && sameAuditHistoryObservation(st, named)
}
func (h *securityHistory) append(b securityHistoryBatch) bool {
	return h.appendWithAdmission(b, false) == admissionCommitted
}

func (h *securityHistory) appendWithAdmission(b securityHistoryBatch, nonblocking bool) eventAdmission {
	raw, err := json.Marshal(b)
	if err != nil || len(raw)+1 >= securityHistoryLine {
		h.refused.Add(1)
		return admissionRefused
	}
	raw = append(raw, '\n')
	if nonblocking {
		if !h.mu.TryLock() {
			h.refused.Add(1)
			return admissionRefused
		}
	} else {
		h.mu.Lock()
	}
	defer h.mu.Unlock()
	if h.state != "ready" || !historyRuntimeAllowed(filepath.Dir(h.path)) {
		h.refused.Add(1)
		return admissionRefused
	}
	if len(h.rows)+len(b.Events) > securityHistoryRows*securityHistorySegments || (len(h.archives)+1 == securityHistorySegments && (h.bytes+int64(len(raw)) > securityHistoryBytes || len(h.rows)-h.archivedRows+len(b.Events) > securityHistoryRows)) {
		h.state = "capacity_refused"
		h.refused.Add(1)
		return admissionRefused
	}
	st, err := h.file.Stat()
	named, e := os.Lstat(h.path)
	if !h.ownsLock() || err != nil || e != nil || !validSecurityHistoryFile(st) || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(st, named) || !sameAuditHistoryObservation(h.observed, st) || st.Size() != h.bytes {
		h.state = "uncertain"
		h.refused.Add(1)
		return admissionRefused
	}
	if h.checkArchiveCustody() != nil || h.checkVisibilityClock() != nil {
		h.state = "uncertain"
		h.refused.Add(1)
		return admissionRefused
	}
	if h.bytes+int64(len(raw)) > securityHistoryBytes || len(h.rows)-h.archivedRows+len(b.Events) > securityHistoryRows {
		if h.rotateHistory() != nil {
			h.state = "uncertain"
			h.refused.Add(1)
			return admissionRefused
		}
		st, err = h.file.Stat()
		if err != nil {
			h.state = "uncertain"
			h.refused.Add(1)
			return admissionRefused
		}
	}
	if !historyRuntimeAllowed(filepath.Dir(h.path)) {
		h.refused.Add(1)
		return admissionRefused
	}
	n, err := h.file.Write(raw)
	if err != nil || n != len(raw) || h.file.Sync() != nil {
		h.state = "uncertain"
		h.appendUncertain.Add(1)
		return admissionUncertain
	}
	after, err := observeExactAppend(h.file, h.path, st, raw)
	if err != nil || !h.ownsLock() || h.checkArchiveCustody() != nil || h.checkVisibilityClock() != nil || !historyRuntimeAllowed(filepath.Dir(h.path)) || after.Size() != h.bytes+int64(n) {
		h.state = "uncertain"
		h.appendUncertain.Add(1)
		return admissionUncertain
	}
	h.bytes += int64(n)
	h.observed = after
	h.addRows(b)
	return admissionCommitted
}

// The keys describe observed identities, not attack/request totals. Preserve
// duplicate rows; count only repeated identities with actual source IDs.
func historyIdentity(v auditSearchEvent) string {
	switch v.Kind {
	case "access":
		if v.RequestID != "" {
			return "access:" + v.RequestID
		}
	case "transaction_match":
		return "transaction:" + v.RequestID + ":" + strconv.Itoa(v.RuleID)
	case "incident":
		return "incident:" + v.IncidentID
	case "attack_notification":
		return "notification:" + v.EventID
	}
	return ""
}
func (h *securityHistory) search(ctx context.Context, q auditSearchQuery, now time.Time) (auditSearchResult, error) {
	r := auditSearchResult{Schema: auditSearchSchema, Coverage: securityHistoryCoverage, ExternalReceipt: "not_verified", SnapshotConsistency: "local_writer_locked_projection", Events: []auditSearchEvent{}, Sources: []auditSearchSource{}, Limit: q.limit, RetentionSeconds: int(outboxTTL.Seconds())}
	if h == nil || q.limit < 1 || q.limit > auditSearchMaxLimit || !h.mu.TryLock() {
		return r, errSecurityHistory
	}
	defer h.mu.Unlock()
	if (h.state != "ready" && h.state != "capacity_refused") || !historyRuntimeAllowed(filepath.Dir(h.path)) {
		return r, errSecurityHistory
	}
	st, err := h.file.Stat()
	named, e := os.Lstat(h.path)
	if !h.ownsLock() || err != nil || e != nil || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(st, named) || !sameAuditHistoryObservation(h.observed, st) || st.Size() != h.bytes {
		return r, errSecurityHistory
	}
	if h.checkArchiveCustody() != nil || ctx.Err() != nil || now.IsZero() || now.Before(h.clock.high) || h.checkVisibilityClock() != nil {
		return r, errSecurityHistory
	}
	window := outboxTTL
	if q.policyWindow {
		if q.scopeBinding != "" || q.scopeEpoch != nil || !q.masked || !q.securityHistory || q.retained || !h.retentionReady(now) {
			return r, errSecurityHistory
		}
		v := h.governance.view
		if !retentionDaysValid(v.PolicyDays) {
			return r, errSecurityHistory
		}
		window = time.Duration(v.PolicyDays) * 24 * time.Hour
		r.RetentionSeconds = int(window.Seconds())
		r.PolicyDays = v.PolicyDays
		r.PolicyHead = v.Head
	}
	health := &securityHistoryHealth{State: h.state, Bytes: h.bytes + h.archivedBytes, ByteLimit: securityHistoryBytes * securityHistorySegments, Rows: len(h.rows), RowLimit: securityHistoryRows * securityHistorySegments, Segments: len(h.archives) + 1, SegmentLimit: securityHistorySegments, ArchivedRows: h.archivedRows, ArchivedBytes: h.archivedBytes, ActiveRows: len(h.rows) - h.archivedRows, ActiveBytes: h.bytes, ActiveRowLimit: securityHistoryRows, ActiveByteLimit: securityHistoryBytes, QueueDepth: len(h.queue), QueueCapacity: securityHistoryQueue, ProcessDropped: h.dropped.Load(), ProcessRefused: h.refused.Load(), SyncIngress: h.syncIngress.Load(), ProcessSyncCommitted: h.syncCommitted.Load(), ProcessAppendUncertain: h.appendUncertain.Load(), VolatileQueueAdmission: h.queuedAdmission.view(), PhysicalDeletion: "disabled"}
	if h.archiveFirst >= 0 {
		health.ArchiveTransitionReceipts = len(h.archives) - h.archiveFirst
	}
	health.ArchiveRecoveredOnOpen = h.archiveRecovered
	r.SecurityHistory = health
	counts := map[string]int{}
	identities := map[string]bool{}
	for _, row := range h.rows {
		if ctx.Err() != nil {
			return r, errSecurityHistory
		}
		v := row.event
		if q.scopeBinding != "" && (q.scopeEpoch == nil || !validDeliveryEventID(q.scopeEpoch.id) || row.epoch != q.scopeEpoch.id || row.binding != q.scopeBinding || v.Site != q.site || (v.Kind != "access" && v.Kind != "transaction_match")) {
			continue
		}
		if q.scopeBinding == "" {
			if key := historyIdentity(v); key != "" {
				if identities[key] {
					health.DuplicateIdentityRows++
				}
				identities[key] = true
			}
			if v.Kind == "access" && v.RequestID == "" {
				health.MissingRequestIDs++
			}
		}
		if v.OccurredAt.After(now) || !now.Before(v.OccurredAt.Add(window)) {
			health.OutsideWindow++
			if v.OccurredAt.After(now) {
				health.FutureRows++
			} else {
				health.ExpiredRows++
			}
			continue
		}
		health.VisibleRows++
		counts[v.Kind]++
		if !q.matches(v) {
			continue
		}
		r.Matched++
		if q.masked {
			v.ClientIP = ""
		}
		v.Durability = "local_history_observed"
		pos := sort.Search(len(r.Events), func(i int) bool { return v.OccurredAt.After(*r.Events[i].OccurredAt) })
		if pos >= q.limit {
			continue
		}
		if len(r.Events) < q.limit {
			r.Events = append(r.Events, auditSearchEvent{})
		}
		copy(r.Events[pos+1:], r.Events[pos:len(r.Events)-1])
		r.Events[pos] = v
	}
	for _, kind := range []string{"access", "transaction_match", "incident", "attack_notification"} {
		r.Sources = append(r.Sources, auditSearchSource{Kind: kind, Available: true, SampleCount: counts[kind]})
	}
	after, err := h.file.Stat()
	named, e = os.Lstat(h.path)
	if ctx.Err() != nil || !h.ownsLock() || err != nil || e != nil || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(after, named) {
		return r, errSecurityHistory
	}
	if !historyRuntimeAllowed(filepath.Dir(h.path)) || h.advanceVisibilityClock(now) != nil || ctx.Err() != nil {
		return r, errSecurityHistory
	}
	// Reobserve event custody after the clock fsync before publishing.
	after, err = h.file.Stat()
	named, e = os.Lstat(h.path)
	if err != nil || e != nil || !h.ownsLock() || h.checkArchiveCustody() != nil || !validSecurityHistoryFile(after) || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(h.observed, after) || !sameAuditHistoryObservation(after, named) || !historyRuntimeAllowed(filepath.Dir(h.path)) {
		return r, errSecurityHistory
	}
	if q.policyWindow && (!h.retentionReady(now) || h.governance.view.Head != r.PolicyHead) {
		return r, errSecurityHistory
	}
	health.VisibilityHighWater = h.clock.high.Format(time.RFC3339Nano)
	if q.scopeBinding != "" {
		r.Coverage = "site_binding_persistent_current_runtime_only"
		r.SecurityHistory = nil
		r.Sources = r.Sources[:2]
	}
	r.Truncated = r.Matched > len(r.Events)
	if q.masked {
		r.Masking = "metadata_without_client_ip_or_actor"
	}
	return r, nil
}
func (h *securityHistory) recordAccess(e accessRec) {
	if h == nil {
		e.historyAdmission.finish(admissionRefused)
		return
	}
	at := e.At.UTC()
	v := auditSearchEvent{Kind: "access", OccurredAt: &at, Site: auditSearchLabel(e.Site), ClientIP: auditSearchIP(e.Client), Method: auditSearchMethod(e.Method), HTTPStatus: e.Status, CorazaObserved: e.Audit.CorazaObserved, SecurityBlock: e.Audit.Blocked, RulesTruncated: e.Audit.RulesTruncated}
	if validDeliveryEventID(e.Audit.RequestID) {
		v.RequestID = e.Audit.RequestID
		v.CorrelationBasis = "server_request_context"
	}
	if validDeliveryEventID(e.Audit.IncidentID) {
		v.IncidentID = e.Audit.IncidentID
	}
	b := securityHistoryBatch{Version: 1, Binding: e.AuditSiteBinding, Events: []auditSearchEvent{v}}
	if e.AuditSiteEpoch != nil && b.Binding != "" {
		b.Epoch = e.AuditSiteEpoch.id
	}
	if v.RequestID != "" && v.CorazaObserved {
		for i := 0; i < min(e.Audit.RuleCount, auditRequestRuleLimit); i++ {
			rule := e.Audit.Rules[i]
			if rule.ID <= 0 || rule.At.IsZero() {
				continue
			}
			t := rule.At.UTC()
			b.Events = append(b.Events, auditSearchEvent{Kind: "transaction_match", OccurredAt: &t, Site: v.Site, ClientIP: v.ClientIP, RequestID: v.RequestID, IncidentID: v.IncidentID, RuleID: rule.ID, Severity: auditSearchLabel(rule.Severity), RulesTruncated: v.RulesTruncated, CorrelationBasis: "coraza_transaction_final_observation"})
		}
	}
	h.offerObserved(b, e.historyAdmission)
}
func (h *securityHistory) recordIncident(site, id string, at time.Time, observations ...*historyAdmissionObservation) {
	var o *historyAdmissionObservation
	if len(observations) == 1 {
		o = observations[0]
	}
	t := at.UTC()
	h.offerObserved(securityHistoryBatch{Version: 1, Events: []auditSearchEvent{{Kind: "incident", Site: auditSearchLabel(site), IncidentID: id, OccurredAt: &t, Action: "threshold_reached", CorrelationBasis: "alert_engine_incident"}}}, o)
}
func (h *securityHistory) recordNotification(e notification, complete func(eventAdmission)) eventAdmission {
	if e.Kind != notifyAttack || e.Context == nil {
		return admissionNotApplicable
	}
	if h == nil {
		return admissionRefused
	}
	t := e.Context.EndedAt.UTC()
	return h.offer(securityHistoryBatch{Version: 1, complete: complete, Events: []auditSearchEvent{{Kind: "attack_notification", Site: auditSearchLabel(e.Context.Site), IncidentID: e.Context.IncidentID, EventID: e.EventID, OccurredAt: &t, Action: e.Context.Kind, CorrelationBasis: "alert_engine_incident"}}})
}

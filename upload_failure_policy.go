package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// E11.3: immutable per-runtime per-site policy; optional reviewed policy
// within an operator-owned startup boundary. Zero value is fail-closed, no custody.
type uploadFailureMode string

const (
	uploadBlock            uploadFailureMode = "BLOCK"
	uploadAllowUnavailable uploadFailureMode = "ALLOW_UNSCANNED_ON_UNAVAILABLE"
	uploadOutcomeHeader                      = "X-WAF-Upload-Outcome"
	uploadBlocked                            = "BLOCKED"
	uploadScanned                            = "ADMITTED_SCANNED_CLEAN"
	uploadUnscanned                          = "ADMITTED_UNSCANNED"
	uploadNoBody                             = "NO_UPLOAD"
	uploadScanSkipped      scannerVerdict    = "INTERNAL_AVAILABILITY_SKIPPED"
	quarantineMaxItems                       = 8
	quarantineMaxBytes                       = 16 << 20
	quarantineMaxTTL                         = 24 * time.Hour
)

type uploadFailurePolicy struct {
	mode       uploadFailureMode
	quarantine bool
	ttl        time.Duration
}
type uploadPolicyState struct {
	policy uploadFailurePolicy
	audit  atomic.Pointer[auditLog]
	mu     sync.Mutex
	items  map[string]*uploadQuarantineItem
	bytes  int
	store  *quarantineStore
	// Sticky process-local observation; not a historical receipt or replay authority.
	custodyEvidenceUnconfirmed atomic.Bool
}
type uploadQuarantineMeta struct {
	ID        string    `json:"id"`
	Site      string    `json:"site"`
	Bytes     int       `json:"bytes"`
	ExpiresAt time.Time `json:"expires_at"`
}
type uploadQuarantineItem struct {
	meta           uploadQuarantineMeta
	body           []byte // volatile mode only; never returned or forwarded
	timer          *time.Timer
	expires        time.Time
	created        time.Time
	digest         [32]byte // private persistent integrity observation only
	expiryReported bool
}

func newUploadPolicyGate(site string, scanner *scannerAdapter, p uploadFailurePolicy) (*uploadScanGate, error) {
	if p.mode == "" {
		p.mode = uploadBlock
	}
	if !scannerToken(site) || (p.mode != uploadBlock && p.mode != uploadAllowUnavailable) || (!p.quarantine && p.ttl != 0) || (p.quarantine && (p.ttl <= 0 || p.ttl > quarantineMaxTTL)) {
		return nil, errors.New("invalid upload failure policy")
	}
	g, err := newUploadScanGate(site, scanner)
	if err != nil {
		return nil, err
	}
	g.failure = &uploadPolicyState{policy: p, items: make(map[string]*uploadQuarantineItem)}
	return g, nil
}

// No client path, headers, filenames, hashes, engine strings or payload in audit.
// E06.1 audit may project these bounded metadata events to configured Syslog.
func (g *uploadScanGate) auditUpload(actor, action, detail string) bool {
	if g == nil || g.failure == nil {
		return false
	}
	a := g.failure.audit.Load()
	return a != nil && a.add(actor, "upload."+action, "site="+g.site+" "+detail)
}

// Aggregate management reads/probes are not attributed to the first site.
func (g *uploadScanGate) auditUploadGroup(actor, action, detail string) bool {
	if len(g.siteNames()) <= 1 {
		return g.auditUpload(actor, action, detail)
	}
	a := g.failure.audit.Load()
	return a != nil && a.add(actor, "upload."+action, "scope=configured_sites "+detail)
}
func (g *uploadScanGate) reject(w http.ResponseWriter, status int) {
	if g.failure != nil {
		g.auditUpload("(upload)", "blocked", fmt.Sprintf("status=%d", status))
		w.Header().Set(uploadOutcomeHeader, uploadBlocked)
	}
	uploadReject(w, status)
}

// Only explicitly classified availability failures can be downgraded. Do not
// downgrade refusals, partial scans, invalid metadata/coverage, scan errors,
// expired admission, malformed archives or any detected infection.
func (g *uploadScanGate) maySkipScan(r scannerResult) bool {
	if g.failure == nil || g.effectiveFailurePolicy().mode != uploadAllowUnavailable {
		return false
	}
	switch r.Reason {
	case "ENGINE_NOT_READY", "SIGNATURES_STALE", "BUSY":
		return r.Verdict == scannerUnknown
	case "HEALTH_UNAVAILABLE":
		return r.Verdict == scannerError
	}
	return false
}

type uploadInspectionKey struct{}
type uploadInspectionState struct{ skipped bool }

func (g *uploadScanGate) inspection(ctx context.Context, typ string, data []byte) (scannerVerdict, string) {
	st := &uploadInspectionState{}
	v := g.inspect(context.WithValue(ctx, uploadInspectionKey{}, st), typ, data)
	if v != scannerClean && v != uploadScanSkipped {
		return v, uploadBlocked
	}
	if st.skipped {
		return scannerUnknown, uploadUnscanned
	}
	if v != scannerClean {
		return scannerUnknown, uploadBlocked
	}
	return scannerClean, uploadScanned
}

// Quarantine only a complete captured entity with a reported infection. The
// opaque ID and size are local metadata. Durable audit intent is mandatory
// before retention; a failed store never changes the blocking decision.
func (g *uploadScanGate) quarantine(data []byte) {
	q := g.failure
	if q == nil || !g.effectiveFailurePolicy().quarantine || len(data) == 0 || len(data) > quarantineMaxBytes {
		return
	}
	id, err := newDeliveryEventID()
	if err != nil {
		q.custodyEvidenceUnconfirmed.Store(true)
		return
	}
	// Optional custody already requires durable Audit before retaining data.
	// Reserve both existing record budgets; this never changes scan rejection.
	audit := q.audit.Load()
	if audit == nil {
		q.custodyEvidenceUnconfirmed.Store(true)
		return
	}
	reservation, err := audit.reserveAuditWrites(2)
	if err != nil {
		q.custodyEvidenceUnconfirmed.Store(true)
		return
	}
	defer audit.releaseAuditWrites(reservation)
	intentID, intentErr := newDeliveryEventID()
	terminalID, terminalErr := newDeliveryEventID()
	if intentErr != nil || terminalErr != nil || intentID == terminalID || id == intentID || id == terminalID || q.audit.Load() != audit {
		q.custodyEvidenceUnconfirmed.Store(true)
		return
	}
	q.mu.Lock()
	store := q.store
	storage := "memory_only"
	if store != nil {
		storage = "persistent_local"
	}
	q.mu.Unlock()
	detail := "site=" + g.site + " id=" + id + " storage=" + storage
	intent := audit.addCapacityEntry("(upload)", "upload.quarantine_intent", detail, intentID, intentErr, reservation)
	if !intent.Durable || intent.Truncated || intent.EventID != intentID || intent.User != "(upload)" || intent.Action != "upload.quarantine_intent" || intent.Detail != detail {
		q.custodyEvidenceUnconfirmed.Store(true)
		return
	}
	// One terminal attempt for each confirmed intent, including a known refusal.
	// Record only metadata; never expose entity contents or their digest.
	terminal := func(action, outcome string) {
		terminalDetail := detail + " intent=" + intentID + " outcome=" + outcome
		entry := audit.addCapacityEntry("(upload)", "upload."+action, terminalDetail, terminalID, terminalErr, reservation)
		if !entry.Durable || entry.Truncated || entry.EventID != terminalID || entry.User != "(upload)" || entry.Action != "upload."+action || entry.Detail != terminalDetail {
			q.custodyEvidenceUnconfirmed.Store(true)
		}
	}
	q.mu.Lock()
	if q.audit.Load() != audit || q.store != store {
		q.mu.Unlock()
		terminal("quarantine_refused", "custody_context_changed")
		return
	}
	if q.store != nil && q.store.faulted {
		q.mu.Unlock()
		terminal("quarantine_refused", "storage")
		return
	}
	if len(q.items) >= quarantineMaxItems || len(data) > quarantineMaxBytes-q.bytes || q.items[id] != nil {
		q.mu.Unlock()
		terminal("quarantine_refused", "capacity")
		return
	}
	now := time.Now()
	expires := now.Add(g.effectiveFailurePolicy().ttl)
	item := &uploadQuarantineItem{meta: uploadQuarantineMeta{ID: id, Site: g.site, Bytes: len(data), ExpiresAt: expires.UTC()}, expires: expires, created: now.UTC()}
	var storeErr error
	if q.store != nil {
		var published bool
		published, storeErr = q.store.put(item, data)
		if !published {
			q.mu.Unlock()
			terminal("quarantine_refused", "storage")
			return
		}
	} else {
		item.body = append([]byte(nil), data...)
	}
	q.items[id] = item
	q.bytes += item.meta.Bytes
	item.timer = time.AfterFunc(time.Until(item.expires), func() { g.expireQuarantine(id, item) })
	q.mu.Unlock()
	if storeErr != nil {
		terminal("quarantine_uncertain", "storage_unconfirmed")
		return
	}
	if storage == "memory_only" {
		terminal("quarantined", "volatile_retention_observed")
	} else {
		terminal("quarantined", "persistent_local_retention_confirmed")
	}
}

// Logical deletion and best-effort zeroing of the owned copy only. No claim
// about GC, OS swap, crash dumps, scanner copies or physical media erasure.
func (q *uploadPolicyState) removeLocked(id string, item *uploadQuarantineItem) error {
	if q.store != nil {
		if err := q.store.remove(item); err != nil {
			return err
		}
	}
	if item.timer != nil {
		item.timer.Stop()
	}
	q.bytes -= item.meta.Bytes
	clear(item.body)
	item.body = nil
	delete(q.items, id)
	return nil
}
func (g *uploadScanGate) expireQuarantine(id string, item *uploadQuarantineItem) {
	q := g.failure
	q.mu.Lock()
	if q.items[id] != item {
		q.mu.Unlock()
		return
	}
	if delay := time.Until(item.expires); delay > 0 {
		item.timer.Reset(delay)
		q.mu.Unlock()
		return
	}
	if err := q.removeLocked(id, item); err != nil {
		// Keep accounting and retry only the original expiry, never extend it.
		item.timer.Reset(time.Minute)
		report := !item.expiryReported
		item.expiryReported = true
		q.mu.Unlock()
		if report {
			if !g.auditUpload("(upload)", "quarantine_expiry_unavailable", "id="+id) {
				q.custodyEvidenceUnconfirmed.Store(true)
			}
		}
		return
	}
	q.mu.Unlock()
	// TTL deletion must not be prevented by unavailable audit storage.
	if !g.auditUpload("(upload)", "quarantine_expired", "id="+id) {
		q.custodyEvidenceUnconfirmed.Store(true)
	}
}

// Recovered items retain their original absolute expiry, including overdue
// items. Existing audited management initialization arms each timer once.
func (g *uploadScanGate) startQuarantineTimers() {
	q := g.failure
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.store == nil {
		return
	}
	for id, item := range q.items {
		if item.timer != nil {
			continue
		}
		owner := g.forSite(item.meta.Site)
		if owner == nil {
			q.store.faulted = true
			continue
		}
		item.timer = time.AfterFunc(time.Until(item.expires), func() { owner.expireQuarantine(id, item) })
	}
}
func (g *uploadScanGate) quarantineStorageStatus() map[string]any {
	q := g.failure
	q.mu.Lock()
	defer q.mu.Unlock()
	mode := "MEMORY"
	fault := false
	if q.store != nil {
		mode = "DURABLE_LOCAL"
		if q.store.check() != nil {
			q.store.faulted = true
		}
		fault = q.store.faulted
	}
	return map[string]any{"mode": mode, "faulted": fault, "retained_items": len(q.items), "retained_bytes": q.bytes, "max_items": quarantineMaxItems, "max_bytes": quarantineMaxBytes, "custody_evidence_unconfirmed_this_process": q.custodyEvidenceUnconfirmed.Load()}
}
func (g *uploadScanGate) quarantineList() []uploadQuarantineMeta {
	out := make([]uploadQuarantineMeta, 0)
	if g == nil || g.failure == nil {
		return out
	}
	q := g.failure
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	for _, item := range q.items {
		if now.Before(item.expires) {
			out = append(out, item.meta)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
func (g *uploadScanGate) deleteQuarantine(actor, id string) int {
	return g.deleteQuarantineAuthorized(actor, id, func() bool { return true })
}

// Reserve existing durable Audit capacity for this already-supported explicit
// management operation. Expiry retains its independent original TTL authority.
// No new deletion route, data disclosure, or cross-restart execution inference.
func (g *uploadScanGate) deleteQuarantineAuthorized(actor, id string, authorized func() bool) int {
	if g == nil || g.failure == nil || !g.failure.policy.quarantine || !validDeliveryEventID(id) || authorized == nil {
		return http.StatusNotFound
	}
	q := g.failure
	q.mu.Lock()
	item := q.items[id]
	live := item != nil && time.Now().Before(item.expires)
	var owner *uploadScanGate
	if live {
		owner = g.forSite(item.meta.Site)
	}
	storage := "memory_only"
	if q.store != nil {
		storage = "persistent_local"
	}
	q.mu.Unlock()
	if !live || owner == nil {
		return http.StatusNotFound
	}
	audit := q.audit.Load()
	if audit == nil || !authorized() {
		return http.StatusServiceUnavailable
	}
	reservation, err := audit.reserveAuditWrites(2)
	if err != nil {
		return http.StatusServiceUnavailable
	}
	defer audit.releaseAuditWrites(reservation)
	intentID, intentErr := newDeliveryEventID()
	terminalID, terminalErr := newDeliveryEventID()
	if intentErr != nil || terminalErr != nil || !validDeliveryEventID(intentID) || !validDeliveryEventID(terminalID) || intentID == terminalID || !authorized() || q.audit.Load() != audit {
		return http.StatusServiceUnavailable
	}
	detail := "site=" + owner.site + " id=" + id + " storage=" + storage
	intent := audit.addCapacityEntry(actor, "upload.quarantine_delete_intent", detail, intentID, intentErr, reservation)
	if !intent.Durable || intent.Truncated || intent.EventID != intentID || intent.Detail != detail {
		return http.StatusServiceUnavailable
	}
	status := http.StatusNotFound
	action, outcome := "upload.quarantine_delete_not_performed", "object_no_longer_eligible"
	if !authorized() || q.audit.Load() != audit {
		status, outcome = http.StatusForbidden, "authorization_or_audit_changed"
	} else {
		q.mu.Lock()
		if q.items[id] == item && time.Now().Before(item.expires) {
			if err := q.removeLocked(id, item); err != nil {
				status, action, outcome = http.StatusServiceUnavailable, "upload.quarantine_delete_uncertain", "storage_unconfirmed"
			} else {
				status, action, outcome = http.StatusNoContent, "upload.quarantine_deleted", "local_removal_confirmed"
			}
		}
		q.mu.Unlock()
	}
	terminalDetail := detail + " intent=" + intentID + " outcome=" + outcome
	terminal := audit.addCapacityEntry(actor, action, terminalDetail, terminalID, terminalErr, reservation)
	if !terminal.Durable || terminal.Truncated || terminal.EventID != terminalID || terminal.Detail != terminalDetail {
		return http.StatusServiceUnavailable
	}
	return status
}

// Feedback is an admission decision, not an assertion of backend delivery or
// HTTP success. Override upstream attempts to supply the reserved header.
type uploadOutcomeWriter struct {
	http.ResponseWriter
	outcome string
	final   bool
}

func (w *uploadOutcomeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *uploadOutcomeWriter) reserveHeader() {
	h := w.Header()
	for k := range h {
		if strings.EqualFold(k, uploadOutcomeHeader) || strings.EqualFold(k, http.TrailerPrefix+uploadOutcomeHeader) {
			delete(h, k)
		}
	}
	trailers := h.Values("Trailer")
	h.Del("Trailer")
	for _, line := range trailers {
		for _, key := range strings.Split(line, ",") {
			key = strings.TrimSpace(key)
			if key != "" && !strings.EqualFold(key, uploadOutcomeHeader) && !strings.EqualFold(key, "Cache-Control") {
				h.Add("Trailer", key)
			}
		}
	}
	h.Set(uploadOutcomeHeader, w.outcome)
	h.Set("Cache-Control", "no-store")
}
func (w *uploadOutcomeWriter) WriteHeader(status int) {
	if w.final {
		return
	}
	w.reserveHeader()
	if status >= 200 {
		w.final = true
	} else {
		w.Header().Del(uploadOutcomeHeader)
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *uploadOutcomeWriter) Write(b []byte) (int, error) {
	if !w.final {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}
func (w *uploadOutcomeWriter) FlushError() error {
	if !w.final {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// E05.2 global named MFA only. No raw bytes or read/download/restore route.
// The read view is metadata, not a mechanism for changing site policy.
func (a *adminServer) handleUploadQuarantine(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.reviewIdentity(r, roleReviewer) {
		http.Error(w, "named global OIDC MFA reviewer required", http.StatusForbidden)
		return
	}
	g := a.srv.uploadGate
	if g == nil || g.failure == nil {
		writeJSON(w, map[string]any{"configured": false, "quarantine_enabled": false, "items": []uploadQuarantineMeta{}})
		return
	}
	if !g.auditUploadGroup(who(r).user, "quarantine_list", "metadata_only=true") {
		http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
		return
	}
	site := g.site
	if len(g.siteNames()) > 1 {
		site = ""
	}
	rt := a.srv.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", http.StatusServiceUnavailable)
		return
	}
	base, err := json.Marshal(rt.cfg)
	if err != nil {
		http.Error(w, "configuration unavailable", http.StatusServiceUnavailable)
		return
	}
	policies := uploadPolicyInventory(rt.cfg)
	for i := range policies {
		site := g.forSite(policies[i].Site)
		if site == nil || site.drain == nil {
			policies[i].AdmissionHeld = true
			continue
		}
		policies[i].AdmissionHeld, policies[i].ActiveRequests = site.drain.observe()
	}
	writeJSON(w, map[string]any{"review_managed": rt.cfg.UploadScanning != nil && rt.cfg.UploadScanning.ReviewManaged, "base_sha256": reviewHash(base), "site_policies": policies, "configured": true, "site": site, "sites": g.siteNames(), "failure_mode": g.failure.policy.mode, "quarantine_enabled": g.failure.policy.quarantine, "ttl_ns": int64(g.failure.policy.ttl), "max_bytes": g.scanner.maxBytes, "storage": g.quarantineStorageStatus(), "items": g.quarantineList()})
}
func (a *adminServer) handleUploadQuarantineDelete(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.reviewIdentity(r, roleAdmin) {
		http.Error(w, "named global OIDC MFA admin required", http.StatusForbidden)
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if !reviewJSON(w, r, &req, 1024) {
		return
	}
	if !validDeliveryEventID(req.ID) {
		http.Error(w, "invalid quarantine ID", http.StatusBadRequest)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.reviewIdentity(r, roleAdmin) {
		http.Error(w, "named global OIDC MFA admin required", http.StatusForbidden)
		return
	}
	status := a.srv.uploadGate.deleteQuarantineAuthorized(who(r).user, req.ID, func() bool {
		return r.Context().Err() == nil && a.reviewIdentity(r, roleAdmin)
	})
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	if status == http.StatusServiceUnavailable {
		http.Error(w, "quarantine deletion or audit outcome unavailable; refresh metadata without retry", status)
		return
	}
	http.Error(w, "quarantine deletion unavailable", status)
}

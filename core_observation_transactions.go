package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"
)

// Extends the existing core recovery marker protocol to the three retained
// observation snapshots. The marker is embedded in the original state file,
// not in an independently managed journal. The complete bounded predecessor
// stays available until the explicit terminal or recovery disposition.
type observationStorePending struct {
	Phase     string          `json:"phase"`
	Actor     string          `json:"actor"`
	IntentID  string          `json:"intent_id"`
	Kind      string          `json:"kind"`
	TargetSHA string          `json:"target_sha256"`
	BaseSHA   string          `json:"base_sha256"`
	ResultSHA string          `json:"result_sha256"`
	Base      json.RawMessage `json:"predecessor"`
}

func observationStoreFamily(name string) string {
	switch name {
	case "api-operations.json":
		return "api_operation_management"
	case "api-sequence.json":
		return "api_sequence_management"
	case "api-object-locators.json":
		return "api_locator_management"
	default:
		return ""
	}
}
// haObservationSyncedStore names the HA-synced decision store for an
// observation file ("" when its decisions do not sync).
func haObservationSyncedStore(name string) string {
	switch name {
	case "api-object-locators.json":
		return "object_locator_overrides"
	case "api-sequence.json":
		return "sequence_decisions"
	}
	return ""
}
func observationStoreVersions(name string) (int, int) {
	switch name {
	case "api-operations.json":
		return apiOperationsStateVersion, apiOperationsPendingVersion
	case "api-sequence.json":
		return sequenceStateVersion, sequencePendingVersion
	case "api-object-locators.json":
		return objectLocatorStateVersion, objectLocatorPendingVersion
	default:
		return -1, -1
	}
}
func validObservationKind(name, kind string) bool {
	switch name {
	case "api-operations.json":
		return kind == "ignore" || kind == "reclassify"
	case "api-sequence.json":
		return kind == "mode" || kind == "relearn" || kind == "exception_create" || kind == "exception_delete"
	case "api-object-locators.json":
		return kind == "override_upsert" || kind == "override_delete"
	}
	return false
}
func (p observationStorePending) intentDetail() string {
	return fmt.Sprintf("kind=%s target=%s base=%s candidate=%s", p.Kind, p.TargetSHA, p.BaseSHA, p.ResultSHA)
}
func (p observationStorePending) terminalDetail() string {
	return p.intentDetail() + " intent=" + p.IntentID + " result=" + p.ResultSHA
}

// Canonical typed clean image; version, saved time and every retained row
// participate in the digest. The pending marker is excluded, not the data.
func observationCleanImage(name string, value any) ([]byte, error) {
	version, _ := observationStoreVersions(name)
	switch v := value.(type) {
	case apiOperationsStateFile:
		if name != "api-operations.json" || v.Saved.IsZero() {
			return nil, errInvestigationUncertain
		}
		v.Version, v.Pending = version, nil
		return json.Marshal(v)
	case sequenceStateFile:
		if name != "api-sequence.json" || v.Saved.IsZero() {
			return nil, errInvestigationUncertain
		}
		v.Version, v.Pending = version, nil
		return json.Marshal(v)
	case objectLocatorStateFile:
		if name != "api-object-locators.json" || v.Saved.IsZero() {
			return nil, errInvestigationUncertain
		}
		v.Version, v.Pending = version, nil
		return json.Marshal(v)
	default:
		return nil, errInvestigationUncertain
	}
}
func decodeObservationImage(name string, raw []byte) ([]byte, int, *observationStorePending, error) {
	var value any
	var version int
	var p *observationStorePending
	switch name {
	case "api-operations.json":
		var v apiOperationsStateFile
		if json.Unmarshal(raw, &v) != nil {
			return nil, 0, nil, errInvestigationUncertain
		}
		value, version, p = v, v.Version, v.Pending
	case "api-sequence.json":
		var v sequenceStateFile
		if json.Unmarshal(raw, &v) != nil {
			return nil, 0, nil, errInvestigationUncertain
		}
		value, version, p = v, v.Version, v.Pending
	case "api-object-locators.json":
		var v objectLocatorStateFile
		if json.Unmarshal(raw, &v) != nil {
			return nil, 0, nil, errInvestigationUncertain
		}
		value, version, p = v, v.Version, v.Pending
	default:
		return nil, 0, nil, errInvestigationUncertain
	}
	clean, e := observationCleanImage(name, value)
	return clean, version, p, e
}
func validateObservationStorePending(name string, version int, p *observationStorePending, value any) error {
	cleanVersion, pendingVersion := observationStoreVersions(name)
	if p == nil {
		if version == pendingVersion {
			return errInvestigationUncertain
		}
		return nil
	}
	if cleanVersion < 0 || version != pendingVersion || !validPolicyReviewActor(p.Actor) || !validDeliveryEventID(p.IntentID) ||
		!validObservationKind(name, p.Kind) || !scopeDigest(p.TargetSHA) || !scopeDigest(p.BaseSHA) || !scopeDigest(p.ResultSHA) || p.BaseSHA == p.ResultSHA ||
		(p.Phase != "reserved" && p.Phase != "published") || len(p.Base) == 0 || len(p.Base) > packageAPIStateMax {
		return errInvestigationUncertain
	}
	// Reject a nested pending image before invoking the existing typed decoder.
	base, bv, bp, e := decodeObservationImage(name, p.Base)
	if e != nil || bv != cleanVersion || bp != nil || reviewHash(base) != p.BaseSHA || packageDecodeAPIState(name, p.Base) != nil || validateCapturedMapIdentities(name, base) != nil {
		return errInvestigationUncertain
	}
	clean, e := observationCleanImage(name, value)
	if e != nil || packageDecodeAPIState(name, clean) != nil || validateCapturedMapIdentities(name, clean) != nil {
		return errInvestigationUncertain
	}
	expected := p.BaseSHA
	if p.Phase == "published" {
		expected = p.ResultSHA
	}
	if reviewHash(clean) != expected {
		return errInvestigationUncertain
	}
	return nil
}
func observationMarkedImage(name string, clean []byte, p *observationStorePending) ([]byte, error) {
	if p == nil {
		return clean, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(clean, &fields) != nil {
		return nil, errInvestigationUncertain
	}
	_, version := observationStoreVersions(name)
	if version < 0 {
		return nil, errInvestigationUncertain
	}
	fields["version"], _ = json.Marshal(version)
	marker, e := json.Marshal(p)
	if e != nil {
		return nil, e
	}
	fields["pending"] = marker
	return json.Marshal(fields)
}
func observationImagePreflight(name string, raw []byte) error {
	if len(raw) > packageAPIStateMax || packageDecodeAPIState(name, raw) != nil {
		return errInvestigationUncertain
	}
	encoded, e := json.MarshalIndent(json.RawMessage(raw), "", "  ")
	if e != nil || len(encoded) > packageAPIStateMax {
		return errInvestigationUncertain
	}
	return nil
}
func observationCompactEqual(a, b []byte) bool {
	var ca, cb bytes.Buffer
	return json.Compact(&ca, a) == nil && json.Compact(&cb, b) == nil && bytes.Equal(ca.Bytes(), cb.Bytes())
}
func confirmObservationImage(configPath, name string, expected []byte) error {
	return confirmPublishedCoreState(apiSecurityStatePath(configPath, name), func(raw []byte) bool { return observationCompactEqual(raw, expected) })
}
func writeObservationImage(configPath, name string, raw []byte) error {
	return atomicWriteJSONMode(apiSecurityStatePath(configPath, name), json.RawMessage(raw), true, packageAPIStateMax)
}

// The existing saveMu is the sole local writer boundary for these observation stores.
// Record the bytes actually decoded at startup; never adopt a later disk image
// as a predecessor merely because it parses. An empty digest admits only absence.
func readSettledObservationState(configPath, name string, value any) (string, error) {
	raw, e := packageReadState(apiSecurityStatePath(configPath, name), packageAPIStateMax, false)
	if os.IsNotExist(e) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	if e = packageDecodeAPIState(name, raw); e != nil {
		return "", e
	}
	if e = json.Unmarshal(raw, value); e != nil {
		return "", e
	}
	return reviewHash(raw), nil
}

func confirmSettledObservationPredecessor(configPath, name, digest string) error {
	path := apiSecurityStatePath(configPath, name)
	if digest == "" {
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			return nil
		}
		return errInvestigationUncertain
	}
	if !scopeDigest(digest) {
		return errInvestigationUncertain
	}
	return confirmPublishedCoreState(path, func(raw []byte) bool {
		var header struct {
			Pending *observationStorePending `json:"pending"`
		}
		return json.Unmarshal(raw, &header) == nil && header.Pending == nil && reviewHash(raw) == digest
	})
}

// Confirm the exact bytes produced by the existing atomic writer. No alternate
// file or new format is introduced. Caller keeps the current save lock held.
func confirmSettledObservationWrite(configPath, name string, raw []byte) (string, error) {
	encoded, e := json.MarshalIndent(json.RawMessage(raw), "", "  ")
	if e != nil {
		return "", e
	}
	if e = confirmPublishedCoreState(apiSecurityStatePath(configPath, name), func(v []byte) bool { return bytes.Equal(v, encoded) }); e != nil {
		return "", e
	}
	return reviewHash(encoded), nil
}

func saveSettledObservation(configPath, name string, raw []byte, digest *string, fence *bool, authorize func() bool) error {
	if digest == nil || fence == nil || *fence || observationImagePreflight(name, raw) != nil {
		return errInvestigationUncertain
	}
	if e := confirmSettledObservationPredecessor(configPath, name, *digest); e != nil {
		*fence = true
		return e
	}
	if authorize != nil && !authorize() {
		return errInvestigationConflict
	}
	if e := writeObservationImage(configPath, name, raw); e != nil {
		// Do not infer from a failed write that the old bytes are still authoritative.
		if errors.Is(e, errStateDirectorySync) || confirmSettledObservationPredecessor(configPath, name, *digest) != nil {
			*fence = true
		}
		return e
	}
	next, e := confirmSettledObservationWrite(configPath, name, raw)
	if e != nil {
		*fence = true
		return e
	}
	*digest = next
	return nil
}

// Distinguish a verified, settled predecessor which is not current from an
// uncertain transaction. This error is returned only before reserving intent.
var errObservationPredecessorNotCurrent = errors.New("settled observation predecessor does not match current state")

// Match a settled persisted image against the detached current predecessor.
// The saved timestamp is not part of the observation payload comparison. The
// full canonical persisted image (including its actual saved time) becomes the
// retained predecessor. A payload difference alone does not prove autosave lag;
// callers must independently establish the last confirmed file lineage.
func observationManagementPredecessor(configPath, name string, base []byte, mismatchFence *bool) ([]byte, []byte, error) {
	path := apiSecurityStatePath(configPath, name)
	raw, err := packageReadState(path, packageAPIStateMax, false)
	if err != nil {
		*mismatchFence = true
		return nil, nil, errInvestigationUncertain
	}
	clean, _, marker, err := decodeObservationImage(name, raw)
	if err != nil || marker != nil || packageDecodeAPIState(name, raw) != nil || validateCapturedMapIdentities(name, clean) != nil {
		*mismatchFence = true
		return nil, nil, errInvestigationUncertain
	}
	// Even a nonmatching but otherwise valid settled image must be confirmed
	// before reporting a pre-intent conflict. An unowned, changing or
	// unobservable file is not evidence of ordinary autosave lag.
	if confirmPublishedCoreState(path, func(v []byte) bool { return bytes.Equal(v, raw) }) != nil {
		*mismatchFence = true
		return nil, nil, errInvestigationUncertain
	}
	var current, retained map[string]json.RawMessage
	if json.Unmarshal(base, &current) != nil || json.Unmarshal(clean, &retained) != nil {
		return nil, nil, errInvestigationUncertain
	}
	delete(current, "saved")
	delete(retained, "saved")
	a, ae := json.Marshal(current)
	b, be := json.Marshal(retained)
	if ae != nil || be != nil {
		return nil, nil, errInvestigationUncertain
	}
	if !bytes.Equal(a, b) {
		return nil, nil, errObservationPredecessorNotCurrent
	}
	return clean, raw, nil
}

// Callers own the existing save and state locks. No live candidate is adopted
// until the exact published image has been observed. On ambiguous publication
// retain the last known runtime phase; a mismatching disk phase is not replayed.
// The admitted restorative observation actions require an exact settled predecessor, checkpointed
// only from the current observation state under the existing writer locks.
func commitObservationImage(configPath, name, kind, target, actor string, base, candidate []byte, pending **observationStorePending, mismatchFence *bool, settledSHA *string, publish func(), audit func(string, string, string) auditEntry, authorize func() bool) error {
	family := observationStoreFamily(name)
	if family == "" || configPath == "" || pending == nil || *pending != nil || mismatchFence == nil || *mismatchFence || publish == nil || audit == nil || authorize == nil || !authorize() || !validPolicyReviewActor(actor) {
		return errInvestigationConflict
	}
	if observationImagePreflight(name, base) != nil || observationImagePreflight(name, candidate) != nil {
		return errInvestigationUncertain
	}
	if bytes.Equal(base, candidate) {
		return errInvestigationConflict
	} // no new durable operation or invented receipt
	// Reuse the original settled Store image for predecessor custody. This
	// condition is applied only to the currently admitted restorative action kinds.
	var predecessorRaw []byte
	if kind == "ignore" || kind == "mode" || (name == "api-sequence.json" && kind == "exception_delete") ||
		(name == "api-object-locators.json" && (kind == "override_delete" || kind == "override_upsert")) {
		var err error
		// Require the disk to be the last independently confirmed settled image.
		// If its payload lags in-memory observation, save the current predecessor
		// with the existing writer before creating any management Intent.
		if settledSHA == nil || *settledSHA == "" {
			return errObservationPredecessorNotCurrent
		}
		if confirmSettledObservationPredecessor(configPath, name, *settledSHA) != nil {
			*mismatchFence = true
			return errInvestigationUncertain
		}
		current := base
		base, predecessorRaw, err = observationManagementPredecessor(configPath, name, current, mismatchFence)
		if errors.Is(err, errObservationPredecessorNotCurrent) && !*mismatchFence {
			// Only the current settled observation is saved here, not the candidate.
			// Intent and marker capacity are independently validated below.
			if !authorize() {
				return errInvestigationConflict
			}
			if err = saveSettledObservation(configPath, name, current, settledSHA, mismatchFence, authorize); err != nil {
				return err
			}
			if !authorize() {
				return errInvestigationConflict
			}
			base, predecessorRaw, err = observationManagementPredecessor(configPath, name, current, mismatchFence)
		}
		if err != nil {
			return err
		}
		if reviewHash(predecessorRaw) != *settledSHA {
			*mismatchFence = true
			return errInvestigationUncertain
		}
	}
	id, e := newDeliveryEventID()
	if e != nil || !validDeliveryEventID(id) {
		return errInvestigationUncertain
	}
	p := &observationStorePending{Phase: "reserved", Actor: actor, IntentID: id, Kind: kind, TargetSHA: reviewHash([]byte(target)), BaseSHA: reviewHash(base), ResultSHA: reviewHash(candidate), Base: append(json.RawMessage(nil), base...)}
	next := *p
	next.Phase = "published"
	reserved, e := observationMarkedImage(name, base, p)
	if e != nil {
		return e
	}
	published, e := observationMarkedImage(name, candidate, &next)
	if e != nil {
		return e
	}
	if observationImagePreflight(name, reserved) != nil || observationImagePreflight(name, published) != nil || !authorize() {
		return errInvestigationConflict
	}
	if predecessorRaw != nil && confirmPublishedCoreState(apiSecurityStatePath(configPath, name), func(v []byte) bool { return bytes.Equal(v, predecessorRaw) }) != nil {
		*mismatchFence = true
		return errInvestigationUncertain
	}
	if !authorize() {
		return errInvestigationConflict
	}
	*pending = p
	if e = writeObservationImage(configPath, name, reserved); e != nil {
		// A failed write is not proof that the predecessor remains present.
		// Release the reservation only for a pre-rename failure with the
		// exact, independently confirmed original image. Otherwise retain
		// the fence; neither autosave nor the caller may infer cancellation.
		if !errors.Is(e, errStateDirectorySync) && predecessorRaw != nil &&
			confirmPublishedCoreState(apiSecurityStatePath(configPath, name), func(v []byte) bool { return bytes.Equal(v, predecessorRaw) }) == nil {
			*pending = nil
		} else {
			*mismatchFence = true
		}
		return e
	}
	if confirmObservationImage(configPath, name, reserved) != nil || !authorize() {
		return errInvestigationUncertain
	}
	intent := audit(family+".intent", p.intentDetail(), id)
	if intent.User != actor || intent.EventID != id || !validReceiptAudit(intent, family+".intent", p.intentDetail()) || !authorize() {
		return errInvestigationUncertain
	}
	if confirmObservationImage(configPath, name, reserved) != nil || !authorize() {
		return errInvestigationUncertain
	}
	if e = writeObservationImage(configPath, name, published); e != nil {
		return e
	}
	if confirmObservationImage(configPath, name, published) != nil {
		return errInvestigationUncertain
	}
	*pending = &next
	publish()
	terminal := audit(family+".committed", next.terminalDetail(), "")
	if terminal.User != actor || terminal.EventID == id || !validReceiptAudit(terminal, family+".committed", next.terminalDetail()) {
		return errInvestigationUncertain
	}
	if confirmObservationImage(configPath, name, published) != nil {
		return errInvestigationUncertain
	}
	if e = writeObservationImage(configPath, name, candidate); e != nil {
		return e
	}
	if confirmObservationImage(configPath, name, candidate) != nil {
		return errInvestigationUncertain
	}
	if settledSHA != nil {
		digest, err := confirmSettledObservationWrite(configPath, name, candidate)
		if err != nil {
			*mismatchFence = true
			return errInvestigationUncertain
		}
		*settledSHA = digest
	}
	*pending = nil
	return nil
}

// Existing global Reviewer lane, original apply/HOLD/HA authority and two-slot
// durable Audit reservation. No new route, delegation or policy authority.
func (a *adminServer) runObservationManagement(w http.ResponseWriter, r *http.Request, store string, run func(string, func(string, string, string) auditEntry, func() bool) (any, error)) (any, bool) {
	oidcHeaders(w)
	if a == nil || a.srv == nil || a.audit == nil || !a.apiGovernanceIdentity(r, roleReviewer) {
		http.Error(w, "forbidden or unavailable", 403)
		return nil, false
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	actor := policyReviewActor(who(r))
	authorize := func() bool {
		return r.Context().Err() == nil && a.apiGovernanceIdentity(r, roleReviewer) && policyReviewActor(who(r)) == actor && a.coreStoreReady(store)
	}
	if !authorize() {
		http.Error(w, "management unavailable", 503)
		return nil, false
	}
	reservation, e := a.audit.reserveAuditWrites(2)
	if e != nil {
		http.Error(w, "audit capacity unavailable", 503)
		return nil, false
	}
	defer a.audit.releaseAuditWrites(reservation)
	result, e := run(actor, func(action, detail, id string) auditEntry {
		var idErr error
		if id == "" {
			id, idErr = newDeliveryEventID()
		}
		return a.audit.addCapacityEntry(actor, action, detail, id, idErr, reservation)
	}, authorize)
	if errors.Is(e, errObservationPredecessorNotCurrent) {
		http.Error(w, "No management intent was reserved: the verified saved observation does not match current state. Inspect the inventory and persistence status before submitting again.", http.StatusConflict)
		return nil, false
	}
	if e != nil {
		http.Error(w, "mutation refused or uncertain; retain evidence before retry", 503)
		return nil, false
	}
	if !authorize() {
		http.Error(w, "result withheld; inspect state with current authority", 403)
		return nil, false
	}
	return result, true
}

// Exact recovery integration. The fixed investigation recovery selector
// exposes explicit predecessor cancellation, published-state observation,
// or original-terminal reconciliation through the existing recovery authority.
// Existing recoverCoreMarker performs the retained Audit
// scan, exact disposition, identity and cross-store intent uniqueness checks.
// Clearing custody never reapplies a management command or replaces newer
// runtime observations. The retained on-disk phase must match the last known
// adopted phase (or an exact clean image with a prior recovery receipt).
func (a *adminServer) reconcileObservationImage(ctx context.Context, name, reviewer, intent, baseSHA, resultSHA string, acceptPrepared, acceptPublished bool, pending **observationStorePending, mismatchFence *bool, settledSHA *string, authorize func() bool) (bool, error) {
	if pending == nil || mismatchFence == nil || a == nil || a.srv == nil || authorize == nil {
		return false, errInvestigationUncertain
	}
	family := observationStoreFamily(name)
	if family == "" {
		return false, errInvestigationUncertain
	}
	raw, readErr := packageReadState(apiSecurityStatePath(a.srv.configPath, name), packageAPIStateMax, false)
	if readErr != nil || packageDecodeAPIState(name, raw) != nil {
		// A genuinely absent, never-persisted store has no observed recovery
		// evidence. Any other unreadable image must not be overwritten by autosave.
		if *pending != nil || !os.IsNotExist(readErr) {
			*mismatchFence = true
		}
		return false, errInvestigationUncertain
	}
	cleanDisk, version, disk, decErr := decodeObservationImage(name, raw)
	if decErr != nil {
		*mismatchFence = true
		return false, errInvestigationUncertain
	}
	cv, pv := observationStoreVersions(name)
	rtPending := *pending
	// Determine the authoritative marker identity from runtime or valid on-disk marker.
	eff := rtPending
	if disk != nil {
		if version != pv {
			return false, errInvestigationUncertain
		}
		// Any valid disk marker that is not the exact last adopted runtime
		// marker must retain the existing restart fence even if recovery
		// subsequently refuses. Autosave cannot overwrite this evidence.
		if rtPending == nil || investigationHash(rtPending) != investigationHash(disk) {
			*mismatchFence = true
		}
		if rtPending != nil && (rtPending.IntentID != disk.IntentID || rtPending.BaseSHA != disk.BaseSHA || rtPending.ResultSHA != disk.ResultSHA || rtPending.Actor != disk.Actor || rtPending.Kind != disk.Kind || rtPending.TargetSHA != disk.TargetSHA || !bytes.Equal(rtPending.Base, disk.Base)) {
			return false, errInvestigationUncertain
		}
		eff = disk
	} else if rtPending == nil || version != cv {
		return false, errInvestigationUncertain
	}
	if eff == nil || eff.IntentID != intent || (acceptPrepared && baseSHA != eff.BaseSHA) || (!acceptPrepared && resultSHA != eff.ResultSHA) {
		return false, errInvestigationUncertain
	}
	if acceptPrepared {
		if eff.Phase != "reserved" {
			return false, errInvestigationUncertain
		}
	} else if eff.Phase != "published" {
		return false, errInvestigationUncertain
	}
	var retained []byte
	observe := func() (bool, error) {
		cleanState := false
		e := confirmPublishedCoreState(apiSecurityStatePath(a.srv.configPath, name), func(observed []byte) bool {
			// Bind both audit observations to the original complete image, not
			// merely its projected clean digest or intent ID.
			if !bytes.Equal(raw, observed) {
				return false
			}
			clean, ver, d, e := decodeObservationImage(name, observed)
			if e != nil {
				return false
			}
			want := eff.BaseSHA
			if eff.Phase == "published" {
				want = eff.ResultSHA
			}
			if reviewHash(clean) != want {
				return false
			}
			if d != nil {
				if ver != pv || investigationHash(d) != investigationHash(eff) {
					return false
				}
			} else {
				if ver != cv {
					return false
				}
				cleanState = true
			}
			retained = clean
			return true
		})
		if e != nil {
			*mismatchFence = true
		}
		return cleanState, e
	}
	clean, e := a.recoverCoreMarker(ctx, reviewer, eff.Actor, eff.IntentID, family, eff.intentDetail(), eff.terminalDetail(), eff.Phase, eff.BaseSHA, eff.ResultSHA, acceptPrepared, acceptPublished, observe, authorize)
	if e != nil || !authorize() || len(retained) == 0 {
		return false, errInvestigationUncertain
	}
	// Re-observe immediately before clearing the marker. The existing store
	// lock is the local writer boundary; this is not a filesystem CAS.
	if latestClean, obsErr := observe(); obsErr != nil || latestClean != clean || ctx.Err() != nil || !authorize() {
		*mismatchFence = true
		return false, errInvestigationUncertain
	}
	if !clean {
		if e = writeObservationImage(a.srv.configPath, name, retained); e != nil {
			*mismatchFence = true
			return false, e
		}
	}
	if confirmObservationImage(a.srv.configPath, name, retained) != nil {
		*mismatchFence = true
		return false, errInvestigationUncertain
	}
	// If disk phase differed from runtime adopted phase (or runtime had nil pending),
	// keep autosave fenced until restart so stale runtime state cannot overwrite disk.
	mismatch := *mismatchFence || rtPending == nil || investigationHash(rtPending) != investigationHash(eff) || cleanDisk == nil
	if !mismatch && settledSHA != nil {
		finalRaw, err := packageReadState(apiSecurityStatePath(a.srv.configPath, name), packageAPIStateMax, false)
		if err != nil || !observationCompactEqual(finalRaw, retained) || confirmPublishedCoreState(apiSecurityStatePath(a.srv.configPath, name), func(v []byte) bool { return bytes.Equal(v, finalRaw) }) != nil {
			*mismatchFence = true
			return false, errInvestigationUncertain
		}
		*settledSHA = reviewHash(finalRaw)
	}
	if mismatch {
		*mismatchFence = true
	}
	*pending = nil
	return mismatch, nil
}

// Use existing Store snapshot shapes and mutation primitives on detached copies.
func (s *apiOperationStore) commitManagement(configPath, kind, target, actor string, holdReferences func() (func(), bool), mutate func(*apiOperationStore) (apiOperation, error), audit func(string, string, string) auditEntry, authorize func() bool) (apiOperation, error) {
	var zero apiOperation
	if s == nil || mutate == nil || authorize == nil {
		return zero, errInvestigationConflict
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending != nil || s.runtimeMismatchFence || !authorize() {
		return zero, errInvestigationUncertain
	}
	cp := &apiOperationStore{ops: make(map[string]*apiOperation, len(s.ops)), cap: s.cap}
	for id, v := range s.ops {
		if v == nil || !validRetainedOperationIdentity(id, *v) {
			return zero, errInvestigationUncertain
		}
		row := cloneAPIOperation(*v)
		cp.ops[id] = &row
	}
	now := time.Now().UTC()
	base, e := observationCleanImage("api-operations.json", apiOperationsStateFile{Version: apiOperationsStateVersion, Saved: now, Ops: cp.snapshot()})
	if e != nil {
		return zero, e
	}
	result, e := mutate(cp)
	if e != nil {
		return zero, e
	}
	// Compare the actual predecessor, not a handler's unlocked read. Hold
	// the existing dependent Store boundaries through publication only when
	// changing the effective path. Stable discovery identity is unchanged.
	if prior := s.ops[target]; kind == "reclassify" && prior != nil && prior.Path != result.Path {
		if holdReferences == nil {
			return zero, errInvestigationConflict
		}
		release, clear := holdReferences()
		if !clear {
			return zero, errInvestigationConflict
		}
		defer release()
	}
	candidate, e := observationCleanImage("api-operations.json", apiOperationsStateFile{Version: apiOperationsStateVersion, Saved: now, Ops: cp.snapshot()})
	if e != nil {
		return zero, e
	}
	e = commitObservationImage(configPath, "api-operations.json", kind, target, actor, base, candidate, &s.pending, &s.runtimeMismatchFence, &s.settledObservationSHA, func() { s.ops = cp.ops }, audit, authorize)
	return result, e
}

func (s *sequenceStore) detachedManagementLocked(now time.Time) *sequenceStore {
	cp := &sequenceStore{settings: s.settings, now: func() time.Time { return now }, sessions: cloneMap(s.sessions), transitions: cloneMap(s.transitions), workflows: make(map[string]*sequenceWorkflowRuntime, len(s.workflows)), violations: cloneSequenceViolations(s.violations), exceptions: cloneMap(s.exceptions), recentSessions: cloneSequenceRecentSessions(s.recentSessions), controls: cloneMap(s.controls)}
	s.keyMu.RLock()
	cp.correlationKey = append([]byte(nil), s.correlationKey...)
	s.keyMu.RUnlock()
	cp.evictedSessions.Store(s.evictedSessions.Load())
	cp.evictedTransitions.Store(s.evictedTransitions.Load())
	cp.evictedWorkflows.Store(s.evictedWorkflows.Load())
	cp.evictedViolations.Store(s.evictedViolations.Load())
	cp.evictedRecentSessions.Store(s.evictedRecentSessions.Load())
	for id, v := range cp.sessions {
		v.RecentOperationIDs = append([]string(nil), v.RecentOperationIDs...)
		v.SeenTransitionIDs = append([]string(nil), v.SeenTransitionIDs...)
		cp.sessions[id] = v
	}
	for id, v := range s.workflows {
		if v != nil {
			row := *v
			row.EntryOperations = cloneMap(v.EntryOperations)
			row.TerminalOperations = cloneMap(v.TerminalOperations)
			cp.workflows[id] = &row
		}
	}
	return cp
}
func sequenceManagementImage(s *sequenceStore, now time.Time) ([]byte, error) {
	m := s.snapshot()
	return observationCleanImage("api-sequence.json", sequenceStateFile{Version: sequenceStateVersion, Saved: now, Sessions: m.Sessions, Transitions: m.Transitions, Workflows: m.Workflows, Violations: m.Violations, Exceptions: m.Exceptions, RecentSessions: m.RecentSessions, Controls: m.Controls})
}
func (s *sequenceStore) commitManagement(configPath, kind, target, actor string, reviewStore *bolaPolicyStore, mutate func(*sequenceStore) (any, error), audit func(string, string, string) auditEntry, authorize func() bool) (any, error) {
	if s == nil || mutate == nil || authorize == nil {
		return nil, errInvestigationConflict
	}
	// Release state and save locks before refreshing the ordinary runtime model.
	adopted := false
	defer func() {
		if adopted {
			s.publishSnapshot()
		}
	}()
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.pending != nil || s.runtimeMismatchFence || s.ensureCorrelationKey(configPath, false) != nil {
		return nil, errInvestigationUncertain
	}
	s.publishMu.Lock()
	defer s.publishMu.Unlock()
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if !authorize() {
		return nil, errInvestigationConflict
	}
	// Do not erase retained violation evidence as an incidental reset. A
	// complete cross-store investigation/retention decision is still required.
	if kind == "relearn" {
		// Both reference sets must remain stable until the existing transaction
		// finishes. The sequence state lock is already held; do not wait for
		// a busy investigation reader/writer while owning it.
		if reviewStore == nil || !reviewStore.mu.TryRLock() {
			return nil, errInvestigationConflict
		}
		defer reviewStore.mu.RUnlock()
		if sequenceResetReviewConflictLocked(s, reviewStore, target) {
			return nil, errInvestigationConflict
		}
		for _, v := range s.violations {
			if v.Site == target {
				return nil, errInvestigationConflict
			}
		}
	}
	now := s.now().UTC()
	cp := s.detachedManagementLocked(now)
	base, e := sequenceManagementImage(cp, now)
	if e != nil {
		return nil, e
	}
	if !sequencePendingLoadable(base, s.settings) {
		return nil, errInvestigationConflict
	}
	if kind == "exception_delete" && (len(cp.violations) != len(s.violations) || len(cp.recentSessions) != len(s.recentSessions) || len(cp.sessions) != len(s.sessions) || len(cp.transitions) != len(s.transitions) || len(cp.workflows) != len(s.workflows) || len(cp.exceptions) != len(s.exceptions)) {
		// Do not couple expiry pruning to this restorative management action.
		return nil, errInvestigationConflict
	}
	result, e := mutate(cp)
	if e != nil {
		return nil, e
	}
	candidate, e := sequenceManagementImage(cp, now)
	if e != nil {
		return nil, e
	}
	if !sequencePendingLoadable(candidate, s.settings) {
		return nil, errInvestigationConflict
	}
	if kind == "exception_delete" {
		// The candidate must differ from the normalized predecessor only by
		// removal of the selected exception, not by observation/evidence changes.
		var before, after sequenceStateFile
		if json.Unmarshal(base, &before) != nil || json.Unmarshal(candidate, &after) != nil {
			return nil, errInvestigationUncertain
		}
		remaining := make([]SequenceException, 0, len(before.Exceptions))
		removed := 0
		for _, row := range before.Exceptions {
			if row.ID == target {
				removed++
			} else {
				remaining = append(remaining, row)
			}
		}
		before.Exceptions = remaining
		if removed != 1 {
			return nil, errInvestigationConflict
		}
		expected, ee := observationCleanImage("api-sequence.json", before)
		actual, ae := observationCleanImage("api-sequence.json", after)
		if ee != nil || ae != nil || !bytes.Equal(expected, actual) {
			return nil, errInvestigationConflict
		}
	}
	e = commitObservationImage(configPath, "api-sequence.json", kind, target, actor, base, candidate, &s.pending, &s.runtimeMismatchFence, &s.settledObservationSHA, func() {
		s.sessions, s.transitions, s.workflows = cp.sessions, cp.transitions, cp.workflows
		s.violations, s.exceptions, s.recentSessions, s.controls = cp.violations, cp.exceptions, cp.recentSessions, cp.controls
		s.evictedSessions.Store(cp.evictedSessions.Load())
		s.evictedTransitions.Store(cp.evictedTransitions.Load())
		s.evictedWorkflows.Store(cp.evictedWorkflows.Load())
		s.evictedViolations.Store(cp.evictedViolations.Load())
		s.evictedRecentSessions.Store(cp.evictedRecentSessions.Load())
		adopted = true
	}, audit, authorize)
	return result, e
}
func (s *objectLocatorStore) commitManagement(configPath, kind, target, actor string, referencesClear func(*objectLocatorStore) bool, mutate func(*objectLocatorStore) (ObjectLocatorOverride, error), audit func(string, string, string) auditEntry, authorize func() bool) (ObjectLocatorOverride, error) {
	var zero ObjectLocatorOverride
	if s == nil || mutate == nil || authorize == nil {
		return zero, errInvestigationConflict
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.pending != nil || s.runtimeMismatchFence || s.ensureFingerprintKey(configPath, false) != nil {
		return zero, errInvestigationUncertain
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !authorize() {
		return zero, errInvestigationConflict
	}
	// The relationship worker uses this same saveMu while resolving a locator
	// and recording downstream references. Check the live target only after
	// acquiring that lock and the locator state lock, before preparing intent.
	if referencesClear == nil || !referencesClear(s) {
		return zero, errInvestigationConflict
	}
	now := s.now().UTC()
	cp := &objectLocatorStore{now: func() time.Time { return now }, locators: make(map[string]*ObjectLocator, len(s.locators)), overrides: cloneMap(s.overrides)}
	s.keyMu.RLock()
	cp.key = append([]byte(nil), s.key...)
	s.keyMu.RUnlock()
	for id, v := range s.locators {
		if v == nil {
			return zero, errInvestigationUncertain
		}
		row := cloneObjectLocator(*v)
		cp.locators[id] = &row
	}
	base, e := observationCleanImage("api-object-locators.json", cp.persistenceSnapshot())
	if e != nil {
		return zero, e
	}
	if !locatorPendingLoadable(base) {
		return zero, errInvestigationConflict
	}
	if kind == "override_upsert" {
		if _, found := s.overrides[target]; found || len(cp.locators) != len(s.locators) || len(cp.overrides) != len(s.overrides) {
			return zero, errInvestigationConflict
		}
	}
	if kind == "override_delete" {
		prior, found := s.overrides[target]
		if !found || prior.Action != objectLocatorOverrideSuppress || prior.ID != target || !validObjectLocatorOverride(prior) || len(cp.locators) != len(s.locators) || len(cp.overrides) != len(s.overrides) {
			return zero, errInvestigationConflict
		}
	}
	result, e := mutate(cp)
	if e != nil {
		return zero, e
	}
	candidate, e := observationCleanImage("api-object-locators.json", cp.persistenceSnapshot())
	if e != nil {
		return zero, e
	}
	if !locatorPendingLoadable(candidate) {
		return zero, errInvestigationConflict
	}
	if kind == "override_upsert" {
		// Only a new INCLUDE and its new derived locator may be appended.
		// Removing these two rows must reproduce the entire predecessor.
		var before, after objectLocatorStateFile
		if json.Unmarshal(base, &before) != nil || json.Unmarshal(candidate, &after) != nil || result.ID != target || result.Action != objectLocatorOverrideInclude {
			return zero, errInvestigationConflict
		}
		locatorID := objectLocatorID(result.OperationID, result.Location, result.Field)
		if s.locators[locatorID] != nil || len(after.Overrides) != len(before.Overrides)+1 || len(after.Locators) != len(before.Locators)+1 {
			return zero, errInvestigationConflict
		}
		ovs := make([]ObjectLocatorOverride, 0, len(before.Overrides))
		locs := make([]ObjectLocator, 0, len(before.Locators))
		for _, row := range after.Overrides {
			if row.ID != target { ovs = append(ovs, row) } else if row != result { return zero, errInvestigationConflict }
		}
		for _, row := range after.Locators {
			if row.ID != locatorID { locs = append(locs, row) } else if row.Status != objectLocatorStatusActive || len(row.ValueFingerprints) != 0 || len(row.Sources) != 1 || row.Sources[0] != objectLocatorSourceOperator { return zero, errInvestigationConflict }
		}
		if len(ovs) != len(before.Overrides) || len(locs) != len(before.Locators) { return zero, errInvestigationConflict }
		after.Overrides, after.Locators = ovs, locs
		expected, ee := observationCleanImage("api-object-locators.json", before)
		actual, ae := observationCleanImage("api-object-locators.json", after)
		if ee != nil || ae != nil || !bytes.Equal(expected, actual) { return zero, errInvestigationConflict }
	}
	if kind == "override_delete" {
		// No pruning or derived locator removal accompanies the restorative
		// operation. Only the selected configuration row and its projected
		// status may change. All retained fingerprints and identities remain.
		var before, after objectLocatorStateFile
		if json.Unmarshal(base, &before) != nil || json.Unmarshal(candidate, &after) != nil {
			return zero, errInvestigationUncertain
		}
		remaining := make([]ObjectLocatorOverride, 0, len(before.Overrides))
		removed := 0
		locatorID := ""
		for _, row := range before.Overrides {
			if row.ID == target && row.Action == objectLocatorOverrideSuppress {
				removed++
				locatorID = objectLocatorID(row.OperationID, row.Location, row.Field)
			} else {
				remaining = append(remaining, row)
			}
		}
		if removed != 1 {
			return zero, errInvestigationConflict
		}
		before.Overrides = remaining
		for i := range before.Locators {
			if before.Locators[i].ID == locatorID {
				before.Locators[i].Status = objectLocatorStatusActive
			}
		}
		expected, ee := observationCleanImage("api-object-locators.json", before)
		actual, ae := observationCleanImage("api-object-locators.json", after)
		if ee != nil || ae != nil || !bytes.Equal(expected, actual) {
			return zero, errInvestigationConflict
		}
	}
	e = commitObservationImage(configPath, "api-object-locators.json", kind, target, actor, base, candidate, &s.pending, &s.runtimeMismatchFence, &s.settledObservationSHA, func() { s.locators, s.overrides = cp.locators, cp.overrides }, audit, authorize)
	return result, e
}

// Reuse the existing loaders' bounds and row validators before a pending
// image is written. No new capacity, expiry, or permissive legacy migration.
func sequencePendingLoadable(raw []byte, cfg sequenceSettings) bool {
	var v sequenceStateFile
	if json.Unmarshal(raw, &v) != nil || v.Saved.IsZero() || len(v.Sessions) > cfg.MaxSessions || len(v.Transitions) > cfg.MaxTransitions || len(v.Workflows) > cfg.MaxWorkflows || len(v.Violations) > cfg.MaxViolations || len(v.Exceptions) > cfg.MaxExceptions || len(v.RecentSessions) > cfg.MaxRecentSessions || len(v.Controls) > cfg.MaxWorkflows {
		return false
	}
	for _, r := range v.Sessions {
		if !validSequenceSession(r, v.Saved, cfg.MaxRecentOps, cfg.MaxSeenTransitions) {
			return false
		}
	}
	for _, r := range v.Transitions {
		if !validSequenceTransition(r, v.Saved) {
			return false
		}
	}
	for _, r := range v.Workflows {
		if !validSequenceWorkflow(r, v.Saved, cfg) || len(r.EntryOperations) > cfg.MaxWorkflowOperations || len(r.TerminalOperations) > cfg.MaxWorkflowOperations {
			return false
		}
	}
	for _, r := range v.Violations {
		if !validSequenceViolation(r, v.Saved) {
			return false
		}
	}
	for _, r := range v.Exceptions {
		if !validSequenceException(r, v.Saved) {
			return false
		}
	}
	for _, r := range v.RecentSessions {
		if !validSequenceRecentSession(r, v.Saved) {
			return false
		}
	}
	for _, r := range v.Controls {
		if !validSequenceSite(r.Site) || !validSequenceMode(r.Mode) {
			return false
		}
	}
	return validateCapturedMapIdentities("api-sequence.json", raw) == nil
}
func locatorPendingLoadable(raw []byte) bool {
	var v objectLocatorStateFile
	if json.Unmarshal(raw, &v) != nil || v.Saved.IsZero() || len(v.Locators) > objectLocatorMaxLocators || len(v.Overrides) > objectLocatorMaxOverrides {
		return false
	}
	counts := make(map[string]int)
	rows := make(map[string]ObjectLocator, len(v.Locators))
	for _, r := range v.Locators {
		if !validObjectLocator(r, v.Saved) || r.ID != objectLocatorID(r.OperationID, r.Location, r.Field) {
			return false
		}
		counts[r.OperationID]++
		if counts[r.OperationID] > objectLocatorMaxPerOperation {
			return false
		}
		rows[r.ID] = r
	}
	for _, r := range v.Overrides {
		if !validObjectLocatorOverride(r) || r.ID != objectLocatorOverrideID(r.OperationID, r.Location, r.Field) {
			return false
		}
		if r.Action == objectLocatorOverrideInclude {
			loc, ok := rows[objectLocatorID(r.OperationID, r.Location, r.Field)]
			if !ok || !containsLocatorSource(loc.Sources, objectLocatorSourceOperator) || loc.SemanticName != r.SemanticName || r.SchemaType != "" && loc.SchemaType != r.SchemaType {
				return false
			}
		}
	}
	return validateCapturedMapIdentities("api-object-locators.json", raw) == nil
}

// Fixed existing Admin recovery dispatch. Each disposition must match the
// retained memory phase and exact typed disk image; mismatches remain fenced.
// No command replay, new route, or new recovery authority.
func (a *adminServer) reconcileObservationStore(r *http.Request, name, intent, baseSHA, resultSHA string, acceptPrepared, acceptPublished bool) (bool, error) {
	if a == nil || a.srv == nil || a.audit == nil || r == nil || !a.apiGovernanceIdentity(r, roleAdmin) || !validDeliveryEventID(intent) || (acceptPrepared && acceptPublished) || (acceptPrepared && (!scopeDigest(baseSHA) || resultSHA != "")) || (!acceptPrepared && (baseSHA != "" || !scopeDigest(resultSHA))) {
		return false, errInvestigationUncertain
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	reviewer := policyReviewActor(who(r))
	authorize := func() bool {
		return r.Context().Err() == nil && a.apiGovernanceIdentity(r, roleAdmin) && policyReviewActor(who(r)) == reviewer && a.coreStoreReady(haObservationSyncedStore(name))
	}
	if !authorize() {
		return false, errInvestigationUncertain
	}
	switch name {
	case "api-operations.json":
		s := a.srv.apiOps
		if s == nil {
			return false, errInvestigationUncertain
		}
		s.saveMu.Lock()
		defer s.saveMu.Unlock()
		s.mu.Lock()
		defer s.mu.Unlock()
		return a.reconcileObservationImage(r.Context(), name, reviewer, intent, baseSHA, resultSHA, acceptPrepared, acceptPublished, &s.pending, &s.runtimeMismatchFence, &s.settledObservationSHA, authorize)
	case "api-sequence.json":
		s := a.srv.sequence
		if s == nil {
			return false, errInvestigationUncertain
		}
		s.saveMu.Lock()
		defer s.saveMu.Unlock()
		if s.ensureCorrelationKey(a.srv.configPath, false) != nil {
			return false, errInvestigationUncertain
		}
		s.publishMu.Lock()
		defer s.publishMu.Unlock()
		s.stateMu.Lock()
		defer s.stateMu.Unlock()
		return a.reconcileObservationImage(r.Context(), name, reviewer, intent, baseSHA, resultSHA, acceptPrepared, acceptPublished, &s.pending, &s.runtimeMismatchFence, &s.settledObservationSHA, authorize)
	case "api-object-locators.json":
		s := a.srv.objectLocators
		if s == nil {
			return false, errInvestigationUncertain
		}
		s.saveMu.Lock()
		defer s.saveMu.Unlock()
		if s.ensureFingerprintKey(a.srv.configPath, false) != nil {
			return false, errInvestigationUncertain
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return a.reconcileObservationImage(r.Context(), name, reviewer, intent, baseSHA, resultSHA, acceptPrepared, acceptPublished, &s.pending, &s.runtimeMismatchFence, &s.settledObservationSHA, authorize)
	}
	return false, errInvestigationUncertain
}

// Read the existing typed disk image without pruning observations, syncing or
// clearing a marker. Distinguishes actual durable state, runtime adoption, and
// phase mismatch without automatically replaying or clearing fences.
// Caller holds applyMu and the existing Store saveMu.
func (a *adminServer) observationRecoveryView(name string, p *observationStorePending, mismatchFence bool) (map[string]any, error) {
	raw, err := packageReadState(apiSecurityStatePath(a.srv.configPath, name), packageAPIStateMax, false)
	out := map[string]any{
		"pending":                  false,
		"exact_disposition_required": true,
		"disk_phase_matches":       false,
		"disk_reconcilable":        false,
		"published_image_matches":  false,
		"runtime_adopted":          p == nil && !mismatchFence,
		"runtime_restart_required": mismatchFence,
		"automatic_replay":         false,
	}
	if os.IsNotExist(err) && p == nil {
		return out, nil
	}
	if err != nil || packageDecodeAPIState(name, raw) != nil {
		return nil, errInvestigationUncertain
	}
	clean, version, disk, err := decodeObservationImage(name, raw)
	if err != nil {
		return nil, errInvestigationUncertain
	}
	if p == nil && disk == nil {
		return out, nil
	}
	cv, pv := observationStoreVersions(name)
	eff := p
	if disk != nil {
		if version != pv {
			return nil, errInvestigationUncertain
		}
		if p != nil && (p.IntentID != disk.IntentID || p.BaseSHA != disk.BaseSHA || p.ResultSHA != disk.ResultSHA || p.Actor != disk.Actor) {
			return nil, errInvestigationUncertain
		}
		eff = disk
	}
	diskSHA := reviewHash(clean)
	diskPhase := "clean"
	diskValid := version == cv
	if disk != nil {
		diskPhase = disk.Phase
		expectedDisk := disk.BaseSHA
		if disk.Phase == "published" {
			expectedDisk = disk.ResultSHA
		}
		diskValid = version == pv && diskSHA == expectedDisk
	} else if p != nil {
		expectedRT := p.BaseSHA
		if p.Phase == "published" {
			expectedRT = p.ResultSHA
		}
		diskValid = version == cv && diskSHA == expectedRT
	}
	runtimePhase := ""
	if p != nil {
		runtimePhase = p.Phase
	}
	matchesRuntime := p != nil && diskValid && ((disk != nil && disk.Phase == p.Phase && investigationHash(disk) == investigationHash(p)) || disk == nil)
	out["pending"] = true
	out["intent_id"] = eff.IntentID
	out["phase"] = eff.Phase
	out["runtime_phase"] = runtimePhase
	out["disk_phase"] = diskPhase
	out["base_sha256"] = eff.BaseSHA
	out["result_sha256"] = eff.ResultSHA
	out["disk_image_valid"] = diskValid
	out["disk_phase_matches"] = matchesRuntime
	out["disk_reconcilable"] = diskValid
	out["runtime_adopted"] = runtimePhase == "published" && matchesRuntime && !mismatchFence
	out["runtime_restart_required"] = mismatchFence || (disk != nil && !matchesRuntime)
	// This only describes the durable image, not original terminal evidence or prior
	// recovery evidence. POST must independently observe both as required.
	out["published_image_matches"] = diskValid && eff.Phase == "published"
	return out, nil
}

func (a *adminServer) handleObservationRecovery(w http.ResponseWriter, r *http.Request, name string) {
	oidcHeaders(w)
	if a == nil || a.srv == nil || a.audit == nil || !a.apiGovernanceIdentity(r, roleAdmin) || observationStoreFamily(name) == "" {
		http.Error(w, "forbidden or unavailable", 403)
		return
	}
	if r.Method == http.MethodGet {
		a.srv.applyMu.Lock()
		defer a.srv.applyMu.Unlock()
		actor := policyReviewActor(who(r))
		if !a.apiGovernanceIdentity(r, roleAdmin) || !a.coreStoreReady(haObservationSyncedStore(name)) || r.Context().Err() != nil {
			http.Error(w, "recovery unavailable", 503)
			return
		}
		var out map[string]any
		var err error = errInvestigationUncertain
		switch name {
		case "api-operations.json":
			if s := a.srv.apiOps; s != nil {
				s.saveMu.Lock()
				defer s.saveMu.Unlock()
				out, err = a.observationRecoveryView(name, s.pending, s.runtimeMismatchFence)
			}
		case "api-sequence.json":
			if s := a.srv.sequence; s != nil {
				s.saveMu.Lock()
				defer s.saveMu.Unlock()
				out, err = a.observationRecoveryView(name, s.pending, s.runtimeMismatchFence)
			}
		case "api-object-locators.json":
			if s := a.srv.objectLocators; s != nil {
				s.saveMu.Lock()
				defer s.saveMu.Unlock()
				out, err = a.observationRecoveryView(name, s.pending, s.runtimeMismatchFence)
			}
		}
		if err != nil || r.Context().Err() != nil || !a.coreStoreReady(haObservationSyncedStore(name)) || !a.apiGovernanceIdentity(r, roleAdmin) || policyReviewActor(who(r)) != actor {
			http.Error(w, "retained marker unavailable or ambiguous", 503)
			return
		}
		writeJSON(w, out)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var req struct {
		IntentID        string `json:"intent_id"`
		ResultSHA       string `json:"result_sha256"`
		BaseSHA         string `json:"base_sha256,omitempty"`
		AcceptPrepared  bool   `json:"accept_prepared_base,omitempty"`
		AcceptPublished bool   `json:"accept_published_state,omitempty"`
	}
	if !reviewJSON(w, r, &req, 1024) {
		return
	}
	if !validDeliveryEventID(req.IntentID) || (req.AcceptPrepared && (req.AcceptPublished || !scopeDigest(req.BaseSHA) || req.ResultSHA != "")) || (!req.AcceptPrepared && (req.BaseSHA != "" || !scopeDigest(req.ResultSHA))) {
		http.Error(w, "exact intent and disposition digest required", 400)
		return
	}
	actor := policyReviewActor(who(r))
	restartRequired, err := a.reconcileObservationStore(r, name, req.IntentID, req.BaseSHA, req.ResultSHA, req.AcceptPrepared, req.AcceptPublished)
	if err != nil {
		http.Error(w, "reconciliation refused; preserve evidence and fence", 503)
		return
	}
	if r.Context().Err() != nil || !a.apiGovernanceIdentity(r, roleAdmin) || policyReviewActor(who(r)) != actor {
		http.Error(w, "result withheld; inspect using current authority", 403)
		return
	}
	writeJSON(w, map[string]any{"reconciled": true, "intent_id": req.IntentID, "replayed": false, "published_state_observation": req.AcceptPublished, "prepared_base_canceled": req.AcceptPrepared, "runtime_adopted": !restartRequired, "runtime_restart_required": restartRequired})
}

// Fixed in-process reference boundary for a managed effective-path change.
// Caller already owns the operation save/state locks and existing applyMu.
// Never wait for another Store while owning those locks. Release in reverse
// acquisition order. This is not a cross-file transaction or a queue fence.
func (a *adminServer) holdOperationReferences(id string) (func(), bool) {
	if a == nil || a.srv == nil {
		return nil, false
	}
	s := a.srv
	if s.schema == nil || s.contracts == nil || s.positiveSchema == nil || s.identity == nil || s.graphql == nil || s.bolaPolicy == nil || s.sequence == nil || s.objectLocators == nil || s.objectRelationships == nil || s.bolaCandidates == nil {
		return nil, false
	}
	var releases []func()
	release := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}
	for _, l := range []struct {
		take func() bool
		drop func()
	}{
		{s.sequence.saveMu.TryLock, s.sequence.saveMu.Unlock},
		{s.sequence.stateMu.TryLock, s.sequence.stateMu.Unlock},
		{s.objectLocators.saveMu.TryLock, s.objectLocators.saveMu.Unlock},
		{s.objectLocators.mu.TryRLock, s.objectLocators.mu.RUnlock},
		{s.schema.mu.TryRLock, s.schema.mu.RUnlock},
		{s.contracts.mu.TryRLock, s.contracts.mu.RUnlock},
		{s.positiveSchema.mu.TryRLock, s.positiveSchema.mu.RUnlock},
		{s.identity.mu.TryRLock, s.identity.mu.RUnlock},
		{s.graphql.mu.TryRLock, s.graphql.mu.RUnlock},
		{s.objectRelationships.mu.TryRLock, s.objectRelationships.mu.RUnlock},
		{s.bolaCandidates.mu.TryRLock, s.bolaCandidates.mu.RUnlock},
		{s.bolaPolicy.mu.TryRLock, s.bolaPolicy.mu.RUnlock},
	} {
		if !l.take() {
			release()
			return nil, false
		}
		releases = append(releases, l.drop)
	}
	if operationPolicyReferenceLocked(s, id) || retainedObjectReferenceLocked(s, id, "") || unresolvedSequenceReviewLocked(s) {
		release()
		return nil, false
	}
	return release, true
}

func operationPolicyReferenceLocked(s *server, id string) bool {
	if func() bool {
		v := s.schema
		if v.pending != nil || v.reviewUncertain || v.aggregates[id] != nil {
			return true
		}
		for _, row := range v.candidates {
			if row == nil || row.OperationID == id {
				return true
			}
		}
		return false
	}() {
		return true
	}
	if func() bool {
		v := s.contracts
		if v.pending != nil || v.importUncertain {
			return true
		}
		for _, rows := range v.bindings {
			for _, row := range rows {
				if row.APIOperationID == id {
					return true
				}
			}
		}
		return false
	}() {
		return true
	}
	if func() bool {
		v := s.positiveSchema
		if v.corePending != nil {
			return true
		}
		if _, ok := v.deployments[id]; ok {
			return true
		}
		for _, row := range v.profiles {
			if row.OperationID == id {
				return true
			}
		}
		for _, row := range v.exceptions {
			if row.OperationID == id {
				return true
			}
		}
		for _, row := range v.violations {
			if row.OperationID == id {
				return true
			}
		}
		return false
	}() {
		return true
	}
	if func() bool {
		v := s.identity
		if v.corePending != nil {
			return true
		}
		if _, ok := v.policies[id]; ok {
			return true
		}
		for _, row := range v.violations {
			if row.OperationID == id {
				return true
			}
		}
		return false
	}() {
		return true
	}
	if func() bool {
		v := s.graphql
		if v.corePending != nil {
			return true
		}
		for _, row := range v.contracts {
			if row == nil || row.EndpointOperationID == id {
				return true
			}
		}
		for _, row := range v.policies {
			if row == nil || row.EndpointOperationID == id {
				return true
			}
		}
		for _, row := range v.operations {
			if row == nil || row.EndpointOperationID == id {
				return true
			}
		}
		for _, row := range v.persisted {
			if row == nil || row.EndpointOperationID == id {
				return true
			}
		}
		for _, row := range v.violations {
			if row.EndpointOperationID == id {
				return true
			}
		}
		return false
	}() {
		return true
	}
	if func() bool {
		v := s.bolaPolicy
		if v.pending != nil || v.persistenceUncertain {
			return true
		}
		for _, row := range v.policies {
			if row == nil || row.OperationID == id {
				return true
			}
		}
		for _, row := range v.policyHistory {
			if row.Prior.OperationID == id {
				return true
			}
		}
		return false
	}() {
		return true
	}
	if func() bool {
		v := s.sequence
		if v.pending != nil {
			return true
		}
		for _, row := range v.sessions {
			if row.CurrentOperationID == id || row.EntryOperationID == id {
				return true
			}
			for _, op := range row.RecentOperationIDs {
				if op == id {
					return true
				}
			}
		}
		for _, row := range v.transitions {
			if row.FromOperationID == id || row.ToOperationID == id {
				return true
			}
		}
		for _, row := range v.workflows {
			if row == nil || row.EntryOperations[id] != 0 || row.TerminalOperations[id] != 0 {
				return true
			}
		}
		for _, row := range v.violations {
			if row.FromOperationID == id || row.ToOperationID == id || row.RelatedOperationID == id {
				return true
			}
		}
		for _, row := range v.exceptions {
			if row.FromOperationID == id || row.ToOperationID == id || row.RelatedOperationID == id {
				return true
			}
		}
		for _, row := range v.recentSessions {
			if row.EntryOperationID == id || row.TerminalOperationID == id {
				return true
			}
		}
		return false
	}() {
		return true
	}
	if func() bool {
		v := s.objectLocators
		if v.pending != nil {
			return true
		}
		for _, row := range v.locators {
			if row == nil || row.OperationID == id {
				return true
			}
		}
		for _, row := range v.overrides {
			if row.OperationID == id {
				return true
			}
		}
		return false
	}() {
		return true
	}
	return false
}

// The locator transaction already owns its save/state boundary. Hold the
// three retained downstream views simultaneously; a busy or unresolved view
// is not negative evidence. No TTL pruning or inferred historical identity.
func (a *adminServer) retainedObjectReference(operation, locator string) bool {
	if a == nil || a.srv == nil {
		return true
	}
	s := a.srv
	if s.objectRelationships == nil || s.bolaCandidates == nil || s.bolaPolicy == nil {
		return true
	}
	if !s.objectRelationships.mu.TryRLock() {
		return true
	}
	defer s.objectRelationships.mu.RUnlock()
	if !s.bolaCandidates.mu.TryRLock() {
		return true
	}
	defer s.bolaCandidates.mu.RUnlock()
	if !s.bolaPolicy.mu.TryRLock() {
		return true
	}
	defer s.bolaPolicy.mu.RUnlock()
	return retainedObjectReferenceLocked(s, operation, locator)
}

func retainedObjectReferenceLocked(s *server, operation, locator string) bool {
	match := func(op, id string) bool {
		if locator != "" {
			return id == locator
		}
		return op == operation
	}
	if func() bool {
		v := s.objectRelationships
		for _, r := range v.relationships {
			if r == nil || match(r.OperationID, r.LocatorID) {
				return true
			}
		}
		return false
	}() {
		return true
	}
	if func() bool {
		v := s.bolaCandidates
		for _, r := range v.candidates {
			if r == nil || match(r.OperationID, r.LocatorID) {
				return true
			}
		}
		return false
	}() {
		return true
	}
	if func() bool {
		v := s.bolaPolicy
		if v.pending != nil || v.persistenceUncertain {
			return true
		}
		for _, r := range v.policies {
			if r == nil || match(r.OperationID, r.LocatorID) {
				return true
			}
		}
		for _, row := range v.policyHistory {
			if match(row.Prior.OperationID, row.Prior.LocatorID) {
				return true
			}
		}
		return false
	}() {
		return true
	}
	// A review may outlive its candidate. Without exact retained evidence
	// its operation/locator cannot be inferred from the opaque review key.
	for key, row := range s.bolaPolicy.reviews {
		if row == nil {
			return true
		}
		if row.EvidenceKind == "SEQUENCE" {
			continue
		}
		if row.EvidenceKind != "BOLA" || row.CandidateID != key {
			return true
		}
		candidate := s.bolaCandidates.candidates[key]
		if candidate == nil || !scopeDigest(row.EvidenceSHA256) || investigationHash(*candidate) != row.EvidenceSHA256 || match(candidate.OperationID, candidate.LocatorID) {
			return true
		}
	}
	return false
}

// Caller owns sequence state and investigation read locks. Unresolved
// historical sequence evidence may refer to the operation being changed.
func unresolvedSequenceReviewLocked(s *server) bool {
	refs := make(map[string]string, len(s.sequence.violations))
	for _, v := range s.sequence.violations {
		key := sequenceInvestigationKey(v.ID)
		if _, ok := refs[key]; ok {
			return true
		}
		refs[key] = investigationHash(v)
	}
	for key, row := range s.bolaPolicy.reviews {
		if row == nil {
			return true
		}
		if row.EvidenceKind != "SEQUENCE" {
			continue
		}
		if d, ok := refs[key]; !ok || row.CandidateID != key || !scopeDigest(row.EvidenceSHA256) || d != row.EvidenceSHA256 {
			return true
		}
	}
	return false
}

// A retained sequence investigation row has no independently stored site.
// Match the exact hashed violation key to an existing violation and evidence
// digest. If that match is absent or ambiguous, do not infer another site's
// ownership merely from the review timestamp or latest observation.
// Caller holds seq.stateMu and store.mu (at least read) through publication.
func sequenceResetReviewConflictLocked(seq *sequenceStore, store *bolaPolicyStore, site string) bool {
	if seq == nil || store == nil {
		return true
	}
	type ref struct {
		site, digest string
		ambiguous    bool
	}
	refs := map[string]ref{}
	for _, row := range seq.violations {
		key := sequenceInvestigationKey(row.ID)
		_, dup := refs[key]
		refs[key] = ref{row.Site, investigationHash(row), dup}
	}
	if store.pending != nil || store.persistenceUncertain {
		return true
	}
	for key, row := range store.reviews {
		if row == nil {
			return true
		}
		if row.EvidenceKind != "SEQUENCE" {
			continue
		}
		v, ok := refs[key]
		if !ok || v.ambiguous || row.CandidateID != key || v.digest != row.EvidenceSHA256 || v.site == site {
			return true
		}
	}
	return false
}

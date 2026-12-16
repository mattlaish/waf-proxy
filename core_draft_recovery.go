package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// One private operation record for the existing auxiliary draft writer. It
// never holds a config image or grants authority to apply one. All accesses
// are serialized by the existing Apply mutex; trusted local writer model.
const draftTxnLimit = 4096
const draftImageLimit = 40 << 20
const draftRecoveryAction = "config.draft_recovery_observed"

type draftTxnRecord struct {
	Version     int    `json:"version"`
	IntentID    string `json:"intent_id"`
	TerminalID  string `json:"terminal_id"`
	RecoveryID  string `json:"recovery_id"`
	Actor       string `json:"actor"`
	Action      string `json:"action"`
	Detail      string `json:"detail"`
	Phase       string `json:"phase"`
	Outcome     string `json:"outcome,omitempty"`
	BaseImage   string `json:"base_image"`
	TargetImage string `json:"target_image"`
	Image       string `json:"image,omitempty"`
}

func draftTxnPath(config string) string { return draftConfigPath(config) + ".txn" }

func (m draftTxnRecord) valid() bool {
	if m.Version != 1 || !validDeliveryEventID(m.IntentID) || !validDeliveryEventID(m.TerminalID) || !validDeliveryEventID(m.RecoveryID) || m.IntentID == m.TerminalID || m.IntentID == m.RecoveryID || m.TerminalID == m.RecoveryID || !validPolicyReviewActor(m.Actor) || len(m.Detail) == 0 || len(m.Detail) > 512 || strings.ContainsAny(m.Detail, "\r\n") || !strings.Contains(m.Detail, "authority=auxiliary_draft") {
		return false
	}
	if (m.BaseImage != "absent" && !scopeDigest(m.BaseImage)) || !((m.Action == "config.draft_saved" && scopeDigest(m.TargetImage)) || (m.Action == "config.draft_discarded" && m.TargetImage == "absent")) {
		return false
	}
	switch m.Phase {
	case "reserved", "dispatching":
		return m.Outcome == "" && m.Image == ""
	case "observed":
		switch m.Outcome {
		case "storage_confirmed":
			return m.Image == m.TargetImage
		case "authorization_changed", "storage_unconfirmed":
			return m.Image == ""
		}
	}
	return false
}

func readDraftTxn(config string) (*draftTxnRecord, []byte, error) {
	path := draftTxnPath(config)
	raw, err := packageReadState(path, draftTxnLimit, true)
	if os.IsNotExist(err) {
		// An absent file is different from a failed open of an observed path.
		if _, e := os.Lstat(path); os.IsNotExist(e) {
			return nil, nil, nil
		}
	}
	if err != nil {
		return nil, nil, errInvestigationUncertain
	}
	st, e := os.Lstat(path)
	var m draftTxnRecord
	if e != nil || !securityHistoryOwned(st) || json.Unmarshal(raw, &m) != nil || !m.valid() {
		return nil, nil, errInvestigationUncertain
	}
	canonical, e := json.Marshal(m)
	if e != nil || !bytes.Equal(canonical, raw) {
		return nil, nil, errInvestigationUncertain
	}
	return &m, raw, nil
}

// Write with the existing same-directory private staging primitive. Initial
// publication is no-clobber; updates bind the exact previously read record.
func writeDraftTxn(config string, m draftTxnRecord, prior []byte) error {
	if !m.valid() {
		return errInvestigationUncertain
	}
	b, e := json.Marshal(m)
	if e != nil || len(b) > draftTxnLimit {
		return errInvestigationUncertain
	}
	path := draftTxnPath(config)
	_, old, e := readDraftTxn(config)
	if e != nil || !bytes.Equal(old, prior) {
		return errInvestigationUncertain
	}
	if prior == nil {
		// Match the existing immutable journal's initial no-clobber write.
		// A partial reserved marker is preserved; no dispatch follows failure.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		n, err := f.Write(b)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}
		if err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		if err = syncDeliveryDir(filepath.Dir(path)); err != nil {
			return err
		}
	} else {
		s, e := stagePrivateConfigBytes(path, b)
		if e != nil {
			return e
		}
		defer s.abort()
		_, current, err := readDraftTxn(config)
		if err != nil || !bytes.Equal(current, prior) {
			return errInvestigationUncertain
		}
		if _, e = s.commit(); e != nil {
			return e
		}
	}
	_, got, e := readDraftTxn(config)
	if e != nil || !bytes.Equal(got, b) {
		return errInvestigationUncertain
	}
	return nil
}

func clearDraftTxn(config string, prior []byte) error {
	_, got, e := readDraftTxn(config)
	if e != nil || len(prior) == 0 || !bytes.Equal(prior, got) {
		return errInvestigationUncertain
	}
	if e = removeConfigFileDurable(draftTxnPath(config)); e != nil {
		return e
	}
	_, got, e = readDraftTxn(config)
	if e != nil || got != nil {
		return errInvestigationUncertain
	}
	return nil
}

// Only the private marker stores the exact image fingerprint. Never expose
// it through API responses or Audit; a matching image alone is not a receipt.
func observeDraftImage(config string) (string, error) {
	path := draftConfigPath(config)
	b, e := packageReadState(path, draftImageLimit, true)
	if os.IsNotExist(e) {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return "absent", nil
		}
	}
	if e != nil {
		return "", e
	}
	st, e := os.Lstat(path)
	if e != nil || !securityHistoryOwned(st) {
		return "", errInvestigationUncertain
	}
	return preservationSHA(b), nil
}

// Re-establish durability of the exact observed local draft image, not the
// original operation's outcome. The existing writer lock excludes concurrent
// supported draft writers; privileged/out-of-band modification is not covered.
func confirmDraftImage(config, expected string) error {
	path := draftConfigPath(config)
	actual, e := observeDraftImage(config)
	if e != nil || actual != expected {
		return errInvestigationUncertain
	}
	if expected != "absent" {
		st, e := os.Lstat(path)
		if e != nil || !securityHistoryOwned(st) {
			return errInvestigationUncertain
		}
		f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		defer f.Close()
		opened, e := f.Stat()
		if e != nil || !os.SameFile(st, opened) || !deliverySingleLink(opened) || f.Sync() != nil {
			return errInvestigationUncertain
		}
		named, e := os.Lstat(path)
		if e != nil || !os.SameFile(st, named) {
			return errInvestigationUncertain
		}
	}
	if syncDeliveryDir(filepath.Dir(path)) != nil {
		return errInvestigationUncertain
	}
	actual, e = observeDraftImage(config)
	if e != nil || actual != expected {
		return errInvestigationUncertain
	}
	return nil
}

// The private exact predecessor/target boundary makes interrupted dispatch
// observable without guessing whether the original save/delete ran.
func (m draftTxnRecord) observation(config string) (string, error) {
	current, e := observeDraftImage(config)
	if e != nil || (current != m.BaseImage && current != m.TargetImage) {
		return "", errInvestigationUncertain
	}
	if m.Phase == "reserved" || (m.Phase == "observed" && m.Outcome == "authorization_changed") {
		if current != m.BaseImage {
			return "", errInvestigationUncertain
		}
	}
	if m.Phase == "observed" && m.Outcome == "storage_confirmed" && current != m.TargetImage {
		return "", errInvestigationUncertain
	}
	if e = confirmDraftImage(config, current); e != nil {
		return "", e
	}
	if m.Phase == "reserved" {
		return "reserved_predecessor_observed", nil
	}
	if m.Outcome == "authorization_changed" {
		return "authorization_changed_predecessor_observed", nil
	}
	if m.Outcome == "storage_confirmed" {
		return "confirmed_target_reobserved", nil
	}
	if m.BaseImage == m.TargetImage {
		return "unchanged_state_observed", nil
	}
	if current == m.TargetImage {
		return "target_state_observed", nil
	}
	return "predecessor_state_observed", nil
}

func (m draftTxnRecord) terminal() (string, string) {
	action := m.Action
	if m.Outcome == "authorization_changed" {
		action += ".not_performed"
	}
	if m.Outcome == "storage_unconfirmed" {
		action += ".uncertain"
	}
	return action, "intent=" + m.IntentID + " outcome=" + m.Outcome + " " + m.Detail
}
func (m draftTxnRecord) recoveryDetail(observation string, terminal bool) string {
	outcome := m.Outcome
	if outcome == "" {
		outcome = "not_recorded"
	}
	terminalState := "not_observed"
	if terminal {
		terminalState = "observed"
	}
	return "intent=" + m.IntentID + " terminal_id=" + m.TerminalID + " phase=" + m.Phase + " recorded_outcome=" + outcome + " original_terminal=" + terminalState + " observation=" + observation + " authority=auxiliary_draft"
}

// Exact, bounded retained audit scan. Each reserved ID must be unique across
// the whole retained catalog. Other records claiming this intent conflict.
// Re-sync the observed segments before relying on them after a restart.
func observeDraftTxnAudit(ctx context.Context, a *auditLog, m draftTxnRecord, observation string) (terminal, recovered bool, err error) {
	if a == nil || !a.persistMu.TryLock() {
		return false, false, errInvestigationUncertain
	}
	defer a.persistMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	intentCount, terminalCount, recoveryCount := 0, 0, 0
	observed := map[string]os.FileInfo{}
	action, detail := m.terminal()
	err = a.scanAuditEvidence(ctx, true, func(_ string, line []byte) error {
		var row auditEntry
		if json.Unmarshal(line, &row) != nil || row.Time == "" || row.Action == "" {
			return errInvestigationUncertain
		}
		if row.EventID != "" {
			b, e := json.Marshal(row)
			if e != nil || !bytes.Equal(b, line) || !validDeliveryEventID(row.EventID) {
				return errInvestigationUncertain
			}
		}
		linked := false
		for _, f := range strings.Fields(row.Detail) {
			if f == "intent="+m.IntentID {
				linked = true
			}
		}
		switch row.EventID {
		case m.IntentID:
			intentCount++
			if intentCount != 1 || terminalCount != 0 || recoveryCount != 0 || row.User != m.Actor || !validReceiptAudit(row, m.Action+".intent", m.Detail) {
				return errInvestigationUncertain
			}
		case m.TerminalID:
			terminalCount++
			if m.Phase != "observed" || intentCount != 1 || terminalCount != 1 || recoveryCount != 0 || row.User != m.Actor || !validReceiptAudit(row, action, detail) {
				return errInvestigationUncertain
			}
		case m.RecoveryID:
			recoveryCount++
			if recoveryCount != 1 || (m.Phase != "reserved" && intentCount != 1) || !samePolicyReviewMethod(row.User, m.Actor) || !validReceiptAudit(row, draftRecoveryAction, m.recoveryDetail(observation, terminalCount == 1)) {
				return errInvestigationUncertain
			}
		default:
			if linked {
				return errInvestigationUncertain
			}
		}
		return nil
	}, func(p string, st os.FileInfo) { observed[p] = st })
	if err != nil || (m.Phase != "reserved" && intentCount != 1) {
		return false, false, errInvestigationUncertain
	}
	for p, st := range observed {
		if ctx.Err() != nil || !syncAuditSegment(p, st) {
			return false, false, errInvestigationUncertain
		}
	}
	if syncDeliveryDir(filepath.Dir(a.persistPath)) != nil || ctx.Err() != nil {
		return false, false, errInvestigationUncertain
	}
	return terminalCount == 1, recoveryCount == 1, nil
}

// Explicit administrative closure only. Never replay a draft save/delete,
// fabricate the original terminal, or infer dispatch from a matching image.
func (a *adminServer) handleDraftRecovery(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	config := a.srv.configPath
	if strings.TrimSpace(config) == "" {
		http.Error(w, "draft storage unavailable", 503)
		return
	}
	m, raw, e := readDraftTxn(config)
	if e != nil {
		http.Error(w, "draft recovery record unavailable; preserve evidence", 503)
		return
	}
	if r.Method == http.MethodGet {
		if r.URL.RawQuery != "" {
			http.Error(w, "invalid recovery selector", 400)
			return
		}
		if m == nil {
			writeJSON(w, map[string]any{"pending": false})
			return
		}
		// The unique recovery identity and monotonic phase/outcome bind the
		// operator's selection without publishing private image fingerprints.
		writeJSON(w, map[string]any{"pending": true, "intent_id": m.IntentID, "phase": m.Phase, "outcome": m.Outcome, "action": m.Action, "recovery_id": m.RecoveryID})
		return
	}
	if r.Method != http.MethodPost || r.URL.RawQuery != "" {
		http.Error(w, "invalid recovery operation", 400)
		return
	}
	var req struct {
		IntentID   string `json:"intent_id"`
		RecoveryID string `json:"recovery_id"`
		Phase      string `json:"phase"`
		Outcome    string `json:"outcome"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || !validDeliveryEventID(req.IntentID) || !validDeliveryEventID(req.RecoveryID) {
		http.Error(w, "invalid recovery selector", 400)
		return
	}
	if m == nil || req.IntentID != m.IntentID || req.RecoveryID != m.RecoveryID || req.Phase != m.Phase || req.Outcome != m.Outcome || !samePolicyReviewMethod(policyReviewActor(who(r)), m.Actor) {
		http.Error(w, "record changed or dispatch outcome unresolved; preserve evidence", 409)
		return
	}
	// A distinct manual receipt is required even if the original terminal
	// is present. Observing current bytes is never a claim of original dispatch.
	observation, e := m.observation(config)
	if e != nil {
		http.Error(w, "draft image is not the exact recorded predecessor or target; preserve evidence", 409)
		return
	}
	terminal, recovered, e := observeDraftTxnAudit(r.Context(), a.audit, *m, observation)
	if e != nil {
		http.Error(w, "retained audit evidence unavailable", 503)
		return
	}
	if !recovered {
		reservation, e := a.audit.reserveAuditWrites(1)
		if e != nil {
			http.Error(w, "recovery audit capacity unavailable", 503)
			return
		}
		defer a.audit.releaseAuditWrites(reservation)
		if r.Context().Err() != nil || !a.apiGovernanceIdentity(r, roleAdmin) {
			http.Error(w, "forbidden", 403)
			return
		}
		row := a.audit.addCapacityEntry(policyReviewActor(who(r)), draftRecoveryAction, m.recoveryDetail(observation, terminal), m.RecoveryID, nil, reservation)
		if !row.Durable || row.Truncated || row.EventID != m.RecoveryID {
			http.Error(w, "recovery observation durability unconfirmed", 503)
			return
		}
		if t, ok, scanErr := observeDraftTxnAudit(r.Context(), a.audit, *m, observation); scanErr != nil || t != terminal || !ok {
			http.Error(w, "retained recovery observation unconfirmed", 503)
			return
		}
	}
	if r.Context().Err() != nil || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	if latest, err := m.observation(config); err != nil || latest != observation {
		http.Error(w, "draft observation changed; preserve evidence", 409)
		return
	}
	if r.Context().Err() != nil || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	if e = clearDraftTxn(config, raw); e != nil {
		http.Error(w, "record clearance unconfirmed; preserve evidence", 503)
		return
	}
	writeJSON(w, map[string]any{"reconciled": true, "replayed": false, "original_terminal_observed": terminal, "observation": observation, "active_config_changed": false})
}

var errDraftRecoveryPending = errors.New("draft operation not performed: pending draft recovery record; inspect Recovery Console")

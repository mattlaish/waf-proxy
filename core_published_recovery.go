package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Confirm the exact on-disk, typed pending image, not a candidate retained
// only in memory after a failed rename. Under the caller's store lock and
// existing single-writer custody; no claim against hostile local writers.
func confirmPublishedCoreState(path string, check func([]byte) bool) error {
	raw, err := packageReadState(path, packageAPIStateMax, false)
	if err != nil || packageDecodeAPIState(filepath.Base(path), raw) != nil || !check(raw) {
		return errInvestigationUncertain
	}
	st, err := os.Lstat(path)
	if err != nil || !securityHistoryOwned(st) {
		return errInvestigationUncertain
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errInvestigationUncertain
	}
	defer f.Close()
	got, err := f.Stat()
	if err != nil || !os.SameFile(st, got) || got.Size() != int64(len(raw)) || f.Sync() != nil || syncDeliveryDir(filepath.Dir(path)) != nil {
		return errInvestigationUncertain
	}
	latest, err := packageReadState(path, packageAPIStateMax, false)
	named, e := os.Lstat(path)
	if err != nil || e != nil || !os.SameFile(st, named) || !bytes.Equal(raw, latest) {
		return errInvestigationUncertain
	}
	return nil
}

// A separate observation of published state can resolve a missing terminal.
// Never synthesize the original actor's committed audit row. A prior exact
// recovery observation may be reused after a crash before marker clearing.
func exactPublishedCoreAudit(ctx context.Context, a *auditLog, actor, intentID, intentAction, intentDetail, terminalAction, terminalDetail, recoveryAction, recoveryDetail string) (bool, error) {
	return exactCoreRecoveryAudit(ctx, a, actor, intentID, intentAction, intentDetail, terminalAction, terminalDetail, recoveryAction, recoveryDetail, false)
}

func exactCoreRecoveryAudit(ctx context.Context, a *auditLog, actor, intentID, intentAction, intentDetail, terminalAction, terminalDetail, recoveryAction, recoveryDetail string, reserved bool) (bool, error) {
	return observeCoreRecoveryAudit(ctx, a, actor, intentID, intentAction, intentDetail, terminalAction, terminalDetail, recoveryAction, recoveryDetail, reserved, false)
}

// Observe original retained evidence and at most one existing recovery receipt.
// The receipt is not a replacement for an original committed terminal.
func observeCoreRecoveryAudit(ctx context.Context, a *auditLog, actor, intentID, intentAction, intentDetail, terminalAction, terminalDetail, recoveryAction, recoveryDetail string, reserved, requireTerminal bool) (bool, error) {
	if a == nil || !validDeliveryEventID(intentID) || !a.persistMu.TryLock() {
		return false, errInvestigationUncertain
	}
	defer a.persistMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	intents, terminals, recovered := 0, 0, 0
	terminalID, recoveryID := "", ""
	observed := map[string]os.FileInfo{}
	hasIntent := func(detail string) bool {
		for _, f := range strings.Fields(detail) {
			if f == "intent="+intentID {
				return true
			}
		}
		return false
	}
	family := strings.TrimSuffix(terminalAction, ".committed")
	err := a.scanAuditEvidence(ctx, true, func(_ string, line []byte) error {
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
		if row.EventID == intentID {
			intents++
			if terminals != 0 || recovered != 0 || row.User != actor || !validReceiptAudit(row, intentAction, intentDetail) {
				return errInvestigationUncertain
			}
		}
		linked := hasIntent(row.Detail)
		if row.Action == terminalAction && (linked || row.Detail == terminalDetail || !requireTerminal && strings.HasPrefix(row.Detail, intentDetail+" ")) {
			if !requireTerminal || intents != 1 || recovered != 0 || row.EventID == intentID || row.User != actor || !validReceiptAudit(row, terminalAction, terminalDetail) {
				return errInvestigationUncertain
			}
			terminals++
			terminalID = row.EventID
		}
		if reserved && linked && row.Action != recoveryAction {
			return errInvestigationUncertain
		}
		if linked && row.Action != recoveryAction && (row.Action == family+".prepared_base_canceled" || row.Action == family+".published_state_recovered" || row.Action == family+".refused_before_publication" || row.Action == family+".prepare_refused" || row.Action == family+".reserved_base_canceled" || row.Action == family+".reconciled") {
			return errInvestigationUncertain
		}
		if linked && row.Action == recoveryAction {
			recovered++
			if !samePolicyReviewMethod(row.User, actor) || (!reserved && intents != 1) || intents > 1 || requireTerminal && terminals != 1 || row.EventID == intentID || row.EventID == terminalID || !validReceiptAudit(row, recoveryAction, recoveryDetail) {
				return errInvestigationUncertain
			}
			recoveryID = row.EventID
		}
		return nil
	}, func(p string, st os.FileInfo) { observed[p] = st })
	if err != nil || (!reserved && intents != 1) || intents > 1 || recovered > 1 || requireTerminal && terminals != 1 {
		return false, errInvestigationUncertain
	}
	// Count every occurrence of each retained ID, not just matching action rows.
	expected := map[string]int{}
	if intents == 1 {
		expected[intentID] = 1
	}
	if terminals == 1 {
		expected[terminalID] = 1
	}
	if recovered == 1 {
		expected[recoveryID] = 1
	}
	if len(expected) != intents+terminals+recovered {
		return false, errInvestigationUncertain
	}
	counts := map[string]int{}
	err = a.scanAuditEvidence(ctx, true, func(_ string, line []byte) error {
		var row auditEntry
		if json.Unmarshal(line, &row) != nil {
			return errInvestigationUncertain
		}
		if _, ok := expected[row.EventID]; ok {
			counts[row.EventID]++
		}
		return nil
	}, func(p string, st os.FileInfo) {
		if !sameAuditHistoryObservation(observed[p], st) {
			observed[p] = nil
		}
	})
	if err != nil {
		return false, errInvestigationUncertain
	}
	for id, n := range expected {
		if counts[id] != n {
			return false, errInvestigationUncertain
		}
	}
	for p, st := range observed {
		if ctx.Err() != nil || st == nil || !syncAuditSegment(p, st) {
			return false, errInvestigationUncertain
		}
	}
	if syncDeliveryDir(filepath.Dir(a.persistPath)) != nil || ctx.Err() != nil {
		return false, errInvestigationUncertain
	}
	return recovered == 1, nil
}

// Shared finalization of the six existing local API-store recovery paths.
// Caller holds applyMu and the corresponding store lock. An already-clean
// disk image is admissible only with a prior exact recovery receipt; never
// create a receipt to justify a marker that has already disappeared.
// Inspect only existing typed pending markers under applyMu. The caller's
// own store lock is already held, so do not acquire any other store mutex.
// A reused intent ID across different stores must never authorize a clear.
func coreRecoveryMarkerUnique(ctx context.Context, configPath, family, id string, clean bool) bool {
	if configPath == "" || !validDeliveryEventID(id) {
		return false
	}
	owners := map[string]string{
		"api_schema_review": "api-schema.json", "api_investigation": "api-bola-policy.json",
		"api_operation_management": "api-operations.json", "api_sequence_management": "api-sequence.json", "api_locator_management": "api-object-locators.json",
		"api_contract_import": "api-contracts.json", "api_contract_match": "api-contracts.json", "api_contract_compare": "api-contracts.json",
		coreGraphQLAction: "api-graphql.json", coreIdentityAction: "api-identity.json", corePositiveAction: "api-positive-schema.json",
	}
	owner := owners[family]
	if owner == "" {
		return false
	}
	seen := map[string]bool{}
	matches, total := 0, 0
	for _, name := range owners {
		if ctx.Err() != nil {
			return false
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		raw, err := packageReadState(apiSecurityStatePath(configPath, name), packageAPIStateMax, false)
		if os.IsNotExist(err) {
			if name == owner {
				return false
			}
			continue
		}
		if err != nil || packageDecodeAPIState(name, raw) != nil {
			return false
		}
		total += len(raw)
		if total > 128<<20 {
			return false
		}
		var envelope struct {
			Pending *struct {
				IntentID string `json:"intent_id"`
			} `json:"pending"`
		}
		if json.Unmarshal(raw, &envelope) != nil {
			return false
		}
		if envelope.Pending == nil {
			if name == owner && !clean {
				return false
			}
			continue
		}
		if !validDeliveryEventID(envelope.Pending.IntentID) {
			return false
		}
		if name == owner && (clean || envelope.Pending.IntentID != id) {
			return false
		}
		if envelope.Pending.IntentID == id {
			if name != owner {
				return false
			}
			matches++
		}
	}
	if clean {
		return matches == 0
	}
	return matches == 1
}

func (a *adminServer) recoverCoreMarker(ctx context.Context, reviewer, actor, intentID, family, intentDetail, terminalDetail, phase, base, result string, acceptPrepared, acceptPublished bool, observe func() (bool, error), authorize func() bool) (bool, error) {
	if ctx.Err() != nil || !authorize() || !samePolicyReviewMethod(reviewer, actor) || !scopeDigest(result) || (phase != "" && phase != "reserved" && phase != "prepared" && phase != "published") || (acceptPrepared && acceptPublished) {
		return false, errInvestigationUncertain
	}
	clean, err := observe()
	if err != nil || clean && phase == "" || a.srv == nil || !coreRecoveryMarkerUnique(ctx, a.srv.configPath, family, intentID, clean) {
		return false, errInvestigationUncertain
	}
	action, detail := family+".reconciled", "intent="+intentID+" result="+result
	reserved, requireTerminal := false, true
	switch {
	case phase == "prepared" || phase == "reserved":
		if !acceptPrepared || acceptPublished || !scopeDigest(base) {
			return false, errInvestigationUncertain
		}
		reserved, requireTerminal = phase == "reserved", false
		action = family + "." + phase + "_base_canceled"
		detail = "intent=" + intentID + " base=" + base + " observation=" + phase + "_base_canceled"
	case acceptPrepared:
		return false, errInvestigationUncertain
	case acceptPublished:
		requireTerminal = false
		action = family + ".published_state_recovered"
		observation := "published_state_terminal_missing"
		// Preserve the exact historical receipt detail for these three stores.
		if family == coreIdentityAction || family == coreGraphQLAction || family == corePositiveAction {
			observation = "published_state_recovered"
		}
		detail += " observation=" + observation
	}
	prior, err := observeCoreRecoveryAudit(ctx, a.audit, actor, intentID, family+".intent", intentDetail, family+".committed", terminalDetail, action, detail, reserved, requireTerminal)
	if err != nil || ctx.Err() != nil || !authorize() || clean && !prior {
		return false, errInvestigationUncertain
	}
	if !prior {
		receipt := a.audit.addEntry(reviewer, action, detail)
		if receipt.User != reviewer || !validReceiptAudit(receipt, action, detail) {
			return false, errInvestigationUncertain
		}
		// A successful append is not itself an observed unique retained receipt.
		prior, err = observeCoreRecoveryAudit(ctx, a.audit, actor, intentID, family+".intent", intentDetail, family+".committed", terminalDetail, action, detail, reserved, requireTerminal)
		if err != nil || !prior {
			return false, errInvestigationUncertain
		}
	}
	after, err := observe()
	if err != nil || after != clean || ctx.Err() != nil || !authorize() || !coreRecoveryMarkerUnique(ctx, a.srv.configPath, family, intentID, clean) {
		return false, errInvestigationUncertain
	}
	return clean, nil
}

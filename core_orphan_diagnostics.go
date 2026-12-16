package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Targeted retained evidence only. Absence of a marker or terminal is not
// proof that an operation never ran, and does not authorize replay or repair.
func (a *adminServer) handleCoreOrphanDiagnostics(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	id := firstScopeValue(q["intent_id"])
	if err != nil || len(q) != 1 || !validDeliveryEventID(id) {
		http.Error(w, "invalid intent selector", 400)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "forbidden", 403)
		return
	}
	markers := 0
	if s := a.srv.bolaPolicy; s != nil {
		s.mu.RLock()
		if s.pending != nil && s.pending.IntentID == id {
			markers++
		}
		s.mu.RUnlock()
	}
	if s := a.srv.schema; s != nil {
		s.mu.RLock()
		if s.pending != nil && s.pending.IntentID == id {
			markers++
		}
		s.mu.RUnlock()
	}
	if s := a.srv.contracts; s != nil {
		s.mu.RLock()
		if s.pending != nil && s.pending.IntentID == id {
			markers++
		}
		s.mu.RUnlock()
	}
	if s := a.srv.graphql; s != nil {
		s.mu.RLock()
		if s.corePending != nil && s.corePending.IntentID == id {
			markers++
		}
		s.mu.RUnlock()
	}
	if s := a.srv.identity; s != nil {
		s.mu.RLock()
		if s.corePending != nil && s.corePending.IntentID == id {
			markers++
		}
		s.mu.RUnlock()
	}
	if s := a.srv.positiveSchema; s != nil {
		s.mu.RLock()
		if s.corePending != nil && s.corePending.IntentID == id {
			markers++
		}
		s.mu.RUnlock()
	}
	if s := a.srv.apiOps; s != nil {
		s.saveMu.Lock()
		if s.pending != nil && s.pending.IntentID == id {
			markers++
		}
		s.saveMu.Unlock()
	}
	if s := a.srv.sequence; s != nil {
		s.saveMu.Lock()
		if s.pending != nil && s.pending.IntentID == id {
			markers++
		}
		s.saveMu.Unlock()
	}
	if s := a.srv.objectLocators; s != nil {
		s.saveMu.Lock()
		if s.pending != nil && s.pending.IntentID == id {
			markers++
		}
		s.saveMu.Unlock()
	}
	if a.audit == nil || !a.audit.persistMu.TryLock() {
		http.Error(w, "retained evidence unavailable", 503)
		return
	}
	defer a.audit.persistMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	intents, refs := 0, 0
	kind := ""
	err = a.audit.scanAuditEvidence(ctx, true, func(_ string, line []byte) error {
		var row auditEntry
		if json.Unmarshal(line, &row) != nil || row.Time == "" || row.Action == "" {
			return errInvestigationUncertain
		}
		if row.EventID != "" {
			raw, e := json.Marshal(row)
			if e != nil || !bytes.Equal(raw, line) || !validDeliveryEventID(row.EventID) {
				return errInvestigationUncertain
			}
		}
		if row.EventID == id {
			switch row.Action {
			case "api_operation_management.intent", "api_sequence_management.intent", "api_locator_management.intent", coreGraphQLAction + ".intent", coreIdentityAction + ".intent", corePositiveAction + ".intent", "api_investigation.intent", "api_schema_review.intent", "api_contract_import.intent", "api_contract_match.intent", "api_contract_compare.intent", "config.draft_saved.intent", "config.draft_discarded.intent":
				kind = row.Action
			default:
				return errInvestigationUncertain
			}
			if !validReceiptAudit(row, row.Action, row.Detail) {
				return errInvestigationUncertain
			}
			intents++
		}
		switch row.Action {
		case "api_operation_management.reserved_base_canceled", "api_operation_management.committed", "api_operation_management.published_state_recovered", "api_operation_management.reconciled", "api_sequence_management.reserved_base_canceled", "api_sequence_management.committed", "api_sequence_management.published_state_recovered", "api_sequence_management.reconciled", "api_locator_management.reserved_base_canceled", "api_locator_management.committed", "api_locator_management.published_state_recovered", "api_locator_management.reconciled", coreGraphQLAction + ".reserved_base_canceled", coreIdentityAction + ".reserved_base_canceled", corePositiveAction + ".reserved_base_canceled", "api_investigation.reserved_base_canceled", "api_schema_review.reserved_base_canceled", "api_contract_import.reserved_base_canceled", "api_contract_match.reserved_base_canceled", "api_contract_compare.reserved_base_canceled", coreGraphQLAction + ".committed", coreGraphQLAction + ".prepared_base_canceled", coreGraphQLAction + ".published_state_recovered", coreGraphQLAction + ".reconciled", coreIdentityAction + ".committed", coreIdentityAction + ".prepared_base_canceled", coreIdentityAction + ".published_state_recovered", coreIdentityAction + ".reconciled", corePositiveAction + ".committed", corePositiveAction + ".prepared_base_canceled", corePositiveAction + ".published_state_recovered", corePositiveAction + ".reconciled", "api_investigation.prepared_base_canceled", "api_schema_review.prepared_base_canceled", "api_investigation.committed", "api_schema_review.committed", "api_contract_import.committed", "api_investigation.published_state_recovered", "api_schema_review.published_state_recovered", "api_contract_import.published_state_recovered", "api_investigation.reconciled", "api_schema_review.reconciled", "api_contract_import.reconciled", "api_contract_match.committed", "api_contract_compare.committed", "api_contract_match.published_state_recovered", "api_contract_compare.published_state_recovered", "api_contract_match.reconciled", "api_contract_compare.reconciled", "api_contract_import.refused_before_publication", "api_contract_match.refused_before_publication", "api_contract_compare.refused_before_publication", "api_contract_import.prepared_base_canceled", "api_contract_match.prepared_base_canceled", "api_contract_compare.prepared_base_canceled", "config.draft_saved", "config.draft_saved.not_performed", "config.draft_saved.uncertain", "config.draft_discarded", "config.draft_discarded.not_performed", "config.draft_discarded.uncertain", draftRecoveryAction:
			for _, field := range strings.Fields(row.Detail) {
				if field == "intent="+id {
					refs++
					break
				}
			}
		}
		return nil
	}, nil)
	if err == nil && (kind == "config.draft_saved.intent" || kind == "config.draft_discarded.intent") {
		m, _, readErr := readDraftTxn(a.srv.configPath)
		if readErr != nil {
			err = readErr
		} else if m != nil && m.IntentID == id {
			markers++
		}
	}
	if err != nil || intents != 1 || markers > 1 || !a.apiGovernanceIdentity(r, roleAdmin) {
		http.Error(w, "evidence unavailable or ambiguous", 503)
		return
	}
	writeJSON(w, map[string]any{"intent_id": id, "intent_action": kind, "retained_reference_rows": refs, "live_pending_markers": markers, "possible_unresolved_orphan": markers == 0 && refs == 0, "coverage": "retained_local_audit_and_nine_live_stores_and_auxiliary_draft", "orphan_proven": false, "automatic_replay": false, "state_changed": false})
}

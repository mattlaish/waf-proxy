package main

// E06.2: read-only reconciliation against operator-supplied independent query
// results. No receiver URL, credential, raw document, write, replay or proof
// of query provenance is accepted. A matching digest is comparison evidence,
// not authenticated external indexing or completeness.
import (
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

const siemReadbackSchema = "waf.siem.readback.comparison.v1"
const siemReadbackMaxRows = 16

type siemReadbackQuery struct {
	id      string
	lookup  bool
	digests []string
}

func validSIEMReadbackDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s
}

// Distinct branch of the existing global audit search, never the scoped route.
// Exactly one Event ID; no time/site/other filters may narrow a comparison.
// missing means a completed exact query returned zero rows, not query failure.
func parseSIEMReadback(raw string) (siemReadbackQuery, bool) {
	var q siemReadbackQuery
	if len(raw) > 4096 {
		return q, false
	}
	v, err := url.ParseQuery(raw)
	if err != nil || len(v) != 2 || len(v["event_id"]) != 1 || len(v["siem_readback"]) != 1 {
		return q, false
	}
	q.id = v.Get("event_id")
	if !validDeliveryEventID(q.id) {
		return q, false
	}
	s := v.Get("siem_readback")
	if s == "lookup" {
		q.lookup = true
		return q, true
	}
	if s == "missing" {
		return q, true
	}
	q.digests = strings.Split(s, ",")
	if len(q.digests) > siemReadbackMaxRows {
		return q, false
	}
	for _, d := range q.digests {
		if !validSIEMReadbackDigest(d) {
			return q, false
		}
	}
	return q, true
}

type siemReadbackComparison struct {
	Schema                string `json:"schema"`
	EventID               string `json:"event_id"`
	LocalState            string `json:"local_state"`
	LocalReference        string `json:"local_reference"`
	ExpectedSHA256        string `json:"expected_sha256,omitempty"`
	LocalPending          int    `json:"local_pending"`
	LocalOutcomes         int    `json:"local_outcomes"`
	SuppliedRows          int    `json:"supplied_rows"`
	MatchingRows          int    `json:"matching_rows"`
	ConflictingRows       int    `json:"conflicting_rows"`
	Comparison            string `json:"comparison"`
	Source                string `json:"source"`
	ExternalIndexVerified bool   `json:"external_index_verified"`
}

// Caller holds the existing outbox mutex. Scan the full bounded retained state,
// not the 20-item Console sample. Ambiguity or missing local proof cannot pass.
func compareSIEMReadback(q siemReadbackQuery, s *outboxState) siemReadbackComparison {
	v := siemReadbackComparison{Schema: siemReadbackSchema, EventID: q.id, LocalState: "unavailable", LocalReference: "none", Comparison: "local_evidence_unavailable", Source: "operator_supplied_not_authenticated", SuppliedRows: len(q.digests)}
	if s == nil {
		return v
	}
	v.LocalState = "ready"
	var pending *outboxRecord
	var outcome *outboxOutcome
	for i := range s.Records {
		if s.Records[i].EventID == q.id {
			v.LocalPending++
			pending = &s.Records[i]
		}
	}
	for i := range s.Recent {
		if s.Recent[i].EventID == q.id {
			v.LocalOutcomes++
			outcome = &s.Recent[i]
		}
	}
	switch {
	case v.LocalPending+v.LocalOutcomes > 1:
		v.LocalReference = "ambiguous_local_identity"
	case pending != nil:
		v.LocalReference = "pending_without_siem_projection"
		if pending.SIEM != nil && pending.SIEM.valid() && pending.SIEM.EventID == q.id {
			if b, err := json.Marshal(pending.SIEM); err == nil {
				v.ExpectedSHA256 = siemDigest(b)
				v.LocalReference = "pending_delivery_uncertain"
			}
		}
	case outcome != nil:
		v.LocalReference = "outcome_without_receiver_assertion"
		if outcome.Status == "transport_accepted" && outcome.Receipt != nil && outcome.Receipt.EventID == q.id && outcome.Receipt.Schema == siemReceiptSchema && validSIEMReadbackDigest(outcome.Receipt.PayloadSHA256) && (outcome.Receipt.Status == "persisted" || outcome.Receipt.Status == "already_persisted") {
			v.ExpectedSHA256 = outcome.Receipt.PayloadSHA256
			v.LocalReference = "retained_receiver_assertion"
		} else if s.Version == 3 && outcome.Receipt == nil && validSIEMReadbackDigest(outcome.IntendedPayloadSHA256) {
			switch outcome.Status {
			case "expired":
				v.LocalReference = "expired_intended_payload_delivery_unconfirmed"
				v.ExpectedSHA256 = outcome.IntendedPayloadSHA256
			case "terminal_refused":
				v.LocalReference = "refused_intended_payload_delivery_unconfirmed"
				v.ExpectedSHA256 = outcome.IntendedPayloadSHA256
			}
		}
	default:
		v.LocalReference = "not_in_retained_local_sample"
	}
	if v.ExpectedSHA256 == "" {
		v.Comparison = "no_unambiguous_local_digest"
		return v
	}
	if q.lookup {
		v.Comparison = "reference_only"
		return v
	}
	for _, d := range q.digests {
		if d == v.ExpectedSHA256 {
			v.MatchingRows++
		} else {
			v.ConflictingRows++
		}
	}
	switch {
	case len(q.digests) == 0:
		v.Comparison = "reported_missing"
	case v.ConflictingRows > 0:
		v.Comparison = "reported_digest_conflict"
	case v.MatchingRows > 1:
		v.Comparison = "reported_duplicate_matches"
	default:
		v.Comparison = "reported_single_match"
	}
	return v
}

func (n *notifier) siemReadback(q siemReadbackQuery) siemReadbackComparison {
	if n == nil || n.outbox == nil {
		return compareSIEMReadback(q, nil)
	}
	o := n.outbox
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.broken {
		return compareSIEMReadback(q, nil)
	}
	return compareSIEMReadback(q, &o.state)
}

// Current retained-state diagnostics only. Counts overlap deliberately; due
// means time-eligible, not guaranteed delivery, and held means policy mismatch.
// No historical loss estimate is fabricated from bounded samples.
type siemLocalDiagnostics struct {
	Capacity                  int        `json:"capacity"`
	AtCapacity                bool       `json:"at_capacity"`
	PendingDue                int        `json:"pending_due"`
	PendingExpired            int        `json:"pending_expired"`
	PendingRetrying           int        `json:"pending_retrying"`
	PendingReceiptFailures    int        `json:"pending_receipt_failures"`
	TerminalPayloadReferences int        `json:"terminal_payload_references"`
	TerminalWithoutReference  int        `json:"terminal_without_reference"`
	RepeatedIdentityRows      int        `json:"repeated_identity_rows"`
	OldestPending             *time.Time `json:"oldest_pending,omitempty"`
	LossCoverage              string     `json:"loss_coverage"`
}

func localSIEMDiagnostics(s outboxState, policy string, now time.Time) siemLocalDiagnostics {
	v := siemLocalDiagnostics{Capacity: outboxCapacity, AtCapacity: len(s.Records) >= outboxCapacity, LossCoverage: "bounded_local_state_not_end_to_end_loss_ledger"}
	seen := make(map[string]bool, len(s.Records)+len(s.Recent))
	observe := func(id string) {
		if seen[id] {
			v.RepeatedIdentityRows++
		}
		seen[id] = true
	}
	for _, r := range s.Records {
		observe(r.EventID)
		if v.OldestPending == nil || r.Created.Before(*v.OldestPending) {
			t := r.Created.UTC()
			v.OldestPending = &t
		}
		if !now.Before(r.Created.Add(outboxTTL)) {
			v.PendingExpired++
		} else if policy != "" && r.Policy == policy && !now.Before(r.Next) {
			v.PendingDue++
		}
		if r.Attempts > 0 {
			v.PendingRetrying++
		}
		if r.LastAttemptReason == "receipt_missing_or_invalid" {
			v.PendingReceiptFailures++
		}
	}
	for _, r := range s.Recent {
		observe(r.EventID)
		if r.Status == "terminal_refused" || r.Status == "expired" {
			if s.Version == 3 && validSIEMReadbackDigest(r.IntendedPayloadSHA256) {
				v.TerminalPayloadReferences++
			} else {
				v.TerminalWithoutReference++
			}
		}
	}
	return v
}

// Optional stricter wire projection for search results. Filtering occurs before
// masking, so exact site queries remain possible without echoing site labels.
// Preserve the existing metadata mask and evidence hashes. This is not
// anonymization: correlation IDs, event times and rule/status numbers remain.
func applyAuditCorrelationMask(q auditSearchQuery, r *auditSearchResult) {
	if !q.correlationOnly {
		return
	}
	for i, e := range r.Events {
		v := auditSearchEvent{OccurredAt: e.OccurredAt, CorazaObserved: e.CorazaObserved, SecurityBlock: e.SecurityBlock, RulesTruncated: e.RulesTruncated, Method: auditSearchMethod(e.Method), Durability: "unknown"}
		switch e.Kind {
		case "admin_audit", "rule_match", "access", "transaction_match", "attack_notification", "incident":
			v.Kind = e.Kind
		default:
			v.Kind = "unknown"
		}
		switch e.Durability {
		case "not_confirmed", "source_reported_committed", "memory_sample", "retained_file_observed", "local_history_observed":
			v.Durability = e.Durability
		}
		switch e.CorrelationBasis {
		case "server_request_context", "alert_engine_incident", "coraza_transaction_final_observation":
			v.CorrelationBasis = e.CorrelationBasis
		}
		if validDeliveryEventID(e.EventID) {
			v.EventID = e.EventID
		}
		if validDeliveryEventID(e.RequestID) {
			v.RequestID = e.RequestID
		}
		if validDeliveryEventID(e.IncidentID) {
			v.IncidentID = e.IncidentID
		}
		if e.HTTPStatus >= 100 && e.HTTPStatus <= 599 {
			v.HTTPStatus = e.HTTPStatus
		}
		if e.RuleID > 0 {
			v.RuleID = e.RuleID
		}
		r.Events[i] = v
	}
	r.Masking = "correlation_only_without_free_text_labels_ip_or_actor"
}

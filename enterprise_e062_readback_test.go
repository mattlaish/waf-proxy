package main

// Deferred with all product tests under Implementation First. These cases
// are authored expectations only; no build/test result is claimed.
import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestE062ImplementationFirstReadback(t *testing.T) {
	id := strings.Repeat("a", 32)
	digest := strings.Repeat("b", 64)
	other := strings.Repeat("c", 64)
	s := outboxState{Version: 2, Recent: []outboxOutcome{{EventID: id, At: time.Now().UTC(), Status: "transport_accepted", Receipt: &siemReceipt{Schema: siemReceiptSchema, EventID: id, PayloadSHA256: digest, Status: "persisted"}}}}
	for _, tc := range []struct {
		input, want           string
		matching, conflicting int
	}{
		{"lookup", "reference_only", 0, 0}, {"missing", "reported_missing", 0, 0}, {digest, "reported_single_match", 1, 0}, {digest + "," + digest, "reported_duplicate_matches", 2, 0}, {digest + "," + other, "reported_digest_conflict", 1, 1},
	} {
		q, ok := parseSIEMReadback(url.Values{"event_id": {id}, "siem_readback": {tc.input}}.Encode())
		if !ok {
			t.Fatal("valid query refused")
		}
		v := compareSIEMReadback(q, &s)
		if v.Comparison != tc.want || v.ExpectedSHA256 != digest || v.MatchingRows != tc.matching || v.ConflictingRows != tc.conflicting || v.ExternalIndexVerified {
			t.Fatalf("wrong comparison: %+v", v)
		}
	}
	q, _ := parseSIEMReadback("event_id=" + id + "&siem_readback=" + digest)
	if v := compareSIEMReadback(q, nil); v.Comparison != "local_evidence_unavailable" || v.ExternalIndexVerified {
		t.Fatal(v)
	}
	s.Recent = append(s.Recent, s.Recent[0])
	if v := compareSIEMReadback(q, &s); v.Comparison != "no_unambiguous_local_digest" || v.ExpectedSHA256 != "" {
		t.Fatal(v)
	}
	for _, raw := range []string{"event_id=" + id + "&siem_readback=lookup&site=x", "event_id=" + id + "&siem_readback=lookup&siem_readback=missing", "event_id=" + id + "&siem_readback=Bearer-secret", "event_id=" + id + "&siem_readback=" + strings.Repeat(digest+",", 16) + digest} {
		if _, ok := parseSIEMReadback(raw); ok {
			t.Fatal("invalid input admitted")
		}
		if _, err := parseAuditSearch(raw); err == nil {
			t.Fatal("readback admitted through normal/scoped parser")
		}
	}
}

func TestE062ImplementationFirstPendingAndHealth(t *testing.T) {
	now := time.Now().UTC()
	id := strings.Repeat("a", 32)
	policy := strings.Repeat("b", 64)
	e := &siemExportEvent{Schema: siemExportSchema, EventID: id, OccurredAt: now, Kind: notifyInfo, Level: "info"}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	s := outboxState{Version: 2, Records: []outboxRecord{{EventID: id, Created: now.Add(-time.Hour), Next: now, Policy: policy, SIEM: e, Attempts: 1, LastAttemptReason: "receipt_missing_or_invalid"}}}
	v := compareSIEMReadback(siemReadbackQuery{id: id, digests: []string{siemDigest(b)}}, &s)
	if v.LocalReference != "pending_delivery_uncertain" || v.Comparison != "reported_single_match" || v.ExternalIndexVerified {
		t.Fatal(v)
	}
	h := localSIEMDiagnostics(s, policy, now)
	if h.PendingDue != 1 || h.PendingReceiptFailures != 1 || h.PendingRetrying != 1 || h.PendingExpired != 0 {
		t.Fatal(h)
	}
	s.Records[0].Created = now.Add(-outboxTTL)
	h = localSIEMDiagnostics(s, policy, now)
	if h.PendingDue != 0 || h.PendingExpired != 1 {
		t.Fatal(h)
	}
	o := notificationOutbox{state: s, broken: true, lastError: "no space left on device"}
	stats := o.stats(policy)
	if stats["state"] != "storage_error" || stats["snapshot_trusted"] != false {
		t.Fatal(stats)
	}
	for _, k := range []string{"durable_pending", "last_outcome", "transport_accepted", "local_diagnostics"} {
		if _, ok := stats[k]; ok {
			t.Fatal("untrusted snapshot exposed", k)
		}
	}
}

func TestE062ImplementationFirstCorrelationMask(t *testing.T) {
	q, err := parseAuditSearch("mask=correlation&site=example")
	if err != nil || !q.masked || !q.correlationOnly {
		t.Fatal(q, err)
	}
	id := strings.Repeat("a", 32)
	original := auditSearchEvent{Kind: "access", Site: "site-secret", ClientIP: "192.0.2.1", Actor: "actor-secret", Action: "action-secret", Severity: "severity-secret", RequestID: id, Method: "GET", HTTPStatus: 403, Durability: "memory_sample", CorrelationBasis: "server_request_context"}
	r := auditSearchResult{Events: []auditSearchEvent{original}}
	applyAuditCorrelationMask(q, &r)
	v := r.Events[0]
	if v.Site != "" || v.ClientIP != "" || v.Actor != "" || v.Action != "" || v.Severity != "" || v.RequestID != id || v.HTTPStatus != 403 || v.Method != "GET" || v.CorrelationBasis != "server_request_context" {
		t.Fatal(v)
	}
	if r.Masking != "correlation_only_without_free_text_labels_ip_or_actor" {
		t.Fatal(r.Masking)
	}
	if original.Site != "site-secret" {
		t.Fatal("original evidence changed")
	}
}

// Deferred expectations for terminal local intended payload references. Old
// terminal outcomes without a reference must remain unknown, never fabricated.
func TestE062ImplementationFirstTerminalReference(t *testing.T) {
	now := time.Now().UTC()
	id := strings.Repeat("a", 32)
	e := &siemExportEvent{Schema: siemExportSchema, EventID: id, OccurredAt: now, Kind: notifyInfo, Level: "info"}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	digest := siemDigest(b)
	for _, status := range []string{"expired", "terminal_refused"} {
		s := outboxState{Version: 2}
		noteOutboxOutcome(&s, outboxRecord{EventID: id, SIEM: e}, status, now, nil)
		if s.Version != 3 || len(s.Recent) != 1 || s.Recent[0].IntendedPayloadSHA256 != digest || s.Recent[0].Receipt != nil {
			t.Fatal(s)
		}
		raw, err := encodeOutbox(s)
		if err != nil {
			t.Fatal(err)
		}
		reopened, err := decodeOutbox(raw)
		if err != nil {
			t.Fatal(err)
		}
		v := compareSIEMReadback(siemReadbackQuery{id: id, digests: []string{digest}}, &reopened)
		if v.Comparison != "reported_single_match" || v.ExpectedSHA256 != digest || v.ExternalIndexVerified || !strings.HasSuffix(v.LocalReference, "delivery_unconfirmed") {
			t.Fatal(v)
		}
		h := localSIEMDiagnostics(reopened, "", now)
		if h.TerminalPayloadReferences != 1 || h.TerminalWithoutReference != 0 {
			t.Fatal(h)
		}
		reopened.Version = 2
		if validateOutboxState(reopened) == nil {
			t.Fatal("v2 admitted v3 reference")
		}
		reopened.Version = 3
		reopened.Recent[0].Status = "transport_accepted"
		if validateOutboxState(reopened) == nil {
			t.Fatal("intended digest accepted as successful outcome")
		}
		reopened.Recent[0].Status = status
		reopened.Recent[0].IntendedPayloadSHA256 = "invalid"
		if validateOutboxState(reopened) == nil {
			t.Fatal("invalid digest accepted")
		}
		reopened.Recent[0].IntendedPayloadSHA256 = ""
		reopened.Version = 2
		if err := validateOutboxState(reopened); err != nil {
			t.Fatal(err)
		}
		if v := compareSIEMReadback(siemReadbackQuery{id: id, digests: []string{digest}}, &reopened); v.ExpectedSHA256 != "" || v.Comparison != "no_unambiguous_local_digest" {
			t.Fatal(v)
		}
	}
}

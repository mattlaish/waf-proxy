package main

import (
	"testing"
)

func TestC2C5PolicyReviewObservationFence(t *testing.T) {
	type route struct{ method, pattern string }
	// Still fenced pending source closure.
	pendingReview := []route{
		{"POST", "POST /api/security/operations/reclassify"},
		{"POST", "POST /api/security/sequence/relearn"},
		{"POST", "POST /api/security/sequence/exceptions"},
	}
	for _, tc := range pendingReview {
		if policyReviewMutationAllowed(tc.method, tc.pattern) {
			t.Fatalf("expected %s %s to remain fenced pending source closure", tc.method, tc.pattern)
		}
	}
	// Admitted through the fence for restorative / non-suppressing actions
	// only; the handlers and stores refuse Ignore, LEARN, overwrites and
	// other variants (see policyReviewMutationAllowed).
	restorative := []route{
		{"POST", "POST /api/security/operations/{id}/ignore"},
		{"POST", "POST /api/security/sequence/mode"},
		{"DELETE", "DELETE /api/security/sequence/exceptions/{exception_id}"},
		{"POST", "POST /api/security/object-locators/overrides"},
		{"DELETE", "DELETE /api/security/object-locators/overrides/{override_id}"},
		{"POST", "POST /api/security/bola/policies"},
		{"DELETE", "DELETE /api/security/bola/policies/{policy_id}"},
	}
	for _, tc := range restorative {
		if !policyReviewMutationAllowed(tc.method, tc.pattern) {
			t.Fatalf("expected restorative lane %s %s to be admitted", tc.method, tc.pattern)
		}
	}
	// Legacy unreviewed routes remain fenced.
	fenced := []string{
		"POST /api/reload",
		"POST /api/learn/apply",
		"POST /api/notifications/apply",
		"POST /api/pagepolicy/upsert",
		"POST /api/profiles/apply",
	}
	for _, p := range fenced {
		if policyReviewMutationAllowed("POST", p) {
			t.Fatalf("expected legacy route %s to remain fenced", p)
		}
	}
	// Owner decision 2026-12-23: operational actions that change no policy.
	for _, p := range []string{"POST /api/crawl", "POST /api/sitemap/clear", "POST /api/learn/clear", "POST /api/ai/test", "POST /api/ai/unblock"} {
		if !policyReviewMutationAllowed("POST", p) {
			t.Fatalf("expected operational route %s to be admitted", p)
		}
	}
}

func TestC3CoreAuditRecoveryReserveCoverage(t *testing.T) {
	actions := []string{
		"api_operation_management.committed",
		"api_operation_management.reconciled",
		"api_sequence_management.reserved_base_canceled",
		"api_locator_management.published_state_recovered",
		"ha_peer.reconciled_predecessor",
		"ha_peer.confirmed",
		"config.draft_saved",
		draftRecoveryAction,
	}
	for _, a := range actions {
		if !coreAuditRecoveryRecord(a) {
			t.Fatalf("expected %s to be covered by coreAuditRecoveryRecord", a)
		}
	}
}

func TestC4SyslogDeliveryStatsUnconfirmed(t *testing.T) {
	for _, proto := range []string{"udp", "tcp", "tls"} {
		s := newSyslogEngine(nil)
		s.storeConfig(SyslogConfig{Enabled: true, Protocol: proto, Host: "127.0.0.1", Port: 514})
		s.delivery.recordAt(s.delivery.current(), true)
		stats := s.deliveryStats()
		if stats["receipt_verified"] != false || stats["delivery_status"] != "UNCONFIRMED" || stats["state"] != "sent_unconfirmed" {
			t.Fatalf("proto=%s expected UNCONFIRMED sent_unconfirmed, got %#v", proto, stats)
		}
	}
}

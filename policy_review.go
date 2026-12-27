package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// One bounded, node-local pending proposal. All access is under server.applyMu.
// Restart invalidates every pending approval; the private journal retains snapshots.
const policyReviewTTL = 15 * time.Minute

type policyReview struct {
	Version   string               `json:"version"`
	Base      string               `json:"base_sha256"`
	Target    string               `json:"target_sha256"`
	Author    string               `json:"author"`
	Expires   time.Time            `json:"expires_at"`
	State     string               `json:"state"`
	Before    json.RawMessage      `json:"before"`
	After     json.RawMessage      `json:"after"`
	Emergency *reviewEmergency     `json:"emergency,omitempty"`
	Account   *reviewAccountChange `json:"account_change,omitempty"`
}

func reviewHash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func newPolicyReview(version, author string, base, target, before, after []byte, now time.Time) policyReview {
	return policyReview{Version: version, Base: reviewHash(base), Target: reviewHash(target), Author: author, Expires: now.Add(policyReviewTTL), State: "pending", Before: append(json.RawMessage(nil), before...), After: append(json.RawMessage(nil), after...)}
}
func (p policyReview) check(version, target, actor, action string, now time.Time) error {
	if p.State != "pending" || p.Version != version || p.Target != target || !now.Before(p.Expires) {
		return errors.New("review is stale, expired or unavailable")
	}
	switch action {
	case "approve", "reject":
		if actor == p.Author {
			return errors.New("independent reviewer required")
		}
	case "apply", "withdraw", "replace":
		if actor != p.Author {
			return errors.New("proposal author required")
		}
	default:
		return errors.New("unknown review action")
	}
	return nil
}

// Default-deny management mutations. Authenticated read routes retain existing
// RBAC. New mutation routes must be explicitly reviewed before admission.
func policyReviewMutationAllowed(method, pattern string) bool {
	if method == "GET" || method == "HEAD" || method == "OPTIONS" {
		return true
	}
	switch pattern {
	case "POST /api/users/create", "POST /api/users/update", "POST /api/users/password", "POST /api/users/delete", "POST /api/users/totp/reset-recovery", "POST /api/users/totp/enroll", "POST /api/users/totp/confirm", "POST /api/users/totp/disable", "POST /api/users/decision", "POST /api/notifications/test", "POST /api/syslog/test", "POST /api/ha/sync", "POST /api/fleet/policy-prepare", "POST /api/security/websocket-governance/terminate", "POST /api/security/identity/issuers/{issuer_id}/refresh":
		return method == "POST"
	case "POST /api/security/core-recovery/draft":
		// Existing admin-only exact draft reconciliation; the handler rechecks
		// the named governance identity and retained evidence before clearance.
		return method == "POST"
	case "POST /api/scoped/virtual-patch":
		return method == "POST"
	// Owner decision 2026-12-23: everyday operational actions, not policy
	// changes. Each keeps its role check (operator: crawl, AI test, AI
	// unblock; reviewer: site map and learning clear) and its audit entry.
	// Applying a suggested rule exclusion stays fenced: the console sends it
	// through an exact Policy Review proposal instead.
	case "POST /api/crawl", "POST /api/sitemap/clear", "POST /api/learn/clear", "POST /api/ai/test", "POST /api/ai/unblock":
		return method == "POST"
	// These two existing routes admit only restorative monitoring actions.
	// The handlers refuse Ignore and LEARN. Existing named reviewer and
	// durable checks still apply.
	case "POST /api/security/operations/{id}/ignore", "POST /api/security/sequence/mode":
		return method == "POST"
	// Existing creation routes admit only new non-suppressing definitions;
	// the original handlers and Store checks refuse overwrites and other variants.
	case "POST /api/security/bola/policies", "POST /api/security/object-locators/overrides":
		return method == "POST"
	// Existing BOLA deletion is limited by the transaction to a live,
	// enabled SUPPRESS review policy. Sequence exception removal is restricted
	// to a current enabled temporary exception. Exception creation remains fenced.
	// Locator deletion is restricted to removing SUPPRESS configuration.
	case "DELETE /api/security/bola/policies/{policy_id}", "DELETE /api/security/sequence/exceptions/{exception_id}", "DELETE /api/security/object-locators/overrides/{override_id}":
		return method == "DELETE"
	case "DELETE /api/scoped/virtual-patch":
		return method == "DELETE"
	case "POST /api/security/identity/issuers", "POST /api/security/schema/enforcement/{operation_id}/mode", "POST /api/security/schema/enforcement/{operation_id}/activate", "POST /api/security/schema/enforcement/{operation_id}/rollback", "POST /api/security/schema/enforcement/{operation_id}/exceptions", "POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle", "POST /api/security/identity/policies/{operation_id}", "POST /api/security/identity/recovery", "POST /api/security/schema/{id}/enforcement", "POST /api/security/schema/enforcement/recovery", "POST /api/security/graphql/schema-contracts", "POST /api/security/graphql/policies", "POST /api/security/graphql/recovery", "POST /api/scoped/rule-test", "POST /api/security/contracts/{id}/match", "POST /api/security/contracts/{id}/compare", "POST /api/scoped/pagepolicy/preview", "POST /api/security/contracts/import", "POST /api/security/contracts/recovery", "POST /api/security/schema/{id}/review", "POST /api/security/schema/recovery", "POST /api/policy-review/page-preview", "POST /api/security/investigation/recovery", "POST /api/security/upload-quarantine/delete", "POST /api/logout", "POST /api/admin/oidc/revoke", "POST /api/notifications/read", "POST /api/notifications/handle", "POST /api/notifications/dismiss", "POST /api/policy-review", "POST /api/policy-review/decision", "POST /api/audit/retention", "POST /api/audit/retention/export", "POST /api/audit/retention/receipt", "POST /api/soc/settings", "POST /api/soc/incidents", "POST /api/security/bola/evidence/{candidate_id}/workflow", "POST /api/security/sequence/violations/{violation_id}/workflow":
		return method == "POST"
	}
	return false
}

// A legacy PUT never publishes active configuration. Only an exact draft
// selector permits draft mutation; ambiguous query strings are refused.
func policyReviewRequestAllowed(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.Pattern == "PUT /api/config" && r.Method == http.MethodPut {
		q := r.URL.Query()
		return r.URL.RawQuery == "" || (len(q) == 1 && len(q["draft"]) == 1 && q.Get("draft") == "1" && r.URL.RawQuery == "draft=1")
	}
	if r.Pattern == "DELETE /api/config" && r.Method == http.MethodDelete {
		return r.URL.RawQuery == "draft=1"
	}
	return policyReviewMutationAllowed(r.Method, r.Pattern)
}

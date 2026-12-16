package main

// E06.2 R1: read-only, bounded projection of existing local samples. No new
// event store, enforcement authority or delivery acknowledgement. R2 adds exact
// request-context evidence and incident identities from the existing alert engine.
import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const auditSearchSchema = "waf.audit.local.v1"
const auditSearchMaxLimit = 200

// Nonzero-size private marker, never serialized or retaining runtime resources.
type auditScopeEpoch struct {
	marker byte
	id     string
}
type auditScopeStamp struct {
	binding string
	epoch   *auditScopeEpoch
}

// A source identity is not a correlation identity. Access/match sources do not
// supply event IDs. A legacy audit timestamp has no trustworthy timezone.
type auditSearchEvent struct {
	Kind             string     `json:"kind"`
	RequestID        string     `json:"request_id,omitempty"`
	IncidentID       string     `json:"incident_id,omitempty"`
	CorrelationBasis string     `json:"correlation_basis,omitempty"`
	CorazaObserved   bool       `json:"coraza_observed,omitempty"`
	SecurityBlock    bool       `json:"security_block_observed,omitempty"`
	RulesTruncated   bool       `json:"transaction_rules_truncated,omitempty"`
	OccurredAt       *time.Time `json:"occurred_at"`
	EventID          string     `json:"event_id,omitempty"`
	Site             string     `json:"site,omitempty"`
	ClientIP         string     `json:"client_ip,omitempty"`
	Method           string     `json:"method,omitempty"`
	HTTPStatus       int        `json:"http_status,omitempty"`
	RuleID           int        `json:"rule_id,omitempty"`
	Severity         string     `json:"severity,omitempty"`
	Actor            string     `json:"actor,omitempty"`
	Action           string     `json:"action,omitempty"`
	Durability       string     `json:"durability"`
}

type auditSearchSource struct {
	Kind                 string `json:"kind"`
	Available            bool   `json:"available"`
	SampleCount          int    `json:"sample_count"`
	Capacity             int    `json:"capacity"`
	AtCapacity           bool   `json:"at_capacity"`
	UnknownTime          int    `json:"unknown_time"`
	ParentSamples        int    `json:"parent_samples,omitempty"`
	ParentAtCapacity     bool   `json:"parent_at_capacity,omitempty"`
	MissingRequestIDs    int    `json:"missing_request_ids,omitempty"`
	ObservedTransactions int    `json:"observed_transactions,omitempty"`
	TruncatedRequests    int    `json:"truncated_requests,omitempty"`
}

type auditSearchResult struct {
	Schema              string                 `json:"schema"`
	Coverage            string                 `json:"coverage"`
	ExternalReceipt     string                 `json:"external_receipt"`
	SnapshotConsistency string                 `json:"snapshot_consistency"`
	Sources             []auditSearchSource    `json:"sources"`
	Events              []auditSearchEvent     `json:"events"`
	Matched             int                    `json:"matched_in_sample"`
	Limit               int                    `json:"limit"`
	Truncated           bool                   `json:"result_truncated"`
	Masking             string                 `json:"masking,omitempty"`
	RetentionSeconds    int                    `json:"visibility_retention_seconds,omitempty"`
	PolicyHead          string                 `json:"visibility_policy_head,omitempty"`
	PolicyDays          int                    `json:"visibility_policy_days,omitempty"`
	SecurityHistory     *securityHistoryHealth `json:"security_history,omitempty"`
	Retained            *retainedAuditHealth   `json:"retained_admin,omitempty"`
	Delivery            *siemDeliveryView      `json:"delivery,omitempty"`
	Syslog              *siemSyslogView        `json:"syslog_delivery,omitempty"`
}

type auditSearchQuery struct {
	kind, site, eventID, client, actor, action, requestID, incidentID string
	ruleID, limit                                                     int
	from, until                                                       *time.Time
	masked, retained, securityHistory, policyWindow, correlationOnly  bool
	scopeBinding                                                      string
	scopeEpoch                                                        *auditScopeEpoch
	scopeNow                                                          time.Time
}

// Never echo raw query strings or errors. Reject duplicate, unknown, malformed
// and oversized filters instead of silently broadening the search.
func parseAuditSearch(raw string) (auditSearchQuery, error) {
	q := auditSearchQuery{limit: 100}
	bad := errors.New("invalid audit search filters")
	if len(raw) > 4096 {
		return q, bad
	}
	v, err := url.ParseQuery(raw)
	if err != nil {
		return q, bad
	}
	for k, values := range v {
		if len(values) != 1 || values[0] == "" || len(values[0]) > 256 || !utf8.ValidString(values[0]) || strings.IndexFunc(values[0], unicode.IsControl) >= 0 {
			return q, bad
		}
		s := values[0]
		switch k {
		case "history":
			switch s {
			case "retained":
				q.retained = true
			case "security":
				q.securityHistory = true
			default:
				return q, bad
			}
		case "window":
			if s != "policy" {
				return q, bad
			}
			q.policyWindow = true
		case "mask":
			if s != "metadata" && s != "correlation" {
				return q, bad
			}
			q.masked = true
			q.correlationOnly = s == "correlation"
		case "kind":
			if s != "admin_audit" && s != "rule_match" && s != "access" && s != "transaction_match" && s != "attack_notification" && s != "incident" {
				return q, bad
			}
			q.kind = s
		case "site":
			q.site = s
		case "actor":
			q.actor = s
		case "action":
			q.action = s
		case "request_id", "incident_id":
			if !validDeliveryEventID(s) {
				return q, bad
			}
			if k == "request_id" {
				q.requestID = s
			} else {
				q.incidentID = s
			}
		case "event_id":
			if !validDeliveryEventID(s) {
				return q, bad
			}
			q.eventID = s
		case "client_ip":
			ip := net.ParseIP(s)
			if ip == nil {
				return q, bad
			}
			q.client = ip.String()
		case "rule_id":
			q.ruleID, err = strconv.Atoi(s)
			if err != nil || q.ruleID <= 0 {
				return q, bad
			}
		case "limit":
			q.limit, err = strconv.Atoi(s)
			if err != nil || q.limit < 1 || q.limit > auditSearchMaxLimit {
				return q, bad
			}
		case "from", "until":
			t, e := time.Parse(time.RFC3339Nano, s)
			if e != nil {
				return q, bad
			}
			t = t.UTC()
			if k == "from" {
				q.from = &t
			} else {
				q.until = &t
			}
		default:
			return q, bad
		}
	}
	if q.policyWindow && (!q.securityHistory || !q.masked || q.retained) {
		return q, bad
	}
	if q.retained {
		if (q.kind != "" && q.kind != "admin_audit") || q.site != "" || q.client != "" || q.ruleID != 0 || q.requestID != "" || q.incidentID != "" {
			return q, bad
		}
		q.kind = "admin_audit"
	}
	if q.securityHistory && ((q.kind != "" && q.kind != "access" && q.kind != "transaction_match" && q.kind != "incident" && q.kind != "attack_notification") || q.actor != "") {
		return q, bad
	}
	if !q.securityHistory && q.kind == "incident" {
		return q, bad
	}
	if q.masked && (q.client != "" || q.actor != "") {
		return q, bad
	}
	if q.from != nil && q.until != nil && !q.from.Before(*q.until) {
		return q, bad
	}
	return q, nil
}

func auditSearchTime(s string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}
func auditSearchMethod(s string) string {
	switch s {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "TRACE":
		return s
	default:
		return ""
	}
}
func auditSearchIP(s string) string {
	if ip := net.ParseIP(s); ip != nil {
		return ip.String()
	}
	return ""
}

// Omit unsafe/oversized metadata rather than truncating a filter identity into
// another identity. Raw details, URLs, bodies, headers and matched data are never
// read into the wire projection. Actor/site/action remain identifying metadata.
func auditSearchLabel(s string) string {
	if len(s) > 256 || !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return ""
	}
	return s
}
func (q auditSearchQuery) matches(e auditSearchEvent) bool {
	if q.requestID != "" && q.requestID != e.RequestID || q.incidentID != "" && q.incidentID != e.IncidentID || q.kind != "" && q.kind != e.Kind || q.site != "" && q.site != e.Site || q.eventID != "" && q.eventID != e.EventID || q.client != "" && q.client != e.ClientIP || q.ruleID != 0 && q.ruleID != e.RuleID || q.actor != "" && q.actor != e.Actor || q.action != "" && q.action != e.Action {
		return false
	}
	if q.from != nil && (e.OccurredAt == nil || e.OccurredAt.Before(*q.from)) {
		return false
	}
	if q.until != nil && (e.OccurredAt == nil || !e.OccurredAt.Before(*q.until)) {
		return false
	}
	return true
}
func collectAuditSearch(q auditSearchQuery, a *auditLog, m *matchRing, x *accessRing, n *notifier) auditSearchResult {
	r := auditSearchResult{Schema: auditSearchSchema, Coverage: "local_bounded_samples_only", ExternalReceipt: "not_verified", SnapshotConsistency: "independent_source_snapshots", Events: []auditSearchEvent{}, Limit: q.limit}
	source := func(kind string, available bool, capacity int, events []auditSearchEvent) {
		s := auditSearchSource{Kind: kind, Available: available, Capacity: capacity, SampleCount: len(events), AtCapacity: available && capacity > 0 && len(events) >= capacity}
		for _, e := range events {
			if e.OccurredAt == nil {
				s.UnknownTime++
			}
			if q.matches(e) {
				if q.masked {
					e.ClientIP = ""
					e.Actor = ""
				}
				r.Events = append(r.Events, e)
			}
		}
		r.Sources = append(r.Sources, s)
	}
	var rows []auditSearchEvent
	if a != nil {
		for _, e := range a.list(500) {
			v := auditSearchEvent{Kind: "admin_audit", OccurredAt: auditSearchTime(e.CreatedAt), Actor: auditSearchLabel(e.User), Action: auditSearchLabel(e.Action), Durability: "not_confirmed"}
			if validDeliveryEventID(e.EventID) {
				v.EventID = e.EventID
			}
			if e.Durable {
				v.Durability = "source_reported_committed"
			}
			rows = append(rows, v)
		}
		source("admin_audit", true, min(a.cap, 500), rows)
	} else {
		source("admin_audit", false, 0, nil)
	}
	rows = nil
	if m != nil {
		for _, e := range m.snapshot(250) {
			rows = append(rows, auditSearchEvent{Kind: "rule_match", OccurredAt: auditSearchTime(e.OccurredAt), Site: auditSearchLabel(e.Site), ClientIP: auditSearchIP(e.Client), RuleID: e.RuleID, Severity: auditSearchLabel(e.Severity), Durability: "memory_sample"})
		}
		source("rule_match", true, min(m.cap, 250), rows)
	} else {
		source("rule_match", false, 0, nil)
	}
	rows = nil
	var txRows []auditSearchEvent
	missing, observed, limited := 0, 0, 0
	if x != nil {
		for _, e := range x.snapshot(1000) {
			if q.scopeBinding != "" && (e.Site != q.site || e.AuditSiteBinding != q.scopeBinding || e.AuditSiteEpoch != q.scopeEpoch || e.At.IsZero() || e.At.After(q.scopeNow) || !q.scopeNow.Before(e.At.Add(outboxTTL))) {
				continue
			}
			var t *time.Time
			if !e.At.IsZero() {
				utc := e.At.UTC()
				t = &utc
			}
			v := auditSearchEvent{Kind: "access", OccurredAt: t, Site: auditSearchLabel(e.Site), ClientIP: auditSearchIP(e.Client), Method: auditSearchMethod(e.Method), HTTPStatus: e.Status, Durability: "memory_sample", CorazaObserved: e.Audit.CorazaObserved, SecurityBlock: e.Audit.Blocked, RulesTruncated: e.Audit.RulesTruncated}
			if validDeliveryEventID(e.Audit.RequestID) {
				v.RequestID = e.Audit.RequestID
				v.CorrelationBasis = "server_request_context"
			}
			if validDeliveryEventID(e.Audit.IncidentID) {
				v.IncidentID = e.Audit.IncidentID
			}
			rows = append(rows, v)
			if v.RequestID == "" {
				missing++
			}
			if v.CorazaObserved {
				observed++
			}
			if v.RulesTruncated {
				limited++
			}
			if v.RequestID != "" && e.Audit.CorazaObserved {
				for i := 0; i < min(e.Audit.RuleCount, auditRequestRuleLimit); i++ {
					rule := e.Audit.Rules[i]
					if rule.ID <= 0 {
						continue
					}
					var at *time.Time
					if !rule.At.IsZero() {
						utc := rule.At.UTC()
						at = &utc
					}
					if q.scopeBinding != "" && (at == nil || at.After(q.scopeNow) || !q.scopeNow.Before(at.Add(outboxTTL))) {
						continue
					}
					txRows = append(txRows, auditSearchEvent{Kind: "transaction_match", OccurredAt: at, Site: v.Site, ClientIP: v.ClientIP, RequestID: v.RequestID, IncidentID: v.IncidentID, RuleID: rule.ID, Severity: auditSearchLabel(rule.Severity), Durability: "memory_sample", CorrelationBasis: "coraza_transaction_final_observation", RulesTruncated: v.RulesTruncated})
				}
			}
		}
		source("access", true, min(x.cap, 1000), rows)
		r.Sources[len(r.Sources)-1].MissingRequestIDs = missing
		r.Sources[len(r.Sources)-1].ObservedTransactions = observed
		r.Sources[len(r.Sources)-1].TruncatedRequests = limited
		source("transaction_match", true, min(x.cap, 1000)*auditRequestRuleLimit, txRows)
		r.Sources[len(r.Sources)-1].ParentSamples = len(rows)
		r.Sources[len(r.Sources)-1].ParentAtCapacity = len(rows) >= min(x.cap, 1000) && min(x.cap, 1000) > 0
	} else {
		source("access", false, 0, nil)
		source("transaction_match", false, 0, nil)
	}
	rows = nil
	if n != nil {
		notifications := n.list(200)
		for _, e := range notifications {
			if e.Kind != notifyAttack || e.Context == nil || !validDeliveryEventID(e.Context.IncidentID) {
				continue
			}
			v := auditSearchEvent{Kind: "attack_notification", Site: auditSearchLabel(e.Context.Site), IncidentID: e.Context.IncidentID, Action: auditSearchLabel(e.Context.Kind), Durability: "memory_sample", CorrelationBasis: "alert_engine_incident"}
			if validDeliveryEventID(e.EventID) {
				v.EventID = e.EventID
			}
			if !e.Context.EndedAt.IsZero() {
				at := e.Context.EndedAt.UTC()
				v.OccurredAt = &at
			}
			rows = append(rows, v)
		}
		source("attack_notification", true, min(n.cap, 200), rows)
		r.Sources[len(r.Sources)-1].ParentSamples = len(notifications)
		r.Sources[len(r.Sources)-1].ParentAtCapacity = len(notifications) >= min(n.cap, 200) && min(n.cap, 200) > 0
	} else {
		source("attack_notification", false, 0, nil)
	}
	sort.SliceStable(r.Events, func(i, j int) bool {
		a, b := r.Events[i].OccurredAt, r.Events[j].OccurredAt
		if a == nil {
			return false
		}
		return b == nil || a.After(*b)
	})
	if q.masked {
		r.Masking = "metadata_without_client_ip_or_actor"
	}
	r.Matched = len(r.Events)
	if r.Matched > q.limit {
		r.Events = r.Events[:q.limit]
		r.Truncated = true
	}
	return r
}

// Global readers only in R1. Never interpret a caller's site filter as a grant.
// Auth middleware is applied by the shipping mux before this function runs.
func (a *adminServer) handleAuditSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	oidcHeaders(w)
	if !a.policyReviewIdentity(r, roleReviewer) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// Exact local correlation is a separate mode; existing scoped route and
	// ordinary search / SIEM comparison contracts remain unchanged.
	if _, requested := r.URL.Query()["evidence"]; requested {
		q, ok := parseEventEvidence(r.URL.RawQuery)
		if !ok {
			http.Error(w, "invalid event evidence query", http.StatusBadRequest)
			return
		}
		if a.srv == nil {
			http.Error(w, "audit search unavailable", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		result := a.eventEvidence(ctx, q)
		if ctx.Err() != nil {
			http.Error(w, "event evidence unavailable or busy", 503)
			return
		}
		if !a.policyReviewIdentity(r, roleReviewer) {
			http.Error(w, "audit authorization changed", 403)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, result)
		return
	}
	// A separate exact-event comparison mode on the existing global read route.
	// Reject mixed search filters, and never echo supplied receiver data.
	if _, requested := r.URL.Query()["siem_readback"]; requested {
		q, ok := parseSIEMReadback(r.URL.RawQuery)
		if !ok {
			http.Error(w, "invalid SIEM readback query", http.StatusBadRequest)
			return
		}
		if a.srv == nil {
			http.Error(w, "audit search unavailable", http.StatusServiceUnavailable)
			return
		}
		result := a.srv.notify.siemReadback(q)
		if !a.policyReviewIdentity(r, roleReviewer) {
			http.Error(w, "audit authorization changed", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, result)
		return
	}
	q, err := parseAuditSearch(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "invalid audit search filters", http.StatusBadRequest)
		return
	}
	if a.srv == nil {
		http.Error(w, "audit search unavailable", http.StatusServiceUnavailable)
		return
	}
	if q.securityHistory {
		result, err := a.srv.securityHistory.search(r.Context(), q, time.Now().UTC())
		if err != nil {
			http.Error(w, "security history unavailable or busy", 503)
			return
		}
		if !a.policyReviewIdentity(r, roleReviewer) {
			http.Error(w, "audit authorization changed", 403)
			return
		}
		applyAuditCorrelationMask(q, &result)
		writeJSON(w, result)
		return
	}
	if q.retained {
		result, err := a.audit.searchRetained(r.Context(), q)
		if err != nil {
			http.Error(w, "retained audit unavailable or busy", 503)
			return
		}
		if !a.policyReviewIdentity(r, roleReviewer) {
			http.Error(w, "audit authorization changed", 403)
			return
		}
		applyAuditCorrelationMask(q, &result)
		writeJSON(w, result)
		return
	}
	r0 := collectAuditSearch(q, a.audit, a.srv.matches, a.srv.access, a.srv.notify)
	delivery := a.srv.notify.siemDeliveryView(q)
	r0.Delivery = &delivery
	syslog := a.srv.syslog.siemSyslogView()
	r0.Syslog = &syslog
	if !a.policyReviewIdentity(r, roleReviewer) {
		http.Error(w, "audit authorization changed", 403)
		return
	}
	applyAuditCorrelationMask(q, &r0)
	writeJSON(w, r0)
}

// Scoped projection intentionally excludes unbound legacy events and global delivery
// diagnostics. The binding is fixed at runtime construction, not at request finish.
func (a *adminServer) handleScopedAuditSearch(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", 405)
		return
	}
	if !a.namedAuditIdentity(r, roleReviewer, scopeSite) {
		http.Error(w, "forbidden", 403)
		return
	}
	q, err := parseAuditSearch(r.URL.RawQuery)
	if err != nil || q.retained || q.policyWindow || !scopeName(q.site) || q.client != "" || q.actor != "" || q.action != "" || q.eventID != "" || (q.kind != "" && q.kind != "access" && q.kind != "transaction_match") {
		http.Error(w, "invalid audit search filters", 400)
		return
	}
	if a.srv == nil {
		http.Error(w, "audit search unavailable", 503)
		return
	}
	rt := a.srv.rt.Load()
	id, allowed := a.currentScopedIdentity(r, roleReviewer, false)
	if !allowed {
		http.Error(w, "forbidden", 403)
		return
	}
	if rt == nil || rt.auditScopeEpoch == nil {
		http.Error(w, "audit search unavailable", 503)
		return
	}
	if _, ok := scopedSite(rt.cfg, id, q.site); !ok {
		http.Error(w, "forbidden", 403)
		return
	}
	q.scopeBinding = id.grants[q.site]
	q.scopeEpoch = rt.auditScopeEpoch
	q.scopeNow = time.Now().UTC()
	q.masked = true
	if q.securityHistory {
		if !validDeliveryEventID(rt.auditScopeEpoch.id) {
			http.Error(w, "security history unavailable", 503)
			return
		}
		result, err := a.srv.securityHistory.search(r.Context(), q, q.scopeNow)
		if err != nil {
			http.Error(w, "security history unavailable or busy", 503)
			return
		}
		if _, allowed := a.currentScopedIdentity(r, roleReviewer, false); a.srv.rt.Load() != rt || !allowed {
			http.Error(w, "audit authorization changed", 403)
			return
		}
		applyAuditCorrelationMask(q, &result)
		writeJSON(w, result)
		return
	}
	result := collectAuditSearch(q, nil, nil, a.srv.access, nil)
	// Suppress global occupancy, capacity and non-scoped source health. Only
	// access and transaction sample counts after admission are exposed.
	sources := []auditSearchSource{}
	for _, v := range result.Sources {
		if v.Kind == "access" || v.Kind == "transaction_match" {
			v.Capacity = 0
			v.AtCapacity = false
			v.ParentAtCapacity = false
			sources = append(sources, v)
		}
	}
	result.Sources = sources
	result.Coverage = "site_binding_bounded_samples_only"
	result.RetentionSeconds = int(outboxTTL.Seconds())
	// Reject a runtime or session change during collection, no stale grant result.
	if _, allowed := a.currentScopedIdentity(r, roleReviewer, false); a.srv.rt.Load() != rt || !allowed {
		http.Error(w, "audit authorization changed", 403)
		return
	}
	applyAuditCorrelationMask(q, &result)
	writeJSON(w, result)
}

// E06.1/E06.2 exact retained evidence explorer. No additional storage, no
// inferred joins, no delivery or completeness assertion.
const eventEvidenceSchema = "waf.event.evidence.local.v1"
const eventEvidenceLimit = 100

type eventEvidenceQuery struct{ kind, id string }

func parseEventEvidence(raw string) (eventEvidenceQuery, bool) {
	var q eventEvidenceQuery
	if len(raw) > 4096 {
		return q, false
	}
	v, err := url.ParseQuery(raw)
	if err != nil || len(v) != 2 || len(v["evidence"]) != 1 || v.Get("evidence") != "correlation" {
		return q, false
	}
	for _, key := range []string{"event_id", "request_id", "incident_id"} {
		if len(v[key]) == 1 && validDeliveryEventID(v.Get(key)) {
			return eventEvidenceQuery{key, v.Get(key)}, true
		}
	}
	return q, false
}
func (q eventEvidenceQuery) historyQuery() auditSearchQuery {
	v := auditSearchQuery{limit: eventEvidenceLimit, masked: true, correlationOnly: true, securityHistory: true}
	switch q.kind {
	case "event_id":
		v.eventID = q.id
	case "request_id":
		v.requestID = q.id
	case "incident_id":
		v.incidentID = q.id
	}
	return v
}

type eventEvidenceLane struct {
	State             string             `json:"state"`
	Matched           int                `json:"matched"`
	Truncated         bool               `json:"truncated"`
	Rows              []auditSearchEvent `json:"rows"`
	VisibilitySeconds int                `json:"visibility_seconds,omitempty"`
}

func eventEvidenceProjection(q auditSearchQuery, result auditSearchResult, err error) eventEvidenceLane {
	v := eventEvidenceLane{State: "unavailable_or_busy", Rows: []auditSearchEvent{}}
	if err != nil {
		return v
	}
	applyAuditCorrelationMask(q, &result)
	v.State, v.Matched, v.Truncated, v.Rows, v.VisibilitySeconds = "observed_retained_scope", result.Matched, result.Truncated, result.Events, result.RetentionSeconds
	return v
}

type eventEvidenceDeliveryRow struct {
	EventID           string    `json:"event_id"`
	IncidentID        string    `json:"incident_id,omitempty"`
	At                time.Time `json:"at"`
	State             string    `json:"state"`
	ReceiverAssertion string    `json:"receiver_assertion"`
}
type eventEvidenceDelivery struct {
	State                   string                     `json:"state"`
	Matched                 int                        `json:"matched"`
	Truncated               bool                       `json:"truncated"`
	Rows                    []eventEvidenceDeliveryRow `json:"rows"`
	OutcomeRetentionSeconds int                        `json:"outcome_retention_seconds"`
}

func collectEventEvidenceDelivery(n *notifier, q eventEvidenceQuery) eventEvidenceDelivery {
	v := eventEvidenceDelivery{State: "not_applicable_no_exact_link", Rows: []eventEvidenceDeliveryRow{}, OutcomeRetentionSeconds: int(outboxTTL.Seconds())}
	if q.kind == "request_id" {
		return v
	}
	v.State = "unavailable_or_busy"
	if n == nil || n.outbox == nil || !n.outbox.mu.TryLock() {
		return v
	}
	o := n.outbox
	defer o.mu.Unlock()
	if o.broken {
		return v
	}
	v.State = "observed_retained_scope"
	match := func(event, incident string) bool {
		return q.kind == "event_id" && event == q.id || q.kind == "incident_id" && incident == q.id
	}
	add := func(r eventEvidenceDeliveryRow) {
		if !validDeliveryEventID(r.EventID) {
			return
		}
		if !validDeliveryEventID(r.IncidentID) {
			r.IncidentID = ""
		}
		v.Matched++
		if len(v.Rows) < eventEvidenceLimit {
			v.Rows = append(v.Rows, r)
		}
	}
	for _, r := range o.state.Records {
		incident := ""
		if r.SIEM != nil {
			incident = r.SIEM.IncidentID
		}
		if match(r.EventID, incident) {
			add(eventEvidenceDeliveryRow{r.EventID, incident, r.Created, "pending_delivery_unconfirmed", "not_observed"})
		}
	}
	for i := len(o.state.Recent) - 1; i >= 0; i-- {
		r := o.state.Recent[i]
		if !match(r.EventID, r.IncidentID) {
			continue
		}
		state, assertion := "unknown", "not_observed"
		switch r.Status {
		case "transport_accepted", "terminal_refused", "expired":
			state = r.Status
		}
		if r.Receipt != nil && state == "transport_accepted" && r.Receipt.EventID == r.EventID && r.Receipt.Schema == siemReceiptSchema && validSIEMReadbackDigest(r.Receipt.PayloadSHA256) {
			switch r.Receipt.Status {
			case "persisted", "already_persisted":
				assertion = "retained_receiver_assertion_" + r.Receipt.Status
			}
		}
		add(eventEvidenceDeliveryRow{r.EventID, r.IncidentID, r.At, state, assertion})
	}
	v.Truncated = v.Matched > len(v.Rows)
	return v
}

type eventEvidenceProducer struct {
	Kind             string         `json:"kind"`
	State            string         `json:"state"`
	Matched          int            `json:"matched"`
	WebhookAdmission eventAdmission `json:"webhook_admission,omitempty"`
	HistoryAdmission eventAdmission `json:"history_admission,omitempty"`
}

func producerObservation(q eventEvidenceQuery, x *accessRing, n *notifier) eventEvidenceProducer {
	v := eventEvidenceProducer{Kind: q.kind, State: "not_observed_in_current_process"}
	var observation *historyAdmissionObservation
	switch q.kind {
	case "request_id":
		if x != nil && x.mu.TryLock() {
			for i := 0; i < min(x.size, 1000); i++ {
				r := x.recs[(x.next-1-i+x.cap)%x.cap]
				if r.Audit.RequestID == q.id {
					v.Matched++
					observation = r.historyAdmission
				}
			}
			x.mu.Unlock()
		} else {
			v.State = "unavailable_or_busy"
			return v
		}
	case "incident_id":
		if n != nil && n.mu.TryLock() {
			for _, r := range n.attacks {
				if r != nil && r.incidentID == q.id {
					v.Matched++
					observation = r.historyAdmission
				}
			}
			n.mu.Unlock()
		} else {
			v.State = "unavailable_or_busy"
			return v
		}
	case "event_id":
		if n == nil || !n.mu.TryLock() {
			v.State = "unavailable_or_busy"
			return v
		}
		var history, webhook eventAdmission
		for _, r := range n.items {
			if r.EventID == q.id {
				v.Matched++
				history, webhook = r.HistoryAdmission, r.WebhookAdmission
			}
		}
		n.mu.Unlock()
		if v.Matched == 1 {
			v.State = "current_notification_observation"
			v.HistoryAdmission, v.WebhookAdmission = history, webhook
		} else if v.Matched > 1 {
			v.State = "ambiguous_current_process_identity"
		}
		return v
	default:
		return v
	}
	if v.Matched > 1 {
		v.State = "ambiguous_current_process_identity"
	} else if v.Matched == 1 && observation != nil {
		v.State = string(observation.value())
	}
	return v
}

// The existing active checkpoint is not a history or delivery receipt. Exact
// incident lookup reads only the canonical retained local checkpoint; no site,
// payload, or actor is exposed in this masked evidence view.
type eventEvidenceIncident struct {
	State          string `json:"state"`
	Matched        int    `json:"matched"`
	CheckpointAt   string `json:"checkpoint_at,omitempty"`
	LastObservedAt string `json:"last_observed_at,omitempty"`
}

func collectEventEvidenceIncident(n *notifier, q eventEvidenceQuery) eventEvidenceIncident {
	v := eventEvidenceIncident{State: "not_applicable_no_exact_link"}
	if q.kind != "incident_id" {
		return v
	}
	v.State = "unavailable_or_busy"
	if n == nil || !n.mu.TryLock() {
		return v
	}
	defer n.mu.Unlock()
	s := n.incidentStore
	if !n.incidentRecovery || n.incidentFenced || s == nil || s.failed || !s.owns() {
		return v
	}
	checkpoint, obs, e := readIncidentCheckpoint(s.path)
	if e != nil || !sameAuditHistoryObservation(obs, s.observed) || checkpoint.Config != s.state.Config || checkpoint.High.After(time.Now().UTC()) || !s.owns() {
		return v
	}
	v.State = "observed_committed_checkpoint_scope"
	for _, row := range checkpoint.Active {
		if row.ID != q.id {
			continue
		}
		v.Matched++
		v.CheckpointAt = checkpoint.High.Format(time.RFC3339Nano)
		v.LastObservedAt = row.Last.Format(time.RFC3339Nano)
	}
	return v
}

type eventEvidenceResult struct {
	Schema                string                `json:"schema"`
	IdentityKind          string                `json:"identity_kind"`
	Identity              string                `json:"identity"`
	Consistency           string                `json:"snapshot_consistency"`
	Coverage              string                `json:"coverage"`
	ExternalIndexVerified bool                  `json:"external_index_verified"`
	History               eventEvidenceLane     `json:"history"`
	Audit                 eventEvidenceLane     `json:"audit"`
	Delivery              eventEvidenceDelivery `json:"delivery"`
	Producer              eventEvidenceProducer `json:"producer"`
	Incident              eventEvidenceIncident `json:"incident_checkpoint"`
}

func (a *adminServer) eventEvidence(ctx context.Context, q eventEvidenceQuery) eventEvidenceResult {
	v := eventEvidenceResult{Schema: eventEvidenceSchema, IdentityKind: q.kind, Identity: q.id, Consistency: "independent_source_observations", Coverage: "retained_local_only_absence_is_not_proof", Audit: eventEvidenceLane{State: "not_applicable_no_exact_link", Rows: []auditSearchEvent{}}}
	hq := q.historyQuery()
	h, err := a.srv.securityHistory.search(ctx, hq, time.Now().UTC())
	v.History = eventEvidenceProjection(hq, h, err)
	if q.kind == "event_id" && ctx.Err() == nil {
		aq := auditSearchQuery{limit: eventEvidenceLimit, eventID: q.id, kind: "admin_audit", retained: true, masked: true, correlationOnly: true}
		r, err := a.audit.searchRetained(ctx, aq)
		v.Audit = eventEvidenceProjection(aq, r, err)
	}
	v.Delivery = collectEventEvidenceDelivery(a.srv.notify, q)
	v.Producer = producerObservation(q, a.srv.access, a.srv.notify)
	v.Incident = collectEventEvidenceIncident(a.srv.notify, q)
	return v
}

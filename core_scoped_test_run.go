package main

import (
	"errors"
	"github.com/corazawaf/coraza/v3"
	"io"
	"net/http"
	"sort"
	"waf-proxy/internal/rulebundle"
)

type scopedRuleTestRequest struct {
	Site    string `json:"site"`
	Binding string `json:"site_binding_sha256"`
	Path    string `json:"path"`
	Host    string `json:"host"`
	Method  string `json:"method"`
}
type scopedRuleTestResult struct {
	Interrupted bool  `json:"interrupted"`
	Status      int   `json:"interruption_status"`
	RuleIDs     []int `json:"matched_rule_ids"`
}

// Execute only the existing request-phase Coraza engine on the exact frozen
// source and current directives, with audit/output callbacks absent. No live
// handler, proxy, response phase, exception grant or vector skip is exercised.
func runScopedFrozenRuleTest(snap ruleSnapshot, directives string, q scopedRuleTestRequest) (scopedRuleTestResult, error) {
	out := scopedRuleTestResult{RuleIDs: []int{}}
	if !validRuleSnapshot(snap) || len(snap.Text) > 4<<20 {
		return out, errors.New("frozen rules unavailable")
	}
	wc := coraza.NewWAFConfig()
	var fs *rulebundle.Filesystem
	if rulebundle.Is(snap.Text) {
		b, e := rulebundle.Decode(snap.Text)
		if e != nil {
			return out, e
		}
		fs = b.FS()
		wc = wc.WithRootFS(fs).WithDirectivesFromFile(b.Entry)
	} else {
		wc = wc.WithDirectives(snap.Text)
	}
	w, e := coraza.NewWAF(wc.WithDirectives(directives).WithDirectives("\nSecAuditEngine Off\n"))
	if e != nil {
		return out, e
	}
	if closer, ok := w.(io.Closer); ok {
		defer closer.Close()
	}
	if fs != nil {
		if e = fs.Check(); e != nil {
			return out, e
		}
	}
	tx := w.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("192.0.2.1", 12345, "192.0.2.2", 443)
	tx.ProcessURI(q.Path, q.Method, "HTTP/1.1")
	tx.AddRequestHeader("Host", q.Host)
	if it := tx.ProcessRequestHeaders(); it != nil {
		out.Interrupted = true
		out.Status = it.Status
	} else {
		it, e := tx.ProcessRequestBody()
		if e != nil {
			return out, e
		}
		if it != nil {
			out.Interrupted = true
			out.Status = it.Status
		}
	}
	ids := map[int]bool{}
	for _, mr := range tx.MatchedRules() {
		ids[mr.Rule().ID()] = true
		if len(ids) > 256 {
			return out, errors.New("result budget exceeded")
		}
	}
	for id := range ids {
		out.RuleIDs = append(out.RuleIDs, id)
	}
	sort.Ints(out.RuleIDs)
	return out, nil
}
func (a *adminServer) handleScopedRuleTest(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || !a.namedAuditIdentity(r, roleReviewer, scopeSite) {
		http.Error(w, "forbidden", 403)
		return
	}
	var q scopedRuleTestRequest
	if !reviewJSON(w, r, &q, 4096) {
		return
	}
	if !scopeName(q.Site) || !scopeDigest(q.Binding) || !scopedDenyPath(q.Path) || !coreNodeHost(q.Host) || (q.Method != "GET" && q.Method != "HEAD") {
		http.Error(w, "invalid test", 400)
		return
	}
	if !a.srv.applyMu.TryLock() {
		http.Error(w, "busy", 503)
		return
	}
	defer a.srv.applyMu.Unlock()
	if !a.namedAuditIdentity(r, roleReviewer, scopeSite) || !a.coreReviewStoreReady() {
		http.Error(w, "unavailable", 503)
		return
	}
	id, ok := a.scopeIdentity(who(r), r)
	rt := a.srv.rt.Load()
	if !ok || rt == nil {
		http.Error(w, "unavailable", 503)
		return
	}
	site, ok := scopedSite(rt.cfg, id, q.Site)
	if !ok || id.grants[q.Site] != q.Binding || site.TemporaryException != nil {
		http.Error(w, "scope or policy changed", 403)
		return
	}
	// Only an exact configured hostname; no wildcard or user-selected backend.
	host := false
	for _, h := range site.Hostnames {
		if h == q.Host {
			host = true
		}
	}
	if !host {
		http.Error(w, "hostname refused", 403)
		return
	}
	snap, ok := rt.ruleSnapshots[q.Site]
	directives := ruleEffectiveDirectives(rt.cfg, site)
	if !ok || directives == "" {
		http.Error(w, "frozen source unavailable", 503)
		return
	}
	detail := "site=" + site.Name + " binding=" + q.Binding + " rule_sha=" + snap.SHA + " input=" + investigationHash(q)
	if a.audit == nil {
		http.Error(w, "audit unavailable", 503)
		return
	}
	reservation, err := a.audit.reserveAuditWrites(2)
	if err != nil {
		http.Error(w, "audit capacity unavailable", 503)
		return
	}
	defer a.audit.releaseAuditWrites(reservation)
	intentID, e1 := newDeliveryEventID()
	terminalID, e2 := newDeliveryEventID()
	if e1 != nil || e2 != nil || intentID == terminalID {
		http.Error(w, "audit identity unavailable", 503)
		return
	}
	if _, ok := a.currentScopedIdentity(r, roleReviewer, false); !ok || a.srv.rt.Load() != rt {
		http.Error(w, "authorization changed", 403)
		return
	}
	intent := a.audit.addCapacityEntry(id.user, "rbac.site.rule_test.intent", detail, intentID, nil, reservation)
	if !intent.Durable || intent.Truncated {
		http.Error(w, "test not performed; audit intent uncertain", 503)
		return
	}
	var result scopedRuleTestResult
	state := "not_dispatched"
	if _, ok := a.currentScopedIdentity(r, roleReviewer, false); ok && a.srv.rt.Load() == rt {
		state = "execution_unconfirmed"
		var runErr error
		result, runErr = runScopedFrozenRuleTest(snap, directives, q)
		if runErr == nil {
			state = "observed"
		}
	}
	terminalDetail := "intent=" + intentID + " " + detail + " state=" + state
	action := "rbac.site.rule_test." + state
	if state == "observed" {
		terminalDetail += " result=" + investigationHash(result)
	}
	terminal := a.audit.addCapacityEntry(id.user, action, terminalDetail, terminalID, nil, reservation)
	if !terminal.Durable || terminal.Truncated {
		http.Error(w, "test outcome audit uncertain", 503)
		return
	}
	if _, ok := a.currentScopedIdentity(r, roleReviewer, false); !ok || a.srv.rt.Load() != rt {
		http.Error(w, "authorization changed", 403)
		return
	}
	if state != "observed" {
		http.Error(w, "test refused or execution unconfirmed", 503)
		return
	}
	writeJSON(w, map[string]any{"site": site.Name, "site_binding_sha256": q.Binding, "rule_sha256": snap.SHA, "result": result, "coraza_executed": true, "backend_contacted": false, "full_proxy_qualified": false, "job_created": false, "intent_event_id": intentID, "audit_event_id": terminalID, "admin_audit_durable_this_response": true})
}

package main

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Authored for deferred qualification, not executed during Implementation First.
func TestE092DeterministicRiskReasons(t *testing.T) {
	m := riskMetrics{Peak10s: 30, LoginFailure: 5, SourceChanges: 2, SessionChanges: 2, MissingSession: 1, LoginUnknown: 1}
	a, r, missing := riskExplain(m, true, true, true)
	a2, r2, m2 := riskExplain(m, true, true, true)
	if a != "REVIEW_SUGGESTED" || len(r) != 4 || len(missing) != 2 || a != a2 || !reflect.DeepEqual(r, r2) || !reflect.DeepEqual(missing, m2) {
		t.Fatal(a, r, missing)
	}
	a, r, missing = riskExplain(riskMetrics{}, false, false, false)
	if a != "NO_THRESHOLD_OBSERVED" || len(r) != 0 || len(missing) != 3 {
		t.Fatal(a, r, missing)
	}
}

// Real existing resolver + signal begin and login observer record path. No
// risk outcome may change HTTP response or become an authorization decision.
func TestE092SignalLoginAndPrivacyLifecycle(t *testing.T) {
	site := e091Site()
	site.SignalObservation.RiskAggregation = true
	site.LoginObservation = &loginObservationConfig{Path: "/login", AccountField: "username", SessionCookie: "session", BackendContractConfirmed: true}
	o := newSignalObserver(site)
	defer o.close()
	login := newLoginObserver(site.Name, *site.LoginObservation)
	defer login.close()
	now := time.Now()
	o.refreshLocked(now)
	login.refreshLocked(now)
	token, ok := o.issueLocked(now)
	if !ok {
		t.Fatal("key unavailable")
	}
	var delayed *signalAttempt
	for i := 0; i < 31; i++ {
		peer := "192.0.2.2"
		if i%2 == 1 {
			peer = "192.0.2.3"
		}
		r := e091Request(t, nil, peer, nil)
		r.AddCookie(token)
		a := o.begin(r, now.Add(time.Duration(i)*time.Millisecond))
		if a.riskID == "" {
			t.Fatal("missing hint")
		}
		if i == 0 {
			delayed = a
		}
		if i < 6 {
			l := &observedLoginAttempt{generation: login.generation, correlated: true, pair: loginPair{Account: "a", Source: "b", Session: []string{"s1", "s2"}[i%2]}}
			r = r.WithContext(context.WithValue(context.WithValue(r.Context(), signalAttemptKey{}, a), loginAttemptKey{}, l))
			login.record(r, "FAILURE", now.Add(time.Duration(i)*time.Millisecond))
			login.record(r, "FAILURE", now.Add(time.Duration(i)*time.Millisecond)) // once only
		}
	}
	report := o.report(now.Add(time.Second), true)
	if report.Risk == nil || report.Risk.Retained != 1 || report.Risk.Site.Requests != 31 || report.Risk.Site.LoginFailure != 6 {
		t.Fatal(report.Risk)
	}
	row := report.Risk.Rows[0]
	if row.Peak10s != 31 || row.SourceChanges != 30 || row.SessionChanges != 5 || len(row.Reasons) != 4 {
		t.Fatal(row)
	}
	raw, _ := json.Marshal(report)
	if strings.Contains(string(raw), token.Value) || strings.Contains(string(raw), "192.0.2.2") || strings.Contains(string(raw), `"s1"`) {
		t.Fatal("raw correlation leaked")
	}
	r := e091Request(t, nil, "192.0.2.2", map[string]string{"Sec-GPC": "1"})
	r.AddCookie(token)
	a := o.begin(r, now.Add(2*time.Second))
	if !a.privacy || a.riskID != "" {
		t.Fatal("privacy not respected")
	}
	report = o.report(now.Add(2*time.Second), true)
	if report.Risk.Retained != 0 || report.Risk.DeletedRows != 1 || report.Risk.Site.Requests != 31 {
		t.Fatal(report.Risk)
	}
	// Copied token can be presented again but an old completion cannot attach
	// to the newly allocated row after privacy deletion.
	r = e091Request(t, nil, "192.0.2.2", nil)
	r.AddCookie(token)
	o.begin(r, now.Add(3*time.Second))
	r = r.WithContext(context.WithValue(r.Context(), signalAttemptKey{}, delayed))
	recordRiskLogin(r, &observedLoginAttempt{}, "SUCCESS", now.Add(4*time.Second))
	report = o.report(now.Add(4*time.Second), true)
	if report.Risk.Rows[0].LoginSuccess != 0 || report.Risk.UnlinkedLogin != 1 {
		t.Fatal(report.Risk)
	}
	report = o.report(now.Add(signalWindow), true)
	if report.Risk.Retained != 0 || report.Risk.Site.Requests != 0 {
		t.Fatal("epoch retained risk state")
	}
}

func TestE092BoundedCapacityAndSignalOnly(t *testing.T) {
	site := e091Site()
	site.SignalObservation.RiskAggregation = true
	o := newSignalObserver(site)
	defer o.close()
	now := time.Now()
	o.refreshLocked(now)
	for i := 0; i < riskMaxRows+1; i++ {
		token, ok := o.issueLocked(now)
		if !ok {
			t.Fatal("key")
		}
		r := e091Request(t, nil, "192.0.2.2", nil)
		r.AddCookie(token)
		o.begin(r, now)
	}
	v := o.report(now, true).Risk
	if v.Retained != riskMaxRows || v.Dropped != 1 || v.Site.Requests != riskMaxRows+1 {
		t.Fatal(v)
	}
	var n uint32 = ^uint32(0)
	var saturated bool
	riskIncrement(&n, &saturated)
	if n != ^uint32(0) || !saturated {
		t.Fatal("overflow")
	}
	site.SignalObservation.FirstPartyCookie = false
	anon := newSignalObserver(site)
	defer anon.close()
	anon.begin(e091Request(t, nil, "192.0.2.2", nil), now)
	v = anon.report(now, true).Risk
	if v.Retained != 0 || v.Unlinked != 1 || v.Site.Requests != 1 {
		t.Fatal(v)
	}
	site.SignalObservation.RiskAggregation = false
	disabled := newSignalObserver(site)
	defer disabled.close()
	disabled.begin(e091Request(t, nil, "192.0.2.2", nil), now)
	if disabled.report(now, true).Risk != nil {
		t.Fatal("default off")
	}
}

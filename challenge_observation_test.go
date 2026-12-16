package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func e082Site() SiteConfig {
	s := e091Site()
	s.SignalObservation.RiskAggregation = true
	s.SignalObservation.Challenge = &observationChallengeConfig{Mode: "DETECT", EndpointReserved: true}
	return s
}

// Authored for the consolidated qualification campaign; NOT_RUN.
func TestE082ChallengeReplayBackoffAndExpiry(t *testing.T) {
	o := newSignalObserver(e082Site())
	defer o.close()
	now := time.Now()
	a := o.begin(e091Request(t, nil, "192.0.2.2", nil), now)
	code, v := o.challengeOperation(a, "issue", "", now)
	if code != 200 || len(v.Token) != 43 || v.RetryAfter != 2 || v.ExpiresIn != 90 {
		t.Fatal(code, v.Status)
	}
	code, early := o.challengeOperation(a, "redeem", v.Token, now.Add(time.Second))
	if code != 429 || early.RetryAfter != 4 {
		t.Fatal(code, early.Status, early.RetryAfter)
	}
	// Concurrent consumption of the same token permits exactly one success.
	var wg sync.WaitGroup
	results := make(chan int, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _ := o.challengeOperation(a, "redeem", v.Token, now.Add(5*time.Second))
			results <- status
		}()
	}
	wg.Wait()
	close(results)
	ok := 0
	for status := range results {
		if status == 200 {
			ok++
		} else if status != 409 {
			t.Fatal(status)
		}
	}
	if ok != 1 {
		t.Fatal(ok)
	}
	code, v = o.challengeOperation(a, "issue", "", now.Add(6*time.Second))
	if code != 200 {
		t.Fatal(code)
	}
	code, _ = o.challengeOperation(a, "redeem", v.Token, now.Add(96*time.Second))
	if code != 409 {
		t.Fatal(code)
	}
	code, v = o.challengeOperation(a, "issue", "", now.Add(signalWindow-time.Second))
	if code != 503 {
		t.Fatal(code, v.Status)
	}
	code, _ = o.challengeOperation(a, "issue", "", now.Add(signalWindow))
	if code != 403 {
		t.Fatal(code)
	}
}

func TestE082ChallengeBindingPrivacyCapacityAndModes(t *testing.T) {
	site := e082Site()
	o := newSignalObserver(site)
	defer o.close()
	now := time.Now()
	o.refreshLocked(now)
	cookie, ok := o.issueLocked(now)
	if !ok {
		t.Fatal("cookie unavailable")
	}
	r := e091Request(t, nil, "192.0.2.2", nil)
	r.AddCookie(cookie)
	a := o.begin(r, now)
	if a.evidence.hint == "" {
		t.Fatal("missing hint")
	}
	o.risk.rows[a.riskID].LoginFailure = 5
	o.risk.rows[a.riskID].Peak10s = 30
	code, v := o.challengeOperation(a, "issue", "", now)
	if code != 200 || v.RetryAfter != 5 {
		t.Fatal(code, v.Status)
	}
	other := o.begin(e091Request(t, nil, "192.0.2.2", nil), now)
	code, _ = o.challengeOperation(other, "redeem", v.Token, now.Add(5*time.Second))
	if code != 409 {
		t.Fatal(code)
	}
	r = e091Request(t, nil, "192.0.2.3", map[string]string{"Sec-GPC": "1"})
	r.AddCookie(cookie)
	privacy := o.begin(r, now.Add(6*time.Second))
	if !privacy.privacy {
		t.Fatal("privacy")
	}
	code, _ = o.challengeOperation(a, "redeem", v.Token, now.Add(7*time.Second))
	if code != 409 {
		t.Fatal(code)
	}
	report := o.report(now.Add(7*time.Second), true)
	if report.Challenge.Pending != 0 || report.Challenge.Deleted != 1 {
		t.Fatal(report.Challenge)
	}
	for i := 0; i < challengeCapacity; i++ {
		code, _ := o.challengeOperation(other, "issue", "", now.Add(7*time.Second))
		if code != 200 {
			t.Fatal(code)
		}
	}
	code, _ = o.challengeOperation(other, "issue", "", now.Add(7*time.Second))
	if code != 503 {
		t.Fatal(code)
	}
	for cycle := 0; cycle < 4; cycle++ {
		for i := 0; i < challengeCapacity; i++ {
			o.challengeOperation(other, "issue", "", now.Add(time.Duration(100+cycle*100)*time.Second))
		}
	}
	code, _ = o.challengeOperation(other, "issue", "", now.Add(510*time.Second))
	if code != 503 {
		t.Fatal("budget", code)
	}
	m := riskMetrics{LoginFailure: 5, Peak10s: 30}
	if challengeSuggestion("LEARN", m, true) != "LEARN_ONLY" || challengeSuggestion("DETECT", m, false) != "NO_INDIVIDUAL_ACTION_SUGGESTED" || challengeSuggestion("DETECT", m, true) != "REVIEW_CHALLENGE_AND_BACKOFF" || challengeSuggestion("DETECT", riskMetrics{Peak10s: 30}, true) != "NO_INDIVIDUAL_ACTION_SUGGESTED" {
		t.Fatal("mode or weak signal")
	}
	site.SignalObservation.Challenge.Mode = "ENFORCE"
	if validateObservationChallenge(site) == nil {
		t.Fatal("enforcement admitted")
	}
	site.SignalObservation.Challenge.Mode = "LEARN"
	site.AIMode = "advisory"
	if validateObservationChallenge(site) == nil {
		t.Fatal("AI admission")
	}
}

func TestE082ExplicitEndpointAndNormalPassThrough(t *testing.T) {
	site := e082Site()
	o := newSignalObserver(site)
	defer o.close()
	calls := 0
	h := o.wrap(observationChallengeWrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(201)
		io.WriteString(w, "application")
	})))
	request := func(path, method, body, accept string, headers map[string]string) *httptest.ResponseRecorder {
		r := e091Request(t, nil, "192.0.2.2", headers)
		r.URL.Path = path
		r.Method = method
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Accept", accept)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := request("/login", "POST", "username=example", "application/json", nil)
	if w.Code != 201 || w.Body.String() != "application" || calls != 1 {
		t.Fatal(w.Code)
	}
	w = request(challengePath, "GET", "", "text/html", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<form method=") || strings.Contains(w.Body.String(), "<script") {
		t.Fatal(w.Code)
	}
	w = request(challengePath, "POST", "action=issue", "application/json", nil)
	var v challengeResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || len(v.Token) != 43 || w.Header().Get("Cache-Control") != "private, no-store" || calls != 1 {
		t.Fatal(w.Code)
	}
	w = request(challengePath, "POST", "action=redeem&token="+v.Token, "application/json", nil)
	if w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatal(w.Code)
	}
	w = request(challengePath, "POST", "action=issue&action=issue", "application/json", nil)
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	w = request(challengePath, "POST", "action=issue", "application/json", map[string]string{"Origin": "https://other.example"})
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	w = request(challengePath, "POST", "action=issue", "application/json", map[string]string{"DNT": "1"})
	if w.Code != 403 || calls != 1 {
		t.Fatal(w.Code)
	}
	if o.report(time.Now(), true).Risk.Site.Requests != 1 {
		t.Fatal("challenge self-inflated risk counts")
	}
}

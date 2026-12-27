package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestE102OptInEnforceValidationAndRuntime(t *testing.T) {
	pin := strings.Repeat("a", 64)
	p := &threatPolicyConfig{
		Mode:          "ENFORCE",
		Directory:     "/private/feed",
		IdentitySHA:   pin,
		ApprovalSHA:   pin,
		PayloadSHA:    pin,
		AuthorizedUse: "LOCAL_TRAFFIC_ENFORCE",
		LicenseRef:    "synthetic-enforce-only",
		ReviewRef:     "synthetic-enforce-only",
		Until:         time.Now().Add(time.Hour).Unix(),
		BlockStatus:   http.StatusTooManyRequests,
	}
	if err := validateThreatPolicy(p); err != nil {
		t.Fatalf("valid opt-in ENFORCE rejected: %v", err)
	}
	pBad := *p
	pBad.BlockStatus = http.StatusOK
	if validateThreatPolicy(&pBad) == nil {
		t.Fatal("invalid block status 200 accepted")
	}
	pCross := *p
	pCross.AuthorizedUse = "LOCAL_TRAFFIC_DETECT"
	if validateThreatPolicy(&pCross) == nil {
		t.Fatal("DETECT authorization promoted to ENFORCE")
	}

	now := time.Now()
	blockedIP := netip.MustParseAddr("192.0.2.50")
	excIP := netip.MustParseAddr("192.0.2.60")
	idx := &threatIndex{
		until:      now.Add(time.Minute).Unix(),
		observed:   now,
		ip:         map[netip.Addr]threatRule{blockedIP: {until: now.Add(time.Minute).Unix()}, excIP: {until: now.Add(time.Minute).Unix()}},
		exceptions: map[netip.Prefix]int64{netip.MustParsePrefix("192.0.2.60/32"): now.Add(time.Minute).Unix()},
	}
	o := &threatPolicyObserver{site: "app", policy: p, index: idx, counts: map[string]uint64{}, status: "AVAILABLE"}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	reqFor := func(ipStr string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://example.org/", nil)
		d := ClientIdentityDecision{RemoteAddr: ipStr, ResolvedClientIP: ipStr, Source: "REMOTE_ADDR", Decision: "ACCEPTED"}
		return r.WithContext(context.WithValue(r.Context(), clientIdentityContextKey{}, d))
	}

	// Matched non-exception IP is blocked with configured BlockStatus (429).
	w := httptest.NewRecorder()
	o.wrap(next).ServeHTTP(w, reqFor("192.0.2.50"))
	if w.Code != http.StatusTooManyRequests || o.counts["ENFORCED_BLOCK"] != 1 {
		t.Fatalf("expected 429 block & ENFORCED_BLOCK=1, got code=%d counts=%v", w.Code, o.counts)
	}

	// Exception IP passes through.
	w2 := httptest.NewRecorder()
	o.wrap(next).ServeHTTP(w2, reqFor("192.0.2.60"))
	if w2.Code != http.StatusOK {
		t.Fatalf("exception IP blocked: code=%d", w2.Code)
	}

	// Unmatched IP passes through.
	w3 := httptest.NewRecorder()
	o.wrap(next).ServeHTTP(w3, reqFor("192.0.2.70"))
	if w3.Code != http.StatusOK {
		t.Fatalf("unmatched IP blocked: code=%d", w3.Code)
	}

	// Report reflects ENFORCE mode.
	rep := o.report(now)
	if rep["mode"] != "ENFORCE" || rep["enforcement"] != true {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// High 2 regression: DNT: 1 and Sec-GPC: 1 must NOT bypass ENFORCE blocking.
	for _, hdr := range [][2]string{{"DNT", "1"}, {"Sec-GPC", "1"}} {
		rp := reqFor("192.0.2.50")
		rp.Header.Set(hdr[0], hdr[1])
		wp := httptest.NewRecorder()
		o.wrap(next).ServeHTTP(wp, rp)
		if wp.Code != http.StatusTooManyRequests && wp.Code != http.StatusForbidden {
			t.Fatalf("header %s: %s bypassed ENFORCE block: got code=%d", hdr[0], hdr[1], wp.Code)
		}
	}

	// Stale/nil index fails open (does not block).
	o.index = nil
	w4 := httptest.NewRecorder()
	o.wrap(next).ServeHTTP(w4, reqFor("192.0.2.50"))
	if w4.Code != http.StatusOK {
		t.Fatalf("stale/nil index must fail open, got code=%d", w4.Code)
	}
}

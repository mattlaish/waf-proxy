//go:build linux

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestFleetUIRequestBoundaryDeferred(t *testing.T) {
	u := &fleetUI{host: "127.0.0.1:8787", login: strings.Repeat("a", 64), session: strings.Repeat("b", 64), csrf: strings.Repeat("c", 64), expiry: time.Now().Add(time.Minute), paths: map[string]string{"stage": "/unavailable/private-plan.json"}}
	for _, tc := range []struct {
		name, host, origin, remote, body string
		cookie                           bool
		want                             int
	}{
		{"foreign host", "evil.example", "http://127.0.0.1:8787", "127.0.0.1:1234", "action=preview", true, 403},
		{"foreign origin", u.host, "http://evil.example", "127.0.0.1:1234", "action=preview", true, 403},
		{"remote", u.host, "http://" + u.host, "192.0.2.1:1234", "action=preview", true, 403},
		{"unauthenticated", u.host, "http://" + u.host, "127.0.0.1:1234", "action=preview&csrf=" + u.csrf, false, 403},
		{"wrong csrf", u.host, "http://" + u.host, "127.0.0.1:1234", "action=preview&csrf=" + strings.Repeat("d", 64), true, 403},
		{"path parameter refused", u.host, "http://" + u.host, "127.0.0.1:1234", "action=preview&path=%2Ftmp%2Fother&csrf=" + u.csrf, true, 400},
		{"stage apply refused", u.host, "http://" + u.host, "127.0.0.1:1234", "action=apply&mode=stage&csrf=" + u.csrf, true, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "http://"+u.host+"/", strings.NewReader(tc.body))
			r.Host = tc.host
			r.RemoteAddr = tc.remote
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.cookie {
				r.AddCookie(&http.Cookie{Name: uiCookie, Value: u.session})
			}
			w := httptest.NewRecorder()
			u.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("got %d want %d", w.Code, tc.want)
			}
		})
	}
	// Valid local login sets a separate cookie, never node credentials.
	r := httptest.NewRequest(http.MethodPost, "http://"+u.host+"/", strings.NewReader(url.Values{"action": {"login"}, "login": {u.login}}.Encode()))
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("Origin", "http://"+u.host)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	u.ServeHTTP(w, r)
	if w.Code != 303 || len(w.Result().Cookies()) != 1 || !w.Result().Cookies()[0].HttpOnly {
		t.Fatal("local session not issued")
	}
}

func TestFleetUIRetainedOutcomeRequiresReadbackDeferred(t *testing.T) {
	n := sampleNode("a")
	v := sampleObservation(n, true)
	r := summary(n, v, "NODE_APPLIED_READBACK_MATCHED")
	if !uiMatchedReceipt(n, r, "apply") {
		t.Fatal("exact readback rejected")
	}
	r.Config = n.ExpectedConfig
	if uiMatchedReceipt(n, r, "apply") {
		t.Fatal("wrong target accepted")
	}
	r = summary(n, v, "NODE_APPLIED_READBACK_MATCHED")
	r.Observed = false
	if uiMatchedReceipt(n, r, "apply") {
		t.Fatal("unknown readback accepted")
	}
}

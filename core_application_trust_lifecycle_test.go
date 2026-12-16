package main

import (
	"testing"
	"time"
)

func TestCoreCSRFKeyValidityWindow(t *testing.T) {
	c, key := e122Config(t)
	n := time.Now().Unix()
	k := &c.Sites[0].CSRFContract.Validation.Keys[0]
	k.From, k.Until = n-30, n+30
	v := e122Verifier(t, c)
	for _, tc := range []struct {
		name     string
		iat, exp int64
		want     bool
	}{
		{"current", n - 10, n + 10, true},
		{"before configured window", n - 31, n + 10, false},
		{"expiry beyond configured window", n - 10, n + 31, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := e122Token(t, v, key, "current", "/profile", e122Cookie, tc.iat, tc.exp)
			_, ok := v.check(e122Request("/profile", token, false), time.Unix(n, 0))
			if ok != tc.want {
				t.Fatalf("unexpected window result: %v", ok)
			}
		})
	}
	k.From = 0
	if validateCSRFContracts(c) == nil {
		t.Fatal("partial key window accepted")
	}
}

func TestCoreApplicationTrustSeparationAndSessionContract(t *testing.T) {
	c, _ := e122Config(t)
	s := &c.Sites[0]
	s.CSRFContract.Validation.SessionContractReviewed = true
	if validateCSRFContracts(c) == nil {
		t.Fatal("missing session declaration accepted")
	}
	s.CookieContract = &cookieContractConfig{Mode: "DETECT", TargetOrigin: s.CSRFContract.TargetOrigin, Cookies: []cookieRuleContract{{Name: "session", Path: "/", Ownership: "SERVER", Purpose: "SESSION", ValuePolicy: "OPAQUE", Secure: true, HTTPOnly: true, SameSite: "LAX", Lifetime: "SESSION"}}}
	if err := validateCookieContracts(c); err != nil {
		t.Fatal(err)
	}
	if err := validateCSRFContracts(c); err != nil {
		t.Fatal(err)
	}
	s.CookieContract.Cookies[0].HTTPOnly = false
	if validateCSRFContracts(c) == nil {
		t.Fatal("session contract mismatch accepted")
	}
	s.CookieContract.Cookies[0].HTTPOnly = true
	// Config-only trust separation; no external service or live identity.
	s.SignalObservation = &signalObservationConfig{Bot: &botObservationConfig{Keys: []botKeyConfig{{PublicKey: s.CSRFContract.Validation.Keys[0].PublicKey}}}}
	if validateCSRFContracts(c) == nil {
		t.Fatal("shared proof key accepted")
	}
	s.SignalObservation = nil
	s.CSRFContract.Routes[0].SessionCookie = signalCookie
	if validateCSRFContracts(c) == nil {
		t.Fatal("WAF-owned cookie accepted as application session")
	}
}

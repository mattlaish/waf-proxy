package main

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func coreSessionRevocation(site, origin, name, value string) applicationSessionRevocation {
	d := applicationSessionDigest(site, origin, name, value)
	return applicationSessionRevocation{CookieName: name, Digest: hex.EncodeToString(d[:])}
}

func TestCoreApplicationSessionRevocationGates(t *testing.T) {
	now := time.Now()
	c, priv := e122Config(t)
	p := c.Sites[0].CSRFContract
	entry := coreSessionRevocation("app", p.TargetOrigin, "session", e122Cookie)
	p.Validation.RevokedSessions = []applicationSessionRevocation{entry}
	v := e122Verifier(t, c)
	for _, value := range []string{e122Cookie, "another-opaque-session-value"} {
		token := e122Token(t, v, priv, "current", "/profile", value, now.Unix()-1, now.Unix()+30)
		r := e122Request("/profile", token, false)
		r.Header.Set("Cookie", "session="+value)
		if _, ok := v.check(r, now); ok != (value != e122Cookie) {
			t.Fatal("unexpected CSRF revocation result")
		}
	}
	// The same retained revocation survives verifier recreation and fresh proofs.
	v = e122Verifier(t, c)
	token := e122Token(t, v, priv, "current", "/profile", e122Cookie, now.Unix()-1, now.Unix()+30)
	if _, ok := v.check(e122Request("/profile", token, false), now); ok {
		t.Fatal("revoked session accepted by new verifier")
	}
	cc, cp := e132Config(t, now)
	q := cc.Sites[0].CookieContract
	q.Integrity.RevokedSessions = []applicationSessionRevocation{coreSessionRevocation("app", q.TargetOrigin, q.Integrity.Cookie, e132Value)}
	if err := validateCookieContracts(cc); err != nil {
		t.Fatal(err)
	}
	cv := newCookieIntegrityVerifier("app", q)
	for _, value := range []string{e132Value, "another-opaque-session-value"} {
		proof := e132Sign(cv, cp, value, "key1", now.Unix()-1, now.Unix()+60)
		got := cv.verify(e132Request("GET", "/app/data", e132Pair(cv, value, proof)), now)
		want := "VERIFIED_SIGNATURE"
		if value == e132Value {
			want = "REFUSED_REVOKED_SESSION"
		}
		if got != want {
			t.Fatalf("%s != %s", got, want)
		}
	}
	if got := cv.verify(e132Request("POST", "/app/login", ""), now); got != "BOOTSTRAP_ABSENT_PAIR" {
		t.Fatal("bootstrap changed")
	}
}

func TestCoreApplicationSessionRevocationPolicy(t *testing.T) {
	c, _ := e122Config(t)
	p := c.Sites[0].CSRFContract
	e := coreSessionRevocation("app", p.TargetOrigin, "session", e122Cookie)
	p.Validation.RevokedSessions = []applicationSessionRevocation{e}
	if err := validateCSRFContracts(c); err != nil {
		t.Fatal(err)
	}
	for _, entries := range [][]applicationSessionRevocation{{e, e}, {{CookieName: "wrong", Digest: e.Digest}}, {{CookieName: "session", Digest: strings.Repeat("G", 64)}}, make([]applicationSessionRevocation, applicationSessionRevocationLimit+1)} {
		if _, err := compileApplicationSessionRevocations(entries, map[string]bool{"session": true}); err == nil {
			t.Fatal("invalid revocation accepted")
		}
	}
	compiled, err := compileApplicationSessionRevocations([]applicationSessionRevocation{e}, map[string]bool{"session": true})
	if err != nil {
		t.Fatal(err)
	}
	if compiled.revoked("different", p.TargetOrigin, "session", e122Cookie) || compiled.revoked("app", "https://other.example.test", "session", e122Cookie) || compiled.revoked("app", p.TargetOrigin, "other", e122Cookie) {
		t.Fatal("revocation crossed binding")
	}
	next, err := cloneConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	next.Sites[0].CSRFContract.Validation.RevokedSessions = nil
	if reviewApplicationSessionRevocations(c, next) == nil {
		t.Fatal("review removed retained revocation")
	}
	next.Sites[0].CSRFContract.Validation.RevokedSessions = []applicationSessionRevocation{e, coreSessionRevocation("app", p.TargetOrigin, "session", "another-opaque-session-value")}
	if err := reviewApplicationSessionRevocations(c, next); err != nil {
		t.Fatal(err)
	}
}

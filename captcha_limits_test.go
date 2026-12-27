package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCaptchaClientAndRangeKeys(t *testing.T) {
	cases := []struct{ ip, key, rng string }{
		{"198.51.100.7", "198.51.100.7", "v4net:198.51.100.0/24"},
		{"::ffff:198.51.100.7", "198.51.100.7", "v4net:198.51.100.0/24"},
		{"2001:db8:1:2:aaaa::1", "2001:db8:1:2::/64", ""},
		{"2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64", ""},
		{"fe80::1%eth0", "fe80::/64", ""},
		{"not-an-ip", "not-an-ip", ""},
	}
	for _, c := range cases {
		if got := captchaClientKey(c.ip); got != c.key {
			t.Errorf("captchaClientKey(%q)=%q want %q", c.ip, got, c.key)
		}
		if got := captchaRangeKey(c.ip); got != c.rng {
			t.Errorf("captchaRangeKey(%q)=%q want %q", c.ip, got, c.rng)
		}
	}
}

func newSelfCaptchaForTest(t *testing.T) *captchaVerifier {
	t.Helper()
	v, err := newCaptchaVerifier(loginCaptchaConfig{Enabled: true, Provider: captchaProviderSelf, SecretKey: "0123456789abcdef0123456789abcdef", DifficultyBits: 1, TTLSeconds: 120})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func solveForTest(t *testing.T, v *captchaVerifier, now time.Time) captchaResponse {
	t.Helper()
	ch, err := v.IssueSelfChallenge(now)
	if err != nil {
		t.Fatal(err)
	}
	return captchaResponse{Nonce: ch.Nonce, IssuedAt: ch.IssuedAt, Difficulty: ch.Difficulty, Signature: ch.Signature, Solution: solvePoWForTest(ch.Nonce, ch.Difficulty)}
}

// Route 1: 8,192+ distinct addresses can no longer fill the verify table and
// shut out everyone else; and addresses inside one IPv6 /64 share one budget.
func TestCaptchaVerifyTableEvictsInsteadOfRefusing(t *testing.T) {
	v := newSelfCaptchaForTest(t)
	now := time.Unix(1766700500, 0)
	for i := 0; i < captchaMaxClients+500; i++ {
		ip := fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff) // distinct /64 each
		if !v.allowVerify(ip, now) {
			t.Fatalf("distinct /64 #%d refused", i)
		}
	}
	if !v.allowVerify("203.0.113.9", now) {
		t.Fatal("legitimate client refused after the verify table filled")
	}
	if n := len(v.verifyIP.entries); n > captchaMaxClients {
		t.Fatalf("verify table exceeded its bound: %d", n)
	}
	// One /64 rotating addresses gets one per-client budget, not one per address.
	w := newSelfCaptchaForTest(t)
	allowed := 0
	for i := 0; i < 50; i++ {
		if w.allowVerify(fmt.Sprintf("2001:db8:9:9::%x", i+1), now) {
			allowed++
		}
	}
	if allowed != captchaMaxVerifyPerIPMin {
		t.Fatalf("one /64 got %d verifies, want %d", allowed, captchaMaxVerifyPerIPMin)
	}
}

// Route 2: filling the used-challenge cache no longer refuses real solvers.
func TestCaptchaNonceCacheEvictsOldestWhenFull(t *testing.T) {
	v := newSelfCaptchaForTest(t)
	v.used = newCaptchaNonceCache(32) // small bound for the test
	now := time.Unix(1766700500, 0)
	for i := 0; i < 64; i++ {
		ip := fmt.Sprintf("2001:db8:%x::1", i+1)
		if r := v.Verify(context.Background(), solveForTest(t, v, now), ip, now); !r.OK {
			t.Fatalf("solver %d refused: %+v", i, r)
		}
	}
	if len(v.used.used) != 32 {
		t.Fatalf("nonce cache size %d, want bound 32", len(v.used.used))
	}
	resp := solveForTest(t, v, now)
	if r := v.Verify(context.Background(), resp, "198.51.100.200", now); !r.OK {
		t.Fatalf("real solver refused with a full cache: %+v", r)
	}
	if r := v.Verify(context.Background(), resp, "198.51.100.200", now); r.OK || r.Reason != "replayed_challenge" {
		t.Fatalf("immediate replay must still be refused, got %+v", r)
	}
	// Per-client counts stay consistent with the evicted entries.
	total := 0
	for _, n := range v.used.perKey {
		total += n
	}
	if total != len(v.used.used) {
		t.Fatalf("per-client counts %d disagree with cache size %d", total, len(v.used.used))
	}
}

// An IPv4 /24 shares a larger budget, so spreading over a range is capped
// while each address keeps its own per-client limit.
func TestCaptchaIPv4RangeBudget(t *testing.T) {
	v := newSelfCaptchaForTest(t)
	now := time.Unix(1766700500, 0)
	allowed := 0
	for i := 1; i <= 254; i++ {
		for j := 0; j < captchaMaxVerifyPerIPMin; j++ {
			if v.allowVerify(fmt.Sprintf("192.0.2.%d", i), now) {
				allowed++
			}
		}
	}
	if allowed != captchaMaxVerifyPerRange {
		t.Fatalf("a /24 got %d verifies, want range cap %d", allowed, captchaMaxVerifyPerRange)
	}
	if !v.allowVerify("198.51.100.1", now) {
		t.Fatal("a different /24 must be unaffected")
	}
	// Nonce budget for a /24.
	v = newSelfCaptchaForTest(t)
	ok := 0
	for i := 1; i <= 254 && ok <= captchaMaxNoncesPerRange; i++ {
		for j := 0; j < 2; j++ {
			if r := v.Verify(context.Background(), solveForTest(t, v, now), fmt.Sprintf("192.0.2.%d", i), now); r.OK {
				ok++
			}
		}
	}
	if ok != captchaMaxNoncesPerRange {
		t.Fatalf("a /24 got %d accepted solutions, want %d", ok, captchaMaxNoncesPerRange)
	}
}

// A request flood spread over a /24 is challenged once the range trigger is
// reached even when no single address crosses its own trigger.
func TestCaptchaRangeTriggerChallengesSpreadFlood(t *testing.T) {
	v, err := newCaptchaVerifier(loginCaptchaConfig{Enabled: true, Provider: captchaProviderSelf, SecretKey: "0123456789abcdef0123456789abcdef", TriggerAfterRequests: 5})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1766700500, 0)
	challenged := false
	for i := 1; i <= 100 && !challenged; i++ {
		challenged = v.shouldChallenge(fmt.Sprintf("192.0.2.%d", i), now)
	}
	if !challenged {
		t.Fatal("spread flood over a /24 was never challenged")
	}
	if v.shouldChallenge("198.51.100.1", now) {
		t.Fatal("a fresh client in another /24 must not be challenged")
	}
}

// A pass cookie stays valid when an IPv6 client rotates addresses inside its
// /64, and is refused from another /64.
func TestCaptchaPassCookieFollowsIPv6Prefix(t *testing.T) {
	v := newSelfCaptchaForTest(t)
	now := time.Unix(1766700500, 0)
	c := v.issuePassCookie("2001:db8:5:6::1", now, true)
	req := func(ip string) bool {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(c)
		return v.validPassCookie(r, ip, now)
	}
	if !req("2001:db8:5:6:abcd::99") {
		t.Fatal("pass cookie must survive address rotation inside the /64")
	}
	if req("2001:db8:5:7::1") {
		t.Fatal("pass cookie must not be valid from another /64")
	}
}

// Renewed windows leave stale queue positions; the queue stays bounded.
func TestCaptchaWindowTableQueueStaysBounded(t *testing.T) {
	tb := newCaptchaWindowTable(16)
	now := time.Unix(1766700500, 0)
	for i := 0; i < 5000; i++ {
		tb.add(fmt.Sprintf("k%d", i%8), now.Add(time.Duration(i)*time.Second), time.Second)
	}
	if tb.order.len() > 4*16+64+1 {
		t.Fatalf("queue grew to %d", tb.order.len())
	}
	if len(tb.entries) > 16 {
		t.Fatalf("table grew to %d", len(tb.entries))
	}
}

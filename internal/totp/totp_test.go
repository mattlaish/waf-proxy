package totp

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

func TestRFC6238Vectors(t *testing.T) {
	// Official RFC 6238 Appendix B test secrets.
	sha1Secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	sha256Secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890123456789012"))

	cases := []struct {
		algo   string
		secret string
		unix   int64
		want8  string
	}{
		{"SHA1", sha1Secret, 59, "94287082"},
		{"SHA1", sha1Secret, 1111111109, "07081804"},
		{"SHA1", sha1Secret, 1234567890, "89005924"},
		{"SHA1", sha1Secret, 2000000000, "69279037"},
		{"SHA256", sha256Secret, 59, "46119246"},
		{"SHA256", sha256Secret, 1111111109, "68084774"},
		{"SHA256", sha256Secret, 1234567890, "91819424"},
		{"SHA256", sha256Secret, 2000000000, "90698825"},
	}
	for _, tc := range cases {
		got, step, err := Generate(tc.secret, time.Unix(tc.unix, 0), Config{Algorithm: tc.algo, Digits: 8, Period: 30})
		if err != nil {
			t.Fatalf("%s@%d unexpected err: %v", tc.algo, tc.unix, err)
		}
		if got != tc.want8 {
			t.Fatalf("%s@%d got %s want %s", tc.algo, tc.unix, got, tc.want8)
		}
		ok, vstep, err := Verify(tc.secret, got, time.Unix(tc.unix, 0), step-1, Config{Algorithm: tc.algo, Digits: 8, Period: 30, Skew: 1})
		if err != nil || !ok || vstep != step {
			t.Fatalf("%s@%d verify failed: ok=%v step=%d err=%v", tc.algo, tc.unix, ok, vstep, err)
		}
		// Replay of the exact same step must be refused.
		ok, _, err = Verify(tc.secret, got, time.Unix(tc.unix, 0), step, Config{Algorithm: tc.algo, Digits: 8, Period: 30, Skew: 1})
		if err != nil || ok {
			t.Fatalf("%s@%d replay was not refused: ok=%v err=%v", tc.algo, tc.unix, ok, err)
		}
	}
}

func TestVerifySkewAndProvisioningURI(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("0123456789abcdef"))
	cfg := Config{Digits: 6, Period: 30, Skew: 1}
	base := time.Unix(1700000000, 0)
	prevCode, prevStep, err := Generate(secret, base.Add(-30*time.Second), cfg)
	if err != nil {
		t.Fatal(err)
	}
	ok, step, err := Verify(secret, prevCode, base, 0, cfg)
	if err != nil || !ok || step != prevStep {
		t.Fatalf("skew=-1 failed: ok=%v step=%d want=%d err=%v", ok, step, prevStep, err)
	}
	// Skew 0 refuses previous step.
	ok, _, err = Verify(secret, prevCode, base, 0, Config{Digits: 6, Period: 30, Skew: 0})
	if err != nil || ok {
		t.Fatalf("skew=0 should refuse previous step: ok=%v err=%v", ok, err)
	}
	uri, err := ProvisioningURI("WAF-Proxy", "admin@example.com", secret, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(uri, "otpauth://totp/WAF-Proxy:admin@example.com?") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("unexpected URI: %s", uri)
	}
}

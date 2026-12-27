// Package totp provides a standalone RFC 6238 TOTP implementation (building
// block for E05.1 local MFA). It does not wire local MFA into any login flow.
package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultPeriod = 30
	DefaultDigits = 6
)

var (
	ErrInvalidConfig = errors.New("totp: invalid configuration")
	ErrInvalidSecret = errors.New("totp: invalid base32 secret")
)

type Config struct {
	Algorithm string // "SHA1" (default) or "SHA256"
	Digits    int    // 6 (default) or 8
	Period    int    // seconds, default 30
	Skew      int    // +/- time steps accepted (0..2)
}

func (c Config) normalized() (Config, func() hash.Hash, error) {
	out := c
	if out.Algorithm == "" {
		out.Algorithm = "SHA1"
	} else {
		out.Algorithm = strings.ToUpper(out.Algorithm)
	}
	var h func() hash.Hash
	switch out.Algorithm {
	case "SHA1":
		h = sha1.New
	case "SHA256":
		h = sha256.New
	default:
		return Config{}, nil, ErrInvalidConfig
	}
	if out.Digits == 0 {
		out.Digits = DefaultDigits
	}
	if out.Digits != 6 && out.Digits != 8 {
		return Config{}, nil, ErrInvalidConfig
	}
	if out.Period == 0 {
		out.Period = DefaultPeriod
	}
	if out.Period < 15 || out.Period > 120 {
		return Config{}, nil, ErrInvalidConfig
	}
	if out.Skew < 0 || out.Skew > 2 {
		return Config{}, nil, ErrInvalidConfig
	}
	return out, h, nil
}

func decodeSecret(secretBase32 string) ([]byte, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""))
	clean = strings.TrimRight(clean, "=")
	if clean == "" {
		return nil, ErrInvalidSecret
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil || len(key) < 10 {
		return nil, ErrInvalidSecret
	}
	return key, nil
}

func codeForStep(key []byte, step int64, digits int, h func() hash.Hash) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(h, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// Generate computes the RFC 6238 code for a given time and base32 secret.
func Generate(secretBase32 string, at time.Time, cfg Config) (string, int64, error) {
	norm, h, err := cfg.normalized()
	if err != nil {
		return "", 0, err
	}
	key, err := decodeSecret(secretBase32)
	if err != nil {
		return "", 0, err
	}
	step := at.Unix() / int64(norm.Period)
	return codeForStep(key, step, norm.Digits, h), step, nil
}

// Verify checks code against secretBase32 within +/- cfg.Skew steps using
// constant-time comparison and refuses any step <= lastAcceptedStep to prevent
// code replay. On success it returns the matched step for the caller to persist.
func Verify(secretBase32, code string, at time.Time, lastAcceptedStep int64, cfg Config) (bool, int64, error) {
	norm, h, err := cfg.normalized()
	if err != nil {
		return false, 0, err
	}
	key, err := decodeSecret(secretBase32)
	if err != nil {
		return false, 0, err
	}
	candidate := strings.TrimSpace(code)
	if len(candidate) != norm.Digits {
		return false, 0, nil
	}
	for _, r := range candidate {
		if r < '0' || r > '9' {
			return false, 0, nil
		}
	}
	baseStep := at.Unix() / int64(norm.Period)
	for offset := -norm.Skew; offset <= norm.Skew; offset++ {
		step := baseStep + int64(offset)
		if step <= lastAcceptedStep {
			continue
		}
		want := codeForStep(key, step, norm.Digits, h)
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(want)) == 1 {
			return true, step, nil
		}
	}
	return false, 0, nil
}

// ProvisioningURI returns an otpauth:// URI suitable for authenticator apps.
func ProvisioningURI(issuer, account, secretBase32 string, cfg Config) (string, error) {
	norm, _, err := cfg.normalized()
	if err != nil {
		return "", err
	}
	key, err := decodeSecret(secretBase32)
	if err != nil {
		return "", err
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(key)
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", encoded)
	q.Set("issuer", issuer)
	q.Set("algorithm", norm.Algorithm)
	q.Set("digits", strconv.Itoa(norm.Digits))
	q.Set("period", strconv.Itoa(norm.Period))
	return "otpauth://totp/" + label + "?" + q.Encode(), nil
}

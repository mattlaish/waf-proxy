package main

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestComputeTLSFingerprintNil(t *testing.T) {
	fp := ComputeTLSFingerprint(nil)
	if fp.JA3 != "" || fp.JA4 != "" {
		t.Fatalf("expected zero fingerprint for nil ClientHelloInfo, got %+v", fp)
	}
}

func TestComputeTLSFingerprintFiltersGREASEAndDeterminism(t *testing.T) {
	base := &tls.ClientHelloInfo{
		ServerName:        "example.com",
		SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
		CipherSuites: []uint16{
			tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		SupportedCurves:  []tls.CurveID{tls.X25519, tls.CurveP256},
		SupportedPoints:  []uint8{0},
		SupportedProtos:  []string{"h2", "http/1.1"},
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256},
	}
	withGREASE := &tls.ClientHelloInfo{
		ServerName:        "example.com",
		SupportedVersions: []uint16{0x0a0a, tls.VersionTLS13, tls.VersionTLS12, 0xfafa},
		CipherSuites: []uint16{
			0x2a2a,
			tls.TLS_AES_128_GCM_SHA256,
			0x9a9a,
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		SupportedCurves:  []tls.CurveID{0x1a1a, tls.X25519, tls.CurveP256, 0xeaea},
		SupportedPoints:  []uint8{0},
		SupportedProtos:  []string{"h2", "http/1.1"},
		SignatureSchemes: []tls.SignatureScheme{0x3a3a, tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256},
	}

	fp1 := ComputeTLSFingerprint(base)
	fp2 := ComputeTLSFingerprint(withGREASE)

	if fp1.JA3 == "" || len(fp1.JA3) != 32 {
		t.Fatalf("expected 32-char MD5 JA3, got %q", fp1.JA3)
	}
	if fp1.JA3 != fp2.JA3 || fp1.JA3Raw != fp2.JA3Raw {
		t.Fatalf("GREASE must not change JA3: %+v vs %+v", fp1, fp2)
	}
	if fp1.JA4 != fp2.JA4 {
		t.Fatalf("GREASE must not change JA4: %q vs %q", fp1.JA4, fp2.JA4)
	}
	if fp1.JA4Prefix != "t13d0302h2" {
		t.Fatalf("unexpected JA4 prefix: got %q, want %q", fp1.JA4Prefix, "t13d0302h2")
	}
	if len(strings.Split(fp1.JA4, "_")) != 3 {
		t.Fatalf("expected 3-part JA4 digest, got %q", fp1.JA4)
	}
	if fp1.SNI != "example.com" || fp1.ALPN != "h2" {
		t.Fatalf("unexpected metadata: SNI=%q ALPN=%q", fp1.SNI, fp1.ALPN)
	}
}

func TestIsTLSGREASE(t *testing.T) {
	if !isTLSGREASE(0x0a0a) || !isTLSGREASE(0x5a5a) || !isTLSGREASE(0xfafa) {
		t.Fatalf("expected RFC 8701 GREASE values to match")
	}
	if isTLSGREASE(tls.TLS_AES_128_GCM_SHA256) || isTLSGREASE(tls.VersionTLS13) {
		t.Fatalf("non-GREASE values must not match")
	}
}

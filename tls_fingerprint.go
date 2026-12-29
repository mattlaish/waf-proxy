package main

import (
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// TLSFingerprint captures non-intrusive JA3 and JA4-style fingerprints derived
// solely from Go's stdlib *tls.ClientHelloInfo without altering the handshake.
// Note: Go's net/http and crypto/tls ClientHelloInfo does not expose raw TLS
// extension type IDs, so JA3 uses the available version, cipher suites,
// supported elliptic curves, and supported point formats; the JA4-style digest
// uses protocol/SNI/ALPN/count prefix + sorted SHA-256-12 hashes of ciphers and
// supported signature schemes.
type TLSFingerprint struct {
	JA3       string `json:"ja3"`
	JA3Raw    string `json:"ja3_raw"`
	JA4       string `json:"ja4"`
	JA4Prefix string `json:"ja4_prefix"`
	SNI       string `json:"sni,omitempty"`
	ALPN      string `json:"alpn,omitempty"`
}

// isTLSGREASE reports whether v is an RFC 8701 GREASE value (0x?a?a).
func isTLSGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a
}

// ComputeTLSFingerprint computes JA3 (MD5) and JA4-style fingerprints from a
// TLS ClientHelloInfo. Returns the zero value when hello is nil.
func ComputeTLSFingerprint(hello *tls.ClientHelloInfo) TLSFingerprint {
	if hello == nil {
		return TLSFingerprint{}
	}

	// Highest non-GREASE supported TLS version (defaults to TLS 1.2 if unset).
	var maxVer uint16
	for _, v := range hello.SupportedVersions {
		if !isTLSGREASE(v) && v > maxVer {
			maxVer = v
		}
	}
	if maxVer == 0 {
		maxVer = tls.VersionTLS12
	}

	ciphers := make([]uint16, 0, len(hello.CipherSuites))
	for _, c := range hello.CipherSuites {
		if !isTLSGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}

	curves := make([]uint16, 0, len(hello.SupportedCurves))
	for _, g := range hello.SupportedCurves {
		v := uint16(g)
		if !isTLSGREASE(v) {
			curves = append(curves, v)
		}
	}

	points := make([]uint16, 0, len(hello.SupportedPoints))
	for _, p := range hello.SupportedPoints {
		points = append(points, uint16(p))
	}

	sigSchemes := make([]uint16, 0, len(hello.SignatureSchemes))
	for _, s := range hello.SignatureSchemes {
		v := uint16(s)
		if !isTLSGREASE(v) {
			sigSchemes = append(sigSchemes, v)
		}
	}

	// JA3 canonical string: TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
	// Raw extension IDs are not exposed by crypto/tls.ClientHelloInfo, so the
	// extensions slot stays empty while keeping the standard 5-field layout.
	ja3Raw := fmt.Sprintf("%d,%s,,%s,%s",
		maxVer,
		joinUint16Dec(ciphers, "-"),
		joinUint16Dec(curves, "-"),
		joinUint16Dec(points, "-"),
	)
	ja3Sum := md5.Sum([]byte(ja3Raw))
	ja3Hex := hex.EncodeToString(ja3Sum[:])

	// JA4-style prefix: "t" (TCP/TLS) + version ("13"/"12"/"11"/"10") +
	// SNI flag ("d" domain / "i" absent) + 2-digit cipher count +
	// 2-digit signature scheme count + 2-char ALPN tag ("00" if none).
	verTag := "00"
	switch maxVer {
	case tls.VersionTLS13:
		verTag = "13"
	case tls.VersionTLS12:
		verTag = "12"
	case tls.VersionTLS11:
		verTag = "11"
	case tls.VersionTLS10:
		verTag = "10"
	}
	sniFlag := "i"
	if strings.TrimSpace(hello.ServerName) != "" {
		sniFlag = "d"
	}
	alpn := ""
	if len(hello.SupportedProtos) > 0 {
		alpn = hello.SupportedProtos[0]
	}
	alpnTag := "00"
	if len(alpn) >= 2 {
		alpnTag = string([]byte{alpn[0], alpn[len(alpn)-1]})
	} else if len(alpn) == 1 {
		alpnTag = alpn + "0"
	}
	cCount := len(ciphers)
	if cCount > 99 {
		cCount = 99
	}
	sCount := len(sigSchemes)
	if sCount > 99 {
		sCount = 99
	}
	prefix := fmt.Sprintf("t%s%s%02d%02d%s", verTag, sniFlag, cCount, sCount, alpnTag)

	sortedCiphers := append([]uint16(nil), ciphers...)
	sort.Slice(sortedCiphers, func(i, j int) bool { return sortedCiphers[i] < sortedCiphers[j] })
	sortedSigs := append([]uint16(nil), sigSchemes...)
	sort.Slice(sortedSigs, func(i, j int) bool { return sortedSigs[i] < sortedSigs[j] })

	cHash := sha256Prefix12(joinUint16Hex(sortedCiphers, ","))
	sHash := sha256Prefix12(joinUint16Hex(sortedSigs, ","))
	ja4 := prefix + "_" + cHash + "_" + sHash

	return TLSFingerprint{
		JA3:       ja3Hex,
		JA3Raw:    ja3Raw,
		JA4:       ja4,
		JA4Prefix: prefix,
		SNI:       strings.TrimSpace(hello.ServerName),
		ALPN:      alpn,
	}
}

func joinUint16Dec(vals []uint16, sep string) string {
	if len(vals) == 0 {
		return ""
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = strconv.Itoa(int(v))
	}
	return strings.Join(parts, sep)
}

func joinUint16Hex(vals []uint16, sep string) string {
	if len(vals) == 0 {
		return ""
	}
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = fmt.Sprintf("%04x", v)
	}
	return strings.Join(parts, sep)
}

func sha256Prefix12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

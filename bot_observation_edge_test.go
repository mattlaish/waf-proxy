package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
)

func TestE083BotDecodePathAndProofEdges(t *testing.T) {
	raw16 := []byte("0123456789abcdef")
	enc16 := base64.RawURLEncoding.EncodeToString(raw16)
	if b, ok := botDecode(enc16, 16); !ok || string(b) != string(raw16) {
		t.Fatalf("valid botDecode failed: ok=%v len=%d", ok, len(b))
	}
	if _, ok := botDecode(enc16+"=", 16); ok {
		t.Fatal("padded base64 accepted")
	}
	if _, ok := botDecode(enc16, 15); ok {
		t.Fatal("wrong length accepted")
	}

	if !botPathOK("/api/items") {
		t.Fatal("valid path rejected")
	}
	for _, bad := range []string{challengePath, "/api/../admin", "/api//items", "api/items"} {
		if botPathOK(bad) {
			t.Fatalf("forbidden path %q accepted", bad)
		}
	}

	if _, ok := parseBotProof(strings.Repeat("a", 201)); ok {
		t.Fatal("oversized proof accepted")
	}
	sig64 := base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	for _, bad := range []string{
		"bot1.0." + enc16 + "." + sig64,
		"bot1.-1." + enc16 + "." + sig64,
		"bot1.01." + enc16 + "." + sig64,
		"bot1.100." + enc16,
		"bot1.100.bad." + sig64,
	} {
		if _, ok := parseBotProof(bad); ok {
			t.Fatalf("malformed proof %q accepted", bad)
		}
	}
	if p, ok := parseBotProof("bot1.100." + enc16 + "." + sig64); !ok || p.id != "bot1" || p.timestamp != 100 {
		t.Fatalf("valid proof rejected: ok=%v p=%+v", ok, p)
	}
}

func TestE083BotAdviceMatrix(t *testing.T) {
	if got := botAdvice("LEARN", 100, 10, false, "NO_MATCH_OBSERVED", ""); got != "LEARN_ONLY" {
		t.Fatalf("LEARN got %s", got)
	}
	if got := botAdvice("DETECT", 1, 10, false, "INTELLIGENCE_MATCH_NOT_ATTACK", ""); got != "REVIEW_EXISTING_SIGNAL" {
		t.Fatalf("threat signal got %s", got)
	}
	if got := botAdvice("DETECT", 1, 10, false, "NO_MATCH_OBSERVED", "REVIEW_SUGGESTED"); got != "REVIEW_EXISTING_SIGNAL" {
		t.Fatalf("risk signal got %s", got)
	}
	if got := botAdvice("DETECT", 5, 10, false, "NO_MATCH_OBSERVED", ""); got != "NO_CRAWLER_THRESHOLD_OBSERVED" {
		t.Fatalf("below threshold got %s", got)
	}
	if got := botAdvice("DETECT", 10, 10, true, "NO_MATCH_OBSERVED", ""); got != "CRAWLER_RATE_REVIEW_EXCEPTION_ONLY" {
		t.Fatalf("exception got %s", got)
	}
	if got := botAdvice("DETECT", 10, 10, false, "NO_MATCH_OBSERVED", ""); got != "REVIEW_CRAWLER_RATE" {
		t.Fatalf("threshold got %s", got)
	}
}

package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func e083Fixture(t *testing.T, now time.Time) (SiteConfig, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	s := SiteConfig{Name: "fixture", Hostnames: []string{"example.com"}, SignalObservation: &signalObservationConfig{FirstPartyCookie: true, RiskAggregation: true, Bot: &botObservationConfig{Mode: "DETECT", ProofHeaderReserved: true, Keys: []botKeyConfig{{ID: "fixture", PublicKey: base64.RawURLEncoding.EncodeToString(pub), Provider: "synthetic fixture", TrustRef: "synthetic fixture", ReviewRef: "synthetic fixture", AuthorizedUse: "LOCAL_BOT_OBSERVATION", From: now.Unix() - 60, Until: now.Unix() + 600, Paths: []string{"/crawl"}, Peak10s: 2, Exception: &botRateException{Paths: []string{"/crawl"}, Until: now.Unix() + 60, ReviewRef: "synthetic fixture"}}}}}}
	return s, priv
}
func e083Proof(t *testing.T, s SiteConfig, priv ed25519.PrivateKey, now time.Time, exporter []byte, method, target string) botProof {
	t.Helper()
	n := make([]byte, 16)
	if _, e := rand.Read(n); e != nil {
		t.Fatal(e)
	}
	p := botProof{id: "fixture", timestamp: now.Unix(), nonce: n}
	p.signature = ed25519.Sign(priv, botMessage(s.Name, s.Hostnames[0], method, target, p, exporter))
	return p
}
func TestE083ReviewedScopeReplayAndExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	s, priv := e083Fixture(t, now)
	if e := validateBotObservation(s); e != nil {
		t.Fatal(e)
	}
	o := newBotObserver(s, nil)
	exporter := make([]byte, 32)
	p := e083Proof(t, s, priv, now, exporter, "GET", "/crawl")
	if status, _ := o.verifyLocked(p, "HEAD", "/crawl", exporter, now); status != "INVALID_SIGNATURE" {
		t.Fatal(status)
	}
	if status, _ := o.verifyLocked(p, "GET", "/other", exporter, now); status != "OUTSIDE_REVIEWED_SCOPE" {
		t.Fatal(status)
	}
	wrong := make([]byte, 32)
	wrong[0] = 1
	if status, _ := o.verifyLocked(p, "GET", "/crawl", wrong, now); status != "INVALID_SIGNATURE" {
		t.Fatal(status)
	}
	if status, _ := o.verifyLocked(p, "GET", "/crawl", exporter, now); status != "VERIFIED_KEY_POSSESSION" {
		t.Fatal(status)
	}
	if status, _ := o.verifyLocked(p, "GET", "/crawl", exporter, now); status != "REPLAY_REFUSED" {
		t.Fatal(status)
	}
	if status, _ := o.verifyLocked(p, "GET", "/crawl", exporter, now.Add(botProofTTL)); status != "PROOF_EXPIRED_OR_FUTURE" {
		t.Fatal(status)
	}
	o.keys["fixture"].cfg.Revoked = true
	p = e083Proof(t, s, priv, now.Add(botProofTTL), exporter, "GET", "/crawl")
	if status, _ := o.verifyLocked(p, "GET", "/crawl", exporter, now.Add(botProofTTL)); status != "KEY_EXPIRED_OR_REVOKED" {
		t.Fatal(status)
	}
	if o.advance(now) {
		t.Fatal("clock rollback accepted")
	}
	s.SignalObservation.Bot.Mode = "ENFORCE"
	if validateBotObservation(s) == nil {
		t.Fatal("enforcement admitted")
	}
}
func TestE083AdvisoryAndResidualScenarios(t *testing.T) {
	// Offline regression expectations, not accuracy evidence: low/slow and
	// distributed anonymous sources need not cross this observer's thresholds.
	for _, x := range []struct {
		mode               string
		peak               uint32
		exception          bool
		threat, risk, want string
	}{
		{"DETECT", 10, true, "NO_MATCH_OBSERVED", "RISK_HINT_UNAVAILABLE", "CRAWLER_RATE_REVIEW_EXCEPTION_ONLY"},
		{"DETECT", 10, true, "UNAVAILABLE", "RISK_HINT_UNAVAILABLE", "REVIEW_CRAWLER_RATE"},
		{"DETECT", 10, true, "INTELLIGENCE_MATCH_NOT_ATTACK", "RISK_HINT_UNAVAILABLE", "REVIEW_EXISTING_SIGNAL"},
		{"DETECT", 1, true, "NO_MATCH_OBSERVED", "REVIEW_CHALLENGE_AND_BACKOFF", "REVIEW_EXISTING_SIGNAL"},
		{"DETECT", 1, false, "THREAT_NOT_CONFIGURED", "RISK_HINT_UNAVAILABLE", "NO_CRAWLER_THRESHOLD_OBSERVED"},
		{"LEARN", 10, false, "INTELLIGENCE_MATCH_NOT_ATTACK", "REVIEW_SUGGESTED", "LEARN_ONLY"},
	} {
		if got := botAdvice(x.mode, x.peak, 5, x.exception, x.threat, x.risk); got != x.want {
			t.Fatalf("%+v: %s", x, got)
		}
	}
	now := time.Unix(1000, 0)
	s, _ := e083Fixture(t, now)
	o := newBotObserver(s, nil)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(botProofHeader) != "" {
			t.Error("proof forwarded")
		}
		w.WriteHeader(418)
	})
	for i := 0; i < 20; i++ {
		r := httptest.NewRequest("GET", "https://example.com/crawl", nil)
		r.RemoteAddr = fmt.Sprintf("192.0.2.%d:12345", i+1)
		r.Header.Set("User-Agent", "claimed legitimate crawler")
		w := httptest.NewRecorder()
		o.wrap(next).ServeHTTP(w, r)
		if w.Code != 418 {
			t.Fatal("ordinary response changed")
		}
	}
	if o.counts["MISSING_PROOF"] != 20 || o.counts["VERIFIED_KEY_POSSESSION"] != 0 {
		t.Fatal("UA or distributed source promoted")
	}
	r := httptest.NewRequest("GET", "https://example.com/crawl", nil)
	r.Header.Set("Sec-GPC", "1")
	r.Header.Set(botProofHeader, "fake")
	o.wrap(next).ServeHTTP(httptest.NewRecorder(), r)
	if o.counts["PRIVACY_OPT_OUT"] != 1 {
		t.Fatal("privacy ignored")
	}
}
func TestE083TLSBoundProofActualHandler(t *testing.T) {
	now := time.Now()
	s, priv := e083Fixture(t, now)
	o := newBotObserver(s, nil)
	signal := newSignalObserver(s)
	defer signal.close()
	defer o.close()
	next := signal.wrap(o.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(botProofHeader) != "" {
			t.Error("proof forwarded")
		}
		w.WriteHeader(204)
	})))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d := ClientIdentityDecision{RemoteAddr: "192.0.2.1", ResolvedClientIP: "192.0.2.1", Source: "REMOTE_ADDR", Decision: "ACCEPTED"}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientIdentityContextKey{}, d)))
	})
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	conn, e := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS13})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	cs := conn.ConnectionState()
	exporter, e := cs.ExportKeyingMaterial(botExporterLabel, nil, 32)
	if e != nil {
		t.Fatal(e)
	}
	p := e083Proof(t, s, priv, time.Now(), exporter, "GET", "/crawl")
	enc := base64.RawURLEncoding
	header := fmt.Sprintf("%s.%d.%s.%s", p.id, p.timestamp, enc.EncodeToString(p.nonce), enc.EncodeToString(p.signature))
	reader := bufio.NewReader(conn)
	for i := 0; i < 2; i++ {
		r, e := http.NewRequest("GET", "https://example.com/crawl", nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set(botProofHeader, header)
		if e = r.Write(conn); e != nil {
			t.Fatal(e)
		}
		resp, e := http.ReadResponse(reader, r)
		if e != nil {
			t.Fatal(e)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 204 {
			t.Fatal(resp.StatusCode)
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.counts["VERIFIED_KEY_POSSESSION"] != 1 || o.counts["REPLAY_REFUSED"] != 1 {
		t.Fatal(o.counts)
	}
}
func TestE083BudgetAndReviewExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	s, priv := e083Fixture(t, now)
	o := newBotObserver(s, nil)
	o.advance(now)
	o.verifies = botVerifyBudget
	p := e083Proof(t, s, priv, now, make([]byte, 32), "GET", "/crawl")
	if status, _ := o.verifyLocked(p, "GET", "/crawl", make([]byte, 32), now); status != "VERIFY_BUDGET_EXHAUSTED" {
		t.Fatal(status)
	}
	base := Config{Sites: []SiteConfig{{Name: s.Name}}}
	candidate := Config{Sites: []SiteConfig{s}}
	if reviewBotChanges(base, candidate, now.Add(time.Hour)) == nil {
		t.Fatal("expired key accepted")
	}
	s.SignalObservation.Bot.Keys[0].Revoked = true
	if e := reviewBotChanges(base, Config{Sites: []SiteConfig{s}}, now.Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	if _, ok := parseBotProof(strings.Repeat("a", 201)); ok {
		t.Fatal("oversized proof")
	}
}

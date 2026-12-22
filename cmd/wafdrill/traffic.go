package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type trafficConfig struct {
	Target      *url.URL
	Host        string
	Run         string
	Rate        int // requests per second
	Duration    time.Duration
	Timeout     time.Duration
	Sessions    int
	AttackEvery int // every Nth request is an attack-shaped request; 0 = none
	AttackPath  string
	MaxInflight int
	Client      func(jar http.CookieJar) *http.Client
}

// runTraffic sends requests at a fixed rate and records every attempt. A tick
// that cannot be sent because MaxInflight requests are outstanding is still
// recorded (status 0, error "generator_saturated") so saturation can never be
// mistaken for a WAF outage or silently shrink the denominator.
func runTraffic(ctx context.Context, cfg trafficConfig, out *jsonlWriter) (int64, error) {
	if cfg.Rate <= 0 || cfg.Rate > 10000 {
		return 0, errors.New("rate must be between 1 and 10000 requests per second")
	}
	if cfg.Sessions <= 0 || cfg.Sessions > 10000 {
		return 0, errors.New("sessions must be between 1 and 10000")
	}
	clients := make([]*http.Client, cfg.Sessions)
	for i := range clients {
		jar, err := cookiejar.New(nil)
		if err != nil {
			return 0, err
		}
		clients[i] = cfg.Client(jar)
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Duration)
	defer cancel()
	interval := time.Second / time.Duration(cfg.Rate)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var wg sync.WaitGroup
	var inflight atomic.Int64
	var seq uint64
	var writeErr atomic.Value
	record := func(rec SentRecord) {
		if err := out.write(rec); err != nil {
			writeErr.CompareAndSwap(nil, err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			if e, _ := writeErr.Load().(error); e != nil {
				return int64(seq), e
			}
			return int64(seq), nil
		case <-ticker.C:
		}
		seq++
		rec := SentRecord{ID: requestID(cfg.Run, seq), Seq: seq, Kind: "normal", Session: int(seq % uint64(cfg.Sessions))}
		if cfg.AttackEvery > 0 && seq%uint64(cfg.AttackEvery) == 0 {
			rec.Kind = "attack"
		}
		if inflight.Load() >= int64(cfg.MaxInflight) {
			now := time.Now().UTC()
			rec.SentAt, rec.DoneAt, rec.Error = now, now, "generator_saturated"
			record(rec)
			continue
		}
		inflight.Add(1)
		wg.Add(1)
		go func(rec SentRecord, client *http.Client) {
			defer wg.Done()
			defer inflight.Add(-1)
			record(sendOne(ctx, cfg, client, rec))
		}(rec, clients[rec.Session])
	}
}

func sendOne(parent context.Context, cfg trafficConfig, client *http.Client, rec SentRecord) SentRecord {
	target := *cfg.Target
	if rec.Kind == "attack" {
		ref, err := url.Parse(cfg.AttackPath)
		if err == nil {
			target = *cfg.Target.ResolveReference(ref)
		}
	}
	// The request deadline is independent of the run deadline so requests in
	// flight when the run ends are still measured rather than cancelled.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), cfg.Timeout)
	defer cancel()
	rec.SentAt = time.Now().UTC()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		rec.DoneAt, rec.Error = time.Now().UTC(), "request: "+err.Error()
		return rec
	}
	if cfg.Host != "" {
		req.Host = cfg.Host
	}
	req.Header.Set("X-Request-ID", rec.ID)
	req.Header.Set("User-Agent", "wafdrill/1")
	resp, err := client.Do(req)
	if err != nil {
		rec.DoneAt, rec.Error = time.Now().UTC(), classifyError(err)
		return rec
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	rec.DoneAt, rec.Status = time.Now().UTC(), resp.StatusCode
	rec.EchoedID = resp.Header.Get("X-Request-ID")
	var echo struct {
		Via     string `json:"via"`
		Session string `json:"session"`
	}
	if resp.StatusCode/100 == 2 && json.Unmarshal(body, &echo) == nil {
		rec.Via, rec.SessionIn = echo.Via, echo.Session
	}
	return rec
}

func classifyError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Timeout() {
		return "timeout"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "transport: " + err.Error()
}

func runTrafficCmd(args []string) error {
	fs := flag.NewFlagSet("traffic", flag.ContinueOnError)
	target := fs.String("target", "", "WAF URL to drive, normally the VIP, e.g. https://203.0.113.10/drill")
	host := fs.String("host", "", "Host header (and TLS server name unless --server-name is set)")
	serverName := fs.String("server-name", "", "TLS server name to verify")
	caFile := fs.String("ca", "", "PEM CA bundle to trust instead of the system roots")
	allowHTTP := fs.Bool("allow-plain-http", false, "permit an http:// target (isolated lab only)")
	run := fs.String("run", "", "8-hex run id (generated when empty)")
	rate := fs.Int("rate", 50, "requests per second")
	duration := fs.Duration("duration", 2*time.Minute, "run length")
	timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout")
	sessions := fs.Int("sessions", 20, "virtual users, each with its own cookie jar")
	attackEvery := fs.Int("attack-every", 0, "send an attack-shaped request every N requests (0 = never)")
	attackPath := fs.String("attack-path", "/drill?q=%27%20OR%201%3D1--", "relative path used for attack-shaped requests")
	maxInflight := fs.Int("max-inflight", 256, "maximum outstanding requests")
	out := fs.String("out", "", "sent-record JSONL file to create (must not exist)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || *target == "" {
		return errors.New("--target and --out are required")
	}
	u, err := url.Parse(*target)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return errors.New("--target must be an absolute http(s) URL without credentials")
	}
	if u.Scheme == "http" && !*allowHTTP {
		return errors.New("plain http target refused; pass --allow-plain-http for an isolated lab")
	}
	if *run == "" {
		if *run, err = newRunID(); err != nil {
			return err
		}
	} else if !validRunID(*run) {
		return errors.New("--run must be 8 lowercase hex characters")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: *serverName}
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = *host
	}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("--ca contains no certificates")
		}
		tlsCfg.RootCAs = pool
	}
	w, err := createJSONL(*out, 10_000_000)
	if err != nil {
		return err
	}
	cfg := trafficConfig{Target: u, Host: *host, Run: *run, Rate: *rate, Duration: *duration, Timeout: *timeout, Sessions: *sessions, AttackEvery: *attackEvery, AttackPath: *attackPath, MaxInflight: *maxInflight,
		Client: func(jar http.CookieJar) *http.Client {
			// No proxy from the environment and no connection reuse across a
			// failover: each virtual user keeps one keep-alive connection, as a
			// browser would, so a dead node shows up as errors, not hidden retries.
			return &http.Client{Jar: jar, Timeout: 0, Transport: &http.Transport{Proxy: nil, TLSClientConfig: tlsCfg, MaxIdleConnsPerHost: 1, IdleConnTimeout: 30 * time.Second, ForceAttemptHTTP2: false},
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "wafdrill traffic run %s -> %s at %d rps for %s\n", *run, u.Redacted(), *rate, *duration)
	n, err := runTraffic(ctx, cfg, w)
	if cerr := w.close(); err == nil {
		err = cerr
	}
	fmt.Fprintf(os.Stderr, "wafdrill traffic run %s: %d attempts recorded\n", *run, n)
	return err
}

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type scannerFixture struct {
	healthFn func(context.Context) (scannerEngineHealth, error)
	scanFn   func(context.Context, []byte) (scannerEngineResult, error)
}

func (f scannerFixture) Health(ctx context.Context) (scannerEngineHealth, error) {
	return f.healthFn(ctx)
}
func (f scannerFixture) Scan(ctx context.Context, b []byte) (scannerEngineResult, error) {
	return f.scanFn(ctx, b)
}
func scannerFixtureHealth() scannerEngineHealth {
	return scannerEngineHealth{Ready: true, Engine: "fixture", EngineVersion: "1", SignatureVersion: "2", SignaturesUpdatedAt: time.Now().UTC().Add(-time.Hour)}
}
func scannerFixtureAdapter(t *testing.T, f scannerFixture, timeout time.Duration) *scannerAdapter {
	t.Helper()
	a, err := newScannerAdapter(f, "fixture", 16, timeout, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
func TestE111ScannerDisabledAndLimits(t *testing.T) {
	var a *scannerAdapter
	if a.snapshot().Configured || a.snapshot().Ready || a.scan(context.Background(), []byte("test")).Verdict != scannerUnknown {
		t.Fatal("unconfigured scanner claimed availability")
	}
	f := scannerFixture{}
	for _, n := range []int{0, -1, scannerMaxBytes + 1} {
		if _, err := newScannerAdapter(f, "fixture", n, time.Second, time.Hour); err == nil {
			t.Fatal("invalid size admitted")
		}
	}
	if _, err := newScannerAdapter(f, "fixture", 16, 31*time.Second, time.Hour); err == nil {
		t.Fatal("invalid timeout admitted")
	}
	a = scannerFixtureAdapter(t, f, time.Second)
	for _, b := range [][]byte{nil, make([]byte, 17)} {
		if r := a.scan(context.Background(), b); r.Reason != "INPUT_LIMIT" || r.Verdict != scannerUnknown {
			t.Fatalf("unexpected limit: %+v", r)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := a.scan(ctx, []byte("a")); r.Reason != "CANCELED" {
		t.Fatalf("cancellation: %+v", r)
	}
}
func TestE111ScannerVerdicts(t *testing.T) {
	h := scannerFixtureHealth()
	changed := h
	changed.SignatureVersion = "3"
	for _, c := range []struct {
		name string
		raw  scannerEngineResult
		err  error
		want scannerVerdict
	}{
		{"complete", scannerEngineResult{scannerClean, true, 4, h}, nil, scannerClean},
		{"infected", scannerEngineResult{scannerInfected, true, 4, h}, nil, scannerInfected},
		{"positive partial", scannerEngineResult{scannerInfected, false, 2, h}, nil, scannerInfected},
		{"partial", scannerEngineResult{scannerClean, false, 2, h}, nil, scannerUnknown},
		{"excluded", scannerEngineResult{scannerClean, false, 4, h}, nil, scannerUnknown},
		{"false complete", scannerEngineResult{scannerClean, true, 2, h}, nil, scannerError},
		{"overflow", scannerEngineResult{scannerClean, true, 5, h}, nil, scannerError},
		{"unknown", scannerEngineResult{scannerUnknown, false, 0, h}, nil, scannerUnknown},
		{"error", scannerEngineResult{scannerError, false, 0, h}, nil, scannerError},
		{"invalid", scannerEngineResult{"OK", true, 4, h}, nil, scannerError},
		{"changed", scannerEngineResult{scannerClean, true, 4, changed}, nil, scannerUnknown},
		{"refused", scannerEngineResult{scannerClean, true, 4, h}, errScannerRefused, scannerUnknown},
		{"error with clean", scannerEngineResult{scannerClean, true, 4, h}, errors.New("private detail"), scannerError},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := scannerFixture{healthFn: func(context.Context) (scannerEngineHealth, error) { return h, nil }, scanFn: func(_ context.Context, b []byte) (scannerEngineResult, error) { b[0] = 'z'; return c.raw, c.err }}
			a := scannerFixtureAdapter(t, f, time.Second)
			b := []byte("test")
			r := a.scan(context.Background(), b)
			if r.Verdict != c.want || string(b) != "test" {
				t.Fatalf("result %+v input %q", r, b)
			}
			if r.Reason == "private detail" {
				t.Fatal("raw error leaked")
			}
		})
	}
}
func TestE111ScannerHealth(t *testing.T) {
	base := scannerFixtureHealth()
	for _, kind := range []string{"ready", "unready", "stale", "future", "wrong-engine", "missing-version", "invalid-token"} {
		t.Run(kind, func(t *testing.T) {
			h := base
			switch kind {
			case "unready":
				h.Ready = false
			case "stale":
				h.SignaturesUpdatedAt = time.Now().Add(-48 * time.Hour)
			case "future":
				h.SignaturesUpdatedAt = time.Now().Add(time.Hour)
			case "wrong-engine":
				h.Engine = "other"
			case "missing-version":
				h.EngineVersion = ""
			case "invalid-token":
				h.SignatureVersion = "<secret>"
			}
			a := scannerFixtureAdapter(t, scannerFixture{healthFn: func(context.Context) (scannerEngineHealth, error) { return h, nil }, scanFn: func(context.Context, []byte) (scannerEngineResult, error) {
				return scannerEngineResult{}, errors.New("unexpected scan")
			}}, time.Second)
			s := a.health(context.Background())
			if s.Ready != (kind == "ready") {
				t.Fatalf("health %+v", s)
			}
			if kind != "ready" && a.scan(context.Background(), []byte("test")).Verdict != scannerUnknown {
				t.Fatal("unhealthy backend dispatched")
			}
			if s.Health != nil {
				s.Health.Engine = "changed"
			}
			if a.snapshot().Health != nil && a.snapshot().Health.Engine == "changed" {
				t.Fatal("cache mutated")
			}
		})
	}
}
func TestE111ScannerTimeoutRetainsSlot(t *testing.T) {
	h := scannerFixtureHealth()
	entered := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan scannerResult, 1)
	a := scannerFixtureAdapter(t, scannerFixture{healthFn: func(context.Context) (scannerEngineHealth, error) { return h, nil }, scanFn: func(context.Context, []byte) (scannerEngineResult, error) {
		close(entered)
		<-release
		return scannerEngineResult{scannerClean, true, 4, h}, nil
	}}, 100*time.Millisecond)
	defer close(release)
	go func() { finished <- a.scan(context.Background(), []byte("test")) }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("backend did not enter")
	}
	select {
	case r := <-finished:
		if r.Verdict != scannerUnknown || r.Reason != "TIMEOUT" {
			t.Fatalf("timeout %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("caller stuck")
	}
	if r := a.scan(context.Background(), []byte("test")); r.Reason != "BUSY" || r.Verdict != scannerUnknown {
		t.Fatalf("slot released too early: %+v", r)
	}
	if a.snapshot().Ready {
		t.Fatal("busy scanner ready")
	}
}
func TestE111ScannerPanicAndReadOnlyIdentity(t *testing.T) {
	a := scannerFixtureAdapter(t, scannerFixture{healthFn: func(context.Context) (scannerEngineHealth, error) { panic("private detail") }}, time.Second)
	if r := a.scan(context.Background(), []byte("test")); r.Verdict != scannerError || r.Reason != "ENGINE_PANIC" {
		t.Fatalf("panic %+v", r)
	}
	admin := &adminServer{srv: &server{}}
	w := httptest.NewRecorder()
	admin.handleScannerStatus(w, httptest.NewRequest(http.MethodGet, "/api/security/scanner-status", nil))
	if w.Code != http.StatusForbidden || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unauthenticated status %d", w.Code)
	}
}

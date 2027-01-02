package main

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestShutdownPlanFitsTheUnitStopTimeout(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	drain, deadline, capped := shutdownPlan(start, 3*time.Second)
	if drain != 3*time.Second || capped || !deadline.Equal(start.Add(shutdownStopBudget)) {
		t.Fatalf("default: %v %v %v", drain, deadline, capped)
	}
	drain, _, capped = shutdownPlan(start, time.Minute)
	if !capped || drain != shutdownStopBudget-shutdownMinStepTime {
		t.Fatalf("long drain not capped: %v %v", drain, capped)
	}
	if drain, _, _ = shutdownPlan(start, -time.Second); drain != 0 {
		t.Fatalf("negative drain: %v", drain)
	}
	// The whole stop, including the watchdog grace, ends before systemd's
	// SIGKILL; the constant matches the shipped unit.
	if shutdownStopBudget+shutdownWatchdogGrace >= shutdownUnitStopTimeout {
		t.Fatal("shutdown budget does not fit the unit stop timeout")
	}
	unit, err := os.ReadFile("waf-proxy.service")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^TimeoutStopSec=(\d+)$`).FindSubmatch(unit)
	if m == nil || string(m[1])+"s" != shutdownUnitStopTimeout.String() {
		t.Fatalf("unit TimeoutStopSec %q does not match %v", m, shutdownUnitStopTimeout)
	}
}

func TestRunBoundedReturnsOrTimesOut(t *testing.T) {
	want := errors.New("step error")
	if err := runBounded(context.Background(), func() error { return want }); err != want {
		t.Fatalf("result not returned: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	block := make(chan struct{})
	defer close(block)
	start := time.Now()
	err := runBounded(ctx, func() error { <-block; return nil })
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("blocked step not bounded: %v after %v", err, time.Since(start))
	}
	ran := false
	if err := runBounded(ctx, func() error { ran = true; return nil }); err == nil || ran {
		t.Fatalf("step started after the deadline: %v ran=%v", err, ran)
	}
}

func TestShutdownWatchdogForcesExit(t *testing.T) {
	var code atomic.Int32
	code.Store(-1)
	reported := make(chan struct{}, 1)
	deadline := time.Now().Add(-shutdownWatchdogGrace + 30*time.Millisecond)
	armShutdownWatchdog(deadline, func(c int) { code.Store(int32(c)) }, func() { reported <- struct{}{} })
	select {
	case <-reported:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not fire")
	}
	if code.Load() != 1 {
		t.Fatalf("exit code %d", code.Load())
	}
	// Disarmed in time: no exit.
	var fired atomic.Bool
	disarm := armShutdownWatchdog(time.Now().Add(-shutdownWatchdogGrace+100*time.Millisecond), func(int) { fired.Store(true) }, nil)
	if !disarm() {
		t.Fatal("disarm failed")
	}
	time.Sleep(200 * time.Millisecond)
	if fired.Load() {
		t.Fatal("disarmed watchdog exited")
	}
}

// Every blocking stop in main's shutdown runs under the deadline.
func TestShutdownStepsAreBounded(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	i := strings.Index(text, `log.Info("shutting down")`)
	j := strings.Index(text[i:], `log.Info("stopped;`)
	if i < 0 || j < 0 {
		t.Fatal("shutdown sequence not found")
	}
	seq := text[i : i+j]
	for _, line := range strings.Split(seq, "\n") {
		l := strings.TrimSpace(line)
		if (strings.Contains(l, "stopAndDrain()") || strings.Contains(l, "rt.close()") || strings.Contains(l, "dashboard.close")) &&
			!strings.Contains(l, "runBounded(shutCtx") && !strings.HasPrefix(l, "{\"") {
			t.Errorf("unbounded shutdown step: %s", l)
		}
	}
	for _, want := range []string{"shutdownPlan(time.Now(), drainDelay())", "armShutdownWatchdog(shutDeadline, os.Exit", "context.WithDeadline(context.Background(), shutDeadline)"} {
		if !strings.Contains(seq, want) {
			t.Errorf("shutdown sequence lacks %q", want)
		}
	}
	if strings.Contains(seq, "context.WithTimeout(context.Background(), 20*time.Second)") {
		t.Error("shutdown still uses a timeout that starts after the drain delay")
	}
}

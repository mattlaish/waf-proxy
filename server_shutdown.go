package main

import (
	"context"
	"fmt"
	"time"
)

// awaitFinalSnapshot waits for a final persistence flush result until ctx expires.
// On timeout, the underlying writer goroutine may remain blocked on OS I/O until
// process exit, so callers must treat the error as an incomplete shutdown.
func awaitFinalSnapshot(ctx context.Context, ch <-chan error) error {
	if ch == nil {
		return nil
	}
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return fmt.Errorf("timed out waiting for final snapshot: %w", ctx.Err())
	}
}

// Hard bounds on shutdown (2027-01-02). The unit gives the process
// TimeoutStopSec=30 before SIGKILL. Shutdown works to one deadline inside
// that: the drain delay is capped, every step that can block on disk or a
// worker runs under the deadline, and a watchdog exits the process if the
// sequence still overruns. A step that times out is recorded as incomplete
// (exit status 1, retained state requires review), exactly like the existing
// bounded waits; its goroutine is abandoned to process exit.
const (
	shutdownUnitStopTimeout = 30 * time.Second // waf-proxy.service TimeoutStopSec
	shutdownStopBudget      = 26 * time.Second // whole sequence, from the signal
	shutdownMinStepTime     = 15 * time.Second // reserved for steps after the drain delay
	shutdownWatchdogGrace   = 2 * time.Second  // after the budget, before the forced exit
)

// shutdownPlan returns the drain delay to use and the deadline for all later
// steps. The requested drain delay is shortened when it would leave the
// steps less than shutdownMinStepTime.
func shutdownPlan(start time.Time, drain time.Duration) (time.Duration, time.Time, bool) {
	deadline := start.Add(shutdownStopBudget)
	maxDrain := shutdownStopBudget - shutdownMinStepTime
	capped := false
	if drain > maxDrain {
		drain, capped = maxDrain, true
	}
	if drain < 0 {
		drain = 0
	}
	return drain, deadline, capped
}

// runBounded runs fn and waits for it until ctx ends. On timeout fn keeps
// running in its goroutine until the process exits.
func runBounded(ctx context.Context, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("shutdown deadline already passed: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("timed out: %w", ctx.Err())
	}
}

// armShutdownWatchdog forces exit(1) if shutdown has not finished by
// deadline+grace, so no blocked step can keep the process alive until SIGKILL.
// The returned function disarms it.
func armShutdownWatchdog(deadline time.Time, exit func(int), report func()) func() bool {
	t := time.AfterFunc(time.Until(deadline.Add(shutdownWatchdogGrace)), func() {
		if report != nil {
			report()
		}
		exit(1)
	})
	return t.Stop
}

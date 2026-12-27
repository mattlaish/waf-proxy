package main

import (
	"os"
	"time"
)

// Bounded automatic retry of one reviewed HA peer dispatch (owner decision
// 2026-12-22). Each attempt is the normal dispatch: query the peer's state
// for the exact transaction first, then send only the same immutable payload.
// Retrying stops as soon as the sender ledger is terminal (confirmed or
// predecessor) or no longer pending, the node is draining, or the HA
// configuration changed. After the last attempt the transaction stays
// pending for the existing manual resume route, as before.
var haPeerDefaultRetryDelays = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second, 30 * time.Second}

func (a *adminServer) dispatchHAPeerWithRetry(id string) {
	delays := a.haPeerRetry
	if delays == nil {
		delays = haPeerDefaultRetryDelays
	}
	start := a.haPeerRetryConfig()
	a.dispatchHAPeer(id)
	for _, d := range delays {
		if !a.haPeerSenderPending(id) {
			return
		}
		if !a.sleepHAPeerRetry(d) {
			return
		}
		if a.srv == nil || a.srv.draining.Load() || a.haPeerRetryConfig() != start || !a.haPeerSenderPending(id) {
			return
		}
		a.dispatchHAPeer(id)
	}
}

func (a *adminServer) haPeerRetryConfig() HAConfig {
	if a == nil || a.srv == nil {
		return HAConfig{}
	}
	if rt := a.srv.rt.Load(); rt != nil {
		return rt.cfg.HA
	}
	return HAConfig{}
}

// Pending means a sender reservation exists for id without a terminal record.
// Any doubt (journal busy or unreadable) is reported as pending, so a retry
// is attempted rather than silently abandoned; the dispatch itself revalidates.
func (a *adminServer) haPeerSenderPending(id string) bool {
	if a == nil || a.srv == nil {
		return false
	}
	s := a.srv
	if _, err := os.Stat(s.configPath); err != nil {
		return false // configuration gone: nothing left to publish
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	j, err := lockReviewJournal(s.configPath)
	if err != nil {
		return true
	}
	defer j.close()
	records, err := j.readHAPeerRecords()
	if err != nil {
		return true
	}
	rec, ok := records[id]
	return ok && rec.Terminal == nil && rec.Reservation.Direction == "sender"
}

// sleepHAPeerRetry waits for d while checking draining periodically so a
// shutdown stops pending retries promptly instead of sleeping the full delay.
func (a *adminServer) sleepHAPeerRetry(d time.Duration) bool {
	if d <= 0 {
		return a != nil && a.srv != nil && !a.srv.draining.Load()
	}
	const step = 100 * time.Millisecond
	deadline := time.Now().Add(d)
	for {
		if a == nil || a.srv == nil || a.srv.draining.Load() {
			return false
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return true
		}
		if rem > step {
			rem = step
		}
		t := time.NewTimer(rem)
		<-t.C
	}
}

package main

import (
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// C4: every way an event can fail to be kept must be identifiable: counted,
// marked on the event, and never reported as durably admitted.

func TestC4AuditEntryWithoutIdentityIsNotDurable(t *testing.T) {
	a := newAuditLog()
	if err := a.configurePersistenceWithExpansion(filepath.Join(t.TempDir(), "admin-audit.jsonl"), nil, ""); err != nil {
		t.Fatal(err)
	}
	ok := a.addEntry("alice", "probe.ok", "")
	if !ok.Durable || !validDeliveryEventID(ok.EventID) {
		t.Fatalf("baseline audit entry not durable: %+v", ok)
	}
	// An unusable event identity (e.g. entropy failure) must not be persisted
	// or reported as durable; the failure is counted.
	bad := a.addReservedEntry("alice", "probe.bad", "", "not-an-event-id", nil)
	if bad.Durable {
		t.Fatal("audit entry with invalid identity reported durable")
	}
	stats := a.persistenceStats()
	if fmtCount(stats["failed_this_process"]) != 1 {
		t.Fatalf("persistence failure not counted: %v", stats["failed_this_process"])
	}
	found := false
	for _, e := range a.list(100) {
		if e.Action == "probe.bad" {
			found = !e.Durable
		}
	}
	if !found {
		t.Fatal("non-durable audit entry not visible as such in the audit view")
	}
}

func c4Notifier(queue int) *notifier {
	n := newNotifierBase(slog.New(slog.NewTextHandler(io.Discard, nil)))
	n.webhookQ = make(chan webhookJob, queue)
	n.cfg.WebhookURL = "https://receiver.invalid/hook"
	return n
}

func TestC4VolatileQueueFullIsRefusedAndCounted(t *testing.T) {
	n := c4Notifier(1) // no workers: the queue fills
	n.push(notifySync, "info", "first", "", "", "", nil)
	n.push(notifySync, "info", "second", "", "", "", nil)
	items := n.list(10)
	got := map[string]eventAdmission{}
	for _, it := range items {
		got[it.Title] = it.WebhookAdmission
		if !validDeliveryEventID(it.EventID) {
			t.Fatalf("event without a stable ID: %+v", it)
		}
	}
	if got["first"] != admissionVolatile {
		t.Fatalf("first event admission %q, want %q", got["first"], admissionVolatile)
	}
	if got["second"] != admissionRefused {
		t.Fatalf("overflow event admission %q, want %q (never silently queued)", got["second"], admissionRefused)
	}
	if atomic.LoadUint64(&n.webhookDropped) != 1 {
		t.Fatalf("drop not counted: %d", atomic.LoadUint64(&n.webhookDropped))
	}
	if d, _ := n.webhookDeliveryStats()["dropped"].(uint64); d != 1 {
		t.Fatalf("delivery stats do not report the drop: %+v", n.webhookDeliveryStats())
	}
}

func TestC4QueuedEventDiscardedAfterSettingsChangeIsCounted(t *testing.T) {
	n := c4Notifier(4)
	n.push(notifySync, "info", "queued-under-old-settings", "", "", "", nil)
	// Settings change before any worker picks the job up.
	n.mu.Lock()
	n.cfg.WebhookURL = "https://other-receiver.invalid/hook"
	n.mu.Unlock()
	close(n.webhookQ)
	n.webhookWorker() // drains the closed queue
	if atomic.LoadUint64(&n.webhookDropped) != 1 {
		t.Fatalf("discarded event not counted: %d", atomic.LoadUint64(&n.webhookDropped))
	}
}

func TestC4DurableIngressUnavailableIsRefusedNotDurable(t *testing.T) {
	n := c4Notifier(4)
	n.cfg.DurableIngress = true // opted in, but no durable outbox exists
	n.push(notifySync, "info", "needs-durable", "", "", "", nil)
	it := n.list(1)[0]
	if it.WebhookAdmission != admissionRefused {
		t.Fatalf("admission %q without an outbox, want %q", it.WebhookAdmission, admissionRefused)
	}
	if len(n.webhookQ) != 0 {
		t.Fatal("durable-only event fell back to the volatile queue")
	}
}

func fmtCount(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case uint64:
		return int(n)
	case int64:
		return int(n)
	}
	return -1
}

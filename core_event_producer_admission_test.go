//go:build linux

package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Deferred source fixture: no worker or transport is started. The existing
// store paths are used for admission and terminal persistence.
func TestCoreEventProducerAdmissionAndLocalOutcome(t *testing.T) {
	n := newNotifierBase(e061Log())
	n.durableMode = true
	n.outbox = e061Open(t, filepath.Join(t.TempDir(), "outbox"))
	defer n.outbox.close()
	c := e061Config("http://127.0.0.1:1/")
	c.DurableIngress = true
	n.configure(c)
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	h.syncIngress.Store(true)
	n.securityHistory = h
	now := time.Now().UTC()
	ctx := &notificationContext{IncidentID: strings.Repeat("a", 32), Site: "shop", Kind: "block", StartedAt: now, EndedAt: now}
	n.pushContext(notifyAttack, "alert", "fixture", "synthetic", "", "", nil, ctx)
	row := n.listWithLocalOutcomes(1)[0]
	if row.WebhookAdmission != admissionCommitted || row.HistoryAdmission != admissionCommitted || row.WebhookLocalOutcome != "durable_pending" {
		t.Fatalf("wrong admission: %+v", row)
	}
	if err := n.outbox.complete(row.EventID, now, false, nil); err != nil {
		t.Fatal(err)
	}
	if got := n.listWithLocalOutcomes(1)[0]; got.WebhookLocalOutcome != "transport_accepted" || got.WebhookAdmission != admissionCommitted {
		t.Fatalf("wrong outcome: %+v", got)
	}
	// An older enqueue callback must not regress a newer durable admission.
	n.updateWebhookAdmission(row, admissionVolatile, true)
	if n.list(1)[0].WebhookAdmission != admissionCommitted {
		t.Fatal("admission regressed")
	}
	n.outbox.mu.Lock()
	n.push(notifyInfo, "info", "busy", "synthetic", "", "", nil)
	busy := n.listWithLocalOutcomes(1)[0]
	n.outbox.mu.Unlock()
	if busy.WebhookAdmission != admissionRefused || busy.WebhookLocalOutcome != "unobserved" || busy.HistoryAdmission != admissionNotApplicable {
		t.Fatalf("busy incorrectly admitted: %+v", busy)
	}
	// Existing async queue is still volatile until its real append completes.
	c.DurableIngress = false
	n.configure(c)
	n.push(notifyInfo, "info", "queued", "synthetic", "", "", nil)
	queued := n.listWithLocalOutcomes(1)[0]
	if queued.WebhookAdmission != admissionVolatile || queued.WebhookLocalOutcome != "no_retained_evidence" {
		t.Fatalf("queue treated as durable: %+v", queued)
	}
	job := <-n.webhookQ
	n.admitOutbox(job)
	if got := n.listWithLocalOutcomes(1)[0]; got.WebhookAdmission != admissionCommitted || got.WebhookLocalOutcome != "durable_pending" {
		t.Fatalf("worker result not bound: %+v", got)
	}
	if err := n.outbox.complete(queued.EventID, now, false, errors.New("fixture refusal")); err != nil {
		t.Fatal(err)
	}
	if n.listWithLocalOutcomes(1)[0].WebhookLocalOutcome != "terminal_refused" {
		t.Fatal("refusal missing")
	}
	n.dismiss(queued.ID, false)
	n.updateWebhookAdmission(queued, admissionCommitted, false)
	for _, v := range n.list(0) {
		if v.ID == queued.ID {
			t.Fatal("resurrected dismissed row")
		}
	}
	// History contention refuses the actual notification projection independently.
	h.ingress.Lock()
	n.pushContext(notifyAttack, "alert", "history busy", "synthetic", "", "", nil, ctx)
	h.ingress.Unlock()
	if n.list(1)[0].HistoryAdmission != admissionRefused {
		t.Fatal("history contention not surfaced")
	}
	// A full volatile queue must report refusal, not durable admission.
	for len(n.webhookQ) < cap(n.webhookQ) {
		n.webhookQ <- webhookJob{}
	}
	n.push(notifyInfo, "info", "full", "synthetic", "", "", nil)
	if n.list(1)[0].WebhookAdmission != admissionRefused {
		t.Fatal("queue capacity treated as admitted")
	}
	n.outbox.mu.Lock()
	n.outbox.broken = true
	n.outbox.mu.Unlock()
	if n.listWithLocalOutcomes(1)[0].WebhookLocalOutcome != "unavailable" {
		t.Fatal("broken snapshot trusted")
	}
}

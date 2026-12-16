//go:build linux

package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Deferred real queue/worker journey: explicit drain establishes completion,
// then reopen checks the retained event. No external receiver is required.
func TestCoreHistoryWorkerCompletion(t *testing.T) {
	for _, refused := range []bool{false, true} {
		name := "committed"
		if refused {
			name = "refused"
		}
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			n := newNotifierBase(e061Log())
			n.securityHistory = h
			now := time.Now().UTC()
			ctx := &notificationContext{IncidentID: strings.Repeat("a", 32), Site: "shop", Kind: "block", StartedAt: now, EndedAt: now}
			h.mu.Lock()
			if refused {
				h.state = "capacity_refused"
			}
			n.pushContext(notifyAttack, "alert", "fixture", "synthetic", "", "", nil, ctx)
			row := n.list(1)[0]
			h.mu.Unlock()
			if row.HistoryAdmission != admissionVolatile {
				t.Fatalf("initial admission: %s", row.HistoryAdmission)
			}
			r6Stop(t, h)
			want := admissionCommitted
			if refused {
				want = admissionRefused
			}
			if got := n.list(1)[0].HistoryAdmission; got != want {
				t.Fatalf("completion: %s want %s", got, want)
			}
			n.updateHistoryAdmission(row, admissionVolatile, true)
			if got := n.list(1)[0].HistoryAdmission; got != want {
				t.Fatalf("late enqueue regressed: %s", got)
			}
			reopened := r6Open(t, dir)
			reopened.mu.Lock()
			found := false
			for _, r := range reopened.rows {
				if r.event.EventID == row.EventID {
					found = true
				}
			}
			reopened.mu.Unlock()
			if found == refused {
				t.Fatalf("retained event=%v refused=%v", found, refused)
			}
			n.dismiss(row.ID, false)
			n.updateHistoryAdmission(row, admissionCommitted, false)
			if len(n.list(0)) != 0 {
				t.Fatal("completion resurrected dismissed row")
			}
		})
	}
}

// State-ordering fixture, not an actual filesystem fault injection.
func TestCoreHistoryWorkerCompletionOrdering(t *testing.T) {
	n := newNotifierBase(e061Log())
	row := notification{ID: 1, EventID: strings.Repeat("a", 32), HistoryAdmission: admissionPending}
	n.items = []notification{row}
	wrong := row
	wrong.EventID = strings.Repeat("b", 32)
	n.updateHistoryAdmission(wrong, admissionCommitted, false)
	if n.list(1)[0].HistoryAdmission != admissionPending {
		t.Fatal("wrong event modified row")
	}
	n.updateHistoryAdmission(row, admissionUncertain, false)
	n.updateHistoryAdmission(row, admissionVolatile, true)
	n.updateHistoryAdmission(row, admissionCommitted, false)
	if n.list(1)[0].HistoryAdmission != admissionUncertain {
		t.Fatal("uncertainty overwritten")
	}
}

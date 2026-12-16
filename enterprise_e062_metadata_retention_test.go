package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Use the real history rollover and custody to reach the final active slot.
func r31LastFixture(t *testing.T, full bool) string {
	t.Helper()
	root := r30RehearsalFixture(t, "archived")
	dir := filepath.Join(root, "security-event-history")
	h := r6Open(t, dir)
	now := time.Now().UTC().Add(-time.Minute)
	for i := 0; i < 2; i++ {
		r9Rotate(t, h)
		b := r9Batch(now.Add(-40*24*time.Hour), fmt.Sprintf("%032x", 50001+i))
		b.Events[0].CorazaObserved = true
		h.append(b)
	}
	r6Stop(t, h)
	if full {
		// Bounded real 50,000-row journal, not an in-memory fake capacity.
		// The active journal is unsealed; preserve the previous three exact seals.
		f, e := os.OpenFile(filepath.Join(dir, historySegmentName(3)), os.O_WRONLY|os.O_TRUNC, 0600)
		if e != nil {
			t.Fatal(e)
		}
		w := bufio.NewWriter(f)
		for i := 0; i < securityHistoryRows; i++ {
			age := 40 * 24 * time.Hour
			if i == securityHistoryRows-1 {
				age = time.Hour
			}
			b := r9Batch(now.Add(-age), fmt.Sprintf("%032x", i+1))
			b.Events[0].CorazaObserved = true
			line, e := json.Marshal(b)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = w.Write(append(line, '\n')); e != nil {
				t.Fatal(e)
			}
		}
		if e = w.Flush(); e != nil {
			t.Fatal(e)
		}
		if e = f.Sync(); e != nil {
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	return root
}

func r31CopyFixture(t *testing.T, root, key string) {
	t.Helper()
	target := os.Getenv(key)
	if target == "" {
		return
	}
	for rel := range r21Bytes(t, root) {
		path := filepath.Join(target, rel)
		if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, r9Read(t, filepath.Join(root, rel)), 0600); e != nil {
			t.Fatal(e)
		}
	}
}

func TestE062R31MetadataPlanner(t *testing.T) {
	for _, mode := range []string{"eligible", "mixed", "archived", "hold", "released", "fresh", "duplicate", "blocked", "orphan", "pending", "default", "last-full"} {
		t.Run(mode, func(t *testing.T) {
			var root string
			if mode == "last-full" {
				root = r31LastFixture(t, true)
			} else {
				root = r30RehearsalFixture(t, mode)
			}
			before := r21Bytes(t, root)
			p, e := planMetadataRetention(root)
			want := mode == "eligible" || mode == "mixed" || mode == "archived" || mode == "released" || mode == "last-full"
			if e != nil || p.Eligible != want || p.Schema != "waf.retention.reclaim.v1" || p.ActiveSegment == nil || p.Activation != "not_approved" || !reflect.DeepEqual(before, r21Bytes(t, root)) {
				t.Fatalf("plan %v %v", p, e)
			}
			if mode == "archived" && (*p.ActiveSegment != 1 || p.RemovedRows != 1) {
				t.Fatal(p)
			}
			if mode == "last-full" {
				if *p.ActiveSegment != 3 || p.Rows != 50000 || p.RemovedRows != 49999 || p.NonExpired != 1 {
					t.Fatalf("rows=%d removed=%d", p.Rows, p.RemovedRows)
				}
				r31CopyFixture(t, root, "WAF_R31_FULL_FIXTURE_DIR")
			}
			if mode == "mixed" {
				r31CopyFixture(t, root, "WAF_R31_FIXTURE_DIR")
			}
		})
	}
}
func TestE062R31ProtectedReceipt(t *testing.T) {
	root, _, _ := r22Fixture(t)
	p, e := planMetadataRetention(root)
	if e != nil || p.Eligible || !strings.Contains(strings.Join(p.Reasons, ","), "preservation_evidence_present") {
		t.Fatal(p, e)
	}
}
func TestE062R31Guard(t *testing.T) {
	for _, name := range []string{retentionHoldName, retentionPendingName} {
		t.Run(name, func(t *testing.T) {
			root := r30RehearsalFixture(t, "mixed")
			dir := filepath.Join(root, "security-event-history")
			path := filepath.Join(dir, name)
			if e := os.WriteFile(path, []byte("invalid marker"), 0600); e != nil {
				t.Fatal(e)
			}
			before := r21Bytes(t, root)
			if _, e := guardedRuntimeOutboxPath("/unused/config.json", filepath.Join(root, "notification-outbox")); e == nil {
				t.Fatal("runtime opened")
			}
			r9Refuse(t, dir)
			if _, e := planMetadataRetention(root); e == nil {
				t.Fatal("planner accepted pending evidence")
			}
			if !reflect.DeepEqual(before, r21Bytes(t, root)) {
				t.Fatal("guard mutated evidence")
			}
		})
	}
}

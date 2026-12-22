package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestE062R7VisibilityClockRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{now.Add(-outboxTTL), now.Add(-outboxTTL + time.Nanosecond), now, now.Add(time.Hour)} {
		h.recordAccess(accessRec{Site: "shop", Status: 200, At: at})
	}
	r6Wait(t, h, 4)
	before, _ := os.ReadFile(h.path)
	r := r6Query(t, h, "limit=10", now)
	if r.Matched != 2 || r.SecurityHistory.ExpiredRows != 1 || r.SecurityHistory.FutureRows != 1 || r.SecurityHistory.OutsideWindow != 2 || r.SecurityHistory.VisibilityHighWater != now.Format(time.RFC3339Nano) {
		t.Fatalf("bad diagnostics %+v", r.SecurityHistory)
	}
	q, _ := parseAuditSearch("history=security")
	for _, restart := range []bool{false, true} {
		if restart {
			r6Stop(t, h)
			h = r6Open(t, dir)
		}
		if _, err := h.search(context.Background(), q, now.Add(-time.Nanosecond)); err == nil {
			t.Fatal("rollback reopened expired history")
		}
		if r6Query(t, h, "limit=10", now).Matched != 2 {
			t.Fatal("equal time refused or visibility changed")
		}
	}
	r = r6Query(t, h, "limit=10", now.Add(time.Hour))
	if r.Matched != 2 || r.SecurityHistory.ExpiredRows != 2 || r.SecurityHistory.FutureRows != 0 {
		t.Fatal("wrong advanced window", r.SecurityHistory)
	}
	after, _ := os.ReadFile(h.path)
	if !bytes.Equal(before, after) {
		t.Fatal("event journal mutated by search")
	}
	r6Stop(t, h)
	h = r6Open(t, dir)
	if _, err := h.search(context.Background(), q, now); err == nil {
		t.Fatal("advanced checkpoint lost")
	}
}

func TestE062R7LegacyClockMigration(t *testing.T) {
	for _, partial := range []bool{false, true} {
		name := "r6"
		if partial {
			name = "interrupted sentinel"
		}
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "history.lock"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			raw := []byte(`{"version":1,"events":[{"kind":"access","occurred_at":"` + now.Format(time.RFC3339Nano) + `","site":"shop","http_status":200}]}` + "\n")
			if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			if partial {
				if err := os.WriteFile(filepath.Join(dir, historyClockFile), historyClockBytes(time.Time{}), 0600); err != nil {
					t.Fatal(err)
				}
			}
			h := r6Open(t, dir)
			if r6Query(t, h, "limit=1", now).Matched != 1 {
				t.Fatal("legacy rows missing")
			}
			after, _ := os.ReadFile(h.path)
			if !bytes.Equal(after, raw) {
				t.Fatal("legacy evidence changed")
			}
		})
	}
}

func TestE062R7ClockCustody(t *testing.T) {
	for _, name := range []string{"missing", "corrupt", "symlink", "hardlink", "mode", "replace", "marker", "lock_missing", "legacy_nonzero"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			h.recordAccess(accessRec{Site: "shop", Status: 200, At: now})
			r6Wait(t, h, 1)
			r6Query(t, h, "limit=1", now)
			original, _ := os.ReadFile(h.path)
			p := filepath.Join(dir, historyClockFile)
			lock := filepath.Join(dir, "history.lock")
			if name == "lock_missing" || name == "legacy_nonzero" {
				r6Stop(t, h)
			}
			var err error
			switch name {
			case "missing":
				err = os.Remove(p)
			case "corrupt":
				err = os.WriteFile(p, []byte("invalid\n"), 0600)
			case "symlink":
				if err = os.Rename(p, p+".saved"); err == nil {
					err = os.Symlink(p+".saved", p)
				}
			case "hardlink":
				err = os.Link(p, p+".alias")
			case "mode":
				err = os.Chmod(p, 0644)
			case "replace":
				if err = os.Rename(p, p+".saved"); err == nil {
					err = os.WriteFile(p, historyClockBytes(now), 0600)
				}
			case "marker":
				err = os.WriteFile(lock, []byte("invalid"), 0600)
			case "lock_missing":
				err = os.Remove(lock)
			case "legacy_nonzero":
				err = os.WriteFile(lock, nil, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if name != "lock_missing" && name != "legacy_nonzero" {
				q, _ := parseAuditSearch("history=security")
				if _, err = h.search(context.Background(), q, now.Add(time.Second)); err == nil {
					t.Fatal("changed custody accepted")
				}
				if name == "missing" {
					// Broken clock custody fences further appends rather
					// than silently recreating the clock.
					h.recordAccess(accessRec{Site: "shop", Status: 200, At: now})
					r6WaitRefused(t, h, 1)
				}
				r6StopFaulted(t, h)
			}
			if name != "replace" {
				if reopened, e := openSecurityHistory(dir); e == nil {
					r6Stop(t, reopened)
					t.Fatal("unsafe restart accepted")
				}
			}
			after, _ := os.ReadFile(h.path)
			if !bytes.Equal(after, original) {
				t.Fatal("journal changed on refusal")
			}
		})
	}
}

func TestE062R7ScopedClockAndCapacity(t *testing.T) {
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	binding := strings.Repeat("a", 64)
	epoch := &auditScopeEpoch{marker: 1, id: strings.Repeat("b", 32)}
	h.recordAccess(accessRec{Site: "shop", Status: 200, At: now, AuditSiteBinding: binding, AuditSiteEpoch: epoch})
	r6Wait(t, h, 1)
	scoped, _ := parseAuditSearch("history=security&site=shop")
	scoped.scopeBinding = binding
	scoped.scopeEpoch = epoch
	scoped.masked = true
	r, err := h.search(context.Background(), scoped, now)
	if err != nil || r.Matched != 1 || r.SecurityHistory != nil {
		t.Fatal("scoped metadata leak or refusal", err)
	}
	global, _ := parseAuditSearch("history=security")
	if _, err = h.search(context.Background(), global, now.Add(-time.Second)); err == nil {
		t.Fatal("scoped checkpoint not shared")
	}
	h.mu.Lock()
	h.state = "capacity_refused"
	h.mu.Unlock()
	if r = r6Query(t, h, "limit=1", now.Add(time.Second)); r.Matched != 1 || r.SecurityHistory.State != "capacity_refused" {
		t.Fatal("capacity prevented retention query")
	}
	if _, err = h.search(context.Background(), scoped, now); err == nil {
		t.Fatal("scope bypassed shared checkpoint")
	}
}

func TestE062R7CancelledQueryDoesNotAdvance(t *testing.T) {
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	r6Query(t, h, "limit=1", now)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	q, _ := parseAuditSearch("history=security")
	if _, err := h.search(ctx, q, now.Add(time.Hour)); err == nil {
		t.Fatal("cancelled query accepted")
	}
	r6Query(t, h, "limit=1", now)
}

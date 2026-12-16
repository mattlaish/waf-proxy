package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestE062R12CustodyLoss(t *testing.T) {
	for _, mode := range []string{"three-files", "all-four", "anchor-only", "coherent-old-head", "anchor-corrupt", "anchor-symlink"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			h.append(r9Batch(now, strings.Repeat("a", 32)))
			v := r11State(t, h, now)
			g := h.governance
			oldJ := r9Read(t, g.path("journal"))
			oldH := r9Read(t, g.path("head"))
			c := r11Input(v, "set_policy")
			c.Days = 30
			r11Change(t, h, c, now)
			r6Stop(t, h)
			move := func(n string) {
				t.Helper()
				if e := os.Rename(g.path(n), g.path(n)+".saved"); e != nil {
					t.Fatal(e)
				}
			}
			switch mode {
			case "three-files", "all-four":
				for _, n := range []string{"v1", "journal", "head"} {
					move(n)
				}
				if mode == "all-four" {
					move("custody")
				}
			case "anchor-only":
				move("custody")
			case "coherent-old-head":
				if e := os.WriteFile(g.path("journal"), oldJ, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(g.path("head"), oldH, 0600); e != nil {
					t.Fatal(e)
				}
			case "anchor-corrupt":
				if e := os.WriteFile(g.path("custody"), []byte("{}\n"), 0600); e != nil {
					t.Fatal(e)
				}
			case "anchor-symlink":
				move("custody")
				if e := os.Symlink(g.path("custody")+".saved", g.path("custody")); e != nil {
					t.Fatal(e)
				}
			}
			h = r6Open(t, dir)
			if _, e := h.retentionState(context.Background(), now); e == nil {
				t.Fatal("lost custody accepted")
			}
			if r6Query(t, h, "limit=10", now).Matched != 1 {
				t.Fatal("history blocked")
			}
			if mode == "three-files" || mode == "all-four" {
				if _, e := os.Lstat(g.path("v1")); !os.IsNotExist(e) {
					t.Fatal("genesis recreated")
				}
			}
		})
	}
}
func TestE062R12PendingRecovery(t *testing.T) {
	for _, phase := range []string{"journal", "head", "intent-only", "wrong-digest", "extra-tail", "partial-tail", "missing-head"} {
		t.Run(phase, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			h.append(r9Batch(now, strings.Repeat("a", 32)))
			v := r11State(t, h, now)
			g := h.governance
			c := r11Input(v, "create_hold")
			c.HoldID = strings.Repeat("b", 32)
			c.Target = "all"
			r := retentionRevision{Number: 1, At: now, Actor: e052User("d"), Change: c}
			r.Digest = retentionDigest(r)
			pending := r.Digest
			if phase == "wrong-digest" {
				pending = strings.Repeat("c", 64)
			}
			if e := g.writeCustody(retentionCustody{Head: v.Head, Pending: pending}); e != nil {
				t.Fatal(e)
			}
			if phase != "intent-only" {
				raw, _ := json.Marshal(r)
				raw = append(raw, '\n')
				if phase == "partial-tail" {
					raw = raw[:len(raw)-2]
				}
				if phase == "extra-tail" {
					raw = append(raw, raw...)
				}
				f, e := os.OpenFile(g.path("journal"), os.O_WRONLY|os.O_APPEND, 0600)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = f.Write(raw); e != nil {
					t.Fatal(e)
				}
				if e = f.Sync(); e != nil {
					t.Fatal(e)
				}
				if e = f.Close(); e != nil {
					t.Fatal(e)
				}
			}
			if phase == "head" {
				if e := g.publishHead(v.Head, r.Digest); e != nil {
					t.Fatal(e)
				}
			}
			if phase == "missing-head" {
				if e := os.Rename(g.path("head"), g.path("head")+".saved"); e != nil {
					t.Fatal(e)
				}
			}
			journal := r9Read(t, g.path("journal"))
			events := r9Read(t, h.path)
			r6Stop(t, h)
			h = r6Open(t, dir)
			got, e := h.retentionState(context.Background(), now)
			if phase == "journal" || phase == "head" {
				if e != nil || got.Head != r.Digest || !got.RecoveredOnOpen || got.CustodyState != "committed" || len(got.Holds) != 1 || !got.Holds[0].Active {
					t.Fatalf("recovery: %+v %v", got, e)
				}
				r6Stop(t, h)
				h = r6Open(t, dir)
				got = r11State(t, h, now)
				if got.RecoveredOnOpen || got.Head != r.Digest {
					t.Fatal("repeated recovery")
				}
			} else if e == nil {
				t.Fatal("unsafe recovery")
			}
			if !bytes.Equal(journal, r9Read(t, g.path("journal"))) || !bytes.Equal(events, r9Read(t, h.path)) {
				t.Fatal("evidence changed")
			}
		})
	}
}
func TestE062R12LegacyMigrationAndRollover(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	v := r11State(t, h, now)
	c := r11Input(v, "set_policy")
	c.Days = 30
	v = r11Change(t, h, c, now)
	g := h.governance
	r6Stop(t, h)
	// Synthetic R11 fixture: remove only R12 additions, retaining actual R11 journal/head.
	if e := os.Rename(g.path("custody"), g.path("custody")+".fixture"); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "history.lock"), []byte(historyClockMarker), 0600); e != nil {
		t.Fatal(e)
	}
	h = r6Open(t, dir)
	got := r11State(t, h, now)
	if got.Head != v.Head || got.PolicyDays != 30 || !h.governanceBound {
		t.Fatal("migration lost policy")
	}
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	r9Rotate(t, h)
	r6Stop(t, h)
	h = r6Open(t, dir)
	got = r11State(t, h, now)
	if got.Head != v.Head || !h.governanceBound || len(h.archives) != 1 {
		t.Fatal("rollover lost custody")
	}
}

func TestE062R12BindingResumeAndLiveCustody(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	v := r11State(t, h, now)
	g := h.governance
	r6Stop(t, h)
	// Construct the exact initialization boundary: durable anchor, old lock marker.
	if e := os.WriteFile(filepath.Join(dir, "history.lock"), []byte(historyClockMarker), 0600); e != nil {
		t.Fatal(e)
	}
	h = r6Open(t, dir)
	if !h.governanceBound || r11State(t, h, now).Head != v.Head {
		t.Fatal("binding not resumed")
	}
	if e := os.Rename(g.path("custody"), g.path("custody")+".saved"); e != nil {
		t.Fatal(e)
	}
	if _, e := h.retentionState(context.Background(), now); e == nil {
		t.Fatal("live custody loss accepted")
	}
	c := r11Input(v, "set_policy")
	c.Days = 30
	if _, e := h.changeRetention(context.Background(), c, e052User("d"), now, func() bool { return true }); e == nil {
		t.Fatal("mutation after loss")
	}
}

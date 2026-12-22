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

func r10Stage(t *testing.T, h *securityHistory, phase string) historyArchiveSeal {
	t.Helper()
	i := len(h.archives)
	dir := filepath.Dir(h.path)
	st, e := h.file.Stat()
	if e != nil {
		t.Fatal(e)
	}
	digest, e := historyDigest(h.file, st)
	if e != nil {
		t.Fatal(e)
	}
	seal := historyArchiveSeal{1, i, st.Size(), len(h.rows) - h.archivedRows, digest}
	raw, _ := json.Marshal(seal)
	write := func(name string, data []byte) {
		t.Helper()
		f, e := historyCreateFile(filepath.Join(dir, name), data)
		if e != nil {
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	if phase != "legacy" {
		write(historyTransitionName(i), append(raw, '\n'))
	}
	if phase == "seal" || phase == "next" || phase == "legacy" {
		write(historySealName(i), append(raw, '\n'))
	}
	if phase == "next" || phase == "legacy" {
		write(historySegmentName(i+1), nil)
	}
	if phase == "legacy" {
		if e = h.writeHistoryMarker(historyMarkerFor(i+1), h.governanceBound); e != nil {
			t.Fatal(e)
		}
		if e = h.lock.Sync(); e != nil {
			t.Fatal(e)
		}
	}
	return seal
}
func TestE062R10ResumePhases(t *testing.T) {
	for _, phase := range []string{"intent", "seal", "next"} {
		t.Run(phase, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			id := strings.Repeat("a", 32)
			h.append(r9Batch(now, id))
			r6Query(t, h, "limit=1", now)
			before := r9Read(t, h.path)
			r10Stage(t, h, phase)
			receipt := r9Read(t, filepath.Join(dir, historyTransitionName(0)))
			r6StopFaulted(t, h)
			h = r6Open(t, dir)
			r := r6Query(t, h, "limit=1", now)
			if r.Matched != 1 || !r.SecurityHistory.ArchiveRecoveredOnOpen || r.SecurityHistory.ArchiveTransitionReceipts != 1 || h.bytes != 0 {
				t.Fatalf("bad recovery %+v", r.SecurityHistory)
			}
			if !bytes.Equal(before, r9Read(t, filepath.Join(dir, "events.jsonl"))) || !bytes.Equal(receipt, r9Read(t, filepath.Join(dir, historyTransitionName(0)))) {
				t.Fatal("evidence modified")
			}
			h.append(r9Batch(now, strings.Repeat("b", 32)))
			r6Stop(t, h)
			h = r6Open(t, dir)
			r = r6Query(t, h, "limit=2", now)
			if r.Matched != 2 || r.SecurityHistory.ArchiveRecoveredOnOpen || r.SecurityHistory.ArchiveTransitionReceipts != 1 {
				t.Fatal("repeated recovery or lost data")
			}
			q, _ := parseAuditSearch("history=security")
			if _, e := h.search(context.Background(), q, now.Add(-time.Second)); e == nil {
				t.Fatal("clock regression")
			}
		})
	}
}
func TestE062R10LegacyThenRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	r10Stage(t, h, "legacy")
	r6StopFaulted(t, h)
	h = r6Open(t, dir)
	if h.archiveFirst != -1 || len(h.archives) != 1 {
		t.Fatal("legacy incompatible")
	}
	h.append(r9Batch(now, strings.Repeat("b", 32)))
	r10Stage(t, h, "next")
	r6StopFaulted(t, h)
	h = r6Open(t, dir)
	r := r6Query(t, h, "limit=3", now)
	if r.Matched != 2 || h.archiveFirst != 1 || r.SecurityHistory.ArchiveTransitionReceipts != 1 || !h.archiveRecovered {
		t.Fatal("mixed recovery")
	}
	h.append(r9Batch(now, strings.Repeat("c", 32)))
	r9Rotate(t, h)
	r6Stop(t, h)
	h = r6Open(t, dir)
	if h.archiveFirst != 1 || len(h.archives) != 3 || h.archiveRecovered {
		t.Fatal("mixed reopen")
	}
}
func TestE062R10RefuseUntrustedTransition(t *testing.T) {
	for _, name := range []string{"bad-intent", "old-changed", "bad-seal", "next-nonempty", "next-without-seal", "extra", "missing-clock", "receipt-link", "torn-marker", "committed-missing-receipt", "committed-missing-next", "prior-corrupt"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			h.append(r9Batch(now, strings.Repeat("a", 32)))
			if name == "prior-corrupt" {
				r9Rotate(t, h)
				h.append(r9Batch(now, strings.Repeat("b", 32)))
			}
			i := len(h.archives)
			old := h.path
			if strings.HasPrefix(name, "committed-") {
				r9Rotate(t, h)
				r6Stop(t, h)
			} else {
				r10Stage(t, h, "intent")
				r6StopFaulted(t, h)
			}
			intent := filepath.Join(dir, historyTransitionName(i))
			seal := filepath.Join(dir, historySealName(i))
			next := filepath.Join(dir, historySegmentName(i+1))
			var e error
			switch name {
			case "bad-intent":
				e = os.WriteFile(intent, []byte("{}\n"), 0600)
			case "old-changed":
				e = os.WriteFile(old, bytes.Replace(r9Read(t, old), []byte("192.0.2.1"), []byte("192.0.2.2"), 1), 0600)
			case "bad-seal":
				e = os.WriteFile(seal, []byte("{}\n"), 0600)
			case "next-nonempty":
				if e = os.WriteFile(seal, r9Read(t, intent), 0600); e == nil {
					e = os.WriteFile(next, []byte("nonempty"), 0600)
				}
			case "next-without-seal":
				e = os.WriteFile(next, nil, 0600)
			case "extra":
				e = os.WriteFile(filepath.Join(dir, historySegmentName(3)), nil, 0600)
			case "missing-clock":
				e = os.Rename(filepath.Join(dir, historyClockFile), filepath.Join(dir, "saved-clock"))
			case "receipt-link":
				e = os.Link(intent, filepath.Join(dir, "saved-receipt"))
			case "torn-marker":
				e = os.WriteFile(filepath.Join(dir, "history.lock"), []byte(historyClockMarker+"archive-v2:"), 0600)
			case "committed-missing-receipt":
				e = os.Rename(intent, filepath.Join(dir, "saved-receipt"))
			case "committed-missing-next":
				e = os.Rename(next, filepath.Join(dir, "saved-next"))
			case "prior-corrupt":
				e = os.WriteFile(filepath.Join(dir, historySealName(0)), []byte("{}\n"), 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			snapshot := func() map[string]string {
				m := map[string]string{}
				entries, e := os.ReadDir(dir)
				if e != nil {
					t.Fatal(e)
				}
				for _, v := range entries {
					m[v.Name()] = string(r9Read(t, filepath.Join(dir, v.Name())))
				}
				return m
			}
			before := snapshot()
			r9Refuse(t, dir)
			after := snapshot()
			if len(before) != len(after) {
				t.Fatal("refusal created files")
			}
			for k, v := range before {
				if after[k] != v {
					t.Fatal("refusal altered", k)
				}
			}
		})
	}
}
func TestE062R10LiveReceiptCustody(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	h.append(r9Batch(now, strings.Repeat("a", 32)))
	r9Rotate(t, h)
	if e := os.Chmod(filepath.Join(dir, historyTransitionName(0)), 0644); e != nil {
		t.Fatal(e)
	}
	q, _ := parseAuditSearch("history=security")
	if _, e := h.search(context.Background(), q, now); e == nil {
		t.Fatal("unsafe query")
	}
	h.append(r9Batch(now, strings.Repeat("b", 32)))
	if h.state != "uncertain" || h.bytes != 0 {
		t.Fatal("unsafe append")
	}
}

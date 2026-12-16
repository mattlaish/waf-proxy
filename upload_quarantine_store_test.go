//go:build linux

package main

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// These fixtures use an isolated private temporary directory through the
// internal store helper, not the production mount validation path.
func TestE113DurableQuarantineRestart(t *testing.T) {
	g := e113Gate(t, uploadFailurePolicy{quarantine: true, ttl: time.Hour}, e113Engine(true, scannerInfected), true)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, items, total, err := openQuarantineStore(dir, []string{"site"})
	if err != nil {
		t.Fatal(err)
	}
	q := g.failure
	q.store, q.items, q.bytes = s, items, total
	e113Request(t, g, []byte("synthetic retained entity"), "application/octet-stream", http.StatusForbidden, uploadBlocked)
	meta := g.quarantineList()
	if len(meta) != 1 || q.bytes != meta[0].Bytes || q.items[meta[0].ID].body != nil {
		t.Fatal("durable metadata/accounting mismatch")
	}
	q.mu.Lock()
	q.items[meta[0].ID].timer.Stop()
	q.store = nil
	q.items = make(map[string]*uploadQuarantineItem)
	q.bytes = 0
	q.mu.Unlock()
	if err = s.lock.Close(); err != nil {
		t.Fatal(err)
	}
	s, items, total, err = openQuarantineStore(dir, []string{"site"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.lock.Close()
	q.mu.Lock()
	q.store, q.items, q.bytes = s, items, total
	q.mu.Unlock()
	g.startQuarantineTimers()
	got := g.quarantineList()
	if len(got) != 1 || got[0] != meta[0] || total != meta[0].Bytes {
		t.Fatal("restart changed custody")
	}
	audit := q.audit.Load()
	q.audit.Store(nil)
	if g.deleteQuarantine("admin", got[0].ID) != http.StatusServiceUnavailable {
		t.Fatal("unaudited deletion")
	}
	q.audit.Store(audit)
	if g.deleteQuarantine("admin", got[0].ID) != http.StatusNoContent {
		t.Fatal("deletion unavailable")
	}
	if _, err = os.Lstat(filepath.Join(dir, quarantineRecordName(got[0].ID))); !os.IsNotExist(err) {
		t.Fatal("entity still visible")
	}
}

func TestE113DurableQuarantineRestartRefusesCorruption(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, _, _, err := openQuarantineStore(dir, []string{"site"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := newDeliveryEventID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	body := []byte("synthetic")
	item := &uploadQuarantineItem{meta: uploadQuarantineMeta{ID: id, Site: "site", Bytes: len(body), ExpiresAt: now.Add(time.Hour)}, created: now}
	published, err := s.put(item, body)
	if err != nil || !published {
		t.Fatal("retention failed")
	}
	if err = s.lock.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, quarantineRecordName(id)), os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteAt([]byte("!"), 0)
	ce := f.Close()
	if err != nil || ce != nil {
		t.Fatal("fixture failed")
	}
	if got, _, _, err := openQuarantineStore(dir, []string{"site"}); err == nil {
		_ = got.lock.Close()
		t.Fatal("corrupt custody admitted")
	}
}

func TestE113DurableQuarantineOverdueRestart(t *testing.T) {
	g := e113Gate(t, uploadFailurePolicy{quarantine: true, ttl: time.Hour}, e113Engine(true, scannerInfected), false)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, _, _, err := openQuarantineStore(dir, []string{"site"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := newDeliveryEventID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-2 * time.Hour)
	item := &uploadQuarantineItem{meta: uploadQuarantineMeta{ID: id, Site: "site", Bytes: 1, ExpiresAt: now.Add(time.Hour)}, created: now}
	if ok, err := s.put(item, []byte("x")); err != nil || !ok {
		t.Fatal("fixture publication failed")
	}
	if err = s.lock.Close(); err != nil {
		t.Fatal(err)
	}
	s, items, total, err := openQuarantineStore(dir, []string{"site"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.lock.Close()
	q := g.failure
	q.store, q.items, q.bytes = s, items, total
	g.startQuarantineTimers()
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		q.mu.Lock()
		empty := len(q.items) == 0 && q.bytes == 0
		q.mu.Unlock()
		if empty {
			if _, err := os.Lstat(filepath.Join(dir, quarantineRecordName(id))); !os.IsNotExist(err) {
				t.Fatal("expired object retained")
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("overdue custody did not expire without audit")
}

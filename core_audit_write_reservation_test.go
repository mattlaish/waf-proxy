package main

// Authored expectations only. The owner deferred execution of product tests.
import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Construct a private synthetic, valid JSON-lines fixture close to the existing
// segment boundary without running a long append/fsync loop.
func auditReservationFixture(t *testing.T, bytes int64) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for bytes > 0 {
		id, e := newDeliveryEventID()
		if e != nil {
			t.Fatal(e)
		}
		entry := auditEntry{EventID: id, Time: "2026-01-01 00:00:00", CreatedAt: "2026-01-01T00:00:00Z", User: "fixture", Action: "fixture", Durable: true}
		raw, e := json.Marshal(entry)
		if e != nil {
			t.Fatal(e)
		}
		n := int64(4096)
		if bytes < n {
			n = bytes
		}
		if bytes-n > 0 && bytes-n < int64(len(raw)+1) {
			n = bytes
		}
		if n < int64(len(raw)+1) {
			t.Fatal("fixture too short")
		}
		entry.Detail = strings.Repeat("x", int(n)-len(raw)-1)
		raw, e = json.Marshal(entry)
		if e != nil || int64(len(raw)+1) != n {
			t.Fatal("fixture length", e)
		}
		if _, e = f.Write(append(raw, '\n')); e != nil {
			t.Fatal(e)
		}
		bytes -= n
	}
	if e := f.Sync(); e != nil {
		t.Fatal(e)
	}
	return path
}

func TestCoreAuditWriteReservationBoundaries(t *testing.T) {
	path := auditReservationFixture(t, adminAuditRotateBytes-2*adminAuditRecordBytes)
	a := newAuditLog()
	if err := a.configurePersistence(path, nil); err != nil {
		t.Fatal(err)
	}
	defer a.persistLock.Close()
	res, err := a.reserveAuditWrites(2)
	if err != nil {
		t.Fatal(err)
	}
	defer a.releaseAuditWrites(res)
	if _, err = a.reserveAuditWrites(1); err == nil {
		t.Fatal("second reservation admitted")
	}
	if a.addEntry("other", "ordinary", "blocked").Durable {
		t.Fatal("competing append consumed reservation")
	}
	if a.lastPersistError != "" || a.auditCapacityFull {
		t.Fatal("temporary reservation poisoned writer")
	}
	for _, action := range []string{"notification.read.intent", "notification.read"} {
		id, e := newDeliveryEventID()
		if e != nil {
			t.Fatal(e)
		}
		if !a.addCapacityEntry("actor", action, "fixture", id, nil, res).Durable {
			t.Fatal("owning append refused", action)
		}
	}
	id, e := newDeliveryEventID()
	if e != nil {
		t.Fatal(e)
	}
	if a.addCapacityEntry("actor", "notification.read", "extra", id, nil, res).Durable {
		t.Fatal("extra slot admitted")
	}
	if len(a.auditCatalog.Seals) != 0 {
		t.Fatal("reservation rotated pinned segment")
	}
	a.releaseAuditWrites(res)
	if a.addCapacityEntry("actor", "notification.read", "released", id, nil, res).Durable {
		t.Fatal("released reservation admitted")
	}
	if !a.addEntry("actor", "ordinary", "after release").Durable {
		t.Fatal("release blocked ordinary append")
	}
}

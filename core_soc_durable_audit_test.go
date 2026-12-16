package main

// Authored expectations only; formal execution remains deferred.
import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCoreSOCDurableAuditBoundary(t *testing.T) {
	rev := uint64(0)
	op := socOperation{Change: socChange{OperationID: strings.Repeat("a", 32), Action: "enable", Expected: &rev, Reason: "operator_request"}, Actor: e052User("d"), At: time.Now().UTC(), Revision: 1, AuditEventID: strings.Repeat("b", 32)}
	a := &adminServer{audit: newAuditLog()}
	if socAuditReady(nil) || socAuditReady(a.audit) {
		t.Fatal("volatile audit admitted")
	}
	// Exercise only the post-commit audit boundary in isolation, not a journal commit.
	if a.socCommitAudit(op, nil) || !a.socFenced {
		t.Fatal("non-durable terminal did not fence")
	}
	a = &adminServer{audit: newAuditLog()}
	if err := a.audit.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), nil); err != nil {
		t.Fatal(err)
	}
	defer a.audit.persistLock.Close()
	res, err := a.audit.reserveAuditWrites(1)
	if err != nil {
		t.Fatal(err)
	}
	defer a.audit.releaseAuditWrites(res)
	if !socAuditReady(a.audit) || !a.socCommitAudit(op, res) || a.socFenced {
		t.Fatal("durable terminal failed")
	}
	a.audit.releaseAuditWrites(res)
	entries := a.audit.list(10)
	if len(entries) != 1 || !entries[0].Durable || entries[0].Action != "soc.enable" || !strings.Contains(entries[0].Detail, "operation_sha256=") {
		t.Fatal("terminal not bound to operation")
	}
	a.audit.persistMu.Lock()
	a.audit.lastPersistError = "synthetic unavailable"
	a.audit.persistMu.Unlock()
	if socAuditReady(a.audit) || a.socCommitAudit(op, nil) || !a.socFenced {
		t.Fatal("known audit failure admitted or not fenced")
	}
}

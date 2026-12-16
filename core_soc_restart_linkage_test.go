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

// Authored source-only regression definitions; no test execution authorized.
func TestCoreSOCRestartAuditLinkage(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "soc-workflow")
	auditPath := filepath.Join(base, "audit.jsonl")
	a := &adminServer{audit: newAuditLog()}
	if err := a.audit.configurePersistence(auditPath, nil); err != nil {
		t.Fatal(err)
	}
	defer func() { a.audit.persistLock.Close() }()
	st, err := openLocalTicketAdapter(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	rev := uint64(0)
	op := socOperation{Change: socChange{OperationID: strings.Repeat("a", 32), Action: "enable", Expected: &rev, Reason: "operator_request"}, Actor: e052User("d"), At: time.Now().UTC(), Revision: 1, AuditEventID: strings.Repeat("b", 32)}
	j := socJournal{Version: 1, Operations: []socOperation{op}}
	if err = st.commit(j, func() bool { return true }); err != nil {
		st.close()
		t.Fatal(err)
	}
	st.close()
	reopened, err := openLocalTicketAdapter(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.close()
	ctx := context.Background()
	if confirmLinkedSOCAudit(ctx, a.audit, reopened.journal) == nil {
		t.Fatal("missing original terminal admitted")
	}
	if err = reopened.confirmRetainedJournal(); err != nil {
		t.Fatal("exact journal receipt unavailable", err)
	}
	res, err := a.audit.reserveAuditWrites(1)
	if err != nil {
		t.Fatal(err)
	}
	defer a.audit.releaseAuditWrites(res)
	if !a.socCommitAudit(op, res) {
		t.Fatal("original terminal append failed")
	}
	a.audit.releaseAuditWrites(res)
	if confirmLinkedSOCAudit(ctx, a.audit, reopened.journal) != nil {
		t.Fatal("original retained terminal refused")
	}
	changed := op
	changed.AuditEventID = strings.Repeat("c", 32)
	if confirmLinkedSOCAudit(ctx, a.audit, socJournal{Version: 1, Operations: []socOperation{changed}}) == nil {
		t.Fatal("different reservation admitted")
	}
	detail, err := socAuditDetail(op)
	if err != nil {
		t.Fatal(err)
	}
	if !a.audit.addReservedEntry(op.Actor, "soc.enable", detail, op.AuditEventID, nil).Durable {
		t.Fatal("duplicate fixture append failed")
	}
	if confirmLinkedSOCAudit(ctx, a.audit, reopened.journal) == nil {
		t.Fatal("duplicate terminal admitted")
	}
}

func TestCoreSOCLegacyAndInterruptedStage(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "soc-workflow")
	st, err := openLocalTicketAdapter(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	rev := uint64(0)
	legacy := socOperation{Change: socChange{OperationID: strings.Repeat("a", 32), Action: "enable", Expected: &rev, Reason: "operator_request"}, Actor: e052User("d"), At: time.Now().UTC(), Revision: 1}
	j := socJournal{Version: 1, Operations: []socOperation{legacy}}
	raw, err := encodeSOC(j)
	if err != nil || bytes.Contains(raw, []byte("audit_event_id")) {
		st.close()
		t.Fatal("legacy encoding changed", err)
	}
	if err = st.commit(j, func() bool { return true }); err != nil {
		st.close()
		t.Fatal(err)
	}
	st.close()
	residue := filepath.Join(dir, ".workflow-123")
	if err = os.WriteFile(residue, []byte("partial staging evidence"), 0600); err != nil {
		t.Fatal(err)
	}
	if opened, err := openLocalTicketAdapter(dir, false); err == nil {
		if opened != nil {
			opened.close()
		}
		t.Fatal("interrupted stage admitted")
	}
	got, err := os.ReadFile(residue)
	if err != nil || string(got) != "partial staging evidence" {
		t.Fatal("residue changed", err)
	}
	got, err = os.ReadFile(filepath.Join(dir, "workflow.v1"))
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("committed legacy changed", err)
	}
}

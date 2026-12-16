package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// Deferred expectations for shared recovery receipt finalization. The state
// observer is injected to model marker-clear ambiguity, not a real power cut.
func TestCoreRecoveryMarkerReceiptRetry(t *testing.T) {
	for _, tc := range []struct {
		family, phase                                             string
		acceptPrepared, acceptPublished, terminal, originalIntent bool
	}{
		{coreIdentityAction, "published", false, false, true, true},
		{coreGraphQLAction, "published", false, true, false, true},
		{corePositiveAction, "prepared", true, false, false, true},
		{"api_contract_import", "reserved", true, false, false, false},
		{"api_schema_review", "published", false, true, false, true},
		{"api_investigation", "published", false, false, true, true},
	} {
		t.Run(tc.family, func(t *testing.T) {
			audit := newAuditLog()
			if err := audit.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), e061Log()); err != nil {
				t.Fatal(err)
			}
			defer audit.persistLock.Close()
			a := &adminServer{audit: audit}
			actor, reviewer := e052User("b"), e052User("c")
			id, idErr := newDeliveryEventID()
			if idErr != nil {
				t.Fatal(idErr)
			}
			base, result := strings.Repeat("a", 64), strings.Repeat("b", 64)
			intentDetail := "fixture=review base=" + base
			terminalDetail := intentDetail + " intent=" + id + " result=" + result
			if tc.originalIntent && !audit.addReservedEntry(actor, tc.family+".intent", intentDetail, id, nil).Durable {
				t.Fatal("intent unavailable")
			}
			if tc.terminal && !audit.add(actor, tc.family+".committed", terminalDetail) {
				t.Fatal("terminal unavailable")
			}
			clean, authorized := true, true
			observe := func() (bool, error) { return clean, nil }
			recover := func() (bool, error) {
				return a.recoverCoreMarker(context.Background(), reviewer, actor, id, tc.family, intentDetail, terminalDetail, tc.phase, base, result, tc.acceptPrepared, tc.acceptPublished, observe, func() bool { return authorized })
			}
			before := audit.persisted
			if _, err := recover(); err == nil || audit.persisted != before {
				t.Fatal("clean without prior recovery receipt accepted")
			}
			clean = false
			if got, err := recover(); err != nil || got || audit.persisted != before+1 {
				t.Fatal("pending recovery", err)
			}
			if got, err := recover(); err != nil || got || audit.persisted != before+1 {
				t.Fatal("duplicate receipt on pending retry", err)
			}
			clean = true
			if got, err := recover(); err != nil || !got || audit.persisted != before+1 {
				t.Fatal("clean recovery retry", err)
			}
			authorized = false
			if _, err := recover(); err == nil || audit.persisted != before+1 {
				t.Fatal("authorization lost")
			}
			authorized = true
			rows := audit.list(1)
			if len(rows) != 1 {
				t.Fatal("missing recovery receipt")
			}
			if !audit.add(reviewer, rows[0].Action, rows[0].Detail) {
				t.Fatal("duplicate fixture unavailable")
			}
			if _, err := recover(); err == nil {
				t.Fatal("duplicate receipt accepted")
			}
		})
	}
}

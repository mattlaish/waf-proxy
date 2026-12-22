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
			// Recovery cross-checks the owning store's on-disk pending marker
			// against the injected observation. With no owner store image the
			// marker cannot be proven unique, so every attempt must refuse
			// without appending a receipt. The full prepared/published retry
			// journey needs real pending store images and is not covered here.
			a := &adminServer{audit: audit, srv: &server{configPath: filepath.Join(t.TempDir(), "config.json")}}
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
			before := audit.persisted
			for _, clean := range []bool{true, false} {
				observe := func() (bool, error) { return clean, nil }
				_, err := a.recoverCoreMarker(context.Background(), reviewer, actor, id, tc.family, intentDetail, terminalDetail, tc.phase, base, result, tc.acceptPrepared, tc.acceptPublished, observe, func() bool { return true })
				if err == nil || audit.persisted != before {
					t.Fatalf("recovery without owner marker accepted (clean=%v)", clean)
				}
			}
			a.srv = nil
			if _, err := a.recoverCoreMarker(context.Background(), reviewer, actor, id, tc.family, intentDetail, terminalDetail, tc.phase, base, result, tc.acceptPrepared, tc.acceptPublished, func() (bool, error) { return false, nil }, func() bool { return true }); err == nil {
				t.Fatal("recovery without server accepted")
			}
		})
	}
}

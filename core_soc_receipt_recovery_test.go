package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Authored regression only: NOT_RUN. Reuse actual local adapter/decoder/lock.
func TestCoreSOCConfirmRetainedJournal(t *testing.T) {
	for _, scenario := range []string{"exact_reopened_receipt", "changed_image", "same_bytes_replaced_inode", "restore_hold"} {
		t.Run(scenario, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "soc-workflow")
			store, err := openLocalTicketAdapter(dir, true)
			if err != nil {
				t.Fatal(err)
			}
			var rev uint64
			op := socOperation{Change: socChange{OperationID: strings.Repeat("a", 32), Action: "enable", Expected: &rev, Reason: "operator_request"}, Actor: e052User("d"), At: time.Now().UTC(), Revision: 1}
			if err := store.commit(socJournal{Version: 1, Operations: []socOperation{op}}, func() bool { return true }); err != nil {
				store.close()
				t.Fatal(err)
			}
			store.close()
			store, err = openLocalTicketAdapter(dir, false)
			if err != nil || store == nil {
				t.Fatal("reopen", err)
			}
			defer store.close()
			path := filepath.Join(dir, "workflow.v1")
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "changed_image":
				changed := op
				changed.Change.OperationID = strings.Repeat("b", 32)
				raw, err := encodeSOC(socJournal{Version: 1, Operations: []socOperation{changed}})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "same_bytes_replaced_inode":
				other := filepath.Join(dir, "replacement")
				if err := os.WriteFile(other, original, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(other, path); err != nil {
					t.Fatal(err)
				}
			case "restore_hold":
				if err := os.WriteFile(filepath.Join(base, restoreHoldName), []byte("hold"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			err = store.confirmRetainedJournal()
			if (err == nil) != (scenario == "exact_reopened_receipt") {
				t.Fatalf("confirmation result: %v", err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) || len(store.journal.Operations) != 1 {
				t.Fatal("confirmation mutated journal", err)
			}
		})
	}
}

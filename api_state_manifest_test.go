package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAPIStateManifestRoundTripAndTornDetection(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}

	// Absent manifest is reported cleanly for legacy compatibility.
	rep, err := verifyAPIStateManifest(cfgPath)
	if err != nil {
		t.Fatalf("unexpected error for absent manifest: %v", err)
	}
	if rep.Present || !rep.Consistent {
		t.Fatalf("expected absent+consistent, got %+v", rep)
	}

	if err := os.WriteFile(filepath.Join(dir, "api-operations.json"), []byte(`{"version":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "api-schema.json"), []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}

	m, err := writeAPIStateManifest(cfgPath)
	if err != nil {
		t.Fatalf("writeAPIStateManifest failed: %v", err)
	}
	if len(m.Files) != 2 {
		t.Fatalf("expected 2 tracked files in manifest, got %d (%v)", len(m.Files), m.Files)
	}

	rep, err = verifyAPIStateManifest(cfgPath)
	if err != nil || !rep.Present || !rep.Consistent {
		t.Fatalf("expected clean manifest verify, got rep=%+v err=%v", rep, err)
	}

	// Simulate a torn snapshot: one store modified, one missing, one unexpected store added.
	if err := os.WriteFile(filepath.Join(dir, "api-operations.json"), []byte(`{"version":2,"drift":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "api-schema.json")); err != nil {
		t.Fatal(err)
	}
	// sitemap.json is written asynchronously on a separate goroutine and must not trigger drift.
	if err := os.WriteFile(filepath.Join(dir, "sitemap.json"), []byte(`{"sites":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "api-graphql.json"), []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}

	rep, err = verifyAPIStateManifest(cfgPath)
	if err != nil {
		t.Fatalf("verifyAPIStateManifest returned error on drift: %v", err)
	}
	if rep.Consistent {
		t.Fatalf("expected inconsistent report on torn snapshot, got %+v", rep)
	}
	if len(rep.Mismatched) != 1 || rep.Mismatched[0] != "api-operations.json" {
		t.Fatalf("unexpected mismatched: %v", rep.Mismatched)
	}
	if len(rep.Missing) != 1 || rep.Missing[0] != "api-schema.json" {
		t.Fatalf("unexpected missing: %v", rep.Missing)
	}
	if len(rep.Added) != 1 || rep.Added[0] != "api-graphql.json" {
		t.Fatalf("unexpected added: %v", rep.Added)
	}
}

func TestAtomicWriteRefreshesExistingAPIStateManifest(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	opsPath := filepath.Join(dir, "api-operations.json")
	if err := os.WriteFile(opsPath, []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := writeAPIStateManifest(cfgPath); err != nil {
		t.Fatalf("writeAPIStateManifest: %v", err)
	}

	// Simulate a direct editor write via atomicWriteJSONMode to a tracked store.
	if err := atomicWriteJSONMode(opsPath, map[string]any{"version": 1, "updated": true}, false); err != nil {
		t.Fatalf("atomicWriteJSONMode: %v", err)
	}
	rep, err := verifyAPIStateManifest(cfgPath)
	if err != nil {
		t.Fatalf("verifyAPIStateManifest: %v", err)
	}
	if !rep.Present || !rep.Consistent {
		t.Fatalf("expected consistent manifest after direct atomicWriteJSONMode write, got %+v", rep)
	}

	// Also verify adding a brand-new tracked file refreshes the manifest.
	gqlPath := filepath.Join(dir, "api-graphql.json")
	if err := atomicWriteJSONMode(gqlPath, map[string]any{"version": 1}, false); err != nil {
		t.Fatalf("atomicWriteJSONMode graphql: %v", err)
	}
	rep, err = verifyAPIStateManifest(cfgPath)
	if err != nil {
		t.Fatalf("verifyAPIStateManifest after add: %v", err)
	}
	if !rep.Consistent || len(rep.Added) != 0 {
		t.Fatalf("expected consistent manifest after adding tracked file, got %+v", rep)
	}
}

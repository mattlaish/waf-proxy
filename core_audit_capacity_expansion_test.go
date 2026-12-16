package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Deferred: exercises the actual persistent writer on disposable files only.
func TestCoreAuditCapacityExpansionPreservesPrefix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := newAuditLog()
	if err := a.configurePersistence(path, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < adminAuditSegments; i++ {
		r19Fill(t, a.activeAuditPath())
		if i+1 < adminAuditSegments && !a.add("local", "fixture", "rotate") {
			t.Fatal("rotation refused")
		}
	}
	if a.add("local", "fixture", "full") {
		t.Fatal("old capacity exceeded")
	}
	old := a.auditCatalog
	raw := auditCatalogRaw(old)
	pin := auditCatalogSHA(old)
	evidence := map[string][]byte{}
	for _, p := range old.paths(path) {
		evidence[p] = r9Read(t, p)
	}
	if err := a.persistLock.Close(); err != nil {
		t.Fatal(err)
	}
	bad := newAuditLog()
	if err := bad.configurePersistenceWithExpansion(path, nil, strings.Repeat("a", 64)); err == nil {
		bad.persistLock.Close()
		t.Fatal("wrong approval")
	}
	if !bytes.Equal(r9Read(t, path+".lock"), raw) {
		t.Fatal("wrong approval changed catalog")
	}
	a = newAuditLog()
	if err := a.configurePersistenceWithExpansion(path, nil, pin); err != nil {
		t.Fatal(err)
	}
	if a.auditCatalog.segmentLimit() != expandedAdminAuditSegments || a.auditCatalog.ExpansionFrom != pin || !a.add("local", "fixture", "after expansion") {
		t.Fatal("expanded writer unavailable")
	}
	if a.activeAuditPath() != auditSegmentPath(path, 4) {
		t.Fatal("wrong successor")
	}
	for p, b := range evidence {
		if !bytes.Equal(r9Read(t, p), b) {
			t.Fatal("predecessor changed", p)
		}
	}
	if err := a.persistLock.Close(); err != nil {
		t.Fatal(err)
	}
	a = newAuditLog()
	if err := a.configurePersistence(path, nil); err != nil {
		t.Fatal(err)
	}
	defer a.persistLock.Close()
	if a.auditCatalog.segmentLimit() != expandedAdminAuditSegments {
		t.Fatal("limit lost after restart")
	}
}

func TestCoreAuditExpansionRefusesMissingOrHeldCatalog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	a := newAuditLog()
	if err := a.configurePersistenceWithExpansion(path, nil, strings.Repeat("a", 64)); err == nil {
		a.persistLock.Close()
		t.Fatal("created catalog")
	}
	if _, err := os.Lstat(path + ".lock"); !os.IsNotExist(err) {
		t.Fatal("created lock")
	}
	a = newAuditLog()
	if err := a.configurePersistence(path, nil); err != nil {
		t.Fatal(err)
	}
	pin := auditCatalogSHA(a.auditCatalog)
	if err := a.persistLock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, restoreHoldName), []byte("hold"), 0600); err != nil {
		t.Fatal(err)
	}
	a = newAuditLog()
	if err := a.configurePersistenceWithExpansion(path, nil, pin); err == nil {
		a.persistLock.Close()
		t.Fatal("expanded held state")
	}
}

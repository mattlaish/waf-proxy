package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestE072APIStateFormatCompatibility(t *testing.T) {
	cases := []struct {
		raw string
		ok  bool
	}{
		{`{"operations":[]}`, true},
		{`{"version":0,"operations":[]}`, true},
		{`{"version":1,"operations":[]}`, true},
		// Version 2 is the current clean format; 3 is reserved for a pending
		// transaction marker and requires one; later versions are unknown.
		{`{"version":2,"operations":[]}`, true},
		{`{"version":3,"operations":[]}`, false},
		{`{"version":4,"operations":[]}`, false},
		{`{"version":null,"operations":[]}`, false},
		{`{"version":0,"version":1,"operations":[]}`, false},
		{`{"Version":1,"operations":[]}`, false},
		{`{"version":1,"operations":[],"unknown":true}`, false},
		{`{"version":1}`, false},
		{`null`, false},
		{`{"operations":[]} {}`, false},
	}
	for _, c := range cases {
		if (packageDecodeAPIState("api-operations.json", []byte(c.raw)) == nil) != c.ok {
			t.Errorf("unexpected compatibility: %s", c.raw)
		}
	}
}

func TestE072APIStateDirectoryAndKeys(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "api-sequence.json")
	key := filepath.Join(dir, "api-sequence.key")
	if err := os.WriteFile(state, []byte(`{"version":1,"sessions":[],"transitions":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if verifyPackageAPIStateDir(dir) == nil {
		t.Fatal("missing key accepted")
	}
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyPackageAPIStateDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".api-sequence.json.tmp-interrupted"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if verifyPackageAPIStateDir(dir) == nil {
		t.Fatal("pending state accepted")
	}
	if err := os.Remove(filepath.Join(dir, ".api-sequence.json.tmp-interrupted")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, restoreHoldName), []byte("hold"), 0600); err != nil {
		t.Fatal(err)
	}
	if verifyPackageAPIStateDir(dir) == nil {
		t.Fatal("restore HOLD accepted")
	}
}

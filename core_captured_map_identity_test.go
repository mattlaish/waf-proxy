package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Synthetic captured images isolate the map identity invariant, not the
// complete runtime validity of an advisory row or a native restore journey.
func TestCapturedMapIdentityAdmission(t *testing.T) {
	cases := []struct {
		name, file, key, raw string
		refused              bool
	}{
		{"site names", "sitemap.json", "", `{"sites":[{"site":"local"},{"site":"local"}]}`, true},
		{"nested sibling case", "sitemap.json", "", `{"sites":[{"site":"local","tree":{"children":[{"name":"parent","children":[{"name":"Alpha"},{"name":"alpha"}]}]}}]}`, true},
		{"different branches", "sitemap.json", "", `{"sites":[{"site":"local","tree":{"children":[{"name":"one","children":[{"name":"item"}]},{"name":"two","children":[{"name":"item"}]}]}}]}`, false},
		{"session keys", "api-sequence.json", "api-sequence.key", `{"version":2,"sessions":[{"key":"one"},{"key":"one"}],"transitions":[]}`, true},
		{"transition IDs", "api-sequence.json", "api-sequence.key", `{"version":2,"sessions":[],"transitions":[{"id":"one"},{"id":"one"}]}`, true},
		{"legacy effective edge", "api-sequence.json", "api-sequence.key", `{"version":1,"sessions":[],"transitions":[{"id":"one","site":"local","from_operation_id":"a","to_operation_id":"b"},{"id":"two","site":"local","from_operation_id":"a","to_operation_id":"b"}]}`, true},
		{"legacy different edges", "api-sequence.json", "api-sequence.key", `{"version":1,"sessions":[],"transitions":[{"id":"one","site":"local","from_operation_id":"a","to_operation_id":"b"},{"id":"two","site":"local","from_operation_id":"b","to_operation_id":"a"}]}`, false},
		{"workflow IDs", "api-sequence.json", "api-sequence.key", `{"version":2,"sessions":[],"transitions":[],"workflows":[{"id":"one"},{"id":"one"}]}`, true},
		{"workflow entry keys", "api-sequence.json", "api-sequence.key", `{"version":2,"sessions":[],"transitions":[],"workflows":[{"id":"one","entry_operations":[{"operation_id":"a"},{"operation_id":"a"}]}]}`, true},
		{"workflow terminal keys", "api-sequence.json", "api-sequence.key", `{"version":2,"sessions":[],"transitions":[],"workflows":[{"id":"one","terminal_operations":[{"operation_id":"a"},{"operation_id":"a"}]}]}`, true},
		{"separate workflow maps", "api-sequence.json", "api-sequence.key", `{"version":2,"sessions":[],"transitions":[],"workflows":[{"id":"one","entry_operations":[{"operation_id":"a"}],"terminal_operations":[{"operation_id":"a"}]}]}`, false},
		{"exception IDs", "api-sequence.json", "api-sequence.key", `{"version":2,"sessions":[],"transitions":[],"exceptions":[{"id":"one"},{"id":"one"}]}`, true},
		{"control sites", "api-sequence.json", "api-sequence.key", `{"version":2,"sessions":[],"transitions":[],"controls":[{"site":"local"},{"site":"local"}]}`, true},
		{"locator IDs", "api-object-locators.json", "api-object-locator.key", `{"locators":[{"id":"one"},{"id":"one"}],"overrides":[]}`, true},
		{"override IDs", "api-object-locators.json", "api-object-locator.key", `{"locators":[],"overrides":[{"id":"one"},{"id":"one"}]}`, true},
		{"separate locator maps", "api-object-locators.json", "api-object-locator.key", `{"locators":[{"id":"one"}],"overrides":[{"id":"one"}]}`, true}, // synthetic rows fail full row validation
		{"relationship IDs", "api-object-relationships.json", "api-object-relationship.key", `{"relationships":[{"id":"one"},{"id":"one"}]}`, true},
		{"candidate IDs", "api-bola-candidates.json", "", `{"candidates":[{"id":"one"},{"id":"one"}]}`, true},
		{"distinct candidate IDs", "api-bola-candidates.json", "", `{"candidates":[{"id":"one"},{"id":"two"}]}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, c.file)
			if err := os.WriteFile(path, []byte(c.raw), 0600); err != nil {
				t.Fatal(err)
			}
			if c.key != "" {
				if err := os.WriteFile(filepath.Join(dir, c.key), make([]byte, 32), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := packageDecodeAPIState(c.file, []byte(c.raw)); err != nil {
				// Locator state is fully row-validated at decode (including
				// duplicate identities), which subsumes the map identity check.
				if c.file != "api-object-locators.json" || !c.refused {
					t.Fatalf("fixture envelope: %v", err)
				}
				if err := verifyPackageAPIStateDir(dir); err == nil {
					t.Fatal("offline admission accepted invalid locator state")
				}
				return
			}
			if err := verifyPackageAPIStateDir(dir); (err != nil) != c.refused {
				t.Fatalf("offline admission: %v; want refused=%v", err, c.refused)
			}
			if err := verifyAPIStateDir(dir, true); err != nil {
				t.Fatalf("live compatibility changed: %v", err)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != c.raw {
				t.Fatal("captured state modified")
			}
		})
	}
}

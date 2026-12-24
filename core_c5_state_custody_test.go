package main

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// C5: structural custody checks that keep the backup in step with the code.

// The offline maintenance tool's API state list must equal the server's own
// state registry (state files and their key files). A store added on one side
// only would otherwise escape restore validation.
func TestC5BackupToolTracksEveryAPIStateFile(t *testing.T) {
	src, err := os.ReadFile("tools/waf_offline_maintenance.py")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)API_STATE_NAMES = frozenset\(\((.*?)\)\)`).FindSubmatch(src)
	if m == nil {
		t.Fatal("API_STATE_NAMES not found in the maintenance tool")
	}
	tool := map[string]bool{}
	for _, q := range regexp.MustCompile(`'([^']+)'`).FindAllSubmatch(m[1], -1) {
		tool[string(q[1])] = true
	}
	server := map[string]bool{}
	for name, spec := range packageAPIStateTypes() {
		server[name] = true
		if spec.key != "" {
			server[spec.key] = true
		}
	}
	var missing, extra []string
	for n := range server {
		if !tool[n] {
			missing = append(missing, n)
		}
	}
	for n := range tool {
		if !server[n] {
			extra = append(extra, n)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) != 0 || len(extra) != 0 {
		t.Fatalf("backup tool and server disagree on API state files\nmissing from tool: %v\nunknown to server: %v", missing, extra)
	}
}

// Every location the production service unit lets the server write durably
// must lie inside a root the backup captures. Runtime directories (/run) are
// ephemeral and excluded by design.
func TestC5ServiceWritePathsAreBackedUp(t *testing.T) {
	unit, err := os.ReadFile("waf-proxy.service")
	if err != nil {
		t.Fatal(err)
	}
	tool, err := os.ReadFile("tools/waf_offline_maintenance.py")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`REQUIRED = \(([^)]*)\)`).FindSubmatch(tool)
	if m == nil {
		t.Fatal("backup REQUIRED roots not found")
	}
	var roots []string
	for _, q := range regexp.MustCompile(`'([^']+)'`).FindAllSubmatch(m[1], -1) {
		roots = append(roots, "/"+string(q[1]))
	}
	if !strings.Contains(string(unit), "ProtectSystem=strict") {
		t.Fatal("service unit no longer confines writes (ProtectSystem=strict)")
	}
	var writable []string
	for _, line := range strings.Split(string(unit), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ReadWritePaths":
			writable = append(writable, strings.Fields(v)...)
		case "StateDirectory":
			writable = append(writable, "/var/lib/"+v)
		case "LogsDirectory":
			writable = append(writable, "/var/log/"+v)
		case "ExecStart":
			if c := regexp.MustCompile(`-config (\S+)`).FindStringSubmatch(v); c != nil {
				writable = append(writable, c[1][:strings.LastIndex(c[1], "/")])
			}
		case "Environment":
			if name, path, ok := strings.Cut(v, "="); ok && (name == "WAF_ADMIN_AUDIT_FILE" || name == "WAF_NOTIFICATION_OUTBOX_DIR") {
				writable = append(writable, path)
			}
		}
	}
	if len(writable) < 4 {
		t.Fatalf("too few writable paths parsed: %v", writable)
	}
	for _, w := range writable {
		covered := false
		for _, r := range roots {
			covered = covered || w == r || strings.HasPrefix(w, r+"/")
		}
		if !covered {
			t.Errorf("durable write path %s is outside the backup roots %v", w, roots)
		}
	}
}

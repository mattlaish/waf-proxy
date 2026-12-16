package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// R28: a staged restore is evidence, never an admitted runtime generation.
// Presence (including a malformed file, directory or dangling symlink) denies.
// Absence is legacy-compatible, not proof of provenance or authorization.
const restoreHoldName = ".waf-restore-hold"

var errRestoreHold = errors.New("restored evidence activation HOLD")

func checkRestoreHold(dirs ...string) error {
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) {
			return errRestoreHold
		}
		if _, err := os.Lstat(filepath.Join(dir, restoreHoldName)); !os.IsNotExist(err) {
			return errRestoreHold
		}
	}
	return nil
}

// Both names deny even when malformed, including at a directly opened store.
const retentionHoldName = "events.retention.hold"
const retentionPendingName = "events.retention.pending"

func checkRetentionHold(dir string) error {
	if !filepath.IsAbs(dir) {
		return errRestoreHold
	}
	for _, name := range []string{retentionHoldName, retentionPendingName} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return errRestoreHold
		}
	}
	return nil
}

func runtimeRestoreGuard(outbox string) error {
	base := filepath.Dir(outbox)
	if err := checkRetentionHold(filepath.Join(base, "security-event-history")); err != nil {
		return err
	}
	return checkRestoreHold(base, outbox, filepath.Join(base, "active-incidents"), filepath.Join(base, "soc-workflow"))
}

// Resolve once, before the startup path can write config or open any worker.
func guardedRuntimeOutboxPath(configPath, configured string) (string, error) {
	p := strings.TrimSpace(configured)
	if p == "" {
		p = filepath.Join(filepath.Dir(configPath), "notification-outbox")
	}
	p, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if err = runtimeRestoreGuard(p); err != nil {
		return "", err
	}
	return p, nil
}

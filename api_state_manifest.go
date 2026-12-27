package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	apiStateManifestName    = "api-state-manifest.json"
	apiStateManifestVersion = 1
	apiStateManifestMax     = 1 << 20 // 1 MiB safety bound
)

// apiStateManifest records SHA-256 digests of the existing per-store JSON
// snapshots after a clean save cycle. Pure JSON multi-file persistence is not
// POSIX-atomic; this manifest detects torn or partially restored snapshots.
type apiStateManifest struct {
	Version int                       `json:"version"`
	Saved   time.Time                 `json:"saved"`
	Files   map[string]apiStateDigest `json:"files"`
}

type apiStateDigest struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type apiStateManifestReport struct {
	Present    bool     `json:"present"`
	Consistent bool     `json:"consistent"`
	Missing    []string `json:"missing,omitempty"`
	Mismatched []string `json:"mismatched,omitempty"`
	Added      []string `json:"added,omitempty"`
}

// apiStateManifestTrackedNames returns the 11 api-*.json stores flushed inside
// startAPISecurityAutosave's save() loop. sitemap.json is excluded because it
// is persisted asynchronously by its own goroutine.
func apiStateManifestTrackedNames() []string {
	names := make([]string, 0, 11)
	for name := range packageAPIStateTypes() {
		if name == apiStateManifestName || name == "sitemap.json" {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func hashAPIStateFile(path string) (apiStateDigest, bool, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return apiStateDigest{}, false, nil
	}
	if err != nil {
		return apiStateDigest{}, false, err
	}
	sum := sha256.Sum256(raw)
	return apiStateDigest{
		SHA256: hex.EncodeToString(sum[:]),
		Size:   int64(len(raw)),
	}, true, nil
}

// writeAPIStateManifest captures the SHA-256 digest of every tracked state file
// currently present next to configPath and writes api-state-manifest.json atomically.
func writeAPIStateManifest(configPath string) (apiStateManifest, error) {
	dir := filepath.Dir(configPath)
	m := apiStateManifest{
		Version: apiStateManifestVersion,
		Saved:   time.Now().UTC(),
		Files:   map[string]apiStateDigest{},
	}
	for _, name := range apiStateManifestTrackedNames() {
		d, ok, err := hashAPIStateFile(filepath.Join(dir, name))
		if err != nil {
			return apiStateManifest{}, fmt.Errorf("hash %s: %w", name, err)
		}
		if ok {
			m.Files[name] = d
		}
	}
	path := apiSecurityStatePath(configPath, apiStateManifestName)
	if err := atomicWriteJSONMode(path, m, true, apiStateManifestMax); err != nil {
		return apiStateManifest{}, fmt.Errorf("write %s: %w", apiStateManifestName, err)
	}
	return m, nil
}

// verifyAPIStateManifest checks on-disk tracked state files against
// api-state-manifest.json. A missing manifest is reported with Present=false
// (legacy upgrade compatibility) rather than an error.
func verifyAPIStateManifest(configPath string) (apiStateManifestReport, error) {
	dir := filepath.Dir(configPath)
	path := apiSecurityStatePath(configPath, apiStateManifestName)
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return apiStateManifestReport{Present: false, Consistent: true}, nil
	}
	if err != nil {
		return apiStateManifestReport{}, err
	}
	if len(raw) > apiStateManifestMax {
		return apiStateManifestReport{}, errors.New("API state manifest exceeds size limit")
	}
	var m apiStateManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return apiStateManifestReport{}, fmt.Errorf("parse %s: %w", apiStateManifestName, err)
	}
	if m.Version != apiStateManifestVersion {
		return apiStateManifestReport{}, fmt.Errorf("%s version %d is unsupported (expected %d)", apiStateManifestName, m.Version, apiStateManifestVersion)
	}
	rep := apiStateManifestReport{Present: true, Consistent: true}
	for _, name := range apiStateManifestTrackedNames() {
		want, inManifest := m.Files[name]
		got, onDisk, err := hashAPIStateFile(filepath.Join(dir, name))
		if err != nil {
			return rep, fmt.Errorf("hash %s: %w", name, err)
		}
		switch {
		case inManifest && !onDisk:
			rep.Missing = append(rep.Missing, name)
		case inManifest && onDisk && (got.SHA256 != want.SHA256 || got.Size != want.Size):
			rep.Mismatched = append(rep.Mismatched, name)
		case !inManifest && onDisk:
			rep.Added = append(rep.Added, name)
		}
	}
	rep.Consistent = len(rep.Missing) == 0 && len(rep.Mismatched) == 0 && len(rep.Added) == 0
	return rep, nil
}

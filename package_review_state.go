package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// Fixed managed configuration layout. Only run against an independently
// pinned, quiescent offline image. No live lock is acquired or created.
func verifyPackageReviewJournalDir(configDir string) error {
	dir := filepath.Join(configDir, "config.json.policy-review")
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) {
		return errors.New("unsafe review image directory")
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	entries, err := f.ReadDir(4*reviewJournalMaxAttempts + 3)
	if err != nil && err != io.EOF {
		return err
	}
	if !reviewJournalEntryLimitOK(entries) {
		return errors.New("review image capacity")
	}
	lockFound := false
	for _, e := range entries {
		if e.Name() == haPeerNamespace {
			continue
		} // validated by the shared peer ledger reader
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || !deliverySingleLink(info) || !securityHistoryOwned(info) || info.Size() > reviewHistoryMaxRecord {
			return errors.New("unsafe review image entry")
		}
		if e.Name() == "journal.lock" {
			if info.Size() != 0 {
				return errors.New("invalid review lock")
			}
			lockFound = true
		}
	}
	if !lockFound {
		return errors.New("review image missing lock")
	}
	return (&reviewJournal{dir: dir}).checkRecords()
}

// Managed local identity compatibility: reject aliases and invalid stable IDs.
// No startup, migration, lock creation, or secret output.
func verifyPackageLocalIdentityDir(configDir string) error {
	raw, err := packageReadState(filepath.Join(configDir, "config.json"), 40<<20, true)
	if err != nil || !utf8.Valid(raw) {
		return errors.New("unsafe local identity config")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if packageJSONValue(d, 0) != nil {
		return errors.New("invalid config JSON")
	}
	if _, err = d.Token(); err != io.EOF {
		return errors.New("trailing config JSON")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return errors.New("invalid config object")
	}
	for key := range fields {
		if strings.EqualFold(key, "users") && key != "users" {
			return errors.New("noncanonical users field")
		}
	}
	var rows []map[string]json.RawMessage
	if v, ok := fields["users"]; ok {
		if json.Unmarshal(v, &rows) != nil {
			return errors.New("invalid users")
		}
	}
	for _, row := range rows {
		if row == nil {
			return errors.New("invalid user object")
		}
		for k := range row {
			for _, canonical := range []string{"account_id", "username", "password_hash", "role", "disabled"} {
				if strings.EqualFold(k, canonical) && k != canonical {
					return errors.New("noncanonical account field")
				}
			}
		}
		if v, ok := row["account_id"]; ok {
			var id string
			if bytes.Equal(bytes.TrimSpace(v), []byte("null")) || json.Unmarshal(v, &id) != nil ||
				(id != "" && !validLocalAccountID(id)) {
				return errors.New("invalid local account ID")
			}
		}
	}
	var c Config
	if json.Unmarshal(raw, &c) != nil || c.validateUsers() != nil {
		return errors.New("invalid local accounts")
	}
	return nil
}

// Peer state uses a typed namespace in the existing managed review journal.
// Older binaries must not admit images using this format, including an
// enabled lane whose first transaction has not yet created a journal.
func verifyPackageHAPeerDir(configDir string) error {
	raw, e := packageReadState(filepath.Join(configDir, "config.json"), 40<<20, true)
	if e != nil || !utf8.Valid(raw) {
		return errHAPeerState
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if packageJSONValue(d, 0) != nil {
		return errHAPeerState
	}
	if _, e = d.Token(); e != io.EOF {
		return errHAPeerState
	}
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil || root == nil {
		return errHAPeerState
	}
	for k := range root {
		if strings.EqualFold(k, "ha") && k != "ha" {
			return errHAPeerState
		}
	}
	var cfg Config
	if json.Unmarshal(raw, &cfg) != nil || cfg.HA.validate() != nil {
		return errHAPeerState
	}
	if v, ok := root["ha"]; ok {
		var fields map[string]json.RawMessage
		if json.Unmarshal(v, &fields) != nil || fields == nil {
			return errHAPeerState
		}
		for k := range fields {
			for _, canonical := range []string{"peer_transactions", "node_id", "peer_node_id", "peer_cert_sha256"} {
				if strings.EqualFold(k, canonical) && k != canonical {
					return errHAPeerState
				}
			}
		}
	}
	// Preserve legacy receipts as evidence; never adopt them as authority.
	if _, e = os.Lstat(filepath.Join(configDir, "config.json.ha-sync.json")); !os.IsNotExist(e) {
		return errHAPeerState
	}
	dir := filepath.Join(configDir, "config.json.policy-review")
	if _, e = os.Lstat(dir); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	if e = verifyPackageReviewJournalDir(configDir); e != nil {
		return e
	}
	records, e := (&reviewJournal{dir: dir}).readHAPeerRecords()
	if e != nil {
		return e
	}
	for _, r := range records {
		p := r.Reservation.Proof
		if r.Reservation.Direction == "sender" && (p.Source != cfg.HA.NodeID || p.Target != cfg.HA.PeerNodeID) ||
			r.Reservation.Direction == "receiver" && (p.Target != cfg.HA.NodeID || p.Source != cfg.HA.PeerNodeID) {
			return errHAPeerState
		}
	}
	return nil
}

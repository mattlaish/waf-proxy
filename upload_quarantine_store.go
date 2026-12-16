package main

// Optional local infected-entity custody only. The process and the provisioned
// filesystem are trusted; a digest detects corruption, not privileged forgery.
import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const quarantineVolume = "/var/lib/waf-quarantine"
const quarantineDir = quarantineVolume + "/objects"
const quarantineHeaderLimit = 4096
const quarantineLockName = "quarantine.lock"

var errQuarantineStore = errors.New("durable quarantine custody unavailable")

type quarantineRecord struct {
	Version int                  `json:"version"`
	Meta    uploadQuarantineMeta `json:"meta"`
	Created time.Time            `json:"created"`
}

type quarantineStore struct {
	dir     string
	dirInfo os.FileInfo
	lock    *os.File
	faulted bool // protected by the existing shared upload-policy mutex
}

// Disabling must not silently strand visible payloads. No creation, removal
// or reading of entity content occurs on the default-off path.
func checkDormantQuarantine() error {
	st, err := os.Lstat(quarantineDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) {
		return errQuarantineStore
	}
	f, err := os.Open(quarantineDir)
	if err != nil {
		return errQuarantineStore
	}
	defer f.Close()
	entries, err := f.ReadDir(2)
	if err != nil && err != io.EOF {
		return errQuarantineStore
	}
	for _, e := range entries {
		if e.Name() != quarantineLockName {
			return errQuarantineStore
		}
		info, err := e.Info()
		if err != nil || !validSecurityHistoryFile(info) {
			return errQuarantineStore
		}
	}
	return nil
}

func (s *quarantineStore) check() error {
	st, err := os.Lstat(s.dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) || !os.SameFile(st, s.dirInfo) {
		return errQuarantineStore
	}
	ls, err := s.lock.Stat()
	named, ne := os.Lstat(filepath.Join(s.dir, quarantineLockName))
	if err != nil || ne != nil || !validSecurityHistoryFile(ls) || !validSecurityHistoryFile(named) || !os.SameFile(ls, named) {
		return errQuarantineStore
	}
	return nil
}

func quarantineRecordName(id string) string { return id + ".entity" }

// Read only a bounded record, streaming payload into a hash; no payload
// escapes this function. Canonical metadata and exact length are required.
func (s *quarantineStore) read(id string, now time.Time) (*uploadQuarantineItem, error) {
	if !validDeliveryEventID(id) || s.check() != nil {
		return nil, errQuarantineStore
	}
	path := filepath.Join(s.dir, quarantineRecordName(id))
	f, err := openAuditHistorySegment(path)
	if err != nil {
		return nil, errQuarantineStore
	}
	defer f.Close()
	st, err := f.Stat()
	named, ne := os.Lstat(path)
	if err != nil || ne != nil || !validSecurityHistoryFile(st) || !validSecurityHistoryFile(named) || !os.SameFile(st, named) || st.Size() <= sha256.Size || st.Size() > int64(quarantineMaxBytes+quarantineHeaderLimit+sha256.Size) {
		return nil, errQuarantineStore
	}
	r := bufio.NewReaderSize(f, quarantineHeaderLimit)
	header, err := r.ReadSlice('\n')
	var rec quarantineRecord
	if err != nil || json.Unmarshal(header, &rec) != nil {
		return nil, errQuarantineStore
	}
	canonical, err := json.Marshal(rec)
	if err != nil || !bytes.Equal(header, append(canonical, '\n')) || rec.Version != 1 || rec.Meta.ID != id || !scannerToken(rec.Meta.Site) || rec.Meta.Bytes <= 0 || rec.Meta.Bytes > quarantineMaxBytes || rec.Created.IsZero() || rec.Created.After(now) || !rec.Meta.ExpiresAt.After(rec.Created) || rec.Meta.ExpiresAt.Sub(rec.Created) > quarantineMaxTTL || st.Size() != int64(len(header)+rec.Meta.Bytes+sha256.Size) {
		return nil, errQuarantineStore
	}
	h := sha256.New()
	_, _ = h.Write(header)
	if _, err = io.CopyN(h, r, int64(rec.Meta.Bytes)); err != nil {
		return nil, errQuarantineStore
	}
	var digest [sha256.Size]byte
	if _, err = io.ReadFull(r, digest[:]); err != nil || !bytes.Equal(digest[:], h.Sum(nil)) {
		return nil, errQuarantineStore
	}
	if _, err = r.ReadByte(); err != io.EOF {
		return nil, errQuarantineStore
	}
	end, err := f.Stat()
	named, ne = os.Lstat(path)
	if err != nil || ne != nil || !validSecurityHistoryFile(end) || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(st, end) || !sameAuditHistoryObservation(end, named) || s.check() != nil {
		return nil, errQuarantineStore
	}
	return &uploadQuarantineItem{meta: rec.Meta, expires: rec.Meta.ExpiresAt, created: rec.Created, digest: digest}, nil
}

// The production caller must first validate the independent mounted volume.
// Keep the existing exclusive local file lock until process exit.
func openQuarantineStore(dir string, sites []string) (*quarantineStore, map[string]*uploadQuarantineItem, int, error) {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) {
		return nil, nil, 0, errQuarantineStore
	}
	lock, err := lockDeliveryFile(filepath.Join(dir, quarantineLockName))
	if err != nil {
		return nil, nil, 0, errQuarantineStore
	}
	s := &quarantineStore{dir: dir, dirInfo: st, lock: lock}
	ok := false
	defer func() {
		if !ok {
			_ = lock.Close()
		}
	}()
	if s.check() != nil {
		return nil, nil, 0, errQuarantineStore
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, nil, 0, errQuarantineStore
	}
	entries, err := f.ReadDir(quarantineMaxItems + 3)
	_ = f.Close()
	if err != nil && err != io.EOF || len(entries) > quarantineMaxItems+2 {
		return nil, nil, 0, errQuarantineStore
	}
	items := make(map[string]*uploadQuarantineItem)
	allowed := make(map[string]bool)
	for _, site := range sites {
		allowed[site] = true
	}
	total := 0
	now := time.Now()
	var pending string
	var pendingSize int64
	for _, e := range entries {
		name := e.Name()
		if name == quarantineLockName {
			continue
		}
		if strings.HasPrefix(name, ".pending-") {
			// An interrupted *unpublished* write is not a retained object.
			// Only the owned, bounded, exact staging name may be removed.
			info, err := e.Info()
			if pending != "" || !validDeliveryEventID(strings.TrimPrefix(name, ".pending-")) || err != nil || !validSecurityHistoryFile(info) || info.Size() > int64(quarantineMaxBytes+quarantineHeaderLimit+sha256.Size) {
				return nil, nil, 0, errQuarantineStore
			}
			pending = name
			pendingSize = info.Size()
			continue
		}
		if !strings.HasSuffix(name, ".entity") {
			return nil, nil, 0, errQuarantineStore
		}
		id := strings.TrimSuffix(name, ".entity")
		item, err := s.read(id, now)
		if err != nil || !allowed[item.meta.Site] || items[id] != nil || len(items) >= quarantineMaxItems || item.meta.Bytes > quarantineMaxBytes-total {
			return nil, nil, 0, errQuarantineStore
		}
		item.expires = now.Add(item.meta.ExpiresAt.Sub(now)) // keep a monotonic deadline for this boot
		items[id] = item
		total += item.meta.Bytes
	}
	// Validate all committed records before disposing of any staging bytes.
	if pending != "" {
		if items[strings.TrimPrefix(pending, ".pending-")] != nil || len(items) >= quarantineMaxItems || pendingSize > int64(quarantineMaxBytes-total+quarantineHeaderLimit+sha256.Size) {
			return nil, nil, 0, errQuarantineStore
		}
		if s.check() != nil || os.Remove(filepath.Join(dir, pending)) != nil || syncDeliveryDir(dir) != nil {
			return nil, nil, 0, errQuarantineStore
		}
	}
	if s.check() != nil || syncDeliveryDir(dir) != nil {
		return nil, nil, 0, errQuarantineStore
	}
	ok = true
	return s, items, total, nil
}

// No overwrite of existing objects. A single atomic publication per object;
// uncertainty after publication preserves the item and stops further retention.
func (s *quarantineStore) put(item *uploadQuarantineItem, data []byte) (published bool, err error) {
	if s.faulted || s.check() != nil || !validDeliveryEventID(item.meta.ID) || len(data) != item.meta.Bytes {
		s.faulted = true
		return false, errQuarantineStore
	}
	defer func() {
		if err != nil {
			s.faulted = true
		}
	}()
	raw, err := json.Marshal(quarantineRecord{Version: 1, Meta: item.meta, Created: item.created})
	if err != nil || len(raw)+1 >= quarantineHeaderLimit {
		return false, errQuarantineStore
	}
	raw = append(raw, '\n')
	h := sha256.New()
	_, _ = h.Write(raw)
	_, _ = h.Write(data)
	copy(item.digest[:], h.Sum(nil))
	tmp := filepath.Join(s.dir, ".pending-"+item.meta.ID)
	final := filepath.Join(s.dir, quarantineRecordName(item.meta.ID))
	if _, e := os.Lstat(final); !os.IsNotExist(e) {
		return false, errQuarantineStore
	}
	f, e := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return false, errQuarantineStore
	}
	defer func() {
		if !published {
			_ = os.Remove(tmp)
			_ = syncDeliveryDir(s.dir)
		}
	}()
	for _, part := range [][]byte{raw, data, item.digest[:]} {
		n, e := f.Write(part)
		if e != nil || n != len(part) {
			_ = f.Close()
			return false, errQuarantineStore
		}
	}
	if e = f.Sync(); e != nil {
		_ = f.Close()
		return false, errQuarantineStore
	}
	if f.Close() != nil || s.check() != nil {
		return false, errQuarantineStore
	}
	if _, e = os.Lstat(final); !os.IsNotExist(e) {
		return false, errQuarantineStore
	}
	if os.Rename(tmp, final) != nil {
		return false, errQuarantineStore
	}
	published = true
	if syncDeliveryDir(s.dir) != nil {
		return true, errQuarantineStore
	}
	observed, e := s.read(item.meta.ID, item.created)
	if e != nil || observed.meta != item.meta || observed.digest != item.digest {
		return true, errQuarantineStore
	}
	return true, nil
}

// TTL/manual removal may still attempt a known exact item when new retention
// is fenced. A missing/corrupt item is not evidence of completed deletion.
func (s *quarantineStore) remove(item *uploadQuarantineItem) error {
	observed, err := s.read(item.meta.ID, item.created)
	if err != nil || observed.meta != item.meta || observed.digest != item.digest || s.check() != nil || os.Remove(filepath.Join(s.dir, quarantineRecordName(item.meta.ID))) != nil || syncDeliveryDir(s.dir) != nil {
		s.faulted = true
		return errQuarantineStore
	}
	return nil
}

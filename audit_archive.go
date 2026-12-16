package main

// R19: keep legacy .1 and the base file in place. New segments are created
// exclusively; the existing exclusive lock also pins their ordered custody.
// R20 binds a pending seal before creating the successor; torn catalog fails closed.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const adminAuditSegments = 4         // legacy/default writing slots; legacy .1 is additional
const expandedAdminAuditSegments = 8 // explicit one-time expansion, no deletion
const auditCatalogBytes = 4096

// Only migrated base and legacy .1 may exceed the current 4 MiB bound.
func auditSegmentSizeOK(base, path string, st os.FileInfo) bool {
	return st != nil && (path == base || path == base+".1" || st.Size() <= adminAuditRotateBytes)
}

var errAuditCapacity = errors.New("audit retention capacity exhausted")
var errAuditCustody = errors.New("audit archive custody unavailable")

type auditCatalog struct {
	Version        int      `json:"version"`
	Legacy         string   `json:"legacy_sha256,omitempty"`
	Seals          []string `json:"sealed_sha256"`
	Pending        string   `json:"pending_sha256,omitempty"`
	ExpansionFrom  string   `json:"expansion_from_sha256,omitempty"`
	ExpansionSeals int      `json:"expansion_from_seals,omitempty"`
	Digest         string   `json:"digest"`
}

func auditCatalogRaw(c auditCatalog) []byte {
	c.Digest = ""
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	c.Digest = hex.EncodeToString(sum[:])
	b, _ = json.Marshal(c)
	return append(b, '\n')
}
func auditSegmentPath(base string, i int) string {
	if i == 0 {
		return base
	}
	return fmt.Sprintf("%s.segment.%04d", base, i)
}
func (c auditCatalog) paths(base string) []string {
	p := []string{}
	if c.Legacy != "" {
		p = append(p, base+".1")
	}
	for i := 0; i <= len(c.Seals); i++ {
		p = append(p, auditSegmentPath(base, i))
	}
	return p
}
func (c auditCatalog) seal(base, path string) string {
	if path == base+".1" {
		return c.Legacy
	}
	for i, s := range c.Seals {
		if path == auditSegmentPath(base, i) {
			return s
		}
	}
	return ""
}
func auditLockRaw(lock *os.File, path string) ([]byte, error) {
	st, e := lock.Stat()
	named, n := os.Lstat(path + ".lock")
	if e != nil || n != nil || !sameAuditHistoryObservation(st, named) || !securityHistoryOwned(st) || st.Size() > auditCatalogBytes {
		return nil, errAuditCustody
	}
	b := make([]byte, st.Size())
	if len(b) > 0 {
		if _, e = lock.ReadAt(b, 0); e != nil {
			return nil, e
		}
	}
	after, e := lock.Stat()
	if e != nil || !sameAuditHistoryObservation(st, after) || !securityHistoryOwned(after) {
		return nil, errAuditCustody
	}
	named, n = os.Lstat(path + ".lock")
	if n != nil || !sameAuditHistoryObservation(after, named) || !securityHistoryOwned(named) {
		return nil, errAuditCustody
	}
	return b, nil
}
func writeAuditCatalog(lock *os.File, path string, old []byte, c auditCatalog) error {
	before, e := auditLockRaw(lock, path)
	if e != nil || !bytes.Equal(before, old) {
		return errAuditCustody
	}
	raw := auditCatalogRaw(c)
	n, e := lock.WriteAt(raw, 0)
	if e != nil {
		return e
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	if e = lock.Truncate(int64(len(raw))); e != nil {
		return e
	}
	if e = lock.Sync(); e != nil {
		return e
	}
	if e = syncDeliveryDir(filepath.Dir(path)); e != nil {
		return e
	}
	got, e := auditLockRaw(lock, path)
	if e != nil || !bytes.Equal(got, raw) {
		return errAuditCustody
	}
	return nil
}
func auditCatalogNames(base string, c auditCatalog) error {
	entries, e := os.ReadDir(filepath.Dir(base))
	if e != nil {
		return e
	}
	name := filepath.Base(base)
	want := map[string]bool{}
	for _, p := range c.paths(base) {
		want[filepath.Base(p)] = true
	}
	for _, entry := range entries {
		n := entry.Name()
		if n == name || n == name+".1" || strings.HasPrefix(n, name+".segment.") {
			if !want[n] {
				return errAuditCustody
			}
			delete(want, n)
		}
	}
	if len(want) != 0 {
		return errAuditCustody
	}
	return nil
}

// One bounded read verifies actual bytes, file identity and the seal, then
// exposes those same bytes to the caller's scanner. No path supplied by users.
func auditSegmentRead(ctx context.Context, path, seal string, strictTail bool, visit func([]byte) error) (os.FileInfo, string, error) {
	if ctx.Err() != nil {
		return nil, "", ctx.Err()
	}
	before, e := checkedAuditFile(path)
	if e != nil {
		return nil, "", e
	}
	f, e := openAuditHistorySegment(path)
	if e != nil {
		return nil, "", e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !sameAuditHistoryObservation(before, st) || !securityHistoryOwned(st) {
		return nil, "", errAuditCustody
	}
	if strictTail && st.Size() > 0 {
		var tail [1]byte
		if _, e = f.ReadAt(tail[:], st.Size()-1); e != nil || tail[0] != '\n' {
			return nil, "", errAuditCustody
		}
	}
	h := sha256.New()
	bounded := &io.LimitedReader{R: f, N: st.Size()}
	scan := bufio.NewScanner(io.TeeReader(bounded, h))
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		if visit != nil {
			if e = visit(scan.Bytes()); e != nil {
				return nil, "", e
			}
		}
	}
	if scan.Err() != nil || bounded.N != 0 {
		return nil, "", errAuditCustody
	}
	after, e := f.Stat()
	named, n := checkedAuditFile(path)
	if e != nil || n != nil || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(st, named) || !securityHistoryOwned(after) || !securityHistoryOwned(named) {
		return nil, "", errAuditCustody
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if seal != "" && seal != digest {
		return nil, "", errAuditCustody
	}
	return st, digest, nil
}
func decodeAuditCatalog(raw []byte) (auditCatalog, error) {
	var c auditCatalog
	if json.Unmarshal(raw, &c) != nil || !validAuditCapacityCatalog(c) || c.Seals == nil || len(c.Seals) >= c.segmentLimit() || !bytes.Equal(raw, auditCatalogRaw(c)) || (c.Legacy != "" && !scopeDigest(c.Legacy)) {
		return c, errAuditCustody
	}
	for _, s := range c.Seals {
		if !scopeDigest(s) {
			return c, errAuditCustody
		}
	}
	return c, nil
}

func openAuditCatalog(base string, lock *os.File, recovered *bool) (auditCatalog, error) {
	var c auditCatalog
	raw, e := auditLockRaw(lock, base)
	if e != nil {
		return c, e
	}
	if len(raw) > 0 {
		c, e = decodeAuditCatalog(raw)
		if e != nil {
			return c, e
		}
		if c.Pending != "" {
			if !scopeDigest(c.Pending) || len(c.Seals)+1 >= c.segmentLimit() {
				return c, errAuditCustody
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			committed, e := finishAuditRotation(ctx, base, lock, c)
			if e != nil {
				return c, e
			}
			*recovered = true
			return committed, nil
		}
		return c, auditCatalogNames(base, c)
	}
	c = auditCatalog{Version: 1, Seals: []string{}}
	// Reject unbound successors before any creation. A pristine legacy base may
	// be absent (old writer crashed after rename); preserve existing .1 as-is.
	entries, e := os.ReadDir(filepath.Dir(base))
	if e != nil {
		return c, e
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), filepath.Base(base)+".segment.") {
			return c, errAuditCustody
		}
	}
	if _, e = checkedAuditFile(base + ".1"); e == nil {
		var st os.FileInfo
		st, c.Legacy, e = auditSegmentRead(context.Background(), base+".1", "", false, nil)
		if e != nil || !syncAuditSegment(base+".1", st) {
			return c, errAuditCustody
		}
	} else if !os.IsNotExist(e) {
		return c, e
	}
	if _, e = checkedAuditFile(base); os.IsNotExist(e) {
		if e = createAuditSegment(base); e != nil {
			return c, e
		}
	} else if e != nil {
		return c, e
	}
	if e = auditCatalogNames(base, c); e != nil {
		return c, e
	}
	// Check the base before binding, including ownership and readable structure.
	if st, _, e := auditSegmentRead(context.Background(), base, "", false, nil); e != nil || !syncAuditSegment(base, st) {
		return c, errAuditCustody
	}
	return c, writeAuditCatalog(lock, base, nil, c)
}
func (a *auditLog) auditCatalogReady() error {
	if a.persistLock == nil || a.persistPath == "" {
		return errAuditCustody
	}
	raw, e := auditLockRaw(a.persistLock, a.persistPath)
	if e != nil || !bytes.Equal(raw, auditCatalogRaw(a.auditCatalog)) {
		return errAuditCustody
	}
	return auditCatalogNames(a.persistPath, a.auditCatalog)
}
func (a *auditLog) checkAuditSealedObservations() error {
	for path, prior := range a.auditSealed {
		st, e := checkedAuditFile(path)
		if e != nil || !sameAuditHistoryObservation(prior, st) || !securityHistoryOwned(st) {
			return errAuditCustody
		}
	}
	return nil
}
func (a *auditLog) activeAuditPath() string {
	return auditSegmentPath(a.persistPath, len(a.auditCatalog.Seals))
}
func (a *auditLog) rotateAudit() error {
	if len(a.auditCatalog.Seals)+1 >= a.auditCatalog.segmentLimit() {
		return errAuditCapacity
	}
	if e := a.auditCatalogReady(); e != nil {
		return e
	}
	if e := a.checkAuditSealedObservations(); e != nil {
		return e
	}
	old := a.activeAuditPath()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st, sha, e := auditSegmentRead(ctx, old, "", true, nil)
	if e != nil {
		return e
	}
	if !syncAuditSegment(old, st) {
		return errAuditCustody
	}
	// The durable intent binds the exact predecessor before any successor creation.
	pending := a.auditCatalog
	pending.Pending = sha
	if e = writeAuditCatalog(a.persistLock, a.persistPath, auditCatalogRaw(a.auditCatalog), pending); e != nil {
		return e
	}
	c, e := finishAuditRotation(ctx, a.persistPath, a.persistLock, pending)
	if e != nil {
		return e
	}

	a.auditCatalog = c
	a.auditSealed[old] = st
	if e = a.checkAuditSealedObservations(); e != nil {
		return e
	}
	return a.auditCatalogReady()
}

// The only admissible intermediate states are the exact old inventory or
// the exact old inventory plus a private, empty successor. Never reconstruct
// a missing committed segment or adopt an unbound R19 successor.
func finishAuditRotation(ctx context.Context, base string, lock *os.File, pending auditCatalog) (auditCatalog, error) {
	bad := errAuditCustody
	if !scopeDigest(pending.Pending) || len(pending.Seals)+1 >= pending.segmentLimit() {
		return pending, bad
	}
	old := pending
	old.Pending = ""
	next := auditSegmentPath(base, len(old.Seals)+1)
	committed := old
	committed.Seals = append(append([]string{}, old.Seals...), pending.Pending)
	raw, e := auditLockRaw(lock, base)
	if e != nil || !bytes.Equal(raw, auditCatalogRaw(pending)) {
		return pending, bad
	}
	_, e = os.Lstat(next)
	missing := os.IsNotExist(e)
	if missing {
		e = auditCatalogNames(base, old)
	} else if e == nil {
		e = auditCatalogNames(base, committed)
	}
	if e != nil {
		return pending, bad
	}
	observed := map[string]os.FileInfo{}
	for _, path := range old.paths(base) {
		seal := committed.seal(base, path)
		st, _, e := auditSegmentRead(ctx, path, seal, path == auditSegmentPath(base, len(old.Seals)), nil)
		if e != nil || !auditSegmentSizeOK(base, path, st) || !syncAuditSegment(path, st) {
			return pending, bad
		}
		observed[path] = st
	}
	if ctx.Err() != nil {
		return pending, ctx.Err()
	}
	if missing {
		if e = createAuditSegment(next); e != nil {
			return pending, e
		}
	}
	st, _, e := auditSegmentRead(ctx, next, "", true, nil)
	if e != nil || st.Size() != 0 || !syncAuditSegment(next, st) {
		return pending, bad
	}
	observed[next] = st
	if e = syncDeliveryDir(filepath.Dir(base)); e != nil {
		return pending, e
	}
	if e = auditCatalogNames(base, committed); e != nil {
		return pending, e
	}
	for path, prior := range observed {
		st, e := checkedAuditFile(path)
		if e != nil || !sameAuditHistoryObservation(prior, st) {
			return pending, bad
		}
	}
	if ctx.Err() != nil {
		return pending, ctx.Err()
	}
	if e = writeAuditCatalog(lock, base, raw, committed); e != nil {
		return pending, e
	}
	return committed, auditCatalogNames(base, committed)
}

// Caller holds persistMu. Results are provisional until every segment and
// the named catalog are verified at the end of the scan.
func (a *auditLog) scanAuditEvidence(ctx context.Context, strictTail bool, visit func(string, []byte) error, observe func(string, os.FileInfo)) error {
	if a.persistPath == "" || a.lastPersistError != "" {
		return errAuditCustody
	}
	if e := a.auditCatalogReady(); e != nil {
		return e
	}
	if e := a.checkAuditSealedObservations(); e != nil {
		return e
	}
	observed := map[string]os.FileInfo{}
	for _, p := range a.auditCatalog.paths(a.persistPath) {
		st, _, e := auditSegmentRead(ctx, p, a.auditCatalog.seal(a.persistPath, p), strictTail, func(line []byte) error { return visit(p, line) })
		if e != nil {
			return e
		}
		if !auditSegmentSizeOK(a.persistPath, p, st) {
			return errAuditCustody
		}
		observed[p] = st
		if observe != nil {
			observe(p, st)
		}
	}
	for p, prior := range observed {
		st, e := checkedAuditFile(p)
		if e != nil || !sameAuditHistoryObservation(prior, st) || !securityHistoryOwned(st) {
			return errAuditCustody
		}
	}
	if e := a.auditCatalogReady(); e != nil {
		return e
	}
	return ctx.Err()
}

func createAuditSegment(path string) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	e = f.Sync()
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return syncDeliveryDir(filepath.Dir(path))
}
func syncAuditSegment(path string, expected os.FileInfo) bool {
	f, e := openAuditHistorySegment(path)
	if e != nil {
		return false
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !sameAuditHistoryObservation(expected, st) || !securityHistoryOwned(st) || f.Sync() != nil {
		return false
	}
	named, e := os.Lstat(path)
	return e == nil && sameAuditHistoryObservation(st, named) && securityHistoryOwned(named)
}
func sameAuditHistoryObservation(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Mode() == b.Mode() && b.Mode().IsRegular() && b.Mode().Perm() == 0600 && deliverySingleLink(b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// Confirm the exact newly appended bytes, through the already-open descriptor,
// before publishing an in-memory index or a terminal result. The callers own
// their existing persistence lock and have already fsynced the append. This is
// a bounded local observation, not protection against a hostile privileged writer.
func observeExactAppend(f *os.File, path string, before os.FileInfo, raw []byte) (os.FileInfo, error) {
	if f == nil || !validSecurityHistoryFile(before) || len(raw) == 0 || len(raw) > adminAuditRecordBytes {
		return nil, errAuditCustody
	}
	after, err := f.Stat()
	named, nameErr := os.Lstat(path)
	if err != nil || nameErr != nil || !validSecurityHistoryFile(after) || !validSecurityHistoryFile(named) || !os.SameFile(before, after) || after.Size() != before.Size()+int64(len(raw)) || !sameAuditHistoryObservation(after, named) {
		return nil, errAuditCustody
	}
	observed := make([]byte, len(raw))
	n, err := f.ReadAt(observed, before.Size())
	if err != nil || n != len(raw) || !bytes.Equal(observed, raw) {
		return nil, errAuditCustody
	}
	end, err := f.Stat()
	named, nameErr = os.Lstat(path)
	if err != nil || nameErr != nil || !validSecurityHistoryFile(end) || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(after, end) || !sameAuditHistoryObservation(end, named) {
		return nil, errAuditCustody
	}
	return end, nil
}

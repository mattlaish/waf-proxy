package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Local, bounded operational metadata only. The existing journal and its
// lock remain authoritative; clock code never mutates event evidence.
const historyClockMarker = "retention-clock-v1\n"
const historyClockFile = "retention-clock.v1"
const historyClockMax = 160

type historyVisibilityClock struct {
	path      string
	observed  os.FileInfo
	high      time.Time
	uncertain bool
}

func historyClockBytes(t time.Time) []byte {
	value := "unobserved"
	if !t.IsZero() {
		value = t.UTC().Format(time.RFC3339Nano)
	}
	sum := sha256.Sum256([]byte(value))
	return []byte(value + "\n" + hex.EncodeToString(sum[:]) + "\n")
}

func readHistoryClock(path string) (time.Time, os.FileInfo, error) {
	f, err := openAuditHistorySegment(path)
	if err != nil {
		return time.Time{}, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !validSecurityHistoryFile(st) || st.Size() > historyClockMax {
		return time.Time{}, nil, errSecurityHistory
	}
	raw, err := io.ReadAll(io.LimitReader(f, historyClockMax+1))
	if err != nil || int64(len(raw)) != st.Size() {
		return time.Time{}, nil, errSecurityHistory
	}
	after, err := f.Stat()
	named, e := os.Lstat(path)
	if err != nil || e != nil || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(after, named) {
		return time.Time{}, nil, errSecurityHistory
	}
	var t time.Time
	if !bytes.Equal(raw, historyClockBytes(t)) {
		i := bytes.IndexByte(raw, '\n')
		if i < 0 {
			return t, nil, errSecurityHistory
		}
		t, err = time.Parse(time.RFC3339Nano, string(raw[:i]))
		if err != nil || t.IsZero() || !bytes.Equal(raw, historyClockBytes(t)) {
			return time.Time{}, nil, errSecurityHistory
		}
	}
	return t, st, nil
}

func (h *securityHistory) clockMarker() (string, error) {
	if !h.ownsLock() {
		return "", errSecurityHistory
	}
	st, err := h.lock.Stat()
	if err != nil || st.Size() > int64(len(historyV2Marker(securityHistorySegments-1, 0))+len(retentionBoundMarker)+len(receiptMarker)+len(receiptCustodyMarker)) {
		return "", errSecurityHistory
	}
	raw := make([]byte, st.Size())
	if len(raw) > 0 {
		if _, err = h.lock.ReadAt(raw, 0); err != nil {
			return "", err
		}
	}
	base := string(raw)
	custodyBound := strings.HasSuffix(base, receiptCustodyMarker)
	if custodyBound {
		base = strings.TrimSuffix(base, receiptCustodyMarker)
	}
	receiptBound := strings.HasSuffix(base, receiptMarker)
	if receiptBound {
		base = strings.TrimSuffix(base, receiptMarker)
	}
	bound := strings.HasSuffix(base, retentionBoundMarker)
	if bound {
		base = strings.TrimSuffix(base, retentionBoundMarker)
	}
	if custodyBound && !receiptBound || receiptBound && !bound || h.markerKnown && (bound != h.governanceBound || receiptBound != h.receiptBound || custodyBound != h.receiptCustodyBound) {
		return "", errSecurityHistory
	}
	if bound && base == "" {
		return "", errSecurityHistory
	}
	_, _, valid := historyParseMarker(base)
	if !h.ownsLock() || (len(raw) != 0 && !valid) {
		return "", errSecurityHistory
	}
	h.governanceBound, h.markerKnown, h.receiptBound, h.receiptCustodyBound = bound, true, receiptBound, custodyBound
	return base, nil
}

// R6 had a zero-length lock. Initialize a sentinel before marking the lock;
// an interrupted initial creation can be resumed only with the exact sentinel.
// Once marked, a missing checkpoint is never recreated.
func (h *securityHistory) initVisibilityClock() error {
	marker, err := h.clockMarker()
	if err != nil {
		return err
	}
	p := filepath.Join(filepath.Dir(h.path), historyClockFile)
	high, st, err := readHistoryClock(p)
	if marker == "" && os.IsNotExist(err) {
		f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		raw := historyClockBytes(time.Time{})
		n, e := f.Write(raw)
		if e == nil && n != len(raw) {
			e = io.ErrShortWrite
		}
		if e == nil {
			e = f.Sync()
		}
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		if e = syncDeliveryDir(filepath.Dir(p)); e != nil {
			return e
		}
		high, st, err = readHistoryClock(p)
	}
	if err != nil || (marker == "" && !high.IsZero()) {
		return errSecurityHistory
	}
	if marker == "" {
		// Also sync an existing sentinel left by interrupted initialization.
		f, e := openAuditHistorySegment(p)
		if e != nil {
			return e
		}
		fs, e := f.Stat()
		if e == nil && !sameAuditHistoryObservation(st, fs) {
			e = errSecurityHistory
		}
		if e == nil {
			e = f.Sync()
		}
		ce := f.Close()
		if e != nil {
			return e
		}
		if ce != nil {
			return ce
		}
		if e = syncDeliveryDir(filepath.Dir(p)); e != nil {
			return e
		}
		n, e := h.lock.WriteAt([]byte(historyClockMarker), 0)
		if e != nil || n != len(historyClockMarker) {
			return errSecurityHistory
		}
		if e = h.lock.Sync(); e != nil {
			return e
		}
	}
	if marker, err = h.clockMarker(); err != nil || marker != h.expectedArchiveMarker() {
		return errSecurityHistory
	}
	h.clock = historyVisibilityClock{path: p, observed: st, high: high}
	return h.checkVisibilityClock()
}

func (h *securityHistory) checkVisibilityClock() error {
	c := &h.clock
	if c.uncertain {
		return errSecurityHistory
	}
	marker, err := h.clockMarker()
	if err != nil || marker != h.expectedArchiveMarker() {
		c.uncertain = true
		return errSecurityHistory
	}
	high, st, err := readHistoryClock(c.path)
	if err != nil || !high.Equal(c.high) || !sameAuditHistoryObservation(c.observed, st) {
		c.uncertain = true
		return errSecurityHistory
	}
	return nil
}

// Caller holds h.mu. A search may only publish after its observed time is
// durably checkpointed. No new query can make already-expired rows visible
// using an older wall time, including after normal restart.
func (h *securityHistory) advanceVisibilityClock(now time.Time) error {
	c := &h.clock
	now = now.UTC()
	if now.IsZero() || now.Year() < 1 || now.Year() > 9999 || now.Before(c.high) || h.checkVisibilityClock() != nil {
		return errSecurityHistory
	}
	if now.Equal(c.high) {
		return nil
	}
	// Atomic replace of clock metadata only. Any uncertain commit blocks later
	// search until restart validation; no in-process retry or evidence repair.
	c.uncertain = true
	f, err := os.CreateTemp(filepath.Dir(c.path), ".retention-clock-")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp) // only our temporary metadata, never journal evidence
	raw := historyClockBytes(now)
	n, err := f.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err != nil {
		return err
	}
	if ce != nil {
		return ce
	}
	// Verify previous checkpoint and lock immediately before replacement.
	high, st, err := readHistoryClock(c.path)
	marker, e := h.clockMarker()
	if err != nil || e != nil || marker != h.expectedArchiveMarker() || !high.Equal(c.high) || !sameAuditHistoryObservation(c.observed, st) {
		return errSecurityHistory
	}
	staged, stageInfo, err := readHistoryClock(temp)
	if err != nil || !staged.Equal(now) {
		return errSecurityHistory
	}
	if err = os.Rename(temp, c.path); err != nil {
		return err
	}
	if err = syncDeliveryDir(filepath.Dir(c.path)); err != nil {
		return err
	}
	high, st, err = readHistoryClock(c.path)
	if err != nil || !high.Equal(now) || !sameAuditHistoryObservation(stageInfo, st) {
		return errSecurityHistory
	}
	c.high, c.observed, c.uncertain = high, st, false
	return h.checkVisibilityClock()
}

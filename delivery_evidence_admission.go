package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Evidence admission is never permission to resume a restored queue. An
// attempt can reach a receiver before the worker persists its outcome, even
// when Attempts is zero. The bounded Recent list is not a replay ledger.
type deliveryEvidence struct {
	ActiveIncidents            int    `json:"active_incidents"`
	IncidentConfigured         bool   `json:"incident_configured"`
	PendingUncertain           int    `json:"pending_uncertain"`
	PendingRetried             int    `json:"pending_retried"`
	PendingExpiredAtCheck      int    `json:"pending_expired_at_check"`
	RetainedAccepted           int    `json:"retained_accepted"`
	RetainedRefused            int    `json:"retained_refused"`
	RetainedExpired            int    `json:"retained_expired"`
	RetainedReceiverAssertions int    `json:"retained_receiver_assertions"`
	TransportAccepted          uint64 `json:"transport_accepted"`
	TerminalRefused            uint64 `json:"terminal_refused"`
	Expired                    uint64 `json:"expired"`
	ReceiverAssertions         uint64 `json:"receiver_assertions"`
	Replay                     string `json:"replay"`
	ReceiverPersistence        string `json:"receiver_persistence"`
}

func evidencePrivateDir(path string) bool {
	st, e := os.Lstat(path)
	return e == nil && st.IsDir() && st.Mode().Perm() == 0700 && securityHistoryOwned(st)
}

// Caller holds all four offline locks. No initialization, cleanup, expiry,
// dequeue, commit, configuration binding or network calls.
func verifyDeliveryEvidence(root string, il, ol *os.File, now time.Time) (deliveryEvidence, error) {
	fail := func() (deliveryEvidence, error) { return deliveryEvidence{}, errEvidenceAdmission }
	id := filepath.Join(root, "active-incidents")
	od := filepath.Join(root, "notification-outbox")
	if !evidencePrivateDir(id) || !evidencePrivateDir(od) || evidenceExactNames(id, map[string]bool{"incident.lock": true, "active.v1": true}) != nil || evidenceExactNames(od, map[string]bool{"outbox.lock": true, "state.json": true}) != nil {
		return fail()
	}
	idInfo, ie := os.Lstat(id)
	odInfo, oe := os.Lstat(od)
	if ie != nil || oe != nil || !idInfo.IsDir() || !odInfo.IsDir() || idInfo.Mode().Perm() != 0700 || odInfo.Mode().Perm() != 0700 || !securityHistoryOwned(idInfo) || !securityHistoryOwned(odInfo) {
		return fail()
	}
	lockOK := func(f *os.File, p string) bool {
		a, e := f.Stat()
		b, n := os.Lstat(p)
		return e == nil && n == nil && validSecurityHistoryFile(a) && validSecurityHistoryFile(b) && a.Size() == 0 && sameAuditHistoryObservation(a, b)
	}
	if !lockOK(il, filepath.Join(id, "incident.lock")) || !lockOK(ol, filepath.Join(od, "outbox.lock")) {
		return fail()
	}
	ip := filepath.Join(id, "active.v1")
	inc, obs, e := readIncidentCheckpoint(ip)
	if e != nil || inc.High.After(now) {
		return fail()
	}
	incidentRaw, e := encodeIncidentCheckpoint(inc)
	if e != nil {
		return fail()
	}
	path := filepath.Join(od, "state.json")
	f, e := openAuditHistorySegment(path)
	if e != nil {
		return fail()
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !validSecurityHistoryFile(st) || st.Size() > outboxFileBytes {
		return fail()
	}
	raw, e := io.ReadAll(io.LimitReader(f, outboxFileBytes+1))
	if e != nil || int64(len(raw)) != st.Size() {
		return fail()
	}
	s, e := decodeOutbox(raw)
	if e != nil || validateCommittedOutboxState(s) != nil {
		return fail()
	}
	canonical, e := encodeOutbox(s)
	if e != nil || !bytes.Equal(canonical, raw) {
		return fail()
	}
	v := deliveryEvidence{ActiveIncidents: len(inc.Active), IncidentConfigured: inc.Config != "", PendingUncertain: len(s.Records), TransportAccepted: s.Sent, TerminalRefused: s.Terminal, Expired: s.Expired, ReceiverAssertions: s.ReceiverAssertions, Replay: "prohibited", ReceiverPersistence: "not_independently_verified"}
	seen := map[string]bool{}
	for _, r := range s.Records {
		if seen[r.EventID] || r.Created.After(now) || r.Next.Before(r.Created) || !validIncidentDigest(r.Policy) {
			return fail()
		}
		seen[r.EventID] = true
		if r.Attempts > 0 {
			v.PendingRetried++
		}
		if !now.Before(r.Created.Add(outboxTTL)) {
			v.PendingExpiredAtCheck++
		}
	}
	for _, r := range s.Recent {
		if seen[r.EventID] || r.At.After(now) {
			return fail()
		}
		seen[r.EventID] = true
		switch r.Status {
		case "transport_accepted":
			v.RetainedAccepted++
		case "terminal_refused":
			v.RetainedRefused++
		case "expired":
			v.RetainedExpired++
		}
		if r.Receipt != nil {
			v.RetainedReceiverAssertions++
		}
	}
	if uint64(v.RetainedAccepted) > s.Sent || uint64(v.RetainedRefused) > s.Terminal || uint64(v.RetainedExpired) > s.Expired || uint64(v.RetainedReceiverAssertions) > s.ReceiverAssertions {
		return fail()
	}
	// The final check observes content again, not just size/mtime. Both
	// snapshots remain independently observed; this is not a global fence.
	if _, e := f.Seek(0, io.SeekStart); e != nil {
		return fail()
	}
	finalRaw, re := io.ReadAll(io.LimitReader(f, outboxFileBytes+1))
	after, e := f.Stat()
	named, n := os.Lstat(path)
	finalIncident, iobs, ierr := readIncidentCheckpoint(ip)
	idAfter, ie := os.Lstat(id)
	odAfter, oe := os.Lstat(od)
	if re != nil || !bytes.Equal(raw, finalRaw) || e != nil || n != nil || ierr != nil || !incidentCheckpointMatches(finalIncident, incidentRaw) || !validSecurityHistoryFile(after) || !validSecurityHistoryFile(named) || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(st, named) || !sameAuditHistoryObservation(obs, iobs) || ie != nil || oe != nil || !idAfter.IsDir() || !odAfter.IsDir() || idAfter.Mode().Perm() != 0700 || odAfter.Mode().Perm() != 0700 || !securityHistoryOwned(idAfter) || !securityHistoryOwned(odAfter) || !os.SameFile(idInfo, idAfter) || !os.SameFile(odInfo, odAfter) || !lockOK(il, filepath.Join(id, "incident.lock")) || !lockOK(ol, filepath.Join(od, "outbox.lock")) || evidenceExactNames(id, map[string]bool{"incident.lock": true, "active.v1": true}) != nil || evidenceExactNames(od, map[string]bool{"outbox.lock": true, "state.json": true}) != nil {
		return fail()
	}
	return v, nil
}

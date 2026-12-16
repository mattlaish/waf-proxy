package main

// A retained typed peer receipt and its independent Admin Audit row are
// different authorities. Bind the original evidence without manufacturing a
// receipt, dispatching a transaction, or treating history as live convergence.
import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func haPeerOriginalAuditExpectations(rec haPeerRecord) ([]haPeerAuditExpectation, bool) {
	t := rec.Terminal
	if t == nil {
		return nil, false
	}
	var expect []haPeerAuditExpectation
	actor := "system:ha_peer"
	detail := haPeerAuditDetail(rec)
	switch rec.Reservation.Direction {
	case "sender":
		switch t.State {
		case "confirmed", "peer_predecessor":
			if rec.Attempt == nil || !validHADigest(t.ReceiptSHA) {
				return nil, false
			}
			detail += " receipt=" + t.ReceiptSHA
		case "not_dispatched":
			if rec.Attempt != nil {
				return nil, false
			}
		default:
			return nil, false
		}
	case "receiver":
		if rec.Attempt == nil {
			return nil, false
		}
		actor = haPeerAuditActor(rec.Reservation.Proof)
		expect = append(expect, haPeerAuditExpectation{rec.Attempt.AuditEventID, actor, "ha_peer.intent", detail})
		switch t.State {
		case "applied", "reconciled_applied":
		case "reconciled_predecessor":
			actor = t.DispositionActor
			in := haPeerDispositionInput{ID: rec.Reservation.Proof.ID, ReservationSHA: rec.ReservationSHA,
				BaseSHA: rec.Reservation.Proof.BaseDigest, Ticket: t.DispositionTicket, Reason: t.DispositionReason}
			detail += " disposition=" + haPeerHash(in)
		default:
			return nil, false
		}
	default:
		return nil, false
	}
	expect = append(expect, haPeerAuditExpectation{t.AuditEventID, actor, "ha_peer." + t.State, detail})
	return expect, true
}

func haPeerCompletedAuditExpectations(rec haPeerRecord) ([]haPeerAuditExpectation, bool) {
	expect, ok := haPeerOriginalAuditExpectations(rec)
	if !ok {
		return nil, false
	}
	if term := rec.RejoinTerminal; term != nil {
		if rec.Reservation.Direction == "receiver" {
			in := rec.RejoinIntent
			if in == nil {
				return nil, false
			}
			expect = append(expect, haPeerAuditExpectation{in.AuditEventID, in.Plan.Actor, "ha_peer.rejoin.intent", haPeerRejoinAuditDetail(*in)},
				haPeerAuditExpectation{term.AuditEventID, term.Actor, "ha_peer." + term.State, haPeerRejoinAuditDetail(*in)})
		} else {
			if term.Confirmation == nil {
				return nil, false
			}
			o := term.Confirmation.Remote
			detail := fmt.Sprintf("transaction=%s repair=%s approval=%s peer_receipt=%s", o.ID, o.RepairID, term.ConfirmationSHA, o.RepairTerminalSHA)
			expect = append(expect, haPeerAuditExpectation{term.AuditEventID, term.Actor, "ha_peer.rejoin_confirmed", detail})
		}
	}
	return expect, true
}

// Caller holds the existing Audit custody lock. One bounded scan checks all
// expected IDs, including duplicates in unrelated rows. The offline consumer
// never fsyncs, opens a writer, or changes an evidence file.
func haPeerScanAuditBindings(ctx context.Context, a *auditLog, expect []haPeerAuditExpectation, syncLive bool) bool {
	if a == nil || len(expect) == 0 || len(expect) > 4*haPeerMaxTransactions {
		return false
	}
	wanted := make(map[string]haPeerAuditExpectation, len(expect))
	for _, x := range expect {
		if !validDeliveryEventID(x.event) || wanted[x.event].event != "" {
			return false
		}
		wanted[x.event] = x
	}
	found := map[string]string{}
	observed := map[string]os.FileInfo{}
	e := a.scanAuditEvidence(ctx, true, func(path string, raw []byte) error {
		var row auditEntry
		if json.Unmarshal(raw, &row) != nil {
			return errHAPeerState
		}
		x, ok := wanted[row.EventID]
		if !ok {
			return nil
		}
		canonical, err := json.Marshal(row)
		if err != nil || !bytes.Equal(canonical, raw) || found[row.EventID] != "" || !row.Durable || row.Truncated ||
			row.User != x.actor || row.Action != x.action || row.Detail != x.detail {
			return errHAPeerState
		}
		found[row.EventID] = path
		return nil
	}, func(path string, st os.FileInfo) { observed[path] = st })
	if e != nil || len(found) != len(wanted) {
		return false
	}
	if syncLive {
		paths := map[string]bool{}
		for _, path := range found {
			if !paths[path] && (!syncAuditSegment(path, observed[path]) || syncDeliveryDir(filepath.Dir(path)) != nil) {
				return false
			}
			paths[path] = true
		}
	}
	return ctx.Err() == nil
}

func (a *adminServer) haPeerCompletedAudit(ctx context.Context, rec haPeerRecord) bool {
	expect, ok := haPeerCompletedAuditExpectations(rec)
	return ok && haPeerRejoinAuditSet(ctx, a.audit, expect)
}

// Captured-image compatibility only, using two inherited directory paths
// from the existing pinned-target caller. No initialization or repair.
func verifyPackageHAAuditDirs(arg string) error {
	configDir, evidenceDir, ok := strings.Cut(arg, ":")
	if !ok || strings.Contains(evidenceDir, ":") || !filepath.IsAbs(configDir) || !filepath.IsAbs(evidenceDir) {
		return errHAPeerState
	}
	if verifyPackageHAPeerDir(configDir) != nil {
		return errHAPeerState
	}
	j := &reviewJournal{dir: filepath.Join(configDir, "config.json.policy-review")}
	records, err := j.readHAPeerRecords()
	if err != nil || len(records) == 0 {
		return errHAPeerState
	}
	expect := make([]haPeerAuditExpectation, 0, len(records)*2)
	for _, rec := range records {
		if haPeerFenceHeld(rec) {
			return errHAPeerState
		}
		rows, ok := haPeerCompletedAuditExpectations(rec)
		if !ok {
			return errHAPeerState
		}
		expect = append(expect, rows...)
	}
	base := filepath.Join(evidenceDir, "admin-audit.jsonl")
	lock, err := lockExistingEvidence(base + ".lock")
	if err != nil {
		return errHAPeerState
	}
	defer lock.Close()
	raw, err := auditLockRaw(lock, base)
	if err != nil {
		return errHAPeerState
	}
	cat, err := decodeAuditCatalog(raw)
	if err != nil || cat.Pending != "" {
		return errHAPeerState
	}
	a := &auditLog{persistPath: base, persistLock: lock, auditCatalog: cat}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if !haPeerScanAuditBindings(ctx, a, expect, false) {
		return errHAPeerState
	}
	// Ensure the typed records have not changed while independently reading Audit.
	again, err := j.readHAPeerRecords()
	if err != nil || len(again) != len(records) {
		return errHAPeerState
	}
	for id, before := range records {
		after, ok := again[id]
		if !ok || before.ReservationSHA != after.ReservationSHA || before.AttemptSHA != after.AttemptSHA || before.TerminalSHA != after.TerminalSHA ||
			before.RejoinIntentSHA != after.RejoinIntentSHA || before.RejoinTerminalSHA != after.RejoinTerminalSHA {
			return errHAPeerState
		}
	}
	return nil
}

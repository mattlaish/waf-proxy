package main

// A rejoin is a separate, explicitly confirmed operation over a retained
// conflict. It never replaces the original terminal or grants traffic
// ownership. Both nodes retain their own exact, audited recovery receipt.
import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

type haPeerRejoinObservation struct {
	ID                      string `json:"transaction_id"`
	Version                 int    `json:"projection_version"`
	Role                    string `json:"role"`
	Node                    string `json:"node_id"`
	Peer                    string `json:"peer_node_id"`
	ProofSHA                string `json:"proof_sha256"`
	OutcomeSHA              string `json:"origin_outcome_sha256"`
	ReservationSHA          string `json:"reservation_sha256"`
	TerminalSHA             string `json:"original_terminal_sha256"`
	State                   string `json:"original_state"`
	ConflictReceiptSHA      string `json:"conflict_receipt_sha256,omitempty"`
	CurrentSHA              string `json:"current_sha256"`
	RepairID                string `json:"repair_id,omitempty"`
	RepairPlanSHA           string `json:"repair_plan_sha256,omitempty"`
	RepairIntentSHA         string `json:"repair_intent_sha256,omitempty"`
	RepairTerminalSHA       string `json:"repair_terminal_sha256,omitempty"`
	RepairSourceTerminalSHA string `json:"repair_source_terminal_sha256,omitempty"`
}

type haPeerRejoinInput struct {
	ID             string `json:"transaction_id"`
	ReservationSHA string `json:"reservation_sha256"`
	TerminalSHA    string `json:"original_terminal_sha256"`
	Ticket         string `json:"ticket"`
	Reason         string `json:"reason"`
	PlanSHA        string `json:"plan_sha256,omitempty"`
}
type haPeerRejoinPlan struct {
	Input          haPeerRejoinInput       `json:"input"`
	Actor          string                  `json:"actor"`
	Role           string                  `json:"role"`
	LocalBaseSHA   string                  `json:"local_base_sha256"`
	LocalTargetSHA string                  `json:"local_target_sha256"`
	Remote         haPeerRejoinObservation `json:"remote"`
}
type haPeerRejoinIntent struct {
	ID           string           `json:"repair_id"`
	Plan         haPeerRejoinPlan `json:"plan"`
	PlanSHA      string           `json:"plan_sha256"`
	AuditEventID string           `json:"intent_event_id"`
	At           time.Time        `json:"at"`
}
type haPeerRejoinTerminal struct {
	ID                          string            `json:"repair_id"`
	PlanSHA                     string            `json:"plan_sha256"`
	OriginalTerminalSHA         string            `json:"original_terminal_sha256"`
	SourceTerminalSHA           string            `json:"source_terminal_sha256"`
	ReceiverOriginalTerminalSHA string            `json:"receiver_original_terminal_sha256"`
	ReceiverIntentSHA           string            `json:"receiver_intent_sha256"`
	ReceiverRepairSHA           string            `json:"receiver_repair_sha256,omitempty"`
	Actor                       string            `json:"actor"`
	Confirmation                *haPeerRejoinPlan `json:"confirmation,omitempty"`
	ConfirmationSHA             string            `json:"confirmation_sha256,omitempty"`
	State                       string            `json:"state"`
	AuditEventID                string            `json:"terminal_event_id"`
	At                          time.Time         `json:"at"`
}

func haPeerFenceHeld(rec haPeerRecord) bool {
	return rec.Terminal == nil || (haPeerDivergent(rec) && rec.RejoinTerminal == nil)
}
func haPeerRecordMetadataBudget(rec haPeerRecord) int64 {
	n := int64(3 * haPeerMaxRecord)
	if rec.RejoinIntent != nil || rec.RejoinTerminal != nil {
		n += 2 * haPeerMaxRecord
	}
	return n
}
func haPeerTransactionSlots(records map[string]haPeerRecord) int {
	n := len(records)
	for _, rec := range records {
		if rec.RejoinIntent != nil || rec.RejoinTerminal != nil {
			n++
		}
	}
	return n
}
func (j *reviewJournal) haPeerRejoinCapacity(records map[string]haPeerRecord) bool {
	if haPeerTransactionSlots(records) >= haPeerMaxTransactions {
		return false
	}
	budget := int64(2 * haPeerMaxRecord)
	for id, rec := range records {
		st, err := os.Lstat(filepath.Join(j.peerDir(), id+".payload.json"))
		if err != nil {
			return false
		}
		budget += st.Size() + haPeerRecordMetadataBudget(rec)
	}
	return budget <= haPeerMaxBytes
}

func (in haPeerRejoinInput) valid() bool {
	return validDeliveryEventID(in.ID) && validHADigest(in.ReservationSHA) &&
		validHADigest(in.TerminalSHA) && validReviewReason(in.Ticket, in.Reason) &&
		(in.PlanSHA == "" || validHADigest(in.PlanSHA))
}
func haPeerRejoinRemoteMatches(rec haPeerRecord, o haPeerRejoinObservation, role string) bool {
	if !haPeerDivergent(rec) || rec.Attempt == nil {
		return false
	}
	p := rec.Reservation.Proof
	if o.ID != p.ID || o.Version != p.Version || o.ProofSHA != haPeerHash(p) ||
		o.OutcomeSHA != rec.Attempt.OriginOutcomeSHA || o.CurrentSHA != p.TargetDigest ||
		!validHADigest(o.ReservationSHA) || !validHADigest(o.TerminalSHA) {
		return false
	}
	if role == "secondary" {
		return rec.Reservation.Direction == "receiver" && o.Role == "primary" &&
			o.Node == p.Source && o.Peer == p.Target && o.State == "peer_predecessor" &&
			o.ConflictReceiptSHA == rec.TerminalSHA &&
			o.RepairID == "" && o.RepairPlanSHA == "" && o.RepairIntentSHA == "" &&
			o.RepairTerminalSHA == "" && o.RepairSourceTerminalSHA == ""
	}
	return role == "primary" && rec.Reservation.Direction == "sender" && o.Role == "secondary" &&
		o.Node == p.Target && o.Peer == p.Source && o.State == "reconciled_predecessor" &&
		o.TerminalSHA == rec.Terminal.ReceiptSHA && o.ConflictReceiptSHA == "" &&
		validDeliveryEventID(o.RepairID) && o.RepairID != p.ID &&
		validHADigest(o.RepairPlanSHA) && validHADigest(o.RepairIntentSHA) &&
		validHADigest(o.RepairTerminalSHA) && o.RepairSourceTerminalSHA == rec.TerminalSHA
}
func haPeerRejoinPlanValid(rec haPeerRecord, plan haPeerRejoinPlan) bool {
	return plan.Input.valid() && plan.Input.PlanSHA == "" && plan.Input.ID == rec.Reservation.Proof.ID &&
		plan.Input.ReservationSHA == rec.ReservationSHA && plan.Input.TerminalSHA == rec.TerminalSHA &&
		haPeerMethod(plan.Actor) != "" && len(plan.Actor) <= 256 &&
		plan.LocalBaseSHA == rec.Reservation.LocalBase && plan.LocalTargetSHA == rec.Reservation.LocalTarget &&
		haPeerRejoinRemoteMatches(rec, plan.Remote, plan.Role)
}
func (j *reviewJournal) readHAPeerRejoin(rec *haPeerRecord, names map[string]bool) error {
	if !haPeerDivergent(*rec) || rec.Attempt == nil {
		return errHAPeerState
	}
	id := rec.Reservation.Proof.ID
	if names["rejoin-intent.json"] {
		var in haPeerRejoinIntent
		b, e := j.peerRead(id, "rejoin-intent", &in, haPeerMaxRecord)
		if e != nil || rec.Reservation.Direction != "receiver" || in.Plan.Role != "secondary" ||
			!validDeliveryEventID(in.ID) || in.ID == id || !validDeliveryEventID(in.AuditEventID) ||
			in.AuditEventID == rec.Attempt.AuditEventID || in.AuditEventID == rec.Terminal.AuditEventID ||
			in.At.IsZero() || in.At.Before(rec.Terminal.At) ||
			!haPeerRejoinPlanValid(*rec, in.Plan) || in.PlanSHA != haPeerHash(in.Plan) {
			return errHAPeerState
		}
		rec.RejoinIntent, rec.RejoinIntentSHA = &in, reviewHash(b)
	}
	if names["rejoin-terminal.json"] {
		var term haPeerRejoinTerminal
		b, e := j.peerRead(id, "rejoin-terminal", &term, haPeerMaxRecord)
		if e != nil || !validDeliveryEventID(term.ID) || term.ID == id ||
			!validDeliveryEventID(term.AuditEventID) || term.AuditEventID == rec.Terminal.AuditEventID ||
			term.At.IsZero() || term.At.Before(rec.Terminal.At) ||
			term.OriginalTerminalSHA != rec.TerminalSHA || !validHADigest(term.PlanSHA) ||
			!validHADigest(term.SourceTerminalSHA) || !validHADigest(term.ReceiverIntentSHA) ||
			haPeerMethod(term.Actor) == "" || len(term.Actor) > 256 {
			return errHAPeerState
		}
		if rec.Reservation.Direction == "receiver" {
			in := rec.RejoinIntent
			if in == nil || term.ID != in.ID || term.PlanSHA != in.PlanSHA ||
				term.Actor != in.Plan.Actor || term.SourceTerminalSHA != in.Plan.Remote.TerminalSHA ||
				term.ReceiverOriginalTerminalSHA != rec.TerminalSHA || term.ReceiverIntentSHA != rec.RejoinIntentSHA ||
				term.ReceiverRepairSHA != "" || term.Confirmation != nil || term.ConfirmationSHA != "" ||
				term.AuditEventID == in.AuditEventID ||
				term.AuditEventID == rec.Attempt.AuditEventID || term.At.Before(in.At) ||
				(term.State != "rejoin_applied" && term.State != "rejoin_reconciled_applied") {
				return errHAPeerState
			}
		} else {
			c := term.Confirmation
			if rec.RejoinIntent != nil || term.State != "rejoin_confirmed" || c == nil ||
				c.Role != "primary" || c.Actor != term.Actor || !haPeerRejoinPlanValid(*rec, *c) ||
				term.ConfirmationSHA != haPeerHash(*c) || term.SourceTerminalSHA != rec.TerminalSHA ||
				term.ReceiverOriginalTerminalSHA != rec.Terminal.ReceiptSHA ||
				term.ID != c.Remote.RepairID || term.PlanSHA != c.Remote.RepairPlanSHA ||
				term.ReceiverIntentSHA != c.Remote.RepairIntentSHA || term.ReceiverRepairSHA != c.Remote.RepairTerminalSHA {
				return errHAPeerState
			}
		}
		rec.RejoinTerminal, rec.RejoinTerminalSHA = &term, reviewHash(b)
	}
	return nil
}

// Current observations are deliberately sampled, not distributed locks or
// future convergence promises. Caller serializes local Apply.
func (a *adminServer) haPeerRejoinLocal(rt *runtimeState, j *reviewJournal, id string) (haPeerRejoinObservation, haPeerRecord, map[string]haPeerRecord, error) {
	var o haPeerRejoinObservation
	var rec haPeerRecord
	if rt == nil || !a.haPeerReady(rt.cfg.HA) || j.checkRecordsExcept("") != nil {
		return o, rec, nil, errHAPeerState
	}
	records, e := j.readHAPeerRecords()
	if e != nil {
		return o, rec, nil, e
	}
	rec, ok := records[id]
	if !ok || !haPeerDivergent(rec) || rec.Attempt == nil || !j.confirmHAPeerRecord(rec) {
		return o, rec, nil, errHAPeerState
	}
	for other, x := range records {
		if other != id && haPeerFenceHeld(x) {
			return o, rec, nil, errHAPeerState
		}
	}
	p, c := rec.Reservation.Proof, rt.cfg.HA
	current := haPeerCurrent(rt, p.Version)
	expected := rec.Reservation.LocalTarget
	if c.Role == "primary" {
		if rec.Reservation.Direction != "sender" || p.Source != c.NodeID || p.Target != c.PeerNodeID ||
			current != p.TargetDigest {
			return o, rec, nil, errHAPeerState
		}
	} else {
		if rec.Reservation.Direction != "receiver" || p.Target != c.NodeID || p.Source != c.PeerNodeID {
			return o, rec, nil, errHAPeerState
		}
		if current == p.BaseDigest && rec.RejoinTerminal == nil {
			expected = rec.Reservation.LocalBase
		} else if current != p.TargetDigest || rec.RejoinIntent == nil {
			return o, rec, nil, errHAPeerState
		}
	}
	if !confirmReviewConfig(a.srv.configPath, rt.cfg, expected) {
		return o, rec, nil, errHAPeerState
	}
	o = haPeerRejoinObservation{ID: id, Version: p.Version, Role: c.Role, Node: c.NodeID, Peer: c.PeerNodeID,
		ProofSHA: haPeerHash(p), OutcomeSHA: rec.Attempt.OriginOutcomeSHA, ReservationSHA: rec.ReservationSHA,
		TerminalSHA: rec.TerminalSHA, State: rec.Terminal.State, ConflictReceiptSHA: rec.Terminal.ReceiptSHA,
		CurrentSHA: current}
	if rec.RejoinIntent != nil {
		o.RepairID, o.RepairPlanSHA, o.RepairIntentSHA = rec.RejoinIntent.ID, rec.RejoinIntent.PlanSHA, rec.RejoinIntentSHA
	}
	if rec.RejoinTerminal != nil {
		x := rec.RejoinTerminal
		o.RepairID, o.RepairPlanSHA, o.RepairIntentSHA = x.ID, x.PlanSHA, x.ReceiverIntentSHA
		o.RepairTerminalSHA, o.RepairSourceTerminalSHA = rec.RejoinTerminalSHA, x.SourceTerminalSHA
	}
	return o, rec, records, nil
}

type haPeerAuditExpectation struct {
	event, actor, action, detail string
}

func (a *adminServer) haPeerRejoinEvidence(ctx context.Context, rec haPeerRecord) bool {
	if !haPeerDivergent(rec) || rec.Attempt == nil || a.audit == nil {
		return false
	}
	return a.haPeerCompletedAudit(ctx, rec)
}

func (a *adminServer) handleHAPeerRejoinStatus(w http.ResponseWriter, r *http.Request, q url.Values) {
	id := q.Get("transaction_id")
	if len(q) != 2 || len(q["transaction_id"]) != 1 || len(q["rejoin"]) != 1 || q.Get("rejoin") != "1" || !validDeliveryEventID(id) {
		http.Error(w, "invalid rejoin selector", 400)
		return
	}
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	j, e := readHAPeerJournal(s.configPath)
	if e != nil {
		http.Error(w, "peer journal unavailable", 503)
		return
	}
	defer closeHAPeerRead(j)
	o, rec, _, e := a.haPeerRejoinLocal(s.rt.Load(), j, id)
	if e != nil || !a.haPeerRejoinEvidence(r.Context(), rec) {
		http.Error(w, "exact rejoin observation unavailable", 409)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, o)
}
func haPeerFetchRejoin(ctx context.Context, c HAConfig, id string) (haPeerRejoinObservation, error) {
	var out haPeerRejoinObservation
	client := haPeerClient(c)
	defer client.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, trimSlash(c.PeerURL)+"/api/ha/peer-status?rejoin=1&transaction_id="+url.QueryEscape(id), nil)
	if e != nil {
		return out, e
	}
	req.Header.Set("Authorization", "Bearer "+c.PeerToken)
	req.Header.Set("X-WAF-HA-Sync", "v2")
	resp, e := client.Do(req)
	if e != nil {
		return out, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || decodeHAReply(resp.Body, &out) != nil ||
		out.ID != id || out.Node != c.PeerNodeID || out.Peer != c.NodeID || out.Role == c.Role {
		return haPeerRejoinObservation{}, errHAPeerState
	}
	return out, nil
}
func (a *adminServer) haPeerRejoinActor(r *http.Request) bool {
	return r.Context().Err() == nil && a.policyReviewIdentity(r, roleAdmin) &&
		haPeerMethod(policyReviewActor(who(r))) != "" &&
		a.review.State != "apply_failed_or_uncertain" && a.review.State != "applied_audit_uncertain" &&
		!(a.review.State == "pending" && time.Now().Before(a.review.Expires))
}
func haPeerRejoinAuditDetail(in haPeerRejoinIntent) string {
	return fmt.Sprintf("transaction=%s repair=%s plan=%s", in.Plan.Input.ID, in.ID, in.PlanSHA)
}
func haPeerRejoinRetainedAudit(ctx context.Context, a *auditLog, event, actor, action, detail string) bool {
	return haPeerRejoinAuditSet(ctx, a, []haPeerAuditExpectation{{event, actor, action, detail}})
}
func haPeerRejoinAuditSet(ctx context.Context, a *auditLog, expect []haPeerAuditExpectation) bool {
	if a == nil || len(expect) == 0 || len(expect) > 4 || !a.persistMu.TryLock() {
		return false
	}
	defer a.persistMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return haPeerScanAuditBindings(ctx, a, expect, true)
}

// Human prepare, then a separately confirmed exact plan. No remote mutation
// endpoint is added. Network observations never occur under Apply or journal.
func (a *adminServer) handleHAPeerRejoin(w http.ResponseWriter, r *http.Request) {
	var in haPeerRejoinInput
	if !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "named administrator required", 403)
		return
	}
	if !reviewJSON(w, r, &in, 4096) {
		return
	}
	action := r.URL.Query().Get("action")
	prepare := action == "prepare_rejoin"
	if !in.valid() || (prepare && in.PlanSHA != "") || (!prepare && !validHADigest(in.PlanSHA)) {
		http.Error(w, "exact conflict selector and review confirmation required", 400)
		return
	}
	s := a.srv
	if s.ha == nil || !s.ha.peerDispatchMu.TryLock() {
		http.Error(w, "peer operation busy", 503)
		return
	}
	defer s.ha.peerDispatchMu.Unlock()
	s.applyMu.Lock()
	rt := s.rt.Load()
	if rt == nil || !a.haPeerRejoinActor(r) {
		s.applyMu.Unlock()
		http.Error(w, "rejoin authority unavailable", 403)
		return
	}
	c := rt.cfg.HA
	j, e := readHAPeerJournal(s.configPath)
	if e != nil {
		s.applyMu.Unlock()
		http.Error(w, "peer journal unavailable", 503)
		return
	}
	o, rec, _, e := a.haPeerRejoinLocal(rt, j, in.ID)
	closeHAPeerRead(j)
	s.applyMu.Unlock()
	if e != nil || rec.RejoinTerminal != nil || o.ReservationSHA != in.ReservationSHA || o.TerminalSHA != in.TerminalSHA ||
		(!prepare && ((c.Role == "secondary" && action != "apply_rejoin") || (c.Role == "primary" && action != "confirm_rejoin"))) {
		http.Error(w, "exact unresolved conflict unavailable", 409)
		return
	}
	remote, e := haPeerFetchRejoin(r.Context(), c, in.ID)
	if e != nil {
		http.Error(w, "exact remote rejoin observation unavailable", 503)
		return
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	rt = s.rt.Load()
	if rt == nil || rt.cfg.HA != c || !a.haPeerRejoinActor(r) {
		http.Error(w, "rejoin authority changed", 403)
		return
	}
	// Prepare performs no writes. Apply and confirmation acquire the existing
	// journal writer only after the network and fresh identity check.
	if prepare {
		j, e = readHAPeerJournal(s.configPath)
	} else {
		j, e = lockReviewJournal(s.configPath)
	}
	if e != nil {
		http.Error(w, "peer journal unavailable", 503)
		return
	}
	if prepare {
		defer closeHAPeerRead(j)
	} else {
		defer j.close()
	}
	current, rec, records, e := a.haPeerRejoinLocal(rt, j, in.ID)
	if e != nil || current != o || rec.RejoinTerminal != nil || !haPeerRejoinRemoteMatches(rec, remote, c.Role) ||
		!a.haPeerRejoinEvidence(r.Context(), rec) {
		http.Error(w, "rejoin observation changed or remote conflict unproven", 409)
		return
	}
	confirmation := in.PlanSHA
	in.PlanSHA = ""
	plan := haPeerRejoinPlan{Input: in, Actor: policyReviewActor(who(r)), Role: c.Role,
		LocalBaseSHA: rec.Reservation.LocalBase, LocalTargetSHA: rec.Reservation.LocalTarget, Remote: remote}
	planSHA := haPeerHash(plan)
	if !haPeerRejoinPlanValid(rec, plan) || !validHADigest(planSHA) ||
		(rec.RejoinIntent != nil && rec.RejoinIntent.PlanSHA != planSHA) ||
		(rec.RejoinIntent == nil && !j.haPeerRejoinCapacity(records)) {
		http.Error(w, "rejoin plan or capacity unavailable", 409)
		return
	}
	if prepare {
		if c.Role == "secondary" && rec.RejoinIntent != nil && current.CurrentSHA != rec.Reservation.Proof.TargetDigest {
			http.Error(w, "interrupted rejoin has no exact target; no replay", 409)
			return
		}
		setJSONSecurityHeaders(w)
		writeJSON(w, map[string]any{"plan": plan, "plan_sha256": planSHA, "read_only": true,
			"traffic_ownership_verified": false, "atomic_snapshot": false})
		return
	}
	if confirmation != planSHA || a.audit == nil || !a.haPeerRejoinActor(r) || policyReviewActor(who(r)) != plan.Actor {
		http.Error(w, "review confirmation changed", 409)
		return
	}
	if c.Role == "primary" {
		a.finishHAPeerRejoinSender(w, r, j, rec, plan, planSHA)
		return
	}
	a.finishHAPeerRejoinReceiver(w, r, j, rt, rec, plan, planSHA)
}

func (a *adminServer) finishHAPeerRejoinReceiver(w http.ResponseWriter, r *http.Request, j *reviewJournal,
	rt *runtimeState, rec haPeerRecord, plan haPeerRejoinPlan, planSHA string) {
	p := rec.Reservation.Proof
	// The old interrupted attempt's evidence remains mandatory. The new
	// approval is distinct; it does not rewrite the old disposition.
	if !haPeerRetainedIntent(r.Context(), a.audit, rec) {
		http.Error(w, "original intent evidence unavailable", 409)
		return
	}
	state := "rejoin_applied"
	count := 2
	if rec.RejoinIntent != nil {
		state, count = "rejoin_reconciled_applied", 1
	}
	capacity, e := a.audit.reserveAuditWrites(count)
	if e != nil {
		http.Error(w, "audit capacity unavailable", 503)
		return
	}
	defer a.audit.releaseAuditWrites(capacity)
	if rec.RejoinIntent == nil {
		var pages []haPeerPage
		if _, e = j.peerRead(p.ID, "payload", &pages, haPeerMaxPayload); e != nil {
			http.Error(w, "original payload unavailable", 503)
			return
		}
		m := haPeerMessage{p, rec.Attempt.OriginOutcomeSHA, pages}
		candidate, e := haPeerCandidate(rt, m)
		if e != nil || haPeerHash(candidate) != rec.Reservation.LocalTarget ||
			!confirmReviewConfig(a.srv.configPath, rt.cfg, rec.Reservation.LocalBase) {
			http.Error(w, "exact predecessor or target changed", 409)
			return
		}
		repair, e1 := newDeliveryEventID()
		intentID, e2 := newDeliveryEventID()
		records, e3 := j.readHAPeerRecords()
		collision := false
		for id, x := range records {
			if id == repair || (x.RejoinIntent != nil && x.RejoinIntent.ID == repair) ||
				(x.RejoinTerminal != nil && x.RejoinTerminal.ID == repair) {
				collision = true
			}
		}
		if e1 != nil || e2 != nil || e3 != nil || collision || repair == p.ID || repair == intentID ||
			!validDeliveryEventID(repair) || !validDeliveryEventID(intentID) ||
			!a.haPeerRejoinActor(r) || policyReviewActor(who(r)) != plan.Actor {
			http.Error(w, "rejoin intent unavailable", 503)
			return
		}
		in := haPeerRejoinIntent{ID: repair, Plan: plan, PlanSHA: planSHA, AuditEventID: intentID, At: time.Now().UTC()}
		digest, e := j.peerWrite(p.ID, "rejoin-intent", in, haPeerMaxRecord)
		if e != nil {
			http.Error(w, "rejoin reservation uncertain", 503)
			return
		}
		rec.RejoinIntent, rec.RejoinIntentSHA = &in, digest
		event := a.audit.addCapacityEntry(plan.Actor, "ha_peer.rejoin.intent", haPeerRejoinAuditDetail(in), intentID, nil, capacity)
		if !event.Durable || event.Truncated || !j.confirmHAPeerRecord(rec) ||
			!a.haPeerRejoinActor(r) || policyReviewActor(who(r)) != plan.Actor {
			http.Error(w, "rejoin intent uncertain; no automatic replay", 503)
			return
		}
		if a.srv.applyHAPeerReviewedLocked(candidate) != nil {
			http.Error(w, "rejoin apply uncertain; inspect exact target", 503)
			return
		}
		rt = a.srv.rt.Load()
	} else if rec.RejoinIntent.PlanSHA != planSHA ||
		!haPeerRejoinRetainedAudit(r.Context(), a.audit, rec.RejoinIntent.AuditEventID, plan.Actor,
			"ha_peer.rejoin.intent", haPeerRejoinAuditDetail(*rec.RejoinIntent)) {
		http.Error(w, "rejoin intent proof unavailable", 409)
		return
	}
	if rt == nil || haPeerCurrent(rt, p.Version) != p.TargetDigest ||
		!confirmReviewConfig(a.srv.configPath, rt.cfg, rec.Reservation.LocalTarget) ||
		!a.haPeerRejoinActor(r) || policyReviewActor(who(r)) != plan.Actor {
		http.Error(w, "exact rejoin target or authorization uncertain", 503)
		return
	}
	eventID, e := newDeliveryEventID()
	if e != nil || eventID == rec.RejoinIntent.AuditEventID {
		http.Error(w, "terminal identity unavailable", 503)
		return
	}
	event := a.audit.addCapacityEntry(plan.Actor, "ha_peer."+state,
		haPeerRejoinAuditDetail(*rec.RejoinIntent), eventID, nil, capacity)
	if !event.Durable || event.Truncated || !a.haPeerRejoinActor(r) || policyReviewActor(who(r)) != plan.Actor {
		http.Error(w, "rejoin terminal audit or authority uncertain", 503)
		return
	}
	term := haPeerRejoinTerminal{ID: rec.RejoinIntent.ID, PlanSHA: planSHA, OriginalTerminalSHA: rec.TerminalSHA,
		SourceTerminalSHA: plan.Remote.TerminalSHA, ReceiverOriginalTerminalSHA: rec.TerminalSHA,
		ReceiverIntentSHA: rec.RejoinIntentSHA, Actor: plan.Actor, State: state, AuditEventID: eventID, At: time.Now().UTC()}
	a.writeHAPeerRejoinTerminal(w, j, rec, term)
}
func (a *adminServer) finishHAPeerRejoinSender(w http.ResponseWriter, r *http.Request, j *reviewJournal,
	rec haPeerRecord, plan haPeerRejoinPlan, planSHA string) {
	o := plan.Remote
	if !haPeerRejoinRemoteMatches(rec, o, "primary") || !a.haPeerRejoinActor(r) || policyReviewActor(who(r)) != plan.Actor {
		http.Error(w, "exact remote recovery receipt or authority changed", 409)
		return
	}
	// Preserve the full human confirmation (including reason and exact remote
	// receipt) as a hashed audit detail and bounded terminal. The source never
	// applies a configuration in this operation.
	capacity, e := a.audit.reserveAuditWrites(1)
	if e != nil {
		http.Error(w, "audit capacity unavailable", 503)
		return
	}
	defer a.audit.releaseAuditWrites(capacity)
	eventID, e := newDeliveryEventID()
	if e != nil {
		http.Error(w, "terminal identity unavailable", 503)
		return
	}
	term := haPeerRejoinTerminal{ID: o.RepairID, PlanSHA: o.RepairPlanSHA, OriginalTerminalSHA: rec.TerminalSHA,
		SourceTerminalSHA: rec.TerminalSHA, ReceiverOriginalTerminalSHA: rec.Terminal.ReceiptSHA,
		ReceiverIntentSHA: o.RepairIntentSHA, ReceiverRepairSHA: o.RepairTerminalSHA,
		Actor: plan.Actor, Confirmation: &plan, ConfirmationSHA: planSHA, State: "rejoin_confirmed", AuditEventID: eventID, At: time.Now().UTC()}
	raw, e := json.Marshal(term)
	if e != nil || len(raw) > haPeerMaxRecord {
		http.Error(w, "rejoin confirmation exceeds record budget", 409)
		return
	}
	detail := fmt.Sprintf("transaction=%s repair=%s approval=%s peer_receipt=%s", o.ID, o.RepairID, planSHA, o.RepairTerminalSHA)
	event := a.audit.addCapacityEntry(plan.Actor, "ha_peer.rejoin_confirmed", detail, eventID, nil, capacity)
	if !event.Durable || event.Truncated || !a.haPeerRejoinActor(r) || policyReviewActor(who(r)) != plan.Actor {
		http.Error(w, "rejoin confirmation audit or authority uncertain", 503)
		return
	}
	a.writeHAPeerRejoinTerminal(w, j, rec, term)
}
func (a *adminServer) writeHAPeerRejoinTerminal(w http.ResponseWriter, j *reviewJournal, rec haPeerRecord, term haPeerRejoinTerminal) {
	digest, e := j.peerWrite(rec.Reservation.Proof.ID, "rejoin-terminal", term, haPeerMaxRecord)
	if e != nil {
		http.Error(w, "rejoin terminal persistence uncertain", 503)
		return
	}
	records, e := j.readHAPeerRecords()
	updated, ok := records[rec.Reservation.Proof.ID]
	if e != nil || !ok || updated.RejoinTerminalSHA != digest || haPeerFenceHeld(updated) ||
		!j.confirmHAPeerRecord(updated) {
		http.Error(w, "rejoin terminal readback uncertain", 503)
		return
	}
	setJSONSecurityHeaders(w)
	writeJSON(w, map[string]any{"transaction_id": rec.Reservation.Proof.ID, "repair_id": term.ID, "state": term.State,
		"rejoin_terminal_sha256": digest, "local_transaction_fence_held": false,
		"traffic_ownership_verified": false, "atomic_snapshot": false})
}

// Observe the previously completed rejoin using the original retained record
// and exact receiver repair receipt. Caller holds the existing Apply lock.
// No peer request is made here.
func (a *adminServer) completedHAPeerRejoinSnapshot(ctx context.Context, id, reservation, terminal string) (HAConfig, haPeerRejoinObservation, haPeerRecord, error) {
	var c HAConfig
	var o haPeerRejoinObservation
	var rec haPeerRecord
	s := a.srv
	rt := s.rt.Load()
	if rt == nil || !a.haPeerReady(rt.cfg.HA) || rt.cfg.HA.Role != "primary" {
		return c, o, rec, errHAPeerState
	}
	c = rt.cfg.HA
	j, err := readHAPeerJournal(s.configPath)
	if err != nil {
		return c, o, rec, err
	}
	defer closeHAPeerRead(j)
	o, rec, _, err = a.haPeerRejoinLocal(rt, j, id)
	if err != nil || rec.Reservation.Direction != "sender" || rec.ReservationSHA != reservation || rec.RejoinTerminalSHA != terminal ||
		rec.RejoinTerminal == nil || rec.RejoinTerminal.State != "rejoin_confirmed" || rec.RejoinTerminal.Confirmation == nil ||
		!a.haPeerRejoinEvidence(ctx, rec) || ctx.Err() != nil {
		return c, o, rec, errHAPeerState
	}
	return c, o, rec, nil
}

// Extend the existing operator-initiated readback to a completed rejoin.
// Do not publish, replay, renew a receipt or infer traffic ownership.
func (a *adminServer) verifyCompletedHAPeerRejoin(w http.ResponseWriter, r *http.Request, id, reservation, terminal string) {
	s := a.srv
	if s == nil || s.ha == nil || !s.ha.peerDispatchMu.TryLock() {
		http.Error(w, "peer operation busy", 503)
		return
	}
	defer s.ha.peerDispatchMu.Unlock()
	s.applyMu.Lock()
	if !a.policyReviewIdentity(r, roleOperator) {
		s.applyMu.Unlock()
		http.Error(w, "authorization changed", 403)
		return
	}
	c, local, rec, err := a.completedHAPeerRejoinSnapshot(r.Context(), id, reservation, terminal)
	s.applyMu.Unlock()
	if err != nil {
		http.Error(w, "exact completed local rejoin unavailable", 409)
		return
	}
	// Use only the previously configured, authenticated, TLS-pinned peer.
	remote, err := haPeerFetchRejoin(r.Context(), c, id)
	if err != nil {
		http.Error(w, "peer rejoin readback unavailable", 503)
		return
	}
	observed := time.Now().UTC()
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if !a.policyReviewIdentity(r, roleOperator) || r.Context().Err() != nil {
		http.Error(w, "authorization changed", 403)
		return
	}
	c2, local2, rec2, err := a.completedHAPeerRejoinSnapshot(r.Context(), id, reservation, terminal)
	if err != nil || c2 != c || local2 != local || rec2.RejoinTerminalSHA != rec.RejoinTerminalSHA {
		http.Error(w, "local rejoin observation changed", 409)
		return
	}
	// The exact receiver observation includes its original terminal, repair
	// intent, repair terminal and current projection. A digest alone is not
	// sufficient, and an older confirmation cannot stand in for readback.
	matched := haPeerRejoinRemoteMatches(rec2, remote, "primary") && remote == rec2.RejoinTerminal.Confirmation.Remote
	if a.audit == nil || !a.audit.add(policyReviewActor(who(r)), "ha_peer.verify_rejoin_readback",
		fmt.Sprintf("transaction=%s reservation=%s rejoin_terminal=%s exact_match=%t", id, reservation, terminal, matched)) {
		http.Error(w, "verification audit unavailable", 503)
		return
	}
	setJSONSecurityHeaders(w)
	if !matched {
		w.WriteHeader(409)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"transaction_id": id, "rejoin_terminal_sha256": terminal, "exact_match": matched,
		"peer_observed_at": observed, "local_rechecked_at": time.Now().UTC(), "atomic_snapshot": false, "traffic_ownership_verified": false})
}

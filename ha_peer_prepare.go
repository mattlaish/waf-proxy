package main

// HA two-phase policy commit (owner decision 2027-01-01).
//
// Before the active node commits a reviewed change that replicates, it asks
// the standby to prepare the exact transaction it is about to send. The
// standby runs the same admission and candidate checks as the real
// transaction (role, node IDs, epoch, settled journals, base digest, full
// candidate validation, audit capacity) and answers "prepared" without
// writing anything. Only then does the active node commit and dispatch.
// If the standby is down, out of date or refuses, the active node commits
// nothing and the operator resubmits once the standby is back.
//
// The prepare holds no lock on the standby. It does not need one: on a pair
// with typed peer transactions, the standby's replicated config changes only
// through transactions from the active node, and the active node holds its
// apply lock from prepare to commit. If the standby still fails between
// prepare and commit (crash, disk), the existing automatic retry, status
// check and reviewed rejoin handle it as before.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

const haPeerPreparedState = "prepared"

var haPeerPrepareTimeout = 5 * time.Second

func (a *adminServer) handleHAPeerPrepare(w http.ResponseWriter, r *http.Request) {
	var m haPeerMessage
	if decodeHAJSON(r.Body, &m) != nil || !m.valid() {
		http.Error(w, "invalid peer prepare", 400)
		return
	}
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil || !a.haPeerReady(rt.cfg.HA) || rt.cfg.HA.Role != "secondary" ||
		m.Proof.Source != rt.cfg.HA.PeerNodeID || m.Proof.Target != rt.cfg.HA.NodeID ||
		a.review.State == "apply_failed_or_uncertain" || a.review.State == "applied_audit_uncertain" ||
		(a.review.State == "pending" && time.Now().Before(a.review.Expires)) {
		http.Error(w, "peer prepare not admitted", 409)
		return
	}
	j, e := lockReviewJournal(s.configPath)
	if e != nil {
		http.Error(w, "peer journal unavailable", 503)
		return
	}
	defer j.close()
	if j.checkRecordsExcept("") != nil || j.checkHAPeerSettled() != nil {
		http.Error(w, "local journal unresolved", 503)
		return
	}
	records, e := j.readHAPeerRecords()
	if e != nil {
		http.Error(w, "peer journal unresolved", 503)
		return
	}
	if _, exists := records[m.Proof.ID]; exists {
		http.Error(w, "peer transaction already reserved", 409)
		return
	}
	c, e := haPeerCandidate(rt, m)
	if e != nil || !confirmReviewConfig(s.configPath, rt.cfg, haPeerHash(rt.cfg)) || c.validate() != nil {
		http.Error(w, "peer base or candidate conflict", 409)
		return
	}
	// The commit needs two audit records on this node; prove the space now.
	if a.audit == nil {
		http.Error(w, "peer audit unavailable", 503)
		return
	}
	capacity, e := a.audit.reserveAuditWrites(2)
	if e != nil {
		http.Error(w, "peer audit capacity unavailable", 503)
		return
	}
	a.audit.releaseAuditWrites(capacity)
	ack := haPeerAckFor(rt, m.Proof.ID, nil, m.Proof.Version)
	ack.State = haPeerPreparedState
	ack.ProofSHA = haPeerHash(m.Proof)
	ack.OutcomeSHA = m.OriginOutcomeSHA
	ack.TargetDigest = m.Proof.TargetDigest
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, ack)
}

// haPeerPrepare asks the standby to prepare m. It returns "" when the
// standby prepared it, otherwise a short reason for the operator.
func (a *adminServer) haPeerPrepare(ctx context.Context, c HAConfig, m haPeerMessage) string {
	body, err := json.Marshal(m)
	if err != nil {
		return "encode failed"
	}
	ctx, cancel := context.WithTimeout(ctx, haPeerPrepareTimeout)
	defer cancel()
	client := haPeerClient(c)
	defer client.CloseIdleConnections()
	ack, err := haPeerRequest(ctx, client, c, http.MethodPut, "/api/ha/peer-config?prepare=1", body, a.srv)
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "standby did not answer in time"
	case err != nil:
		return "standby unreachable or refused"
	case ack.State != haPeerPreparedState || !haPeerAckMatches(m, ack) || ack.CurrentDigest != m.Proof.BaseDigest:
		return "standby answer does not match this change"
	}
	return ""
}

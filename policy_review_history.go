package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Keep the same lock and trusted private storage as the apply journal. Never
// store full Config, bearer credentials or automatically rehydrate approvals.
const reviewHistoryMaxRecord = 80 << 20
const reviewHistoryMaxBytes = 512 << 20
const reviewHistoryMaxVersions = 1024

type reviewHistoryDecision struct {
	ProposalSHA string    `json:"proposal_sha256"`
	Actor       string    `json:"actor"`
	State       string    `json:"state"`
	At          time.Time `json:"at"`
}
type reviewHistoryEntry struct {
	Proposal      policyReview `json:"proposal"`
	State         string       `json:"state"`
	Actor         string       `json:"actor,omitempty"`
	At            time.Time    `json:"at,omitempty"`
	Digest        string       `json:"proposal_sha256"`
	Authorization string       `json:"authorization,omitempty"`
}

func validReviewSnapshot(p policyReview, id string) bool {
	if p.Version != id || !validDeliveryEventID(id) || !validPolicyReviewActor(p.Author) || !validReviewDigest(p.Base) || !validReviewDigest(p.Target) || p.Base == p.Target || p.Expires.IsZero() || p.State != "pending" {
		return false
	}
	if p.Account != nil && (!p.Account.valid() || p.Emergency != nil || !bytes.Equal(p.Before, p.After)) {
		return false
	}
	if p.Emergency != nil && (!scopeOIDCUser(p.Author) || !validReviewReason(p.Emergency.Ticket, p.Emergency.Reason)) {
		return false
	}
	for _, raw := range []json.RawMessage{p.Before, p.After} {
		var projection reviewPolicySet
		if json.Unmarshal(raw, &projection) != nil {
			return false
		}
		b, e := json.Marshal(projection)
		if e != nil || string(b) != string(raw) || projection.Policies == nil || projection.Sites == nil {
			return false
		}
	}
	return true
}
func (j *reviewJournal) history() (map[string]reviewHistoryEntry, int64, error) {
	f, err := os.Open(j.dir)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	entries, err := f.ReadDir(4*reviewJournalMaxAttempts + 3)
	if err != nil && err != io.EOF {
		return nil, 0, err
	}
	if !reviewJournalEntryLimitOK(entries) {
		return nil, 0, errors.New("review history capacity exceeded")
	}
	result := map[string]reviewHistoryEntry{}
	decisions := map[string]bool{}
	var total int64
	for _, e := range entries {
		id, suffix, ok := strings.Cut(e.Name(), ".")
		if !ok || (suffix != "proposal.json" && suffix != "decision.json") {
			continue
		}
		if !validDeliveryEventID(id) {
			return nil, 0, errors.New("invalid history identifier")
		}
		if suffix == "decision.json" {
			decisions[id] = true
			continue
		}
		st, err := os.Lstat(filepath.Join(j.dir, e.Name()))
		if err != nil {
			return nil, 0, err
		}
		total += st.Size()
		if total > reviewHistoryMaxBytes || len(result) >= reviewHistoryMaxVersions {
			return nil, 0, errors.New("review history capacity exceeded")
		}
		var p policyReview
		b, err := reviewJournalReadBounded(filepath.Join(j.dir, e.Name()), &p, reviewHistoryMaxRecord)
		if err != nil || !validReviewSnapshot(p, id) {
			return nil, 0, errors.New("invalid policy snapshot")
		}
		result[id] = reviewHistoryEntry{Proposal: p, State: "inactive", Digest: reviewHash(b)}
	}
	for id := range decisions {
		entry, ok := result[id]
		if !ok {
			return nil, 0, errors.New("orphan review decision")
		}
		var d reviewHistoryDecision
		_, err := reviewJournalRead(filepath.Join(j.dir, id+".decision.json"), &d)
		if err != nil || d.ProposalSHA != entry.Digest || d.At.IsZero() {
			return nil, 0, errors.New("invalid history decision")
		}
		switch d.State {
		case "rejected":
			if !samePolicyReviewMethod(d.Actor, entry.Proposal.Author) || d.Actor == entry.Proposal.Author {
				return nil, 0, errors.New("invalid reviewer")
			}
		case "withdrawn", "replaced":
			if d.Actor != entry.Proposal.Author {
				return nil, 0, errors.New("invalid author")
			}
		case "author_revoked":
			if d.Actor == "" || len(d.Actor) > 256 {
				return nil, 0, errors.New("invalid revoker")
			}
		default:
			return nil, 0, errors.New("invalid decision state")
		}
		entry.State = d.State
		entry.Actor = d.Actor
		entry.At = d.At
		result[id] = entry
	}
	return result, total, nil
}
func (j *reviewJournal) saveProposal(p policyReview) error {
	entries, total, err := j.history()
	if err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil || !validReviewSnapshot(p, p.Version) || len(entries) >= reviewHistoryMaxVersions || total+int64(len(b)) > reviewHistoryMaxBytes {
		return errors.New("invalid proposal or history full")
	}
	_, err = j.writeBounded(p.Version+".proposal.json", p, reviewHistoryMaxRecord)
	return err
}
func (j *reviewJournal) closeProposal(p policyReview, actor, state string) error {
	entries, _, err := j.history()
	if err != nil {
		return err
	}
	entry, ok := entries[p.Version]
	b, err := json.Marshal(p)
	if err != nil || !ok || entry.State != "inactive" || entry.Digest != reviewHash(b) {
		return errors.New("proposal snapshot mismatch")
	}
	_, err = j.write(p.Version+".decision.json", reviewHistoryDecision{entry.Digest, actor, state, time.Now().UTC()})
	return err
}

// List metadata only; a single exact version can expose the policy projection.
func reviewHistoryState(e reviewHistoryEntry, live policyReview, healthy bool, now time.Time) string {
	if !healthy {
		return "journal_unverified"
	}
	if e.State != "inactive" {
		return e.State
	}
	if live.Version == e.Proposal.Version && live.State == "pending" && now.Before(live.Expires) {
		return "pending"
	}
	if !now.Before(e.Proposal.Expires) {
		return "expired_or_inactive"
	}
	return "inactive"
}
func reviewHistoryList(entries map[string]reviewHistoryEntry, live policyReview, healthy bool) []map[string]any {
	out := make([]map[string]any, 0, len(entries))
	now := time.Now()
	for id, e := range entries {
		out = append(out, map[string]any{"version": id, "author": e.Proposal.Author, "expires_at": e.Proposal.Expires, "base_sha256": e.Proposal.Base, "target_sha256": e.Proposal.Target, "state": reviewHistoryState(e, live, healthy, now), "actor": e.Actor, "authorization": e.Authorization, "at": e.At, "has_snapshot": len(e.Proposal.Before) > 0, "emergency": e.Proposal.Emergency})
	}
	sort.Slice(out, func(i, k int) bool {
		a, b := out[i]["expires_at"].(time.Time), out[k]["expires_at"].(time.Time)
		if a.Equal(b) {
			return out[i]["version"].(string) < out[k]["version"].(string)
		}
		return a.After(b)
	})
	return out
}

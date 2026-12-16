package main

// R11: local metadata governance only. No delete/export/visibility authority.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"
)

const retentionRevisionLimit = 256
const retentionJournalLimit = retentionRevisionLimit * 2049
const retentionDefaultDays = 7
const retentionGenesis = "0000000000000000000000000000000000000000000000000000000000000000"
const retentionMarker = "retention-governance-v1\n"

var errRetentionInput = errors.New("invalid retention change")
var errRetentionConflict = errors.New("retention revision conflict")
var errRetentionDenied = errors.New("retention authorization changed")

type retentionChange struct {
	ExpectedHead string `json:"expected_head"`
	Action       string `json:"action"`
	Days         int    `json:"days,omitempty"`
	HoldID       string `json:"hold_id,omitempty"`
	Target       string `json:"target,omitempty"`
	TargetID     string `json:"target_id,omitempty"`
	Ticket       string `json:"ticket"`
	Reason       string `json:"reason"`
}
type retentionRevision struct {
	Number int             `json:"number"`
	At     time.Time       `json:"at"`
	Actor  string          `json:"actor"`
	Change retentionChange `json:"change"`
	Digest string          `json:"digest"`
}
type retentionHold struct {
	ID       string `json:"id"`
	Target   string `json:"target"`
	TargetID string `json:"target_id,omitempty"`
	Active   bool   `json:"active"`
}
type retentionView struct {
	Head             string              `json:"head"`
	PolicyDays       int                 `json:"policy_days"`
	Revisions        []retentionRevision `json:"revisions"`
	Holds            []retentionHold     `json:"holds"`
	RevisionLimit    int                 `json:"revision_limit"`
	PhysicalDeletion string              `json:"physical_deletion"`
	Coverage         string              `json:"coverage"`
	AdvisoryOnly     bool                `json:"advisory_only"`
	CustodyState     string              `json:"custody_state"`
	RecoveredOnOpen  bool                `json:"recovered_on_open"`
	AuditProjection  string              `json:"audit_projection,omitempty"` // response-only additional audit projection
	AuditEventID     string              `json:"audit_event_id,omitempty"`
}
type retentionImpact struct {
	Head                          string    `json:"head"`
	AsOf                          time.Time `json:"as_of"`
	Days                          int       `json:"days"`
	TotalRows                     int       `json:"total_rows"`
	ArchivedRows                  int       `json:"archived_rows"`
	HeldRows                      int       `json:"held_rows"`
	HeldArchivedRows              int       `json:"held_archived_rows"`
	AgeEligibleUnheldRows         int       `json:"age_eligible_unheld_rows"`
	AgeEligibleUnheldArchivedRows int       `json:"age_eligible_unheld_archived_rows"`
	OtherRows                     int       `json:"other_rows"`
	PhysicalDeletion              string    `json:"physical_deletion"`
	Coverage                      string    `json:"coverage"`
	AdvisoryOnly                  bool      `json:"advisory_only"`
}
type retentionGovernance struct {
	dir                   string
	marker, journal, head os.FileInfo
	view                  retentionView
	uncertain             bool
	custody               retentionCustody
	custodyInfo           os.FileInfo
	recovered             bool
}

func retentionEmpty() retentionView {
	return retentionView{Head: retentionGenesis, PolicyDays: retentionDefaultDays, Revisions: []retentionRevision{}, Holds: []retentionHold{}, RevisionLimit: retentionRevisionLimit, PhysicalDeletion: "disabled", Coverage: securityHistoryCoverage, AdvisoryOnly: true}
}
func retentionDigest(r retentionRevision) string {
	r.Digest = ""
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func retentionDaysValid(n int) bool { return n >= 7 && n <= 3650 }
func retentionApply(v *retentionView, r retentionRevision) error {
	c := r.Change
	if r.Number != len(v.Revisions)+1 || r.Number > retentionRevisionLimit || c.ExpectedHead != v.Head || !validPolicyReviewActor(r.Actor) || !validReviewReason(c.Ticket, c.Reason) || r.At.IsZero() || r.At.Location() != time.UTC || (len(v.Revisions) > 0 && r.At.Before(v.Revisions[len(v.Revisions)-1].At)) || r.Digest != retentionDigest(r) {
		return errRetentionInput
	}
	switch c.Action {
	case "set_policy":
		if !retentionDaysValid(c.Days) || c.Days == v.PolicyDays || c.HoldID != "" || c.Target != "" || c.TargetID != "" {
			return errRetentionInput
		}
		v.PolicyDays = c.Days
	case "create_hold":
		if c.Days != 0 || !validDeliveryEventID(c.HoldID) {
			return errRetentionInput
		}
		switch c.Target {
		case "all":
			if c.TargetID != "" {
				return errRetentionInput
			}
		case "incident", "request", "event":
			if !validDeliveryEventID(c.TargetID) {
				return errRetentionInput
			}
		default:
			return errRetentionInput
		}
		for _, hold := range v.Holds {
			if hold.ID == c.HoldID {
				return errRetentionConflict
			}
		}
		v.Holds = append(v.Holds, retentionHold{c.HoldID, c.Target, c.TargetID, true})
	case "release_hold":
		if c.Days != 0 || !validDeliveryEventID(c.HoldID) || c.Target != "" || c.TargetID != "" {
			return errRetentionInput
		}
		found := false
		for i := range v.Holds {
			if v.Holds[i].ID == c.HoldID && v.Holds[i].Active {
				v.Holds[i].Active = false
				found = true
				break
			}
		}
		if !found {
			return errRetentionConflict
		}
	default:
		return errRetentionInput
	}
	// Reserve a revision for every active hold so normal capacity cannot block release.
	active := 0
	for _, hold := range v.Holds {
		if hold.Active {
			active++
		}
	}
	if r.Number+active > retentionRevisionLimit {
		return errRetentionConflict
	}
	v.Head = r.Digest
	v.Revisions = append(v.Revisions, r)
	return nil
}
func retentionRead(path string, limit int64) ([]byte, os.FileInfo, error) {
	f, e := openAuditHistorySegment(path)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !validSecurityHistoryFile(st) || st.Size() > limit {
		return nil, nil, errSecurityHistory
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) != st.Size() {
		return nil, nil, errSecurityHistory
	}
	after, e := f.Stat()
	named, n := os.Lstat(path)
	if e != nil || n != nil || !sameAuditHistoryObservation(st, after) || !sameAuditHistoryObservation(st, named) {
		return nil, nil, errSecurityHistory
	}
	return raw, st, nil
}
func retentionCreate(path string, raw []byte) error {
	f, e := historyCreateFile(path, raw)
	if e != nil {
		return e
	}
	return f.Close()
}
func (g *retentionGovernance) path(name string) string {
	return filepath.Join(g.dir, "retention-governance."+name)
}
func openRetentionGovernance(dir string) (*retentionGovernance, error) {
	g := &retentionGovernance{dir: dir}
	if _, e := os.Lstat(g.path("v1")); os.IsNotExist(e) {
		for _, n := range []string{"journal", "head"} {
			if _, e := os.Lstat(g.path(n)); !os.IsNotExist(e) {
				return nil, errSecurityHistory
			}
		}
		if e = retentionCreate(g.path("v1"), []byte(retentionMarker)); e != nil {
			return nil, e
		}
		if e = retentionCreate(g.path("journal"), nil); e != nil {
			return nil, e
		}
		if e = retentionCreate(g.path("head"), []byte(retentionGenesis+"\n")); e != nil {
			return nil, e
		}
	} else if e != nil {
		return nil, e
	}
	if e := g.load(false); e != nil {
		return nil, e
	}
	return g, nil
}
func (g *retentionGovernance) load(check bool) error {
	return g.loadJournal(check, false)
}
func (g *retentionGovernance) loadJournal(check, allowPending bool) error {
	m, ms, e := retentionRead(g.path("v1"), 64)
	if e != nil || string(m) != retentionMarker {
		return errSecurityHistory
	}
	raw, js, e := retentionRead(g.path("journal"), retentionJournalLimit)
	if e != nil {
		return errSecurityHistory
	}
	head, hs, e := retentionRead(g.path("head"), 65)
	if e != nil {
		return errSecurityHistory
	}
	if check && (!sameAuditHistoryObservation(g.marker, ms) || !sameAuditHistoryObservation(g.journal, js) || !sameAuditHistoryObservation(g.head, hs)) {
		return errSecurityHistory
	}
	v := retentionEmpty()
	if len(raw) > 0 {
		if raw[len(raw)-1] != '\n' {
			return errSecurityHistory
		}
		for _, line := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
			var r retentionRevision
			if len(line) > 2048 || json.Unmarshal(line, &r) != nil {
				return errSecurityHistory
			}
			canonical, _ := json.Marshal(r)
			if !bytes.Equal(canonical, line) || retentionApply(&v, r) != nil {
				return errSecurityHistory
			}
		}
	}
	if string(head) != v.Head+"\n" && (!allowPending || len(v.Revisions) == 0 || string(head) != v.Revisions[len(v.Revisions)-1].Change.ExpectedHead+"\n") {
		return errSecurityHistory
	}
	g.marker, g.journal, g.head, g.view = ms, js, hs, v
	return nil
}
func (g *retentionGovernance) commit(r retentionRevision) error {
	// No retry after uncertain publication. Journal is never truncated or replaced.
	g.uncertain = true
	raw, _ := json.Marshal(r)
	raw = append(raw, '\n')
	if len(raw) > 2049 || g.journal.Size()+int64(len(raw)) > retentionJournalLimit {
		return errSecurityHistory
	}
	if e := g.writeCustody(retentionCustody{Head: r.Change.ExpectedHead, Pending: r.Digest}); e != nil {
		return e
	}
	f, e := openSecurityHistoryFile(g.path("journal"))
	if e != nil {
		return e
	}
	st, e := f.Stat()
	if e != nil || !sameAuditHistoryObservation(st, g.journal) {
		f.Close()
		return errSecurityHistory
	}
	n, e := f.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	if e == nil {
		_, e = observeExactAppend(f, g.path("journal"), st, raw)
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = g.publishHead(r.Change.ExpectedHead, r.Digest); e != nil {
		return e
	}
	if e = g.load(false); e != nil || g.view.Head != r.Digest {
		return errSecurityHistory
	}
	if e = g.writeCustody(retentionCustody{Head: r.Digest}); e != nil {
		return e
	}
	g.uncertain = false
	return nil
}

func (h *securityHistory) retentionReady(now time.Time) bool {
	if !historyRuntimeAllowed(filepath.Dir(h.path)) || h.governance == nil || h.governance.uncertain || (h.state != "ready" && h.state != "capacity_refused") || !h.ownsLock() || now.IsZero() || now.Before(h.clock.high) || h.checkVisibilityClock() != nil || h.checkArchiveCustody() != nil {
		return false
	}
	st, e := h.file.Stat()
	named, n := os.Lstat(h.path)
	if e != nil || n != nil || !sameAuditHistoryObservation(h.observed, st) || !sameAuditHistoryObservation(st, named) {
		return false
	}
	if !h.governanceBound || h.governance.load(true) != nil || h.governance.checkCustody() != nil {
		return false
	}
	rev := h.governance.view.Revisions
	return len(rev) == 0 || !now.Before(rev[len(rev)-1].At)
}
func (h *securityHistory) retentionState(ctx context.Context, now time.Time) (retentionView, error) {
	if h == nil || !h.mu.TryLock() {
		return retentionView{}, errSecurityHistory
	}
	defer h.mu.Unlock()
	if ctx.Err() != nil || !h.retentionReady(now) {
		return retentionView{}, errSecurityHistory
	}
	v := h.governance.view
	v.CustodyState = "committed"
	v.RecoveredOnOpen = h.governance.recovered
	return v, nil
}
func (h *securityHistory) changeRetention(ctx context.Context, c retentionChange, actor string, now time.Time, authorized func() bool) (retentionView, error) {
	if h == nil || !h.mu.TryLock() {
		return retentionView{}, errSecurityHistory
	}
	defer h.mu.Unlock()
	now = now.UTC()
	if ctx.Err() != nil || !h.retentionReady(now) {
		return retentionView{}, errSecurityHistory
	}
	g := h.governance
	v := g.view
	if c.ExpectedHead != v.Head {
		return retentionView{}, errRetentionConflict
	}
	if len(v.Revisions) >= retentionRevisionLimit {
		return retentionView{}, errRetentionConflict
	}
	// Copy slices before validating; a failed commit must not mutate live state.
	v.Revisions = append([]retentionRevision{}, v.Revisions...)
	v.Holds = append([]retentionHold{}, v.Holds...)
	r := retentionRevision{Number: len(v.Revisions) + 1, At: now, Actor: actor, Change: c}
	r.Digest = retentionDigest(r)
	if e := retentionApply(&v, r); e != nil {
		return retentionView{}, e
	}
	if ctx.Err() != nil || authorized == nil || !authorized() {
		return retentionView{}, errRetentionDenied
	}
	if e := g.commit(r); e != nil {
		return retentionView{}, errSecurityHistory
	}
	v = g.view
	v.CustodyState = "committed"
	v.RecoveredOnOpen = g.recovered
	return v, nil
}
func (h *securityHistory) retentionSimulation(ctx context.Context, days int, now time.Time) (retentionImpact, error) {
	var out retentionImpact
	if h == nil || !h.mu.TryLock() {
		return out, errSecurityHistory
	}
	defer h.mu.Unlock()
	now = now.UTC()
	if ctx.Err() != nil || !h.retentionReady(now) {
		return out, errSecurityHistory
	}
	v := h.governance.view
	if days == 0 {
		days = v.PolicyDays
	}
	if !retentionDaysValid(days) {
		return out, errRetentionInput
	}
	out = retentionImpact{Head: v.Head, AsOf: now, Days: days, TotalRows: len(h.rows), ArchivedRows: h.archivedRows, PhysicalDeletion: "disabled", Coverage: securityHistoryCoverage, AdvisoryOnly: true}
	isHeld := retentionHeldPredicate(v)
	cutoff := now.Add(-time.Duration(days) * 24 * time.Hour) // bounded to 3650 days (< duration maximum)
	for i, row := range h.rows {
		if ctx.Err() != nil {
			return retentionImpact{}, errSecurityHistory
		}
		e := row.event
		held := isHeld(e)
		if held {
			out.HeldRows++
			if i < h.archivedRows {
				out.HeldArchivedRows++
			}
		} else if e.OccurredAt != nil && e.OccurredAt.Before(cutoff) {
			out.AgeEligibleUnheldRows++
			if i < h.archivedRows {
				out.AgeEligibleUnheldArchivedRows++
			}
		} else {
			out.OtherRows++
		}
	}
	if !h.retentionReady(now) {
		return retentionImpact{}, errSecurityHistory
	}
	return out, nil
}

// Reject ambiguous/duplicate JSON keys at the HTTP boundary; exact supported fields.
func decodeRetentionChange(raw []byte) (retentionChange, error) {
	var c retentionChange
	if !utf8.Valid(raw) {
		return c, errRetentionInput
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return c, errRetentionInput
	}
	seen := map[string]bool{}
	allowed := map[string]bool{"expected_head": true, "action": true, "days": true, "hold_id": true, "target": true, "target_id": true, "ticket": true, "reason": true}
	for d.More() {
		tok, e = d.Token()
		key, ok := tok.(string)
		if e != nil || !ok || seen[key] || !allowed[key] {
			return c, errRetentionInput
		}
		seen[key] = true
		var v json.RawMessage
		if d.Decode(&v) != nil || bytes.Equal(v, []byte("null")) {
			return c, errRetentionInput
		}
	}
	if tok, e = d.Token(); e != nil || tok != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return c, errRetentionInput
	}
	if !seen["expected_head"] || !seen["action"] || !seen["ticket"] || !seen["reason"] || json.Unmarshal(raw, &c) != nil || !scopeDigest(c.ExpectedHead) {
		return c, errRetentionInput
	}
	return c, nil
}

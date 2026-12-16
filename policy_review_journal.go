package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Private config-adjacent storage; never rotate or automatically reconcile.
// Pending approval authority stays ephemeral; R3 persists version snapshots.
const reviewJournalMaxAttempts = 1024
const reviewJournalMaxRecord = 4096

// The separately budgeted typed peer directory does not enlarge the human journal.
func reviewJournalEntryLimitOK(entries []os.DirEntry) bool {
	human := 0
	for _, e := range entries {
		if e.Name() != haPeerNamespace {
			human++
		}
	}
	return human <= 4*reviewJournalMaxAttempts+1 && len(entries) <= 4*reviewJournalMaxAttempts+2
}

type reviewIntent struct {
	Version       string    `json:"version"`
	Base          string    `json:"base_sha256"`
	Target        string    `json:"target_sha256"`
	Author        string    `json:"author"`
	Reviewer      string    `json:"reviewer"`
	At            time.Time `json:"at"`
	Expires       time.Time `json:"expires_at"`
	Before        string    `json:"before_sha256"`
	After         string    `json:"after_sha256"`
	ProposalSHA   string    `json:"proposal_sha256,omitempty"`
	Authorization string    `json:"authorization,omitempty"`
}
type reviewOutcome struct {
	IntentSHA string    `json:"intent_sha256"`
	State     string    `json:"state"`
	At        time.Time `json:"at"`
}
type reviewJournal struct {
	dir  string
	lock *os.File
}

func openReviewJournal(configPath string) (*reviewJournal, error) {
	j, err := lockReviewJournal(configPath)
	if err != nil {
		return nil, err
	}
	if err = j.check(); err != nil {
		j.close()
		return nil, err
	}
	return j, nil
}
func lockReviewJournal(configPath string) (*reviewJournal, error) {
	if strings.TrimSpace(configPath) == "" {
		return nil, errors.New("review journal requires config path")
	}
	dir, err := filepath.Abs(configPath + ".policy-review")
	if err != nil {
		return nil, err
	}
	if err = os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) {
		return nil, errors.New("unsafe review journal directory")
	}
	if err = syncDeliveryDir(filepath.Dir(dir)); err != nil {
		return nil, err
	}
	lock, err := lockDeliveryFile(filepath.Join(dir, "journal.lock"))
	if err != nil {
		return nil, err
	}
	j := &reviewJournal{dir: dir, lock: lock}

	return j, nil
}
func (j *reviewJournal) close() { _ = j.lock.Close() }
func reviewJournalRead(path string, dst any) ([]byte, error) {
	return reviewJournalReadBounded(path, dst, reviewJournalMaxRecord)
}
func reviewJournalReadBounded(path string, dst any, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !deliverySingleLink(st) || !securityHistoryOwned(st) || st.Size() > limit {
		return nil, errors.New("unsafe review receipt")
	}
	b, err := packageReadState(path, limit, false)
	last, lastErr := os.Lstat(path)
	if err != nil || lastErr != nil || !sameAuditHistoryObservation(st, last) || !securityHistoryOwned(last) {
		return nil, errors.New("invalid review receipt")
	}
	if err = json.Unmarshal(b, dst); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(dst)
	if err != nil || string(canonical) != string(b) {
		return nil, errors.New("noncanonical review receipt")
	}
	return b, nil
}
func validReviewDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func (j *reviewJournal) check() error {
	if err := j.checkRecords(); err != nil {
		return err
	}
	return syncDeliveryDir(j.dir)
}

// Shared semantic authority for runtime and offline compatibility. No
// journal creation, lock creation, receipt rewrite or rehydration here.
func (j *reviewJournal) checkRecords() error {
	if err := j.checkRecordsExcept(""); err != nil {
		return err
	}
	return j.checkHAPeerSettled()
}

// Recovery may admit exactly one missing outcome, never a corrupt outcome or
// any other unfinished transaction. Ordinary admission has no exception.
func (j *reviewJournal) checkRecordsExcept(missing string) error {
	return j.checkRecordsWithPending(missing, nil)
}

// A non-nil pending map is for reconciliation only. Validate every record
// exactly as ordinary admission does, but collect *absent* outcomes. A
// partial, corrupt or orphan record is never treated as absent. The ordinary
// checker above remains strict and is the only admission authority.
func (j *reviewJournal) checkRecordsWithPending(missing string, pending map[string]reviewIntent) error {
	if _, err := j.readHAPeerRecords(); err != nil {
		return err
	}
	f, err := os.Open(j.dir)
	if err != nil {
		return err
	}
	defer f.Close()
	entries, err := f.ReadDir(4*reviewJournalMaxAttempts + 3)
	if err != nil && err != io.EOF {
		return err
	}
	if !reviewJournalEntryLimitOK(entries) {
		return errors.New("review journal capacity exhausted")
	}
	intents := map[string]bool{}
	outcomes := map[string]bool{}
	for _, e := range entries {
		n := e.Name()
		if n == "journal.lock" || n == haPeerNamespace {
			continue
		}
		id, suffix, ok := strings.Cut(n, ".")
		if !ok || !validDeliveryEventID(id) {
			return errors.New("unknown review journal entry")
		}
		switch suffix {
		case "proposal.json", "decision.json":
			continue
		case "intent.json":
			intents[id] = true
		case "outcome.json":
			outcomes[id] = true
		default:
			return errors.New("unknown review journal entry")
		}
	}
	if len(intents) > reviewJournalMaxAttempts {
		return errors.New("review journal capacity exhausted")
	}
	if missing != "" && (!intents[missing] || outcomes[missing]) {
		return errors.New("recovery requires exactly one missing outcome")
	}
	for id := range outcomes {
		if !intents[id] {
			return errors.New("orphan review outcome")
		}
	}
	history, _, err := j.history()
	if err != nil {
		return err
	}
	for id := range intents {
		var in reviewIntent
		b, err := reviewJournalRead(filepath.Join(j.dir, id+".intent.json"), &in)
		if err != nil || in.Version != id || !validReviewDigest(in.Base) || !validReviewDigest(in.Target) || !validReviewDigest(in.Before) || !validReviewDigest(in.After) || in.Base == in.Target || !samePolicyReviewMethod(in.Author, in.Reviewer) || !validReviewIntentAuthorization(in) || in.At.IsZero() || !in.At.Before(in.Expires) {
			return errors.New("invalid review intent; offline reconciliation required")
		}
		if entry, ok := history[id]; ok {
			if entry.State != "inactive" || in.ProposalSHA != entry.Digest || in.Base != entry.Proposal.Base || in.Target != entry.Proposal.Target || in.Author != entry.Proposal.Author || !in.Expires.Equal(entry.Proposal.Expires) || in.Before != reviewHash(entry.Proposal.Before) || in.After != reviewHash(entry.Proposal.After) {
				return errors.New("intent snapshot mismatch")
			}
		} else if in.ProposalSHA != "" {
			return errors.New("missing intent snapshot")
		}
		var out reviewOutcome
		if !outcomes[id] {
			if pending != nil {
				pending[id] = in
				continue
			}
			if id == missing {
				continue
			}
			return errors.New("unfinished review intent; offline reconciliation required")
		}
		_, err = reviewJournalRead(filepath.Join(j.dir, id+".outcome.json"), &out)
		if err != nil || out.IntentSHA != reviewHash(b) || (out.State != "applied" && out.State != "not_dispatched") || out.At.IsZero() {
			return errors.New("invalid review outcome; offline reconciliation required")
		}
	}
	return nil
}
func (j *reviewJournal) write(name string, v any) (string, error) {
	return j.writeBounded(name, v, reviewJournalMaxRecord)
}
func (j *reviewJournal) writeBounded(name string, v any, limit int) (string, error) {
	b, err := json.Marshal(v)
	if err != nil || len(b) > limit {
		return "", errors.New("invalid review record")
	}
	// No replacement; partial records remain and fence subsequent admission.
	path := filepath.Join(j.dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	n, err := f.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = f.Sync()
	}
	var written os.FileInfo
	if err == nil {
		written, err = f.Stat()
		if err == nil && (!validSecurityHistoryFile(written) || written.Size() != int64(len(b))) {
			err = errAuditCustody
		}
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if err = syncDeliveryDir(j.dir); err != nil {
		return "", err
	}
	// Bind the returned digest to the exact named private file, not just to
	// the bytes passed to Write. A failed observation leaves the record in
	// place and the existing journal recovery rules authoritative.
	observed, named, err := retentionRead(path, int64(limit))
	if err != nil || !sameAuditHistoryObservation(written, named) || !bytes.Equal(observed, b) {
		return "", errAuditCustody
	}
	return reviewHash(b), nil
}

// Legacy receipts omit authorization and must still prove distinct actors.
// Single-actor receipts require an exact persisted snapshot and matching actor.
func validReviewIntentAuthorization(in reviewIntent) bool {
	switch in.Authorization {
	case "":
		return in.Author != in.Reviewer
	case "single_actor":
		return in.Author == in.Reviewer && validReviewDigest(in.ProposalSHA)
	default:
		return false
	}
}
func (j *reviewJournal) begin(p policyReview, reviewer string, now time.Time, actions ...string) (string, error) {
	dir, err := os.Open(j.dir)
	if err != nil {
		return "", err
	}
	entries, err := dir.ReadDir(4*reviewJournalMaxAttempts + 3)
	_ = dir.Close()
	if (err != nil && err != io.EOF) || !reviewJournalEntryLimitOK(entries) {
		return "", errors.New("review journal capacity exhausted")
	}
	count := 0
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".intent.json") {
			count++
		}
	}
	if count >= reviewJournalMaxAttempts {
		return "", errors.New("review journal capacity exhausted")
	}
	action := "approve"
	if len(actions) == 1 {
		action = actions[0]
	} else if len(actions) != 0 {
		return "", errors.New("invalid authorization action")
	}
	if (action != "approve" && action != "apply") || !validDeliveryEventID(p.Version) || !samePolicyReviewMethod(p.Author, reviewer) || p.check(p.Version, p.Target, reviewer, action, now) != nil {
		return "", errors.New("invalid apply intent")
	}
	history, _, err := j.history()
	if err != nil {
		return "", err
	}
	var snapshot string
	if entry, ok := history[p.Version]; ok {
		b, e := json.Marshal(p)
		if e != nil || entry.State != "inactive" || reviewHash(b) != entry.Digest {
			return "", errors.New("proposal snapshot mismatch")
		}
		snapshot = entry.Digest
	}
	authorization := ""
	if action == "apply" {
		authorization = "single_actor"
	}
	in := reviewIntent{p.Version, p.Base, p.Target, p.Author, reviewer, now.UTC(), p.Expires.UTC(), reviewHash(p.Before), reviewHash(p.After), snapshot, authorization}
	if !validReviewIntentAuthorization(in) {
		return "", errors.New("invalid authorization evidence")
	}
	return j.write(p.Version+".intent.json", in)
}

// beginAudited locates the attempt durably before emitting any apply-intent
// audit. An unsuccessful audit leaves the journal unresolved, even if the
// audit write may have committed. Never synthesize a terminal or retry it.
// Callers hold the existing journal lock and dispatch only on nil error.
func (j *reviewJournal) beginAudited(p policyReview, reviewer string, now time.Time, action string, audit func() bool) (string, error) {
	if audit == nil {
		return "", errors.New("apply intent audit unavailable")
	}
	digest, err := j.begin(p, reviewer, now, action)
	if err != nil {
		return "", err
	}
	if !audit() {
		return "", errors.New("reserved review intent; audit uncertain; reconciliation required")
	}
	return digest, nil
}

func (j *reviewJournal) finish(version, digest, state string) error {
	if !validDeliveryEventID(version) || !validReviewDigest(digest) || (state != "applied" && state != "not_dispatched") {
		return errors.New("invalid review outcome")
	}
	_, err := j.write(version+".outcome.json", reviewOutcome{digest, state, time.Now().UTC()})
	return err
}

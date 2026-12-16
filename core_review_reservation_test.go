package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Deferred qualification: use the existing journal, never dispatch product policy.
func TestCoreReviewReservationPrecedesAudit(t *testing.T) {
	for _, durable := range []bool{false, true} {
		path, p, _ := journalFixture(t)
		p.Before = []byte(`{"engine_mode":"DetectionOnly","policies":[],"sites":[]}`)
		p.After = []byte(`{"engine_mode":"On","policies":[],"sites":[]}`)
		j, err := openReviewJournal(path)
		if err != nil {
			t.Fatal(err)
		}
		if err = j.saveProposal(p); err != nil {
			j.close()
			t.Fatal(err)
		}
		called := 0
		digest, err := j.beginAudited(p, p.Author, time.Now(), "apply", func() bool {
			called++
			var in reviewIntent
			raw, e := reviewJournalRead(filepath.Join(j.dir, p.Version+".intent.json"), &in)
			if e != nil || in.Version != p.Version || in.Reviewer != p.Author || !validReviewDigest(in.ProposalSHA) || !validReviewDigest(reviewHash(raw)) || j.checkRecordsExcept(p.Version) != nil || j.checkRecords() == nil {
				t.Error("audit before exact reservation")
			}
			return durable
		})
		if called != 1 || (err == nil) != durable || (digest != "") != durable {
			t.Error("unexpected reservation disposition", called, digest, err)
		}
		if _, e := os.Lstat(filepath.Join(j.dir, p.Version+".outcome.json")); !os.IsNotExist(e) {
			t.Error("fabricated outcome", e)
		}
		j.close()
		if other, e := openReviewJournal(path); e == nil {
			other.close()
			t.Fatal("unresolved reservation admitted on restart")
		}
	}
}

func TestCoreReviewReservationFailureDoesNotEmitAudit(t *testing.T) {
	path, p, _ := journalFixture(t)
	j, err := openReviewJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer j.close()
	called := 0
	// No persisted proposal means single-actor reservation is invalid.
	digest, err := j.beginAudited(p, p.Author, time.Now(), "apply", func() bool { called++; return true })
	if err == nil || digest != "" || called != 0 {
		t.Fatal("failed reservation emitted audit", digest, err, called)
	}
	if _, e := os.Lstat(filepath.Join(j.dir, p.Version+".intent.json")); !os.IsNotExist(e) {
		t.Fatal("unexpected intent", e)
	}
}

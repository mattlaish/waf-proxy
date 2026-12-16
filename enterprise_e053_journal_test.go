package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func journalFixture(t *testing.T) (string, policyReview, string) {
	t.Helper()
	return filepath.Join(t.TempDir(), "config.json"), newPolicyReview(strings.Repeat("a", 32), oidcUserPrefix+strings.Repeat("a", 64), []byte("old"), []byte("new"), []byte("before"), []byte("after"), time.Now()), oidcUserPrefix + strings.Repeat("b", 64)
}
func TestE053JournalUnfinishedAcrossReopen(t *testing.T) {
	path, p, reviewer := journalFixture(t)
	j, err := openReviewJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = j.begin(p, reviewer, time.Now()); err != nil {
		t.Fatal(err)
	}
	if other, err := openReviewJournal(path); err == nil {
		other.close()
		t.Fatal("concurrent journal owner")
	}
	j.close()
	if other, err := openReviewJournal(path); err == nil {
		other.close()
		t.Fatal("unfinished intent admitted after reopen")
	}
}
func TestE053JournalCompletedAndCorrupt(t *testing.T) {
	for _, state := range []string{"applied", "not_dispatched"} {
		t.Run(state, func(t *testing.T) {
			path, p, reviewer := journalFixture(t)
			j, err := openReviewJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := j.begin(p, reviewer, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = j.begin(p, reviewer, time.Now()); err == nil {
				t.Fatal("overwrote intent")
			}
			if err = j.finish(p.Version, digest, state); err != nil {
				t.Fatal(err)
			}
			if err = j.finish(p.Version, digest, state); err == nil {
				t.Fatal("overwrote outcome")
			}
			j.close()
			j, err = openReviewJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			j.close()
			if err = os.WriteFile(filepath.Join(j.dir, p.Version+".outcome.json"), []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			if j, err = openReviewJournal(path); err == nil {
				j.close()
				t.Fatal("invalid receipt admitted")
			}
		})
	}
}
func TestE053JournalUnsafeAndOrphan(t *testing.T) {
	for _, kind := range []string{"directory_symlink", "directory_mode", "orphan", "unknown", "partial_intent", "receipt_symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			path, p, _ := journalFixture(t)
			dir := path + ".policy-review"
			if kind == "directory_symlink" {
				if err := os.Symlink(t.TempDir(), dir); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				var err error
				switch kind {
				case "directory_mode":
					err = os.Chmod(dir, 0755)
				case "orphan":
					err = os.WriteFile(filepath.Join(dir, p.Version+".outcome.json"), []byte(`{}`), 0600)
				case "unknown":
					err = os.WriteFile(filepath.Join(dir, "unexpected"), nil, 0600)
				case "partial_intent":
					err = os.WriteFile(filepath.Join(dir, p.Version+".intent.json"), []byte(`{`), 0600)
				case "receipt_symlink":
					err = os.Symlink(path, filepath.Join(dir, p.Version+".intent.json"))
				case "hardlink":
					if err = os.WriteFile(path, []byte(`{}`), 0600); err == nil {
						err = os.Link(path, filepath.Join(dir, p.Version+".intent.json"))
					}
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if j, err := openReviewJournal(path); err == nil {
				j.close()
				t.Fatal("unsafe storage admitted")
			}
		})
	}
}

// A single actor is explicit and snapshot-bound; legacy two-actor receipts
// still use their original encoding and may not masquerade as single actor.
func TestE053SingleActorJournalAuthorization(t *testing.T) {
	path, p, other := journalFixture(t)
	p.Before = []byte(`{"engine_mode":"DetectionOnly","policies":[],"sites":[]}`)
	p.After = []byte(`{"engine_mode":"On","policies":[],"sites":[]}`)
	j, err := openReviewJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if j != nil {
			j.close()
		}
	}()
	if _, err = j.begin(p, p.Author, time.Now(), "apply"); err == nil {
		t.Fatal("snapshotless self apply")
	}
	if err = j.saveProposal(p); err != nil {
		t.Fatal(err)
	}
	if _, err = j.begin(p, other, time.Now(), "apply"); err == nil {
		t.Fatal("different actor")
	}
	if _, err = j.begin(p, p.Author, time.Now(), "approve"); err == nil {
		t.Fatal("legacy approval mislabeled")
	}
	digest, err := j.begin(p, p.Author, time.Now(), "apply")
	if err != nil {
		t.Fatal(err)
	}
	var in reviewIntent
	if _, err = reviewJournalRead(filepath.Join(j.dir, p.Version+".intent.json"), &in); err != nil || in.Authorization != "single_actor" || in.Reviewer != p.Author || !validReviewDigest(in.ProposalSHA) {
		t.Fatal(in, err)
	}
	for _, mode := range []string{"", "unknown"} {
		bad := in
		bad.Authorization = mode
		if validReviewIntentAuthorization(bad) {
			t.Fatal("bad mode", mode)
		}
	}
	if err = j.finish(p.Version, digest, "applied"); err != nil {
		t.Fatal(err)
	}
	j.close()
	j = nil
	j, err = openReviewJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = j.begin(p, p.Author, time.Now(), "apply"); err == nil {
		t.Fatal("receipt replay")
	}
}

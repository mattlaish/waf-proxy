package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCoreReviewedInventoryIsolation(t *testing.T) {
	cfg := Config{EngineMode: "On", Policies: []PolicyConfig{{Name: "default", RulesPath: "/existing/rules", ParanoiaLevel: 1}, {Name: "unused", RulesPath: "/existing/rules"}}, Sites: []SiteConfig{{Name: "site", Policy: "default"}}}
	clone := cfg.Policies[0]
	clone.Name = "new"
	for _, tc := range []struct {
		name   string
		mutate func(*reviewPolicySet)
		ok     bool
	}{
		{"exact clone", func(p *reviewPolicySet) { p.Policies = append(p.Policies, clone) }, true},
		{"unused removal", func(p *reviewPolicySet) { p.Policies = p.Policies[:1] }, true},
		{"bound removal", func(p *reviewPolicySet) { p.Policies = p.Policies[1:] }, false},
		{"new path", func(p *reviewPolicySet) { q := clone; q.RulesPath = "/new/path"; p.Policies = append(p.Policies, q) }, false},
		{"tuned clone", func(p *reviewPolicySet) { q := clone; q.ParanoiaLevel = 2; p.Policies = append(p.Policies, q) }, false},
		{"mixed site", func(p *reviewPolicySet) { p.Policies = append(p.Policies, clone); p.Sites[0].Policy = "new" }, false},
		{"existing path edit", func(p *reviewPolicySet) { p.Policies[0].RulesPath = "/other" }, false},
		{"mixed permanent edit", func(p *reviewPolicySet) { p.Policies = append(p.Policies, clone); p.Policies[0].ParanoiaLevel = 3 }, false},
		{"duplicate", func(p *reviewPolicySet) { p.Policies = append(p.Policies, p.Policies[0]) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copyCfg, e := cloneConfig(cfg)
			if e != nil {
				t.Fatal(e)
			}
			p := policyProjection(copyCfg)
			tc.mutate(&p)
			if (validateReviewedPolicyInventory(cfg, p) == nil) != tc.ok {
				t.Fatal("unexpected inventory decision")
			}
		})
	}
	cfg.HA.Enabled = true
	p := policyProjection(cfg)
	p.Policies = append(p.Policies, clone)
	if validateReviewedPolicyInventory(cfg, p) == nil {
		t.Fatal("HA inventory mutation admitted")
	}
}

func TestCoreReviewImageCompatibility(t *testing.T) {
	cfg, p, reviewer := journalFixture(t)
	j, e := openReviewJournal(cfg)
	if e != nil {
		t.Fatal(e)
	}
	d, e := j.begin(p, reviewer, time.Now())
	if e != nil {
		j.close()
		t.Fatal(e)
	}
	j.close()
	if verifyPackageReviewJournalDir(filepath.Dir(cfg)) == nil {
		t.Fatal("unfinished intent admitted")
	}
	j, e = lockReviewJournal(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if e = j.finish(p.Version, d, "not_dispatched"); e != nil {
		j.close()
		t.Fatal(e)
	}
	j.close()
	path := filepath.Join(cfg+".policy-review", p.Version+".outcome.json")
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyPackageReviewJournalDir(filepath.Dir(cfg)); e != nil {
		t.Fatal(e)
	}
	after, e := os.ReadFile(path)
	if e != nil || string(before) != string(after) {
		t.Fatal("checker modified receipt", e)
	}
	if e = os.Remove(filepath.Join(cfg+".policy-review", "journal.lock")); e != nil {
		t.Fatal(e)
	}
	if verifyPackageReviewJournalDir(filepath.Dir(cfg)) == nil {
		t.Fatal("missing lock admitted")
	}
	if _, e = os.Lstat(filepath.Join(cfg+".policy-review", "journal.lock")); !os.IsNotExist(e) {
		t.Fatal("checker created lock")
	}
}

func TestCoreInvestigationUncertainFence(t *testing.T) {
	s := newBOLAPolicyStore()
	now := time.Now().UTC()
	s.now = func() time.Time { return now }
	cfg := filepath.Join(t.TempDir(), "config.json")
	id := strings.Repeat("a", 40)
	actor := oidcUserPrefix + strings.Repeat("b", 64)
	digest := strings.Repeat("c", 64)
	req := investigationChange{State: bolaWorkflowAcknowledged, ReasonCode: "INVESTIGATING", EvidenceSHA256: digest}
	row, e := s.commitInvestigation(cfg, "BOLA", id, id, digest, actor, 1, now, req, coreFakeInvestigationAudit(actor, true))
	if e != nil {
		t.Fatal(e)
	}
	s.mu.Lock()
	s.persistenceUncertain = true
	view := s.projectStoredInvestigation("BOLA", digest, &row)
	s.mu.Unlock()
	if !view.PersistenceUncertain || view.State != bolaWorkflowOpen || view.AuthorizationEstablished {
		t.Fatal(view)
	}
	req.ReviewRevision = investigationHash(row)
	called := false
	if _, e = s.commitInvestigation(cfg, "BOLA", id, id, digest, actor, 1, now, req, func(action, detail, reservedID string) auditEntry {
		called = true
		return coreFakeInvestigationAudit(actor, true)(action, detail, reservedID)
	}); !errors.Is(e, errInvestigationUncertain) || called {
		t.Fatal("uncertain mutation admitted", e)
	}
	if !errors.Is(s.save(cfg), errInvestigationUncertain) {
		t.Fatal("uncertain autosave admitted")
	}
}

func TestCoreOutboxDuplicateAndScratchCustody(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	o := e061Open(t, dir)
	now := time.Now().UTC()
	r := e061Record(t, e061Config("http://127.0.0.1:1/"), now)
	if e := o.append(r); e != nil {
		t.Fatal(e)
	}
	if e := o.complete(r.EventID, now, false, nil); e != nil {
		t.Fatal(e)
	}
	if e := o.append(r); e == nil {
		t.Fatal("recent duplicate admitted")
	}
	o.close()
	scratch := filepath.Join(dir, "state.tmp")
	if e := os.WriteFile(scratch, []byte("uncertain"), 0600); e != nil {
		t.Fatal(e)
	}
	state := filepath.Join(dir, "state.json")
	if e := os.WriteFile(state, []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	if n, e := openNotificationOutbox(dir); e == nil {
		n.close()
		t.Fatal("corrupt state admitted")
	}
	if b, e := os.ReadFile(scratch); e != nil || string(b) != "uncertain" {
		t.Fatal("scratch evidence discarded", e)
	}
}

package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestE022ExactEvidenceAndReviewCAS(t *testing.T) {
	now := time.Now().UTC()
	s := newBOLAPolicyStore()
	s.now = func() time.Time { return now }
	cfg := filepath.Join(t.TempDir(), "config.json")
	id := strings.Repeat("a", 40)
	actor := oidcUserPrefix + strings.Repeat("b", 64)
	c := BOLACandidate{ID: id, EvidenceCount: 1, FirstSeen: now, LastSeen: now, ExpiresAt: now.Add(time.Hour)}
	d := investigationHash(c)
	req := investigationChange{State: bolaWorkflowAcknowledged, ReasonCode: "CONFIRMED_OBSERVATION", EvidenceSHA256: d}
	row, err := s.commitInvestigation(cfg, "BOLA", id, id, d, actor, 1, now, req, coreFakeInvestigationAudit(actor, true))
	if err != nil {
		t.Fatal(err)
	}
	if v := projectInvestigation("BOLA", d, &row); v.State != bolaWorkflowAcknowledged || v.AuthorizationEstablished {
		t.Fatal(v)
	}
	if _, err = s.commitInvestigation(cfg, "BOLA", id, id, d, actor, 1, now, req, coreFakeInvestigationAudit(actor, true)); !errors.Is(err, errInvestigationConflict) {
		t.Fatal("stale revision accepted", err)
	}
	req.ReviewRevision = investigationHash(row)
	req.State = bolaWorkflowResolved
	req.ReasonCode = "FIX_DEPLOYED"
	c.EvidenceCount++ // even if timestamp is unchanged, the evidence is different
	changed := investigationHash(c)
	if _, err = s.commitInvestigation(cfg, "BOLA", id, id, changed, actor, 2, now, req, coreFakeInvestigationAudit(actor, true)); !errors.Is(err, errInvestigationConflict) {
		t.Fatal("stale evidence accepted", err)
	}
	if v := projectInvestigation("BOLA", changed, &row); v.State != bolaWorkflowOpen || !v.Reopened {
		t.Fatal(v)
	}
	restored := newBOLAPolicyStore()
	restored.now = s.now
	if err = restored.load(cfg); err != nil {
		t.Fatal(err)
	}
	if v := projectInvestigation("BOLA", d, restored.reviews[id]); v.ReviewRevision != req.ReviewRevision || v.State != bolaWorkflowAcknowledged {
		t.Fatal(v)
	}
}

func TestE022SequenceNamespaceAndFailedPersistence(t *testing.T) {
	now := time.Now().UTC()
	s := newBOLAPolicyStore()
	s.now = func() time.Time { return now }
	id := strings.Repeat("c", 40)
	key := sequenceInvestigationKey(id)
	if key == id {
		t.Fatal("namespace collision")
	}
	row := SequenceViolation{ID: id, Time: now, ExpiresAt: now.Add(time.Hour)}
	d := investigationHash(row)
	req := investigationChange{State: bolaWorkflowAcknowledged, ReasonCode: "INVESTIGATING", EvidenceSHA256: d}
	actor := oidcUserPrefix + strings.Repeat("d", 64)
	cfg := filepath.Join(t.TempDir(), "config.json")
	if _, err := s.commitInvestigation(cfg, "SEQUENCE", key, id, d, actor, 1, now, req, coreFakeInvestigationAudit(actor, false)); err == nil {
		t.Fatal("missing audit accepted")
	}
	if s.pending == nil || s.pending.Phase != "reserved" || !s.persistenceUncertain {
		t.Fatal("missing durable intent must retain reserved predecessor")
	}
	s = newBOLAPolicyStore()
	s.now = func() time.Time { return now }
	cfg = filepath.Join(t.TempDir(), "config.json")
	if _, err := s.commitInvestigation(filepath.Join(cfg, "missing", "config.json"), "SEQUENCE", key, id, d, actor, 1, now, req, coreFakeInvestigationAudit(actor, true)); err == nil {
		t.Fatal("failed write accepted")
	}
	if s.reviews[key] != nil {
		t.Fatal("failed write published")
	}
	if _, err := s.commitInvestigation(cfg, "SEQUENCE", key, id, d, actor, 1, now, req, coreFakeInvestigationAudit(actor, true)); err != nil {
		t.Fatal(err)
	}
	view := s.sequenceInvestigationViews([]SequenceViolation{row})
	if len(view) != 1 || view[0].Investigation.State != bolaWorkflowAcknowledged || view[0].Investigation.AuthorizationEstablished {
		t.Fatal(view)
	}
	if v := projectInvestigation("BOLA", d, s.reviews[key]); v.State != bolaWorkflowOpen {
		t.Fatal("cross-kind review accepted", v)
	}
}

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Authored regression: the first audit callback must see the exact reserved
// predecessor on disk, not an already published candidate.
func TestCoreSchemaReservedBeforeIntent(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	s := newSchemaStore()
	id := schemaCandidateID("fixture")
	actor := e052User("b")
	c := &SchemaCandidate{ID: id, OperationID: "fixture", Status: "CANDIDATE", Version: 1}
	s.candidates[id] = c
	called := 0
	_, err := s.commitExactSchemaReview(cfg, id, investigationHash(cloneSchemaCandidate(c)), "approve", actor, func(action, detail, reservedID string) auditEntry {
		called++
		raw, e := os.ReadFile(filepath.Join(dir, "api-schema.json"))
		var v schemaStateFile
		if e != nil || json.Unmarshal(raw, &v) != nil || v.Pending == nil || v.Pending.Phase != "reserved" || v.Pending.IntentID != reservedID || validateSchemaReviewPending(v) != nil || action != "api_schema_review.intent" {
			t.Fatal("reservation missing or wrong", e)
		}
		return auditEntry{} // failure must leave exact predecessor, not publish
	})
	if !errors.Is(err, errInvestigationUncertain) || called != 1 || s.pending == nil || s.candidates[id].Status != "CANDIDATE" {
		t.Fatal("reservation not fenced", err)
	}
	again := newSchemaStore()
	if e := again.load(cfg); e != nil || again.pending == nil || again.pending.Phase != "reserved" || !again.reviewUncertain {
		t.Fatal("restart reservation", e)
	}
}

func TestCoreInvestigationReservedBeforeIntent(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	s := newBOLAPolicyStore()
	now := time.Now().UTC()
	s.now = func() time.Time { return now }
	id := strings.Repeat("a", 40)
	digest := strings.Repeat("b", 64)
	actor := e052User("c")
	q := investigationChange{State: bolaWorkflowAcknowledged, ReasonCode: "INVESTIGATING", EvidenceSHA256: digest}
	_, err := s.commitInvestigation(cfg, "BOLA", id, id, digest, actor, 1, now, q, func(action, detail, reservedID string) auditEntry {
		raw, e := os.ReadFile(filepath.Join(dir, "api-bola-policy.json"))
		var v bolaPolicyStateFile
		if e != nil || json.Unmarshal(raw, &v) != nil || v.Pending == nil || v.Pending.Phase != "reserved" || v.Pending.IntentID != reservedID || len(v.Reviews) != 0 || validateInvestigationPending(v) != nil {
			t.Fatal("reservation missing", e)
		}
		return auditEntry{}
	})
	if !errors.Is(err, errInvestigationUncertain) || s.pending == nil || s.reviews[id] != nil {
		t.Fatal("publication without intent", err)
	}
	again := newBOLAPolicyStore()
	again.now = s.now
	if e := again.load(cfg); e != nil || again.pending == nil || again.pending.Phase != "reserved" {
		t.Fatal("restart reservation", e)
	}
}

func TestCoreContractReservedPredecessorCustody(t *testing.T) {
	s := newContractStore()
	v := s.snapshotLocked()
	v.Pending = &contractImportPending{Kind: "import", Phase: "reserved", Actor: e052User("b"), IntentID: strings.Repeat("a", 32), BaseSHA: contractStateDigest(v), InputSHA: strings.Repeat("b", 64), ResultSHA: strings.Repeat("c", 64), VersionID: strings.Repeat("d", 16)}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if e := atomicWriteJSONMode(filepath.Join(dir, "api-contracts.json"), v, true, packageAPIStateMax); e != nil {
		t.Fatal(e)
	}
	if verifyPackageAPIStateDir(dir) == nil || verifyAPIStateDir(dir, true) != nil {
		t.Fatal("offline/runtime reservation admission conflated")
	}
	again := newContractStore()
	if e := again.load(cfg); e != nil || again.importReady() || again.pending == nil || again.pending.Phase != "reserved" {
		t.Fatal("reservation lost", e)
	}
	v.Pending.BaseSHA = strings.Repeat("e", 64)
	if validateContractImportPending(v) == nil {
		t.Fatal("mismatched base accepted")
	}
}

func TestCoreHistoryContendedSynchronousAdmission(t *testing.T) {
	h := &securityHistory{}
	h.syncIngress.Store(true)
	b := r9Batch(time.Now().UTC(), strings.Repeat("c", 32))
	h.ingress.Lock()
	h.offer(b)
	h.ingress.Unlock()
	if h.dropped.Load() != 1 || h.syncCommitted.Load() != 0 {
		t.Fatal("ingress contention not refused")
	}
	h.mu.Lock()
	h.offer(b)
	h.mu.Unlock()
	if h.refused.Load() != 1 || h.syncCommitted.Load() != 0 {
		t.Fatal("writer contention not refused")
	}
}

func TestCoreCapturedStateDuplicateKeysRefused(t *testing.T) {
	c := &SchemaCandidate{ID: "c", OperationID: "op"}
	if validateCapturedSchemaKeys(schemaStateFile{Candidates: []*SchemaCandidate{c, c}}) == nil {
		t.Fatal("candidate collapse")
	}
	f := schemaFieldAggregate{Location: "body", Path: "field"}
	if validateCapturedSchemaKeys(schemaStateFile{Aggregates: []schemaAggregateState{{OperationID: "op", Fields: []schemaFieldAggregate{f, f}}}}) == nil {
		t.Fatal("field collapse")
	}
	r := BOLAEvidenceReview{CandidateID: "r"}
	if validateCapturedInvestigationKeys(bolaPolicyStateFile{Reviews: []BOLAEvidenceReview{r, r}}) == nil {
		t.Fatal("review collapse")
	}
}

func TestCoreCapturedContractObservationConflict(t *testing.T) {
	v := contractStateFile{Operations: map[string][]ContractOperation{"v": {{ID: "cop", Method: "GET", Path: "/resource"}}}, Bindings: map[string][]OperationBinding{"v": {{ContractOperationID: "cop", APIOperationID: "op", Method: "GET", Path: "/resource"}}}}
	if validateCapturedContractBindings(v, map[string]string{"op": "POST"}) == nil {
		t.Fatal("conflicting captured method accepted")
	}
	if validateCapturedContractBindings(v, nil) != nil {
		t.Fatal("missing historical observation misinterpreted")
	}
}

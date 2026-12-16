package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Authored source-only regression: the missing outcome is admissible only
// to the recovery validator; an ordinary open remains fenced.
func TestCoreJournalExactOutcomeRecovery(t *testing.T) {
	path, p, _ := journalFixture(t)
	p.Before = []byte(`{"engine_mode":"DetectionOnly","policies":[],"sites":[]}`)
	p.After = []byte(`{"engine_mode":"On","policies":[],"sites":[]}`)
	j, e := openReviewJournal(path)
	if e != nil {
		t.Fatal(e)
	}
	defer j.close()
	if e = j.saveProposal(p); e != nil {
		t.Fatal(e)
	}
	a := r19Audit(t, filepath.Join(t.TempDir(), "audit.jsonl"))
	if !a.add(p.Author, "policy_review.submitted", reviewAuditDetail(p)) || !a.add(p.Author, "policy_review.single_actor_apply_intent", reviewAuditDetail(p)) {
		t.Fatal("fixture audit")
	}
	digest, e := j.begin(p, p.Author, time.Now(), "apply")
	if e != nil {
		t.Fatal(e)
	}
	var in reviewIntent
	if _, e = reviewJournalRead(filepath.Join(j.dir, p.Version+".intent.json"), &in); e != nil {
		t.Fatal(e)
	}
	if j.check() == nil || j.checkRecordsExcept(p.Version) != nil {
		t.Fatal("ordinary and recovery admission conflated")
	}
	if _, _, e = exactReviewTerminal(context.Background(), a, p, in, digest, strings.Repeat("f", 32)); e == nil {
		t.Fatal("missing terminal accepted")
	}
	terminal := a.addEntry(p.Author, "policy_review.applied", reviewAuditDetail(p))
	out, prior, e := exactReviewTerminal(context.Background(), a, p, in, digest, terminal.EventID)
	if e != nil || prior || out.State != "applied" || out.IntentSHA != digest {
		t.Fatal(out, prior, e)
	}
	if !a.add(p.Author, reviewOutcomeReconciled, reviewRecoveryDetail(p, digest, terminal.EventID, out.State)) {
		t.Fatal("fixture recovery audit")
	}
	out, prior, e = exactReviewTerminal(context.Background(), a, p, in, digest, terminal.EventID)
	if e != nil || !prior {
		t.Fatal("prior exact evidence not recognized", e)
	}
	if _, e = j.write(p.Version+".outcome.json", out); e != nil || j.check() != nil {
		t.Fatal("reconstructed journal invalid", e)
	}
	if j.checkRecordsExcept(p.Version) == nil {
		t.Fatal("existing outcome must never be rewritten")
	}
}

func TestCoreReviewOutcomeRefusesScopedAndConflictingEvidence(t *testing.T) {
	for _, mode := range []string{"scoped", "competing_terminal"} {
		t.Run(mode, func(t *testing.T) {
			_, p, _ := journalFixture(t)
			a := r19Audit(t, filepath.Join(t.TempDir(), "audit.jsonl"))
			if !a.add(p.Author, "policy_review.submitted", reviewAuditDetail(p)) {
				t.Fatal("fixture")
			}
			if mode == "scoped" && !a.add(p.Author, "rbac.site.virtual_patch.intent", "version="+p.Version) {
				t.Fatal("fixture")
			}
			if !a.add(p.Author, "policy_review.single_actor_apply_intent", reviewAuditDetail(p)) {
				t.Fatal("fixture")
			}
			in := reviewIntent{Reviewer: p.Author, Authorization: "single_actor", At: time.Now().UTC()}
			terminal := a.addEntry(p.Author, "policy_review.applied", reviewAuditDetail(p))
			if mode == "competing_terminal" && !a.add(p.Author, "policy_review.intent_expired_or_session_revoked", reviewAuditDetail(p)) {
				t.Fatal("fixture")
			}
			if _, _, e := exactReviewTerminal(context.Background(), a, p, in, strings.Repeat("e", 64), terminal.EventID); e == nil {
				t.Fatal("conflict accepted")
			}
		})
	}
}

func TestCoreReviewConfigRecoveryRequiresExactImage(t *testing.T) {
	cfg := defaultConfig()
	path := filepath.Join(t.TempDir(), "config.json")
	if e := saveConfig(path, cfg); e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if !confirmReviewConfig(path, cfg, reviewHash(raw)) {
		t.Fatal("exact image refused")
	}
	if confirmReviewConfig(path, cfg, strings.Repeat("e", 64)) {
		t.Fatal("wrong digest admitted")
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if confirmReviewConfig(path, cfg, reviewHash(raw)) {
		t.Fatal("noncanonical image admitted")
	}
}

func TestCoreAuditTerminalReserve(t *testing.T) {
	a := r19Audit(t, filepath.Join(t.TempDir(), "audit.jsonl"))
	for i := 1; i < adminAuditSegments; i++ {
		if !a.add("fixture", "before", "record") || a.rotateAudit() != nil {
			t.Fatal("fixture rotation")
		}
	}
	path := a.activeAuditPath()
	// Fill only the ordinary portion of the existing last segment with
	// bounded valid legacy JSON lines. No deletion/rotation of this segment.
	line := []byte(`{"time":"fixture","action":"fill","detail":"` + strings.Repeat("x", 4096) + `"}` + "\n")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if e != nil {
		t.Fatal(e)
	}
	limit := adminAuditRotateBytes - coreAuditRecoveryReserve
	for n := int64(0); n+int64(len(line)) <= limit; n += int64(len(line)) {
		if _, e = f.Write(line); e != nil {
			f.Close()
			t.Fatal(e)
		}
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	prior, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if a.add("fixture", "ordinary", strings.Repeat("x", 8192)) {
		t.Fatal("ordinary event consumed recovery reserve")
	}
	if !a.add(e052User("b"), reviewOutcomeReconciled, "fixture terminal observation") {
		t.Fatal("terminal reserve refused")
	}
	after, e := os.ReadFile(path)
	if e != nil || !strings.HasPrefix(string(after), string(prior)) || len(after) <= len(prior) {
		t.Fatal("prior evidence changed", e)
	}
	if coreAuditRecoveryRecord("api_contract_import.intent") || coreAuditRecoveryRecord("unknown.reconciled") {
		t.Fatal("reserve admitted new intent or unknown family")
	}
}

func TestCoreIngressStopLockDeadline(t *testing.T) {
	h := &securityHistory{done: make(chan struct{}), queue: make(chan securityHistoryBatch, 1)}
	h.ingress.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if e := h.stop(ctx); !errors.Is(e, context.DeadlineExceeded) || h.closed {
		t.Fatal("shutdown did not preserve in-flight ownership", e)
	}
	h.ingress.Unlock()
}

func TestCoreCapturedOperationCanonicalIdentity(t *testing.T) {
	op := apiOperation{Site: "site", Method: "GET", Path: "/record"}
	op.ID = apiOperationID(op.Site, op.Method, op.Path)
	op.Fingerprint = operationFingerprint(op.Method, op.Path)
	v := apiOperationsStateFile{Version: 1, Ops: []apiOperation{op}}
	if _, e := capturedOperationMethods(v); e != nil {
		t.Fatal(e)
	}
	v.Ops[0].Method = "POST"
	if _, e := capturedOperationMethods(v); e == nil {
		t.Fatal("forged captured identity accepted")
	}
	v.Ops[0].ID = apiOperationID(op.Site, "POST", op.Path)
	if _, e := capturedOperationMethods(v); e == nil {
		t.Fatal("inconsistent fingerprint accepted")
	}
	v.Ops[0].ID = ""
	v.Ops[0].Fingerprint = ""
	if _, e := capturedOperationMethods(v); e != nil {
		t.Fatal("legacy absent derived values refused", e)
	}
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func coreFakeInvestigationAudit(actor string, ok bool) func(string, string, string) auditEntry {
	return func(action, detail, reservedID string) auditEntry {
		now := time.Now().UTC()
		id := reservedID
		if id == "" {
			id = strings.Repeat("a", 32)
		}
		if strings.HasSuffix(action, ".committed") {
			id = strings.Repeat("b", 32)
		}
		return auditEntry{EventID: id, User: actor, Action: action, Detail: detail, CreatedAt: now.Format(time.RFC3339Nano), Time: now.Format("2006-01-02 15:04:05"), Durable: ok}
	}
}
func TestCoreRuntimeSettingsIsolation(t *testing.T) {
	c := defaultConfig()
	c.ReadTimeoutSec = 15
	c.IdleTimeoutSec = 60
	c.BackendTimeoutSec = 30
	p := policyProjection(c)
	p.RuntimeSettings.ReadTimeoutSec = 20
	p.RuntimeSettings.DurableNotificationIngress = true
	target, err := cloneConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = applyReviewedRuntimeSettings(c, &target, p); err != nil || target.ReadTimeoutSec != 20 || !target.Notify.DurableIngress || c.Notify.DurableIngress {
		t.Fatal(err)
	}
	p.EngineMode = "Off"
	if applyReviewedRuntimeSettings(c, &target, p) == nil {
		t.Fatal("mixed mutation")
	}
	var r reviewRuntimeSettings
	if json.Unmarshal([]byte(`{"read_timeout_sec":10}`), &r) == nil {
		t.Fatal("missing fields admitted")
	}
	p = policyProjection(c)
	p.RuntimeSettings = nil
	target = c
	if applyReviewedRuntimeSettings(c, &target, p) != nil || reviewedRuntimeSettingsChanged(c, target) {
		t.Fatal("legacy projection changed settings")
	}
}
func TestCoreLegacyPreviewPreservesFieldsAndRefusesDeny(t *testing.T) {
	c := e052Config()
	c.Sites[0].PagePolicies = []PagePolicy{{Path: "/login", Match: "prefix", Fields: []FieldPolicy{{Name: "username", Required: true}}, ExcludeRuleIDs: []int{100}}}
	v, e := prepareLegacyPagePreview(c, legacyPagePreviewRequest{Site: "a", Path: "/login", RuleIDs: []int{200}})
	if e != nil || v.Prior == nil || len(v.Replacement.Fields) != 1 || len(v.Replacement.ExcludeRuleIDs) != 2 || len(c.Sites[0].PagePolicies[0].ExcludeRuleIDs) != 1 {
		t.Fatal(e)
	}
	c.Sites[0].PagePolicies[0].Action = "deny"
	if _, e = prepareLegacyPagePreview(c, legacyPagePreviewRequest{Site: "a", Path: "/login", Profile: "form-sqli-xss"}); e == nil {
		t.Fatal("deny overwrite")
	}
}
func TestCoreDurableIngressCommitBeforeReturn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	n := newNotifierBase(e061Log())
	n.durableMode = true
	n.outbox = e061Open(t, dir)
	c := e061Config("http://127.0.0.1:1/")
	before := webhookPolicyDigest(c)
	c.DurableIngress = true
	if webhookPolicyDigest(c) != before {
		t.Fatal("delivery pin changed")
	}
	n.configure(c)
	id, e := newDeliveryEventID()
	if e != nil {
		t.Fatal(e)
	}
	n.enqueueWebhook(webhookJob{created: time.Now().UTC(), url: c.WebhookURL, kind: c.WebhookKind, policy: c, item: notification{EventID: id, Kind: "info", Level: "info", Title: "fixture", Body: "synthetic"}})
	if len(n.webhookQ) != 0 || n.outbox.stats(before)["durable_pending"] != 1 {
		t.Fatal("not committed synchronously")
	}
	n.outbox.close()
	again := e061Open(t, dir)
	defer again.close()
	if again.stats(before)["durable_pending"] != 1 {
		t.Fatal("missing committed record")
	}
}
func TestCoreInvestigationPendingRestartExactAudit(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	a := newAuditLog()
	if e := a.configurePersistence(filepath.Join(dir, "audit.jsonl"), e061Log()); e != nil {
		t.Fatal(e)
	}
	defer a.persistLock.Close()
	s := newBOLAPolicyStore()
	now := time.Now().UTC()
	s.now = func() time.Time { return now }
	id := strings.Repeat("a", 40)
	actor := e052User("b")
	digest := strings.Repeat("c", 64)
	q := investigationChange{State: bolaWorkflowAcknowledged, ReasonCode: "INVESTIGATING", EvidenceSHA256: digest}
	_, e := s.commitInvestigation(cfg, "BOLA", id, id, digest, actor, 1, now, q, func(action, detail, reservedID string) auditEntry {
		var r auditEntry
		if reservedID != "" {
			r = a.addReservedEntry(actor, action, detail, reservedID, nil)
		} else {
			r = a.addEntry(actor, action, detail)
		}
		if action == "api_investigation.committed" {
			return auditEntry{}
		}
		return r
	})
	if !errors.Is(e, errInvestigationUncertain) || s.pending == nil {
		t.Fatal(e)
	}
	if verifyPackageAPIStateDir(dir) == nil || verifyAPIStateDir(dir, true) != nil {
		t.Fatal("offline and runtime admission conflated")
	}
	restored := newBOLAPolicyStore()
	restored.now = s.now
	if e = restored.load(cfg); e != nil || !restored.persistenceUncertain || restored.pending == nil {
		t.Fatal(e)
	}
	if view := restored.projectStoredInvestigation("BOLA", digest, restored.reviews[id]); view.State != bolaWorkflowOpen || !view.PersistenceUncertain {
		t.Fatal(view)
	}
	if e = restored.reconcileInvestigation(cfg, restored.pending.IntentID, func(p investigationPending) error { return exactInvestigationAudit(context.Background(), a, p) }); e != nil {
		t.Fatal(e)
	}
	if restored.persistenceUncertain || verifyPackageAPIStateDir(dir) != nil {
		t.Fatal("not reconciled")
	}
}
func TestCoreSchemaExactReviewRestartFence(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	s := newSchemaStore()
	id := schemaCandidateID("fixture")
	actor := e052User("b")
	c := &SchemaCandidate{ID: id, OperationID: "fixture", Status: "LEARNING", Version: 1}
	s.candidates[id] = c
	if _, e := s.commitExactSchemaReview(cfg, id, investigationHash(cloneSchemaCandidate(c)), "approve", actor, coreFakeInvestigationAudit(actor, true)); !errors.Is(e, errInvestigationConflict) {
		t.Fatal(e)
	}
	c.Status = "CANDIDATE"
	rev := investigationHash(cloneSchemaCandidate(c))
	if _, e := s.commitExactSchemaReview(cfg, id, strings.Repeat("f", 64), "approve", actor, coreFakeInvestigationAudit(actor, true)); !errors.Is(e, errInvestigationConflict) {
		t.Fatal(e)
	}
	_, e := s.commitExactSchemaReview(cfg, id, rev, "approve", actor, func(action, detail, reservedID string) auditEntry {
		if strings.HasSuffix(action, ".committed") {
			return auditEntry{}
		}
		return coreFakeInvestigationAudit(actor, true)(action, detail, reservedID)
	})
	if !errors.Is(e, errInvestigationUncertain) {
		t.Fatal(e)
	}
	restored := newSchemaStore()
	if e = restored.load(cfg); e != nil || restored.pending == nil || !restored.reviewUncertain {
		t.Fatal(e)
	}
	observed, _ := restored.get(id)
	if observed.Status == "REVIEWED" || observed.Review != nil {
		t.Fatal("uncertain review published")
	}
	if e = restored.reconcileExactSchemaReview(cfg, restored.pending.IntentID, func(schemaReviewPending) error { return errInvestigationUncertain }); e == nil || !restored.reviewUncertain {
		t.Fatal("missing proof cleared fence")
	}
	if verifyPackageAPIStateDir(dir) == nil || verifyAPIStateDir(dir, true) != nil {
		t.Fatal("pending schema admitted offline")
	}
}
func TestCoreScopedExportRejectsServiceAndMissingSession(t *testing.T) {
	a := &adminServer{srv: &server{}, scopeRequired: true, scopePolicy: e052Policy(t, e052Config())}
	r := httptest.NewRequest("GET", "https://admin.invalid/api/scoped/pagepolicy/export?site=a", nil)
	w := httptest.NewRecorder()
	a.handleScopedPagePolicyExport(w, r)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}

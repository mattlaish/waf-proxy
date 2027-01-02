package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func serviceReviewGet(t *testing.T, h http.Handler, tok string) (string, reviewPolicySet, *reviewPolicySet) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/policy-review", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET policy-review: %d %s", rec.Code, rec.Body)
	}
	var pr struct {
		Base   string           `json:"base_sha256"`
		Active reviewPolicySet  `json:"active"`
		Draft  *reviewPolicySet `json:"draft_projection"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pr); err != nil {
		t.Fatal(err)
	}
	return pr.Base, pr.Active, pr.Draft
}

func serviceReviewSubmitApply(t *testing.T, h http.Handler, tok, base string, p reviewPolicySet) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"base_sha256": base, "policy": p})
	req := httptest.NewRequest(http.MethodPost, "/api/policy-review", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return rec.Code, rec.Body.String()
	}
	var prop struct {
		Version string `json:"version"`
		Target  string `json:"target_sha256"`
		After   json.RawMessage
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &prop); err != nil {
		t.Fatal(err)
	}
	dec, _ := json.Marshal(map[string]string{"version": prop.Version, "target_sha256": prop.Target, "action": "apply"})
	req = httptest.NewRequest(http.MethodPost, "/api/policy-review/decision", bytes.NewReader(dec))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func setFingerprint(v *reviewServiceSettings, field, fp string) {
	for i := range v.SecretFingerprints {
		if v.SecretFingerprints[i].Field == field {
			v.SecretFingerprints[i].Fingerprint = fp
		}
	}
}

// A service settings change goes through the normal review: submitted,
// applied by the named administrator, persisted and live. A new secret is
// taken from the saved draft by fingerprint and never enters the journal.
func TestServiceSettingsReviewedApplyAndDraftSecret(t *testing.T) {
	a, cfgPath := r33LocalGovernanceFixture(t)
	h := withTestTLS(a.handler())
	tok, err := a.sessions.createLocalWithError("carol", "acct_0000000000000000000000000000a003", roleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	const newKey = "sk-review-secret-from-draft-0123456789"
	draft := a.srv.rt.Load().cfg
	draft.AI.APIKey = newKey
	draft.Syslog.AppName = "waf-reviewed"
	time.Sleep(10 * time.Millisecond)
	if err := saveConfig(draftConfigPath(cfgPath), draft); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(draftConfigPath(cfgPath), future, future)

	base, active, dp := serviceReviewGet(t, h, tok)
	if dp == nil || dp.ServiceSettings == nil || dp.ServiceSettings.Syslog.AppName != "waf-reviewed" {
		t.Fatalf("draft projection missing: %+v", dp)
	}
	raw, _ := json.Marshal(dp)
	if strings.Contains(string(raw), newKey) {
		t.Fatal("secret leaked into the draft projection")
	}
	next := active
	next.ServiceSettings = dp.ServiceSettings
	next.ServiceSettings.L7Abuse.Enabled = true
	next.ServiceSettings.L7Abuse.RequestsPerWindow = 500
	next.ServiceSettings.L7Abuse.WindowSeconds = 10
	if code, body := serviceReviewSubmitApply(t, h, tok, base, next); code != http.StatusOK {
		t.Fatalf("apply: %d %s", code, body)
	}
	live := a.srv.rt.Load().cfg
	if live.AI.APIKey != newKey || live.Syslog.AppName != "waf-reviewed" || !live.L7Abuse.Enabled || live.L7Abuse.RequestsPerWindow != 500 {
		t.Fatalf("not applied: key=%v app=%q l7=%+v", live.AI.APIKey == newKey, live.Syslog.AppName, live.L7Abuse)
	}
	disk, err := loadConfig(cfgPath)
	if err != nil || disk.AI.APIKey != newKey || disk.Syslog.AppName != "waf-reviewed" {
		t.Fatalf("not persisted: %v", err)
	}
	// Only the config and its draft may hold the secret: no journal or audit.
	_ = filepath.WalkDir(filepath.Dir(cfgPath), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || path == cfgPath || path == draftConfigPath(cfgPath) || strings.HasPrefix(filepath.Base(path), filepath.Base(cfgPath)+".") {
			return nil
		}
		if b, _ := os.ReadFile(path); bytes.Contains(b, []byte(newKey)) {
			t.Errorf("secret written to %s", path)
		}
		return nil
	})
}

func TestServiceSettingsRefusals(t *testing.T) {
	a, cfgPath := r33LocalGovernanceFixture(t)
	h := withTestTLS(a.handler())
	tok, err := a.sessions.createLocalWithError("carol", "acct_0000000000000000000000000000a003", roleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	base, active, _ := serviceReviewGet(t, h, tok)

	// An unknown secret fingerprint (not active, not in a draft) is refused.
	p := active
	s := *active.ServiceSettings
	s.SecretFingerprints = append([]reviewSecretFingerprint(nil), s.SecretFingerprints...)
	setFingerprint(&s, secretAIKey, secretFingerprint("guessed"))
	p.ServiceSettings = &s
	if code, body := serviceReviewSubmitApply(t, h, tok, base, p); code != 422 || !strings.Contains(body, "must come from a saved draft") {
		t.Fatalf("unknown secret: %d %s", code, body)
	}
	// Mixed with another scope is refused.
	p = active
	s = *active.ServiceSettings
	s.Syslog.AppName = "x"
	p.ServiceSettings = &s
	p.EngineMode = "On"
	if code, body := serviceReviewSubmitApply(t, h, tok, base, p); code != 422 || !strings.Contains(body, "on its own") {
		t.Fatalf("mixed scopes: %d %s", code, body)
	}
	// Turning HA on with config sync cannot be a live change.
	p = active
	s = *active.ServiceSettings
	s.HA.Enabled, s.HA.SyncConfig, s.HA.PeerURL = true, true, "https://10.0.0.2:9443"
	p.ServiceSettings = &s
	if code, body := serviceReviewSubmitApply(t, h, tok, base, p); code != 422 || !strings.Contains(body, "configuration sync") {
		t.Fatalf("HA sync on: %d %s", code, body)
	}
	// An operator (not administrator) cannot submit service settings.
	op, err := a.sessions.createLocalWithError("alice", "acct_0000000000000000000000000000a001", roleOperator)
	if err != nil {
		t.Fatal(err)
	}
	p = active
	s = *active.ServiceSettings
	s.Syslog.AppName = "y"
	p.ServiceSettings = &s
	if code, _ := serviceReviewSubmitApply(t, h, op, base, p); code != http.StatusForbidden {
		t.Fatalf("operator admitted: %d", code)
	}
	// A legacy projection without service_settings changes nothing.
	p = active
	p.ServiceSettings = nil
	cur := a.srv.rt.Load().cfg
	if c, err := reviewCandidate(cur, p); err != nil || reviewServiceSettingsChanged(cur, c) {
		t.Fatalf("legacy projection: %v", err)
	}
	_ = cfgPath
}

func TestServiceSettingsHAOnlyTurnOff(t *testing.T) {
	c := defaultConfig()
	c.HA = HAConfig{Enabled: true, Role: "primary", PeerURL: "https://10.0.0.2:9443", SyncConfig: false}
	p := policyProjection(c)
	s := *p.ServiceSettings
	s.HA.PeerURL = "https://10.0.0.3:9443"
	p.ServiceSettings = &s
	target, _ := cloneConfig(c)
	if err := applyReviewedServiceSettings(c, &target, p, nil); err == nil || !strings.Contains(err.Error(), "only HA change") {
		t.Fatalf("HA edit while on: %v", err)
	}
	s = *policyProjection(c).ServiceSettings
	s.HA.Enabled = false
	p.ServiceSettings = &s
	target, _ = cloneConfig(c)
	if err := applyReviewedServiceSettings(c, &target, p, nil); err != nil || target.HA.Enabled || target.HA.PeerURL != c.HA.PeerURL {
		t.Fatalf("turn off: %v", err)
	}
	// With config sync on, other service settings are refused.
	c.HA.SyncConfig = true
	s = *policyProjection(c).ServiceSettings
	s.Syslog.AppName = "z"
	p = policyProjection(c)
	p.ServiceSettings = &s
	target, _ = cloneConfig(c)
	if err := applyReviewedServiceSettings(c, &target, p, nil); err == nil || !strings.Contains(err.Error(), "Turn HA off") {
		t.Fatalf("sync node: %v", err)
	}
}

func TestDraftCoversChange(t *testing.T) {
	before := defaultConfig()
	draft, _ := cloneConfig(before)
	draft.Syslog.AppName = "d"
	draft.EngineMode = "On"
	after, _ := cloneConfig(before)
	after.Syslog.AppName = "d"
	if !draftCoversChange(before, after, draft) {
		t.Fatal("applied subset of the draft must keep the draft")
	}
	after.L7Abuse.Enabled = true
	if draftCoversChange(before, after, draft) {
		t.Fatal("a change not in the draft must retire the draft")
	}
}

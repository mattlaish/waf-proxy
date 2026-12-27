package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestFleetPolicyPrepareGuardrails(t *testing.T) {
	t.Run("rejects_nil_server_or_missing_identity", func(t *testing.T) {
		a := &adminServer{}
		w := httptest.NewRecorder()
		a.handleFleetPolicyPrepare(w, httptest.NewRequest("POST", "https://admin.invalid/api/fleet/policy-prepare", nil))
		if w.Code != 403 {
			t.Fatalf("got %d want 403", w.Code)
		}
	})

	t.Run("editable_projection_preserves_fields", func(t *testing.T) {
		cfg := Config{
			EngineMode: "On",
			Policies:   []PolicyConfig{{Name: "default"}},
			Sites:      []SiteConfig{{Name: "app", Policy: "default"}},
		}
		ed := fleetEditable(cfg)
		if ed.EngineMode != "On" || len(ed.Policies) != 1 || len(ed.Sites) != 1 || ed.Sites[0].Name != "app" {
			t.Fatalf("unexpected fleet editable projection: %+v", ed)
		}
	})

	t.Run("rejects_invalid_json_or_query_when_guarded", func(t *testing.T) {
		var req fleetPrepareRequest
		bad := bytes.NewReader([]byte(`{"version":"1","commit":"abc","unknown_field":true}`))
		r := httptest.NewRequest("POST", "https://admin.invalid/api/fleet/policy-prepare", bad)
		w := httptest.NewRecorder()
		if reviewJSON(w, r, &req, fleetDraftLimit+4096) {
			t.Fatal("unknown field in fleet prepare request accepted")
		}
		if w.Code == 200 {
			t.Fatalf("expected non-200 error code, got %d", w.Code)
		}
		// Valid minimal payload round-trips cleanly.
		b, _ := json.Marshal(fleetPrepareRequest{Version: "v1", Commit: "abc", BaseConfig: "cfg", BasePolicy: "pol"})
		r2 := httptest.NewRequest("POST", "https://admin.invalid/api/fleet/policy-prepare", bytes.NewReader(b))
		w2 := httptest.NewRecorder()
		if !reviewJSON(w2, r2, &req, fleetDraftLimit+4096) || req.Version != "v1" {
			t.Fatalf("valid fleet prepare payload rejected: code=%d req=%+v", w2.Code, req)
		}
	})
}

package main

// Authored expectations only. All product tests deferred under Implementation First.
import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestE063SOCShippingLifecycle(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "soc-workflow")
	cfg := e052Config()
	cfg.HA.Enabled = false
	s := e062RequestServer()
	h := r6Open(t, filepath.Join(base, "security-event-history"))
	s.securityHistory = h
	s.rt.Store(&runtimeState{cfg: cfg})
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}, socDir: dir, socOutbox: filepath.Join(base, "notification-outbox")}
	token := func(user, role string) string {
		v, e := a.sessions.createOIDC(user, role, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	admin, reviewer, viewer, scoped := token(e052User("d"), roleAdmin), token(e052User("d"), roleReviewer), token(e052User("d"), roleViewer), token(e052User("b"), roleAdmin)
	mux := a.handler()
	settings, incidents := "/api/soc/settings", "/api/soc/incidents"
	call := func(method, path, tok, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://admin.invalid"+path, strings.NewReader(body))
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		return w
	}
	call("GET", incidents, "", "", 401)
	for _, tok := range []string{a.token, viewer, scoped} {
		call("GET", settings, tok, "", 403)
		call("GET", incidents, tok, "", 403)
	}
	call("GET", incidents, reviewer, "", 403)
	call("GET", settings, reviewer, "", 200)
	call("HEAD", settings, reviewer, "", 405)
	if _, e := os.Lstat(dir); !os.IsNotExist(e) {
		t.Fatal("read initialized state")
	}
	id := strings.Repeat("a", 32)
	makeChange := func(n int, action, incident, reason string, rev uint64) string {
		b, e := json.Marshal(socChange{OperationID: fmt.Sprintf("%032x", n), Action: action, IncidentID: incident, Reason: reason, Expected: &rev})
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	enable := makeChange(1, "enable", "", "operator_request", 0)
	call("POST", settings, reviewer, enable, 403)
	call("POST", settings, admin, strings.Replace(enable, `"expected_revision":0`, `"expected_revision":0,"expected_revision":0`, 1), 400)
	// A volatile audit is not sufficient to admit a new SOC operation.
	call("POST", settings, admin, enable, 503)
	if _, e := os.Lstat(dir); !os.IsNotExist(e) {
		t.Fatal("unavailable Audit initialized SOC")
	}
	call("GET", settings, reviewer, "", 200)
	if err := a.audit.configurePersistence(filepath.Join(base, "admin-audit.jsonl"), a.log); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.audit.persistLock.Close() })
	first := call("POST", settings, admin, enable, 200)
	if !strings.Contains(first.Body.String(), `"admin_audit_durable_this_response":true`) {
		t.Fatal("missing durable terminal status")
	}
	call("POST", incidents, reviewer, makeChange(2, "create", id, "triage", 1), 409)
	h.recordIncident("shop", id, time.Now().UTC())
	r6Wait(t, h, 1)
	create := makeChange(2, "create", id, "triage", 1)
	call("POST", incidents, reviewer, create, 200)
	replay := call("POST", incidents, reviewer, create, 200)
	if !strings.Contains(replay.Body.String(), `"replayed":true`) || !strings.Contains(replay.Body.String(), `"admin_audit_durable_this_response":false`) {
		t.Fatal("missing exact retry receipt")
	}
	// Deferred C3 assertion: a proven exact receipt can be returned while the
	// process remains fenced. No new operation or GET is admitted.
	a.socFenced = true
	fencedReplay := call("POST", incidents, reviewer, create, 200)
	if !strings.Contains(fencedReplay.Body.String(), `"replayed":true`) || !strings.Contains(fencedReplay.Body.String(), `"writable":false`) || !a.socFenced {
		t.Fatal("receipt recovery cleared or concealed fence")
	}
	call("POST", incidents, reviewer, makeChange(3, "acknowledge", id, "triage", 2), 503)
	call("GET", incidents, reviewer, "", 503)
	// Test fixture only: simulate a fresh process to continue old lifecycle assertions.
	a.socFenced = false
	call("POST", incidents, reviewer, makeChange(3, "create", id, "triage", 2), 409)
	call("POST", incidents, reviewer, makeChange(3, "resolve", id, "investigated", 2), 409)
	call("POST", incidents, reviewer, makeChange(3, "acknowledge", id, "triage", 2), 200)
	call("POST", incidents, reviewer, makeChange(4, "resolve", id, "investigated", 3), 200)
	call("POST", incidents, reviewer, makeChange(5, "reopen", id, "recurrence", 4), 200)
	got := call("GET", incidents+"?incident_id="+id, reviewer, "", 200)
	if !strings.Contains(got.Body.String(), `"state":"open"`) || strings.Contains(got.Body.String(), `"site":"shop"`) {
		t.Fatal("ticket or mask mismatch")
	}
	// Reopen the actual file adapter independently of the request handler.
	store, e := openLocalTicketAdapter(dir, false)
	if e != nil {
		t.Fatal(e)
	}
	p, e := projectSOC(store.journal)
	store.close()
	if e != nil || len(p.Tickets) != 1 || len(p.Operations) != 5 || p.Tickets[id].State != "open" {
		t.Fatal("durable state mismatch", e)
	}
	cfg.HA.Enabled = true
	s.rt.Store(&runtimeState{cfg: cfg})
	call("POST", incidents, reviewer, makeChange(6, "acknowledge", id, "triage", 5), 403)
	call("POST", settings, admin, makeChange(6, "disable", "", "operator_request", 5), 200)
	call("GET", incidents, reviewer, "", 403)
	call("POST", incidents, reviewer, create, 403)
}

func TestE063SOCStoreCorruptionAndRestoreHold(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "soc-workflow")
	a, e := openLocalTicketAdapter(dir, true)
	if e != nil {
		t.Fatal(e)
	}
	a.close()
	if e = os.WriteFile(filepath.Join(base, restoreHoldName), []byte("hold"), 0600); e != nil {
		t.Fatal(e)
	}
	if a, e = openLocalTicketAdapter(dir, false); e == nil {
		if a != nil {
			a.close()
		}
		t.Fatal("restore hold bypassed")
	}
	if e = os.Remove(filepath.Join(base, restoreHoldName)); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, "workflow.v1"), []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	if a, e = openLocalTicketAdapter(dir, true); e == nil {
		if a != nil {
			a.close()
		}
		t.Fatal("corruption reset")
	}
}
func TestE063UntrustedProxyNeverDials(t *testing.T) {
	// Invalid/unapproved proxy must refuse rather than fall back to direct network.
	for _, p := range []NotifyConfig{{WebhookProxyURL: "http://127.0.0.1:3128"}, {WebhookProxyURL: "bad", WebhookProxyTrusted: true}} {
		c, tr := webhookClient(p)
		req, e := http.NewRequest("POST", "https://hooks.invalid/", strings.NewReader("{}"))
		if e != nil {
			t.Fatal(e)
		}
		resp, e := c.Do(req)
		tr.CloseIdleConnections()
		if resp != nil {
			resp.Body.Close()
		}
		if e == nil || !strings.Contains(e.Error(), "trusted egress proxy approval required") {
			t.Fatal("proxy not refused", e)
		}
	}
}

// Deferred: the actual checker uses the same journal decoder as the runtime.
func TestE063SOCBackupCheckerAndDirectoryHold(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "soc-workflow")
	a, e := openLocalTicketAdapter(dir, true)
	if e != nil {
		t.Fatal(e)
	}
	a.close()
	if e = verifySOCWorkflowImage(dir); e != nil {
		t.Fatal(e)
	}
	extra := filepath.Join(dir, ".workflow-incomplete")
	if e = os.WriteFile(extra, []byte("uncertain"), 0600); e != nil {
		t.Fatal(e)
	}
	if verifySOCWorkflowImage(dir) == nil {
		t.Fatal("accepted unexpected journal file")
	}
	if e = os.Remove(extra); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir, restoreHoldName), []byte("held"), 0600); e != nil {
		t.Fatal(e)
	}
	if runtimeRestoreGuard(filepath.Join(base, "notification-outbox")) == nil {
		t.Fatal("directory-only SOC restore not fenced")
	}
	if _, e = openLocalTicketAdapter(dir, false); e == nil {
		t.Fatal("held SOC opened")
	}
	if verifySOCWorkflowImage(dir) == nil {
		t.Fatal("held image accepted as ordinary journal")
	}
}

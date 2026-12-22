package main

// Authored only; execution requires separate owner authorization.
import (
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestCoreNotificationManagementAudit(t *testing.T) {
	for _, tc := range []struct{ path, action string }{
		{"read", "notification.read"}, {"handle", "notification.handled"}, {"dismiss", "notification.dismiss"},
	} {
		for _, mode := range []string{"volatile", "durable", "terminal_failure", "revoked_after_intent"} {
			t.Run(tc.path+"/"+mode, func(t *testing.T) {
				n := newNotifier(slog.New(slog.NewTextHandler(io.Discard, nil)))
				n.push(notifyInfo, "info", "test", "body", "", "", nil)
				row := n.list(1)[0]
				a := &adminServer{srv: &server{notify: n}, sessions: newSessionStore(), audit: newAuditLog(), token: "admin-test"}
				token := testLiveSession(a, "reviewer", roleReviewer)
				if mode != "volatile" {
					if err := a.audit.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), nil); err != nil {
						t.Fatal(err)
					}
					defer a.audit.persistLock.Close()
				}
				a.audit.sink = func(_, _, action, _ string) {
					if action != tc.action+".intent" {
						return
					}
					switch mode {
					case "terminal_failure":
						a.audit.persistMu.Lock()
						a.audit.lastPersistError = "synthetic terminal refusal"
						a.audit.persistMu.Unlock()
					case "revoked_after_intent":
						a.sessions.destroy(token)
					}
				}
				body, _ := json.Marshal(map[string]any{"id": row.ID})
				r := httptest.NewRequest("POST", "/api/notifications/"+tc.path, strings.NewReader(string(body)))
				r.TLS = &tls.ConnectionState{}
				r.Header.Set("Authorization", "Bearer "+token)
				w := httptest.NewRecorder()
				a.handler().ServeHTTP(w, r)
				want := 503
				if mode == "durable" {
					want = 200
				}
				if mode == "revoked_after_intent" {
					want = 403
				}
				if w.Code != want {
					t.Fatalf("status %d want %d: %s", w.Code, want, w.Body.String())
				}
				rows := n.list(1)
				changed := len(rows) == 0 || rows[0].Read || rows[0].Handled
				if changed != (mode == "durable" || mode == "terminal_failure") {
					t.Fatal("unexpected list change")
				}
				if mode == "durable" {
					var reply struct {
						Audit   bool   `json:"admin_audit_durable_this_response"`
						Matched int    `json:"matched"`
						Event   string `json:"audit_event_id"`
					}
					if json.Unmarshal(w.Body.Bytes(), &reply) != nil || !reply.Audit || reply.Matched != 1 || !validDeliveryEventID(reply.Event) {
						t.Fatal("missing outcome")
					}
					var intent, terminal auditEntry
					for _, e := range a.audit.list(10) {
						if e.Action == tc.action+".intent" {
							intent = e
						}
						if e.Action == tc.action {
							terminal = e
						}
					}
					if !intent.Durable || !terminal.Durable || terminal.EventID != reply.Event || !strings.Contains(terminal.Detail, "intent="+intent.EventID) || !strings.Contains(terminal.Detail, "matched=1") {
						t.Fatal("missing original linkage")
					}
				}
			})
		}
	}
}

func TestCoreLogoutAuditFailureDoesNotKeepSession(t *testing.T) {
	a := &adminServer{srv: &server{}, sessions: newSessionStore(), audit: newAuditLog(), token: "admin-test"}
	token := testLiveSession(a, "reviewer", roleReviewer)
	r := httptest.NewRequest("POST", "/api/logout", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	a.handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"admin_audit_durable_this_response":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if _, ok := a.sessions.lookup(token); ok {
		t.Fatal("logout kept session alive")
	}
}

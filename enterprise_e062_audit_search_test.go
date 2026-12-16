package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestE062AuditFilters(t *testing.T) {
	for _, s := range []string{"", "site=shop&from=2026-12-08T00%3A00%3A00Z&until=2026-12-09T00%3A00%3A00Z", "kind=access&client_ip=2001%3Adb8%3A%3A1&limit=200", "actor=admin&action=policy_review.applied", "event_id=" + strings.Repeat("a", 32)} {
		if _, err := parseAuditSearch(s); err != nil {
			t.Errorf("valid filter rejected: %s", s)
		}
	}
	for _, s := range []string{"site=", "site=a&site=b", "kind=anything", "request_id=x", "incident_id=x", "limit=0", "limit=201", "limit=abc", "rule_id=-1", "rule_id=999999999999999999999999", "event_id=wrong", "client_ip=bad", "from=2026-12-08", "from=2026-12-08T01:00:00Z&until=2026-12-08T01:00:00Z", "from=2026-12-09T00:00:00Z&until=2026-12-08T00:00:00Z", "site=%FF", "site=%00", "site=%ZZ", "site=a;b", "site=" + strings.Repeat("x", 257), strings.Repeat("x", 4097)} {
		t.Run(s[:min(len(s), 48)], func(t *testing.T) {
			if _, err := parseAuditSearch(s); err == nil {
				t.Fatal("invalid filter accepted")
			}
		})
	}
}

func TestE062AuditProjection(t *testing.T) {
	a := newAuditLog()
	m := newMatchRing(2)
	x := newAccessRing(3)
	t0 := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	id := strings.Repeat("b", 32)
	a.recs = []auditEntry{{Time: "2026-12-07 00:00:00", User: "legacy", Action: "login", Detail: "SECRET-LEGACY"}, {CreatedAt: t0.Format(time.RFC3339Nano), EventID: id, User: "admin", Action: "policy_review.applied", Detail: "SECRET-DETAIL", Durable: true}}
	m.add(matchRec{Site: "discarded", OccurredAt: t0.Format(time.RFC3339Nano)})
	m.add(matchRec{Site: "a", Client: "192.0.2.1", OccurredAt: t0.Add(time.Second).Format(time.RFC3339Nano), RuleID: 942100, Severity: "CRITICAL", URI: "/secret?token=SECRET-URI", Msg: "SECRET-MESSAGE", Data: "SECRET-DATA"})
	m.add(matchRec{Site: "b", Client: "2001:db8:0::1", OccurredAt: t0.Add(2 * time.Second).Format(time.RFC3339Nano), RuleID: 941100, Severity: "ERROR"})
	x.add(accessRec{At: t0.Add(3 * time.Second), Site: "a", Client: "192.0.2.1", Method: "GET", Path: "/SECRET-PATH", Status: 403})
	x.add(accessRec{At: t0.Add(4 * time.Second), Site: "b", Client: "2001:db8::1", Method: "POST", Status: 200})
	q, _ := parseAuditSearch("")
	r := collectAuditSearch(q, a, m, x, nil)
	if r.Matched != 6 || len(r.Events) != 6 || r.Events[0].Kind != "access" || r.Events[0].Site != "b" || r.Events[5].OccurredAt != nil || r.Events[5].EventID != "" || r.Sources[0].UnknownTime != 1 || !r.Sources[1].AtCapacity || r.ExternalReceipt != "not_verified" || r.Coverage != "local_bounded_samples_only" {
		t.Fatalf("wrong projection: %+v", r)
	}
	if auditSearchMethod("SECRET-METHOD") != "" || auditSearchLabel("unsafe\nlabel") != "" || auditSearchLabel(strings.Repeat("a", 257)) != "" {
		t.Fatal("unsafe metadata projected")
	}
	if r.Events[4].EventID != id || r.Events[4].Durability != "source_reported_committed" || r.Events[0].EventID != "" || r.Events[2].EventID != "" {
		t.Fatal("incorrect source identity/durability")
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "SECRET") || strings.Contains(string(raw), "discarded") {
		t.Fatal("raw secret or overwritten sample leaked")
	}
	cases := []struct {
		query string
		count int
	}{{"site=a", 2}, {"site=b&client_ip=2001%3Adb8%3A%3A1", 2}, {"kind=rule_match&rule_id=942100", 1}, {"event_id=" + id, 1}, {"actor=admin&action=policy_review.applied", 1}, {"from=2026-12-08T01:00:00Z&until=2026-12-08T01:00:02Z", 2}, {"site=discarded", 0}, {"kind=access&rule_id=942100", 0}, {"site=a&actor=admin", 0}}
	for _, c := range cases {
		t.Run(c.query, func(t *testing.T) {
			q, e := parseAuditSearch(c.query)
			if e != nil {
				t.Fatal(e)
			}
			r := collectAuditSearch(q, a, m, x, nil)
			if r.Matched != c.count || len(r.Events) != c.count {
				t.Fatalf("wrong matches: %d", r.Matched)
			}
		})
	}
	q, _ = parseAuditSearch("limit=1")
	r = collectAuditSearch(q, a, m, x, nil)
	if !r.Truncated || r.Matched != 6 || len(r.Events) != 1 {
		t.Fatal("truncation not disclosed")
	}
	q, _ = parseAuditSearch("")
	r = collectAuditSearch(q, nil, nil, nil, nil)
	if r.Matched != 0 || r.Events == nil || len(r.Sources) != 5 || r.Sources[0].Available || r.Sources[1].Available || r.Sources[2].Available {
		t.Fatal("missing sources hidden")
	}
}

func TestE062AuditSearchShippingRoute(t *testing.T) {
	cfg := e052Config()
	srv := e062RequestServer()
	srv.rt.Store(&runtimeState{cfg: cfg})
	a := &adminServer{srv: srv, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	a.audit.add("admin", "policy_review.applied", "SECRET-DETAIL")
	srv.matches.add(matchRec{Site: "a", OccurredAt: "2026-12-08T00:00:00Z", Data: "SECRET-DATA"})
	srv.access.add(accessRec{Site: "b", At: time.Now(), Path: "/SECRET-PATH"})
	session := func(user, role string) string {
		v, e := a.sessions.createOIDC(user, role, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	global := session(e052User("d"), roleReviewer)
	viewer := session(e052User("d"), roleViewer)
	scoped := session(e052User("b"), roleReviewer)
	admin := session(e052User("f"), roleAdmin)
	h := a.handler()
	req := func(method, path, token, host string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://"+host+path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	path := "/api/audit/search"
	for _, c := range []struct {
		name, token, host, query string
		code                     int
	}{{"no auth", "", "admin.invalid", "", 401}, {"master", a.token, "admin.invalid", "", 403}, {"viewer", viewer, "admin.invalid", "", 403}, {"scoped reviewer", scoped, "admin.invalid", "?site=a", 403}, {"scoped admin", admin, "admin.invalid", "?site=a", 403}, {"service", e052Token(), "admin.invalid", "?site=a", 403}, {"wrong origin", global, "evil.invalid", "", 401}, {"invalid query", global, "admin.invalid", "?request_id=SECRET", 400}, {"global reviewer", global, "admin.invalid", "?site=a", 200}} {
		t.Run(c.name, func(t *testing.T) {
			w := req(http.MethodGet, path+c.query, c.token, c.host)
			if w.Code != c.code || strings.Contains(w.Body.String(), "SECRET") {
				t.Fatalf("unexpected response %d %s", w.Code, w.Body.String())
			}
			if w.Code == 200 {
				var r auditSearchResult
				if json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Matched != 1 || r.Events[0].Site != "a" || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("bad result %s headers %v", w.Body, w.Header())
				}
			}
		})
	}
	if w := req(http.MethodPost, path, global, "admin.invalid"); w.Code != 405 {
		t.Fatalf("write allowed: %d", w.Code)
	}
	if w := req(http.MethodHead, path, global, "admin.invalid"); w.Code != 405 {
		t.Fatalf("HEAD unexpectedly allowed: %d", w.Code)
	}
	// Exercise one actual data-plane logWrap journey through the actual management route.
	notifyCfg := defaultNotifyConfig()
	notifyCfg.AttackThreshold = 1
	srv.notify.configure(notifyCfg)
	dataPlane := srv.logWrap("a", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signals := r.Context().Value(attackSignalKey{}).(*attackSignals)
		signals.noteAuditTransaction()
		signals.noteAuditRule(942100, "CRITICAL", time.Now())
		markAttackBlock(r)
		w.WriteHeader(403)
	}))
	dataPlane.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/SECRET-PATH", nil))
	generated := srv.access.snapshot(1)[0].Audit
	reqID, incidentID := generated.RequestID, generated.IncidentID
	if !validDeliveryEventID(reqID) || !validDeliveryEventID(incidentID) {
		t.Fatal("data-plane identity missing")
	}
	for _, query := range []string{"?request_id=" + reqID, "?incident_id=" + incidentID} {
		w := req(http.MethodGet, path+query, global, "admin.invalid")
		var data auditSearchResult
		expected := 2
		if strings.HasPrefix(query, "?incident_id=") {
			expected = 3
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Matched != expected {
			t.Fatalf("correlation API failed: %d %s", w.Code, w.Body.String())
		}
		if w := req(http.MethodGet, path+query, scoped, "admin.invalid"); w.Code != 403 {
			t.Fatal("scoped ID access allowed")
		}
	}
	// Test the actual read-only authenticated route with committed local receipt evidence.
	srv.notify.outbox = e061Open(t, filepath.Join(t.TempDir(), "outbox"))
	defer srv.notify.outbox.close()
	cfgSIEM := defaultNotifyConfig()
	cfgSIEM.WebhookKind = "siem"
	cfgSIEM.WebhookURL = "https://example.invalid/?token=SECRET-URL"
	srv.notify.configure(cfgSIEM)
	noteID := strings.Repeat("f", 32)
	now := time.Now().UTC()
	record, err := outboxRecordFor(webhookJob{item: notification{EventID: noteID, Kind: notifyAttack, Level: "alert", Body: "SECRET-BODY", Context: &notificationContext{IncidentID: incidentID, Site: "a", Kind: "block"}}, policy: cfgSIEM}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.notify.outbox.append(record); err != nil {
		t.Fatal(err)
	}
	wire, _ := json.Marshal(record.SIEM)
	receipt := siemReceipt{siemReceiptSchema, noteID, siemDigest(wire), "persisted"}
	if err = srv.notify.outbox.completeWithReceipt(noteID, now, false, nil, &receipt); err != nil {
		t.Fatal(err)
	}
	wReceipt := req(http.MethodGet, path+"?event_id="+noteID+"&incident_id="+incidentID, global, "admin.invalid")
	var result auditSearchResult
	if wReceipt.Code != 200 || json.Unmarshal(wReceipt.Body.Bytes(), &result) != nil || result.Delivery == nil || len(result.Delivery.Outcomes) != 1 || result.Delivery.Outcomes[0].Receipt == nil || result.Delivery.ExternalIndexVerified || strings.Contains(wReceipt.Body.String(), "SECRET") {
		t.Fatalf("receipt lookup invalid %d", wReceipt.Code)
	}
	if w := req(http.MethodGet, path+"?event_id="+noteID, scoped, "admin.invalid"); w.Code != 403 {
		t.Fatal("scoped receipt access allowed")
	}
	a.sessions.destroy(global)
	if w := req(http.MethodGet, path, global, "admin.invalid"); w.Code != 401 {
		t.Fatalf("revoked session allowed: %d", w.Code)
	}
}

func TestE062AuditSearchConcurrentSamples(t *testing.T) {
	a := newAuditLog()
	m := newMatchRing(250)
	x := newAccessRing(1000)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 1200; i++ {
			m.add(matchRec{Site: "a"})
			x.add(accessRec{Site: "a", At: time.Now()})
			if i < 510 {
				a.add("admin", "test", "")
			}
		}
	}()
	q, _ := parseAuditSearch("limit=200")
	for i := 0; i < 60; i++ {
		r := collectAuditSearch(q, a, m, x, nil)
		if r.Matched > 1750 || len(r.Events) > 200 {
			t.Fatal("sample budget exceeded")
		}
	}
	<-done
	r := collectAuditSearch(q, a, m, x, nil)
	if r.Matched != 1750 || len(r.Events) != 200 || !r.Truncated {
		t.Fatalf("wrong final caps: %d/%d", r.Matched, len(r.Events))
	}
}

func TestE062AuditRecoveredSample(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	first := newAuditLog()
	if err := first.configurePersistence(path, log); err != nil {
		t.Fatal(err)
	}
	if !first.add("admin", "policy_review.applied", "SECRET-DURABLE-DETAIL") {
		t.Fatal("audit not persisted")
	}
	id := first.list(1)[0].EventID
	if err := first.persistLock.Close(); err != nil {
		t.Fatal(err)
	}
	second := newAuditLog()
	if err := second.configurePersistence(path, log); err != nil {
		t.Fatal(err)
	}
	defer second.persistLock.Close()
	q, err := parseAuditSearch("event_id=" + id)
	if err != nil {
		t.Fatal(err)
	}
	r := collectAuditSearch(q, second, nil, nil, nil)
	raw, _ := json.Marshal(r)
	if r.Matched != 1 || r.Events[0].EventID != id || r.Events[0].Durability != "source_reported_committed" || strings.Contains(string(raw), "SECRET") {
		t.Fatalf("bad recovered sample %s", raw)
	}
}

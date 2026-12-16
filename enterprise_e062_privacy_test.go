package main

import (
	"bufio"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"waf-proxy/internal/hsm"
)

func TestE062R4ScopedAudit(t *testing.T) {
	cfg := e052Config()
	srv := e062RequestServer()
	epoch := &auditScopeEpoch{marker: 1}
	srv.rt.Store(&runtimeState{cfg: cfg, auditScopeEpoch: epoch})
	a := &adminServer{srv: srv, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	_, binding, _ := siteScopeBinding(cfg, "a")
	token := func(user, role string) string {
		v, e := a.sessions.createOIDC(user, role, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	scoped := token(e052User("b"), roleReviewer)
	global := token(e052User("d"), roleReviewer)
	viewer := token(e052User("c"), roleViewer)
	now := time.Now().UTC()
	rid := strings.Repeat("a", 32)
	other := strings.Repeat("b", 32)
	a.audit.add("PRIVATE-ACTOR", "login", "PRIVATE-DETAIL")
	srv.matches.add(matchRec{Site: "a", URI: "PRIVATE-MATCH"})
	srv.access.add(accessRec{Site: "a", AuditSiteBinding: binding, AuditSiteEpoch: epoch, At: now.Add(-outboxTTL), Audit: auditRequestEvidence{RequestID: other}})
	srv.access.add(accessRec{Site: "a", AuditSiteBinding: strings.Repeat("0", 64), At: now, Audit: auditRequestEvidence{RequestID: other}})
	srv.access.add(accessRec{Site: "a", At: now, Audit: auditRequestEvidence{RequestID: other}})
	srv.access.add(accessRec{Site: "b", AuditSiteBinding: binding, AuditSiteEpoch: epoch, At: now, Audit: auditRequestEvidence{RequestID: other}})
	// Run the actual request wrapper with the serving runtime binding.
	wrapped := srv.logWrap("a", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sig := r.Context().Value(attackSignalKey{}).(*attackSignals)
		sig.noteAuditTransaction()
		sig.noteAuditRule(942100, "CRITICAL", time.Now())
		w.WriteHeader(403)
	}), auditScopeStamp{binding, epoch})
	wrapped.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/PRIVATE-PATH", nil))
	access := srv.access.snapshot(1)[0]
	rid = access.Audit.RequestID
	if access.AuditSiteBinding != binding {
		t.Fatal("binding not captured")
	}
	h := a.handler()
	req := func(tok, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://admin.invalid"+path, nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	path := "/api/scoped/audit/search"
	for _, c := range []struct {
		name, tok, q string
		code, count  int
	}{
		{"anonymous", "", "?site=a", 401, 0}, {"global", global, "?site=a", 403, 0}, {"viewer", viewer, "?site=a", 403, 0}, {"master", a.token, "?site=a", 403, 0}, {"service", e052Token(), "?site=a", 403, 0}, {"missing", scoped, "", 400, 0}, {"foreign", scoped, "?site=b", 403, 0}, {"ip oracle", scoped, "?site=a&client_ip=192.0.2.1", 400, 0}, {"actor oracle", scoped, "?site=a&actor=x", 400, 0}, {"raw legacy", scoped, "?site=a&kind=rule_match", 400, 0}, {"global audit", scoped, "?site=a&kind=admin_audit", 400, 0}, {"foreign ID", scoped, "?site=a&request_id=" + other, 200, 0}, {"own ID", scoped, "?site=a&request_id=" + rid, 200, 2}, {"own site", scoped, "?site=a", 200, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := req(c.tok, path+c.q)
			if w.Code != c.code {
				t.Fatalf("code %d: %s", w.Code, w.Body.String())
			}
			if w.Code != 200 {
				return
			}
			var v auditSearchResult
			if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Matched != c.count || v.Delivery != nil || v.Syslog != nil || len(v.Sources) != 2 || v.RetentionSeconds != int(outboxTTL.Seconds()) || v.Masking == "" {
				t.Fatalf("bad scoped response %s", w.Body.String())
			}
			for _, s := range v.Sources {
				if s.Capacity != 0 || s.AtCapacity || s.ParentAtCapacity || s.SampleCount != 1 {
					t.Fatalf("foreign count leaked %+v", s)
				}
			}
			for _, e := range v.Events {
				if e.Site != "a" || e.ClientIP != "" || e.Actor != "" || e.RequestID != rid {
					t.Fatalf("wrong row %+v", e)
				}
			}
			if strings.Contains(w.Body.String(), "PRIVATE") || strings.Contains(w.Body.String(), other) || strings.Contains(w.Body.String(), binding) {
				t.Fatal("raw or foreign data leaked")
			}
		})
	}
	// Existing global route still requires global grant; optional masking suppresses IP and actor.
	w := req(global, "/api/audit/search?mask=metadata")
	if w.Code != 200 || strings.Contains(w.Body.String(), "PRIVATE-ACTOR") || strings.Contains(w.Body.String(), `"client_ip"`) {
		t.Fatalf("global mask %d %s", w.Code, w.Body.String())
	}
	if w = req(global, "/api/audit/search?mask=metadata&actor=PRIVATE-ACTOR"); w.Code != 400 {
		t.Fatal("masked actor oracle")
	}
	// Change non-page binding and verify stale grant is refused.
	srv.rt.Store(&runtimeState{cfg: cfg, auditScopeEpoch: &auditScopeEpoch{marker: 1}})
	w = req(scoped, path+"?site=a")
	var fresh auditSearchResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &fresh) != nil || fresh.Matched != 0 {
		t.Fatal("old runtime data leaked")
	}
	cfg.Sites[0].Hostnames = []string{"replacement.invalid"}
	srv.rt.Store(&runtimeState{cfg: cfg, auditScopeEpoch: &auditScopeEpoch{marker: 1}})
	if w = req(scoped, path+"?site=a"); w.Code != 403 {
		t.Fatal("stale binding accepted")
	}
}

func TestE062R4MaskedSyslog(t *testing.T) {
	s := newSyslogEngine(slog.New(slog.NewTextHandler(io.Discard, nil)))
	cfg := defaultSyslogConfig()
	cfg.Enabled = true
	cfg.Host = "localhost"
	cfg.SendAccess = true
	cfg.MetadataOnly = true
	bad := cfg
	bad.IncludeMatchData = true
	if bad.validate() == nil {
		t.Fatal("conflicting configuration accepted")
	}
	// Queue old unmasked content then change mode. It must not be delivered.
	legacy := cfg
	legacy.MetadataOnly = false
	legacy.IncludeMatchData = true
	s.storeConfig(legacy)
	s.forwardMatch(matchRec{Data: "PRIVATE-OLD"})
	s.storeConfig(cfg)
	s.deliverQueued(<-s.queue)
	if s.dropped != 1 {
		t.Fatal("unmasked stale queue not dropped")
	}
	s.storeConfig(legacy)
	s.forwardMatch(matchRec{Data: "PRIVATE-ABA"})
	s.storeConfig(cfg)
	s.storeConfig(legacy)
	s.deliverQueued(<-s.queue)
	if s.dropped != 2 {
		t.Fatal("ABA queue not dropped")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg.Host = "127.0.0.1"
	cfg.Port = ln.Addr().(*net.TCPAddr).Port
	cfg.Protocol = "tcp"
	s.storeConfig(cfg)
	defer func() {
		if s.conn != nil {
			s.conn.Close()
		}
	}()
	id := strings.Repeat("a", 32)
	s.forwardMatch(matchRec{Site: "shop", Client: "192.0.2.1", URI: "PRIVATE-URI", Msg: "PRIVATE-MSG", Data: "PRIVATE-DATA", RuleID: 942100})
	s.forwardAccess(accessRec{Site: "shop", Client: "192.0.2.1", Path: "PRIVATE-PATH", Method: "GET", Status: 403, Audit: auditRequestEvidence{RequestID: id}})
	s.forwardAudit(id, "PRIVATE-USER", "PRIVATE-ACTION", "PRIVATE-DETAIL")
	s.forwardHSMAudit(hsm.AuditEvent{KeyReference: "PRIVATE-KEY"})
	s.forwardNotify(id, "alert", notifyAttack, "PRIVATE-TITLE", "PRIVATE-BODY", &notificationContext{Site: "shop", IncidentID: id})
	if len(s.queue) != 5 {
		t.Fatal("missing export streams")
	}
	for i := 0; i < 5; i++ {
		line := <-s.queue
		if line.cfg == nil || !line.cfg.MetadataOnly || strings.Contains(line.line, "PRIVATE") || strings.Contains(line.line, "192.0.2.1") {
			t.Fatalf("leak: %s", line.line)
		}
		if i == 1 && !strings.Contains(line.line, "request_id="+id) {
			t.Fatal("correlation missing")
		}
		s.deliverQueued(line)
	}
	if s.conn == nil {
		t.Fatal("no transport connection")
	}
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	reader := bufio.NewReader(conn)
	for i := 0; i < 5; i++ {
		line, err := reader.ReadString('\n')
		if err != nil || strings.Contains(line, "PRIVATE") || strings.Contains(line, "192.0.2.1") {
			t.Fatalf("unsafe masked wire %q %v", line, err)
		}
	}
	if s.siemSyslogView().Sent != 5 {
		t.Fatal("transport counter mismatch")
	}
	if maskedSyslogSite("bad\nname") != "" || maskedSyslogID("PRIVATE") != "" {
		t.Fatal("unsafe label accepted")
	}
}

func TestE062R4OutcomeRetention(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	o := e061Open(t, dir)
	cfg := defaultNotifyConfig()
	now := time.Now().UTC()
	old := now.Add(-outboxTTL)
	recent := now.Add(-time.Hour)
	var oldID string
	for _, at := range []time.Time{old, recent} {
		r := e061Record(t, cfg, at)
		if at.Equal(old) {
			oldID = r.EventID
		}
		if e := o.append(r); e != nil {
			t.Fatal(e)
		}
		if e := o.complete(r.EventID, at, false, nil); e != nil {
			t.Fatal(e)
		}
	}
	if len(o.state.Recent) != 2 {
		t.Fatal("fixture")
	}
	if _, _, e := o.pick(now, ""); e != nil {
		t.Fatal(e)
	}
	if len(o.state.Recent) != 1 || o.state.Sent != 2 || !o.state.Recent[0].At.Equal(recent) {
		t.Fatal("wrong retained state")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || strings.Contains(string(raw), oldID) {
		t.Fatal("old outcome still in active state file")
	}
	o.close()
	o = e061Open(t, dir)
	defer o.close()
	if len(o.state.Recent) != 1 || o.state.Sent != 2 {
		t.Fatal("retirement not durable")
	}
}

// Deferred implementation-first regression: no wire injection or forged header.
func TestE062SyslogSingleFrame(t *testing.T) {
	s := newSyslogEngine(slog.New(slog.NewTextHandler(io.Discard, nil)))
	cfg := defaultSyslogConfig()
	cfg.AppName = "bad\n<13>1 forged"
	s.host = "bad host"
	for _, format := range []string{"rfc5424", "rfc3164"} {
		cfg.Format = format
		line := s.formatLine(cfg, sylInfo, "AUDIT", kv("detail", "line1\r\n<13>1 forged\x00\u2028line2"))
		if strings.ContainsAny(line, "\r\n\x00\u2028") || strings.Contains(line, "bad host") || strings.Contains(line, cfg.AppName) || !strings.Contains(line, "line2") {
			t.Fatalf("unsafe syslog frame: %q", line)
		}
	}
	if got := s.siemSyslogView(); got.ReceiptVerified || got.ExternalIndexVerified || got.CounterScope != "process_lifetime_transport_only" {
		t.Fatalf("misrepresented transport evidence: %+v", got)
	}
}

// Implementation-first: read-only projection of existing process-local shutdown
// observations. This fixture does not start a worker or contact a receiver.
func TestE062SyslogShutdownObservationProjection(t *testing.T) {
	s := newSyslogEngine(slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.shutdownDiscarded.Store(3)
	s.closing.Store(true)
	v := s.siemSyslogView()
	if v.ShutdownDiscarded != 3 || !v.IngressClosed || v.ReceiptVerified || v.ExternalIndexVerified || v.CounterScope != "process_lifetime_transport_only" {
		t.Fatalf("incorrect local shutdown projection: %+v", v)
	}
	var absent *syslogEngine
	if got := absent.siemSyslogView(); got.State != "unavailable" || got.CounterScope != "" || got.ReceiptVerified || got.ExternalIndexVerified {
		t.Fatalf("missing engine reported as observed: %+v", got)
	}
}

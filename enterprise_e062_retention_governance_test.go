package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func r11State(t *testing.T, h *securityHistory, now time.Time) retentionView {
	t.Helper()
	v, e := h.retentionState(context.Background(), now)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func r11Input(v retentionView, action string) retentionChange {
	return retentionChange{ExpectedHead: v.Head, Action: action, Ticket: "CASE-11", Reason: "approved preservation review"}
}
func r11Change(t *testing.T, h *securityHistory, c retentionChange, now time.Time) retentionView {
	t.Helper()
	v, e := h.changeRetention(context.Background(), c, e052User("d"), now, func() bool { return true })
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func TestE062R11PolicyHoldArchiveImpact(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	id := strings.Repeat("a", 32)
	other := strings.Repeat("b", 32)
	h.append(r9Batch(now.Add(-10*24*time.Hour), id))
	r9Rotate(t, h)
	h.append(r9Batch(now.Add(-10*24*time.Hour), other))
	h.append(r9Batch(now, id))
	original := r9Read(t, filepath.Join(dir, "events.jsonl"))
	active := r9Read(t, h.path)
	clock := r9Read(t, filepath.Join(dir, historyClockFile))
	v := r11State(t, h, now)
	if v.PolicyDays != 7 || v.Head != retentionGenesis {
		t.Fatal(v)
	}
	c := r11Input(v, "set_policy")
	c.Days = 8
	v = r11Change(t, h, c, now)
	c = r11Input(v, "create_hold")
	c.HoldID = strings.Repeat("c", 32)
	c.Target = "request"
	c.TargetID = id
	v = r11Change(t, h, c, now)
	c = r11Input(v, "create_hold")
	c.HoldID = strings.Repeat("d", 32)
	c.Target = "all"
	v = r11Change(t, h, c, now)
	simulate := func(days, held, eligible, archivedHeld int) {
		t.Helper()
		r, e := h.retentionSimulation(context.Background(), days, now)
		if e != nil || r.TotalRows != 3 || r.ArchivedRows != 1 || r.HeldRows != held || r.AgeEligibleUnheldRows != eligible || r.HeldArchivedRows != archivedHeld || r.PhysicalDeletion != "disabled" {
			t.Fatalf("%+v %v", r, e)
		}
	}
	simulate(0, 3, 0, 1)
	c = r11Input(v, "release_hold")
	c.HoldID = strings.Repeat("d", 32)
	v = r11Change(t, h, c, now)
	simulate(0, 2, 1, 1)
	simulate(30, 2, 0, 1)
	if !bytes.Equal(original, r9Read(t, filepath.Join(dir, "events.jsonl"))) || !bytes.Equal(active, r9Read(t, h.path)) || !bytes.Equal(clock, r9Read(t, filepath.Join(dir, historyClockFile))) {
		t.Fatal("evidence or clock changed")
	}
	head := v.Head
	r6Stop(t, h)
	h = r6Open(t, dir)
	v = r11State(t, h, now)
	if v.Head != head || len(v.Revisions) != 4 || len(v.Holds) != 2 || v.Holds[1].Active || v.Revisions[0].Actor != e052User("d") {
		t.Fatal(v)
	}
	simulate(0, 2, 1, 1)
	c = r11Input(v, "release_hold")
	c.HoldID = strings.Repeat("c", 32)
	r11Change(t, h, c, now)
	simulate(0, 0, 2, 0)
	if r6Query(t, h, "limit=10", now).Matched != 1 {
		t.Fatal("visibility widened")
	}
}
func TestE062R11InvalidChanges(t *testing.T) {
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	now := time.Now().UTC()
	v := r11State(t, h, now)
	good := r11Input(v, "set_policy")
	good.Days = 30
	for _, tc := range []struct {
		name string
		edit func(*retentionChange)
		want error
	}{{"stale", func(c *retentionChange) { c.ExpectedHead = strings.Repeat("a", 64) }, errRetentionConflict}, {"short", func(c *retentionChange) { c.Days = 6 }, errRetentionInput}, {"long", func(c *retentionChange) { c.Days = 3651 }, errRetentionInput}, {"same", func(c *retentionChange) { c.Days = 7 }, errRetentionInput}, {"delete", func(c *retentionChange) { c.Action = "delete" }, errRetentionInput}, {"reason", func(c *retentionChange) { c.Reason = " " }, errRetentionInput}, {"extra", func(c *retentionChange) { c.Target = "all" }, errRetentionInput}} {
		t.Run(tc.name, func(t *testing.T) {
			c := good
			tc.edit(&c)
			_, e := h.changeRetention(context.Background(), c, e052User("d"), now, func() bool { return true })
			if !errors.Is(e, tc.want) || r11State(t, h, now).Head != v.Head {
				t.Fatal(e)
			}
		})
	}
	if _, e := h.changeRetention(context.Background(), good, e052User("d"), now, func() bool { return false }); !errors.Is(e, errRetentionDenied) {
		t.Fatal(e)
	}
	v = r11Change(t, h, good, now)
	c := r11Input(v, "create_hold")
	c.HoldID = strings.Repeat("a", 32)
	c.Target = "all"
	v = r11Change(t, h, c, now)
	c = r11Input(v, "release_hold")
	c.HoldID = strings.Repeat("a", 32)
	v = r11Change(t, h, c, now)
	c = r11Input(v, "create_hold")
	c.HoldID = strings.Repeat("a", 32)
	c.Target = "all"
	if _, e := h.changeRetention(context.Background(), c, e052User("d"), now, func() bool { return true }); !errors.Is(e, errRetentionConflict) {
		t.Fatal(e)
	}
	if _, e := h.retentionState(context.Background(), now.Add(-time.Second)); e == nil {
		t.Fatal("rollback")
	}
}
func TestE062R11CustodyFailure(t *testing.T) {
	for _, mode := range []string{"missing-head", "truncated-journal", "missing-marker", "tampered-journal", "unexpected-tail", "wrong-mode", "symlink"} {
		t.Run(mode, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "history")
			h := r6Open(t, dir)
			now := time.Now().UTC()
			h.append(r9Batch(now, strings.Repeat("a", 32)))
			v := r11State(t, h, now)
			c := r11Input(v, "set_policy")
			c.Days = 30
			r11Change(t, h, c, now)
			g := h.governance
			var e error
			switch mode {
			case "missing-head":
				e = os.Rename(g.path("head"), g.path("head.saved"))
			case "truncated-journal":
				e = os.Truncate(g.path("journal"), 0)
			case "missing-marker":
				e = os.Rename(g.path("v1"), g.path("v1.saved"))
			case "tampered-journal":
				raw := r9Read(t, g.path("journal"))
				raw = bytes.Replace(raw, []byte("approved"), []byte("modified"), 1)
				e = os.WriteFile(g.path("journal"), raw, 0600)
			case "unexpected-tail":
				f, err := os.OpenFile(g.path("journal"), os.O_APPEND|os.O_WRONLY, 0600)
				if err != nil {
					t.Fatal(err)
				}
				_, e = f.WriteString("{}\n")
				f.Close()
			case "wrong-mode":
				e = os.Chmod(g.path("journal"), 0644)
			case "symlink":
				e = os.Rename(g.path("head"), g.path("head.saved"))
				if e == nil {
					e = os.Symlink(g.path("head.saved"), g.path("head"))
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, e = h.retentionState(context.Background(), now); e == nil {
				t.Fatal("live accepted")
			}
			r6Stop(t, h)
			h = r6Open(t, dir)
			if _, e = h.retentionState(context.Background(), now); e == nil {
				t.Fatal("restart accepted")
			}
			if r6Query(t, h, "limit=10", now).Matched != 1 {
				t.Fatal("history unavailable")
			}
		})
	}
}
func TestE062R11ShippingRoutes(t *testing.T) {
	cfg := e052Config()
	s := e062RequestServer()
	h := r6Open(t, filepath.Join(t.TempDir(), "history"))
	s.securityHistory = h
	s.rt.Store(&runtimeState{cfg: cfg})
	a := &adminServer{srv: s, token: strings.Repeat("z", 40), sessions: newSessionStore(), audit: newAuditLog(), log: slog.New(slog.NewTextHandler(io.Discard, nil)), scopeRequired: true, scopePolicy: e052Policy(t, cfg), oidcRequired: true, oidc: &adminOIDC{host: "admin.invalid"}}
	tok := func(user, role string) string {
		v, e := a.sessions.createOIDC(user, role, time.Now().Add(time.Minute))
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	admin := tok(e052User("d"), roleAdmin)
	reviewer := tok(e052User("d"), roleReviewer)
	operator := tok(e052User("d"), roleOperator)
	scoped := tok(e052User("b"), roleAdmin)
	viewer := tok(e052User("d"), roleViewer)
	mux := a.handler()
	path := "/api/audit/retention"
	call := func(method, token, path, body string, code int) {
		t.Helper()
		r := httptest.NewRequest(method, "https://admin.invalid"+path, strings.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s %d %s", path, w.Code, w.Body.String())
		}
	}
	c := r11Input(retentionEmpty(), "set_policy")
	c.Days = 30
	b, _ := json.Marshal(c)
	for _, tc := range []struct {
		name, token string
		code        int
	}{{"anonymous", "", 401}, {"master", a.token, 403}, {"scoped", scoped, 403}, {"viewer", viewer, 403}, {"reviewer", reviewer, 200}, {"admin", admin, 200}} {
		t.Run(tc.name, func(t *testing.T) { call("GET", tc.token, path, "", tc.code) })
	}
	for _, token := range []string{a.token, scoped, reviewer, operator, viewer} {
		call("POST", token, path, string(b), 403)
	}
	call("POST", admin, path, string(b), 200)
	projected := false
	for _, entry := range a.audit.list(0) {
		if entry.Action == "retention_governance.set_policy" && entry.User == e052User("d") && strings.Contains(entry.Detail, "revision=1 head=") {
			projected = true
		}
	}
	if !projected {
		t.Fatal("missing admin audit projection")
	}
	call("POST", admin, path, string(b), 409)
	call("GET", reviewer, path+"/impact?days=30", "", 200)
	call("GET", reviewer, path+"/impact?days=30&days=31", "", 400)
	call("GET", reviewer, path+"/impact?days=0", "", 400)
	call("GET", reviewer, path+"/impact?unknown=30", "", 400)
	c = r11Input(r11State(t, h, time.Now().UTC()), "set_policy")
	c.Days = 31
	b, _ = json.Marshal(c)
	call("POST", admin, path, strings.Replace(string(b), `"days":31`, `"days":31,"days":32`, 1), 400)
	cfg.HA.Enabled = true
	s.rt.Store(&runtimeState{cfg: cfg})
	call("POST", admin, path, string(b), 403)
	if r11State(t, h, time.Now().UTC()).PolicyDays != 30 {
		t.Fatal("HA write")
	}
}
func TestE062R11ReleaseReserve(t *testing.T) {
	v := retentionEmpty()
	now := time.Now().UTC()
	add := func(v *retentionView, c retentionChange) error {
		r := retentionRevision{Number: len(v.Revisions) + 1, At: now, Actor: e052User("d"), Change: c}
		r.Digest = retentionDigest(r)
		return retentionApply(v, r)
	}
	c := r11Input(v, "create_hold")
	c.HoldID = strings.Repeat("a", 32)
	c.Target = "all"
	if e := add(&v, c); e != nil {
		t.Fatal(e)
	}
	for len(v.Revisions) < retentionRevisionLimit-1 {
		c = r11Input(v, "set_policy")
		c.Days = 8
		if v.PolicyDays == 8 {
			c.Days = 7
		}
		if e := add(&v, c); e != nil {
			t.Fatal(e)
		}
	}
	scratch := v
	c = r11Input(v, "set_policy")
	c.Days = 8
	if v.PolicyDays == 8 {
		c.Days = 7
	}
	if !errors.Is(add(&scratch, c), errRetentionConflict) {
		t.Fatal("no reserve")
	}
	c = r11Input(v, "release_hold")
	c.HoldID = strings.Repeat("a", 32)
	if e := add(&v, c); e != nil {
		t.Fatal(e)
	}
	if len(v.Revisions) != retentionRevisionLimit || v.Holds[0].Active {
		t.Fatal(v)
	}
}

func TestE062R11IncidentAndEventHold(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	at := now.Add(-8 * 24 * time.Hour)
	incident := strings.Repeat("a", 32)
	event := strings.Repeat("b", 32)
	h.append(securityHistoryBatch{Version: 1, Events: []auditSearchEvent{{Kind: "incident", OccurredAt: &at, Site: "shop", IncidentID: incident, Action: "threshold_reached", CorrelationBasis: "alert_engine_incident"}}})
	r9Rotate(t, h)
	h.append(securityHistoryBatch{Version: 1, Events: []auditSearchEvent{{Kind: "attack_notification", OccurredAt: &at, Site: "shop", IncidentID: incident, EventID: event, Action: "block", CorrelationBasis: "alert_engine_incident"}}})
	v := r11State(t, h, now)
	c := r11Input(v, "create_hold")
	c.HoldID = strings.Repeat("c", 32)
	c.Target = "incident"
	c.TargetID = incident
	v = r11Change(t, h, c, now)
	c = r11Input(v, "create_hold")
	c.HoldID = strings.Repeat("d", 32)
	c.Target = "event"
	c.TargetID = event
	v = r11Change(t, h, c, now)
	assertCounts := func(held, archivedHeld, eligible int) {
		t.Helper()
		r, e := h.retentionSimulation(context.Background(), 0, now)
		if e != nil || r.HeldRows != held || r.HeldArchivedRows != archivedHeld || r.AgeEligibleUnheldRows != eligible || !r.AdvisoryOnly || r.Coverage != securityHistoryCoverage {
			t.Fatalf("%+v %v", r, e)
		}
	}
	assertCounts(2, 1, 0)
	c = r11Input(v, "release_hold")
	c.HoldID = strings.Repeat("c", 32)
	v = r11Change(t, h, c, now)
	assertCounts(1, 0, 1)
	c = r11Input(v, "release_hold")
	c.HoldID = strings.Repeat("d", 32)
	r11Change(t, h, c, now)
	assertCounts(0, 0, 2)
}
func TestE062R11UncommittedValidRevision(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "history")
	h := r6Open(t, dir)
	now := time.Now().UTC()
	v := r11State(t, h, now)
	c := r11Input(v, "set_policy")
	c.Days = 30
	v = r11Change(t, h, c, now)
	c = r11Input(v, "create_hold")
	c.HoldID = strings.Repeat("a", 32)
	c.Target = "all"
	r := retentionRevision{Number: 2, At: now, Actor: e052User("d"), Change: c}
	r.Digest = retentionDigest(r)
	raw, _ := json.Marshal(r)
	journal := h.governance.path("journal")
	head := h.governance.path("head")
	f, e := os.OpenFile(journal, os.O_WRONLY|os.O_APPEND, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write(append(raw, '\n')); e != nil {
		t.Fatal(e)
	}
	if e = f.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	before := r9Read(t, journal)
	anchor := r9Read(t, head)
	r6Stop(t, h)
	h = r6Open(t, dir)
	if _, e = h.retentionState(context.Background(), now); e == nil {
		t.Fatal("uncommitted hold silently adopted")
	}
	if !bytes.Equal(before, r9Read(t, journal)) || !bytes.Equal(anchor, r9Read(t, head)) {
		t.Fatal("evidence changed")
	}
}
func TestE062R11StrictInput(t *testing.T) {
	c := r11Input(retentionEmpty(), "set_policy")
	c.Days = 8
	raw, _ := json.Marshal(c)
	if _, e := decodeRetentionChange(raw); e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{strings.Replace(string(raw), `"days":8`, `"days":8,"days":9`, 1), strings.Replace(string(raw), `"days":8`, `"Days":8`, 1), strings.Replace(string(raw), `"days":8`, `"days":null`, 1), string(raw) + ` {}`, strings.Replace(string(raw), `"days":8`, `"unknown":8`, 1), strings.Replace(string(raw), "approved", string([]byte{0xff}), 1)} {
		if _, e := decodeRetentionChange([]byte(s)); e == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}

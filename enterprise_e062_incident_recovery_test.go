package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func r8Config() Config {
	c := e052Config()
	c.Notify = defaultNotifyConfig()
	c.Notify.AttackThreshold = 2
	return c
}
func r8Epoch(id string) *auditScopeEpoch {
	return &auditScopeEpoch{marker: 1, id: strings.Repeat(id, 32)}
}
func r8Start(t *testing.T, dir string, c Config, ep *auditScopeEpoch, now time.Time) *notifier {
	t.Helper()
	n := newNotifierBase(slog.New(slog.NewTextHandler(io.Discard, nil)))
	n.startIncidentRecovery(dir)
	n.configureIncidentRuntime(c, ep, now)
	t.Cleanup(n.closeIncidentRecovery)
	return n
}
func r8Stamp(c Config, site string, ep *auditScopeEpoch) auditScopeStamp {
	_, b, _ := siteScopeBinding(c, site)
	return auditScopeStamp{b, ep}
}
func r8Observe(n *notifier, c Config, ep *auditScopeEpoch, site string, now time.Time) string {
	return n.observeAttack(site, "block", "", now, r8Stamp(c, site, ep))
}
func r8Open(t *testing.T, n *notifier, c Config, ep *auditScopeEpoch, site string, now time.Time) string {
	t.Helper()
	if r8Observe(n, c, ep, site, now) != "" {
		t.Fatal("prethreshold")
	}
	id := r8Observe(n, c, ep, site, now.Add(time.Second))
	if !validDeliveryEventID(id) {
		t.Fatal("threshold did not create incident")
	}
	return id
}
func TestE062R8RestartContinuation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "incidents")
	c := r8Config()
	now := time.Now().UTC()
	ep := r8Epoch("a")
	n := r8Start(t, dir, c, ep, now)
	id := r8Open(t, n, c, ep, "a", now)
	if len(n.list(200)) != 1 {
		t.Fatal("initial alert missing")
	}
	if r8Observe(n, c, ep, "a", now.Add(2*time.Second)) != id {
		t.Fatal("identity split")
	}
	n.closeIncidentRecovery()
	ep2 := r8Epoch("b")
	m := r8Start(t, dir, c, ep2, now.Add(3*time.Second))
	if m.incidentFenced || len(m.list(200)) != 0 {
		t.Fatal("restore failed or replayed alert")
	}
	if r8Observe(m, c, ep2, "a", now.Add(4*time.Second)) != id || len(m.list(200)) != 0 {
		t.Fatal("restart duplicated initial notification")
	}
	r := m.incidentStore.state.Active["a"]
	if r.Total != 4 || r.Blocks != 4 || !r.Alerted.Equal(now.Add(time.Second)) {
		t.Fatal(r)
	}
	if r8Observe(m, c, ep, "a", now.Add(5*time.Second)) != "" || r8Observe(m, c, ep2, "b", now.Add(5*time.Second)) != "" {
		t.Fatal("retired epoch or other site inherited identity")
	}
}
func TestE062R8ReminderReservation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "incidents")
	c := r8Config()
	c.Notify.AttackWindowSeconds = 7200
	now := time.Now().UTC()
	ep := r8Epoch("a")
	n := r8Start(t, dir, c, ep, now)
	id := r8Open(t, n, c, ep, "a", now)
	n.closeIncidentRecovery()
	ep = r8Epoch("b")
	m := r8Start(t, dir, c, ep, now.Add(time.Hour))
	if r8Observe(m, c, ep, "a", now.Add(time.Hour+time.Second)) != id || len(m.list(200)) != 1 {
		t.Fatal("due reminder missing")
	}
	m.closeIncidentRecovery()
	ep = r8Epoch("c")
	k := r8Start(t, dir, c, ep, now.Add(time.Hour+2*time.Second))
	if r8Observe(k, c, ep, "a", now.Add(time.Hour+3*time.Second)) != id || len(k.list(200)) != 0 {
		t.Fatal("reminder replay")
	}
}
func TestE062R8IdleExpiryAndVolatileThreshold(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "incidents")
	c := r8Config()
	now := time.Now().UTC()
	ep := r8Epoch("a")
	n := r8Start(t, dir, c, ep, now)
	old := r8Open(t, n, c, ep, "a", now)
	r8Observe(n, c, ep, "b", now.Add(2*time.Second))
	n.closeIncidentRecovery()
	ep = r8Epoch("b")
	m := r8Start(t, dir, c, ep, now.Add(61*time.Second))
	if len(m.incidentStore.state.Active) != 0 {
		t.Fatal("idle boundary restored")
	}
	id := r8Open(t, m, c, ep, "a", now.Add(61*time.Second))
	if id == old {
		t.Fatal("expired id reused")
	}
	if r8Observe(m, c, ep, "b", now.Add(63*time.Second)) != "" {
		t.Fatal("prethreshold restored")
	}
}
func TestE062R8ObservedExpiryPersists(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "incidents")
	c := r8Config()
	now := time.Now().UTC()
	ep := r8Epoch("a")
	n := r8Start(t, dir, c, ep, now)
	r8Open(t, n, c, ep, "a", now)
	if r8Observe(n, c, ep, "b", now.Add(61*time.Second)) != "" || len(n.incidentStore.state.Active) != 0 {
		t.Fatal("observed expiry not committed")
	}
	if r8Observe(n, c, ep, "a", now.Add(2*time.Second)) != "" {
		t.Fatal("rollback accepted")
	}
	if n.webhookDeliveryStats()["active_incident_refused_observations"] != uint64(1) {
		t.Fatal("rollback not observable")
	}
}
func TestE062R8ConfigAndEpochFence(t *testing.T) {
	for _, change := range []string{"site", "page", "notify", "disable", "removed"} {
		t.Run(change, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "incidents")
			c := r8Config()
			now := time.Now().UTC()
			ep := r8Epoch("a")
			n := r8Start(t, dir, c, ep, now)
			id := r8Open(t, n, c, ep, "a", now)
			d := r8Config()
			switch change {
			case "site":
				d.Sites[0].Hostnames = []string{"changed.invalid"}
			case "page":
				d.Sites[0].PagePolicies = nil
			case "notify":
				d.Notify.AttackMinSeverity = "ERROR"
			case "disable":
				d.Notify.OnAttack = false
			case "removed":
				d.Sites = d.Sites[1:]
			}
			ep2 := r8Epoch("b")
			n.configureIncidentRuntime(d, ep2, now.Add(2*time.Second))
			if len(n.incidentStore.state.Active) != 0 {
				t.Fatal("config change restored old incident")
			}
			if r8Observe(n, c, ep, "a", now.Add(3*time.Second)) != "" {
				t.Fatal("retired request admitted")
			}
			n.closeIncidentRecovery()
			ep3 := r8Epoch("c")
			m := r8Start(t, dir, c, ep3, now.Add(4*time.Second))
			if r8Open(t, m, c, ep3, "a", now.Add(4*time.Second)) == id {
				t.Fatal("away/back reused id")
			}
		})
	}
}
func TestE062R8SameConfigRebind(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "incidents")
	c := r8Config()
	now := time.Now().UTC()
	ep := r8Epoch("a")
	n := r8Start(t, dir, c, ep, now)
	id := r8Open(t, n, c, ep, "a", now)
	ep2 := r8Epoch("b")
	n.configureIncidentRuntime(c, ep2, now.Add(2*time.Second))
	if r8Observe(n, c, ep, "a", now.Add(3*time.Second)) != "" || r8Observe(n, c, ep2, "a", now.Add(3*time.Second)) != id {
		t.Fatal("bad epoch rebind")
	}
	if n.observeAttack("a", "block", "", now.Add(4*time.Second), auditScopeStamp{"wrong", ep2}) != "" {
		t.Fatal("wrong binding accepted")
	}
	before := len(n.list(200))
	n.pushContextBound(notifyAttack, "alert", "retired", "", "", "", nil, &notificationContext{IncidentID: id}, ep)
	if len(n.list(200)) != before {
		t.Fatal("retired publication admitted")
	}
}
func TestE062R8StorageRefusals(t *testing.T) {
	for _, kind := range []string{"missing", "corrupt", "mode", "symlink", "hardlink", "lock_missing", "lock_held", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "incidents")
			c := r8Config()
			now := time.Now().UTC()
			ep := r8Epoch("a")
			n := r8Start(t, dir, c, ep, now)
			id := r8Open(t, n, c, ep, "a", now)
			path := n.incidentStore.path
			if kind != "lock_held" {
				n.closeIncidentRecovery()
			}
			switch kind {
			case "missing":
				os.Remove(path)
			case "corrupt":
				os.WriteFile(path, []byte("bad"), 0600)
			case "mode":
				os.Chmod(path, 0644)
			case "symlink":
				os.Rename(path, path+".saved")
				os.Symlink(path+".saved", path)
			case "hardlink":
				os.Link(path, path+".link")
			case "lock_missing":
				os.Remove(filepath.Join(dir, "incident.lock"))
			case "fifo":
				os.Remove(path)
				if e := exec.Command("mkfifo", path).Run(); e != nil {
					t.Fatal(e)
				}
			}
			ep2 := r8Epoch("b")
			m := r8Start(t, dir, c, ep2, now.Add(2*time.Second))
			if !m.incidentFenced || m.webhookDeliveryStats()["active_incident_recovery"] != "degraded_process_local" {
				t.Fatal("unsafe recovery accepted")
			}
			if r8Open(t, m, c, ep2, "a", now.Add(2*time.Second)) == id {
				t.Fatal("unsafe id recovered")
			}
		})
	}
}
func TestE062R8RuntimeSubstitutionAndDegradation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "incidents")
	c := r8Config()
	now := time.Now().UTC()
	ep := r8Epoch("a")
	n := r8Start(t, dir, c, ep, now)
	id := r8Open(t, n, c, ep, "a", now)
	path := n.incidentStore.path
	raw, _ := os.ReadFile(path)
	os.Rename(path, path+".saved")
	os.WriteFile(path, raw, 0600)
	if r8Observe(n, c, ep, "a", now.Add(2*time.Second)) != "" || !n.incidentFenced {
		t.Fatal("replacement not fenced")
	}
	newID := r8Observe(n, c, ep, "a", now.Add(3*time.Second))
	if !validDeliveryEventID(newID) || newID == id {
		t.Fatal("fresh fallback alerts not preserved")
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(raw, got) {
		t.Fatal("unsafe checkpoint overwritten")
	}
}
func TestE062R8ConcurrentAndRoute(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "incidents")
	c := r8Config()
	now := time.Now().UTC()
	ep := r8Epoch("a")
	n := r8Start(t, dir, c, ep, now)
	s := e062RequestServer()
	s.notify = n
	wrap := s.logWrap("a", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { markAttackBlock(r); w.WriteHeader(403) }), r8Stamp(c, "a", ep))
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			wrap.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/private?token=secret", nil))
		}()
	}
	wg.Wait()
	if len(n.list(200)) != 1 || n.incidentStore.state.Active["a"].Total != 20 {
		t.Fatal("race or dropped counted observation")
	}
	raw, _ := os.ReadFile(n.incidentStore.path)
	if bytes.Contains(raw, []byte("private")) || bytes.Contains(raw, []byte("secret")) {
		t.Fatal("request material persisted")
	}
}
func TestE062R8AbruptProcessExit(t *testing.T) {
	if dir := os.Getenv("WAF_R8_TEST_CHILD"); dir != "" {
		c := r8Config()
		now, e := time.Parse(time.RFC3339Nano, os.Getenv("WAF_R8_TEST_TIME"))
		if e != nil {
			t.Fatal(e)
		}
		ep := r8Epoch("a")
		n := r8Start(t, dir, c, ep, now)
		id := r8Open(t, n, c, ep, "a", now)
		if !validDeliveryEventID(id) {
			os.Exit(2)
		}
		os.Exit(0)
	}
	dir := filepath.Join(t.TempDir(), "incidents")
	now := time.Now().UTC()
	cmd := exec.Command(os.Args[0], "-test.run=^TestE062R8AbruptProcessExit$")
	cmd.Env = append(os.Environ(), "WAF_R8_TEST_CHILD="+dir, "WAF_R8_TEST_TIME="+now.Format(time.RFC3339Nano))
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("child %v %s", e, b)
	}
	state, _, e := readIncidentCheckpoint(filepath.Join(dir, "active.v1"))
	if e != nil {
		t.Fatal(e)
	}
	id := state.Active["a"].ID
	c := r8Config()
	ep := r8Epoch("b")
	m := r8Start(t, dir, c, ep, now.Add(2*time.Second))
	if r8Observe(m, c, ep, "a", now.Add(3*time.Second)) != id || len(m.list(200)) != 0 {
		t.Fatal("unclean exit continuation failed")
	}
}

func TestE062R8ReservedReminderNotReplayed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "incidents")
	c := r8Config()
	c.Notify.AttackWindowSeconds = 7200
	now := time.Now().UTC()
	ep := r8Epoch("a")
	n := r8Start(t, dir, c, ep, now)
	id := r8Open(t, n, c, ep, "a", now)
	// Model the boundary after durable reservation but before publishing to the independent notification sink.
	due := now.Add(time.Hour + time.Second)
	next := n.incidentStore.state
	next.Active = map[string]incidentCheckpointRow{"a": {id, now, due, due, 3, 3}}
	next.High = due
	if e := n.incidentStore.commit(next); e != nil {
		t.Fatal(e)
	}
	if len(n.list(200)) != 1 {
		t.Fatal("fixture emitted reminder")
	}
	n.closeIncidentRecovery()
	ep = r8Epoch("b")
	m := r8Start(t, dir, c, ep, due.Add(time.Second))
	if r8Observe(m, c, ep, "a", due.Add(2*time.Second)) != id || len(m.list(200)) != 0 {
		t.Fatal("reserved but unpublished reminder replayed")
	}
}
func TestE062R8HistoryCorrelationAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	h := r6Open(t, filepath.Join(dir, "history"))
	c := r8Config()
	now := time.Now().UTC()
	ep := r8Epoch("a")
	n := r8Start(t, filepath.Join(dir, "active"), c, ep, now)
	n.securityHistory = h
	id := r8Open(t, n, c, ep, "a", now)
	r6Wait(t, h, 2)
	n.closeIncidentRecovery()
	ep2 := r8Epoch("b")
	m := r8Start(t, filepath.Join(dir, "active"), c, ep2, now.Add(2*time.Second))
	m.securityHistory = h
	if r8Observe(m, c, ep2, "a", now.Add(3*time.Second)) != id {
		t.Fatal("incident split")
	}
	rec := accessRec{At: now.Add(3 * time.Second), Site: "a", Status: 403, Method: "GET", AuditSiteBinding: r8Stamp(c, "a", ep2).binding, AuditSiteEpoch: ep2, Audit: auditRequestEvidence{RequestID: strings.Repeat("d", 32), IncidentID: id, Blocked: true}}
	h.recordAccess(rec)
	r6Wait(t, h, 3)
	r := r6Query(t, h, "incident_id="+id, now.Add(5*time.Second))
	counts := map[string]int{}
	for _, e := range r.Events {
		counts[e.Kind]++
	}
	if counts["incident"] != 1 || counts["attack_notification"] != 1 || counts["access"] != 1 {
		t.Fatal(counts)
	}
}

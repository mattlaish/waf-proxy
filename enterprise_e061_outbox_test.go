//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func e061Log() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
func e061Config(url string) NotifyConfig {
	c := defaultNotifyConfig()
	c.WebhookURL = url
	c.WebhookKind = "generic"
	c.WebhookAllowHTTP = true
	c.WebhookAllowPrivate = true
	return c
}
func e061Record(t *testing.T, c NotifyConfig, now time.Time) outboxRecord {
	t.Helper()
	id, err := newDeliveryEventID()
	if err != nil {
		t.Fatal(err)
	}
	r, err := outboxRecordFor(webhookJob{item: notification{EventID: id, Kind: "info", Level: "info", Title: "fixture", Body: "synthetic"}, policy: c}, now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func e061Open(t *testing.T, dir string) *notificationOutbox {
	t.Helper()
	o, e := openNotificationOutbox(dir)
	if e != nil {
		t.Fatal(e)
	}
	return o
}
func e061Stop(t *testing.T, n *notifier) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if e := n.stopOutbox(ctx); e != nil {
		t.Fatal(e)
	}
}
func e061Wait(t *testing.T, condition func() bool) {
	t.Helper()
	end := time.Now().Add(8 * time.Second)
	for time.Now().Before(end) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition timeout")
}

func TestE061OutboxDurableRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	c := e061Config("http://127.0.0.1:1/private?token=secret-fixture")
	now := time.Now().UTC()
	o := e061Open(t, dir)
	r := e061Record(t, c, now)
	if e := o.append(r); e != nil {
		t.Fatal(e)
	}
	if _, e := openNotificationOutbox(dir); e == nil {
		t.Fatal("second owner admitted")
	}
	data, e := os.ReadFile(filepath.Join(dir, "state.json"))
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(data), "secret-fixture") || strings.Contains(string(data), c.WebhookURL) {
		t.Fatal("credential in spool")
	}
	o.close()
	o = e061Open(t, dir)
	got, ok, e := o.pick(now, r.Policy)
	if e != nil || !ok || got.EventID != r.EventID {
		t.Fatalf("recovery: %+v %v %v", got, ok, e)
	}
	if e = o.complete(r.EventID, now, true, errors.New("retry")); e != nil {
		t.Fatal(e)
	}
	if _, ok, e = o.pick(now, r.Policy); ok || e != nil {
		t.Fatal("retry too soon")
	}
	o.close()
	o = e061Open(t, dir)
	defer o.close()
	got, ok, e = o.pick(now.Add(2*time.Second), r.Policy)
	if e != nil || !ok || got.EventID != r.EventID || got.Attempts != 1 {
		t.Fatal("retry state not recovered")
	}
	if e = o.complete(r.EventID, now, false, nil); e != nil {
		t.Fatal(e)
	}
	if o.stats(r.Policy)["transport_accepted"] != uint64(1) || o.stats(r.Policy)["receipt_verified"] != false || o.stats(r.Policy)["last_outcome"].(outboxOutcome).EventID != r.EventID {
		t.Fatal("wrong transport counters")
	}
}
func TestE061OutboxBoundsAndExpiry(t *testing.T) {
	o := e061Open(t, filepath.Join(t.TempDir(), "outbox"))
	defer o.close()
	now := time.Now().UTC()
	c := e061Config("http://127.0.0.1:1/")
	for i := 0; i < outboxCapacity; i++ {
		if e := o.append(e061Record(t, c, now)); e != nil {
			t.Fatal(i, e)
		}
	}
	if e := o.append(e061Record(t, c, now)); !errors.Is(e, errOutboxFull) {
		t.Fatal("full queue accepted", e)
	}
	st := o.stats(webhookPolicyDigest(c))
	if st["durable_pending"] != outboxCapacity {
		t.Fatal(st)
	}
	if _, ok, e := o.pick(now.Add(outboxTTL), webhookPolicyDigest(c)); ok || e != nil {
		t.Fatal("expired item delivered", e)
	}
	if o.stats("")["expired"] != uint64(outboxCapacity) {
		t.Fatal(o.stats(""))
	}
	r := e061Record(t, c, now)
	r.Body = strings.Repeat("a", outboxItemBytes)
	if e := o.append(r); e == nil {
		t.Fatal("oversize accepted")
	}
	r = e061Record(t, c, now.Add(outboxTTL))
	if e := o.append(r); e != nil {
		t.Fatal(e)
	}
	if e := o.complete(r.EventID, now, false, errors.New("400")); e != nil {
		t.Fatal(e)
	}
	if o.stats("")["terminal_refused"] != uint64(1) {
		t.Fatal(o.stats(""))
	}
}
func TestE061OutboxPolicyFence(t *testing.T) {
	o := e061Open(t, filepath.Join(t.TempDir(), "outbox"))
	defer o.close()
	now := time.Now().UTC()
	c := e061Config("http://127.0.0.1:1/?token=old")
	r := e061Record(t, c, now)
	if e := o.append(r); e != nil {
		t.Fatal(e)
	}
	c.WebhookURL = "http://127.0.0.1:2/?token=new"
	changed := webhookPolicyDigest(c)
	if _, ok, e := o.pick(now, changed); ok || e != nil {
		t.Fatal("cross-target replay", e)
	}
	if o.stats(changed)["held_policy_mismatch"] != 1 {
		t.Fatal("hold not visible")
	}
	if _, ok, e := o.pick(now, ""); ok || e != nil {
		t.Fatal("disabled delivered", e)
	}
	if _, ok, e := o.pick(now, r.Policy); !ok || e != nil {
		t.Fatal("identical original policy not eligible", e)
	}
}
func TestE061OutboxUnsafeState(t *testing.T) {
	for _, kind := range []string{"corrupt", "missing", "future", "duplicate", "symlink", "extra", "permissions", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "outbox")
			o := e061Open(t, dir)
			o.close()
			p := filepath.Join(dir, "state.json")
			switch kind {
			case "corrupt":
				if e := os.WriteFile(p, []byte(`{"state":{},"sha256":"bad"}`), 0600); e != nil {
					t.Fatal(e)
				}
			case "missing":
				if e := os.Remove(p); e != nil {
					t.Fatal(e)
				}
			case "future":
				b, _ := encodeOutbox(outboxState{Version: 99})
				if e := os.WriteFile(p, b, 0600); e != nil {
					t.Fatal(e)
				}
			case "duplicate":
				r := e061Record(t, e061Config("http://127.0.0.1:1/"), time.Now())
				b, _ := encodeOutbox(outboxState{Version: 1, Records: []outboxRecord{r, r}})
				if e := os.WriteFile(p, b, 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Remove(p); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink("/dev/null", p); e != nil {
					t.Fatal(e)
				}
			case "extra":
				if e := os.WriteFile(filepath.Join(dir, "extra"), nil, 0600); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.Link(p, filepath.Join(filepath.Dir(dir), "alias")); e != nil {
					t.Fatal(e)
				}
			case "permissions":
				if e := os.Chmod(p, 0644); e != nil {
					t.Fatal(e)
				}
			}
			if o, e := openNotificationOutbox(dir); e == nil {
				o.close()
				t.Fatal("unsafe state accepted")
			}
		})
	}
}
func TestE061OutboxCommitFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	o := e061Open(t, dir)
	now := time.Now().UTC()
	r := e061Record(t, e061Config("http://127.0.0.1:1/"), now)
	if e := o.append(r); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "state.tmp"), []byte("uncommitted"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := o.complete(r.EventID, now, false, nil); e == nil {
		t.Fatal("commit fault not detected")
	}
	if o.stats(r.Policy)["state"] != "storage_error" {
		t.Fatal("storage fault hidden")
	}
	if _, ok, e := o.pick(now, r.Policy); ok || e == nil {
		t.Fatal("delivery continued")
	}
	o.close()
	o = e061Open(t, dir)
	defer o.close()
	got, ok, e := o.pick(now, r.Policy)
	if e != nil || !ok || got.EventID != r.EventID {
		t.Fatal("committed pending item lost", e)
	}
}
func TestE061OutboxRealRetry(t *testing.T) {
	var calls atomic.Int32
	ids := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data map[string]any
		_ = json.NewDecoder(r.Body).Decode(&data)
		id := r.Header.Get("Idempotency-Key")
		if data["event_id"] != id || !validDeliveryEventID(id) {
			w.WriteHeader(400)
			return
		}
		ids <- id
		if calls.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "outbox")
	n := newPersistentNotifier(e061Log(), dir)
	defer e061Stop(t, n)
	c := e061Config(srv.URL)
	n.configure(c)
	n.push(notifyInfo, "info", "title", "body", "", "", nil)
	e061Wait(t, func() bool { return n.outbox.stats(webhookPolicyDigest(c))["transport_accepted"] == uint64(1) })
	a, b := <-ids, <-ids
	if a != b || calls.Load() != 2 {
		t.Fatal("retry identity", a, b, calls.Load())
	}
	if n.list(1)[0].EventID != a {
		t.Fatal("event ID differs in console")
	}
	if n.webhookDeliveryStats()["receipt_verified"] != false {
		t.Fatal("false receipt claim")
	}
}
func TestE061OutboxIngressBound(t *testing.T) {
	n := newNotifierBase(e061Log())
	n.durableMode = true
	n.outbox = e061Open(t, filepath.Join(t.TempDir(), "outbox"))
	defer n.outbox.close()
	n.configure(e061Config("http://127.0.0.1:1/"))
	n.outbox.mu.Lock()
	done := make(chan struct{})
	go func() {
		for i := 0; i < outboxCapacity+10; i++ {
			n.push(notifyInfo, "info", "title", "body", "", "", nil)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		n.outbox.mu.Unlock()
		t.Fatal("request path blocked by disk lock")
	}
	n.outbox.mu.Unlock()
	if len(n.webhookQ) != 256 || n.webhookDeliveryStats()["dropped"] != uint64(10) {
		t.Fatal(n.webhookDeliveryStats())
	}
}
func TestE061OutboxUnavailableNoFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notdir")
	if e := os.WriteFile(path, nil, 0600); e != nil {
		t.Fatal(e)
	}
	n := newPersistentNotifier(e061Log(), path)
	n.configure(e061Config("http://127.0.0.1:1/"))
	n.push(notifyInfo, "info", "title", "body", "", "", nil)
	s := n.webhookDeliveryStats()
	if n.outbox != nil || len(n.webhookQ) != 0 || s["dropped"] != uint64(1) || s["outbox"].(map[string]any)["state"] != "storage_error" {
		t.Fatal(s)
	}
}
func TestE061OutboxCrashChild(t *testing.T) {
	mode := os.Getenv("E061_CRASH_CHILD")
	if mode == "" {
		return
	}
	dir := os.Getenv("E061_CRASH_DIR")
	c := e061Config(os.Getenv("E061_CRASH_URL"))
	switch mode {
	case "admit":
		o := e061Open(t, dir)
		r := e061Record(t, c, time.Now().UTC())
		if e := o.append(r); e != nil {
			t.Fatal(e)
		}
		fmt.Println("READY", r.EventID)
	case "write_limit":
		o := e061Open(t, dir)
		r := e061Record(t, c, time.Now().UTC())
		if e := o.append(r); e != nil {
			t.Fatal(e)
		}
		signal.Ignore(syscall.SIGXFSZ)
		if e := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 1024, Max: 1024}); e != nil {
			t.Fatal(e)
		}
		r2 := e061Record(t, c, time.Now().UTC())
		r2.Body = strings.Repeat("a", 4096)
		if e := o.append(r2); e == nil {
			t.Fatal("OS write limit not detected")
		}
		if o.stats(r.Policy)["state"] != "storage_error" {
			t.Fatal(o.stats(r.Policy))
		}
		fmt.Println("READY", r.EventID)
	case "audit":
		a := newAuditLog()
		if e := a.configurePersistence(filepath.Join(dir, "audit.jsonl"), e061Log()); e != nil {
			t.Fatal(e)
		}
		a.add("operator", "audit-crash", "fixture")
		r := a.list(1)[0]
		if !r.Durable {
			t.Fatal("audit not durable")
		}
		fmt.Println("READY", r.EventID)
	case "send":
		n := newPersistentNotifier(e061Log(), dir)
		if n.outbox == nil {
			t.Fatal("open failed")
		}
		n.configure(c)
	default:
		t.Fatal("bad mode")
	}
	time.Sleep(30 * time.Second)
	t.Fatal("child was not killed")
}
func e061Child(t *testing.T, mode, dir, url string) (*exec.Cmd, io.ReadCloser) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestE061OutboxCrashChild$")
	cmd.Env = append(os.Environ(), "E061_CRASH_CHILD="+mode, "E061_CRASH_DIR="+dir, "E061_CRASH_URL="+url)
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	cmd.Stderr = io.Discard
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	return cmd, out
}
func e061Kill(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if e := cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	if e := cmd.Wait(); e == nil {
		t.Fatal("expected SIGKILL exit")
	}
}
func TestE061OutboxSIGKILLReplay(t *testing.T) {
	var calls atomic.Int32
	ids := make(chan string, 3)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("Idempotency-Key")
		ids <- id
		if calls.Add(1) == 1 {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		w.WriteHeader(204)
	}))
	defer func() { unblock(); srv.Close() }()
	dir := filepath.Join(t.TempDir(), "outbox")
	child, out := e061Child(t, "admit", dir, srv.URL)
	ready := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			if strings.HasPrefix(scanner.Text(), "READY ") {
				ready <- strings.TrimPrefix(scanner.Text(), "READY ")
				return
			}
		}
		ready <- ""
	}()
	var id string
	select {
	case id = <-ready:
	case <-time.After(8 * time.Second):
		t.Fatal("admission child timeout")
	}
	if !validDeliveryEventID(id) {
		t.Fatal("child did not commit")
	}
	e061Kill(t, child)
	child, _ = e061Child(t, "send", dir, srv.URL)
	select {
	case got := <-ids:
		if got != id {
			t.Fatal("changed identity")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("send child timeout")
	}
	e061Kill(t, child)
	unblock()
	n := newPersistentNotifier(e061Log(), dir)
	defer e061Stop(t, n)
	c := e061Config(srv.URL)
	n.configure(c)
	select {
	case got := <-ids:
		if got != id {
			t.Fatal("duplicate changed identity")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("no replay")
	}
	e061Wait(t, func() bool { return n.outbox.stats(webhookPolicyDigest(c))["transport_accepted"] == uint64(1) })
	if calls.Load() != 2 {
		t.Fatal("expected duplicate transport")
	}
}
func TestE061AuditRecoveryAndRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	legacy := `{"time":"2026-01-01 01:02:03","user":"legacy","action":"old","detail":"fixture"}`
	if e := os.WriteFile(path+".1", []byte(legacy+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, []byte(legacy+"\n{broken"), 0600); e != nil {
		t.Fatal(e)
	}
	a := newAuditLog()
	if e := a.configurePersistence(path, e061Log()); e != nil {
		t.Fatal(e)
	}
	if a.persistenceStats()["malformed_recovered"] != uint64(1) || a.persistenceStats()["legacy_without_id"] != uint64(2) {
		t.Fatal(a.persistenceStats())
	}
	a.add("operator", "new", "detail")
	entry := a.list(1)[0]
	if !entry.Durable || !validDeliveryEventID(entry.EventID) {
		t.Fatal(entry)
	}
	a.persistLock.Close()
	a = newAuditLog()
	if e := a.configurePersistence(path, e061Log()); e != nil {
		t.Fatal(e)
	}
	defer a.persistLock.Close()
	if a.list(1)[0].EventID != entry.EventID || len(a.list(0)) != 3 {
		t.Fatal(a.list(0))
	}
	// Use actual valid legacy JSONL rows, not a sparse zero-filled tail.
	line := legacy + "\n"
	filled := strings.Repeat(line, int((adminAuditRotateBytes-64)/int64(len(line))))
	if e := os.WriteFile(path, []byte(filled), 0600); e != nil {
		t.Fatal(e)
	}
	a.add("operator", "rotate", "detail")
	st, e := os.Stat(a.activeAuditPath())
	if e != nil || st.Size() > adminAuditRotateBytes || st.Size() < 1 {
		t.Fatal(st, e)
	}
	st, e = os.Stat(path)
	if e != nil || st.Size() != int64(len(filled)) {
		t.Fatal(st, e)
	}
	old, e := os.ReadFile(path + ".1")
	if e != nil || string(old) != legacy+"\n" {
		t.Fatal("legacy archive overwritten", e)
	}
}
func TestE061AuditRefusalVisible(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := newAuditLog()
	if e := a.configurePersistence(path, e061Log()); e != nil {
		t.Fatal(e)
	}
	defer a.persistLock.Close()
	b := newAuditLog()
	if e := b.configurePersistence(path, e061Log()); e == nil {
		t.Fatal("second writer admitted")
	}
	b.add("x", "y", "z")
	if b.list(1)[0].Durable || b.persistenceStats()["state"] != "storage_error" {
		t.Fatal(b.persistenceStats())
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("/dev/null", path); e != nil {
		t.Fatal(e)
	}
	a.add("x", "y", "z")
	if a.list(1)[0].Durable || a.persistenceStats()["state"] != "storage_error" {
		t.Fatal(a.persistenceStats())
	}
}
func TestE061AuditConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := newAuditLog()
	if e := a.configurePersistence(path, e061Log()); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); a.add("x", "y", strings.Repeat("a", 9000)) }()
	}
	wg.Wait()
	live := a.list(0)
	a.persistLock.Close()
	b := newAuditLog()
	if e := b.configurePersistence(path, e061Log()); e != nil {
		t.Fatal(e)
	}
	defer b.persistLock.Close()
	recovered := b.list(0)
	if len(recovered) != 16 {
		t.Fatal(len(recovered))
	}
	seen := map[string]bool{}
	for i, r := range recovered {
		if !r.Durable || !r.Truncated || seen[r.EventID] || r.EventID != live[i].EventID {
			t.Fatal("audit ordering/identity")
		}
		seen[r.EventID] = true
	}
}

func TestE061AuditSIGKILL(t *testing.T) {
	dir := t.TempDir()
	child, out := e061Child(t, "audit", dir, "")
	ready := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			if strings.HasPrefix(scanner.Text(), "READY ") {
				ready <- strings.TrimPrefix(scanner.Text(), "READY ")
				return
			}
		}
		ready <- ""
	}()
	var id string
	select {
	case id = <-ready:
	case <-time.After(8 * time.Second):
		t.Fatal("audit child timeout")
	}
	if !validDeliveryEventID(id) {
		t.Fatal("audit child did not commit")
	}
	e061Kill(t, child)
	a := newAuditLog()
	if e := a.configurePersistence(filepath.Join(dir, "audit.jsonl"), e061Log()); e != nil {
		t.Fatal(e)
	}
	defer a.persistLock.Close()
	if len(a.list(0)) != 1 || a.list(1)[0].EventID != id {
		t.Fatal("audit not recovered")
	}
}
func TestE061OutboxIngestWhileSending(t *testing.T) {
	received := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case received <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(204)
	}))
	defer func() { unblock(); srv.Close() }()
	n := newPersistentNotifier(e061Log(), filepath.Join(t.TempDir(), "outbox"))
	defer func() { unblock(); e061Stop(t, n) }()
	c := e061Config(srv.URL)
	n.configure(c)
	n.push(notifyInfo, "info", "first", "body", "", "", nil)
	select {
	case <-received:
	case <-time.After(8 * time.Second):
		t.Fatal("send not started")
	}
	n.push(notifyInfo, "info", "second", "body", "", "", nil)
	e061Wait(t, func() bool { return n.outbox.stats(webhookPolicyDigest(c))["durable_pending"] == 2 })
	unblock()
	e061Wait(t, func() bool { return n.outbox.stats(webhookPolicyDigest(c))["transport_accepted"] == uint64(2) })
}

func TestE061OutboxOSWriteFailureRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	url := "http://127.0.0.1:1/"
	child, out := e061Child(t, "write_limit", dir, url)
	ready := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			if strings.HasPrefix(scanner.Text(), "READY ") {
				ready <- strings.TrimPrefix(scanner.Text(), "READY ")
				return
			}
		}
		ready <- ""
	}()
	var id string
	select {
	case id = <-ready:
	case <-time.After(8 * time.Second):
		t.Fatal("write-limit child timeout")
	}
	if !validDeliveryEventID(id) {
		t.Fatal("child did not demonstrate failed write")
	}
	e061Kill(t, child)
	o := e061Open(t, dir)
	defer o.close()
	p := webhookPolicyDigest(e061Config(url))
	r, ok, e := o.pick(time.Now(), p)
	if e != nil || !ok || r.EventID != id || o.stats(p)["durable_pending"] != 1 {
		t.Fatal("last committed snapshot not recovered", e)
	}
}

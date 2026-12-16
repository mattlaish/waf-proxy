package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func r22Fixture(t *testing.T) (string, incidentCheckpoint, outboxState) {
	t.Helper()
	root, h, a, _ := r21Fixture(t, false)
	r21Close(t, h, a)
	id := filepath.Join(root, "active-incidents")
	od := filepath.Join(root, "notification-outbox")
	for _, p := range []string{id, od} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, p := range []string{filepath.Join(id, "incident.lock"), filepath.Join(od, "outbox.lock")} {
		if e := os.WriteFile(p, nil, 0600); e != nil {
			t.Fatal(e)
		}
	}
	now := time.Now().UTC().Add(-time.Minute)
	inc := incidentCheckpoint{Version: 1, Config: strings.Repeat("a", 64), High: now, Active: map[string]incidentCheckpointRow{"site-a": {ID: strings.Repeat("a", 32), Start: now.Add(-time.Minute), Alerted: now, Last: now, Total: 5, Blocks: 3}}}
	p := e061Record(t, e061Config("http://127.0.0.1:1"), now)
	q := e061Record(t, e061Config("http://127.0.0.1:1"), now.Add(-8*24*time.Hour))
	q.Attempts = 2
	q.Next = q.Created.Add(time.Minute)
	s := outboxState{Version: 2, Records: []outboxRecord{p, q}, Sent: 3, Terminal: 2, Expired: 1, ReceiverAssertions: 1, Recent: []outboxOutcome{{EventID: strings.Repeat("b", 32), At: now, Status: "transport_accepted", Receipt: &siemReceipt{Schema: siemReceiptSchema, EventID: strings.Repeat("b", 32), PayloadSHA256: strings.Repeat("c", 64), Status: "persisted"}}, {EventID: strings.Repeat("c", 32), At: now, Status: "terminal_refused"}, {EventID: strings.Repeat("d", 32), At: now, Status: "expired"}}}
	r22Write(t, root, inc, s)
	return root, inc, s
}
func r22Write(t *testing.T, root string, i incidentCheckpoint, s outboxState) {
	t.Helper()
	b, e := encodeIncidentCheckpoint(i)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(root, "active-incidents/active.v1"), b, 0600); e != nil {
		t.Fatal(e)
	}
	b, e = encodeOutbox(s)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(root, "notification-outbox/state.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
}
func TestE062R22DeliveryAdmission(t *testing.T) {
	root, _, _ := r22Fixture(t)
	before := r21Bytes(t, root)
	v, e := verifyEvidenceProfile(root, true)
	if e != nil || v.Delivery == nil {
		t.Fatal(v, e)
	}
	d := v.Delivery
	if d.ActiveIncidents != 1 || d.PendingUncertain != 2 || d.PendingRetried != 1 || d.PendingExpiredAtCheck != 1 || d.RetainedAccepted != 1 || d.RetainedRefused != 1 || d.RetainedExpired != 1 || d.RetainedReceiverAssertions != 1 || d.TransportAccepted != 3 || d.Replay != "prohibited" || v.Activation != "not_approved" {
		t.Fatal(d)
	}
	again, e := verifyEvidenceProfile(root, true)
	if e != nil || !reflect.DeepEqual(v, again) || !reflect.DeepEqual(before, r21Bytes(t, root)) {
		t.Fatal("changed evidence", e)
	}
	if _, e := verifyEvidenceDirectory(root); e == nil {
		t.Fatal("delivery image admitted as R21")
	}
	if target := os.Getenv("WAF_R22_FIXTURE_DIR"); target != "" {
		for rel := range before {
			p := filepath.Join(target, rel)
			if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(p, r9Read(t, filepath.Join(root, rel)), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
}
func TestE062R22EmptyDeliveryStillProhibitsReplay(t *testing.T) {
	root, _, _ := r22Fixture(t)
	r22Write(t, root, incidentCheckpoint{Version: 1, Active: map[string]incidentCheckpointRow{}}, outboxState{Version: 1})
	v, e := verifyEvidenceProfile(root, true)
	if e != nil || v.Delivery == nil || v.Delivery.PendingUncertain != 0 || v.Delivery.Replay != "prohibited" {
		t.Fatal(v, e)
	}
}
func TestE062R22DeliveryRefusals(t *testing.T) {
	for _, mode := range []string{"pending_duplicate", "pending_recent_overlap", "recent_duplicate", "future_incident", "future_created", "future_outcome", "next_before_created", "counter_conflict", "bad_policy", "state_tmp", "incident_tmp", "missing_outbox", "missing_incident", "noncanonical", "corrupt", "link", "lock_busy_incident", "lock_busy_outbox", "nonempty_lock"} {
		t.Run(mode, func(t *testing.T) {
			root, i, s := r22Fixture(t)
			op := filepath.Join(root, "notification-outbox/state.json")
			ip := filepath.Join(root, "active-incidents/active.v1")
			var l *os.File
			var e error
			switch mode {
			case "pending_duplicate":
				s.Records = append(s.Records, s.Records[0])
			case "pending_recent_overlap":
				s.Recent[1].EventID = s.Records[0].EventID
			case "recent_duplicate":
				s.Recent[2].EventID = s.Recent[1].EventID
			case "future_incident":
				i.High = time.Now().Add(time.Hour)
			case "future_created":
				s.Records[0].Created = time.Now().Add(time.Hour)
				s.Records[0].Next = s.Records[0].Created
			case "future_outcome":
				s.Recent[0].At = time.Now().Add(time.Hour)
			case "next_before_created":
				s.Records[0].Next = s.Records[0].Created.Add(-time.Minute)
			case "counter_conflict":
				s.Terminal = 0
			case "bad_policy":
				s.Records[0].Policy = strings.Repeat("A", 64)
			}
			r22Write(t, root, i, s)
			switch mode {
			case "state_tmp":
				e = os.WriteFile(filepath.Join(root, "notification-outbox/state.tmp"), []byte("uncertain"), 0600)
			case "incident_tmp":
				e = os.WriteFile(filepath.Join(root, "active-incidents/.incident-123"), []byte("uncertain"), 0600)
			case "missing_outbox":
				e = os.Remove(op)
			case "missing_incident":
				e = os.Remove(ip)
			case "noncanonical":
				e = os.WriteFile(op, append(r9Read(t, op), '\n'), 0600)
			case "corrupt":
				e = os.WriteFile(op, []byte("invalid"), 0600)
			case "link":
				if e = os.Rename(op, op+".old"); e == nil {
					e = os.Symlink(op+".old", op)
				}
			case "lock_busy_incident":
				l, e = lockExistingEvidence(filepath.Join(root, "active-incidents/incident.lock"))
			case "lock_busy_outbox":
				l, e = lockExistingEvidence(filepath.Join(root, "notification-outbox/outbox.lock"))
			case "nonempty_lock":
				e = os.WriteFile(filepath.Join(root, "notification-outbox/outbox.lock"), []byte("unexpected"), 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			if l != nil {
				defer l.Close()
			}
			before := r21Bytes(t, root)
			if _, e := verifyEvidenceProfile(root, true); e == nil {
				t.Fatal("admitted ", mode)
			}
			if !reflect.DeepEqual(before, r21Bytes(t, root)) {
				t.Fatal("refusal mutated evidence")
			}
		})
	}
}

func TestE062R22ActualWriterEvidence(t *testing.T) {
	root, h, a, _ := r21Fixture(t, false)
	r21Close(t, h, a)
	now := time.Now().UTC().Add(-time.Minute)
	is, e := openIncidentStore(filepath.Join(root, "active-incidents"))
	if e != nil {
		t.Fatal(e)
	}
	i := incidentCheckpoint{Version: 1, Config: strings.Repeat("a", 64), High: now, Active: map[string]incidentCheckpointRow{"site-a": {ID: strings.Repeat("a", 32), Start: now, Alerted: now, Last: now, Total: 1, Blocks: 1}}}
	if e = is.commit(i); e != nil {
		t.Fatal(e)
	}
	if e = is.lock.Close(); e != nil {
		t.Fatal(e)
	}
	o := e061Open(t, filepath.Join(root, "notification-outbox"))
	cfg := e061Config("http://127.0.0.1:1")
	p := e061Record(t, cfg, now)
	q := e061Record(t, cfg, now)
	if e = o.append(p); e != nil {
		t.Fatal(e)
	}
	if e = o.append(q); e != nil {
		t.Fatal(e)
	}
	// Exercise the actual persistence completion API, with a synthetic successful
	// transport result. No outbound send is invoked.
	if e = o.complete(q.EventID, now, false, nil); e != nil {
		t.Fatal(e)
	}
	o.close()
	before := r21Bytes(t, root)
	v, e := verifyEvidenceProfile(root, true)
	if e != nil || v.Delivery == nil || v.Delivery.PendingUncertain != 1 || v.Delivery.RetainedAccepted != 1 || v.Delivery.ActiveIncidents != 1 || v.Delivery.Replay != "prohibited" || !reflect.DeepEqual(before, r21Bytes(t, root)) {
		t.Fatal(v, e)
	}
}

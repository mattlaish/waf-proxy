package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// HA design "Audit and alerts": each node's audit and alert records carry its
// node ID so a merged SIEM view shows the source node.
func TestNodeIDOnAuditAndAlerts(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	priID, secID := pri.a.srv.nodeLabel(), sec.a.srv.nodeLabel()
	if priID == "" || secID == "" || priID == secID {
		t.Fatalf("node labels: %q %q", priID, secID)
	}
	// Audit: durable record on each node names that node.
	for _, n := range []*haTwoNode{pri, sec} {
		n.a.audit.node = n.a.srv.nodeLabel // as newAdminServer wires it
		e := n.a.audit.addEntry("admin", "test.node", "x")
		if e.Node != n.a.srv.nodeLabel() {
			t.Fatalf("audit node %q want %q", e.Node, n.a.srv.nodeLabel())
		}
		found := false
		for _, r := range n.a.audit.list(5) {
			if r.EventID == e.EventID && r.Node == e.Node {
				found = true
			}
		}
		if !found {
			t.Fatal("audit ring lost the node")
		}
	}
	// Alerts: the notification, its outbox record and SIEM projection carry it.
	nt := newNotifierBase(slog.New(slog.NewTextHandler(io.Discard, nil)))
	nt.node = pri.a.srv.nodeLabel
	nt.push(notifyInfo, "info", "t", "b", "k1", "", nil)
	items := nt.items
	if len(items) != 1 || items[0].Node != priID {
		t.Fatalf("notification node: %+v", items)
	}
	e := siemEventFor(items[0], time.Now())
	if e.Node != priID || !e.valid() {
		t.Fatalf("SIEM node: %+v", e)
	}
	r, err := outboxRecordFor(webhookJob{item: items[0], policy: NotifyConfig{}}, time.Now())
	if err != nil || r.Node != priID {
		t.Fatalf("outbox node: %v %+v", err, r)
	}
	// The outbox record with its node survives a save and load in this build.
	img, err := encodeOutbox(outboxState{Version: 1, Records: []outboxRecord{r}})
	if err != nil {
		t.Fatal(err)
	}
	back, err := decodeOutbox(img)
	if err != nil || len(back.Records) != 1 || back.Records[0].Node != priID {
		t.Fatalf("outbox round trip: %v %+v", err, back.Records)
	}
	bad := e
	bad.Node = "bad node"
	if bad.valid() {
		t.Fatal("invalid node label accepted in SIEM event")
	}
	// Syslog lines.
	sl := newSyslogEngine(slog.New(slog.NewTextHandler(io.Discard, nil)))
	sl.node = pri.a.srv.nodeLabel
	if got := kv(sl.withNode("event", "audit")...); !strings.Contains(got, "node="+priID) {
		t.Fatalf("syslog line: %s", got)
	}
}

// Standalone nodes add nothing: records are byte-identical to before.
func TestNodeIDAbsentStandalone(t *testing.T) {
	s := &server{}
	a := newAuditLog()
	a.node = s.nodeLabel
	e := a.addEntry("admin", "test.node", "x")
	raw, _ := json.Marshal(e)
	if e.Node != "" || strings.Contains(string(raw), `"node"`) {
		t.Fatalf("standalone audit record changed: %s", raw)
	}
	sl := newSyslogEngine(slog.New(slog.NewTextHandler(io.Discard, nil)))
	sl.node = s.nodeLabel
	if got := kv(sl.withNode("event", "audit")...); strings.Contains(got, "node=") {
		t.Fatalf("standalone syslog line changed: %s", got)
	}
}

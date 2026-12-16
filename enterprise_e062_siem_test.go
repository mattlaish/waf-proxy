package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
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

func TestE062SIEMReceiptValidation(t *testing.T) {
	id := strings.Repeat("a", 32)
	body := []byte(`{"fixture":true}`)
	good := siemReceipt{siemReceiptSchema, id, siemDigest(body), "persisted"}
	b, _ := json.Marshal(good)
	for _, tc := range []struct {
		name, body string
		tls        bool
		status     int
		ok         bool
	}{
		{"valid", string(b), true, 200, true},
		{"duplicate assertion", strings.Replace(string(b), `"persisted"`, `"already_persisted"`, 1), true, 200, true},
		{"empty 200", "", true, 200, false},
		{"wrong ID", strings.Replace(string(b), id, strings.Repeat("b", 32), 1), true, 200, false},
		{"wrong digest", strings.Replace(string(b), good.PayloadSHA256, strings.Repeat("f", 64), 1), true, 200, false},
		{"transport only", strings.Replace(string(b), `"persisted"`, `"accepted"`, 1), true, 200, false},
		{"duplicate key", strings.TrimSuffix(string(b), "}") + `,"status":"persisted"}`, true, 200, false},
		{"unknown key", strings.TrimSuffix(string(b), "}") + `,"token":"secret"}`, true, 200, false},
		{"trailing JSON", string(b) + `{}`, true, 200, false},
		{"oversize", string(b) + strings.Repeat(" ", 4096), true, 200, false},
		{"non TLS", string(b), false, 200, false},
		{"non 2xx", string(b), true, 500, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}
			if tc.tls {
				resp.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{&x509.Certificate{}}}}
			}
			_, err := readSIEMReceipt(resp, id, body)
			if (err == nil) != tc.ok {
				t.Fatal(err)
			}
			if err != nil && err.Error() != errSIEMReceipt.Error() {
				t.Fatal("unsafe reason")
			}
		})
	}
}
func TestE062SIEMProjectionAndPolicy(t *testing.T) {
	id := strings.Repeat("a", 32)
	inc := strings.Repeat("b", 32)
	now := time.Now().UTC()
	c := defaultNotifyConfig()
	c.WebhookKind = "siem"
	c.WebhookURL = "https://127.0.0.1:9999/?token=secret"
	c.WebhookAllowPrivate = true
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	item := notification{EventID: id, Kind: notifyAttack, Level: "alert", Title: "secret title", Body: "secret body", Context: &notificationContext{IncidentID: inc, Site: "site", Kind: "block"}}
	r, err := outboxRecordFor(webhookJob{item: item, policy: c}, now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	if bytes.Contains(b, []byte("secret")) || r.SIEM == nil || r.SIEM.IncidentID != inc || r.SIEM.EventID != id || r.SIEM.Action != "block" {
		t.Fatal("projection failure")
	}
	c.WebhookAllowHTTP = true
	c.WebhookURL = "http://127.0.0.1:9999/"
	if c.validate() == nil {
		t.Fatal("HTTP accepted")
	}
	c.WebhookURL = "https://127.0.0.1:9999/"
	c.WebhookProxyURL = "http://127.0.0.1:9998"
	if c.validate() == nil {
		t.Fatal("proxy accepted")
	}
	e := auditRequestEvidence{RequestID: id, IncidentID: inc, CorazaObserved: true, Blocked: true, RuleCount: 1, RulesTruncated: true}
	e.Rules[0].ID = 942100
	fields := strings.Join(syslogAccessCorrelation(e), " ")
	for _, s := range []string{"request_id " + id, "incident_id " + inc, "transaction_rule_ids 942100", "security_block_observed true", "transaction_rules_truncated true"} {
		if !strings.Contains(fields, s) {
			t.Fatal(fields)
		}
	}
	if len(syslogAccessCorrelation(auditRequestEvidence{RequestID: "caller"})) != 0 {
		t.Fatal("invalid ID")
	}
	if len(syslogIncidentCorrelation(notifyAttack, item.Context)) == 0 || len(syslogIncidentCorrelation(notifyInfo, item.Context)) != 0 {
		t.Fatal("incident source")
	}
}
func TestE062SIEMHTTPSRoundtrip(t *testing.T) {
	if raw := os.Getenv("WAF_SIEM_TEST_URL"); raw != "" {
		c := defaultNotifyConfig()
		c.WebhookKind = "siem"
		c.WebhookURL = raw
		c.WebhookAllowPrivate = true
		dir := filepath.Join(t.TempDir(), "outbox")
		n := newNotifierBase(e061Log())
		n.configure(c)
		n.durableMode = true
		n.outbox = e061Open(t, dir)
		id := strings.Repeat("a", 32)
		inc := strings.Repeat("b", 32)
		now := time.Now().UTC()
		n.enqueueWebhook(webhookJob{created: now, url: raw, kind: "siem", policy: c, item: notification{EventID: id, Kind: notifyAttack, Level: "alert", Title: "secret", Body: "secret", Context: &notificationContext{IncidentID: inc, Site: "shop", Kind: "block"}}})
		job := <-n.webhookQ
		n.admitOutbox(job)
		n.deliverOutbox(now.Add(time.Second))
		v := n.siemDeliveryView(auditSearchQuery{eventID: id, incidentID: inc})
		if v.PendingCount != 1 || v.ReceiverAssertions != 0 || len(v.Pending) != 1 || v.Pending[0].LastAttemptReason != "receipt_missing_or_invalid" || v.Pending[0].Attempts != 1 {
			t.Fatalf("first response: %+v", v)
		}
		n.outbox.close()
		n.outbox = e061Open(t, dir)
		n.deliverOutbox(time.Now().Add(5 * time.Second))
		n.outbox.close()
		n.outbox = e061Open(t, dir)
		if n.outbox.state.Version != 2 {
			t.Fatal("expected v2 downgrade fence")
		}
		defer n.outbox.close()
		v = n.siemDeliveryView(auditSearchQuery{eventID: id, incidentID: inc})
		if v.PendingCount != 0 || v.ReceiverAssertions != 1 || v.ReceiverDuplicates != 1 || v.TransportAccepted != 1 || len(v.Outcomes) != 1 || v.Outcomes[0].Receipt == nil || v.ExternalIndexVerified {
			t.Fatalf("receipt not recovered: %+v", v)
		}
		if len(n.siemDeliveryView(auditSearchQuery{incidentID: strings.Repeat("c", 32)}).Outcomes) != 0 {
			t.Fatal("wrong incident joined")
		}
		out, _ := json.Marshal(v)
		if bytes.Contains(out, []byte("secret")) || bytes.Contains(out, []byte(raw)) {
			t.Fatal("secret leaked")
		}
		return
	}
	var mu sync.Mutex
	receiptDir := t.TempDir()
	fixturePath := filepath.Join(receiptDir, "persisted-event.json")
	count := 0
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		count++
		var event siemExportEvent
		err = json.Unmarshal(b, &event)
		if err != nil || !event.valid() || event.IncidentID != strings.Repeat("b", 32) || r.Header.Get("Idempotency-Key") != event.EventID || r.Header.Get("X-WAF-Payload-SHA256") != siemDigest(b) || bytes.Contains(b, []byte("secret")) {
			t.Error("invalid outbound event")
			w.WriteHeader(500)
			return
		}
		if count == 1 {
			f, e := os.OpenFile(fixturePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				t.Error(e)
				w.WriteHeader(500)
				return
			}
			_, e = f.Write(b)
			if e == nil {
				e = f.Sync()
			}
			if closeErr := f.Close(); e == nil {
				e = closeErr
			}
			if e == nil {
				e = syncDeliveryDir(receiptDir)
			}
			if e != nil {
				t.Error(e)
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		first, e := os.ReadFile(fixturePath)
		if e != nil || !bytes.Equal(first, b) {
			t.Error("retry changed bytes")
			w.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(w).Encode(siemReceipt{siemReceiptSchema, event.EventID, siemDigest(b), "already_persisted"})
	}))
	defer receiver.Close()
	cert := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: receiver.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestE062SIEMHTTPSRoundtrip$", "-test.v")
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+cert, "WAF_SIEM_TEST_URL="+receiver.URL+"/?token=secret")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("TLS child: %v\n%s", err, out)
	}
	t.Log(string(out))
	mu.Lock()
	defer mu.Unlock()
	if count != 2 {
		t.Fatal(count)
	}
}
func TestE062SIEMOutboxFailClosed(t *testing.T) {
	c := defaultNotifyConfig()
	c.WebhookKind = "siem"
	c.WebhookURL = "https://example.com"
	now := time.Now().UTC()
	o := e061Open(t, filepath.Join(t.TempDir(), "outbox"))
	defer o.close()
	r := e061Record(t, c, now)
	if e := o.append(r); e != nil {
		t.Fatal(e)
	}
	if e := o.complete(r.EventID, now, false, nil); e == nil {
		t.Fatal("receiptless commit accepted")
	}
	if !o.broken {
		t.Fatal("missing fail closed fence")
	}
}

func TestE062SIEMSyslogWire(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := newSyslogEngine(e061Log())
	cfg := defaultSyslogConfig()
	cfg.Enabled = true
	cfg.SendAccess = true
	cfg.Protocol = "tcp"
	cfg.Host = "127.0.0.1"
	cfg.Port = ln.Addr().(*net.TCPAddr).Port
	// Synchronous delivery to avoid background goroutines in this test only.
	s.storeConfig(cfg)
	defer func() {
		if s.conn != nil {
			s.conn.Close()
		}
	}()
	id := strings.Repeat("a", 32)
	inc := strings.Repeat("b", 32)
	ev := auditRequestEvidence{RequestID: id, IncidentID: inc, CorazaObserved: true, RuleCount: 1, Blocked: true}
	ev.Rules[0].ID = 942100
	s.forwardAccess(accessRec{Site: "shop", Method: "GET", Status: 403, Audit: ev})
	s.forwardNotify(strings.Repeat("c", 32), "alert", notifyAttack, "attack", "fixture", &notificationContext{IncidentID: inc, Site: "shop"})
	if len(s.queue) != 2 {
		t.Fatal("wire not queued")
	}
	s.deliverQueued(<-s.queue)
	s.deliverQueued(<-s.queue)
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	reader := bufio.NewReader(conn)
	a, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	b, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a, "request_id="+id) || !strings.Contains(a, "incident_id="+inc) || !strings.Contains(a, "transaction_rule_ids=942100") || !strings.Contains(b, "incident_id="+inc) || strings.Contains(b, "request_id=") {
		t.Fatalf("bad wire %s / %s", a, b)
	}
	v := s.siemSyslogView()
	if v.Sent != 2 || v.ReceiptVerified {
		t.Fatalf("bad syslog evidence %+v", v)
	}
}

func TestE062SIEMReceiptCommitFailure(t *testing.T) {
	cfg := defaultNotifyConfig()
	cfg.WebhookKind = "siem"
	cfg.WebhookURL = "https://example.invalid/?token=secret"
	now := time.Now().UTC()
	dir := filepath.Join(t.TempDir(), "outbox")
	o := e061Open(t, dir)
	r := e061Record(t, cfg, now)
	if err := o.append(r); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r.SIEM)
	receipt := siemReceipt{siemReceiptSchema, r.EventID, siemDigest(b), "persisted"}
	if err := os.WriteFile(filepath.Join(dir, "state.tmp"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := o.completeWithReceipt(r.EventID, now, false, nil, &receipt); err == nil {
		t.Fatal("expected commit failure")
	}
	n := newNotifierBase(e061Log())
	n.configure(cfg)
	n.outbox = o
	n.durableMode = true
	v := n.siemDeliveryView(auditSearchQuery{})
	if v.State != "storage_error" || len(v.Outcomes) != 0 || v.ReceiverAssertions != 0 {
		t.Fatalf("uncertain receipt exposed %+v", v)
	}
	o.close()
	o = e061Open(t, dir)
	defer o.close()
	n.outbox = o
	v = n.siemDeliveryView(auditSearchQuery{})
	if v.PendingCount != 1 || v.ReceiverAssertions != 0 || len(v.Pending) != 1 {
		t.Fatalf("old pending lost %+v", v)
	}
	// Version-one readers must reject receipt-capable snapshots rather than silently losing fields.
	s := o.state
	s.Version = 1
	if validateOutboxState(s) == nil {
		t.Fatal("receipt-capable state accepted as v1")
	}
}

package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRequestIDFormatMatchesWAFAudit(t *testing.T) {
	id := requestID("0a1b2c3d", 42)
	if !validRequestID(id) || len(id) != 32 || !strings.HasPrefix(id, "0a1b2c3d") {
		t.Fatalf("bad id %q", id)
	}
	other := requestID("ffffffff", 1)
	got := drillIDsIn("0a1b2c3d", []byte(`{"request_id":"`+id+`","x":"`+other+`","again":"`+id+`"}`))
	if len(got) != 1 || got[0] != id {
		t.Fatalf("extracted %v", got)
	}
	if validRunID("0A1B2C3D") || validRunID("abc") {
		t.Fatal("invalid run id accepted")
	}
}

func ptrInt(v int) *int       { return &v }
func ptrF(v float64) *float64 { return &v }
func at(ms int) time.Time {
	return time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC).Add(time.Duration(ms) * time.Millisecond)
}
func rec(seq uint64, kind string, ms, status int, via string) SentRecord {
	return SentRecord{ID: requestID("0a1b2c3d", seq), Seq: seq, Kind: kind, SentAt: at(ms), DoneAt: at(ms + 5), Status: status, Via: via, EchoedID: requestID("0a1b2c3d", seq), SessionIn: "s1"}
}

func TestAnalyzeMeasuresInterruptionLossDuplicatesAndEvents(t *testing.T) {
	sent := []SentRecord{
		rec(1, "normal", 0, 200, "10.0.0.1"),
		rec(2, "attack", 100, 403, ""),
		rec(3, "normal", 1000, 0, ""), // fault begins
		rec(4, "normal", 1100, 502, ""),
		rec(5, "normal", 1400, 200, "10.0.0.2"), // recovered on the other node
		rec(6, "attack", 2100, 200, "10.0.0.2"), // leaked through
	}
	sent[2].Error = "timeout"
	receipts := []Receipt{
		{ID: sent[0].ID}, {ID: sent[4].ID}, {ID: sent[4].ID}, // duplicate delivery
		{ID: sent[2].ID}, // processed although the client timed out
		{ID: sent[5].ID}, // attack reached the application
	}
	events := []EventRecord{{Transport: "webhook", IDs: []string{sent[1].ID}}, {Transport: "syslog-udp", IDs: []string{sent[1].ID}}}
	fs, fe := at(950), at(1300)
	r, err := analyze(sent, receipts, events, true, &fs, &fe, Thresholds{MaxInterruptionMS: ptrF(1000), MaxNormalLoss: ptrInt(5)})
	if err != nil {
		t.Fatal(err)
	}
	if r.Normal.Sent != 4 || r.Normal.OK != 2 || r.Normal.Lost != 2 || r.Normal.Timeouts != 1 || r.Normal.Status["502"] != 1 {
		t.Fatalf("normal counts %+v", r.Normal)
	}
	if len(r.Interruptions) != 1 || r.Interruptions[0].DurationMS != 400 || !r.Interruptions[0].InFaultWindow || r.Interruptions[0].FailedAttempts != 2 {
		t.Fatalf("interruptions %+v", r.Interruptions)
	}
	if r.Receipts.DuplicateExtra != 1 || r.Receipts.ProcessedButFailed != 1 || r.Attack.Leaked != 1 || r.Attack.Blocked != 1 {
		t.Fatalf("receipts %+v attack %+v", r.Receipts, r.Attack)
	}
	if r.Nodes.Switches != 1 || len(r.Nodes.Seen) != 2 {
		t.Fatalf("nodes %+v", r.Nodes)
	}
	if r.Events == nil || r.Events.Expected != 1 || r.Events.Missing != 0 || r.Events.DuplicateExt != 0 {
		t.Fatalf("events %+v (one event per transport is not a duplicate)", r.Events)
	}
	if r.Verdict != "NOT_APPROVED" {
		t.Fatalf("unapproved metrics must keep the verdict NOT_APPROVED, got %s", r.Verdict)
	}
	// With every limit approved, a breach fails and nothing passes by default.
	all := Thresholds{MaxInterruptionMS: ptrF(1000), MaxNormalLoss: ptrInt(5), MaxDuplicateReceipts: ptrInt(0), MaxEventLoss: ptrInt(0), MaxDuplicateEvents: ptrInt(0), MaxSessionResets: ptrInt(0), MaxDualServingSeconds: ptrInt(0), MaxAttackLeaks: ptrInt(0)}
	r, _ = analyze(sent, receipts, events, true, &fs, &fe, all)
	if r.Verdict != "FAIL" {
		t.Fatalf("duplicate receipt and attack leak must fail, got %s", r.Verdict)
	}
}

func TestAnalyzeRefusesForeignOrDuplicateSentRecords(t *testing.T) {
	a := rec(1, "normal", 0, 200, "x")
	b := a
	if _, err := analyze([]SentRecord{a, b}, nil, nil, false, nil, nil, Thresholds{}); err == nil {
		t.Fatal("duplicate sent id accepted")
	}
	c := rec(2, "normal", 0, 200, "x")
	c.ID = requestID("ffffffff", 2)
	if _, err := analyze([]SentRecord{a, c}, nil, nil, false, nil, nil, Thresholds{}); err == nil {
		t.Fatal("mixed runs accepted")
	}
}

func TestSaturatedGeneratorIsNeverCertified(t *testing.T) {
	a := rec(1, "normal", 0, 200, "x")
	s := SentRecord{ID: requestID("0a1b2c3d", 2), Seq: 2, Kind: "normal", SentAt: at(10), DoneAt: at(10), Error: "generator_saturated"}
	zero := Thresholds{MaxInterruptionMS: ptrF(0), MaxNormalLoss: ptrInt(0), MaxDuplicateReceipts: ptrInt(0), MaxSessionResets: ptrInt(0), MaxDualServingSeconds: ptrInt(0), MaxAttackLeaks: ptrInt(0)}
	r, err := analyze([]SentRecord{a, s}, []Receipt{{ID: a.ID}}, nil, false, nil, nil, zero)
	if err != nil || r.Saturated != 1 || r.Verdict != "INCONCLUSIVE_GENERATOR_SATURATED" {
		t.Fatalf("verdict %s saturated %d err %v", r.Verdict, r.Saturated, err)
	}
}

// fakeNode stands in for one WAF node: a reverse proxy whose outbound
// connections come from its own loopback address, which blocks the drill
// attack path and posts a webhook event carrying the request ID.
func fakeNode(t *testing.T, backend *url.URL, source string, webhook string) *httptest.Server {
	t.Helper()
	proxy := httputil.NewSingleHostReverseProxy(backend)
	proxy.Transport = &http.Transport{DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}).DialContext}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		w.Header().Set("X-Request-ID", id)
		if strings.Contains(r.URL.RawQuery, "OR") {
			body := []byte(`{"kind":"block","request_id":"` + id + `"}`)
			if resp, err := http.Post(webhook, "application/json", bytes.NewReader(body)); err == nil {
				resp.Body.Close()
			}
			http.Error(w, "blocked", http.StatusForbidden)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
}

func TestLoopbackFailoverDrillEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("timing drill")
	}
	for _, ip := range []string{"127.0.0.2", "127.0.0.3"} {
		l, err := net.Listen("tcp", ip+":0")
		if err != nil {
			t.Skipf("loopback alias %s unavailable: %v", ip, err)
		}
		l.Close()
	}
	dir := t.TempDir()
	run := "0a1b2c3d"
	receipts, err := createJSONL(filepath.Join(dir, "receipts.jsonl"), 100000)
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewServer(receiptHandler("app", receipts))
	defer backend.Close()
	events, err := createJSONL(filepath.Join(dir, "events.jsonl"), 100000)
	if err != nil {
		t.Fatal(err)
	}
	receiver := httptest.NewServer(eventHandler(run, events))
	defer receiver.Close()
	bu, _ := url.Parse(backend.URL)
	nodeA := fakeNode(t, bu, "127.0.0.2", receiver.URL)
	defer nodeA.Close()
	nodeB := fakeNode(t, bu, "127.0.0.3", receiver.URL)
	defer nodeB.Close()

	// The VIP sends to the active node; during the fault it refuses traffic.
	var active atomic.Value
	active.Store(nodeA.URL)
	var down atomic.Bool
	vip := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "no healthy node", http.StatusBadGateway)
			return
		}
		u, _ := url.Parse(active.Load().(string))
		httputil.NewSingleHostReverseProxy(u).ServeHTTP(w, r)
	}))
	defer vip.Close()

	sent, err := createJSONL(filepath.Join(dir, "sent.jsonl"), 100000)
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(vip.URL + "/drill")
	cfg := trafficConfig{Target: target, Run: run, Rate: 200, Duration: 1500 * time.Millisecond, Timeout: 2 * time.Second, Sessions: 4, AttackEvery: 10, AttackPath: "/drill?q=%27%20OR%201%3D1--", MaxInflight: 64,
		Client: func(jar http.CookieJar) *http.Client {
			return &http.Client{Jar: jar, Transport: &http.Transport{Proxy: nil}}
		}}
	var faultStart, faultEnd time.Time
	go func() {
		time.Sleep(500 * time.Millisecond)
		faultStart = time.Now().UTC()
		down.Store(true)
		time.Sleep(300 * time.Millisecond)
		active.Store(nodeB.URL)
		down.Store(false)
		faultEnd = time.Now().UTC()
	}()
	if _, err := runTraffic(context.Background(), cfg, sent); err != nil {
		t.Fatal(err)
	}
	for _, w := range []*jsonlWriter{sent, receipts, events} {
		if err := w.close(); err != nil {
			t.Fatal(err)
		}
	}
	s, _ := readJSONL[SentRecord](filepath.Join(dir, "sent.jsonl"), 100000)
	rc, _ := readJSONL[Receipt](filepath.Join(dir, "receipts.jsonl"), 100000)
	ev, _ := readJSONL[EventRecord](filepath.Join(dir, "events.jsonl"), 100000)
	r, err := analyze(s, rc, ev, true, &faultStart, &faultEnd, Thresholds{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Saturated != 0 || r.Attempts < 200 {
		t.Fatalf("generator did not sustain the rate: attempts=%d saturated=%d", r.Attempts, r.Saturated)
	}
	var inFault []Interruption
	for _, in := range r.Interruptions {
		if in.InFaultWindow {
			inFault = append(inFault, in)
		}
	}
	if len(inFault) != 1 || inFault[0].DurationMS < 250 || inFault[0].DurationMS > 600 || !inFault[0].Recovered {
		t.Fatalf("expected one ~300ms interruption in the fault window, got %+v", r.Interruptions)
	}
	if len(r.Nodes.Seen) != 2 || r.Nodes.Switches != 1 || r.Nodes.Seen[0] != "127.0.0.2" || r.Nodes.Seen[1] != "127.0.0.3" {
		t.Fatalf("VIP move not observed: %+v", r.Nodes)
	}
	if r.Receipts.DuplicateExtra != 0 || r.Receipts.OKWithoutReceipt != 0 || r.Attack.Leaked != 0 || r.Sessions.Resets != 0 || r.CorrelationMismatch != 0 {
		t.Fatalf("unexpected loss/dup: receipts=%+v attack=%+v sessions=%+v mismatch=%d", r.Receipts, r.Attack, r.Sessions, r.CorrelationMismatch)
	}
	if r.Events == nil || r.Events.Expected == 0 || r.Events.Missing != 0 {
		t.Fatalf("events %+v", r.Events)
	}
	if r.Verdict != "NOT_APPROVED" {
		t.Fatalf("verdict %s", r.Verdict)
	}
}

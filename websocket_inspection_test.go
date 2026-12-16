package main

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func e142JSON() wsDirectionContract {
	return wsDirectionContract{Kind: "JSON", MaxBytes: 256, MessagesPerSecond: 4, BytesPerSecond: 512, JSONFields: []wsJSONField{{Name: "action", Type: "STRING", Required: true, MaxStringBytes: 12}, {Name: "n", Type: "NUMBER"}}}
}
func e142Text() wsDirectionContract {
	return wsDirectionContract{Kind: "TEXT", MaxBytes: 32, MessagesPerSecond: 4, BytesPerSecond: 64, TextAllowlist: []string{"ok", "中文"}}
}
func TestE142ConfigCoverage(t *testing.T) {
	_, p := e141Request()
	if !wsValidateInspection(p) {
		t.Fatal("protocol-only compatibility")
	}
	p.Inspection = &wsInspectionConfig{Compression: "REFUSE", Endpoints: []wsEndpointInspection{{Path: "/socket", ClientToBackend: e142JSON(), BackendToClient: e142Text()}}}
	c := Config{Sites: []SiteConfig{{Name: "app", Hostnames: []string{"app.example.test"}, TLSCert: "fixture.crt", PreserveHost: true, WebSocketProtocol: p}}}
	if err := validateWebSocketProtocols(c); err != nil {
		t.Fatal(err)
	}
	if policyProjection(c).Sites[0].WebSocketProtocol.Inspection != p.Inspection {
		t.Fatal("projection lost")
	}
	p.Paths = append(p.Paths, "/other")
	if wsValidateInspection(p) {
		t.Fatal("uncovered path")
	}
	p.Paths = p.Paths[:1]
	p.Inspection.Compression = "ALLOW"
	if wsValidateInspection(p) {
		t.Fatal("compression accepted")
	}
	p.Inspection.Compression = "REFUSE"
	p.Inspection.Endpoints[0].BackendToClient = wsDirectionContract{}
	if wsValidateInspection(p) {
		t.Fatal("missing direction")
	}
}
func TestE142JSONContracts(t *testing.T) {
	c := e142JSON()
	for _, s := range []string{`{"action":"ok"}`, `{"n":1.25,"action":"ok"}`} {
		if !wsJSONMatches([]byte(s), c.JSONFields) {
			t.Fatal(s)
		}
	}
	for _, s := range []string{`{}`, `{"action":3}`, `{"action":"ok","x":1}`, `{"action":"ok","\u0061ction":"bad"}`, `{"action":{"a":1}}`, `{"action":[1]}`, `{"action":"too long a value"}`, `{"action":"ok"} {}`, `{"action":"ok",}`, `{"action":"\ud800"}`, `[]`} {
		if wsJSONMatches([]byte(s), c.JSONFields) {
			t.Fatal(s)
		}
	}
}
func TestE142FragmentedRejectedMessageNeverEmitted(t *testing.T) {
	for _, masked := range []bool{true, false} {
		p := wsParser{masked: masked, inspect: newWSMessageInspector(e142JSON())}
		var out bytes.Buffer
		a := e141Frame(1, false, masked, []byte(`{"action":"ok",`))
		b := e141Frame(0, true, masked, []byte(`"unexpected":true}`))
		if err := e141Feed(&p, a, &out); err != nil || out.Len() != 0 {
			t.Fatal(err)
		}
		if err := e141Feed(&p, b, &out); err == nil || out.Len() != 0 {
			t.Fatal("blocked data escaped")
		}
		p = wsParser{masked: masked, inspect: newWSMessageInspector(e142JSON())}
		a = e141Frame(1, false, masked, []byte(`{"action":"`))
		b = e141Frame(0, true, masked, []byte(`ok"}`))
		if err := e141Feed(&p, a, &out); err != nil || out.Len() != 0 {
			t.Fatal(err)
		}
		if err := e141Feed(&p, b, &out); err != nil || !bytes.Equal(out.Bytes(), append(a, b...)) {
			t.Fatal("valid bytes changed", err)
		}
	}
}
func TestE142KindAndRate(t *testing.T) {
	now := time.Now()
	c := e142Text()
	c.MessagesPerSecond = 2
	c.BytesPerSecond = 32
	i := newWSMessageInspector(c)
	if i.admit(2, []byte("ok"), now) == nil || i.admit(1, []byte("bad"), now) == nil {
		t.Fatal("type or text bypass")
	}
	for j := 0; j < 2; j++ {
		if err := i.admit(1, []byte("ok"), now); err != nil {
			t.Fatal(err)
		}
	}
	if i.admit(1, []byte("ok"), now) == nil || i.admit(1, []byte("ok"), now.Add(-time.Second)) == nil {
		t.Fatal("rate or rollback")
	}
	if i.admit(1, []byte("ok"), now.Add(time.Second)) != nil {
		t.Fatal("window reset")
	}
	c = wsDirectionContract{Kind: "BINARY", MaxBytes: 8, MessagesPerSecond: 4, BytesPerSecond: 8, BinaryPrefix: "AQI="}
	i = newWSMessageInspector(c)
	if !c.valid() || i.admit(2, []byte{1, 2, 3, 4, 5, 6}, now) != nil || i.admit(2, []byte{1, 2, 3}, now) == nil {
		t.Fatal("byte rate")
	}
	if i.admit(2, []byte{1, 3}, now.Add(time.Second)) == nil {
		t.Fatal("prefix mismatch")
	}
}
func TestE142LargeMessageAndCompressionRefusal(t *testing.T) {
	c := wsDirectionContract{Kind: "BINARY", MaxBytes: wsMessageLimit, MessagesPerSecond: 2, BytesPerSecond: wsMessageLimit, BinaryPrefix: "AQ=="}
	p := wsParser{inspect: newWSMessageInspector(c)}
	var out bytes.Buffer
	var expected []byte
	for j := 0; j < 4; j++ {
		op := byte(0)
		if j == 0 {
			op = 2
		}
		f := e141Frame(op, j == 3, false, bytes.Repeat([]byte{1}, wsFrameLimit))
		expected = append(expected, f...)
		if err := e141Feed(&p, f, &out); err != nil {
			t.Fatal(err)
		}
		if j < 3 && out.Len() != 0 {
			t.Fatal("partial")
		}
	}
	if !bytes.Equal(expected, out.Bytes()) {
		t.Fatal("large message changed")
	}
	p = wsParser{inspect: newWSMessageInspector(c)}
	out.Reset()
	f := e141Frame(2, true, false, []byte{1})
	f[0] |= 0x40
	if e141Feed(&p, f, &out) == nil || out.Len() != 0 {
		t.Fatal("compressed data accepted")
	}
}

// Actual duplex response construction; deliberately no product test execution.
func TestE142DuplexDirectionAndBackpressure(t *testing.T) {
	r, p := e141Request()
	intent, _ := wsHandshake(r, p)
	s := &wsSession{intent: intent, inspection: &wsEndpointInspection{Path: "/socket", ClientToBackend: e142JSON(), BackendToClient: e142Text()}}
	r = r.WithContext(context.WithValue(r.Context(), wsSessionKey{}, s))
	backend, peer := net.Pipe()
	defer peer.Close()
	defer s.stop()
	deadline := time.Now().Add(2 * time.Second)
	_ = backend.SetDeadline(deadline)
	_ = peer.SetDeadline(deadline)
	digest := sha1.Sum([]byte(intent.key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	resp := &http.Response{StatusCode: 101, ProtoMajor: 1, ProtoMinor: 1, Request: r, Body: backend, Header: http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Accept": {base64.StdEncoding.EncodeToString(digest[:])}}}
	if err := wsResponse(resp); err != nil {
		t.Fatal(err)
	}
	d := resp.Body.(io.ReadWriteCloser)
	f := e141Frame(1, true, true, []byte(`{"action":"ok"}`))
	done := make(chan error, 1)
	go func() { _, e := d.Write(f); done <- e }()
	select {
	case e := <-done:
		t.Fatal("write returned before peer read", e)
	case <-time.After(20 * time.Millisecond):
	}
	got := make([]byte, len(f))
	if _, e := io.ReadFull(peer, got); e != nil || !bytes.Equal(got, f) {
		t.Fatal(e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	server := e141Frame(1, true, false, []byte("ok"))
	go func() { _, _ = peer.Write(server) }()
	got = make([]byte, len(server))
	if _, e := io.ReadFull(d, got); e != nil || !bytes.Equal(got, server) {
		t.Fatal(e)
	}
	if _, e := d.Write(e141Frame(1, true, true, []byte("ok"))); e == nil {
		t.Fatal("wrong direction contract")
	}
	if n, _ := peer.Read(make([]byte, 64)); n != 0 {
		t.Fatal("blocked bytes reached peer")
	}
}

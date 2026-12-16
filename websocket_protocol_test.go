package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"
)

func e141Frame(op byte, fin, masked bool, payload []byte) []byte {
	first := op
	if fin {
		first |= 128
	}
	b := []byte{first, 0}
	n := len(payload)
	if n < 126 {
		b[1] = byte(n)
	} else if n <= 65535 {
		b[1] = 126
		b = binary.BigEndian.AppendUint16(b, uint16(n))
	} else {
		b[1] = 127
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	if masked {
		b[1] |= 128
		b = append(b, 1, 2, 3, 4)
	}
	for i, v := range payload {
		if masked {
			v ^= byte(i%4 + 1)
		}
		b = append(b, v)
	}
	return b
}
func e141Feed(p *wsParser, data []byte, out *bytes.Buffer) error {
	for len(data) > 0 {
		n := len(data)
		if n > 8192 {
			n = 8192
		}
		if err := p.feed(data[:n], func(raw []byte) error { _, e := out.Write(raw); return e }); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}
func e141Request() (*http.Request, *websocketProtocolConfig) {
	r := httptest.NewRequest("GET", "https://app.example.test/socket", nil)
	r.RequestURI = "/socket"
	r.URL.Scheme, r.URL.Host = "", ""
	r.Header.Set("Origin", "https://app.example.test")
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	return r, &websocketProtocolConfig{TargetOrigin: "https://app.example.test", Paths: []string{"/socket"}}
}
func TestE141HandshakeAndUnsupportedTransports(t *testing.T) {
	r, p := e141Request()
	if _, ok := wsHandshake(r, p); !ok {
		t.Fatal("valid handshake rejected")
	}
	for _, change := range []func(*http.Request){func(r *http.Request) { r.ProtoMajor = 2; r.Method = "CONNECT" }, func(r *http.Request) { r.TLS = nil }, func(r *http.Request) { r.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate") }, func(r *http.Request) { r.Header.Set("Sec-WebSocket-Protocol", "chat") }, func(r *http.Request) { r.Header.Add("Sec-WebSocket-Key", "duplicate") }, func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, func(r *http.Request) { r.URL.RawQuery = "q=1" }, func(r *http.Request) { r.Header.Set("Upgrade", "h2c") }, func(r *http.Request) { r.Header.Set("Connection", "upgrade, Cookie") }} {
		r, p := e141Request()
		change(r)
		if _, ok := wsHandshake(r, p); ok {
			t.Fatal("unsupported handshake accepted")
		}
	}
	called := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	w := httptest.NewRecorder()
	wsIngress(nil, next).ServeHTTP(w, r)
	if called || w.Code != 400 {
		t.Fatal("unconfigured upgrade escaped")
	}
	w = httptest.NewRecorder()
	wsIngress(nil, next).ServeHTTP(w, httptest.NewRequest("GET", "https://app.example.test/normal", nil))
	if !called {
		t.Fatal("ordinary HTTP lost")
	}
}
func TestE141ConfigAndProjection(t *testing.T) {
	_, p := e141Request()
	c := Config{Sites: []SiteConfig{{Name: "app", Hostnames: []string{"app.example.test"}, TLSCert: "fixture.crt", PreserveHost: true, WebSocketProtocol: p}}}
	if err := validateWebSocketProtocols(c); err != nil {
		t.Fatal(err)
	}
	if policyProjection(c).Sites[0].WebSocketProtocol != p {
		t.Fatal("projection lost")
	}
	c.HA.Enabled = true
	if validateWebSocketProtocols(c) == nil {
		t.Fatal("HA accepted")
	}
}
func TestE141BidirectionalFragmentationAndControl(t *testing.T) {
	for _, masked := range []bool{true, false} {
		p := wsParser{masked: masked}
		var out bytes.Buffer
		a := e141Frame(1, false, masked, []byte{0xe4, 0xb8})
		b := e141Frame(0, true, masked, []byte{0xad})
		ping := e141Frame(9, true, masked, []byte("p"))
		pong := e141Frame(10, true, masked, []byte("p"))
		if err := e141Feed(&p, a, &out); err != nil || out.Len() != 0 {
			t.Fatal("partial message emitted", err)
		}
		if err := e141Feed(&p, ping, &out); err != nil || !bytes.Equal(out.Bytes(), ping) {
			t.Fatal("ping", err)
		}
		if err := e141Feed(&p, b, &out); err != nil || !bytes.Equal(out.Bytes(), bytes.Join([][]byte{ping, a, b}, nil)) {
			t.Fatal("reassembly", err)
		}
		if err := e141Feed(&p, pong, &out); err != nil {
			t.Fatal(err)
		}
		binaryFrame := e141Frame(2, true, masked, []byte{0xff, 0, 1})
		if err := e141Feed(&p, binaryFrame, &out); err != nil {
			t.Fatal(err)
		}
	}
}
func TestE141MalformedFramesAndClose(t *testing.T) {
	rsv := e141Frame(1, true, true, []byte("x"))
	rsv[0] |= 0x40
	for _, b := range [][]byte{e141Frame(1, true, false, []byte("x")), e141Frame(3, true, true, nil), rsv, e141Frame(0, true, true, nil), e141Frame(9, false, true, nil), e141Frame(9, true, true, make([]byte, 126)), e141Frame(1, true, true, []byte{0xff}), e141Frame(8, true, true, []byte{1}), e141Frame(8, true, true, []byte{3, 238}), e141Frame(8, true, true, []byte{3, 232, 0xff}), {0x82, 0xfe, 0, 1}, {0x82, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0}} {
		p := wsParser{masked: true}
		var out bytes.Buffer
		if err := e141Feed(&p, b, &out); err == nil || out.Len() != 0 {
			t.Fatal("invalid frame forwarded")
		}
	}
	p := wsParser{}
	var out bytes.Buffer
	closeFrame := e141Frame(8, true, false, []byte{3, 232})
	if err := e141Feed(&p, closeFrame, &out); err != nil {
		t.Fatal(err)
	}
	if e141Feed(&p, e141Frame(1, true, false, []byte("after")), &out) == nil {
		t.Fatal("frame after close")
	}
}
func TestE141ResourceBudgets(t *testing.T) {
	p := wsParser{}
	var out bytes.Buffer
	if e141Feed(&p, e141Frame(2, true, false, make([]byte, wsFrameLimit+1)), &out) == nil {
		t.Fatal("oversize frame")
	}
	p = wsParser{}
	for i := 0; i < 4; i++ {
		op := byte(0)
		if i == 0 {
			op = 2
		}
		if err := e141Feed(&p, e141Frame(op, false, false, make([]byte, wsFrameLimit)), &out); err != nil {
			t.Fatal(err)
		}
	}
	if e141Feed(&p, e141Frame(0, true, false, []byte{1}), &out) == nil || out.Len() != 0 {
		t.Fatal("oversize message")
	}
	p = wsParser{}
	for i := 0; i < wsFragmentLimit; i++ {
		op := byte(0)
		if i == 0 {
			op = 2
		}
		if err := e141Feed(&p, e141Frame(op, false, false, nil), &out); err != nil {
			t.Fatal(err)
		}
	}
	if e141Feed(&p, e141Frame(0, true, false, nil), &out) == nil {
		t.Fatal("fragment limit")
	}
	p = wsParser{}
	for i := 0; i < wsFrameCountLimit; i++ {
		if err := e141Feed(&p, e141Frame(9, true, false, nil), &out); err != nil {
			t.Fatal(err)
		}
	}
	if e141Feed(&p, e141Frame(9, true, false, nil), &out) == nil {
		t.Fatal("frame count limit")
	}
	p = wsParser{wireBytes: wsWireLimit}
	if e141Feed(&p, []byte{0x81}, &out) == nil {
		t.Fatal("wire limit")
	}
}
func TestE141ResponseGateAndDuplex(t *testing.T) {
	r, p := e141Request()
	intent, _ := wsHandshake(r, p)
	s := &wsSession{intent: intent}
	r = r.WithContext(context.WithValue(r.Context(), wsSessionKey{}, s))
	backend, peer := net.Pipe()
	defer peer.Close()
	defer s.stop()
	digest := sha1.Sum([]byte(intent.key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	resp := &http.Response{StatusCode: 101, ProtoMajor: 1, ProtoMinor: 1, Request: r, Body: backend, Header: http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Accept": {base64.StdEncoding.EncodeToString(digest[:])}}}
	resp.Header.Set("Sec-WebSocket-Extensions", "permessage-deflate")
	if wsResponse(resp) == nil {
		t.Fatal("extension accepted")
	}
	resp.Header.Del("Sec-WebSocket-Extensions")
	if err := wsResponse(resp); err != nil {
		t.Fatal(err)
	}
	d := resp.Body.(io.ReadWriteCloser)
	deadline := time.Now().Add(time.Second)
	_ = peer.SetDeadline(deadline)
	_ = backend.SetDeadline(deadline)
	serverFrame := e141Frame(1, true, false, []byte("ok"))
	go func() { _, _ = peer.Write(serverFrame) }()
	got := make([]byte, len(serverFrame))
	if _, err := io.ReadFull(d, got); err != nil || !bytes.Equal(got, serverFrame) {
		t.Fatal("server frame", err)
	}
	clientFrame := e141Frame(2, true, true, []byte("ok"))
	received := make(chan []byte, 1)
	go func() { b := make([]byte, len(clientFrame)); _, _ = io.ReadFull(peer, b); received <- b }()
	if _, err := d.Write(clientFrame); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(<-received, clientFrame) {
		t.Fatal("client frame")
	}
	if _, err := d.Write(e141Frame(1, true, false, []byte("bad"))); err == nil {
		t.Fatal("invalid client mask")
	}
}
func TestE141UnsolicitedUpgradeAndRuntimeCancellation(t *testing.T) {
	if wsResponse(&http.Response{StatusCode: 101}) == nil {
		t.Fatal("unsolicited upgrade")
	}
	r, p := e141Request()
	if wsOutboundAllowed(r) {
		t.Fatal("unbound upgrade")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	proxy := &httputil.ReverseProxy{}
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	w := httptest.NewRecorder()
	wsIngress(p, wsBindProxy(ctx, p, proxy, next)).ServeHTTP(w, r)
	if called || w.Code != 400 {
		t.Fatal("cancelled runtime admitted")
	}
	s := &wsSession{}
	a, b := net.Pipe()
	defer b.Close()
	if !s.attachBackend(a) {
		t.Fatal("attach")
	}
	s.stop()
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); err == nil {
		t.Fatal("backend still open")
	}
}

// Real loopback upgrade fixture, authored only (NOT_RUN). It exercises the
// existing load-balancer accounting wrapper and net/http ReverseProxy, not
// the full Coraza/listener middleware stack or a production backend.
func TestE141LoopbackReverseProxyUpgrade(t *testing.T) {
	clientFrame := e141Frame(2, true, true, []byte("client"))
	serverFrame := e141Frame(1, true, false, []byte("server"))
	received := make(chan []byte, 1)
	back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		digest := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		if _, err = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(digest[:])); err != nil {
			return
		}
		if _, err = rw.Write(serverFrame); err != nil {
			return
		}
		if err = rw.Flush(); err != nil {
			return
		}
		b := make([]byte, len(clientFrame))
		if _, err = io.ReadFull(rw, b); err != nil {
			return
		}
		received <- b
		_, _ = rw.Write(e141Frame(1, true, true, []byte("invalid server mask")))
		_ = rw.Flush()
	}))
	defer back.Close()
	target, err := url.Parse(back.URL)
	if err != nil {
		t.Fatal(err)
	}
	pool := &poolRuntime{name: "fixture", members: []*memberRuntime{{node: "fixture", target: target, weight: 1}}}
	_, p := e141Request()
	site := SiteConfig{Name: "fixture", PreserveHost: true, WebSocketProtocol: p}
	proxy := buildProxy(pool, site, Config{BackendTimeoutSec: 3}, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	front := httptest.NewTLSServer(wsIngress(p, wsBindProxy(ctx, p, proxy, proxy)))
	defer front.Close()
	c, err := tls.Dial("tcp", strings.TrimPrefix(front.URL, "https://"), front.Client().Transport.(*http.Transport).TLSClientConfig.Clone())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	// Include a valid frame immediately after the upgrade request to exercise
	// buffered input at hijack; this is a transport fixture, not a browser.
	req := "GET /socket HTTP/1.1\r\nHost: app.example.test\r\nOrigin: https://app.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	if _, err = c.Write(append([]byte(req), clientFrame...)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(c)
	resp, err := http.ReadResponse(reader, &http.Request{Method: "GET"})
	if err != nil || resp.StatusCode != 101 {
		t.Fatal("upgrade", err)
	}
	got := make([]byte, len(serverFrame))
	if _, err = io.ReadFull(reader, got); err != nil || !bytes.Equal(got, serverFrame) {
		t.Fatal("server bytes", err)
	}
	select {
	case b := <-received:
		if !bytes.Equal(b, clientFrame) {
			t.Fatal("client bytes")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no client bytes")
	}
	if _, err = reader.ReadByte(); err == nil {
		t.Fatal("invalid server frame escaped")
	}
}

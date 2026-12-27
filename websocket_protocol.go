package main

// E14.1 validates protocol; E14.2 optional message contracts run before emission. HTTP Coraza is not a payload inspector.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1" // RFC 6455 handshake, not a security signature.
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"waf-proxy/internal/tlsfront"
)

const (
	wsFrameLimit            = 64 << 10
	wsMessageLimit          = 256 << 10
	wsFragmentLimit         = 64
	wsFrameCountLimit       = 1024
	wsWireLimit             = 4 << 20
	wsConnectionLifetime    = 60 * time.Second
	wsMaxConnectionLifetime = 600 * time.Second
	wsAssemblyLimit         = 60 * time.Second
)

var wsProtocolError = errors.New("websocket protocol refused")

// Shared across site runtimes and reloads, rather than multiplying admission capacity.
var wsSlots = make(chan struct{}, 8)

type websocketProtocolConfig struct {
	TargetOrigin              string              `json:"target_origin"`
	Paths                     []string            `json:"paths"`
	Inspection                *wsInspectionConfig `json:"inspection,omitempty"`
	MaxSessionSeconds         int                 `json:"max_session_seconds,omitempty"`
	DeclineBrowserCompression bool                `json:"decline_browser_compression,omitempty"`
}

// Legacy policy retains the original limit. A longer session or browser offer
// is an explicit reviewed choice and requires both directional contracts.
func (p *websocketProtocolConfig) validTransportOptions() bool {
	if p == nil {
		return false
	}
	if p.MaxSessionSeconds != 0 && (p.MaxSessionSeconds < int(wsConnectionLifetime/time.Second) || p.MaxSessionSeconds > int(wsMaxConnectionLifetime/time.Second)) {
		return false
	}
	return !(p.MaxSessionSeconds > int(wsConnectionLifetime/time.Second) || p.DeclineBrowserCompression) || p.Inspection != nil
}
func (p *websocketProtocolConfig) sessionLifetime() time.Duration {
	if p.MaxSessionSeconds == 0 {
		return wsConnectionLifetime
	}
	return time.Duration(p.MaxSessionSeconds) * time.Second
}

// Only the bounded common browser offer is eligible for explicit refusal by
// omission. No extension is ever forwarded or negotiated.
func wsBrowserOfferAllowed(h http.Header, p *websocketProtocolConfig) bool {
	v := h.Values("Sec-WebSocket-Extensions")
	if len(v) == 0 {
		return true
	}
	if !p.DeclineBrowserCompression || len(v) != 1 {
		return false
	}
	return v[0] == "permessage-deflate" || v[0] == "permessage-deflate; client_max_window_bits"
}

func validateWebSocketProtocols(c Config) error {
	count := 0
	for _, s := range c.Sites {
		p := s.WebSocketProtocol
		if p == nil {
			continue
		}
		count++
		u, ok := csrfOrigin(p.TargetOrigin)
		if !ok || count > 8 || c.HA.Enabled || tlsfront.FrontendEnabled(c.TLSAcceleration) || len(s.Hostnames) != 1 || s.Hostnames[0] != u.Hostname() || s.TLSCert == "" || !s.PreserveHost || (s.AIMode != "" && s.AIMode != "off") || len(p.Paths) == 0 || len(p.Paths) > 16 || (s.CSRFContract != nil && s.CSRFContract.Mode == "ENFORCE") || (s.CookieContract != nil && s.CookieContract.Mode == "ENFORCE") {
			return wsProtocolError
		}
		for _, other := range c.Sites {
			if other.Name != s.Name {
				for _, h := range other.Hostnames {
					if normalizeHost(h) == u.Hostname() {
						return wsProtocolError
					}
				}
			}
		}
		seen := map[string]bool{}
		for _, path := range p.Paths {
			if !csrfLiteralPath(path) || seen[path] {
				return wsProtocolError
			}
			seen[path] = true
		}
		if !p.validTransportOptions() || !wsValidateInspection(p) {
			return wsInspectionError
		}
	}
	return nil
}

func wsAttempt(r *http.Request) bool {
	if strings.EqualFold(r.Method, "CONNECT") {
		return true
	}
	for k, values := range r.Header {
		if strings.EqualFold(k, "Upgrade") || strings.HasPrefix(strings.ToLower(k), "sec-websocket-") || strings.EqualFold(k, ":protocol") {
			return true
		}
		if strings.EqualFold(k, "Connection") {
			for _, v := range values {
				for _, t := range strings.Split(v, ",") {
					if strings.EqualFold(strings.TrimSpace(t), "upgrade") {
						return true
					}
				}
			}
		}
	}
	return false
}
func wsOne(h http.Header, key, value string, fold bool) bool {
	v := h.Values(key)
	if len(v) != 1 {
		return false
	}
	if fold {
		return strings.EqualFold(v[0], value)
	}
	return v[0] == value
}
func wsAbsent(h http.Header, key string) bool { return len(h.Values(key)) == 0 }

type wsIntent struct{ key, host, path, origin string }
type wsIntentKey struct{}

func wsHandshake(r *http.Request, p *websocketProtocolConfig) (wsIntent, bool) {
	var i wsIntent
	if p == nil || !p.validTransportOptions() || r.URL == nil || r.TLS == nil || r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.IsAbs() || r.RequestURI != r.URL.Path {
		return i, false
	}
	u, ok := csrfOrigin(p.TargetOrigin)
	if !ok || r.Host != u.Host || !wsOne(r.Header, "Origin", p.TargetOrigin, false) {
		return i, false
	}
	pathOK := false
	for _, path := range p.Paths {
		if r.URL.Path == path {
			pathOK = true
		}
	}
	if !pathOK {
		return i, false
	}
	if !wsOne(r.Header, "Connection", "upgrade", true) || !wsOne(r.Header, "Upgrade", "websocket", true) || !wsOne(r.Header, "Sec-WebSocket-Version", "13", false) {
		return i, false
	}
	if !wsBrowserOfferAllowed(r.Header, p) {
		return i, false
	}
	for _, h := range []string{"Sec-WebSocket-Protocol", "Sec-WebSocket-Accept", "Expect", "Transfer-Encoding", "Trailer"} {
		if !wsAbsent(r.Header, h) {
			return i, false
		}
	}
	keys := r.Header.Values("Sec-WebSocket-Key")
	if len(keys) != 1 || len(keys[0]) != 24 {
		return i, false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(keys[0])
	if err != nil || len(b) != 16 || base64.StdEncoding.EncodeToString(b) != keys[0] {
		return i, false
	}
	return wsIntent{keys[0], r.Host, r.URL.Path, p.TargetOrigin}, true
}
func wsReject(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, "upgrade transport unavailable", http.StatusBadRequest)
}
func wsIngress(p *websocketProtocolConfig, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wsAttempt(r) {
			i, ok := wsHandshake(r, p)
			if !ok {
				wsReject(w)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), wsIntentKey{}, i))
			if !wsAbsent(r.Header, "Sec-WebSocket-Extensions") {
				r.Header = r.Header.Clone()
				r.Header.Del("Sec-WebSocket-Extensions")
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Incremental wire parser. No allocation from an unchecked length. The caller
// supplies chunks <=32KiB. Data frames are held until the entire message is
// protocol-valid; controls may pass independently while a message is fragmented.
type wsParser struct {
	inspect                                    *wsMessageInspector
	assembly                                   *wsAssemblyGuard
	session                                    *wsSession
	masked                                     bool
	pending, messageWire, messagePayload       []byte
	opcode                                     byte
	fragments, messageBytes, frames, wireBytes int
	closed                                     bool
}

func (p *wsParser) feed(chunk []byte, emit func([]byte) error) error {
	if len(chunk) > 32<<10 || len(chunk) > wsWireLimit-p.wireBytes {
		return wsProtocolError
	}
	if p.assembly != nil {
		if !p.assembly.begin() {
			p.assembly.session.stopReason(wsEndAssembly)
			return wsProtocolError
		}
		defer func() {
			if len(p.pending) == 0 && p.opcode == 0 {
				p.assembly.clear()
			}
		}()
	}
	p.wireBytes += len(chunk)
	p.pending = append(p.pending, chunk...)
	for len(p.pending) >= 2 {
		b := p.pending
		fin := b[0]&0x80 != 0
		op := b[0] & 15
		mask := b[1]&0x80 != 0
		if p.closed || b[0]&0x70 != 0 || mask != p.masked || (op != 0 && op != 1 && op != 2 && op != 8 && op != 9 && op != 10) {
			return wsProtocolError
		}
		// Once a governed close starts, conservatively refuse newly parsed
		// data/control traffic other than the reciprocal close. Already
		// admitted writes may be in flight; never attempt to retract them.
		if op != 8 && p.session != nil && p.session.relay != nil && p.session.relay.isClosing() {
			return wsProtocolError
		}
		control := op >= 8
		n := uint64(b[1] & 127)
		off := 2
		if control && (!fin || n > 125) {
			return wsProtocolError
		}
		switch n {
		case 126:
			if len(b) < 4 {
				return nil
			}
			n = uint64(binary.BigEndian.Uint16(b[2:4]))
			off = 4
			if n < 126 {
				return wsProtocolError
			}
		case 127:
			if len(b) < 10 {
				return nil
			}
			n = binary.BigEndian.Uint64(b[2:10])
			off = 10
			if n < 65536 || n>>63 != 0 {
				return wsProtocolError
			}
		}
		if n > wsFrameLimit {
			return wsProtocolError
		}
		if mask {
			off += 4
		}
		end := off + int(n)
		if len(b) < end {
			return nil
		}
		p.frames++
		if p.frames > wsFrameCountLimit {
			return wsProtocolError
		}
		raw := b[:end]
		payload := append([]byte(nil), b[off:end]...)
		if mask {
			for j := range payload {
				payload[j] ^= b[off-4+j%4]
			}
		}
		if control {
			if op == 8 {
				if !wsValidClose(payload) || (!p.masked && len(payload) >= 2 && binary.BigEndian.Uint16(payload) == 1010) {
					return wsProtocolError
				}
				p.closed = true
				if p.session != nil && p.session.relay != nil {
					p.session.relay.observeClose(p.session)
				}
				if p.session != nil && p.session.id != "" {
					p.session.closeFrames.Add(1)
					// Preserve validated code and masking, discard peer free-form reason.
					if len(payload) > 2 {
						safe := append([]byte(nil), raw[:off+2]...)
						safe[1] = (safe[1] & 0x80) | 2
						raw = safe
					}
				}
				p.messageWire = nil
				p.messagePayload = nil
				p.opcode = 0
				p.fragments, p.messageBytes = 0, 0
			}
			if p.assembly != nil && !p.assembly.valid() {
				p.assembly.session.stopReason(wsEndAssembly)
				return wsProtocolError
			}
			if err := emit(raw); err != nil {
				return err
			}
		} else {
			if op == 0 {
				if p.opcode == 0 {
					return wsProtocolError
				}
			} else {
				if p.opcode != 0 {
					return wsProtocolError
				}
				p.opcode = op
			}
			p.fragments++
			if p.fragments > wsFragmentLimit || int(n) > wsMessageLimit-p.messageBytes || (p.inspect != nil && int(n) > p.inspect.contract.MaxBytes-p.messageBytes) {
				return wsProtocolError
			}
			p.messageBytes += int(n)
			p.messageWire = append(p.messageWire, raw...)
			p.messagePayload = append(p.messagePayload, payload...)
			if fin {
				if p.opcode == 1 && !utf8.Valid(p.messagePayload) {
					return wsProtocolError
				}
				if p.inspect != nil {
					if err := p.inspect.admit(p.opcode, p.messagePayload, time.Now()); err != nil {
						return err
					}
				}
				if p.assembly != nil && !p.assembly.valid() {
					p.assembly.session.stopReason(wsEndAssembly)
					return wsProtocolError
				}
				if err := emit(p.messageWire); err != nil {
					return err
				}
				p.messageWire = nil
				p.messagePayload = nil
				p.opcode = 0
				p.fragments = 0
				p.messageBytes = 0
			}
		}
		p.pending = p.pending[end:]
		if p.closed && len(p.pending) != 0 {
			return wsProtocolError
		}
	}
	if len(p.pending) == 0 {
		p.pending = nil
	}
	return nil
}
func wsValidClose(p []byte) bool {
	if len(p) == 0 {
		return true
	}
	if len(p) < 2 || !utf8.Valid(p[2:]) {
		return false
	}
	n := binary.BigEndian.Uint16(p)
	switch n {
	case 1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014:
		return true
	}
	return n >= 3000 && n <= 4999
}

// One session owns both sockets. Absolute lifetime bounds idle tunnels and
// blocked I/O. Extended sessions retain a shorter handshake/assembly bound.
// Runtime cancellation also closes both sides; no silent downgrade.
type wsSession struct {
	intent                   wsIntent
	id, endpoint, startEvent string
	mode                     wsPolicyMode
	audit                    *auditLog
	reason                   wsEndReason
	cancel                   context.CancelFunc
	inStats, outStats        wsDirectionStats
	closeFrames              atomic.Uint64
	inspection               *wsEndpointInspection
	aggIn, aggOut            *wsAggregateRateLimiter
	started, deadline        time.Time
	handshakeDeadline        time.Time
	assemblyIn, assemblyOut  *wsAssemblyGuard
	relay                    *wsRelay
	mu                       sync.Mutex
	stopped                  bool
	backend                  io.ReadWriteCloser
	frontend                 net.Conn
}
type wsSessionKey struct{}

func (s *wsSession) stop()                         { s.stopReason(wsEndReturned) }
func (s *wsSession) stopReason(reason wsEndReason) { s.stopIf(reason, false) }

// Operator termination is restricted to an established, audit-admitted session.
// The same mutex arbitrates it against transport, deadline and runtime drain.
func (s *wsSession) stopIf(reason wsEndReason, establishedOnly bool) bool {
	s.mu.Lock()
	if s.stopped || (establishedOnly && (s.frontend == nil || s.backend == nil || !validDeliveryEventID(s.startEvent))) {
		s.mu.Unlock()
		return false
	}
	s.stopped = true
	s.reason = reason
	b, c := s.backend, s.frontend
	s.mu.Unlock()
	if s.relay != nil {
		s.relay.shutdown()
	}
	if s.assemblyIn != nil {
		s.assemblyIn.close()
	}
	if s.assemblyOut != nil {
		s.assemblyOut.close()
	}
	if s.cancel != nil {
		s.cancel()
	}
	if c != nil {
		_ = c.Close()
	}
	if b != nil {
		_ = b.Close()
	}
	return true
}
func (s *wsSession) attachBackend(b io.ReadWriteCloser) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.backend != nil || (!s.handshakeDeadline.IsZero() && !time.Now().Before(s.handshakeDeadline)) {
		return false
	}
	s.backend = b
	return true
}
func (s *wsSession) attachFrontend(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.frontend != nil || s.backend == nil || (!s.handshakeDeadline.IsZero() && !time.Now().Before(s.handshakeDeadline)) {
		return false
	}
	s.frontend = c
	return true
}

type wsBufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *wsBufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

type wsHijackWriter struct {
	http.ResponseWriter
	session  *wsSession
	deadline time.Time
}

func (w *wsHijackWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *wsHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	if !w.session.attachFrontend(c) {
		_ = c.Close()
		return nil, nil, wsProtocolError
	}
	deadline := w.deadline
	if h := w.session.handshakeDeadline; !h.IsZero() && h.Before(deadline) {
		deadline = h
	}
	if err = c.SetDeadline(deadline); err != nil {
		w.session.stop()
		return nil, nil, err
	}
	// Preserve bytes already buffered by net/http at hijack. The same reader
	// is shared with ReverseProxy implementations that explicitly drain it.
	return &wsBufferedConn{c, rw.Reader}, rw, nil
}

type wsDuplex struct {
	session *wsSession
	backend io.ReadWriteCloser
	in, out wsParser
	ready   bytes.Buffer
	readErr error
}

func (d *wsDuplex) Close() error { d.session.stopReason(wsEndIO); return nil }
func wsParserEnd(err error) wsEndReason {
	if errors.Is(err, wsInspectionError) {
		return wsEndPolicy
	}
	if errors.Is(err, wsProtocolError) {
		return wsEndProtocol
	}
	return wsEndIO
}
func (d *wsDuplex) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n := len(b)
		if n > 32<<10 {
			n = 32 << 10
		}
		err := d.in.feed(b[:n], func(raw []byte) error {
			for len(raw) > 0 {
				k, e := d.backend.Write(raw)
				if e != nil {
					return e
				}
				if k <= 0 || k > len(raw) {
					return io.ErrShortWrite
				}
				raw = raw[k:]
			}
			return nil
		})
		if err != nil {
			d.session.stopReason(wsParserEnd(err))
			return total, err
		}
		total += n
		b = b[n:]
	}
	return total, nil
}
func (d *wsDuplex) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	var chunk [32 << 10]byte
	for d.ready.Len() == 0 {
		if d.readErr != nil {
			d.session.stopReason(wsEndIO)
			return 0, d.readErr
		}
		n, err := d.backend.Read(chunk[:])
		if n > 0 {
			if e := d.out.feed(chunk[:n], func(raw []byte) error {
				// At most one completed buffered message plus the current read chunk.
				if len(raw) > wsMessageLimit+wsFragmentLimit*14+(32<<10)-d.ready.Len() {
					return wsInspectionError
				}
				_, e := d.ready.Write(raw)
				return e
			}); e != nil {
				d.ready.Reset()
				d.session.stopReason(wsParserEnd(e))
				return 0, e
			}
		}
		if err != nil {
			d.readErr = err
		} else if n == 0 {
			d.readErr = io.ErrNoProgress
		}
	}
	return d.ready.Read(b)
}

// Recheck the actual request after ReverseProxy hop-header rewriting. A
// transformed or newly invented upgrade cannot reach the backend.
func wsMatchOutbound(r *http.Request, s *wsSession) bool {
	if r == nil || s == nil || r.Context().Err() != nil {
		return false
	}
	return r.URL != nil && r.Method == "GET" && r.Host == s.intent.host && r.URL.Path == s.intent.path && r.URL.RawPath == "" && r.URL.RawQuery == "" && !r.URL.ForceQuery && r.ContentLength == 0 && len(r.TransferEncoding) == 0 && len(r.Trailer) == 0 && wsOne(r.Header, "Sec-WebSocket-Key", s.intent.key, false) && wsOne(r.Header, "Sec-WebSocket-Version", "13", false) && wsOne(r.Header, "Origin", s.intent.origin, false) && wsOne(r.Header, "Connection", "upgrade", true) && wsOne(r.Header, "Upgrade", "websocket", true) && wsAbsent(r.Header, "Sec-WebSocket-Protocol") && wsAbsent(r.Header, "Sec-WebSocket-Extensions")
}
func wsOutboundAllowed(r *http.Request) bool {
	s, _ := r.Context().Value(wsSessionKey{}).(*wsSession)
	if s == nil {
		return !wsAttempt(r)
	}
	return wsMatchOutbound(r, s)
}

func wsResponse(resp *http.Response) error {
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil
	}
	var s *wsSession
	if resp.Request != nil {
		s, _ = resp.Request.Context().Value(wsSessionKey{}).(*wsSession)
	}
	if s == nil {
		return wsProtocolError
	}
	if !wsMatchOutbound(resp.Request, s) {
		return wsProtocolError
	}
	if resp.ProtoMajor != 1 || resp.ProtoMinor != 1 || !wsOne(resp.Header, "Connection", "upgrade", true) || !wsOne(resp.Header, "Upgrade", "websocket", true) || !wsAbsent(resp.Header, "Sec-WebSocket-Extensions") || !wsAbsent(resp.Header, "Sec-WebSocket-Protocol") || !wsAbsent(resp.Header, "Content-Length") || len(resp.TransferEncoding) != 0 || len(resp.Trailer) != 0 {
		return wsProtocolError
	}
	digest := sha1.Sum([]byte(s.intent.key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if !wsOne(resp.Header, "Sec-WebSocket-Accept", base64.StdEncoding.EncodeToString(digest[:]), false) {
		return wsProtocolError
	}
	b, ok := resp.Body.(io.ReadWriteCloser)
	if !ok || !s.attachBackend(b) {
		return wsProtocolError
	}
	d := &wsDuplex{session: s, backend: b, in: wsParser{masked: true, session: s, assembly: s.assemblyIn}, out: wsParser{session: s, assembly: s.assemblyOut}}
	if s.inspection != nil {
		d.in.inspect = newWSMessageInspector(s.inspection.ClientToBackend)
		d.out.inspect = newWSMessageInspector(s.inspection.BackendToClient)
		d.in.inspect.mode = wsMode(s.inspection.Mode)
		d.out.inspect.mode = wsMode(s.inspection.Mode)
		d.in.inspect.stats = &s.inStats
		d.out.inspect.stats = &s.outStats
		d.in.inspect.aggregate = s.aggIn
		d.out.inspect.aggregate = s.aggOut
	}
	resp.Body = d
	return nil
}
func wsBindProxy(runtime context.Context, p *websocketProtocolConfig, proxy *httputil.ReverseProxy, next http.Handler, bindings ...wsGovernanceBinding) http.Handler {
	prior := proxy.ModifyResponse
	proxy.ModifyResponse = func(resp *http.Response) error {
		if prior != nil {
			if err := prior(resp); err != nil {
				return err
			}
		}
		return wsResponse(resp)
	}
	aggByPath := map[string][2]*wsAggregateRateLimiter{}
	if p != nil && p.Inspection != nil {
		for _, c := range p.Inspection.Endpoints {
			aggByPath[c.Path] = [2]*wsAggregateRateLimiter{
				newWSAggregateRateLimiter(c.ClientToBackend),
				newWSAggregateRateLimiter(c.BackendToClient),
			}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		original, marked := r.Context().Value(wsIntentKey{}).(wsIntent)
		if !marked && !wsAttempt(r) {
			next.ServeHTTP(w, r)
			return
		}
		intent, ok := wsHandshake(r, p)
		if !marked || !ok || intent != original || !wsAbsent(r.Header, "Sec-WebSocket-Extensions") {
			wsReject(w)
			return
		}
		select {
		case wsSlots <- struct{}{}:
			defer func() { <-wsSlots }()
		default:
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "upgrade transport unavailable", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), p.sessionLifetime())
		defer cancel()
		inspection, valid := wsInspectionForPath(p, intent.path)
		if !valid {
			wsReject(w)
			return
		}
		deadline, _ := ctx.Deadline()
		var aggIn, aggOut *wsAggregateRateLimiter
		if inspection != nil {
			pair := aggByPath[inspection.Path]
			aggIn, aggOut = pair[0], pair[1]
		}
		s := &wsSession{intent: intent, inspection: inspection, aggIn: aggIn, aggOut: aggOut, cancel: cancel, mode: wsProtocolOnly, started: time.Now(), deadline: deadline, relay: newWSRelay()}
		if p.sessionLifetime() > wsConnectionLifetime {
			s.assemblyIn = &wsAssemblyGuard{session: s}
			s.assemblyOut = &wsAssemblyGuard{session: s}
			s.handshakeDeadline = s.started.Add(wsConnectionLifetime)
		}
		if inspection != nil {
			s.mode = wsMode(inspection.Mode)
		}
		// Production always passes a binding; the omitted binding is retained
		// only for existing isolated protocol fixtures, not a config fallback.
		if len(bindings) != 0 {
			if len(bindings) != 1 || bindings[0].lifecycle == nil {
				wsReject(w)
				return
			}
			b := bindings[0]
			l := b.lifecycle
			id, err := newDeliveryEventID()
			if err != nil || (b.shutdown != nil && b.shutdown.Load()) {
				wsReject(w)
				return
			}
			s.id = id
			s.endpoint = wsEndpointID(b.site, intent.path)
			if !l.register(s) {
				wsReject(w)
				return
			}
			defer l.remove(s)
			defer s.auditFinish(l)
		}
		defer func() {
			s.mu.Lock()
			hijacked := s.frontend != nil
			s.mu.Unlock()
			if !hijacked {
				s.stopReason(wsEndHandshake)
			} else {
				s.stop()
			}
			// End audit and slot release run only after all admitted relay
			// methods exit. No late copy may enter after this fence.
			s.relay.sealAndJoin()
		}()
		if !s.handshakeDeadline.IsZero() {
			handshakeTimer := time.AfterFunc(time.Until(s.handshakeDeadline), func() {
				s.mu.Lock()
				pending := s.frontend == nil && !s.stopped
				s.mu.Unlock()
				if pending {
					s.stopReason(wsEndHandshake)
				}
			})
			defer handshakeTimer.Stop()
		}
		stopRuntime := context.AfterFunc(runtime, func() { s.stopReason(wsEndDrain) })
		defer stopRuntime()
		stopTimer := context.AfterFunc(ctx, func() { s.stopReason(wsContextEnd(ctx)) })
		defer stopTimer()
		if runtime.Err() != nil || ctx.Err() != nil {
			wsReject(w)
			return
		}
		if len(bindings) == 1 && !s.auditStart(bindings[0]) {
			s.stopReason(wsEndAudit)
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "upgrade transport unavailable", http.StatusServiceUnavailable)
			return
		}
		if runtime.Err() != nil || ctx.Err() != nil {
			wsReject(w)
			return
		}
		next.ServeHTTP(&wsHijackWriter{ResponseWriter: w, session: s, deadline: deadline}, r.WithContext(context.WithValue(ctx, wsSessionKey{}, s)))
	})
}

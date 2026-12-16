package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestE143ModesAndProjection(t *testing.T) {
	_, p := e141Request()
	p.Inspection = &wsInspectionConfig{Compression: "REFUSE", Endpoints: []wsEndpointInspection{{Path: "/socket", ClientToBackend: e142JSON(), BackendToClient: e142Text()}}}
	cfg := Config{Sites: []SiteConfig{{Name: "app", Hostnames: []string{"app.example.test"}, TLSCert: "fixture.crt", PreserveHost: true, WebSocketProtocol: p}}}
	for _, mode := range []wsPolicyMode{"", wsLearn, wsDetect, wsEnforce} {
		p.Inspection.Endpoints[0].Mode = mode
		if err := validateWebSocketProtocols(cfg); err != nil {
			t.Fatal(err)
		}
		if got := policyProjection(cfg).Sites[0].WebSocketProtocol.Inspection.Endpoints[0].Mode; got != mode {
			t.Fatal("projection lost")
		}
	}
	p.Inspection.Endpoints[0].Mode = "RAW"
	if validateWebSocketProtocols(cfg) == nil {
		t.Fatal("invalid mode")
	}
	p.Inspection.Endpoints[0].Mode = wsDetect
	cfg.HA.Enabled = true
	if validateWebSocketProtocols(cfg) == nil {
		t.Fatal("HA not fenced")
	}
}
func TestE143AdvisoryBudgetAndEnforce(t *testing.T) {
	for _, mode := range []wsPolicyMode{wsLearn, wsDetect, wsEnforce, ""} {
		for _, masked := range []bool{true, false} {
			c := e142Text()
			c.MessagesPerSecond = 1
			stats := &wsDirectionStats{}
			ins := newWSMessageInspector(c)
			ins.mode = mode
			ins.stats = stats
			p := wsParser{masked: masked, inspect: ins}
			var out bytes.Buffer
			a := e141Frame(1, false, masked, []byte("b"))
			b := e141Frame(0, true, masked, []byte("ad"))
			if e141Feed(&p, a, &out) != nil || out.Len() != 0 {
				t.Fatal("fragment escaped")
			}
			err := e141Feed(&p, b, &out)
			if mode == wsLearn || mode == wsDetect {
				if err != nil || !bytes.Equal(out.Bytes(), append(a, b...)) {
					t.Fatal("advisory must retain original data")
				}
				before := out.Len()
				if e141Feed(&p, e141Frame(1, true, masked, []byte("ok")), &out) == nil || out.Len() != before {
					t.Fatal("advisory mismatch did not consume rate")
				}
			} else if err == nil || out.Len() != 0 {
				t.Fatal("enforcement leaked rejected frames")
			}
			if stats.mismatch.Load() != 1 || stats.blocked.Load() != 1 {
				t.Fatal("summary mismatch")
			}
		}
	}
}
func TestE143HardLimitsAndProtocolRemainClosed(t *testing.T) {
	for _, mode := range []wsPolicyMode{wsLearn, wsDetect, wsEnforce} {
		for _, c := range []wsDirectionContract{{Kind: "DENY"}, {Kind: "TEXT", MaxBytes: 32, MessagesPerSecond: 1, BytesPerSecond: 32}} {
			i := newWSMessageInspector(c)
			i.mode = mode
			p := wsParser{inspect: i}
			var out bytes.Buffer
			if e141Feed(&p, e141Frame(1, true, false, nil), &out) == nil || out.Len() != 0 {
				t.Fatal("empty DENY or invalid contract accepted")
			}
		}
		for _, c := range []wsDirectionContract{{Kind: "DENY"}, e142Text()} {
			i := newWSMessageInspector(c)
			i.mode = mode
			p := wsParser{inspect: i}
			var out bytes.Buffer
			frame := e141Frame(1, true, false, make([]byte, 33))
			if e141Feed(&p, frame, &out) == nil || out.Len() != 0 {
				t.Fatal("hard limit bypass")
			}
		}
		i := newWSMessageInspector(e142Text())
		i.mode = mode
		p := wsParser{inspect: i}
		var out bytes.Buffer
		if e141Feed(&p, e141Frame(1, true, false, []byte{0xff}), &out) == nil || out.Len() != 0 {
			t.Fatal("invalid UTF8 bypass")
		}
	}
}
func TestE143CloseReasonRedaction(t *testing.T) {
	for _, masked := range []bool{true, false} {
		s := &wsSession{id: "fixture"}
		p := wsParser{masked: masked, session: s}
		var out bytes.Buffer
		data := append([]byte{3, 232}, []byte("secret-close-text")...)
		if e141Feed(&p, e141Frame(8, true, masked, data), &out) != nil || s.closeFrames.Load() != 1 {
			t.Fatal("close")
		}
		if !bytes.Equal(out.Bytes(), e141Frame(8, true, masked, []byte{3, 232})) {
			t.Fatal("close reason not removed or code changed")
		}
	}
}
func TestE143DrainFencesAndCloses(t *testing.T) {
	epoch, _ := newDeliveryEventID()
	l := newWSLifecycle(epoch, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &wsSession{cancel: cancel}
	front, fp := net.Pipe()
	back, bp := net.Pipe()
	defer fp.Close()
	defer bp.Close()
	if !l.register(s) || !s.attachBackend(back) || !s.attachFrontend(front) {
		t.Fatal("register")
	}
	l.drain(wsEndDrain)
	if l.register(&wsSession{}) || ctx.Err() == nil || s.reason != wsEndDrain {
		t.Fatal("retired runtime admitted")
	}
	for _, p := range []net.Conn{fp, bp} {
		p.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := p.Read(make([]byte, 1)); err != io.EOF {
			t.Fatal("socket not closed", err)
		}
	}
	l.remove(s)
	if l.report()["active_admissions"] != 0 {
		t.Fatal("registry not empty")
	}
}
func TestE143AuditAdmissionCorrelationAndPrivacy(t *testing.T) {
	epoch, _ := newDeliveryEventID()
	var ap atomic.Pointer[auditLog]
	l := newWSLifecycle(epoch, &ap)
	calls := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		s, _ := r.Context().Value(wsSessionKey{}).(*wsSession)
		if s == nil || s.startEvent == "" {
			t.Fatal("unbound admission")
		}
		s.inStats.note(1, false, false)
		w.WriteHeader(204)
	})
	r, p := e141Request()
	r.Header.Set("Cookie", "secret-cookie-marker")
	proxy := &httputil.ReverseProxy{}
	h := wsIngress(p, wsBindProxy(context.Background(), p, proxy, next, wsGovernanceBinding{lifecycle: l, site: "app"}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if calls != 0 || w.Code != 503 {
		t.Fatal("audit not ready accepted")
	}
	a := newAuditLog()
	if err := a.configurePersistence(filepath.Join(t.TempDir(), "audit.jsonl"), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	ap.Store(a)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if calls != 1 || w.Code != 204 {
		t.Fatal("audit admission", w.Code)
	}
	var start, end auditEntry
	for _, e := range a.list(10) {
		switch e.Action {
		case "websocket.admission":
			start = e
		case "websocket.session_end":
			end = e
		}
	}
	if !start.Durable || !end.Durable || !strings.Contains(end.Detail, "admission_event="+start.EventID) || !strings.Contains(end.Detail, "UPGRADE_NOT_COMPLETED") {
		t.Fatal("uncorrelated evidence")
	}
	for _, e := range []auditEntry{start, end} {
		if strings.Contains(e.Detail, "secret-cookie-marker") || strings.Contains(e.Detail, "/socket") {
			t.Fatal("traffic leaked")
		}
	}
}

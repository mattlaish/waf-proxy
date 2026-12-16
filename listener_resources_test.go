package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func waitResource(t *testing.T, s *resourceSlots, want int64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.active.Load() == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("active=%d want=%d", s.active.Load(), want)
}
func dialResource(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, e := net.DialTimeout("tcp", addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	return c
}
func assertSocketClosed(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 128)
	for {
		_, e := c.Read(b)
		if e != nil {
			if ne, ok := e.(net.Error); ok && ne.Timeout() {
				t.Fatal("socket not closed before deadline")
			}
			return
		}
	}
}
func newResourceTestServer(t *testing.T, r *listenerResources, h http.Handler, tlsEnabled bool) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(r.wrapHandler(h))
	s.Listener = r.wrapListener(s.Listener)
	s.Config.ReadHeaderTimeout = 250 * time.Millisecond
	s.Config.ReadTimeout = 350 * time.Millisecond
	s.Config.IdleTimeout = 250 * time.Millisecond
	s.Config.WriteTimeout = time.Second
	s.Config.MaxHeaderBytes = 64 << 10
	if tlsEnabled {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s
}
func TestResourceSlotConcurrentCeilings(t *testing.T) {
	g := newDataPlaneResources(3, 3)
	a := newListenerResources(g, 2, 2)
	b := newListenerResources(g, 2, 2)
	for _, plane := range []string{"connection", "handler"} {
		t.Run(plane, func(t *testing.T) {
			ga, aa, bb := &g.connections, &a.connections, &b.connections
			if plane == "handler" {
				ga, aa, bb = &g.handlers, &a.handlers, &b.handlers
			}
			var wg sync.WaitGroup
			admitted := make(chan *resourceSlots, 64)
			for i := 0; i < 64; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					l := aa
					if i%2 == 1 {
						l = bb
					}
					if acquireResource(l, ga) {
						admitted <- l
					}
				}(i)
			}
			wg.Wait()
			close(admitted)
			if ga.active.Load() != 3 || aa.active.Load() > 2 || bb.active.Load() > 2 {
				t.Fatalf("ceilings: %v %v %v", ga.status(), aa.status(), bb.status())
			}
			for l := range admitted {
				releaseResource(l, ga)
			}
			if ga.active.Load() != 0 || aa.active.Load() != 0 || bb.active.Load() != 0 {
				t.Fatal("slot leak")
			}
		})
	}
}
func TestResourceHTTPConnectionIsolationAndRecovery(t *testing.T) {
	g := newDataPlaneResources(3, 3)
	a := newListenerResources(g, 1, 2)
	b := newListenerResources(g, 1, 2)
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") })
	sa := newResourceTestServer(t, a, h, false)
	sb := newResourceTestServer(t, b, h, false)
	hold := dialResource(t, sa.Listener.Addr().String())
	waitResource(t, &a.connections, 1)
	extra := dialResource(t, sa.Listener.Addr().String())
	assertSocketClosed(t, extra)
	if a.connections.refused.Load() != 1 {
		t.Fatal("missing refusal")
	}
	resp, e := sb.Client().Get(sb.URL)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	hold.Close()
	waitResource(t, &a.connections, 0)
	resp, e = sa.Client().Get(sa.URL)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
}
func TestResourceSlowHeadersAndIdleRecover(t *testing.T) {
	g := newDataPlaneResources(2, 2)
	r := newListenerResources(g, 1, 1)
	s := newResourceTestServer(t, r, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }), false)
	c := dialResource(t, s.Listener.Addr().String())
	waitResource(t, &r.connections, 1)
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: localhost\r\nX-Slow: ")
	assertSocketClosed(t, c)
	waitResource(t, &r.connections, 0)
	resp, e := s.Client().Get(s.URL)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	waitResource(t, &r.connections, 0)
}
func TestResourceSlowBodyReleasesHandler(t *testing.T) {
	g := newDataPlaneResources(2, 2)
	r := newListenerResources(g, 2, 1)
	started := make(chan struct{}, 1)
	s := newResourceTestServer(t, r, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		started <- struct{}{}
		if _, e := io.ReadAll(req.Body); e != nil {
			http.Error(w, "incomplete", 400)
			return
		}
		fmt.Fprint(w, "ok")
	}), false)
	c := dialResource(t, s.Listener.Addr().String())
	fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nx")
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("handler not entered")
	}
	waitResource(t, &r.handlers, 1)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp, e := http.ReadResponse(bufio.NewReader(c), nil)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatal(resp.Status)
	}
	waitResource(t, &r.handlers, 0)
}
func TestResourceTLSBeforeClientHello(t *testing.T) {
	g := newDataPlaneResources(2, 2)
	r := newListenerResources(g, 1, 1)
	s := newResourceTestServer(t, r, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }), true)
	silent := dialResource(t, s.Listener.Addr().String())
	waitResource(t, &r.connections, 1)
	extra := dialResource(t, s.Listener.Addr().String())
	assertSocketClosed(t, extra)
	assertSocketClosed(t, silent)
	waitResource(t, &r.connections, 0)
	resp, e := s.Client().Get(s.URL)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
}
func TestResourceHandlerRejectionAndRecovery(t *testing.T) {
	g := newDataPlaneResources(4, 2)
	r := newListenerResources(g, 4, 1)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	s := newResourceTestServer(t, r, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/hold" {
			entered <- struct{}{}
			<-release
		}
		fmt.Fprint(w, "ok")
	}), false)
	done := make(chan error, 1)
	go func() {
		resp, e := s.Client().Get(s.URL + "/hold")
		if e == nil {
			resp.Body.Close()
			if resp.StatusCode != 200 {
				e = fmt.Errorf("hold: %s", resp.Status)
			}
		}
		done <- e
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no handler")
	}
	resp, e := s.Client().Get(s.URL)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "1" {
		t.Fatal(resp.Status)
	}
	if r.handlers.refused.Load() != 1 {
		t.Fatal("missing rejection")
	}
	unblock()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("no release")
	}
	waitResource(t, &r.handlers, 0)
	resp, e = s.Client().Get(s.URL)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
}
func TestResourceHandlerPanicAndCancellation(t *testing.T) {
	g := newDataPlaneResources(1, 1)
	r := newListenerResources(g, 1, 1)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("missing panic")
			}
		}()
		r.wrapHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("fixture") })).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	}()
	waitResource(t, &r.handlers, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.wrapHandler(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) { <-req.Context().Done() })).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil).WithContext(ctx))
	waitResource(t, &g.handlers, 0)
}
func TestResourceConnectionDoubleClose(t *testing.T) {
	g := newDataPlaneResources(1, 1)
	r := newListenerResources(g, 1, 1)
	a, b := net.Pipe()
	defer b.Close()
	if !acquireResource(&r.connections, &g.connections) {
		t.Fatal("admission")
	}
	c := &resourceConn{Conn: a, owner: r}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); c.Close() }()
	}
	wg.Wait()
	waitResource(t, &g.connections, 0)
	waitResource(t, &r.connections, 0)
}
func TestResourceTimeoutValidation(t *testing.T) {
	for _, tc := range []struct {
		n         int
		draft, ok bool
	}{{-1, false, false}, {0, false, false}, {0, true, true}, {1, false, true}, {86400, false, true}, {86401, false, false}, {int(^uint(0) >> 1), false, false}} {
		t.Run(fmt.Sprintf("%d/%t", tc.n, tc.draft), func(t *testing.T) {
			if (validateListenerTimeouts(tc.n, 1, 1, tc.draft) == nil) != tc.ok {
				t.Fatal("unexpected validation")
			}
		})
	}
}

// One actual HTTP/2 connection multiplexes requests; handler admission is
// independent of socket admission and rejects before the reverse proxy.
func TestResourceHTTP2BackendReceipt(t *testing.T) {
	g := newDataPlaneResources(4, 2)
	r := newListenerResources(g, 4, 1)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var receipts atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		receipts.Add(1)
		if req.URL.Path == "/hold" {
			entered <- struct{}{}
			<-release
		}
		w.WriteHeader(204)
	}))
	defer backend.Close()
	target, e := url.Parse(backend.URL)
	if e != nil {
		t.Fatal(e)
	}
	s := httptest.NewUnstartedServer(r.wrapHandler(httputil.NewSingleHostReverseProxy(target)))
	s.EnableHTTP2 = true
	s.Listener = r.wrapListener(s.Listener)
	s.Config.ReadHeaderTimeout = time.Second
	s.Config.ReadTimeout = 3 * time.Second
	s.Config.WriteTimeout = 3 * time.Second
	s.StartTLS()
	defer func() { unblock(); s.Close() }()
	client := s.Client()
	client.Timeout = 3 * time.Second
	done := make(chan error, 1)
	go func() {
		resp, e := client.Get(s.URL + "/hold")
		if e == nil {
			resp.Body.Close()
			if resp.StatusCode != 204 || resp.ProtoMajor != 2 {
				e = fmt.Errorf("held %s %s", resp.Proto, resp.Status)
			}
		}
		done <- e
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("no backend receipt")
	}
	resp, e := client.Get(s.URL + "/reject")
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != 503 || receipts.Load() != 1 || g.connections.active.Load() != 1 {
		t.Fatalf("h2 admission: %s %s receipts=%d connections=%d", resp.Proto, resp.Status, receipts.Load(), g.connections.active.Load())
	}
	unblock()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("no release")
	}
	resp, e = client.Get(s.URL + "/recovery")
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 || receipts.Load() != 2 {
		t.Fatalf("recovery: %s receipts=%d", resp.Status, receipts.Load())
	}
}

func TestResourceGlobalRefusalAndRollback(t *testing.T) {
	g := newDataPlaneResources(1, 1)
	a := newListenerResources(g, 2, 2)
	b := newListenerResources(g, 2, 2)
	if !acquireResource(&a.connections, &g.connections) || acquireResource(&b.connections, &g.connections) {
		t.Fatal("global limit not enforced")
	}
	if b.connections.active.Load() != 0 || b.connections.refused.Load() != 1 || g.connections.refused.Load() != 1 {
		t.Fatal("rollback or counters incorrect")
	}
	releaseResource(&a.connections, &g.connections)
	if !acquireResource(&b.connections, &g.connections) {
		t.Fatal("global recovery")
	}
	releaseResource(&b.connections, &g.connections)
}

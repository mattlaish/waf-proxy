package main

import (
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Node-local hard ceilings, independent of the optional per-client L7 policy.
// Counts include idle connections and pre-ClientHello sockets. These are
// admission limits, not measured CPU, memory or upstream link capacity.
const (
	dataPlaneConnectionLimit = 4096
	listenerConnectionLimit  = 1024
	dataPlaneHandlerLimit    = 512
	listenerHandlerLimit     = 256
	saturatedAcceptDelay     = 10 * time.Millisecond
)

type resourceSlots struct {
	limit   int64
	active  atomic.Int64
	refused atomic.Uint64
}

func (s *resourceSlots) acquire() bool {
	for {
		n := s.active.Load()
		if n >= s.limit {
			s.refused.Add(1)
			return false
		}
		if s.active.CompareAndSwap(n, n+1) {
			return true
		}
	}
}
func (s *resourceSlots) release() { s.active.Add(-1) }

type slotStatus struct {
	Limit   int64  `json:"limit"`
	Active  int64  `json:"active"`
	Refused uint64 `json:"refused"`
}

func (s *resourceSlots) status() slotStatus {
	return slotStatus{s.limit, s.active.Load(), s.refused.Load()}
}

type dataPlaneResources struct{ connections, handlers resourceSlots }

func newDataPlaneResources(connections, handlers int64) *dataPlaneResources {
	return &dataPlaneResources{connections: resourceSlots{limit: connections}, handlers: resourceSlots{limit: handlers}}
}

type listenerResources struct {
	global                *dataPlaneResources
	connections, handlers resourceSlots
}

func newListenerResources(global *dataPlaneResources, connections, handlers int64) *listenerResources {
	return &listenerResources{global: global, connections: resourceSlots{limit: connections}, handlers: resourceSlots{limit: handlers}}
}

// Acquire locally first, then globally; a global refusal rolls back local
// admission. No wait queue or per-client allocation is created on refusal.
func acquireResource(local, global *resourceSlots) bool {
	if !local.acquire() {
		global.refused.Add(1)
		return false
	}
	if !global.acquire() {
		local.refused.Add(1)
		local.release()
		return false
	}
	return true
}
func releaseResource(local, global *resourceSlots) { global.release(); local.release() }

func (r *listenerResources) wrapHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !acquireResource(&r.handlers, &r.global.handlers) {
			w.Header().Set("Retry-After", "1")
			if req.ProtoMajor == 1 {
				w.Header().Set("Connection", "close")
			}
			http.Error(w, "listener capacity exhausted", http.StatusServiceUnavailable)
			return
		}
		defer releaseResource(&r.handlers, &r.global.handlers)
		next.ServeHTTP(w, req)
	})
}

type resourceConn struct {
	net.Conn
	owner *listenerResources
	once  sync.Once
	err   error
}

func (c *resourceConn) Close() error {
	c.once.Do(func() { c.err = c.Conn.Close(); releaseResource(&c.owner.connections, &c.owner.global.connections) })
	return c.err
}

type resourceListener struct {
	net.Listener
	owner  *listenerResources
	closed chan struct{}
	once   sync.Once
	err    error
}

func (r *listenerResources) wrapListener(ln net.Listener) net.Listener {
	return &resourceListener{Listener: ln, owner: r, closed: make(chan struct{})}
}
func (l *resourceListener) Close() error {
	l.once.Do(func() { close(l.closed); l.err = l.Listener.Close() })
	return l.err
}
func (l *resourceListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if acquireResource(&l.owner.connections, &l.owner.global.connections) {
			select {
			case <-l.closed:
				_ = c.Close()
				releaseResource(&l.owner.connections, &l.owner.global.connections)
				return nil, net.ErrClosed
			default:
				return &resourceConn{Conn: c, owner: l.owner}, nil
			}
		}
		_ = c.Close()
		// Avoid an unbounded accept/close spin at capacity. Close interrupts the
		// pacing delay; the OS listen backlog remains outside this budget.
		timer := time.NewTimer(saturatedAcceptDelay)
		select {
		case <-l.closed:
			timer.Stop()
			return nil, net.ErrClosed
		case <-timer.C:
		}
	}
}

// A bounded seconds range prevents duration overflow and accidental unbounded
// timeouts. Draft zero remains allowed while the operator fills in settings.
const maxListenerTimeoutSeconds = 86400

func validateListenerTimeouts(read, idle, backend int, draft bool) error {
	min := 1
	if draft {
		min = 0
	}
	for _, n := range []int{read, idle, backend} {
		if n < min || n > maxListenerTimeoutSeconds {
			return fmt.Errorf("timeouts must be %d-86400 seconds", min)
		}
	}
	return nil
}

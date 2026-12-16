package main

import (
	"sync"
	"time"
)

// Longer reviewed sessions retain a fixed bound on each direction's unfinished
// message / frame assembly. Progress does not extend it. Expiration closes the
// existing session, never switches to raw forwarding. Clear/close invalidate
// stale callbacks. A deadline racing completion may conservatively close.
type wsAssemblyGuard struct {
	mu         sync.Mutex
	session    *wsSession
	timer      *time.Timer
	deadline   time.Time
	generation uint64
	closed     bool
}

func (g *wsAssemblyGuard) begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	if !g.deadline.IsZero() {
		return time.Now().Before(g.deadline)
	}
	g.generation++
	generation := g.generation
	g.deadline = time.Now().Add(wsAssemblyLimit)
	g.timer = time.AfterFunc(wsAssemblyLimit, func() {
		g.mu.Lock()
		expired := !g.closed && generation == g.generation && !g.deadline.IsZero()
		g.mu.Unlock()
		if expired {
			g.session.stopReason(wsEndAssembly)
		}
	})
	return true
}
func (g *wsAssemblyGuard) valid() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.closed && !g.deadline.IsZero() && time.Now().Before(g.deadline)
}
func (g *wsAssemblyGuard) clearLocked() {
	g.generation++
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	g.deadline = time.Time{}
}
func (g *wsAssemblyGuard) clear() { g.mu.Lock(); defer g.mu.Unlock(); g.clearLocked() }
func (g *wsAssemblyGuard) close() { g.mu.Lock(); defer g.mu.Unlock(); g.closed = true; g.clearLocked() }

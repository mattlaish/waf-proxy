package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Shared by every runtime of an eligible site, including explicit OFF. The
// counter covers the outer handler, not just the scanner or body-bearing slot.
// A stale handler selected before publication cannot acquire a new admission.
type uploadRequestDrain struct {
	mu     sync.Mutex
	active int
	held   bool
	idle   chan struct{}
}

func (d *uploadRequestDrain) admit(current func() bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.held || !current() {
		return false
	}
	if d.active == 0 {
		d.idle = make(chan struct{})
	}
	d.active++
	return true
}
func (d *uploadRequestDrain) leave() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.active--
	if d.active == 0 {
		close(d.idle)
	}
}
func (d *uploadRequestDrain) hold() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.held {
		return false
	}
	d.held = true
	return true
}
func (d *uploadRequestDrain) release() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.held = false
}
func (d *uploadRequestDrain) wait(ctx context.Context) bool {
	d.mu.Lock()
	if d.active == 0 {
		d.mu.Unlock()
		return ctx.Err() == nil
	}
	idle := d.idle
	d.mu.Unlock()
	select {
	case <-idle:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}
func (d *uploadRequestDrain) observe() (bool, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.held, d.active
}
func (d *uploadRequestDrain) wrap(current func() bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !d.admit(current) {
			uploadReject(w, http.StatusServiceUnavailable)
			return
		}
		defer d.leave()
		next.ServeHTTP(w, r)
	})
}

// Caller holds applyMu. Acquire all changed sites before waiting; failure to
// acquire must not release a pre-existing uncertainty hold.
func (s *server) holdUploadModeChanges(before, after Config) ([]*uploadRequestDrain, error) {
	var held []*uploadRequestDrain
	old := map[string]string{}
	for _, row := range uploadPolicyInventory(before) {
		old[row.Site] = row.Policy.Mode
	}
	for _, row := range uploadPolicyInventory(after) {
		if old[row.Site] == row.Policy.Mode {
			continue
		}
		g := s.uploadGate.forSite(row.Site)
		if g == nil || g.drain == nil || !g.drain.hold() {
			releaseUploadDrains(held)
			return nil, errors.New("upload site admission already held or unavailable")
		}
		held = append(held, g.drain)
	}
	return held, nil
}
func releaseUploadDrains(ds []*uploadRequestDrain) {
	for _, d := range ds {
		d.release()
	}
}
func waitUploadDrains(ctx context.Context, ds []*uploadRequestDrain) bool {
	if len(ds) == 0 {
		return true
	}
	// One budget for all sites, not one budget per site. Do not cancel existing
	// handlers, replay requests or infer that the backend has stopped work.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, d := range ds {
		if !d.wait(ctx) {
			return false
		}
	}
	return true
}

func (s *server) uploadModeChangesQuiesced(before, after Config) bool {
	old := map[string]string{}
	for _, row := range uploadPolicyInventory(before) {
		old[row.Site] = row.Policy.Mode
	}
	for _, row := range uploadPolicyInventory(after) {
		if old[row.Site] == row.Policy.Mode {
			continue
		}
		g := s.uploadGate.forSite(row.Site)
		if g == nil || g.drain == nil {
			return false
		}
		held, n := g.drain.observe()
		if !held || n != 0 {
			return false
		}
	}
	return true
}

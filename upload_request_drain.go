package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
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

// A reviewed OFF configuration cannot resume on restart merely because the
// runtime was built. Reuse existing strict journal and exact config checks.
// Missing history remains held; no initialization or automatic repair here.
func (s *server) confirmUploadOffStartup(cfg Config) bool {
	if s.configPath == "" {
		return false
	}
	dir, err := filepath.Abs(s.configPath + ".policy-review")
	if err != nil {
		return false
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) {
		return false
	}
	st, err = os.Lstat(filepath.Join(dir, "journal.lock"))
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() != 0 || !securityHistoryOwned(st) || !deliverySingleLink(st) {
		return false
	}
	j, err := openReviewJournal(s.configPath)
	if err != nil {
		return false
	}
	defer j.close()
	b, err := json.Marshal(cfg)
	return err == nil && confirmReviewConfig(s.configPath, cfg, reviewHash(b))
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

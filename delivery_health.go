package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// recentDropWindow is how long a dropped message keeps the delivery flagged
// for review. A brief outage stops warning on its own once it is over.
const recentDropWindow = time.Hour

// Transport observations, not a promise that a SIEM received/indexed a message.
type deliveryHealth struct {
	mu          sync.Mutex
	sent        uint64
	failed      uint64
	lastSuccess time.Time
	lastFailure time.Time
	lastError   string
	lastDrop    time.Time
	generation  uint64
	epoch       string
}

// deliveryErrorReason projects errors to a fixed vocabulary. Never return
// arbitrary Error() text (credentials need not be in a URL). Preserve typed
// operational categories and known internal reasons without endpoint details.
func deliveryErrorReason(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "request canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "request timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, syscall.ENOSPC):
		return "no space left on device"
	case errors.Is(err, os.ErrPermission):
		return "permission denied"
	case errors.Is(err, os.ErrNotExist):
		return "file not found"
	case errors.Is(err, io.ErrShortWrite):
		return "short write"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "request timeout"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "DNS resolution failed"
	}
	// Known application reasons are exact constants, never substrings or raw
	// wrapper contents. Unknown or malformed reasons collapse to a generic one.
	reason := err.Error()
	switch reason {
	case "trusted egress proxy approval required", "delivery queue full", "outbox unavailable or oversized event", "outbox shutting down", "persistent outbox admission failed", "outbox acknowledgement commit failed", "legacy record missing SIEM projection", "SIEM export policy mismatch", "SIEM receipt missing or invalid", "event ID unavailable", "invalid event ID", "invalid SIEM export event", "webhook payload encoding failed", "webhook request creation failed", "webhook transport failed", "webhook requires an absolute URL without credentials or fragment", "webhook requires HTTPS; HTTP needs an explicit insecure exception", "webhook scoped addresses are not allowed", "webhook destination is not allowed; internal hooks need an explicit private-network exception":
		return reason
	}
	const prefix = "webhook HTTP "
	if strings.HasPrefix(reason, prefix) && len(reason) == len(prefix)+3 {
		if status, e := strconv.Atoi(reason[len(prefix):]); e == nil && status >= 100 && status <= 599 && strconv.Itoa(status) == reason[len(prefix):] {
			return prefix + strconv.Itoa(status)
		}
	}
	return "delivery failed"
}

// fail records a failed delivery attempt with its reason.
func (h *deliveryHealth) fail(generation uint64, err error) {
	reason := deliveryErrorReason(err)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failed++
	if generation == h.generation {
		h.lastFailure = time.Now().UTC()
		h.lastError = reason
	}
}

// noteDrop records that a message was dropped (queue full, backoff, failure).
func (h *deliveryHealth) noteDrop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastDrop = time.Now().UTC()
}

// A process-specific nonce prevents a stale confirmation from matching another
// node/restart that happens to have the same numeric configuration generation.
func (h *deliveryHealth) configToken() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.epoch == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return ""
		}
		h.epoch = hex.EncodeToString(b[:])
	}
	return h.epoch + ":" + strconv.FormatUint(h.generation, 10)
}

func (h *deliveryHealth) record(success bool) {
	h.recordAt(h.current(), success)
}

func (h *deliveryHealth) current() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.generation
}

func (h *deliveryHealth) invalidate() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.generation++
	h.lastSuccess = time.Time{}
	h.lastFailure = time.Time{}
	h.lastError = ""
	h.lastDrop = time.Time{}
}

func (h *deliveryHealth) recordAt(generation uint64, success bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if success {
		h.sent++
		if generation == h.generation {
			h.lastSuccess = time.Now().UTC()
			h.lastError = ""
		}
	} else {
		h.failed++
		if generation == h.generation {
			h.lastFailure = time.Now().UTC()
		}
	}
}

func (h *deliveryHealth) snapshot(enabled bool, depth, capacity int, dropped uint64) map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	state := "unverified"
	if !enabled {
		state = "disabled"
	} else if h.lastFailure.After(h.lastSuccess) {
		state = "degraded"
	} else if !h.lastSuccess.IsZero() {
		// No age-based "stale" state: a healthy integration with nothing to
		// send is not a fault. The last_success timestamp shows its age.
		state = "last_send_succeeded"
	}
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.Format(time.RFC3339Nano)
	}
	recentDrops := !h.lastDrop.IsZero() && time.Since(h.lastDrop) < recentDropWindow
	return map[string]any{"enabled": enabled, "state": state, "sent": h.sent, "failures": h.failed,
		"last_success": stamp(h.lastSuccess), "last_failure": stamp(h.lastFailure), "last_error": h.lastError,
		"last_drop": stamp(h.lastDrop), "recent_drops": recentDrops,
		"queue_depth": depth, "queue_capacity": capacity, "dropped": dropped}
}

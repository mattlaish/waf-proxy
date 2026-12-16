package main

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

// E11.1 trusted local engine boundary, independent of the upload gate.
// The optional local clamd startup contract is implemented in upload_clamd.go.
type scannerVerdict string

const (
	scannerClean     scannerVerdict = "CLEAN"
	scannerInfected  scannerVerdict = "INFECTED"
	scannerUnknown   scannerVerdict = "UNKNOWN"
	scannerError     scannerVerdict = "ERROR"
	scannerMaxBytes                 = 8 << 20
	scannerStatusTTL                = 30 * time.Second
)

var errScannerRefused = errors.New("scanner refused input")

type scannerEngineHealth struct {
	Ready               bool      `json:"ready"`
	Engine              string    `json:"engine"`
	EngineVersion       string    `json:"engine_version"`
	SignatureVersion    string    `json:"signature_version"`
	SignaturesUpdatedAt time.Time `json:"signatures_updated_at"`
}

type scannerEngineResult struct {
	Verdict      scannerVerdict
	Complete     bool
	BytesScanned int
	// Metadata of the engine/signature set actually used by this scan.
	Health scannerEngineHealth
}

// Only trusted compiled-in adapters may implement this contract. They must
// honor cancellation, not retain input or send it outside the approved local
// engine, and report complete coverage (including engine-specific exclusions).
// The wrapper cannot prove a backend's honesty or sandbox its code.
type localScannerEngine interface {
	Health(context.Context) (scannerEngineHealth, error)
	Scan(context.Context, []byte) (scannerEngineResult, error)
}

type scannerStatus struct {
	Configured  bool                 `json:"configured"`
	Ready       bool                 `json:"ready"`
	Reason      string               `json:"reason"`
	CheckedAt   *time.Time           `json:"checked_at,omitempty"`
	Health      *scannerEngineHealth `json:"health,omitempty"`
	Enforcement bool                 `json:"enforcement"`
}

type scannerResult struct {
	Verdict scannerVerdict `json:"verdict"`
	Reason  string         `json:"reason"`
}

type scannerAdapter struct {
	engine                   localScannerEngine
	expectedEngine           string
	maxBytes                 int
	timeout, maxSignatureAge time.Duration
	slot                     chan struct{}
	mu                       sync.Mutex
	last                     scannerStatus
}

func scannerToken(s string) bool {
	if len(s) == 0 || len(s) > 96 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == '+' || c == ':') {
			return false
		}
	}
	return true
}

// Explicit limits must come from the later approved local engine contract.
// This constructor is not an authorization or registration API.
func newScannerAdapter(engine localScannerEngine, expectedEngine string, maxBytes int, timeout, maxSignatureAge time.Duration) (*scannerAdapter, error) {
	if engine == nil || !scannerToken(expectedEngine) || maxBytes <= 0 || maxBytes > scannerMaxBytes || timeout <= 0 || timeout > 30*time.Second || maxSignatureAge <= 0 || maxSignatureAge > 30*24*time.Hour {
		return nil, errors.New("invalid local scanner contract")
	}
	return &scannerAdapter{engine: engine, expectedEngine: expectedEngine, maxBytes: maxBytes, timeout: timeout, maxSignatureAge: maxSignatureAge, slot: make(chan struct{}, 1), last: scannerStatus{Configured: true, Reason: "NOT_CHECKED"}}, nil
}

func (a *scannerAdapter) configured() bool { return a != nil && a.engine != nil && a.slot != nil }

func (a *scannerAdapter) healthStatus(h scannerEngineHealth, now time.Time) scannerStatus {
	s := scannerStatus{Configured: true, CheckedAt: &now, Reason: "INVALID_ENGINE_METADATA"}
	if h.Engine != a.expectedEngine || !scannerToken(h.EngineVersion) || !scannerToken(h.SignatureVersion) || h.SignaturesUpdatedAt.IsZero() || h.SignaturesUpdatedAt.After(now) {
		return s
	}
	// Canonicalize time and copy only bounded metadata, never backend errors.
	h.SignaturesUpdatedAt = h.SignaturesUpdatedAt.UTC()
	s.Health = &h
	switch {
	case !h.Ready:
		s.Reason = "ENGINE_NOT_READY"
	case now.Sub(h.SignaturesUpdatedAt) > a.maxSignatureAge:
		s.Reason = "SIGNATURES_STALE"
	default:
		s.Ready = true
		s.Reason = "READY"
	}
	return s
}

func scannerFailure(err error) scannerResult {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return scannerResult{scannerUnknown, "TIMEOUT"}
	case errors.Is(err, context.Canceled):
		return scannerResult{scannerUnknown, "CANCELED"}
	case errors.Is(err, errScannerRefused):
		return scannerResult{scannerUnknown, "REFUSED"}
	default:
		return scannerResult{scannerError, "ENGINE_ERROR"}
	}
}

func (a *scannerAdapter) snapshot() scannerStatus {
	if !a.configured() {
		return scannerStatus{Reason: "ENGINE_NOT_CONFIGURED"}
	}
	a.mu.Lock()
	s := a.last
	a.mu.Unlock()
	// Do not leak pointers into the cached state to callers.
	if s.CheckedAt != nil {
		t := *s.CheckedAt
		s.CheckedAt = &t
	}
	if s.Health != nil {
		h := *s.Health
		s.Health = &h
	}
	now := time.Now()
	if s.Ready && (s.CheckedAt == nil || now.Before(*s.CheckedAt) || now.Sub(*s.CheckedAt) > scannerStatusTTL || s.Health == nil || now.Before(s.Health.SignaturesUpdatedAt) || now.Sub(s.Health.SignaturesUpdatedAt) > a.maxSignatureAge) {
		s.Ready = false
		s.Reason = "HEALTH_STALE"
	}
	if len(a.slot) > 0 {
		s.Ready = false
		s.Reason = "BUSY"
	}
	return s
}

type scannerCall struct {
	status scannerStatus
	result scannerResult
}

// One in-flight call per adapter, no queue. A non-cooperative backend retains
// the slot even after caller timeout, preventing unbounded stuck workers.
// No per-call goroutine is created for rejected/busy requests. The caller must
// not mutate input while Scan is entering; the backend gets a private copy.
func (a *scannerAdapter) run(ctx context.Context, input []byte, scan bool) scannerCall {
	reject := func(r scannerResult, configured bool) scannerCall {
		return scannerCall{scannerStatus{Configured: configured, Reason: r.Reason}, r}
	}
	if !a.configured() {
		return reject(scannerResult{scannerUnknown, "ENGINE_NOT_CONFIGURED"}, false)
	}
	if err := ctx.Err(); err != nil {
		return reject(scannerFailure(err), true)
	}
	if scan && (len(input) == 0 || len(input) > a.maxBytes) {
		return reject(scannerResult{scannerUnknown, "INPUT_LIMIT"}, true)
	}
	select {
	case a.slot <- struct{}{}:
	default:
		return reject(scannerResult{scannerUnknown, "BUSY"}, true)
	}
	budget, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	var owned []byte
	if scan {
		owned = append([]byte(nil), input...)
	}
	result := make(chan scannerCall, 1)
	done := make(chan struct{})
	released := make(chan struct{})
	completed := false
	defer func() {
		close(done)
		if completed {
			<-released
		}
	}()
	go func() {
		defer func() { <-done; <-a.slot; close(released) }()
		// A backend panic is not a clean result. No raw panic text is exposed.
		defer func() {
			if recover() != nil {
				result <- reject(scannerResult{scannerError, "ENGINE_PANIC"}, true)
			}
		}()
		if err := budget.Err(); err != nil {
			result <- reject(scannerFailure(err), true)
			return
		}
		h, err := a.engine.Health(budget)
		if err != nil {
			failure := scannerFailure(err)
			if failure.Reason == "ENGINE_ERROR" {
				failure.Reason = "HEALTH_UNAVAILABLE"
			}
			result <- reject(failure, true)
			return
		}
		status := a.healthStatus(h, time.Now())
		out := scannerCall{status, scannerResult{scannerUnknown, status.Reason}}
		if !scan || !status.Ready {
			result <- out
			return
		}
		if err := budget.Err(); err != nil {
			result <- reject(scannerFailure(err), true)
			return
		}
		raw, err := a.engine.Scan(budget, owned)
		if err != nil {
			result <- reject(scannerFailure(err), true)
			return
		}
		actual := a.healthStatus(raw.Health, time.Now())
		out.status = actual
		if !actual.Ready || !sameScannerHealth(h, raw.Health) {
			out.status.Ready = false
			out.status.Reason = "ENGINE_METADATA_CHANGED_OR_UNAVAILABLE"
			out.result = scannerResult{scannerUnknown, out.status.Reason}
		} else if raw.BytesScanned < 0 || raw.BytesScanned > len(owned) || (raw.Complete && raw.BytesScanned != len(owned)) {
			out.result = scannerResult{scannerError, "INVALID_COVERAGE"}
		} else {
			switch raw.Verdict {
			case scannerClean:
				if raw.Complete && raw.BytesScanned == len(owned) {
					out.result = scannerResult{scannerClean, "COMPLETE_SCAN"}
				} else {
					out.result = scannerResult{scannerUnknown, "PARTIAL_SCAN"}
				}
			case scannerInfected:
				if raw.BytesScanned > 0 {
					out.result = scannerResult{scannerInfected, "DETECTION_REPORTED"}
				} else {
					out.result = scannerResult{scannerError, "INVALID_COVERAGE"}
				}
			case scannerUnknown:
				out.result = scannerResult{scannerUnknown, "ENGINE_UNKNOWN"}
			case scannerError:
				out.result = scannerResult{scannerError, "ENGINE_ERROR"}
			default:
				out.result = scannerResult{scannerError, "INVALID_VERDICT"}
			}
		}
		if out.result.Verdict == scannerError {
			out.status.Ready = false
			out.status.Reason = out.result.Reason
		}
		result <- out
	}()
	var out scannerCall
	select {
	case out = <-result:
		completed = true
	case <-budget.Done():
		out = reject(scannerFailure(budget.Err()), true)
	}
	if err := budget.Err(); err != nil {
		out = reject(scannerFailure(err), true)
	}
	a.mu.Lock()
	a.last = out.status
	// Copy the cache's pointers away from the returned health snapshot.
	if out.status.Health != nil {
		h := *out.status.Health
		a.last.Health = &h
	}
	if out.status.CheckedAt != nil {
		t := *out.status.CheckedAt
		a.last.CheckedAt = &t
	}
	a.mu.Unlock()
	return out
}

func sameScannerHealth(a, b scannerEngineHealth) bool {
	return a.Ready == b.Ready && a.Engine == b.Engine && a.EngineVersion == b.EngineVersion && a.SignatureVersion == b.SignatureVersion && a.SignaturesUpdatedAt.Equal(b.SignaturesUpdatedAt)
}

func (a *scannerAdapter) health(ctx context.Context) scannerStatus {
	return a.run(ctx, nil, false).status
}
func (a *scannerAdapter) scan(ctx context.Context, input []byte) scannerResult {
	return a.run(ctx, input, true).result
}

// Metadata status, optionally an explicit bounded health probe. No upload,
// signature reload, activation or engine selection.
func (a *adminServer) handleScannerStatus(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.reviewIdentity(r, roleReviewer) {
		http.Error(w, "named global OIDC MFA reviewer required", http.StatusForbidden)
		return
	}
	status := a.srv.scanner.snapshot()
	if r.URL.Query().Get("probe") == "1" && a.srv.uploadGate != nil && a.srv.bootCfg.UploadScanning != nil {
		if !a.srv.uploadGate.auditUploadGroup(who(r).user, "health_probe", "metadata_only=true") {
			http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
			return
		}
		status = a.srv.scanner.health(r.Context())
	}
	// A configured gate is not proof that the engine is ready or qualified.
	status.Enforcement = false
	if rt := a.srv.rt.Load(); rt != nil && a.srv.uploadGate != nil {
		for _, p := range uploadPolicyInventory(rt.cfg) {
			if p.Policy.Mode == "ENFORCE" {
				status.Enforcement = true
				break
			}
		}
	}
	writeJSON(w, status)
}

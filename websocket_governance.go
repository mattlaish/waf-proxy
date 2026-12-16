package main

// E14.3: runtime-local, bounded session governance. No payload, peer reason,
// credential, request URL, address, or header enters the new audit events.
import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type wsPolicyMode string

const (
	wsLearn        wsPolicyMode = "LEARN"
	wsDetect       wsPolicyMode = "DETECT"
	wsEnforce      wsPolicyMode = "ENFORCE"
	wsProtocolOnly wsPolicyMode = "PROTOCOL_ONLY"
)

func wsMode(m wsPolicyMode) wsPolicyMode {
	if m == "" {
		return wsEnforce
	}
	return m
}
func wsModeValid(m wsPolicyMode) bool {
	switch wsMode(m) {
	case wsLearn, wsDetect, wsEnforce:
		return true
	}
	return false
}

type wsEndReason string

const (
	wsEndOperator     wsEndReason = "OPERATOR_TERMINATION"
	wsEndReturned     wsEndReason = "HANDLER_RETURNED"
	wsEndDrain        wsEndReason = "RUNTIME_DRAIN"
	wsEndShutdown     wsEndReason = "SHUTDOWN_DRAIN"
	wsEndDeadline     wsEndReason = "LIFETIME_EXPIRED"
	wsEndAssembly     wsEndReason = "ASSEMBLY_DEADLINE_EXPIRED"
	wsEndCanceled     wsEndReason = "REQUEST_CANCELED"
	wsEndProtocol     wsEndReason = "PROTOCOL_OR_RESOURCE_REFUSED"
	wsEndPolicy       wsEndReason = "MESSAGE_CONTRACT_OR_BUDGET_REFUSED"
	wsEndIO           wsEndReason = "TRANSPORT_IO_ENDED"
	wsEndAudit        wsEndReason = "AUDIT_ADMISSION_UNAVAILABLE"
	wsEndHandshake    wsEndReason = "UPGRADE_NOT_COMPLETED"
	wsEndPeerClose    wsEndReason = "BOTH_CLOSE_FRAMES_FORWARDED"
	wsEndCloseTimeout wsEndReason = "CLOSE_GRACE_EXPIRED"
)

type wsDirectionStats struct {
	matched, mismatch, blocked, budgetBlocked, text, binary atomic.Uint64
}

func (d *wsDirectionStats) note(op byte, matched, blocked bool) {
	if op == 1 {
		d.text.Add(1)
	} else {
		d.binary.Add(1)
	}
	if matched {
		d.matched.Add(1)
	} else {
		d.mismatch.Add(1)
	}
	if blocked {
		d.blocked.Add(1)
	}
}
func (d *wsDirectionStats) noteBudget(op byte) {
	if op == 1 {
		d.text.Add(1)
	} else {
		d.binary.Add(1)
	}
	d.blocked.Add(1)
	d.budgetBlocked.Add(1)
}
func (d *wsDirectionStats) summary() string {
	return fmt.Sprintf("text=%d,binary=%d,match=%d,mismatch=%d,blocked=%d,hard_refused=%d", d.text.Load(), d.binary.Load(), d.matched.Load(), d.mismatch.Load(), d.blocked.Load(), d.budgetBlocked.Load())
}

type wsLifecycle struct {
	mu                           sync.Mutex
	draining                     bool
	active                       map[*wsSession]struct{}
	epoch                        string
	audit                        *atomic.Pointer[auditLog]
	auditRefused, auditEndFailed atomic.Uint64
}

func newWSLifecycle(epoch string, audit *atomic.Pointer[auditLog]) *wsLifecycle {
	return &wsLifecycle{epoch: epoch, audit: audit, active: make(map[*wsSession]struct{})}
}
func (l *wsLifecycle) register(s *wsSession) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.draining || !validDeliveryEventID(l.epoch) || len(l.active) >= cap(wsSlots) {
		return false
	}
	l.active[s] = struct{}{}
	return true
}
func (l *wsLifecycle) remove(s *wsSession) { l.mu.Lock(); delete(l.active, s); l.mu.Unlock() }
func (l *wsLifecycle) drain(reason wsEndReason) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.draining = true
	active := make([]*wsSession, 0, len(l.active))
	for s := range l.active {
		active = append(active, s)
	}
	l.mu.Unlock()
	// Close/cancel outside registry lock. The handler joins its own admitted relay methods; drain does not wait for all handlers.
	for _, s := range active {
		s.stopReason(reason)
	}
}
func (l *wsLifecycle) report() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	sessions := make([]map[string]any, 0, len(l.active))
	for s := range l.active {
		s.mu.Lock()
		closing, bothForwarded, bothJoined := false, false, false
		if s.relay != nil {
			closing, bothForwarded, bothJoined = s.relay.snapshot()
		}
		sessions = append(sessions, map[string]any{"closing": closing, "both_close_frames_forwarded": bothForwarded, "both_relay_methods_returned": bothJoined, "session_id": s.id, "endpoint_id": s.endpoint, "mode": s.mode, "started_at": s.started.UTC().Format(time.RFC3339), "deadline": s.deadline.UTC().Format(time.RFC3339), "hijacked": s.frontend != nil, "stopped": s.stopped, "termination_eligible": !l.draining && !s.stopped && s.frontend != nil && s.backend != nil && validDeliveryEventID(s.startEvent), "end_reason": s.reason})
		s.mu.Unlock()
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i]["session_id"].(string) < sessions[j]["session_id"].(string) })
	return map[string]any{"sessions": sessions, "runtime_epoch": l.epoch, "draining": l.draining, "active_admissions": len(l.active), "audit_admission_refused": l.auditRefused.Load(), "audit_end_failed": l.auditEndFailed.Load(), "ha_supported": false, "reload_policy": "CLOSE_OLD_RUNTIME_RECONNECT", "copy_join_verified": false, "close_grace_seconds": int(wsCloseGrace / time.Second), "relay_completion_observed_per_session": true, "operator_termination": "EXACT_ESTABLISHED_SESSION_ONLY"}
}

type wsGovernanceBinding struct {
	lifecycle *wsLifecycle
	site      string
	shutdown  *atomic.Bool
}

func wsEndpointID(site, path string) string {
	// Length-delimited config identity, not a hash of traffic or a credential.
	h := sha256.Sum256([]byte(fmt.Sprintf("%d:%s%d:%s", len(site), site, len(path), path)))
	return hex.EncodeToString(h[:])
}
func (s *wsSession) auditStart(b wsGovernanceBinding) bool {
	l := b.lifecycle
	if l.audit != nil {
		s.audit = l.audit.Load()
	}
	if s.audit == nil {
		l.auditRefused.Add(1)
		return false
	}
	entry := s.audit.addEntry("(websocket)", "websocket.admission", fmt.Sprintf("session=%s runtime=%s endpoint=%s mode=%s", s.id, l.epoch, s.endpoint, s.mode))
	if !entry.Durable || !validDeliveryEventID(entry.EventID) {
		l.auditRefused.Add(1)
		return false
	}
	s.mu.Lock()
	s.startEvent = entry.EventID
	s.mu.Unlock()
	return true
}
func (s *wsSession) auditFinish(l *wsLifecycle) {
	if s.startEvent == "" || s.audit == nil {
		return
	}
	s.mu.Lock()
	reason, upgraded := s.reason, s.frontend != nil
	s.mu.Unlock()
	disposition := "PROTOCOL_ONLY"
	switch s.mode {
	case wsLearn:
		disposition = "LEARNING_OBSERVATION"
	case wsDetect:
		disposition = "DETECTION_SUMMARY"
	case wsEnforce:
		disposition = "ENFORCEMENT_SUMMARY"
	}
	// Peer-supplied close text/code is not logged. Counts describe inspection
	// decisions, not delivery. The handler fences and joins admitted relay methods before this snapshot.
	closing, bothForwarded, bothJoined := false, false, false
	if s.relay != nil {
		closing, bothForwarded, bothJoined = s.relay.snapshot()
	}
	if !s.audit.add("(websocket)", "websocket.session_end", fmt.Sprintf("session=%s admission_event=%s runtime=%s endpoint=%s mode=%s disposition=%s reason=%s hijacked=%t c2b=[%s] b2c=[%s] close_frames_seen=%d closing=%t both_close_frames_forwarded=%t both_relay_methods_returned=%t", s.id, s.startEvent, l.epoch, s.endpoint, s.mode, disposition, reason, upgraded, s.inStats.summary(), s.outStats.summary(), s.closeFrames.Load(), closing, bothForwarded, bothJoined)) {
		l.auditEndFailed.Add(1)
	}
}
func wsContextEnd(ctx context.Context) wsEndReason {
	if ctx.Err() == context.DeadlineExceeded {
		return wsEndDeadline
	}
	return wsEndCanceled
}
func (a *adminServer) handleWebSocketGovernance(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.reviewIdentity(r, roleReviewer) {
		http.Error(w, "named global OIDC MFA reviewer required", http.StatusForbidden)
		return
	}
	rt := a.srv.rt.Load()
	if rt == nil || rt.wsLifecycle == nil {
		http.Error(w, "runtime unavailable", http.StatusServiceUnavailable)
		return
	}
	sites := make([]map[string]any, 0)
	for _, site := range rt.cfg.Sites {
		if p := site.WebSocketProtocol; p != nil {
			for _, path := range p.Paths {
				e, ok := wsInspectionForPath(p, path)
				if !ok {
					continue
				}
				mode := wsProtocolOnly
				if e != nil {
					mode = wsMode(e.Mode)
				}
				sites = append(sites, map[string]any{"site": site.Name, "path": path, "endpoint_id": wsEndpointID(site.Name, path), "mode": mode, "max_session_seconds": int(p.sessionLifetime() / time.Second), "decline_browser_compression": p.DeclineBrowserCompression})
			}
		}
	}
	writeJSON(w, map[string]any{"configured": len(sites) > 0, "full_protection_enabled": false, "raw_tunnel_fallback": false, "subprotocol": "REFUSE", "compression": "REFUSE", "assembly_limit_seconds": int(wsAssemblyLimit / time.Second), "global_session_limit": cap(wsSlots), "per_direction_wire_limit": wsWireLimit, "per_direction_frame_limit": wsFrameCountLimit, "lifecycle": rt.wsLifecycle.report(), "endpoints": sites})
}

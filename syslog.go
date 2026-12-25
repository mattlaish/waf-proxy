package main

// Syslog forwarding to an external SIEM.
//
// Design posture (healthcare environment):
//   * Async + fail-open. A dead or slow SIEM never touches the request path.
//     Events go through a bounded queue with drop-on-full; a single background
//     writer owns the connection and reconnects on failure.
//   * TLS-capable. WAF logs can carry URIs, client IPs, and matched payload
//     fragments (potential PHI), so cleartext off-box is discouraged; TCP+TLS
//     is supported and recommended.
//   * PHI-conservative. The match "data" fragment is omitted by default and can
//     only be included (truncated) via an explicit opt-in.
//
// State is transient (a connection + a queue); nothing persisted.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"waf-proxy/internal/hsm"
)

type SyslogConfig struct {
	Enabled       bool   `json:"enabled"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Protocol      string `json:"protocol"` // udp | tcp | tls
	Format        string `json:"format"`   // rfc5424 (default) | rfc3164
	Facility      int    `json:"facility"` // 0-23 (default 16 = local0)
	AppName       string `json:"app_name"`
	TLSSkipVerify bool   `json:"tls_skip_verify"` // for private CAs / self-signed collectors

	// which streams to forward
	SendWAF    bool `json:"send_waf"`
	SendAccess bool `json:"send_access"`
	SendAudit  bool `json:"send_audit"`
	SendNotify bool `json:"send_notify"`

	// PHI control: include the (truncated) matched payload fragment
	IncludeMatchData bool `json:"include_match_data"`
	MetadataOnly     bool `json:"metadata_only,omitempty"`
}

func defaultSyslogConfig() SyslogConfig {
	return SyslogConfig{
		Enabled: false, Port: 6514, Protocol: "tls", Format: "rfc5424",
		Facility: 16, AppName: "waf-proxy",
		SendWAF: true, SendAudit: true, SendNotify: true, SendAccess: false,
		IncludeMatchData: false,
	}
}

func (c SyslogConfig) validate() error {
	if !c.Enabled {
		return nil
	}
	if c.MetadataOnly && c.IncludeMatchData {
		return fmt.Errorf("syslog: metadata_only forbids include_match_data")
	}
	if strings.TrimSpace(c.Host) == "" {
		return fmt.Errorf("syslog: host is required when enabled")
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("syslog: port must be 1-65535")
	}
	switch c.Protocol {
	case "udp", "tcp", "tls":
	default:
		return fmt.Errorf("syslog: protocol must be udp, tcp, or tls")
	}
	if c.Format != "" && c.Format != "rfc5424" && c.Format != "rfc3164" {
		return fmt.Errorf("syslog: format must be rfc5424 or rfc3164")
	}
	if c.Facility < 0 || c.Facility > 23 {
		return fmt.Errorf("syslog: facility must be 0-23")
	}
	return nil
}

// severity levels (syslog numeric)
const (
	sylEmerg   = 0
	sylAlert   = 1
	sylCrit    = 2
	sylErr     = 3
	sylWarning = 4
	sylNotice  = 5
	sylInfo    = 6
	sylDebug   = 7
)

type syslogQueuedLine struct {
	line string
	cfg  *SyslogConfig
}

type syslogEngine struct {
	node func() string // HA node ID for audit and alert lines; set once at startup
	mu   sync.Mutex
	cfg  atomic.Pointer[SyslogConfig]
	log  *slog.Logger
	host string

	enabled       atomic.Bool
	wafEnabled    atomic.Bool
	accessEnabled atomic.Bool
	auditEnabled  atomic.Bool
	notifyEnabled atomic.Bool

	queue             chan syslogQueuedLine
	conn              net.Conn
	running           int32
	cancel            chan struct{}
	done              chan struct{}
	ingress           sync.RWMutex // short admission/closure boundary; never holds network I/O
	closing           atomic.Bool
	shutdownDiscarded atomic.Uint64
	dropped           uint64
	delivery          deliveryHealth

	// Reconnect backoff while the SIEM is unreachable (guarded by mu): lines
	// are dropped without dialling until retryAt, and the outage is logged once.
	dialFailures int
	retryAt      time.Time
}

func newSyslogEngine(log *slog.Logger) *syslogEngine {
	h, _ := os.Hostname()
	if h == "" {
		h = "waf-proxy"
	}
	e := &syslogEngine{
		log:    log,
		host:   h,
		queue:  make(chan syslogQueuedLine, 4096),
		cancel: make(chan struct{}),
		done:   make(chan struct{}),
	}
	e.storeConfig(defaultSyslogConfig())
	return e
}

func (s *syslogEngine) storeConfig(c SyslogConfig) {
	cfg := c
	s.cfg.Store(&cfg)
	s.enabled.Store(c.Enabled)
	s.wafEnabled.Store(c.Enabled && c.SendWAF)
	s.accessEnabled.Store(c.Enabled && c.SendAccess)
	s.auditEnabled.Store(c.Enabled && c.SendAudit)
	s.notifyEnabled.Store(c.Enabled && c.SendNotify)
}

func (s *syslogEngine) configure(c SyslogConfig) {
	s.mu.Lock()
	if s.closing.Load() {
		s.mu.Unlock()
		return
	}
	if c != s.snapshotCfg() {
		s.delivery.invalidate()
	}
	// Publish the immutable snapshot while the connection is serialized, then
	// force a reconnect so the next background delivery uses the new endpoint.
	s.storeConfig(c)
	s.dialFailures, s.retryAt = 0, time.Time{}
	if s.conn != nil {
		s.conn.Close()
		s.conn = nil
	}
	if c.Enabled && atomic.CompareAndSwapInt32(&s.running, 0, 1) {
		go s.writer()
	}
	s.mu.Unlock()
}

func (s *syslogEngine) snapshotCfg() SyslogConfig {
	if cfg := s.cfg.Load(); cfg != nil {
		return *cfg
	}
	return defaultSyslogConfig()
}

// enqueue is non-blocking: drop rather than ever block a caller (request path,
// match callback, etc).
func (s *syslogEngine) enqueue(line string) {
	cfg := s.cfg.Load()
	if cfg == nil {
		return
	}
	if cfg.MetadataOnly {
		s.delivery.noteDrop()
		atomic.AddUint64(&s.dropped, 1)
		return
	}
	s.enqueueWithConfig(cfg, line)
}
func (s *syslogEngine) enqueueWithConfig(cfg *SyslogConfig, line string) {
	if !s.ingress.TryRLock() {
		atomic.AddUint64(&s.dropped, 1)
		s.delivery.noteDrop()
		return
	}
	if s.closing.Load() {
		s.ingress.RUnlock()
		atomic.AddUint64(&s.dropped, 1)
		s.delivery.noteDrop()
		return
	}
	select {
	case s.queue <- syslogQueuedLine{line, cfg}:
		s.ingress.RUnlock()
	default:
		s.ingress.RUnlock()
		atomic.AddUint64(&s.dropped, 1)
		s.delivery.fail(s.delivery.current(), errors.New("delivery queue full"))
		s.delivery.noteDrop()
	}
}

func (s *syslogEngine) writer() {
	defer close(s.done)
	for {
		select {
		case <-s.cancel:
			return
		default:
		}
		select {
		case <-s.cancel:
			return
		case line := <-s.queue:
			s.deliverQueued(line)
		}
	}
}

func (s *syslogEngine) dial(cfg SyslogConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	d := &net.Dialer{Timeout: 5 * time.Second}
	switch cfg.Protocol {
	case "udp":
		return d.Dial("udp", addr)
	case "tls":
		return tls.DialWithDialer(d, "tcp", addr, &tls.Config{
			ServerName:         cfg.Host,
			InsecureSkipVerify: cfg.TLSSkipVerify, //nolint:gosec // operator opt-in for private CAs
		})
	default:
		return d.Dial("tcp", addr)
	}
}

func (s *syslogEngine) deliver(line string) {
	cfg := s.cfg.Load()
	if cfg == nil {
		return
	}
	if cfg.MetadataOnly {
		s.delivery.noteDrop()
		atomic.AddUint64(&s.dropped, 1)
		return
	}
	s.deliverQueued(syslogQueuedLine{line, cfg})
}

// Stop accepts no new queued lines, makes no shutdown delivery attempts,
// and distinguishes deliberately discarded volatile work from a receipt.
// An already in-flight dial/write may complete or fail before the worker joins.
func (s *syslogEngine) stop(ctx context.Context) (uint64, error) {
	if s == nil {
		return 0, nil
	}
	if err := lockCoreIngressUntil(ctx, &s.ingress); err != nil {
		return 0, err
	}
	if !s.closing.Swap(true) {
		close(s.cancel)
	}
	s.ingress.Unlock()
	if err := lockCoreIngressUntil(ctx, &s.mu); err != nil {
		return s.shutdownDiscarded.Load(), err
	}
	var err error
	if s.conn != nil {
		err = s.conn.Close()
		s.conn = nil
	}
	if atomic.CompareAndSwapInt32(&s.running, 0, 2) {
		close(s.done)
	}
	s.mu.Unlock()
	select {
	case <-s.done:
	case <-ctx.Done():
		return s.shutdownDiscarded.Load(), errors.Join(err, ctx.Err())
	}
	// Producers are fenced and the writer has exited. Count, do not send.
	for {
		select {
		case <-s.queue:
			s.shutdownDiscarded.Add(1)
			atomic.AddUint64(&s.dropped, 1)
			s.delivery.noteDrop()
		default:
			return s.shutdownDiscarded.Load(), err
		}
	}
}

func (s *syslogEngine) deliverQueued(item syslogQueuedLine) {
	if s.closing.Load() {
		s.shutdownDiscarded.Add(1)
		atomic.AddUint64(&s.dropped, 1)
		s.delivery.noteDrop()
		return
	}
	s.mu.Lock()
	cfg := s.cfg.Load()
	generation := s.delivery.current()
	conn := s.conn
	s.mu.Unlock()
	if cfg == nil || !cfg.Enabled || item.cfg != cfg || s.closing.Load() {
		if s.closing.Load() {
			s.shutdownDiscarded.Add(1)
		}
		atomic.AddUint64(&s.dropped, 1)
		s.delivery.noteDrop()
		return
	}
	var failure error
	backingOff := false
	defer func() {
		switch {
		case backingOff:
			// Dropped without an attempt: counted, but neither a success nor a
			// new failure, so the last real failure reason stays visible.
			atomic.AddUint64(&s.dropped, 1)
			s.delivery.noteDrop()
		case failure == nil:
			s.delivery.recordAt(generation, true)
		default:
			s.delivery.fail(generation, failure)
			s.delivery.noteDrop()
			atomic.AddUint64(&s.dropped, 1)
		}
	}()
	if conn == nil {
		s.mu.Lock()
		waiting := time.Now().Before(s.retryAt)
		s.mu.Unlock()
		if waiting {
			// Still backing off: drop without dialling (fail-open) and without
			// logging every line.
			backingOff = true
			return
		}
		c, err := s.dial(*cfg)
		if err != nil {
			failure = err
			s.mu.Lock()
			if cfg != s.cfg.Load() || generation != s.delivery.current() {
				s.mu.Unlock()
				return
			}
			s.dialFailures++
			delay := time.Second << min(s.dialFailures-1, 6)
			if delay > time.Minute {
				delay = time.Minute
			}
			s.retryAt = time.Now().Add(delay)
			first := s.dialFailures == 1
			s.mu.Unlock()
			if first {
				s.log.Warn("syslog dial failed; backing off and dropping lines until the SIEM is reachable", "err", deliveryErrorReason(err))
			}
			return
		}
		s.mu.Lock()
		if cfg != s.cfg.Load() || generation != s.delivery.current() || s.closing.Load() {
			s.mu.Unlock()
			c.Close()
			backingOff = true
			return
		}
		if s.dialFailures > 0 {
			s.log.Info("syslog connection restored", "failed_attempts", s.dialFailures)
		}
		s.dialFailures, s.retryAt = 0, time.Time{}
		s.conn = c
		conn = c
		s.mu.Unlock()
	}

	// TCP/TLS syslog frames are newline-terminated; UDP is a datagram.
	payload := syslogSingleLine(item.line)
	if cfg.Protocol != "udp" {
		payload = item.line + "\n"
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Write([]byte(payload))
	if err == nil && n != len(payload) {
		err = io.ErrShortWrite
	}
	if err != nil {
		failure = err
		s.log.Warn("syslog write failed; will reconnect", "err", deliveryErrorReason(err))
		s.mu.Lock()
		if s.conn == conn {
			s.conn.Close()
			s.conn = nil
		}
		s.mu.Unlock()
		return
	}
}

func (s *syslogEngine) deliveryStats() map[string]any {
	if s == nil {
		return map[string]any{"state": "disabled"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := s.delivery.snapshot(s.snapshotCfg().Enabled, len(s.queue), cap(s.queue), atomic.LoadUint64(&s.dropped))
	stats["receipt_verified"] = false
	stats["external_index_verified"] = false
	stats["counter_scope"] = "process_lifetime_transport_only"
	stats["queue_durable"] = false
	stats["shutdown_discarded_volatile"] = s.shutdownDiscarded.Load()
	stats["ingress_closed"] = s.closing.Load()
	stats["retry_failed_messages"] = false
	// Standard Syslog (UDP, TCP, or TLS) has no application-level delivery or parse receipt.
	stats["delivery_status"] = "UNCONFIRMED"
	if stats["state"] == "last_send_succeeded" {
		stats["state"] = "sent_unconfirmed"
	}
	stats["config_generation"] = s.delivery.current()
	stats["config_token"] = s.delivery.configToken()
	cfg := s.snapshotCfg()
	stats["target"] = fmt.Sprintf("%s://%s", cfg.Protocol, net.JoinHostPort(cfg.Host, fmt.Sprint(cfg.Port)))
	return stats
}

// ── message formatting ──────────────────────────────────────────────────

func (s *syslogEngine) pri(cfg SyslogConfig, severity int) int { return cfg.Facility*8 + severity }

// emit formats and enqueues a message. msgID groups events (WAF, ACCESS, ...).
func (s *syslogEngine) emit(severity int, msgID, msg string) {
	if !s.enabled.Load() {
		return
	}
	cfg := s.cfg.Load()
	if cfg == nil {
		return
	}
	if cfg.MetadataOnly {
		return
	}
	s.emitWithConfig(cfg, severity, msgID, msg)
}

// Syslog headers are single printable ASCII tokens. Reject unsafe tokens as
// NILVALUE rather than letting configuration or hostname forge header fields.
func syslogHeaderToken(value string, limit int) string {
	if len(value) == 0 || len(value) > limit {
		return "-"
	}
	for _, c := range value {
		if c < 33 || c > 126 {
			return "-"
		}
	}
	return value
}

// Escape control and line-separator characters even for callers that supply a
// preformatted message. A single event must never inject another wire frame.
func syslogSingleLine(value string) string {
	var b strings.Builder
	for _, c := range value {
		if unicode.IsControl(c) || c == '\u2028' || c == '\u2029' {
			quoted := strconv.QuoteRuneToASCII(c)
			b.WriteString(quoted[1 : len(quoted)-1])
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func (s *syslogEngine) formatLine(cfg SyslogConfig, severity int, msgID, msg string) string {
	app := cfg.AppName
	if app == "" {
		app = "waf-proxy"
	}
	app = syslogHeaderToken(app, 48)
	host := syslogHeaderToken(s.host, 255)
	msgID = syslogHeaderToken(msgID, 32)
	msg = syslogSingleLine(msg)
	pri := s.pri(cfg, severity)
	if cfg.Format == "rfc3164" {
		return fmt.Sprintf("<%d>%s %s %s: %s", pri, time.Now().Format("Jan _2 15:04:05"), host, app, msg)
	}
	return fmt.Sprintf("<%d>1 %s %s %s %d %s - %s", pri, time.Now().UTC().Format(time.RFC3339), host, app, os.Getpid(), msgID, msg)
}

func (s *syslogEngine) emitWithConfig(cfg *SyslogConfig, severity int, msgID, msg string) {
	s.enqueueWithConfig(cfg, s.formatLine(*cfg, severity, msgID, msg))
}

func kv(pairs ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		if i > 0 {
			b.WriteByte(' ')
		}
		v := pairs[i+1]
		if strings.ContainsAny(v, " \"\\=") || strings.IndexFunc(v, func(c rune) bool {
			return unicode.IsControl(c) || unicode.IsSpace(c)
		}) >= 0 {
			v = strconv.Quote(v)
		}
		fmt.Fprintf(&b, "%s=%s", pairs[i], v)
	}
	return b.String()
}

func sevFromString(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL", "EMERGENCY":
		return sylCrit
	case "ERROR":
		return sylErr
	case "WARNING":
		return sylWarning
	case "NOTICE":
		return sylNotice
	default:
		return sylInfo
	}
}

// ── stream hooks (called from the event sources) ─────────────────────────

func (s *syslogEngine) forwardMatch(m matchRec) {
	if !s.wafEnabled.Load() {
		return
	}
	cfg := s.cfg.Load()
	if cfg == nil {
		return
	}
	if !cfg.Enabled || !cfg.SendWAF {
		return
	}
	if cfg.MetadataOnly {
		s.emitWithConfig(cfg, sevFromString(m.Severity), "WAF", kv("event", "waf_match", "site", maskedSyslogSite(m.Site), "rule_id", fmt.Sprintf("%d", m.RuleID), "phase", fmt.Sprintf("%d", m.Phase)))
		return
	}
	pairs := []string{
		"event", "waf_match", "site", m.Site, "client", m.Client,
		"rule_id", fmt.Sprintf("%d", m.RuleID), "severity", m.Severity,
		"phase", fmt.Sprintf("%d", m.Phase), "uri", m.URI, "msg", m.Msg,
	}
	if cfg.IncludeMatchData && m.Data != "" {
		d := m.Data
		if len(d) > 200 {
			d = d[:200]
		}
		pairs = append(pairs, "data", d)
	}
	s.emitWithConfig(cfg, sevFromString(m.Severity), "WAF", kv(pairs...))
}

func (s *syslogEngine) forwardAccess(a accessRec) {
	if !s.accessEnabled.Load() {
		return
	}
	cfg := s.cfg.Load()
	if cfg == nil {
		return
	}
	if !cfg.Enabled || !cfg.SendAccess {
		return
	}
	sev := sylInfo
	if a.Status >= 500 {
		sev = sylErr
	} else if a.Status >= 400 {
		sev = sylWarning
	}
	if cfg.MetadataOnly {
		pairs := []string{"event", "access", "site", maskedSyslogSite(a.Site), "method", auditSearchMethod(a.Method), "status", fmt.Sprintf("%d", a.Status)}
		s.emitWithConfig(cfg, sev, "ACCESS", kv(append(pairs, syslogAccessCorrelation(a.Audit)...)...))
		return
	}
	pairs := []string{"event", "access", "site", a.Site, "client", a.Client,
		"method", a.Method, "path", a.Path, "status", fmt.Sprintf("%d", a.Status)}
	s.emitWithConfig(cfg, sev, "ACCESS", kv(append(pairs, syslogAccessCorrelation(a.Audit)...)...))
}

func (s *syslogEngine) forwardAudit(eventID, user, action, detail string) {
	if !s.auditEnabled.Load() {
		return
	}
	cfg := s.cfg.Load()
	if cfg == nil {
		return
	}
	if !cfg.Enabled || !cfg.SendAudit {
		return
	}
	if cfg.MetadataOnly {
		s.emitWithConfig(cfg, sylNotice, "AUDIT", kv(s.withNode("event", "audit", "event_id", maskedSyslogID(eventID))...))
		return
	}
	s.emitWithConfig(cfg, sylNotice, "AUDIT", kv(s.withNode("event", "audit", "event_id", eventID, "user", user, "action", action, "detail", detail)...))
}

func (s *syslogEngine) forwardHSMAudit(e hsm.AuditEvent) {
	if !s.auditEnabled.Load() {
		return
	}
	cfg := s.cfg.Load()
	if cfg == nil {
		return
	}
	if !cfg.Enabled || !cfg.SendAudit {
		return
	}
	if cfg.MetadataOnly {
		s.emitWithConfig(cfg, sylNotice, "AUDIT", kv("event", "hsm"))
		return
	}
	// Deliberately limited to the approved HSM evidence fields.
	s.emitWithConfig(cfg, sylNotice, "AUDIT", kv(
		"event", "hsm",
		"provider", e.Provider,
		"slot", e.Slot,
		"key_reference", e.KeyReference,
		"operation", e.Operation,
		"result", e.Result,
	))
}

func (s *syslogEngine) forwardNotify(eventID, level, kind, title, body string, ctx *notificationContext) {
	if !s.notifyEnabled.Load() {
		return
	}
	cfg := s.cfg.Load()
	if cfg == nil {
		return
	}
	if !cfg.Enabled || !cfg.SendNotify {
		return
	}
	sev := sylNotice
	switch level {
	case "alert":
		sev = sylAlert
	case "warn":
		sev = sylWarning
	}
	if cfg.MetadataOnly {
		pairs := []string{"event", "notify", "event_id", maskedSyslogID(eventID)}
		if kind == notifyAttack && ctx != nil {
			pairs = append(pairs, "site", maskedSyslogSite(ctx.Site), "incident_id", maskedSyslogID(ctx.IncidentID))
		}
		s.emitWithConfig(cfg, sev, "NOTIFY", kv(s.withNode(pairs...)...))
		return
	}
	pairs := []string{"event", "notify", "event_id", eventID, "kind", kind, "title", title, "detail", body}
	s.emitWithConfig(cfg, sev, "NOTIFY", kv(s.withNode(append(pairs, syslogIncidentCorrelation(kind, ctx)...)...)...))
}

// test sends a single message immediately (synchronously) to validate config.
func (s *syslogEngine) test() error {
	return s.testForGeneration(nil)
}

func (s *syslogEngine) testForGeneration(expected *uint64) error {
	return s.testForTarget(expected, "")
}

func (s *syslogEngine) testForTarget(expected *uint64, token string) error {
	s.mu.Lock()
	if s.closing.Load() {
		s.mu.Unlock()
		return errors.New("syslog shutting down")
	}
	cfg := s.snapshotCfg()
	generation := s.delivery.current()
	currentToken := s.delivery.configToken()
	s.mu.Unlock()
	if token != "" && token != currentToken {
		return errDeliveryConfigChanged
	}
	if expected != nil && *expected != generation {
		return errDeliveryConfigChanged
	}
	if !cfg.Enabled {
		return fmt.Errorf("syslog is disabled — enable and Apply first")
	}
	var failure error
	defer func() {
		if failure == nil {
			s.delivery.recordAt(generation, true)
		} else {
			s.delivery.fail(generation, failure)
		}
	}()
	conn, err := s.dial(cfg)
	if err != nil {
		failure = err
		return err
	}
	defer conn.Close()
	// Recheck the exact target after dialing; serialize the test write with
	// configuration changes. Do not report a stale target as current.
	s.mu.Lock()
	defer s.mu.Unlock()
	if generation != s.delivery.current() || currentToken != s.delivery.configToken() || cfg != s.snapshotCfg() || s.closing.Load() {
		failure = errDeliveryConfigChanged
		return failure
	}
	line := s.formatLine(cfg, sylInfo, "TEST", kv("event", "test", "msg", "waf-proxy syslog test message"))
	if cfg.Protocol != "udp" {
		line += "\n"
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Write([]byte(line))
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	failure = err
	return err
}

// Metadata-only export permits configured, simple site labels and canonical IDs;
// it never copies arbitrary URI, match text, actor, IP or notification content.
func maskedSyslogSite(site string) string {
	if len(site) == 0 || len(site) > 128 {
		return ""
	}
	for _, c := range site {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return ""
		}
	}
	return site
}
func maskedSyslogID(id string) string {
	if validDeliveryEventID(id) {
		return id
	}
	return ""
}

// withNode adds the HA node ID to an audit or alert line when one is set.
func (s *syslogEngine) withNode(pairs ...string) []string {
	if id := callNode(s.node); id != "" {
		return append(pairs, "node", id)
	}
	return pairs
}

package main

// Notifications.
//
// A bounded in-memory console ring of noteworthy events (learner suggestions,
// AI blocks, pool member down, config sync results, peer state changes). Each
// is surfaced in the console bell and optionally POSTed to a webhook
// (Slack/Teams/generic JSON). Some carry an "apply" action payload so the
// operator can act on them with one click — nothing is ever auto-applied.
//
// The console/action ring is process-local. Production webhook delivery uses a
// bounded disk outbox; ingress is best-effort until durable admission.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type NotifyConfig struct {
	WebhookURL          string `json:"webhook_url,omitempty"`
	WebhookKind         string `json:"webhook_kind,omitempty"`  // slack | generic | siem
	ClearWebhook        bool   `json:"clear_webhook,omitempty"` // draft intent, consumed on Apply; never HA-shared
	WebhookAllowHTTP    bool   `json:"webhook_allow_http,omitempty"`
	WebhookAllowPrivate bool   `json:"webhook_allow_private,omitempty"`
	// WebhookProxyURL is an optional egress proxy (http:// or https://, no
	// credentials) for networks that reach chat or ticketing services only
	// through a proxy. Environment proxy variables are never used.
	WebhookProxyURL     string `json:"webhook_proxy_url,omitempty"`
	DurableIngress      bool   `json:"durable_ingress,omitempty"`       // opt-in synchronous outbox admission; default volatile queue
	WebhookProxyTrusted bool   `json:"webhook_proxy_trusted,omitempty"` // explicit operator trust of proxy-side DNS and destination policy
	OnAttack            bool   `json:"on_attack"`
	AttackThreshold     int    `json:"attack_threshold,omitempty"`
	AttackWindowSeconds int    `json:"attack_window_seconds,omitempty"`
	AttackMinSeverity   string `json:"attack_min_severity,omitempty"`
	// event toggles
	OnSuggestion bool `json:"on_suggestion"`
	OnAIBlock    bool `json:"on_ai_block"`
	OnMemberDown bool `json:"on_member_down"`
	OnSync       bool `json:"on_sync"`
	OnPeer       bool `json:"on_peer"`
}

func redactNotifySecrets(c Config) Config {
	if c.Notify.WebhookURL != "" {
		c.Notify.WebhookURL = ""
	}
	return c
}

func preserveNotifySecrets(cur Config, next *Config) {
	if next == nil {
		return
	}
	if next.Notify.ClearWebhook {
		next.Notify.WebhookURL = ""
		return
	}
	if strings.TrimSpace(next.Notify.WebhookURL) == "" {
		next.Notify.WebhookURL = cur.Notify.WebhookURL
	}
}

func defaultNotifyConfig() NotifyConfig {
	return NotifyConfig{
		WebhookKind: "slack",
		OnAttack:    true, AttackThreshold: 10, AttackWindowSeconds: 60, AttackMinSeverity: "CRITICAL",
		OnSuggestion: true, OnAIBlock: true, OnMemberDown: true, OnSync: true, OnPeer: true,
	}
}

// notification kinds
const (
	notifySuggestion = "suggestion"
	notifyAIBlock    = "ai_block"
	notifyMemberDown = "member_down"
	notifySync       = "sync"
	notifyPeer       = "peer"
	notifyInfo       = "info"
	notifyAttack     = "attack"
)

// Local producer admission evidence only. A committed admission is not a
// transport result, receiver acknowledgement, or promise of indefinite retention.
type eventAdmission string

const (
	admissionNotApplicable eventAdmission = "not_applicable"
	admissionNotConfigured eventAdmission = "not_configured"
	admissionPending       eventAdmission = "admission_in_progress"
	admissionVolatile      eventAdmission = "volatile_queued"
	admissionCommitted     eventAdmission = "durably_admitted"
	admissionRefused       eventAdmission = "refused"
	admissionUncertain     eventAdmission = "commit_uncertain"
)

type notification struct {
	WebhookLocalOutcome string               `json:"webhook_local_outcome,omitempty"` // retained snapshot only, never an external ACK
	WebhookAdmission    eventAdmission       `json:"webhook_admission,omitempty"`
	HistoryAdmission    eventAdmission       `json:"history_admission,omitempty"`
	EventID             string               `json:"event_id,omitempty"`
	ID                  int64                `json:"id"`
	Time                string               `json:"time"`
	Kind                string               `json:"kind"`
	Level               string               `json:"level"` // info | warn | alert
	Title               string               `json:"title"`
	Body                string               `json:"body"`
	Read                bool                 `json:"read"`
	Handled             bool                 `json:"handled"`
	Context             *notificationContext `json:"context,omitempty"`
	SIEM                *siemExportEvent     `json:"-"`
	Action              string               `json:"action,omitempty"` // e.g. "apply_exclusion"
	Payload             map[string]any       `json:"payload,omitempty"`
	Node                string               `json:"node,omitempty"` // HA node that raised the alert
}

type webhookJob struct {
	created time.Time
	url     string
	kind    string
	item    notification
	policy  NotifyConfig
}

const notificationDedupeMax = 4096

type notifier struct {
	securityHistory           *securityHistory
	incidentRecovery          bool
	incidentFenced            bool
	incidentRefused           uint64
	incidentStore             *incidentStore
	incidentEpoch             *auditScopeEpoch
	incidentSites             map[string]string
	mu                        sync.Mutex
	cfg                       NotifyConfig
	items                     []notification
	nextID                    int64
	cap                       int
	log                       *slog.Logger
	webhookQ                  chan webhookJob
	webhookDropped            uint64
	webhookAdmissionUncertain uint64
	delivery                  deliveryHealth
	attacks                   map[string]*attackWindow
	attackOn                  atomic.Bool // fast path: skip the notifier lock when attack alerts are off

	// dedupe map + optional external sink (e.g. syslog)
	dedupe            map[string]time.Time
	sink              func(eventID, level, kind, title, body string, ctx *notificationContext)
	node              func() string // HA node ID for alerts; set once at startup
	durableMode       bool
	outbox            *notificationOutbox
	outboxOpenError   string
	ingressMu         sync.Mutex
	ingressClosed     bool
	outboxStop        chan struct{}
	outboxDone        chan struct{}
	outboxShutdownErr error // published before outboxDone closes
	queuedAdmission   queuedAdmissionAccounting
}

func newNotifierBase(log *slog.Logger) *notifier {
	n := &notifier{
		cfg:      defaultNotifyConfig(),
		cap:      200,
		log:      log,
		dedupe:   map[string]time.Time{},
		webhookQ: make(chan webhookJob, 256),
		attacks:  make(map[string]*attackWindow),
	}
	return n
}

// In-memory constructor retained for isolated tests. Production must use the
// persistent constructor and never silently fall back on storage errors.
func newNotifier(log *slog.Logger) *notifier {
	n := newNotifierBase(log)
	for i := 0; i < 2; i++ {
		go n.webhookWorker()
	}
	return n
}
func newPersistentNotifier(log *slog.Logger, dir string) *notifier {
	n := newNotifierBase(log)
	n.durableMode = true
	o, err := openNotificationOutbox(dir)
	if err != nil {
		n.outboxOpenError = deliveryStorageReason(err)
		log.Error("notification outbox unavailable; webhook admission refused", "reason", n.outboxOpenError)
		return n
	}
	n.outbox = o
	n.outboxStop = make(chan struct{})
	n.outboxDone = make(chan struct{})
	go n.outboxWorker()
	return n
}
func (n *notifier) noteWebhookDrop(reason string) {
	atomic.AddUint64(&n.webhookDropped, 1)
	n.delivery.fail(n.delivery.current(), errors.New(reason))
	n.delivery.noteDrop()
}

// Update only the existing process-local row, never resurrect a dismissed or
// evicted notification. The local sequence also isolates entropy failures.
func (n *notifier) updateWebhookAdmission(item notification, value eventAdmission, onlyPending bool) {
	if item.ID <= 0 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for i := range n.items {
		row := &n.items[i]
		if row.ID == item.ID && row.EventID == item.EventID {
			if !onlyPending || row.WebhookAdmission == admissionPending {
				row.WebhookAdmission = value
			}
			return
		}
	}
}

func (n *notifier) updateHistoryAdmission(item notification, value eventAdmission, onlyPending bool) {
	if item.ID <= 0 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for i := range n.items {
		row := &n.items[i]
		if row.ID == item.ID && row.EventID == item.EventID {
			// A fast worker can finish before the initial queue result is
			// returned. Do not regress a terminal admission or replace it.
			if row.HistoryAdmission == admissionPending || (!onlyPending && row.HistoryAdmission == admissionVolatile) {
				row.HistoryAdmission = value
			}
			return
		}
	}
}

func (n *notifier) enqueueWebhook(job webhookJob) {
	result := admissionPending
	synchronousAttempt := false
	if n.durableMode {
		defer func() { n.queuedAdmission.recordOffer(result, synchronousAttempt) }()
	}
	if job.kind == "siem" {
		e := siemEventFor(job.item, job.created)
		job.item.SIEM = &e
		job.item.Title, job.item.Body = "", ""
	}
	if job.policy.DurableIngress && (!n.durableMode || n.outbox == nil) {
		n.noteWebhookDrop("durable ingress unavailable")
		result = admissionRefused
		n.updateWebhookAdmission(job.item, admissionRefused, false)
		return
	}
	if n.durableMode {
		// Only the actual outbound projection is retained in ingress, not UI actions.
		job.item.Payload = nil
		job.item.Context = nil
		job.item.Action = ""
		if n.outbox == nil || !validDeliveryEventID(job.item.EventID) || len(job.item.Title)+len(job.item.Body)+len(job.item.Kind)+len(job.item.Level)+len(job.item.Time) > outboxItemBytes {
			n.noteWebhookDrop("outbox unavailable or oversized event")
			result = admissionRefused
			n.updateWebhookAdmission(job.item, admissionRefused, false)
			return
		}
		job.item.Title = strings.Clone(job.item.Title)
		job.item.Body = strings.Clone(job.item.Body)
		job.item.Level = strings.Clone(job.item.Level)
		job.item.Kind = strings.Clone(job.item.Kind)
		job.item.Time = strings.Clone(job.item.Time)
		if job.policy.DurableIngress {
			if !n.ingressMu.TryLock() {
				n.noteWebhookDrop("durable ingress busy")
				result = admissionRefused
				n.updateWebhookAdmission(job.item, admissionRefused, false)
				return
			}
		} else {
			n.ingressMu.Lock()
		}
		defer n.ingressMu.Unlock()
		if n.ingressClosed {
			n.noteWebhookDrop("outbox shutting down")
			result = admissionRefused
			n.updateWebhookAdmission(job.item, admissionRefused, false)
			return
		}
		if job.policy.DurableIngress {
			// Explicit opt-in: commit before returning from this admission path.
			// Failed commits are drops, not durable admissions. Existing sender only.
			synchronousAttempt = true
			result = n.admitOutbox(job)
			return
		}
	}
	select {
	case n.webhookQ <- job:
		result = admissionVolatile
		if n.durableMode {
			n.queuedAdmission.accepted.Add(1)
		}
		// A fast admission worker may already have recorded a terminal admission result.
		n.updateWebhookAdmission(job.item, admissionVolatile, true)
	default:
		n.noteWebhookDrop("delivery queue full")
		result = admissionRefused
		n.updateWebhookAdmission(job.item, admissionRefused, false)
	}
}

func (n *notifier) admitOutbox(job webhookJob) eventAdmission {
	r, err := outboxRecordFor(job, job.created)
	if err == nil {
		if job.policy.DurableIngress {
			err = n.outbox.tryAppend(r)
		} else {
			err = n.outbox.append(r)
		}
	}
	if errors.Is(err, errOutboxCommitUncertain) {
		atomic.AddUint64(&n.webhookAdmissionUncertain, 1)
		n.delivery.fail(n.delivery.current(), err)
		n.log.Warn("persistent outbox admission uncertain", "event_id", job.item.EventID)
		n.updateWebhookAdmission(job.item, admissionUncertain, false)
		return admissionUncertain
	}
	if err != nil {
		n.noteWebhookDrop("persistent outbox admission failed")
		n.log.Warn("persistent outbox admission refused", "event_id", job.item.EventID)
		n.updateWebhookAdmission(job.item, admissionRefused, false)
		return admissionRefused
	}
	n.updateWebhookAdmission(job.item, admissionCommitted, false)
	return admissionCommitted
}
func (n *notifier) deliverOutbox(now time.Time) {
	n.mu.Lock()
	cfg := n.cfg
	generation := n.delivery.current()
	n.mu.Unlock()
	digest := ""
	if cfg.WebhookURL != "" {
		digest = webhookPolicyDigest(cfg)
	}
	r, ok, err := n.outbox.pick(now, digest)
	if err != nil {
		// Storage state is separately exposed; this is not a network attempt.
		return
	}
	if !ok {
		return
	}
	n.mu.Lock()
	current := n.cfg == cfg && n.delivery.current() == generation
	n.mu.Unlock()
	if !current {
		return
	}
	item := notification{EventID: r.EventID, Time: r.Time, Kind: r.Kind, Level: r.Level, Title: r.Title, Body: r.Body, SIEM: r.SIEM, Node: r.Node}
	var receipt *siemReceipt
	var retry bool
	if cfg.WebhookKind == "siem" && r.SIEM == nil {
		err = errors.New("legacy record missing SIEM projection")
	} else {
		retry, err = n.sendWebhookWithReceipt(cfg.WebhookURL, cfg.WebhookKind, item, cfg, &receipt, generation)
	}
	if e := n.outbox.completeWithReceipt(r.EventID, time.Now().UTC(), retry, err, receipt); e != nil {
		n.delivery.fail(generation, errors.New("outbox acknowledgement commit failed"))
		n.log.Error("outbox acknowledgement commit failed; delivery stopped", "event_id", r.EventID)
	} else if err != nil && !retry {
		n.delivery.noteDrop()
		n.log.Warn("outbox terminal refusal", "event_id", r.EventID)
	}
}
func (n *notifier) outboxWorker() {
	// One storage admission worker and one sender. They share a short-lived
	// state lock for commits, but no network operation holds that lock.
	defer close(n.outboxDone)
	defer n.queuedAdmission.finished.Store(true)
	defer func() { n.outboxShutdownErr = n.outbox.finish() }()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-n.outboxStop:
				for {
					select {
					case job := <-n.webhookQ:
						n.queuedAdmission.record(n.admitOutbox(job))
					default:
						return
					}
				}
			default:
			}
			select {
			case <-n.outboxStop:
				continue
			case job := <-n.webhookQ:
				n.queuedAdmission.record(n.admitOutbox(job))
			}
		}
	}()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	defer wg.Wait()
	for {
		select {
		case <-n.outboxStop:
			return
		default:
		}
		select {
		case <-n.outboxStop:
			return
		case <-t.C:
			n.deliverOutbox(time.Now().UTC())
		}
	}
}
func (n *notifier) stopOutbox(ctx context.Context) error {
	if n.outbox == nil {
		if n.durableMode {
			return errors.New("persistent outbox unavailable at shutdown")
		}
		return nil
	}
	if err := lockCoreIngressUntil(ctx, &n.ingressMu); err != nil {
		return err
	}
	if !n.ingressClosed {
		n.ingressClosed = true
		close(n.outboxStop)
	}
	n.ingressMu.Unlock()
	select {
	case <-n.outboxDone:
		return errors.Join(n.queuedAdmission.drainResult(), n.outboxShutdownErr)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (n *notifier) configure(c NotifyConfig) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.incidentRecovery {
		n.fenceIncidentRecovery()
	}
	if c != n.cfg {
		n.delivery.invalidate()
		n.attacks = make(map[string]*attackWindow)
	}
	n.attackOn.Store(c.OnAttack)
	n.cfg = c
}

func (n *notifier) enabledFor(kind string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch kind {
	case notifyAttack:
		return n.cfg.OnAttack
	case notifySuggestion:
		return n.cfg.OnSuggestion
	case notifyAIBlock:
		return n.cfg.OnAIBlock
	case notifyMemberDown:
		return n.cfg.OnMemberDown
	case notifySync:
		return n.cfg.OnSync
	case notifyPeer:
		return n.cfg.OnPeer
	}
	return true
}

// push adds a notification (respecting per-kind toggles and a dedupe window)
// and fires the webhook asynchronously.
func (n *notifier) push(kind, level, title, body, dedupeKey string, action string, payload map[string]any) {
	n.pushContext(kind, level, title, body, dedupeKey, action, payload, nil)
}

type notificationContext struct {
	IncidentID string    `json:"incident_id,omitempty"`
	Site       string    `json:"site"`
	Kind       string    `json:"kind"`
	StartedAt  time.Time `json:"started_at"`
	EndedAt    time.Time `json:"ended_at"`
}

func (n *notifier) pushContext(kind, level, title, body, dedupeKey string, action string, payload map[string]any, ctx *notificationContext) {
	n.pushContextBound(kind, level, title, body, dedupeKey, action, payload, ctx, nil)
}

func (n *notifier) pushContextBound(kind, level, title, body, dedupeKey, action string, payload map[string]any, ctx *notificationContext, epoch *auditScopeEpoch) {
	if !n.enabledFor(kind) {
		return
	}
	n.mu.Lock()
	if epoch != nil && (n.incidentEpoch != epoch || !n.cfg.OnAttack) {
		n.mu.Unlock()
		return
	}
	if dedupeKey != "" {
		now := time.Now()
		if exp, ok := n.dedupe[dedupeKey]; ok && now.Before(exp) {
			n.mu.Unlock()
			return
		}
		// Dedupe is convenience state, not notification authority. Prune expired
		// keys and cap retained identities so attacker-controlled IP/path churn
		// cannot grow the process indefinitely. At saturation we still emit the
		// notification; we simply stop remembering additional dedupe keys.
		for key, exp := range n.dedupe {
			if !now.Before(exp) {
				delete(n.dedupe, key)
			}
		}
		if len(n.dedupe) < notificationDedupeMax {
			n.dedupe[dedupeKey] = now.Add(60 * time.Second)
		}
	}
	n.nextID++
	eventID, _ := newDeliveryEventID()
	created := time.Now().UTC()
	item := notification{
		EventID: eventID,
		ID:      n.nextID, Time: time.Now().Format("15:04:05"), Kind: kind, Level: level,
		Title: title, Body: body, Action: action, Payload: payload,
		Context:          ctx,
		WebhookAdmission: admissionNotConfigured,
		HistoryAdmission: admissionNotApplicable,
		Node:             callNode(n.node),
	}
	if n.cfg.WebhookURL != "" {
		item.WebhookAdmission = admissionPending
	}
	if kind == notifyAttack && ctx != nil {
		item.HistoryAdmission = admissionPending
	}
	n.items = append(n.items, item)
	if len(n.items) > n.cap {
		n.items = n.items[len(n.items)-n.cap:]
	}
	hook := n.cfg.WebhookURL
	kindHook := n.cfg.WebhookKind
	policy := n.cfg
	sink := n.sink
	n.mu.Unlock()

	if item.HistoryAdmission == admissionPending {
		// Retain only the two identifiers, not the notification payload or
		// context, in the bounded history queue. Synchronous admission and
		// queue rejection return directly; only queued batches complete later.
		identity := notification{ID: item.ID, EventID: item.EventID}
		result := n.securityHistory.recordNotification(item, func(value eventAdmission) {
			n.updateHistoryAdmission(identity, value, false)
		})
		n.updateHistoryAdmission(identity, result, true)
	}
	if sink != nil {
		sink(eventID, level, kind, title, body, ctx)
	}
	if hook != "" {
		n.enqueueWebhook(webhookJob{created: created, url: hook, kind: kindHook, item: item, policy: policy})
	}
}

func (n *notifier) webhookWorker() {
	for job := range n.webhookQ {
		n.mu.Lock()
		current := n.cfg == job.policy
		generation := n.delivery.current()
		n.mu.Unlock()
		if !current {
			// Queued under settings that have since changed: discarded on purpose,
			// counted, but not flagged against the new settings.
			atomic.AddUint64(&n.webhookDropped, 1)
			continue
		}
		for attempt := 0; attempt < 3; attempt++ {
			n.mu.Lock()
			current = n.cfg == job.policy
			n.mu.Unlock()
			if !current {
				atomic.AddUint64(&n.webhookDropped, 1)
				break
			}
			retry, err := n.sendWebhook(job.url, job.kind, job.item, job.policy, generation)
			if err == nil || !retry {
				break
			}
			time.Sleep(time.Duration(1<<attempt) * 250 * time.Millisecond)
		}
	}
}

func (n *notifier) sendWebhook(url, kind string, item notification, policy NotifyConfig, versions ...uint64) (bool, error) {
	return n.sendWebhookWithReceipt(url, kind, item, policy, nil, versions...)
}
func (n *notifier) sendWebhookWithReceipt(url, kind string, item notification, policy NotifyConfig, receipt **siemReceipt, versions ...uint64) (retry bool, err error) {
	if receipt != nil {
		*receipt = nil
	}
	generation := n.delivery.current()
	if len(versions) > 0 {
		generation = versions[0]
	}
	defer func() {
		if err == nil {
			n.delivery.recordAt(generation, true)
		} else {
			n.delivery.fail(generation, err)
		}
	}()
	if err := validateWebhookURL(url, policy); err != nil {
		return false, err
	}
	if policy.WebhookProxyURL != "" && (!policy.WebhookProxyTrusted || validateWebhookProxyURL(policy.WebhookProxyURL) != nil) {
		return false, errors.New("trusted egress proxy approval required")
	}
	if kind == "siem" {
		if policy.WebhookKind != "siem" {
			return false, errors.New("SIEM export policy mismatch")
		}
		if err := validateSIEMDestination(url, policy); err != nil {
			return false, err
		}
	}
	if item.EventID == "" {
		item.EventID, err = newDeliveryEventID()
		if err != nil {
			return false, errors.New("event ID unavailable")
		}
	}
	if !validDeliveryEventID(item.EventID) {
		return false, errors.New("invalid event ID")
	}
	var payload any
	text := "[" + item.Level + "] " + item.Title + " — " + item.Body
	if item.Node != "" {
		text += "\nNode: " + item.Node
	}
	if kind == "siem" {
		if item.SIEM == nil {
			// Test/isolated notifier path. Durable production jobs carry the
			// immutable projection created at admission.
			e := siemEventFor(item, time.Now().UTC())
			item.SIEM = &e
		}
		if !item.SIEM.valid() || item.SIEM.EventID != item.EventID {
			return false, errors.New("invalid SIEM export event")
		}
		payload = item.SIEM
	} else if kind == "slack" {
		payload = map[string]any{"text": text + "\nEvent ID: " + item.EventID}
	} else {
		payload = map[string]any{
			"level": item.Level, "kind": item.Kind, "title": item.Title,
			"body": item.Body, "time": item.Time, "event_id": item.EventID,
		}
		if item.Node != "" {
			payload.(map[string]any)["node"] = item.Node
		}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return false, errors.New("webhook payload encoding failed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return false, errors.New("webhook request creation failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", item.EventID)
	if kind == "siem" {
		req.Header.Set("X-WAF-Payload-SHA256", siemDigest(b))
	}
	client, transport := webhookClient(policy)
	defer transport.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		n.log.Warn("notify webhook failed") // URL/query may contain credentials.
		return true, errors.New("webhook transport failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if kind == "siem" {
			r, e := readSIEMReceipt(resp, item.EventID, b)
			if e != nil {
				return true, errSIEMReceipt
			}
			if receipt != nil {
				*receipt = &r
			}
		}
		return false, nil
	}
	err = fmt.Errorf("webhook HTTP %d", resp.StatusCode)
	n.log.Warn("notify webhook rejected", "status", resp.StatusCode)
	return resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500, err
}

func (n *notifier) list(limit int) []notification {
	n.mu.Lock()
	defer n.mu.Unlock()
	total := len(n.items)
	if limit <= 0 || limit > total {
		limit = total
	}
	out := make([]notification, limit)
	for i := 0; i < limit; i++ {
		out[i] = n.items[total-1-i] // newest first
	}
	return out
}

// Console projection: a bounded observation of the existing outbox, not a new
// ledger. Missing/evicted evidence and lock contention cannot imply delivery.
// Do not hold n.mu while acquiring the outbox lock.
func (n *notifier) listWithLocalOutcomes(limit int) []notification {
	items := n.list(limit)
	if !n.durableMode || n.outbox == nil {
		for i := range items {
			items[i].WebhookLocalOutcome = "unavailable"
		}
		return items
	}
	o := n.outbox
	if !o.mu.TryLock() {
		for i := range items {
			items[i].WebhookLocalOutcome = "unobserved"
		}
		return items
	}
	defer o.mu.Unlock()
	if !o.committedSnapshotObserved() {
		for i := range items {
			items[i].WebhookLocalOutcome = "unavailable"
		}
		return items
	}
	byID := make(map[string]string, len(o.state.Records)+len(o.state.Recent))
	for _, r := range o.state.Records {
		byID[r.EventID] = "durable_pending"
	}
	for _, r := range o.state.Recent {
		byID[r.EventID] = r.Status
	}
	for i := range items {
		v, ok := byID[items[i].EventID]
		if !ok {
			v = "no_retained_evidence"
		}
		items[i].WebhookLocalOutcome = v
	}
	return items
}

func (n *notifier) retainedDeliveryView() map[string]any {
	if n == nil || !n.durableMode || n.outbox == nil {
		return map[string]any{"state": "unavailable", "external_receipt_verified": false}
	}
	n.mu.Lock()
	cfg := n.cfg
	n.mu.Unlock()
	policy := ""
	if cfg.WebhookURL != "" {
		policy = webhookPolicyDigest(cfg)
	}
	return n.outbox.retainedDeliveryView(policy)
}

func (n *notifier) unreadCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := 0
	for _, it := range n.items {
		if !it.Read {
			c++
		}
	}
	return c
}

func (n *notifier) webhookDeliveryStats() map[string]any {
	if n == nil || n.webhookQ == nil {
		return map[string]any{"queue_depth": 0, "queue_capacity": 0, "dropped": uint64(0)}
	}
	n.mu.Lock()
	cfg := n.cfg
	enabled := cfg.WebhookURL != ""
	incidentStatus := "process_local"
	if n.incidentRecovery {
		incidentStatus = "ready"
		if n.incidentFenced {
			incidentStatus = "degraded_process_local"
		} else if n.incidentStore == nil || !n.incidentStore.check() {
			// Read-only observation: do not clear or adopt any checkpoint,
			// and do not report that runtime has already entered fallback.
			incidentStatus = "custody_unconfirmed"
		}
	}
	incidentRefused := n.incidentRefused
	n.mu.Unlock()
	stats := n.delivery.snapshot(enabled, len(n.webhookQ), cap(n.webhookQ), atomic.LoadUint64(&n.webhookDropped))
	stats["config_generation"] = n.delivery.current()
	stats["config_token"] = n.delivery.configToken()
	stats["receipt_verified"] = false
	stats["active_incident_recovery"] = incidentStatus
	stats["active_incident_refused_observations"] = incidentRefused
	if n.durableMode {
		stats["volatile_queue_admission"] = n.queuedAdmission.view()
		stats["ingress_durability"] = "volatile_queue_until_outbox_commit"
		if cfg.DurableIngress {
			stats["ingress_durability"] = "synchronous_commit_or_refusal_or_uncertainty"
		}
		stats["ingress_exactly_once"] = false
		stats["ingress_admission_uncertain_process_local"] = atomic.LoadUint64(&n.webhookAdmissionUncertain)
		stats["outbox"] = map[string]any{"state": "storage_error", "last_error": n.outboxOpenError, "receipt_verified": false}
		if n.outbox != nil {
			digest := ""
			if enabled {
				digest = webhookPolicyDigest(cfg)
			}
			stats["outbox"] = n.outbox.stats(digest)
		}
	}
	return stats
}

func (n *notifier) markHandled(id int64) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i := range n.items {
		if n.items[i].ID == id {
			n.items[i].Handled = true
			n.items[i].Read = true
			return true
		}
	}
	return false
}

func (n *notifier) markRead(id int64, all bool) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	matched := 0
	for i := range n.items {
		if all || n.items[i].ID == id {
			n.items[i].Read = true
			matched++
		}
	}
	return matched
}

func (n *notifier) dismiss(id int64, all bool) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	before := len(n.items)
	if all {
		n.items = nil
		return before
	}
	out := n.items[:0]
	for _, it := range n.items {
		if it.ID != id {
			out = append(out, it)
		}
	}
	n.items = out
	return before - len(out)
}

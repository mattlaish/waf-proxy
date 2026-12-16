package main

import (
	"encoding/hex"
	"net/http"
	"sort"
	"time"
)

// E09.2: observation only. Fixed, versioned thresholds suggest manual review;
// they are not calibrated attack probabilities or inputs to enforcement.
const riskMaxRows = 1024
const riskBucket = 10 * time.Second
const riskBucketCount = int(signalWindow / riskBucket)
const riskRuleVersion = "e092-observation-v1"

type riskMetrics struct {
	Requests       uint32 `json:"requests"`
	Peak10s        uint32 `json:"peak_10s"`
	FirstSecond    int    `json:"first_second"`
	LastSecond     int    `json:"last_second"`
	LoginSuccess   uint32 `json:"login_success"`
	LoginFailure   uint32 `json:"login_failure"`
	LoginUnknown   uint32 `json:"login_unknown"`
	SourceChanges  uint32 `json:"source_changes"`
	SessionChanges uint32 `json:"session_changes"`
	MissingSource  uint32 `json:"missing_source"`
	MissingSession uint32 `json:"missing_session"`
	Saturated      bool   `json:"counter_saturated"`
}

type riskCounter struct {
	riskMetrics
	buckets                   [riskBucketCount]uint32
	lastSource, lastSession   string
	serial, sessionGeneration uint64
}

type riskWindowState struct {
	site                                                        riskCounter
	rows                                                        map[string]*riskCounter
	unlinked, dropped, expiredLogin, unlinkedLogin, deletedRows uint32
	nextSerial                                                  uint64
	saturated                                                   bool
}

func riskIncrement(n *uint32, saturated *bool) {
	if *n == ^uint32(0) {
		*saturated = true
		return
	}
	*n++
}

func (c *riskCounter) observe(now, start time.Time, source string, trackSource bool) {
	// Quantized time is relative to the current epoch. No raw wall-clock event
	// history. Out-of-order arrival stays in its observed time bucket.
	second := int(now.Sub(start) / time.Second)
	if second < 0 {
		second = 0
	}
	if second >= int(signalWindow/time.Second) {
		second = int(signalWindow/time.Second) - 1
	}
	if c.Requests == 0 || second < c.FirstSecond {
		c.FirstSecond = second
	}
	if second > c.LastSecond {
		c.LastSecond = second
	}
	riskIncrement(&c.Requests, &c.Saturated)
	i := second / int(riskBucket/time.Second)
	riskIncrement(&c.buckets[i], &c.Saturated)
	if c.buckets[i] > c.Peak10s {
		c.Peak10s = c.buckets[i]
	}
	if !trackSource {
		return
	}
	if source == "" {
		riskIncrement(&c.MissingSource, &c.Saturated)
	} else if c.lastSource != "" && c.lastSource != source {
		riskIncrement(&c.SourceChanges, &c.Saturated)
	}
	// Unknown samples break adjacency, not a source transition.
	c.lastSource = source
}
func (c *riskCounter) login(outcome, session string, generation uint64, trackSession bool) {
	switch outcome {
	case "SUCCESS":
		riskIncrement(&c.LoginSuccess, &c.Saturated)
	case "FAILURE":
		riskIncrement(&c.LoginFailure, &c.Saturated)
	default:
		riskIncrement(&c.LoginUnknown, &c.Saturated)
	}
	if !trackSession {
		return
	}
	if session == "" {
		riskIncrement(&c.MissingSession, &c.Saturated)
	} else if c.sessionGeneration == generation && c.lastSession != "" && c.lastSession != session {
		riskIncrement(&c.SessionChanges, &c.Saturated)
	}
	c.lastSession, c.sessionGeneration = session, generation
}

type riskReason struct {
	Code      string `json:"code"`
	Observed  uint32 `json:"observed"`
	Threshold uint32 `json:"threshold"`
}

// Pure deterministic projection of anonymous numeric observations; stable order
// and explicit missing evidence. Absence of a threshold is not a safety verdict.
func riskExplain(m riskMetrics, linked, loginConfigured, sessionConfigured bool) (string, []riskReason, []string) {
	reasons := []riskReason{}
	missing := []string{}
	for _, v := range []riskReason{{"PEAK_REQUESTS_10S", m.Peak10s, 30}, {"LOGIN_FAILURE_COUNT", m.LoginFailure, 5}} {
		if v.Observed >= v.Threshold {
			reasons = append(reasons, v)
		}
	}
	if linked {
		for _, v := range []riskReason{{"SOURCE_HINT_CHANGES", m.SourceChanges, 2}, {"SESSION_HINT_CHANGES", m.SessionChanges, 2}} {
			if v.Observed >= v.Threshold {
				reasons = append(reasons, v)
			}
		}
		if m.MissingSource > 0 {
			missing = append(missing, "SOURCE_MISSING")
		}
	} else {
		missing = append(missing, "NO_INDIVIDUAL_CORRELATION")
	}
	if !loginConfigured {
		missing = append(missing, "LOGIN_CONTRACT_NOT_CONFIGURED")
	} else if m.LoginSuccess == 0 && m.LoginFailure == 0 {
		missing = append(missing, "NO_KNOWN_LOGIN_OUTCOME")
	}
	if m.LoginUnknown > 0 {
		missing = append(missing, "UNKNOWN_LOGIN_OUTCOME")
	}
	if !sessionConfigured {
		missing = append(missing, "SESSION_HINT_NOT_CONFIGURED")
	} else if linked && (m.MissingSession > 0 || (m.LoginSuccess == 0 && m.LoginFailure == 0 && m.LoginUnknown == 0)) {
		missing = append(missing, "SESSION_HINT_MISSING_OR_UNOBSERVED")
	}
	if m.Saturated {
		missing = append(missing, "COUNTER_SATURATED")
	}
	if len(reasons) > 0 {
		return "REVIEW_SUGGESTED", reasons, missing
	}
	return "NO_THRESHOLD_OBSERVED", reasons, missing
}

type riskRow struct {
	ID string `json:"id"`
	riskMetrics
	Assessment      string       `json:"assessment"`
	SuggestedAction string       `json:"suggested_action,omitempty"`
	Reasons         []riskReason `json:"reasons"`
	Missing         []string     `json:"missing"`
}
type riskReport struct {
	RuleVersion       string                  `json:"rule_version"`
	LoginConfigured   bool                    `json:"login_configured"`
	SessionConfigured bool                    `json:"session_configured"`
	Site              riskRow                 `json:"site"`
	Timeline          [riskBucketCount]uint32 `json:"timeline_10s"`
	Retained          int                     `json:"retained"`
	Capacity          int                     `json:"capacity"`
	Unlinked          uint32                  `json:"unlinked_requests"`
	Dropped           uint32                  `json:"capacity_dropped"`
	ExpiredLogin      uint32                  `json:"expired_login"`
	UnlinkedLogin     uint32                  `json:"unlinked_login"`
	DeletedRows       uint32                  `json:"deleted_rows"`
	Saturated         bool                    `json:"counter_saturated"`
	Rows              []riskRow               `json:"rows,omitempty"`
}

func (o *signalObserver) observeRiskLocked(a *signalAttempt, r *http.Request, now time.Time) {
	if o.risk == nil || a.privacy {
		return
	}
	v := o.risk
	v.site.observe(now, o.start, "", false)
	if a.evidence.hint == "" {
		riskIncrement(&v.unlinked, &v.saturated)
		return
	}
	id := hex.EncodeToString(o.mac("risk-display-v1", []byte(a.evidence.hint))[:16])
	row := v.rows[id]
	if row == nil {
		if len(v.rows) >= riskMaxRows || v.nextSerial == ^uint64(0) {
			riskIncrement(&v.dropped, &v.saturated)
			return
		}
		v.nextSerial++
		row = &riskCounter{serial: v.nextSerial}
		v.rows[id] = row
	}
	a.riskID, a.riskSerial = id, row.serial
	source := loginSource(r)
	if source != "" {
		source = hex.EncodeToString(o.mac("risk-source-v1", []byte(source))[:16])
	}
	row.observe(now, o.start, source, true)
}

// E08.1 outcome callback: only the existing application marker result, never
// HTTP status inference. No extra body/cookie parsing. Do not acquire the login
// observer mutex from this function; the caller has released it.
func recordRiskLogin(r *http.Request, l *observedLoginAttempt, outcome string, now time.Time) {
	a, _ := r.Context().Value(signalAttemptKey{}).(*signalAttempt)
	if a == nil || a.privacy {
		return
	}
	o := a.owner
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refreshLocked(now)
	if o.closed || o.risk == nil {
		return
	}
	v := o.risk
	if a.generation != o.generation {
		riskIncrement(&v.expiredLogin, &v.saturated)
		return
	}
	v.site.login(outcome, "", 0, false)
	row := v.rows[a.riskID]
	if row == nil || row.serial != a.riskSerial {
		riskIncrement(&v.unlinkedLogin, &v.saturated)
		return
	}
	session := ""
	if l.correlated {
		session = l.pair.Session
	}
	row.login(outcome, session, l.generation, o.riskSessionConfigured)
}
func (o *signalObserver) riskReportLocked(detail bool) *riskReport {
	v := o.risk
	if v == nil {
		return nil
	}
	project := func(id string, c *riskCounter, linked bool) riskRow {
		assessment, reasons, missing := riskExplain(c.riskMetrics, linked, o.riskLoginConfigured, o.riskSessionConfigured)
		row := riskRow{ID: id, riskMetrics: c.riskMetrics, Assessment: assessment, Reasons: reasons, Missing: missing}
		if o.challengeMode != "" {
			row.SuggestedAction = challengeSuggestion(o.challengeMode, c.riskMetrics, linked)
		}
		return row
	}
	out := &riskReport{RuleVersion: riskRuleVersion, LoginConfigured: o.riskLoginConfigured, SessionConfigured: o.riskSessionConfigured, Site: project("", &v.site, false), Timeline: v.site.buckets, Retained: len(v.rows), Capacity: riskMaxRows, Unlinked: v.unlinked, Dropped: v.dropped, ExpiredLogin: v.expiredLogin, UnlinkedLogin: v.unlinkedLogin, DeletedRows: v.deletedRows, Saturated: v.saturated}
	if detail {
		for id, c := range v.rows {
			out.Rows = append(out.Rows, project(id, c, true))
		}
		sort.Slice(out.Rows, func(i, j int) bool {
			if out.Rows[i].Assessment != out.Rows[j].Assessment {
				return out.Rows[i].Assessment == "REVIEW_SUGGESTED"
			}
			return out.Rows[i].ID < out.Rows[j].ID
		})
	}
	return out
}

// Erase a retained hint row on a privacy request bearing the valid reserved
// token. Anonymous site totals remain; stateless copied tokens may be replayed.
func (o *signalObserver) deleteRiskLocked(token string, now time.Time) {
	if o.risk == nil {
		return
	}
	hint, ok := o.verifyLocked(token, now)
	if !ok {
		return
	}
	id := hex.EncodeToString(o.mac("risk-display-v1", []byte(hint))[:16])
	if row := o.risk.rows[id]; row != nil {
		*row = riskCounter{}
		delete(o.risk.rows, id)
		riskIncrement(&o.risk.deletedRows, &o.risk.saturated)
	}
}

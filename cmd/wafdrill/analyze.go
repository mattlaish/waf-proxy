package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

const reportFormat = "waf-e042-drill-report-v1"

// Thresholds are owner-approved limits for one drill. A nil field means the
// limit was not approved: the metric is reported but cannot pass, and the
// overall verdict stays NOT_APPROVED. Nothing here has a built-in default.
type Thresholds struct {
	MaxInterruptionMS     *float64 `json:"max_interruption_ms"`
	MaxNormalLoss         *int     `json:"max_normal_loss"`
	MaxDuplicateReceipts  *int     `json:"max_duplicate_receipts"`
	MaxEventLoss          *int     `json:"max_event_loss"`
	MaxDuplicateEvents    *int     `json:"max_duplicate_events"`
	MaxSessionResets      *int     `json:"max_session_resets"`
	MaxDualServingSeconds *int     `json:"max_dual_serving_seconds"`
	MaxAttackLeaks        *int     `json:"max_attack_leaks"`
}

type Interruption struct {
	FirstFailedSeq uint64    `json:"first_failed_seq"`
	FailedAttempts int       `json:"failed_attempts"`
	StartedAt      time.Time `json:"started_at"`
	RecoveredAt    time.Time `json:"recovered_at,omitempty"`
	DurationMS     float64   `json:"duration_ms"`
	Recovered      bool      `json:"recovered"`
	InFaultWindow  bool      `json:"in_fault_window"`
}

type NodeSecond struct {
	Second time.Time      `json:"second"`
	Served map[string]int `json:"served"`
}

type Check struct {
	Metric   string  `json:"metric"`
	Observed float64 `json:"observed"`
	Limit    any     `json:"limit"`
	Result   string  `json:"result"` // PASS | FAIL | NOT_APPROVED
}

type Report struct {
	Format string `json:"format"`
	Run    string `json:"run"`
	// Observation boundary, so the report is not mistaken for qualification.
	Boundary  string    `json:"boundary"`
	FirstSent time.Time `json:"first_sent"`
	LastDone  time.Time `json:"last_done"`
	Fault     struct {
		Start *time.Time `json:"start,omitempty"`
		End   *time.Time `json:"end,omitempty"`
	} `json:"fault_window"`
	Attempts  int `json:"attempts"`
	Saturated int `json:"generator_saturated"`
	Normal    struct {
		Sent     int            `json:"sent"`
		OK       int            `json:"ok_2xx"`
		Status   map[string]int `json:"non_2xx_status"`
		Timeouts int            `json:"timeouts"`
		Errors   int            `json:"transport_errors"`
		Lost     int            `json:"lost"`
	} `json:"normal"`
	Attack struct {
		Sent    int `json:"sent"`
		Blocked int `json:"blocked_403"`
		Leaked  int `json:"leaked_to_backend"`
		Other   int `json:"other"`
	} `json:"attack"`
	Receipts struct {
		Total              int            `json:"total"`
		Duplicated         map[string]int `json:"duplicated,omitempty"`
		DuplicateExtra     int            `json:"duplicate_extra"`
		ProcessedButFailed int            `json:"processed_but_client_failed"`
		OKWithoutReceipt   int            `json:"ok_without_receipt"`
		Unknown            int            `json:"unknown_ids"`
	} `json:"receipts"`
	CorrelationMismatch int            `json:"correlation_id_mismatch"`
	Interruptions       []Interruption `json:"interruptions"`
	LongestMS           float64        `json:"longest_interruption_ms"`
	Nodes               struct {
		Timeline           []NodeSecond `json:"timeline"`
		Switches           int          `json:"dominant_node_switches"`
		DualServingSeconds int          `json:"dual_serving_seconds"`
		Seen               []string     `json:"seen"`
	} `json:"nodes"`
	Sessions struct {
		Virtual int `json:"virtual_users"`
		Resets  int `json:"session_resets"`
	} `json:"sessions"`
	Events *struct {
		Records      int            `json:"records"`
		Expected     int            `json:"expected_blocked_attacks"`
		Missing      int            `json:"missing"`
		Duplicated   map[string]int `json:"duplicated,omitempty"`
		DuplicateExt int            `json:"duplicate_extra"`
		Unexpected   int            `json:"unexpected_ids"`
	} `json:"events,omitempty"`
	Checks  []Check `json:"checks"`
	Verdict string  `json:"verdict"`
}

func analyze(sent []SentRecord, receipts []Receipt, events []EventRecord, haveEvents bool, faultStart, faultEnd *time.Time, th Thresholds) (Report, error) {
	var r Report
	r.Format, r.Boundary = reportFormat, "single drill observation; not release qualification or acceptance"
	if len(sent) == 0 {
		return r, errors.New("no sent records")
	}
	r.Run = sent[0].ID[:runIDLen]
	r.Fault.Start, r.Fault.End = faultStart, faultEnd
	sort.Slice(sent, func(i, j int) bool { return sent[i].Seq < sent[j].Seq })
	byID := make(map[string]*SentRecord, len(sent))
	sessions := map[int]map[string]bool{}
	r.Normal.Status = map[string]int{}
	for i := range sent {
		s := &sent[i]
		if !validRequestID(s.ID) || s.ID[:runIDLen] != r.Run {
			return r, fmt.Errorf("record %d: id %q is not from run %s", i+1, s.ID, r.Run)
		}
		if byID[s.ID] != nil {
			return r, fmt.Errorf("duplicate sent id %s", s.ID)
		}
		byID[s.ID] = s
		r.Attempts++
		if r.FirstSent.IsZero() || s.SentAt.Before(r.FirstSent) {
			r.FirstSent = s.SentAt
		}
		if s.DoneAt.After(r.LastDone) {
			r.LastDone = s.DoneAt
		}
		if s.Error == "generator_saturated" {
			r.Saturated++
			continue
		}
		if s.Status != 0 && s.EchoedID != "" && s.EchoedID != s.ID {
			r.CorrelationMismatch++
		}
		if s.Kind == "attack" {
			r.Attack.Sent++
			if s.Status == 403 {
				r.Attack.Blocked++
			} else {
				r.Attack.Other++
			}
			continue
		}
		r.Normal.Sent++
		switch {
		case s.Status/100 == 2:
			r.Normal.OK++
			if s.SessionIn != "" {
				if sessions[s.Session] == nil {
					sessions[s.Session] = map[string]bool{}
				}
				sessions[s.Session][s.SessionIn] = true
			}
		case s.Error == "timeout":
			r.Normal.Timeouts++
		case s.Error != "":
			r.Normal.Errors++
		default:
			r.Normal.Status[fmt.Sprint(s.Status)]++
		}
	}
	r.Normal.Lost = r.Normal.Sent - r.Normal.OK
	r.Sessions.Virtual = len(sessions)
	for _, seen := range sessions {
		r.Sessions.Resets += len(seen) - 1
	}

	// Backend receipts: duplicates, work done for requests the client saw fail,
	// attack-shaped requests that reached the application.
	counts := map[string]int{}
	r.Receipts.Total = len(receipts)
	for _, rc := range receipts {
		if byID[rc.ID] == nil {
			r.Receipts.Unknown++
			continue
		}
		counts[rc.ID]++
	}
	for id, n := range counts {
		s := byID[id]
		if n > 1 {
			if r.Receipts.Duplicated == nil {
				r.Receipts.Duplicated = map[string]int{}
			}
			r.Receipts.Duplicated[id] = n
			r.Receipts.DuplicateExtra += n - 1
		}
		if s.Kind == "attack" {
			r.Attack.Leaked++
		} else if s.Status/100 != 2 {
			r.Receipts.ProcessedButFailed++
		}
	}
	for _, s := range sent {
		if s.Kind == "normal" && s.Status/100 == 2 && counts[s.ID] == 0 {
			r.Receipts.OKWithoutReceipt++
		}
	}

	// Interruptions: maximal runs of consecutive failed normal attempts in send
	// order, measured from the first failed send to the next successful send.
	inFault := func(t time.Time) bool {
		if faultStart == nil {
			return false
		}
		end := r.LastDone
		if faultEnd != nil {
			end = *faultEnd
		}
		return !t.Before(*faultStart) && !t.After(end)
	}
	var cur *Interruption
	for _, s := range sent {
		if s.Kind != "normal" || s.Error == "generator_saturated" {
			continue
		}
		if s.Status/100 == 2 {
			if cur != nil {
				cur.RecoveredAt, cur.Recovered = s.SentAt, true
				cur.DurationMS = float64(s.SentAt.Sub(cur.StartedAt)) / float64(time.Millisecond)
				r.Interruptions = append(r.Interruptions, *cur)
				cur = nil
			}
			continue
		}
		if cur == nil {
			cur = &Interruption{FirstFailedSeq: s.Seq, StartedAt: s.SentAt}
		}
		cur.FailedAttempts++
		if inFault(s.SentAt) {
			cur.InFaultWindow = true
		}
	}
	if cur != nil {
		cur.DurationMS = float64(r.LastDone.Sub(cur.StartedAt)) / float64(time.Millisecond)
		r.Interruptions = append(r.Interruptions, *cur)
	}
	for _, in := range r.Interruptions {
		if in.DurationMS > r.LongestMS {
			r.LongestMS = in.DurationMS
		}
	}

	// Which WAF node served traffic each second (backend-observed peer).
	buckets := map[int64]map[string]int{}
	seenNodes := map[string]bool{}
	for _, s := range sent {
		if s.Status/100 != 2 || s.Via == "" {
			continue
		}
		sec := s.DoneAt.Truncate(time.Second).Unix()
		if buckets[sec] == nil {
			buckets[sec] = map[string]int{}
		}
		buckets[sec][s.Via]++
		seenNodes[s.Via] = true
	}
	secs := make([]int64, 0, len(buckets))
	for k := range buckets {
		secs = append(secs, k)
	}
	sort.Slice(secs, func(i, j int) bool { return secs[i] < secs[j] })
	prev := ""
	for _, sec := range secs {
		served := buckets[sec]
		r.Nodes.Timeline = append(r.Nodes.Timeline, NodeSecond{Second: time.Unix(sec, 0).UTC(), Served: served})
		if len(served) > 1 {
			r.Nodes.DualServingSeconds++
		}
		dom, best := "", -1
		for n, c := range served {
			if c > best || (c == best && n < dom) {
				dom, best = n, c
			}
		}
		if prev != "" && dom != prev {
			r.Nodes.Switches++
		}
		prev = dom
	}
	for n := range seenNodes {
		r.Nodes.Seen = append(r.Nodes.Seen, n)
	}
	sort.Strings(r.Nodes.Seen)

	if haveEvents {
		ev := &struct {
			Records      int            `json:"records"`
			Expected     int            `json:"expected_blocked_attacks"`
			Missing      int            `json:"missing"`
			Duplicated   map[string]int `json:"duplicated,omitempty"`
			DuplicateExt int            `json:"duplicate_extra"`
			Unexpected   int            `json:"unexpected_ids"`
		}{Records: len(events)}
		// Count each drill ID once per transport: the same event legitimately
		// arriving on webhook and syslog is not a duplicate.
		perTransport := map[string]map[string]int{}
		anyTransport := map[string]bool{}
		for _, e := range events {
			if perTransport[e.Transport] == nil {
				perTransport[e.Transport] = map[string]int{}
			}
			for _, id := range e.IDs {
				perTransport[e.Transport][id]++
				anyTransport[id] = true
			}
		}
		for transport, ids := range perTransport {
			for id, n := range ids {
				if n > 1 {
					if ev.Duplicated == nil {
						ev.Duplicated = map[string]int{}
					}
					ev.Duplicated[transport+":"+id] = n
					ev.DuplicateExt += n - 1
				}
			}
		}
		for id := range anyTransport {
			if s := byID[id]; s == nil || s.Kind != "attack" || s.Status != 403 {
				ev.Unexpected++
			}
		}
		for _, s := range sent {
			if s.Kind == "attack" && s.Status == 403 {
				ev.Expected++
				if !anyTransport[s.ID] {
					ev.Missing++
				}
			}
		}
		r.Events = ev
	}

	add := func(metric string, observed float64, limit any, ok bool) {
		c := Check{Metric: metric, Observed: observed, Limit: limit, Result: "NOT_APPROVED"}
		if limit != nil {
			c.Result = map[bool]string{true: "PASS", false: "FAIL"}[ok]
		}
		r.Checks = append(r.Checks, c)
	}
	intLimit := func(metric string, observed int, limit *int) {
		if limit == nil {
			add(metric, float64(observed), nil, false)
			return
		}
		add(metric, float64(observed), *limit, observed <= *limit)
	}
	if th.MaxInterruptionMS == nil {
		add("longest_interruption_ms", r.LongestMS, nil, false)
	} else {
		add("longest_interruption_ms", r.LongestMS, *th.MaxInterruptionMS, r.LongestMS <= *th.MaxInterruptionMS)
	}
	intLimit("normal_loss", r.Normal.Lost, th.MaxNormalLoss)
	intLimit("duplicate_receipts", r.Receipts.DuplicateExtra, th.MaxDuplicateReceipts)
	intLimit("session_resets", r.Sessions.Resets, th.MaxSessionResets)
	intLimit("dual_serving_seconds", r.Nodes.DualServingSeconds, th.MaxDualServingSeconds)
	intLimit("attack_leaks", r.Attack.Leaked, th.MaxAttackLeaks)
	if r.Events != nil {
		intLimit("event_loss", r.Events.Missing, th.MaxEventLoss)
		intLimit("duplicate_events", r.Events.DuplicateExt, th.MaxDuplicateEvents)
	}
	r.Verdict = "PASS"
	for _, c := range r.Checks {
		if c.Result == "FAIL" {
			r.Verdict = "FAIL"
			break
		}
		if c.Result == "NOT_APPROVED" {
			r.Verdict = "NOT_APPROVED"
		}
	}
	if r.Saturated > 0 && r.Verdict == "PASS" {
		// A saturated generator under-sampled the outage; do not certify it.
		r.Verdict = "INCONCLUSIVE_GENERATOR_SATURATED"
	}
	return r, nil
}

func parseOptionalTime(s string) (*time.Time, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil, err
	}
	t = t.UTC()
	return &t, nil
}

func runAnalyze(args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	sentPath := fs.String("sent", "", "traffic JSONL")
	receiptPath := fs.String("receipts", "", "backend receipt JSONL (several files may be comma-separated)")
	eventPath := fs.String("events", "", "event receiver JSONL (optional)")
	thPath := fs.String("thresholds", "", "owner-approved thresholds JSON (optional; missing values stay NOT_APPROVED)")
	start := fs.String("fault-start", "", "RFC3339 time the fault was injected (optional)")
	end := fs.String("fault-end", "", "RFC3339 time the fault was removed (optional)")
	out := fs.String("out", "", "report JSON to create (stdout when empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *sentPath == "" || *receiptPath == "" {
		return errors.New("--sent and --receipts are required")
	}
	sent, err := readJSONL[SentRecord](*sentPath, 20_000_000)
	if err != nil {
		return err
	}
	var receipts []Receipt
	for _, p := range strings.Split(*receiptPath, ",") {
		rs, err := readJSONL[Receipt](strings.TrimSpace(p), 20_000_000)
		if err != nil {
			return err
		}
		receipts = append(receipts, rs...)
	}
	var events []EventRecord
	if *eventPath != "" {
		if events, err = readJSONL[EventRecord](*eventPath, 20_000_000); err != nil {
			return err
		}
	}
	var th Thresholds
	if *thPath != "" {
		raw, err := os.ReadFile(*thPath)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&th); err != nil {
			return fmt.Errorf("thresholds: %w", err)
		}
	}
	fsT, err := parseOptionalTime(*start)
	if err != nil {
		return fmt.Errorf("--fault-start: %w", err)
	}
	feT, err := parseOptionalTime(*end)
	if err != nil {
		return fmt.Errorf("--fault-end: %w", err)
	}
	rep, err := analyze(sent, receipts, events, *eventPath != "", fsT, feT, th)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if *out == "" {
		_, err = os.Stdout.Write(b)
		return err
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

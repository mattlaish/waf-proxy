//go:build linux

package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// This is an opt-in, local operator interface to the existing CLI authority.
// It does not run inside a WAF node, accept targets/paths from HTTP, or retain
// node tokens in the browser. The workstation remains the trusted boundary.
//
//go:embed fleet_ui.html
var fleetUIHTML string

const uiCookie = "waffleet_local_session"
const uiSessionTTL = 30 * time.Minute

type fleetUI struct {
	host, journal, login string
	maintenanceReceipts  string
	paths                map[string]string // immutable launch-time paths
	pageTemplate         *template.Template
	op                   sync.Mutex // one observation/mutation/receipt read at a time
	auth                 sync.Mutex
	session, csrf        string
	expiry               time.Time
}
type uiNode struct {
	ID, Origin, Pin, Version, Commit, Config, Policy, Target, TargetPolicy, PolicyFileSHA, Proposal string
	Batch                                                                                           int
}
type uiRow struct{ Node, State, Intent, Detail, Health, VersionDrift, ConfigDrift, PolicyDrift string }
type uiPage struct {
	Auth                                      bool
	CSRF, Message, Mode, Digest, JournalState string
	Modes                                     []string
	Nodes                                     []uiNode
	BaseDigest                                string
	BatchSize                                 int
	Catalog                                   []uiSelection
	Rows                                      []uiRow
	Maintenance                               *maintenanceView
	Author                                    *authorView
}

func randomUISecret() (string, error) {
	var b [32]byte
	_, e := rand.Read(b[:])
	return hex.EncodeToString(b[:]), e
}
func uiEqual(a, b string) bool {
	return len(a) == 64 && len(b) == 64 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
func uiDir(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	st, e := os.Lstat(path)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == uint32(os.Geteuid())
}
func runUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	port := fs.Int("port", 8787, "loopback port")
	inv := fs.String("inventory-plan", "", "private inventory plan")
	stage := fs.String("stage-plan", "", "private stage plan")
	apply := fs.String("apply-plan", "", "private independently approved apply plan")
	journal := fs.String("journal", "", "private journal directory")
	maintenance := fs.String("maintenance-plan", "", "private maintenance plan")
	receipts := fs.String("maintenance-receipts", "", "private local receipt directory")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *port < 1024 || *port > 65535 || os.Geteuid() == 0 || !uiDir(*journal) {
		return errors.New("non-root local operator, private journal and valid arguments required")
	}
	paths := map[string]string{}
	for mode, p := range map[string]string{"inventory": *inv, "stage": *stage, "apply": *apply, "maintenance": *maintenance} {
		if p == "" {
			continue
		}
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return errors.New("absolute canonical plan paths required")
		}
		paths[mode] = p
	}
	if (*maintenance != "" && (*inv == "" || !uiDir(*receipts))) || (*maintenance == "" && *receipts != "") {
		return errors.New("maintenance requires private inventory plan and receipt directory")
	}
	if len(paths) == 0 {
		return errors.New("at least one private plan path required")
	}
	terminal, e := os.Stderr.Stat()
	if e != nil || terminal.Mode()&os.ModeCharDevice == 0 {
		return errors.New("foreground private terminal required; do not redirect login code to logs")
	}
	pageTemplate, e := template.New("fleet").Parse(fleetUIHTML)
	if e != nil {
		return errors.New("local UI template unavailable")
	}
	login, e := randomUISecret()
	if e != nil {
		return errors.New("local login unavailable")
	}
	host := fmt.Sprintf("127.0.0.1:%d", *port)
	l, e := net.Listen("tcp4", host)
	if e != nil {
		return errors.New("local listener unavailable")
	}
	defer l.Close()
	u := &fleetUI{host: host, journal: *journal, login: login, paths: paths, maintenanceReceipts: *receipts, pageTemplate: pageTemplate}
	fmt.Fprintf(os.Stderr, "Local Fleet UI: http://%s/\nPrivate local login code (do not share): %s\n", host, login)
	srv := &http.Server{Handler: u, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Minute, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8 << 10}
	return srv.Serve(l)
}
func (u *fleetUI) sessionFor(r *http.Request) (string, bool) {
	u.auth.Lock()
	defer u.auth.Unlock()
	c, e := r.Cookie(uiCookie)
	return u.csrf, e == nil && time.Now().Before(u.expiry) && uiEqual(c.Value, u.session)
}
func (u *fleetUI) modes() []string {
	var a []string
	for _, m := range []string{"inventory", "stage", "apply", "maintenance"} {
		if u.paths[m] != "" {
			a = append(a, m)
		}
	}
	return a
}
func (u *fleetUI) render(w http.ResponseWriter, p uiPage) {
	p.Modes = u.modes()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Template only contains escaped metadata. Never emit raw node responses.
	if u.pageTemplate == nil {
		http.Error(w, "local template unavailable", 503)
		return
	}
	if err := u.pageTemplate.Execute(w, p); err != nil {
		return
	}
}
func formValues(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		return nil, errors.New("invalid form type")
	}
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if e != nil {
		return nil, e
	}
	v, e := url.ParseQuery(string(b))
	if e != nil {
		return nil, e
	}
	for k, a := range v {
		if k == "pick" && len(a) >= 1 && len(a) <= 16 {
			continue
		}
		if len(a) != 1 || !(k == "action" || k == "login" || k == "csrf" || k == "mode" || k == "approval" || k == "base" || k == "batch") {
			return nil, errors.New("invalid form fields")
		}
	}
	return v, nil
}
func (u *fleetUI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	remote, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil || remote != "127.0.0.1" || r.Host != u.host || (r.URL.Path != "/" && r.URL.Path != "/author") || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "local UI only", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/" {
		c, ok := u.sessionFor(r)
		u.render(w, uiPage{Auth: ok, CSRF: c})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method refused", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Origin") != "http://"+u.host {
		http.Error(w, "origin refused", http.StatusForbidden)
		return
	}
	var v url.Values
	if r.URL.Path == "/author" {
		// Reject unauthenticated large request bodies before decoding.
		if _, ok := u.sessionFor(r); !ok {
			http.Error(w, "local authorization refused", 403)
			return
		}
		v, e = authorFormValues(w, r)
	} else {
		v, e = formValues(w, r)
	}
	if e != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if r.URL.Path == "/" && v.Get("action") == "login" {
		if len(v) != 2 || !uiEqual(v.Get("login"), u.login) {
			http.Error(w, "local login refused", http.StatusForbidden)
			return
		}
		if !u.op.TryLock() {
			http.Error(w, "operation busy", http.StatusConflict)
			return
		}
		defer u.op.Unlock()
		session, e1 := randomUISecret()
		csrf, e2 := randomUISecret()
		if e1 != nil || e2 != nil {
			http.Error(w, "login unavailable", 503)
			return
		}
		u.auth.Lock()
		u.session = session
		u.csrf = csrf
		u.expiry = time.Now().Add(uiSessionTTL)
		u.auth.Unlock()
		http.SetCookie(w, &http.Cookie{Name: uiCookie, Value: session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(uiSessionTTL.Seconds())})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	c, ok := u.sessionFor(r)
	if !ok || !uiEqual(v.Get("csrf"), c) {
		http.Error(w, "local authorization refused", http.StatusForbidden)
		return
	}
	if !u.op.TryLock() {
		http.Error(w, "operation busy; wait for existing result, do not retry mutations", http.StatusConflict)
		return
	}
	defer u.op.Unlock()
	// Recheck after acquiring the operation slot; logout cannot overlap a dispatch.
	c, ok = u.sessionFor(r)
	if !ok || !uiEqual(v.Get("csrf"), c) {
		http.Error(w, "local authorization expired", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/author" {
		p := uiPage{Auth: true, CSRF: c, Mode: "inventory"}
		u.author(&p, v)
		u.render(w, p)
		return
	}
	if v.Get("action") == "logout" {
		u.auth.Lock()
		u.session = ""
		u.csrf = ""
		u.expiry = time.Time{}
		u.auth.Unlock()
		http.SetCookie(w, &http.Cookie{Name: uiCookie, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	mode, action := v.Get("mode"), v.Get("action")
	path := u.paths[mode]
	if mode == "maintenance" && path != "" {
		p := uiPage{Auth: true, CSRF: c, Mode: mode}
		u.maintenance(&p, v)
		u.render(w, p)
		return
	}
	if path == "" || !(action == "preview" || action == "edit" || action == "inventory" || action == "stage" && mode == "stage" || action == "apply" && mode == "apply") {
		http.Error(w, "operation refused", http.StatusBadRequest)
		return
	}
	p := uiPage{Auth: true, CSRF: c, Mode: mode}
	basePlan, baseDigest, e := loadPlan(path, mode == "apply")
	if e != nil {
		p.Message = "Private plan unavailable or invalid."
		u.render(w, p)
		return
	}
	if mode == "stage" {
		for _, n := range basePlan.Nodes {
			if n.Proposal != nil || !validStageSpec(n) {
				p.Message = "Stage-only plan required. No dispatch."
				u.render(w, p)
				return
			}
		}
	}
	plan, d, e := selectUIPlan(basePlan, baseDigest, v, action)
	if e != nil {
		p.Message = "Selection refused or private source plan changed. Reopen the plan; no dispatch."
		u.render(w, p)
		return
	}
	p.BaseDigest = baseDigest
	p.BatchSize = plan.BatchSize
	p.Catalog = uiCatalog(basePlan, plan)
	p.Digest = d
	p.Nodes = uiPlanNodes(plan)
	if action == "preview" || action == "edit" {
		u.attachJournal(&p, plan)
		u.render(w, p)
		return
	}
	if (action == "stage" || action == "apply") && v.Get("approval") != d {
		p.Message = "Exact current plan digest approval required. No dispatch."
		u.attachJournal(&p, plan)
		u.render(w, p)
		return
	}
	// Keep the launch-plan credential separation check, even for a subset.
	ts, e := tokens(basePlan)
	if e != nil {
		p.Message = "Distinct private node credentials unavailable. No dispatch."
		u.render(w, p)
		return
	}
	switch action {
	case "inventory":
		rows, unknown := inventoryRows(plan, ts)
		for _, row := range rows {
			p.Rows = append(p.Rows, uiResultRow(row, "—"))
		}
		p.Message = fmt.Sprintf("Fresh observations: %d of %d; unknown: %d. Reported health is not qualified.", len(rows)-unknown, len(rows), unknown)
	case "stage", "apply":
		if action == "stage" {
			var policies map[string][]byte
			// Preserve original source-wide private policy and credential-file checks.
			policies, e = loadStagePolicies(basePlan)
			if e == nil {
				e = stagePlan(plan, d, u.journal, ts, policies, observe, submitStage)
			}
		} else {
			e = applyPlan(plan, d, u.journal, ts)
		}
		if e != nil {
			p.Message = "Operation refused, paused or uncertain. Inspect local receipts and node authority; do not retry automatically."
		} else if action == "stage" {
			p.Message = "All selected stage readbacks matched. Not applied or activation approved."
		} else {
			p.Message = "All selected apply readbacks matched. Not an atomic fleet commit or health qualification."
		}
		u.attachJournal(&p, plan)
	}
	u.render(w, p)
}
func uiPlanNodes(p plan) []uiNode {
	a := make([]uiNode, 0, len(p.Nodes))
	for i, n := range p.Nodes {
		v := uiNode{ID: n.ID, Origin: n.Origin, Pin: n.Cert, Version: n.ExpectedVersion, Commit: n.ExpectedCommit, Config: n.ExpectedConfig, Policy: n.ExpectedPolicy, Batch: i/p.BatchSize + 1}
		if n.Stage != nil {
			v.Target = n.Stage.TargetConfig
			v.TargetPolicy = n.Stage.TargetPolicy
			v.PolicyFileSHA = n.Stage.PolicySHA
		}
		if n.Proposal != nil {
			v.Target = n.Proposal.Target
			v.Proposal = n.Proposal.Version
		}
		a = append(a, v)
	}
	return a
}
func uiResultRow(r result, intent string) uiRow {
	b, _ := json.MarshalIndent(r, "", "  ")
	return uiRow{Node: r.Node, State: r.State, Intent: intent, Detail: string(b), Health: r.Health, VersionDrift: uiDrift(r.VersionDrift), ConfigDrift: uiDrift(r.ConfigDrift), PolicyDrift: uiDrift(r.PolicyDrift)}
}

func uiDrift(v *bool) string {
	if v == nil {
		return "UNKNOWN"
	}
	if *v {
		return "DIFFERS"
	}
	return "MATCHES"
}

// Existing immutable local journal, not a second outcome store. Missing or
// malformed receipts never become success. Read only exact selected digest.
func (u *fleetUI) attachJournal(p *uiPage, plan plan) {
	if p.Mode == "inventory" {
		return
	}
	d := filepath.Join(u.journal, p.Digest)
	if !uiDir(u.journal) || !uiDir(d) {
		p.JournalState = "No accessible private run journal; no outcome inferred."
		return
	}
	b, e := privateRead(filepath.Join(d, "plan.json"), 128<<10)
	var meta struct {
		Mode   string            `json:"mode"`
		Digest string            `json:"plan_sha256"`
		Batch  int               `json:"batch_size"`
		Nodes  []json.RawMessage `json:"nodes"`
		At     string            `json:"at_utc"`
	}
	expectedMode := ""
	if p.Mode == "stage" {
		expectedMode = "stage"
	}
	if e != nil || strict(b, &meta) != nil || meta.Digest != p.Digest || meta.Mode != expectedMode || meta.Batch != plan.BatchSize || len(meta.Nodes) != len(plan.Nodes) {
		p.JournalState = "Run journal identity unavailable or inconsistent; no outcome inferred."
		return
	}
	p.JournalState = "Retained local receipts for this exact plan digest; not fresh remote verification. Missing receipt is unknown."
	for i, n := range plan.Nodes {
		if !uiJournalNode(meta.Nodes[i], n, i, plan.BatchSize, p.Mode) {
			p.Rows = append(p.Rows, uiRow{Node: n.ID, State: "UNKNOWN_JOURNAL_IDENTITY"})
			continue
		}
		intent, intentPresent, ie := readUIReceipt(d, i, "intent", n.ID)
		intentState := "NO_CONFIRMED_INTENT"
		if ie != nil {
			intentState = "INTENT_UNAVAILABLE"
		} else if intentPresent && uiIntentMatches(n, intent, p.Mode) {
			intentState = "INTENT_RETAINED"
		} else if intentPresent {
			intentState = "INTENT_INCONSISTENT"
		}
		row, present, re := readUIReceipt(d, i, "outcome", n.ID)
		if re != nil {
			p.Rows = append(p.Rows, uiRow{Node: n.ID, State: "UNKNOWN_OUTCOME_UNAVAILABLE", Intent: intentState})
			continue
		}
		if present {
			success := row.State == "NODE_APPLIED_READBACK_MATCHED" && p.Mode == "apply" || row.State == "NODE_STAGED_READBACK_MATCHED" && p.Mode == "stage"
			uncertain := p.Mode == "apply" && (row.State == "DISPATCH_UNCERTAIN" || row.State == "APPLIED_READBACK_UNVERIFIED") || p.Mode == "stage" && (row.State == "STAGE_DISPATCH_UNCERTAIN" || row.State == "STAGED_READBACK_UNVERIFIED")
			if intentState != "INTENT_RETAINED" || !(success && uiMatchedReceipt(n, row, p.Mode) || uncertain) {
				p.Rows = append(p.Rows, uiRow{Node: n.ID, State: "UNKNOWN_INCONSISTENT_OUTCOME", Intent: intentState})
				continue
			}
			p.Rows = append(p.Rows, uiResultRow(row, intentState))
			continue
		}
		refused, present, re := readUIReceipt(d, i, "preflight-refused", n.ID)
		if re == nil && present && intentState == "NO_CONFIRMED_INTENT" && (refused.State == "PREFLIGHT_REFUSED" && p.Mode == "apply" || refused.State == "STAGE_PREFLIGHT_REFUSED" && p.Mode == "stage") {
			p.Rows = append(p.Rows, uiResultRow(refused, intentState))
			continue
		}
		p.Rows = append(p.Rows, uiRow{Node: n.ID, State: "UNKNOWN_NO_CONFIRMED_OUTCOME", Intent: intentState})
	}
}
func readUIReceipt(dir string, index int, kind, id string) (result, bool, error) {
	var r result
	b, e := privateRead(filepath.Join(dir, fmt.Sprintf("%02d-%s.json", index, kind)), 64<<10)
	if os.IsNotExist(e) {
		return r, false, nil
	}
	if e != nil || strict(b, &r) != nil || r.Node != id {
		return r, false, errors.New("receipt unavailable")
	}
	return r, true, nil
}
func uiJournalNode(raw []byte, n node, index, batch int, mode string) bool {
	var m struct {
		Node          string    `json:"node"`
		Index         int       `json:"index"`
		Batch         int       `json:"batch"`
		Origin        string    `json:"origin"`
		Pin           string    `json:"leaf_sha256"`
		Version       string    `json:"expected_version"`
		Commit        string    `json:"expected_commit"`
		Policy        string    `json:"expected_policy_sha256"`
		Config        string    `json:"expected_config_sha256"`
		Proposal      *proposal `json:"proposal"`
		PolicyFileSHA string    `json:"policy_file_sha256"`
		TargetPolicy  string    `json:"expected_target_policy_sha256"`
		TargetConfig  string    `json:"expected_target_config_sha256"`
	}
	if strict(raw, &m) != nil || m.Node != n.ID || m.Index != index || m.Batch != index/batch || m.Origin != n.Origin || m.Pin != n.Cert || m.Version != n.ExpectedVersion || m.Commit != n.ExpectedCommit || m.Policy != n.ExpectedPolicy || m.Config != n.ExpectedConfig {
		return false
	}
	if mode == "apply" {
		return n.Proposal != nil && m.Proposal != nil && *n.Proposal == *m.Proposal && m.PolicyFileSHA == "" && m.TargetPolicy == "" && m.TargetConfig == ""
	}
	return validStageSpec(n) && m.Proposal == nil && m.PolicyFileSHA == n.Stage.PolicySHA && m.TargetPolicy == n.Stage.TargetPolicy && m.TargetConfig == n.Stage.TargetConfig
}
func uiIntentMatches(n node, r result, mode string) bool {
	if !r.Observed || r.Review == nil || r.HA == nil {
		return false
	}
	v := inventory{Version: r.Version, Commit: r.Commit, Config: r.Config, Policy: r.Policy, Health: r.Health, Audit: r.Audit, Review: *r.Review, HA: *r.HA}
	if mode == "apply" {
		return r.State == "DISPATCH_INTENT" && n.Proposal != nil && r.Proposal != nil && *r.Proposal == *n.Proposal && preflight(n, v)
	}
	return r.State == "STAGE_DISPATCH_INTENT" && r.Proposal == nil && stagePreflight(n, v)
}
func uiMatchedReceipt(n node, r result, mode string) bool {
	if !r.Observed || r.Proposal == nil || r.Review == nil || r.Version != n.ExpectedVersion || r.Commit != n.ExpectedCommit {
		return false
	}
	v := inventory{Version: r.Version, Commit: r.Commit, Config: r.Config, Policy: r.Policy, Health: r.Health, Audit: r.Audit, Review: *r.Review}
	if r.HA == nil {
		return false
	}
	v.HA = *r.HA
	if mode == "apply" {
		return n.Proposal != nil && *r.Proposal == *n.Proposal && postflight(n, v)
	}
	return validStageSpec(n) && hex32.MatchString(r.Proposal.Version) && r.Proposal.Base == n.ExpectedConfig && r.Proposal.Target == n.Stage.TargetConfig && stageReadback(n, v, *r.Proposal)
}

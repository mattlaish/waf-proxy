package main

// E01.2: bounded, self-contained ruleset versions in the existing config and
// policy review journal. No second mutation authority or rollout daemon.
import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
	"waf-proxy/internal/rulebundle"
)

const ruleVersionMaxBytes = 128 << 10
const ruleVersionMaxTotal = 32 << 20
const ruleVersionReportMax = 2 << 20

type ruleSnapshot struct {
	SHA  string `json:"sha256"`
	Text string `json:"text"`
}
type siteRuleVersion struct {
	Current    ruleSnapshot `json:"current"`
	Previous   ruleSnapshot `json:"previous"`
	ContextSHA string       `json:"context_sha256"`
	ReportSHA  string       `json:"report_sha256"`
	Report     string       `json:"report"`
	Action     string       `json:"action"`
}

// Only a deliberately narrow, self-contained SecLang subset is admitted.
// No Include, external operators, Lua, dynamic expansion, continuations,
// control actions, or arbitrary config directives. Legacy CRS stays untouched.
var standaloneRule = regexp.MustCompile(`^SecRule (REQUEST_URI|REQUEST_FILENAME|REQUEST_METHOD|REQUEST_PROTOCOL|REQUEST_HEADERS:[A-Za-z0-9_-]+|ARGS|ARGS_GET|ARGS_POST|ARGS:[A-Za-z0-9_.-]+|REQUEST_BODY|RESPONSE_BODY|RESPONSE_STATUS) "(!?@(rx|streq|contains|beginsWith|endsWith|eq|gt|ge|lt|le) [^"\\]+)" "([a-zA-Z0-9:,._ -]+)"$`)
var standaloneNumber = regexp.MustCompile(`^Sec(RequestBodyLimit|RequestBodyNoFilesLimit|ResponseBodyLimit) [1-9][0-9]{0,8}$`)
var standaloneAction = regexp.MustCompile(`^(id:[1-9][0-9]{0,8}|phase:[1-4]|status:[45][0-9]{2}|severity:[0-7]|t:none|t:lowercase|deny|block|pass|log|nolog|auditlog|noauditlog)$`)

func validRuleSnapshot(s ruleSnapshot) bool {
	if rulebundle.Is(s.Text) {
		if !validReviewDigest(s.SHA) || reviewHash([]byte(s.Text)) != s.SHA {
			return false
		}
		_, e := rulebundle.Decode(s.Text)
		return e == nil
	}

	if !validReviewDigest(s.SHA) || len(s.Text) == 0 || len(s.Text) > ruleVersionMaxBytes || !utf8.ValidString(s.Text) || reviewHash([]byte(s.Text)) != s.SHA {
		return false
	}
	for _, c := range s.Text {
		if c != '\n' && c != '\r' && (c < 32 || c > 126) {
			return false
		}
	}
	if strings.Contains(s.Text, "%{") || strings.Contains(s.Text, "\\") {
		return false
	}
	// Require canonical line boundaries (CRLF accepted, bare CR refused).
	text := strings.ReplaceAll(s.Text, "\r\n", "\n")
	if strings.Contains(text, "\r") {
		return false
	}
	ids := map[string]bool{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch line {
		case "SecRuleEngine On", "SecRuleEngine DetectionOnly", "SecRuleEngine Off", "SecRequestBodyAccess On", "SecRequestBodyAccess Off", "SecResponseBodyAccess On", "SecResponseBodyAccess Off", "SecAuditEngine Off":
			continue
		}
		if standaloneNumber.MatchString(line) {
			continue
		}
		m := standaloneRule.FindStringSubmatch(line)
		if m == nil {
			return false
		}
		id, phase, disposition := "", "", 0
		seen := map[string]bool{}
		for _, a := range strings.Split(m[4], ",") {
			a = strings.TrimSpace(a)
			if !standaloneAction.MatchString(a) || seen[a] {
				return false
			}
			seen[a] = true
			if strings.HasPrefix(a, "id:") {
				if id != "" {
					return false
				}
				id = a
			}
			if strings.HasPrefix(a, "phase:") {
				if phase != "" {
					return false
				}
				phase = a
			}
			if a == "deny" || a == "block" || a == "pass" {
				disposition++
			}
		}
		if id == "" || phase == "" || disposition != 1 || ids[id] {
			return false
		}
		ids[id] = true
		if len(ids) > 1024 {
			return false
		}
	}
	return len(ids) > 0
}

// Read once and compile these exact bytes for an eligible legacy site. Never
// assert custody for an ordinary Include-based or file-backed legacy ruleset.
func captureStandaloneRules(path string) *ruleSnapshot {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > ruleVersionMaxBytes {
		return nil
	}
	f, e := os.Open(path)
	if e != nil {
		return nil
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(st, actual) {
		return nil
	}
	b, e := io.ReadAll(io.LimitReader(f, ruleVersionMaxBytes+1))
	if e != nil || int64(len(b)) != st.Size() {
		return nil
	}
	v := ruleSnapshot{SHA: reviewHash(b), Text: string(b)}
	if !validRuleSnapshot(v) {
		return nil
	}
	return &v
}

// Preserve the historical small self-contained format. For ordinary CRS, use
// the native parser's closed dependency bundle and compile those exact bytes.
func captureEffectiveRules(name string) *ruleSnapshot {
	if v := captureStandaloneRules(name); v != nil {
		return v
	}
	abs, e := filepath.Abs(name)
	if e != nil {
		return nil
	}
	b, e := rulebundle.Capture(filepath.Dir(abs), abs)
	if e != nil {
		return nil
	}
	text, e := rulebundle.Encode(b)
	if e != nil {
		return nil
	}
	return &ruleSnapshot{SHA: reviewHash([]byte(text)), Text: text}
}
func ruleEffectiveDirectives(c Config, site SiteConfig) string {
	for _, p := range c.Policies {
		if p.Name == site.Policy {
			return policyDirectives(p, effectiveRuleMode(c, site)) + pagePolicyDirectives(site.PagePolicies)
		}
	}
	return ""
}
func sameRuleSettings(a, b ruleSnapshot) bool {
	if rulebundle.Is(a.Text) != rulebundle.Is(b.Text) {
		return false
	}
	if rulebundle.Is(a.Text) {
		x, e := rulebundle.Decode(a.Text)
		y, f := rulebundle.Decode(b.Text)
		if e != nil || f != nil || x.Entry != y.Entry {
			return false
		}
		xs, xe := x.StableSettings()
		ys, ye := y.StableSettings()
		return xe == nil && ye == nil && xs == ys
	}
	return standaloneDirectives(a.Text) == standaloneDirectives(b.Text)
}

func ruleContext(c Config, site SiteConfig) string {
	for _, p := range c.Policies {
		if p.Name == site.Policy {
			b, e := json.Marshal(struct {
				Policy          PolicyConfig
				Mode, AIMode    string
				Pages           []PagePolicy
				GlobalBodyLimit int
			}{p, effectiveRuleMode(c, site), site.AIMode, site.PagePolicies, c.RequestBodyLimit})
			if e == nil {
				return reviewHash(b)
			}
		}
	}
	return ""
}
func effectiveRuleMode(c Config, s SiteConfig) string {
	if s.EngineMode != "" {
		return s.EngineMode
	}
	return c.EngineMode
}

// Version changes cannot alter inspection/audit directives: those are governed
// independently by existing policy configuration, not the rule rollout path.
func standaloneDirectives(text string) string {
	var lines []string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "SecRule ") {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

type ruleReplayObservation struct {
	IDs         []int  `json:"rule_ids"`
	Interrupted bool   `json:"interrupted"`
	Phase       string `json:"interruption_phase,omitempty"`
}
type ruleReplayDelta struct {
	Sample    int                   `json:"sample"`
	Baseline  ruleReplayObservation `json:"baseline"`
	Candidate ruleReplayObservation `json:"candidate"`
	Added     []int                 `json:"added_rule_ids"`
	Removed   []int                 `json:"removed_rule_ids"`
}
type ruleReplayEvidence struct {
	Schema    string            `json:"schema"`
	Status    string            `json:"status"`
	Baseline  string            `json:"baseline_sha256"`
	Candidate string            `json:"candidate_sha256"`
	Corpus    string            `json:"corpus_sha256"`
	Generated string            `json:"generated_at"`
	PolicySHA string            `json:"policy_directives_sha256,omitempty"`
	Samples   int               `json:"samples"`
	Changed   int               `json:"changed_samples"`
	Newly     int               `json:"newly_interrupted"`
	NoLonger  int               `json:"no_longer_interrupted"`
	Details   []ruleReplayDelta `json:"details"`
}

func validReplayObservation(o ruleReplayObservation) bool {
	if o.IDs == nil || len(o.IDs) > 4096 {
		return false
	}
	for i, id := range o.IDs {
		if id < 0 || i > 0 && id <= o.IDs[i-1] {
			return false
		}
	}
	if !o.Interrupted {
		return o.Phase == ""
	}
	return o.Phase == "request_headers" || o.Phase == "request_body_write" || o.Phase == "request_body" || o.Phase == "response_headers" || o.Phase == "response_body_write" || o.Phase == "response_body"
}
func replayDifference(a, b []int) []int {
	var out []int
	j := 0
	for _, id := range b {
		for j < len(a) && a[j] < id {
			j++
		}
		if j == len(a) || a[j] != id {
			out = append(out, id)
		}
	}
	return out
}
func parseRuleReplay(raw string) (ruleReplayEvidence, bool) {
	var rep ruleReplayEvidence
	if validateBoundedAPIJSON([]byte(raw), true, 32, 4096) != nil {
		return rep, false
	}
	var tree any
	if json.Unmarshal([]byte(raw), &tree) != nil || !reviewCanonicalKeys(tree) {
		return rep, false
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&rep) != nil || dec.Decode(new(any)) != io.EOF || (rep.Schema != "waf-e012-request-replay-v1" && rep.Schema != "waf-e012-effective-replay-v2") || rep.Status != "COMPARED_NOT_APPROVED" || !validReviewDigest(rep.Corpus) || rep.Samples < 1 || rep.Samples > 2000 || len(rep.Details) != rep.Samples {
		return rep, false
	}
	if (rep.Schema == "waf-e012-effective-replay-v2" && !validReviewDigest(rep.PolicySHA)) || (rep.Schema == "waf-e012-request-replay-v1" && rep.PolicySHA != "") {
		return rep, false
	}
	if _, err := time.Parse(time.RFC3339Nano, rep.Generated); err != nil {
		return rep, false
	}
	changed, newly, noLonger := 0, 0, 0
	for i, d := range rep.Details {
		if d.Sample != i+1 || !validReplayObservation(d.Baseline) || !validReplayObservation(d.Candidate) {
			return rep, false
		}
		if !reflect.DeepEqual(d.Added, replayDifference(d.Baseline.IDs, d.Candidate.IDs)) || !reflect.DeepEqual(d.Removed, replayDifference(d.Candidate.IDs, d.Baseline.IDs)) {
			return rep, false
		}
		if len(d.Added)+len(d.Removed) > 0 || d.Baseline.Interrupted != d.Candidate.Interrupted || d.Baseline.Phase != d.Candidate.Phase {
			changed++
		}
		if !d.Baseline.Interrupted && d.Candidate.Interrupted {
			newly++
		}
		if d.Baseline.Interrupted && !d.Candidate.Interrupted {
			noLonger++
		}
	}
	return rep, changed == rep.Changed && newly == rep.Newly && noLonger == rep.NoLonger
}
func validRuleVersion(v *siteRuleVersion) bool {
	if v == nil {
		return true
	}
	if !validRuleSnapshot(v.Current) || !validRuleSnapshot(v.Previous) || v.Current.SHA == v.Previous.SHA || !validReviewDigest(v.ContextSHA) || !validReviewDigest(v.ReportSHA) || len(v.Report) == 0 || len(v.Report) > ruleVersionReportMax || reviewHash([]byte(v.Report)) != v.ReportSHA || !sameRuleSettings(v.Current, v.Previous) {
		return false
	}
	rep, ok := parseRuleReplay(v.Report)
	if !ok || (rulebundle.Is(v.Current.Text) && rep.Schema != "waf-e012-effective-replay-v2") {
		return false
	}
	if v.Action == "update" {
		return rep.Baseline == v.Previous.SHA && rep.Candidate == v.Current.SHA
	}
	// A rollback preserves the same reviewed comparison (not a new simulation).
	return v.Action == "rollback" && ((rep.Baseline == v.Previous.SHA && rep.Candidate == v.Current.SHA) || (rep.Candidate == v.Previous.SHA && rep.Baseline == v.Current.SHA))
}
func validateRuleVersions(c Config) error {
	total := 0
	for _, site := range c.Sites {
		if v := site.RuleVersion; v != nil {
			if (c.HA.Enabled && !haPeerLaneConfig(c.HA)) || !validRuleVersion(v) {
				return errors.New("invalid or unsupported managed rule version")
			}
			b, e := json.Marshal(v)
			if e != nil {
				return e
			}
			total += len(b)
			if total > ruleVersionMaxTotal {
				return errors.New("managed rule version capacity exceeded")
			}
		}
	}
	return nil
}

// A batch is one site. Every batch uses a fresh existing policy proposal and
// exact active base digest. The existing durable intent/outcome journal blocks
// dispatch after uncertain failure. No autonomous continuation or approval.
func reviewRuleChanges(rt *runtimeState, candidate Config) error {
	if rt == nil {
		return errors.New("runtime unavailable")
	}
	if siteLifecycleChanged(rt.cfg, candidate) {
		_, _, err := ruleTransitionPins(rt, candidate)
		return err
	}
	changes := 0
	before, err := cloneConfig(rt.cfg)
	if err != nil {
		return err
	}
	after, err := cloneConfig(candidate)
	if err != nil {
		return err
	}
	if len(before.Sites) != len(after.Sites) {
		return errors.New("site inventory changed")
	}
	for i, old := range before.Sites {
		next := after.Sites[i]
		if old.Name != next.Name {
			return errors.New("site inventory changed")
		}
		if !reflect.DeepEqual(old.RuleVersion, next.RuleVersion) {
			changes++
			if ((before.HA.Enabled || after.HA.Enabled) && !haPeerRuleOnly(rt.cfg, candidate)) || next.RuleVersion == nil || !validRuleVersion(next.RuleVersion) {
				return errors.New("unsupported rule transition")
			}
			v := next.RuleVersion
			live, ok := rt.ruleSnapshots[old.Name]
			if !ok || live != v.Previous || v.ContextSHA != ruleContext(rt.cfg, old) || v.ContextSHA != ruleContext(candidate, next) {
				return errors.New("active rule snapshot or context changed")
			}
			if err := platformSwitchesOnBlocking(live.Text, v.Current.Text, time.Now()); err != nil {
				return err
			}
			if rulebundle.Is(v.Current.Text) {
				rep, ok := parseRuleReplay(v.Report)
				if !ok || rep.PolicySHA != reviewHash([]byte(ruleEffectiveDirectives(candidate, next))) {
					return errors.New("effective replay policy mismatch")
				}
			}
			if v.Action == "rollback" {
				prior := old.RuleVersion
				if prior == nil || prior.ContextSHA != v.ContextSHA || v.Current != prior.Previous || v.Previous != prior.Current || v.ReportSHA != prior.ReportSHA || v.Report != prior.Report {
					return errors.New("rollback must restore exact previous snapshot")
				}
			}
		}
		before.Sites[i].RuleVersion = nil
		after.Sites[i].RuleVersion = nil
	}
	if changes == 0 {
		if len(before.Policies) != len(after.Policies) || reviewedRuntimeSettingsChanged(before, after) || reviewAdminOnlyChanged(before, after) {
			_, _, err := ruleTransitionPins(rt, candidate)
			return err
		}
		return nil
	}
	if directUpdateInstallEnabled() {
		return errors.New("managed rule changes require offline update mode; disable direct in-process replacement")
	}
	if changes != 1 || !reflect.DeepEqual(before, after) {
		return errors.New("one isolated site rule version per review")
	}
	if _, _, err := ruleTransitionPins(rt, candidate); err != nil {
		return err
	}
	for _, site := range before.Sites {
		if site.TemporaryException != nil {
			return errors.New("rule version review requires no configured temporary exception")
		}
	}
	return nil
}

func ruleVersionsChanged(before, after Config) bool {
	if siteLifecycleChanged(before, after) && exactSiteLifecycleDelta(before, after) {
		return false
	}
	if len(before.Sites) != len(after.Sites) {
		return true
	}
	for i := range before.Sites {
		if !reflect.DeepEqual(before.Sites[i].RuleVersion, after.Sites[i].RuleVersion) {
			return true
		}
	}
	return false
}

func ruleTransitionPins(rt *runtimeState, candidate Config) (map[string]ruleSnapshot, map[string]ruleSnapshot, error) {
	if rt == nil {
		return nil, nil, errors.New("rule batch runtime unavailable")
	}
	if siteLifecycleChanged(rt.cfg, candidate) {
		if !exactSiteLifecycleDelta(rt.cfg, candidate) {
			return nil, nil, errors.New("invalid site lifecycle transition")
		}
		// Validate the complete old snapshot set using the existing authority.
		_, rollback, err := ruleTransitionPins(rt, rt.cfg)
		if err != nil {
			return nil, nil, err
		}
		target := map[string]ruleSnapshot{}
		for _, s := range candidate.Sites {
			if pin, ok := rollback[s.Name]; ok {
				target[s.Name] = pin
				continue
			}
			found := false
			for _, prior := range rt.cfg.Sites {
				if prior.Policy == s.Policy && prior.RuleVersion == nil {
					pin := rollback[prior.Name]
					if found && target[s.Name] != pin {
						return nil, nil, errors.New("ambiguous template rule pins")
					}
					target[s.Name] = pin
					found = true
				}
			}
			if !found {
				return nil, nil, errors.New("missing template rule pin")
			}
		}
		return target, rollback, nil
	}
	if len(rt.cfg.Sites) != len(candidate.Sites) {
		return nil, nil, errors.New("rule batch runtime unavailable")
	}
	target := map[string]ruleSnapshot{}
	rollback := map[string]ruleSnapshot{}
	legacy := map[string]*ruleSnapshot{}
	for i, old := range rt.cfg.Sites {
		next := candidate.Sites[i]
		live, ok := rt.ruleSnapshots[old.Name]
		if old.Name != next.Name || !ok || !validRuleSnapshot(live) {
			return nil, nil, errors.New("all site rule bytes must be known before runtime rebuild")
		}
		if old.RuleVersion == nil {
			var current *ruleSnapshot
			for _, p := range rt.cfg.Policies {
				if p.Name == old.Policy {
					var found bool
					current, found = legacy[p.RulesPath]
					if !found {
						current = captureEffectiveRules(p.RulesPath)
						legacy[p.RulesPath] = current
					}
					break
				}
			}
			if current == nil || *current != live {
				return nil, nil, errors.New("legacy rule source changed since runtime load")
			}
		} else if old.RuleVersion.Current != live {
			return nil, nil, errors.New("managed rule identity mismatch")
		}
		rollback[old.Name] = live
		target[next.Name] = live
		if next.RuleVersion != nil {
			target[next.Name] = next.RuleVersion.Current
		}
	}
	return target, rollback, nil
}

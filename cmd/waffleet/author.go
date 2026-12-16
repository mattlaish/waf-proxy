//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const authorLimit = 1 << 20
const authorAggregate = 4 << 20

type preparation struct {
	Schema       string          `json:"schema"`
	Version      string          `json:"version"`
	Commit       string          `json:"commit"`
	BaseConfig   string          `json:"base_config_sha256"`
	BasePolicy   string          `json:"base_policy_sha256"`
	Before       json.RawMessage `json:"before"`
	After        json.RawMessage `json:"after,omitempty"`
	TargetConfig string          `json:"target_config_sha256,omitempty"`
	TargetPolicy string          `json:"target_policy_sha256,omitempty"`
}
type authorRow struct {
	ID, Draft, Before, After, TargetPolicy, TargetConfig string
	Changes                                              []string
}
type authorView struct {
	Base, Digest, ExportPath string
	Batch                    int
	Rows                     []authorRow
}
type authorPrepared struct {
	Plan                 plan
	Digest, DirectoryKey string
	Policies             map[string][]byte
}

func authorFormValues(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		return nil, errors.New("invalid form")
	}
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 3*authorAggregate+16384))
	if e != nil {
		return nil, e
	}
	v, e := url.ParseQuery(string(b))
	if e != nil {
		return nil, e
	}
	if len(v) > 22 {
		return nil, errors.New("field count")
	}
	total := 0
	for k, a := range v {
		if k == "pick" && len(a) >= 1 && len(a) <= 16 {
			continue
		}
		if len(a) != 1 {
			return nil, errors.New("duplicate form field")
		}
		if strings.HasPrefix(k, "draft_") && identifier.MatchString(strings.TrimPrefix(k, "draft_")) {
			total += len(a[0])
			if len(a[0]) > authorLimit || total > authorAggregate {
				return nil, errors.New("draft bounds")
			}
			continue
		}
		switch k {
		case "action", "csrf", "base", "batch", "approval":
			if len(a[0]) > 128 {
				return nil, errors.New("field bounds")
			}
		default:
			return nil, errors.New("unknown form field")
		}
	}
	return v, nil
}

// The only editable object is the existing review policy subset. Strict parsing
// prevents aliases, unknown top-level fields and duplicate keys before sending.
func authorPolicy(raw []byte) ([]byte, error) {
	var draft struct {
		EngineMode string            `json:"engine_mode"`
		Policies   []json.RawMessage `json:"policies"`
		Sites      []json.RawMessage `json:"sites"`
	}
	if len(raw) == 0 || len(raw) > authorLimit || strict(raw, &draft) != nil || draft.Policies == nil || draft.Sites == nil || draft.EngineMode == "" {
		return nil, errors.New("invalid draft")
	}
	b, e := json.MarshalIndent(draft, "", "  ")
	if e != nil || len(b)+1 > authorLimit {
		return nil, errors.New("draft bounds")
	}
	return append(b, '\n'), nil
}
func authorReady(n node, v inventory) bool {
	if n.Stage != nil || n.Proposal != nil || v.HA || v.Audit != "ready" || v.Health != "ALL_REPORTED_UP_NOT_QUALIFIED" || v.Version != n.ExpectedVersion || v.Commit != n.ExpectedCommit || v.Config != n.ExpectedConfig || v.Policy != n.ExpectedPolicy || v.Review.Pending || v.Review.Emergency {
		return false
	}
	switch v.Review.State {
	case "", "applied", "withdrawn", "rejected", "replaced":
		return true
	}
	return false
}
func requestPreparation(n node, token string, draft []byte) (preparation, error) {
	var p preparation
	b, e := json.Marshal(struct {
		Version    string          `json:"version"`
		Commit     string          `json:"commit"`
		BaseConfig string          `json:"base_config_sha256"`
		BasePolicy string          `json:"base_policy_sha256"`
		Draft      json.RawMessage `json:"draft,omitempty"`
	}{n.ExpectedVersion, n.ExpectedCommit, n.ExpectedConfig, n.ExpectedPolicy, draft})
	if e != nil {
		return p, e
	}
	raw, e := request(n, token, http.MethodPost, preparePath, b)
	if e != nil || strict(raw, &p) != nil || p.Schema != "waf.fleet.policy-prepare.v1" || p.Version != n.ExpectedVersion || p.Commit != n.ExpectedCommit || p.BaseConfig != n.ExpectedConfig || p.BasePolicy != n.ExpectedPolicy {
		return preparation{}, errors.New("preparation unavailable or stale")
	}
	if _, e = authorPolicy(p.Before); e != nil {
		return preparation{}, e
	}
	if len(draft) == 0 {
		if len(p.After) != 0 || p.TargetConfig != "" || p.TargetPolicy != "" {
			return preparation{}, errors.New("unexpected target")
		}
	} else {
		if _, e = authorPolicy(p.After); e != nil || !hex64.MatchString(p.TargetConfig) || !hex64.MatchString(p.TargetPolicy) || p.TargetConfig == n.ExpectedConfig || p.TargetPolicy == n.ExpectedPolicy {
			return preparation{}, errors.New("target unavailable")
		}
	}
	return p, nil
}

// Bounded structural field differences, with complete side-by-side editable
// projections for review. Arrays are compared as a unit (order is significant).
func authorChanges(before, after []byte) []string {
	decode := func(b []byte) map[string]json.RawMessage {
		var m map[string]json.RawMessage
		_ = json.Unmarshal(b, &m)
		return m
	}
	a, b := decode(before), decode(after)
	var out []string
	for _, key := range []string{"engine_mode", "policies", "sites"} {
		if bytes.Equal(a[key], b[key]) {
			continue
		}
		if key == "engine_mode" {
			out = append(out, key)
			continue
		}
		var x, y []json.RawMessage
		_ = json.Unmarshal(a[key], &x)
		_ = json.Unmarshal(b[key], &y)
		if len(x) != len(y) {
			out = append(out, key+" inventory changed")
		}
		for i := 0; i < min(len(x), len(y)); i++ {
			if len(out) >= 128 {
				break
			}
			if bytes.Equal(x[i], y[i]) {
				continue
			}
			m, n := decode(x[i]), decode(y[i])
			keys := map[string]bool{}
			for k := range m {
				keys[k] = true
			}
			for k := range n {
				keys[k] = true
			}
			sorted := make([]string, 0, len(keys))
			for k := range keys {
				sorted = append(sorted, k)
			}
			sort.Strings(sorted)
			for _, k := range sorted {
				if !bytes.Equal(m[k], n[k]) {
					out = append(out, fmt.Sprintf("%s[%d].%s", key, i, k))
					if len(out) >= 128 {
						break
					}
				}
			}
		}
	}
	if len(out) >= 128 {
		return append(out[:128], "Additional differences: inspect complete before/after")
	}
	return out
}

// Generate paths from trusted journal root and an exact preparation identity,
// never from browser paths. Bind the full selected plan, base source, input
// bytes, and independently prepared target values before naming the export.
func buildAuthorPlan(selected plan, baseDigest, root string, drafts map[string][]byte, targets map[string]preparation) (authorPrepared, error) {
	out := authorPrepared{Plan: selected, Policies: drafts}
	out.Plan.Nodes = append([]node(nil), selected.Nodes...)
	if !uiDir(root) || !hex64.MatchString(baseDigest) || len(drafts) != len(selected.Nodes) || len(targets) != len(selected.Nodes) {
		return out, errors.New("export inputs refused")
	}
	type binding struct{ ID, DraftSHA, Config, Policy string }
	var bindings []binding
	for _, n := range selected.Nodes {
		p := targets[n.ID]
		b := drafts[n.ID]
		if len(b) == 0 || p.BaseConfig != n.ExpectedConfig || p.BasePolicy != n.ExpectedPolicy || !hex64.MatchString(p.TargetPolicy) || !hex64.MatchString(p.TargetConfig) || p.TargetPolicy == n.ExpectedPolicy || p.TargetConfig == n.ExpectedConfig || n.Stage != nil || n.Proposal != nil {
			return out, errors.New("target refused")
		}
		bindings = append(bindings, binding{n.ID, hash(b), p.TargetConfig, p.TargetPolicy})
	}
	seed, e := json.Marshal(struct {
		Schema, Base string
		Plan         plan
		Bindings     []binding
	}{"waf.fleet.author-export.v1", baseDigest, selected, bindings})
	if e != nil {
		return out, e
	}
	out.DirectoryKey = hash(seed)
	for i := range out.Plan.Nodes {
		n := &out.Plan.Nodes[i]
		p := targets[n.ID]
		path := filepath.Join(root, out.DirectoryKey, fmt.Sprintf("%02d-policy.json", i))
		for _, peer := range selected.Nodes {
			if path == peer.TokenFile {
				return out, errors.New("credential path collision")
			}
		}
		n.Stage = &stageSpec{Prepared: true, PolicyFile: path, PolicySHA: hash(drafts[n.ID]), TargetPolicy: p.TargetPolicy, TargetConfig: p.TargetConfig}
		if !validStageSpec(*n) {
			return out, errors.New("invalid stage plan")
		}
	}
	b, e := json.MarshalIndent(out.Plan, "", "  ")
	if e != nil || len(b)+1 > 128<<10 {
		return out, errors.New("plan bounds")
	}
	out.Digest = hash(append(b, '\n'))
	return out, nil
}
func exportAuthorPlan(root string, p authorPrepared) (string, error) {
	d, e := runDir(root, p.DirectoryKey)
	if e != nil {
		return "", e
	}
	for i, n := range p.Plan.Nodes {
		name := fmt.Sprintf("%02d-policy.json", i)
		if filepath.Join(d, name) != n.Stage.PolicyFile {
			return "", errors.New("export path mismatch")
		}
		if e = record(d, name, json.RawMessage(p.Policies[n.ID])); e != nil {
			return "", e
		}
		b, e := privateRead(n.Stage.PolicyFile, authorLimit)
		if e != nil || hash(b) != n.Stage.PolicySHA {
			return "", errors.New("policy export uncertain")
		}
	}
	// Publish the private stage-only plan last. No dispatch, no approval
	// receipt, no automatic launch-plan change. Failed export needs inspection.
	if e = record(d, "stage-plan.json", p.Plan); e != nil {
		return "", e
	}
	path := filepath.Join(d, "stage-plan.json")
	_, digest, e := loadPlan(path, false)
	if e != nil || digest != p.Digest {
		return "", errors.New("plan export uncertain")
	}
	return path, nil
}

func (u *fleetUI) author(page *uiPage, v url.Values) {
	refuse := func() {
		page.Message = "Preparation refused or source/node state changed. No Stage or Apply. Inspect node authority before retrying."
	}
	action := v.Get("action")
	if action != "author-open" && action != "author-preview" && action != "author-export" {
		refuse()
		return
	}
	if u.paths["inventory"] == "" || v.Get("base") == "" || v.Get("batch") == "" || len(v["pick"]) == 0 {
		refuse()
		return
	}
	base, baseDigest, e := loadPlan(u.paths["inventory"], false)
	if e != nil {
		refuse()
		return
	}
	for _, n := range base.Nodes {
		if n.Proposal != nil || n.Stage != nil {
			refuse()
			return
		}
	}
	selected, _, e := selectUIPlan(base, baseDigest, v, "edit")
	if e != nil {
		refuse()
		return
	}
	drafts := map[string][]byte{}
	targets := map[string]preparation{}
	total := 0
	for _, n := range selected.Nodes {
		if action != "author-open" {
			b, e := authorPolicy([]byte(v.Get("draft_" + n.ID)))
			if e != nil {
				refuse()
				return
			}
			total += len(b)
			if total > authorAggregate {
				refuse()
				return
			}
			drafts[n.ID] = b
		}
	}
	for k := range v {
		if strings.HasPrefix(k, "draft_") {
			if _, ok := drafts[strings.TrimPrefix(k, "draft_")]; !ok {
				refuse()
				return
			}
		}
	}
	if (action == "author-export" && !hex64.MatchString(v.Get("approval"))) || (action != "author-export" && v.Get("approval") != "") {
		refuse()
		return
	}
	ts, e := tokens(base)
	if e != nil {
		refuse()
		return
	}
	view := &authorView{Base: baseDigest, Batch: selected.BatchSize}
	responseBytes := 0
	editorBytes := 0
	for _, n := range selected.Nodes {
		observed, e := observe(n, ts[n.ID])
		if e != nil || !authorReady(n, observed) {
			refuse()
			return
		}
		p, e := requestPreparation(n, ts[n.ID], drafts[n.ID])
		if e != nil {
			refuse()
			return
		}
		before, e := authorPolicy(p.Before)
		if e != nil {
			refuse()
			return
		}
		row := authorRow{ID: n.ID, Draft: string(before), Before: string(before)}
		if action != "author-open" {
			after, e := authorPolicy(p.After)
			if e != nil {
				refuse()
				return
			}
			row.Draft = string(drafts[n.ID])
			row.After = string(after)
			row.TargetConfig = p.TargetConfig
			row.TargetPolicy = p.TargetPolicy
			row.Changes = authorChanges(p.Before, p.After)
			targets[n.ID] = p
		}
		responseBytes += len(row.Draft) + len(row.Before) + len(row.After)
		editorBytes += len(row.Draft)
		if responseBytes > 3*authorAggregate || editorBytes > authorAggregate {
			refuse()
			return
		}
		view.Rows = append(view.Rows, row)
	}
	if action != "author-open" {
		p, e := buildAuthorPlan(selected, baseDigest, u.journal, drafts, targets)
		if e != nil {
			refuse()
			return
		}
		view.Digest = p.Digest
		if action == "author-export" {
			if v.Get("approval") != p.Digest {
				page.Message = "Preview changed; review the new digest before export. No dispatch."
				page.Author = view
				return
			}
			// The source must still be exactly the one reviewed. Recheck local
			// session time under the auth lock before publishing private files.
			_, current, e := loadPlan(u.paths["inventory"], false)
			u.auth.Lock()
			live := time.Now().Before(u.expiry) && uiEqual(v.Get("csrf"), u.csrf)
			u.auth.Unlock()
			if e != nil || current != baseDigest || !live {
				refuse()
				return
			}
			path, e := exportAuthorPlan(u.journal, p)
			if e != nil {
				page.Message = "Local export refused or uncertain; inspect private directory. No Stage or Apply."
				return
			}
			view.ExportPath = path
		}
	}
	page.Author = view
}

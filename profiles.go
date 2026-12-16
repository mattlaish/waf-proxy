package main

// Content- and structure-driven page profiling.
//
// The pipeline: LEARN (content signals from the crawler + structure from the
// path tree) → SUGGEST a page profile per URL → REVIEW (LLM second opinion or
// human) → APPLY (bind the profile as a page policy, optionally auto-applied
// above a confidence threshold).
//
// A "profile" is a pre-built, named bundle of CRS-family tuning (which rule
// families to strengthen/relax and at what paranoia) that maps onto the
// existing per-URL page-policy compiler. It is NOT a separate engine per page —
// it compiles to path-gated SecLang inside the site's one engine.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// ── profile catalog ─────────────────────────────────────────────────────

// A Profile expresses intent as CRS-family tuning. Families we care about:
//
//	sqli  = 942xxx   xss = 941xxx   rce = 932xxx   lfi = 930xxx
//	rfi   = 931xxx   php = 933xxx   session = 943xxx   protocol = 920/921xxx
//	scanner = 913xxx
//
// A profile sets a paranoia level and a mode, and can relax families that are
// irrelevant to a page (to cut false positives) via CRS family rule-id ranges.
type Profile struct {
	Name          string   `json:"name"`
	Label         string   `json:"label"`
	Mode          string   `json:"mode,omitempty"` // "" inherit | On | DetectionOnly | Off
	ParanoiaLevel int      `json:"paranoia_level"` // 0 inherit
	RelaxFamilies []string `json:"relax_families,omitempty"`
	Description   string   `json:"description"`
	BuiltIn       bool     `json:"built_in"`
}

// crsFamilyRanges maps a family key to the CRS rule-id ranges to remove when a
// profile relaxes that family. Removing whole ranges is coarse but predictable.
var crsFamilyRanges = map[string][]int{
	// family: representative CRS rule ids (PL1 anchors); relaxing removes these
	"sqli":     {942100, 942110, 942150, 942190, 942200, 942260, 942300, 942370, 942410, 942430},
	"xss":      {941100, 941110, 941130, 941160, 941170, 941180, 941320, 941350},
	"rce":      {932100, 932105, 932115, 932130, 932160, 932170},
	"lfi":      {930100, 930110, 930120},
	"rfi":      {931100, 931110, 931120, 931130},
	"php":      {933100, 933110, 933120, 933150, 933160},
	"session":  {943100, 943110, 943120},
	"protocol": {920100, 920160, 920170, 920270, 920280, 921110, 921150},
	"scanner":  {913100, 913110, 913120},
}

func builtinProfiles() []Profile {
	return []Profile{
		{Name: "form-sqli-xss", Label: "Forms — strict protection", Mode: "On", ParanoiaLevel: 3,
			Description: "Checks submitted fields for database injection and malicious scripts. Uses inspection sensitivity 3.", BuiltIn: true},
		{Name: "query-hardened", Label: "Search and URL parameters", Mode: "On", ParanoiaLevel: 2,
			Description: "Checks values in the URL query string for injection attacks. Uses inspection sensitivity 2.", BuiltIn: true},
		{Name: "upload-strict", Label: "File uploads — strict protection", Mode: "On", ParanoiaLevel: 3,
			Description: "Checks upload requests for command execution, malicious code, and file-access attacks. Does not scan files for viruses.", BuiltIn: true},
		{Name: "api-json", Label: "API / JSON", Mode: "On", ParanoiaLevel: 2,
			RelaxFamilies: []string{"xss"},
			Description:   "Checks JSON requests for injection attacks with fewer script checks. Use for data that is not displayed as HTML.", BuiltIn: true},
		{Name: "static-lenient", Label: "Static files — monitor only", Mode: "DetectionOnly", ParanoiaLevel: 1,
			RelaxFamilies: []string{"sqli", "rce", "php", "session"},
			Description:   "Records security findings for files and pages without input fields. This preset does not block requests.", BuiltIn: true},
	}
}

// toPagePolicy converts a profile bound at path into the page-policy the engine
// compiles. Relaxed families become rule-id exclusions.
func (p Profile) toPagePolicy(path string) PagePolicy {
	var excl []int
	for _, fam := range p.RelaxFamilies {
		excl = append(excl, crsFamilyRanges[fam]...)
	}
	sort.Ints(excl)
	return PagePolicy{
		Path: path, Match: "prefix", Mode: p.Mode, ParanoiaLevel: p.ParanoiaLevel,
		ExcludeRuleIDs: excl, Note: "profile: " + p.Name, Source: "profile:" + p.Name,
	}
}

func profileByName(list []Profile, name string) (Profile, bool) {
	for _, p := range list {
		if p.Name == name {
			return p, true
		}
	}
	return Profile{}, false
}

// ── content signals (learned by the crawler) ────────────────────────────

type pageSignal struct {
	hasForm     bool
	postForm    bool
	inputs      int
	hasPassword bool
	hasFile     bool
	hasHidden   bool
	queryParams int
	json        bool
	static      bool
	seenPost    bool
	crawled     bool
	fields      []DiscoveredField
}

type DiscoveredField struct {
	Name            string `json:"name"`
	Type            string `json:"type"`
	Method          string `json:"method"`
	Action          string `json:"action,omitempty"`
	Required        bool   `json:"required,omitempty"`
	DiscoverySource string `json:"discovery_source,omitempty"` // passive | crawled | both
}

const (
	fieldSourcePassive = "passive"
	fieldSourceCrawled = "crawled"
	fieldSourceBoth    = "both"
	passiveBodyLimit   = 64 << 10
	passiveFieldLimit  = 128
)

var (
	formTagRE  = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	fieldTagRE = regexp.MustCompile(`(?is)<(input|textarea|select)\b([^>]*)>`)
	attrRE     = regexp.MustCompile(`(?i)([a-z_:][-a-z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
)

func htmlAttrs(raw string) map[string]string {
	out := map[string]string{}
	for _, match := range attrRE.FindAllStringSubmatch(raw, -1) {
		value := match[2]
		if value == "" {
			value = match[3]
		}
		if value == "" {
			value = match[4]
		}
		out[strings.ToLower(match[1])] = value
	}
	return out
}

func discoverFields(body string) []DiscoveredField {
	seen := map[string]bool{}
	var out []DiscoveredField
	for _, form := range formTagRE.FindAllStringSubmatch(body, -1) {
		formAttrs := htmlAttrs(form[1])
		method := strings.ToUpper(formAttrs["method"])
		if method == "" {
			method = "GET"
		}
		for _, tag := range fieldTagRE.FindAllStringSubmatch(form[2], -1) {
			attrs := htmlAttrs(tag[2])
			name := strings.TrimSpace(attrs["name"])
			if !validFieldName(name) || seen[method+"\x00"+name] {
				continue
			}
			seen[method+"\x00"+name] = true
			kind := strings.ToLower(attrs["type"])
			if kind == "" {
				kind = strings.ToLower(tag[1])
				if kind == "input" {
					kind = "text"
				}
			}
			_, required := attrs["required"]
			if !required {
				required = regexp.MustCompile(`(?i)(^|\s)required(?:\s|$)`).MatchString(tag[2])
			}
			out = append(out, DiscoveredField{Name: name, Type: kind, Method: method, Action: formAttrs["action"], Required: required, DiscoverySource: fieldSourceCrawled})
		}
	}
	return out
}

func discoverFormActions(body, pagePath string) []string {
	seen := map[string]bool{}
	var out []string
	for _, form := range formTagRE.FindAllStringSubmatch(body, -1) {
		action := normalizeFormAction(pagePath, htmlAttrs(form[1])["action"])
		if action == "" || seen[action] {
			continue
		}
		seen[action] = true
		out = append(out, action)
	}
	return out
}

func normalizeFormAction(pagePath, action string) string {
	base, err := url.Parse("http://waf.local" + pagePath)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(strings.TrimSpace(action))
	if err != nil {
		return ""
	}
	if ref.Scheme != "" && ref.Scheme != "http" && ref.Scheme != "https" {
		return ""
	}
	if ref.Host != "" && !strings.EqualFold(ref.Host, base.Host) {
		return ""
	}
	resolved := base.ResolveReference(ref)
	if resolved.Path == "" {
		return pagePath
	}
	return resolved.Path
}

func mergeFieldSource(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" || a == b {
		return a
	}
	return fieldSourceBoth
}

func mergeDiscoveredFields(existing, incoming []DiscoveredField, pagePath string) []DiscoveredField {
	out := append([]DiscoveredField(nil), existing...)
	index := map[string]int{}
	keyFor := func(f DiscoveredField) string {
		return strings.ToUpper(f.Method) + "\x00" + normalizeFormAction(pagePath, f.Action) + "\x00" + f.Name
	}
	for i := range out {
		index[keyFor(out[i])] = i
	}
	for _, f := range incoming {
		f.Method = strings.ToUpper(f.Method)
		f.Action = normalizeFormAction(pagePath, f.Action)
		if !validFieldName(f.Name) || f.Method == "" {
			continue
		}
		key := keyFor(f)
		if i, ok := index[key]; ok {
			cur := &out[i]
			cur.DiscoverySource = mergeFieldSource(cur.DiscoverySource, f.DiscoverySource)
			// HTML is authoritative for type/required metadata. Passive traffic
			// only proves that a named field was actually submitted.
			if f.DiscoverySource == fieldSourceCrawled || f.DiscoverySource == fieldSourceBoth {
				if f.Type != "" {
					cur.Type = f.Type
				}
				cur.Required = f.Required
			}
			continue
		}
		index[key] = len(out)
		out = append(out, f)
	}
	return out
}

// mergeObservedFields is the low-churn merge path for fields seen in live
// request traffic. Unlike mergeDiscoveredFields (used by crawl/admin workflows),
// it mutates the already-owned signal slice in place and avoids rebuilding a
// temporary index/string keys on every repeated request. New fields may still
// grow the slice; an unchanged field set is allocation-free.
func mergeObservedFields(existing, incoming []DiscoveredField, pagePath string) []DiscoveredField {
	for _, f := range incoming {
		f.Method = strings.ToUpper(f.Method)
		if f.Action == "" || f.Action == pagePath {
			f.Action = pagePath
		} else {
			f.Action = normalizeFormAction(pagePath, f.Action)
		}
		if !validFieldName(f.Name) || f.Method == "" {
			continue
		}

		found := -1
		for i := range existing {
			if existing[i].Name == f.Name && existing[i].Method == f.Method && existing[i].Action == f.Action {
				found = i
				break
			}
		}
		if found >= 0 {
			cur := &existing[found]
			cur.DiscoverySource = mergeFieldSource(cur.DiscoverySource, f.DiscoverySource)
			if f.DiscoverySource == fieldSourceCrawled || f.DiscoverySource == fieldSourceBoth {
				if f.Type != "" {
					cur.Type = f.Type
				}
				cur.Required = f.Required
			}
			continue
		}
		existing = append(existing, f)
	}
	return existing
}

func addPassiveField(out *[]DiscoveredField, seen map[string]bool, method, action, name, kind string) {
	name = strings.TrimSpace(name)
	if len(*out) >= passiveFieldLimit || !validFieldName(name) || seen[name] {
		return
	}
	seen[name] = true
	*out = append(*out, DiscoveredField{Name: name, Type: kind, Method: method,
		Action: action, DiscoverySource: fieldSourcePassive})
}

func passiveFields(method, path, contentType string, body []byte) []DiscoveredField {
	method = strings.ToUpper(method)
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
		return nil
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []DiscoveredField
	switch strings.ToLower(mediaType) {
	case "application/x-www-form-urlencoded":
		for _, pair := range bytes.Split(body, []byte("&")) {
			rawName := pair
			if i := bytes.IndexByte(pair, '='); i >= 0 {
				rawName = pair[:i]
			}
			name, err := url.QueryUnescape(string(rawName))
			if err == nil {
				addPassiveField(&out, seen, method, path, name, "")
			}
		}
	case "application/json", "application/merge-patch+json":
		for _, name := range topLevelJSONFieldNames(body, passiveFieldLimit) {
			addPassiveField(&out, seen, method, path, name, "")
		}
	case "multipart/form-data":
		boundary := params["boundary"]
		if boundary == "" {
			break
		}
		mr := multipart.NewReader(bytes.NewReader(body), boundary)
		for len(out) < passiveFieldLimit {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			kind := ""
			if part.FileName() != "" {
				kind = "file"
			}
			addPassiveField(&out, seen, method, path, part.FormName(), kind)
			_, _ = io.Copy(io.Discard, part)
			_ = part.Close()
		}
	}
	return out
}

func topLevelJSONFieldNames(body []byte, limit int) []string {
	if limit <= 0 {
		return nil
	}
	i := skipJSONSpace(body, 0)
	if i >= len(body) || body[i] != '{' {
		return nil
	}
	i++
	out := make([]string, 0, min(limit, 8))
	for len(out) < limit {
		i = skipJSONSpace(body, i)
		if i >= len(body) || body[i] == '}' {
			break
		}
		if body[i] != '"' {
			break
		}
		keyEnd, ok := scanJSONString(body, i)
		if !ok {
			break
		}
		var name string
		if err := json.Unmarshal(body[i:keyEnd], &name); err != nil {
			break
		}
		i = skipJSONSpace(body, keyEnd)
		if i >= len(body) || body[i] != ':' {
			break
		}
		out = append(out, name)
		i, ok = skipJSONValue(body, i+1)
		if !ok {
			break
		}
		i = skipJSONSpace(body, i)
		if i >= len(body) || body[i] == '}' {
			break
		}
		if body[i] != ',' {
			break
		}
		i++
	}
	return out
}

func skipJSONSpace(body []byte, i int) int {
	for i < len(body) {
		switch body[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func scanJSONString(body []byte, start int) (int, bool) {
	if start >= len(body) || body[start] != '"' {
		return start, false
	}
	for i := start + 1; i < len(body); i++ {
		switch body[i] {
		case '\\':
			i++ // skip the escaped byte; json.Unmarshal validates the key itself.
			if i >= len(body) {
				return len(body), false
			}
		case '"':
			return i + 1, true
		}
	}
	return len(body), false
}

// skipJSONValue advances over one JSON value without materializing its
// contents. The bounded prefix may be truncated, so this intentionally accepts
// a partial final value and lets callers retain field names observed before it.
func skipJSONValue(body []byte, i int) (int, bool) {
	i = skipJSONSpace(body, i)
	if i >= len(body) {
		return i, false
	}
	if body[i] == '"' {
		return scanJSONString(body, i)
	}
	if body[i] == '{' || body[i] == '[' {
		stack := make([]byte, 0, 8)
		if body[i] == '{' {
			stack = append(stack, '}')
		} else {
			stack = append(stack, ']')
		}
		i++
		for i < len(body) {
			if body[i] == '"' {
				var ok bool
				i, ok = scanJSONString(body, i)
				if !ok {
					return i, false
				}
				continue
			}
			switch body[i] {
			case '{':
				stack = append(stack, '}')
			case '[':
				stack = append(stack, ']')
			case '}', ']':
				if len(stack) == 0 || stack[len(stack)-1] != body[i] {
					return i, false
				}
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					return i + 1, true
				}
			}
			i++
		}
		return i, false
	}
	start := i
	for i < len(body) {
		switch body[i] {
		case ',', '}', ']', ' ', '\t', '\r', '\n':
			return i, i > start
		default:
			i++
		}
	}
	return i, i > start
}

type requestCapture struct {
	bodyPrefix    []byte
	bodyTruncated bool
	passiveFields []DiscoveredField
}

type requestCaptureContextKey struct{}

// Preserve the original body close semantics when replaying a captured prefix.
type replayRequestBody struct {
	io.Reader
	io.Closer
}

func passiveRequestSupported(r *http.Request) bool {
	if r == nil || r.Body == nil {
		return false
	}
	method := strings.ToUpper(r.Method)
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodPatch {
		return false
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	return strings.Contains(ct, "application/x-www-form-urlencoded") ||
		strings.Contains(ct, "application/json") ||
		strings.Contains(ct, "application/merge-patch+json") ||
		strings.Contains(ct, "application/graphql") ||
		strings.Contains(ct, "application/graphql+json") ||
		strings.Contains(ct, "multipart/form-data")
}

// requestBodyPrefixWrap reads at most one bounded prefix for request consumers
// that need it. Passive discovery, API schema learning, and AI share the same
// []byte via context, so the body is restored only once before Coraza/backend
// processing. API schema learning is an independent consumer: disabling passive
// discovery or AI must not silently disable typed body learning.
func requestBodyPrefixWrap(captureForAI, captureForPassive, captureForSchema bool, next http.Handler) http.Handler {
	if !captureForAI && !captureForPassive && !captureForSchema {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		needPrefix := captureForAI || ((captureForPassive || captureForSchema) && passiveRequestSupported(r))
		if !needPrefix || r.Body == nil {
			next.ServeHTTP(w, r)
			return
		}
		read, err := io.ReadAll(io.LimitReader(r.Body, passiveBodyLimit+1))
		if err != nil {
			// A failed transport read is not a complete request, even in DETECT.
			http.Error(w, "incomplete request body", http.StatusBadRequest)
			return
		}
		r.Body = replayRequestBody{Reader: io.MultiReader(bytes.NewReader(read), r.Body), Closer: r.Body}
		truncated := len(read) > passiveBodyLimit
		prefix := read
		if truncated {
			prefix = read[:passiveBodyLimit]
		}
		capture := &requestCapture{bodyPrefix: prefix, bodyTruncated: truncated}
		r = r.WithContext(context.WithValue(r.Context(), requestCaptureContextKey{}, capture))
		next.ServeHTTP(w, r)
	})
}

func requestCaptureFromRequest(r *http.Request) *requestCapture {
	if r == nil {
		return nil
	}
	capture, _ := r.Context().Value(requestCaptureContextKey{}).(*requestCapture)
	return capture
}

func requestBodyPrefixFromRequest(r *http.Request) []byte {
	if capture := requestCaptureFromRequest(r); capture != nil {
		return capture.bodyPrefix
	}
	return nil
}

func requestBodyTruncatedFromRequest(r *http.Request) bool {
	if capture := requestCaptureFromRequest(r); capture != nil {
		return capture.bodyTruncated
	}
	return false
}

// passiveDiscoveryWrap parses the shared bounded request prefix and attaches
// field names to the request context. When disabled it returns next unchanged,
// leaving no per-request wrapper or body-read cost.
func passiveDiscoveryWrap(enabled bool, next http.Handler) http.Handler {
	if !enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !passiveRequestSupported(r) {
			next.ServeHTTP(w, r)
			return
		}
		prefix := requestBodyPrefixFromRequest(r)
		if len(prefix) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		fields := passiveFields(r.Method, r.URL.Path, r.Header.Get("Content-Type"), prefix)
		if len(fields) > 0 {
			if capture := requestCaptureFromRequest(r); capture != nil {
				capture.passiveFields = fields
			}
		}
		next.ServeHTTP(w, r)
	})
}

func passiveFieldsFromRequest(r *http.Request) []DiscoveredField {
	if capture := requestCaptureFromRequest(r); capture != nil {
		return capture.passiveFields
	}
	return nil
}

type siteSignals struct {
	mu     sync.Mutex
	byPath map[string]*pageSignal
}

type signalStore struct {
	mu    sync.Mutex
	sites map[string]*siteSignals
}

func newSignalStore() *signalStore { return &signalStore{sites: map[string]*siteSignals{}} }

func (s *signalStore) forSite(site string) *siteSignals {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss := s.sites[site]
	if ss == nil {
		ss = &siteSignals{byPath: map[string]*pageSignal{}}
		s.sites[site] = ss
	}
	return ss
}

func (s *signalStore) get(site, path string) *pageSignal {
	ss := s.forSite(site)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	sig := ss.byPath[path]
	if sig == nil {
		sig = &pageSignal{}
		ss.byPath[path] = sig
	}
	return sig
}

func (s *signalStore) clear(site string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sites, site)
}

// noteContent records HTML-derived signals for a crawled page.
func (s *signalStore) noteContent(site, path, contentType, body string) []DiscoveredField {
	ss := s.forSite(site)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	sig := ss.byPath[path]
	if sig == nil {
		sig = &pageSignal{}
		ss.byPath[path] = sig
	}
	sig.crawled = true
	ct := strings.ToLower(contentType)
	sig.json = strings.Contains(ct, "json")
	isHTML := strings.Contains(ct, "html")
	sig.static = !isHTML && !sig.json && ct != ""

	if isHTML {
		low := strings.ToLower(body)
		if strings.Contains(low, "<form") {
			sig.hasForm = true
			// crude: does any form use method=post
			if strings.Contains(low, "method=\"post\"") || strings.Contains(low, "method=post") || strings.Contains(low, "method='post'") {
				sig.postForm = true
			}
		}
		sig.inputs = strings.Count(low, "<input")
		sig.hasPassword = strings.Contains(low, "type=\"password\"") || strings.Contains(low, "type=password")
		sig.hasFile = strings.Contains(low, "type=\"file\"") || strings.Contains(low, "type=file")
		sig.hasHidden = strings.Contains(low, "type=\"hidden\"")
		fields := discoverFields(body)
		for i := range fields {
			fields[i].Action = normalizeFormAction(path, fields[i].Action)
		}
		sig.fields = mergeDiscoveredFields(sig.fields, fields, path)
		// Index the same HTML metadata under its form action. This lets a page
		// policy opened on /login see a form rendered on / whose action is /login.
		for _, f := range fields {
			if f.Action == "" || f.Action == path {
				continue
			}
			target := ss.byPath[f.Action]
			if target == nil {
				target = &pageSignal{}
				ss.byPath[f.Action] = target
			}
			target.fields = mergeDiscoveredFields(target.fields, []DiscoveredField{f}, f.Action)
			target.hasForm, target.inputs = true, len(target.fields)
			if strings.EqualFold(f.Method, http.MethodPost) {
				target.postForm = true
			}
			if f.Type == "password" {
				target.hasPassword = true
			}
			if f.Type == "file" {
				target.hasFile = true
			}
		}
		return fields
	}
	return nil
}

func (s *signalStore) discoveredFields(site, path string) []DiscoveredField {
	ss := s.forSite(site)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	sig := ss.byPath[path]
	if sig == nil || len(sig.fields) == 0 {
		return []DiscoveredField{}
	}
	out := make([]DiscoveredField, len(sig.fields))
	copy(out, sig.fields)
	return out
}

// noteRequestShape records passive signals available without crawling.
func (s *signalStore) noteRequestShape(site, path, method, rawQuery, contentType string, fields []DiscoveredField) {
	ss := s.forSite(site)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	sig := ss.byPath[path]
	if sig == nil {
		sig = &pageSignal{}
		ss.byPath[path] = sig
	}
	if strings.EqualFold(method, "POST") || strings.EqualFold(method, "PUT") || strings.EqualFold(method, "PATCH") {
		sig.seenPost = true
	}
	if len(fields) > 0 {
		sig.hasForm, sig.postForm = true, true
		sig.fields = mergeObservedFields(sig.fields, fields, path)
		sig.inputs = len(sig.fields)
		for _, f := range sig.fields {
			name := strings.ToLower(f.Name)
			if f.Type == "password" || strings.Contains(name, "password") || strings.Contains(name, "passwd") {
				sig.hasPassword = true
			}
			if f.Type == "file" {
				sig.hasFile = true
			}
		}
	}
	if strings.Contains(strings.ToLower(contentType), "application/json") {
		sig.json = true // live JSON request body — real API signal, no crawl needed
	}
	if rawQuery != "" {
		n := strings.Count(rawQuery, "=")
		if n > sig.queryParams {
			sig.queryParams = n
		}
	}
}

// summary builds a short, non-sensitive description of a page's signals for
// LLM review (no field values, no bodies — just shape).
func (s *signalStore) summary(site, path string) string {
	ss := s.forSite(site)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	sig := ss.byPath[path]
	if sig == nil {
		return "No page details observed yet"
	}
	var parts []string
	if sig.crawled {
		parts = append(parts, "page scan completed")
	}
	if sig.hasForm {
		parts = append(parts, "contains a form")
	}
	if sig.postForm {
		parts = append(parts, "POST form")
	}
	if sig.inputs > 0 {
		parts = append(parts, "input fields")
	}
	if sig.hasPassword {
		parts = append(parts, "password field")
	}
	if sig.hasFile {
		parts = append(parts, "file upload")
	}
	if sig.json {
		parts = append(parts, "JSON content-type")
	}
	if sig.static {
		parts = append(parts, "static asset")
	}
	if sig.queryParams > 0 {
		parts = append(parts, "URL query fields")
	}
	if sig.seenPost {
		parts = append(parts, "form or API submission observed")
	}
	if len(parts) == 0 {
		return "No additional page details"
	}
	return strings.Join(parts, ", ")
}

type profileSuggestion struct {
	Path       string `json:"path"`
	Profile    string `json:"profile"`
	Confidence int    `json:"confidence"` // 0-100 (content-signal strength)
	Rationale  string `json:"rationale"`
	Crawled    bool   `json:"crawled"`
	Bound      string `json:"bound,omitempty"` // currently bound profile, if any
}

// classify maps a page's signals to a recommended profile + confidence.
func classify(sig *pageSignal) (profile, rationale string, confidence int) {
	switch {
	case sig.hasFile:
		return "upload-strict", "file upload input present", 90
	case sig.hasPassword:
		return "form-sqli-xss", "Contains a password field; likely a sign-in form", 92
	case sig.postForm || (sig.hasForm && sig.inputs > 0):
		return "form-sqli-xss", "HTML form with input fields", 85
	case sig.seenPost && sig.json:
		return "api-json", "JSON API submissions observed", 82
	case sig.seenPost:
		// Live POST/PUT/PATCH traffic is real write-path evidence and must
		// outrank crawl-derived "static" conclusions — a crawler only issues
		// GETs, so it can never see a write endpoint's true shape.
		return "form-sqli-xss", "Form or API submissions observed", 65
	case sig.json:
		return "api-json", "JSON content type", 80
	case sig.queryParams >= 1:
		return "query-hardened", "driven by query parameters", 70
	case sig.static:
		return "static-lenient", "static asset, no inputs", 75
	case sig.crawled:
		return "static-lenient", "Page scan found no forms or input fields", 55
	default:
		return "", "More page details are needed; select Scan linked pages", 20
	}
}

// suggestProfiles walks a site's known paths and produces suggestions, marking
// any that already have a bound profile page-policy.
func (s *signalStore) suggestProfiles(site string, bound map[string]string) []profileSuggestion {
	ss := s.forSite(site)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	out := make([]profileSuggestion, 0, len(ss.byPath))
	for path, sig := range ss.byPath {
		prof, why, conf := classify(sig)
		if prof == "" {
			continue
		}
		out = append(out, profileSuggestion{
			Path: path, Profile: prof, Confidence: conf, Rationale: why,
			Crawled: sig.crawled, Bound: bound[path],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].Path < out[j].Path
	})
	return out
}

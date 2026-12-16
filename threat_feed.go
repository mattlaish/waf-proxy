package main

// E10.1: operator-invoked, data-only feed staging. No runtime policy or
// request-path consumer. Each source lives in its own private local store.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	feedMaxPayload    = 2 << 20
	feedMaxApproval   = 16 << 10
	feedMaxState      = 8 << 20
	feedMaxIndicators = 20000
	feedMinInterval   = 900
	feedDailyAttempts = 24
	feedMaxTTL        = 86400
)

var feedNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
var feedDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var feedDNSLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type feedApproval struct {
	Schema        int    `json:"schema"`
	FeedID        string `json:"feed_id"`
	Provider      string `json:"provider"`
	SourceURL     string `json:"source_url"`
	Format        string `json:"format"`
	LicenseRef    string `json:"license_ref"`
	AuthorizedUse string `json:"authorized_use"`
	ReviewRef     string `json:"review_ref"`
	PayloadSHA    string `json:"payload_sha256"`
	IssuedAt      int64  `json:"issued_at_unix"`
	ExpiresAt     int64  `json:"expires_at_unix"`
	LicenseUntil  int64  `json:"license_until_unix"`
}
type feedIndicator struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}
type feedSnapshot struct {
	Approval    []byte `json:"approval"`
	ApprovalSHA string `json:"approval_sha256"`
	Payload     []byte `json:"payload"`
	AcquiredAt  int64  `json:"acquired_at_unix"`
	Acquisition string `json:"acquisition"`
}
type feedStore struct {
	Schema        int           `json:"schema"`
	Identity      string        `json:"identity_sha256"`
	LastClock     int64         `json:"last_clock_unix"`
	LastAttempt   int64         `json:"last_attempt_unix"`
	AttemptDay    int64         `json:"attempt_day"`
	Attempts      int           `json:"attempts"`
	HighestIssued int64         `json:"highest_issued_unix"`
	Current       *feedSnapshot `json:"current"`
	Previous      *feedSnapshot `json:"previous"`
	Withdrawn     bool          `json:"withdrawn"`
	LastResult    string        `json:"last_result"`
}

func feedDecode(raw []byte, dst any) error {
	if len(raw) == 0 || !utf8.Valid(raw) {
		return errors.New("invalid feed JSON")
	}
	scan := json.NewDecoder(bytes.NewReader(raw))
	scan.UseNumber()
	if err := packageJSONValue(scan, 0); err != nil {
		return errors.New("invalid or duplicate feed JSON")
	}
	if _, err := scan.Token(); err != io.EOF {
		return errors.New("trailing feed JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return errors.New("unsupported feed JSON schema")
	}
	return nil
}
func feedExactKeys(raw []byte, keys ...string) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if v, ok := m[k]; !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return false
		}
	}
	return true
}
func feedSafeRef(s string) bool {
	if len(s) == 0 || len(s) > 256 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if r < 32 || r > 126 {
			return false
		}
	}
	return true
}
func feedURL(raw string) bool {
	if len(raw) > 2048 || strings.ContainsAny(raw, "\r\n\t\\") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.Port() != "" || u.Hostname() != u.Host || u.String() != raw {
		return false
	}
	h := u.Hostname()
	if len(h) > 253 || !strings.Contains(h, ".") || strings.HasSuffix(h, ".") || h != strings.ToLower(h) {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	for _, part := range strings.Split(h, ".") {
		if !feedDNSLabel.MatchString(part) {
			return false
		}
	}
	// Reuse existing URL policy; no insecure or private-network exceptions.
	return validateWebhookURL(raw, NotifyConfig{}) == nil
}
func feedParseApproval(raw []byte, pin string) (feedApproval, error) {
	var a feedApproval
	if len(raw) > feedMaxApproval || !feedDigestPattern.MatchString(pin) || reviewHash(raw) != pin || feedDecode(raw, &a) != nil || !feedExactKeys(raw, "schema", "feed_id", "provider", "source_url", "format", "license_ref", "authorized_use", "review_ref", "payload_sha256", "issued_at_unix", "expires_at_unix", "license_until_unix") {
		return a, errors.New("approval content or independent pin refused")
	}
	if a.Schema != 1 || !feedNamePattern.MatchString(a.FeedID) || !feedSafeRef(a.Provider) || !feedSafeRef(a.LicenseRef) || !feedSafeRef(a.ReviewRef) || a.AuthorizedUse != "LOCAL_STAGING_AND_REVIEW" || !feedURL(a.SourceURL) || !feedDigestPattern.MatchString(a.PayloadSHA) || (a.Format != "ioc-json-v1" && a.Format != "ip-lines-v1") || a.IssuedAt <= 0 || a.ExpiresAt <= a.IssuedAt || a.ExpiresAt-a.IssuedAt > feedMaxTTL || a.LicenseUntil < a.ExpiresAt {
		return a, errors.New("approval source, format, license or validity refused")
	}
	return a, nil
}
func (a feedApproval) identity() string {
	b, _ := json.Marshal([]string{a.FeedID, a.Provider, a.SourceURL, a.Format, a.LicenseRef, a.AuthorizedUse})
	return reviewHash(b)
}
func (a feedApproval) live(now int64) bool {
	return now >= a.IssuedAt && now < a.ExpiresAt && now < a.LicenseUntil
}

func feedCanonical(kind, value string) (feedIndicator, error) {
	bad := errors.New("invalid or unsupported indicator")
	if len(value) == 0 || len(value) > 128 || strings.TrimSpace(value) != value {
		return feedIndicator{}, bad
	}
	switch kind {
	case "ip":
		ip, err := netip.ParseAddr(value)
		if err != nil || ip.Zone() != "" {
			return feedIndicator{}, bad
		}
		value = ip.Unmap().String()
	case "cidr":
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Addr().Is4In6() || p != p.Masked() {
			return feedIndicator{}, bad
		}
		value = p.String()
	case "asn":
		if !strings.HasPrefix(value, "AS") {
			return feedIndicator{}, bad
		}
		n, err := strconv.ParseUint(value[2:], 10, 32)
		if err != nil || n == 0 || value != "AS"+strconv.FormatUint(n, 10) {
			return feedIndicator{}, bad
		}
	default:
		return feedIndicator{}, bad
	}
	return feedIndicator{kind, value}, nil
}
func feedParse(a feedApproval, raw []byte) ([]feedIndicator, error) {
	if len(raw) == 0 || len(raw) > feedMaxPayload || !utf8.Valid(raw) || reviewHash(raw) != a.PayloadSHA {
		return nil, errors.New("payload size, encoding or approved digest refused")
	}
	var input []feedIndicator
	switch a.Format {
	case "ioc-json-v1":
		var doc struct {
			Schema     int               `json:"schema"`
			Indicators []json.RawMessage `json:"indicators"`
		}
		if feedDecode(raw, &doc) != nil || !feedExactKeys(raw, "schema", "indicators") || doc.Schema != 1 || doc.Indicators == nil || len(doc.Indicators) > feedMaxIndicators {
			return nil, errors.New("feed document refused")
		}
		for _, entry := range doc.Indicators {
			var v feedIndicator
			if !feedExactKeys(entry, "kind", "value") || feedDecode(entry, &v) != nil {
				return nil, errors.New("indicator record refused")
			}
			input = append(input, v)
		}
	case "ip-lines-v1":
		// A deliberately narrow interchange format, no instructions, comments,
		// URLs or hostname lookup. One IP or canonical CIDR per nonempty line.
		scanner := bufio.NewScanner(bytes.NewReader(raw))
		scanner.Buffer(make([]byte, 256), 256)
		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}
			if len(line) > 128 || len(input) >= feedMaxIndicators {
				return nil, errors.New("line feed limit")
			}
			kind := "ip"
			if bytes.Contains(line, []byte("/")) {
				kind = "cidr"
			}
			input = append(input, feedIndicator{kind, string(line)})
		}
		if scanner.Err() != nil {
			return nil, errors.New("line feed limit")
		}
	default:
		return nil, errors.New("unsupported feed format")
	}
	if len(input) == 0 {
		return nil, errors.New("empty feed needs separate withdrawal")
	}
	seen := map[feedIndicator]bool{}
	out := make([]feedIndicator, 0, len(input))
	for _, v := range input {
		n, err := feedCanonical(v.Kind, v.Value)
		if err != nil || seen[n] {
			return nil, errors.New("invalid or duplicate canonical indicator")
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind == out[j].Kind {
			return out[i].Value < out[j].Value
		}
		return out[i].Kind < out[j].Kind
	})
	return out, nil
}
func feedValidateSnapshot(s *feedSnapshot, identity string) (feedApproval, []feedIndicator, error) {
	if s == nil {
		return feedApproval{}, nil, errors.New("snapshot absent")
	}
	a, err := feedParseApproval(s.Approval, s.ApprovalSHA)
	if err != nil || a.identity() != identity || !a.live(s.AcquiredAt) || (s.Acquisition != "https" && s.Acquisition != "local_import") {
		return a, nil, errors.New("snapshot approval or acquisition refused")
	}
	v, err := feedParse(a, s.Payload)
	return a, v, err
}
func feedValidateStore(s feedStore) error {
	if s.Schema != 1 || !feedDigestPattern.MatchString(s.Identity) || s.LastClock <= 0 || s.LastAttempt < 0 || s.LastAttempt > s.LastClock || s.Attempts < 0 || s.Attempts > feedDailyAttempts || s.HighestIssued < 0 || s.HighestIssued > s.LastClock || s.AttemptDay < 0 || (s.LastAttempt == 0 && (s.Attempts != 0 || s.AttemptDay != 0)) || (s.LastAttempt != 0 && (s.Attempts == 0 || s.AttemptDay != s.LastAttempt/86400)) {
		return errors.New("invalid feed state envelope")
	}
	switch s.LastResult {
	case "INITIALIZED", "ATTEMPT_RESERVED", "UPDATED", "ROLLED_BACK", "WITHDRAWN":
	default:
		return errors.New("unknown feed state result")
	}
	if s.Current == nil && (s.Previous != nil || s.HighestIssued != 0 || s.Withdrawn) {
		return errors.New("invalid empty feed state")
	}
	var current feedApproval
	for i, p := range []*feedSnapshot{s.Current, s.Previous} {
		if p == nil {
			continue
		}
		a, _, e := feedValidateSnapshot(p, s.Identity)
		if e != nil || a.IssuedAt > s.HighestIssued || p.AcquiredAt > s.LastClock {
			return errors.New("invalid retained snapshot")
		}
		if i == 0 {
			current = a
		} else if a.IssuedAt >= current.IssuedAt {
			return errors.New("invalid previous version order")
		}
	}
	return nil
}
func (s *feedStore) reserve(now int64) error {
	if now < s.LastClock || s.LastAttempt != 0 && now-s.LastAttempt < feedMinInterval {
		return errors.New("clock rollback or refresh interval refused")
	}
	day := now / 86400
	if day != s.AttemptDay {
		s.AttemptDay = day
		s.Attempts = 0
	}
	if s.Attempts >= feedDailyAttempts {
		return errors.New("daily update budget exhausted")
	}
	s.Attempts++
	s.LastAttempt = now
	s.LastClock = now
	s.LastResult = "ATTEMPT_RESERVED"
	return nil
}
func (s *feedStore) rollback(now int64, pin string) error {
	prev, _, err := feedValidateSnapshot(s.Previous, s.Identity)
	if err != nil || s.Withdrawn || now < s.LastClock || !feedDigestPattern.MatchString(pin) || prev.PayloadSHA != pin || !prev.live(now) {
		return errors.New("previous snapshot missing, withdrawn, expired or not approved")
	}
	s.Current = s.Previous
	s.Previous = nil
	s.LastClock = now
	s.LastResult = "ROLLED_BACK"
	return nil
}
func (s *feedStore) withdraw(now int64) error {
	if s.Current == nil || s.Withdrawn || now < s.LastClock {
		return errors.New("no current feed to withdraw or clock refused")
	}
	s.Withdrawn = true
	s.LastClock = now
	s.LastResult = "WITHDRAWN"
	return nil
}

func feedEffective(s feedStore, now int64) (feedApproval, []feedIndicator, string) {
	if now < s.LastClock {
		return feedApproval{}, nil, "CLOCK_ROLLBACK"
	}
	if s.Withdrawn {
		return feedApproval{}, nil, "WITHDRAWN"
	}
	if s.Current == nil {
		return feedApproval{}, nil, "EMPTY"
	}
	a, v, e := feedValidateSnapshot(s.Current, s.Identity)
	if e != nil {
		return feedApproval{}, nil, "CORRUPT"
	}
	if !a.live(now) {
		return a, nil, "EXPIRED"
	}
	return a, v, "AVAILABLE_DATA_ONLY"
}

// Reuse the existing public-address policy and numeric dial transport. Narrow
// IPv6 to currently allocated global unicast space; deny mixed DNS answers,
// excess answers and transition ranges before any connection. No proxy or retry.
func feedCheckDNS(ips []netip.Addr) error {
	if len(ips) == 0 || len(ips) > 16 {
		return errors.New("feed DNS refused")
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !webhookIPAllowed(ip, false) || netip.MustParsePrefix("192.88.99.0/24").Contains(ip) || (ip.Is6() && (!netip.MustParsePrefix("2000::/3").Contains(ip) || netip.MustParsePrefix("2001::/23").Contains(ip) || netip.MustParsePrefix("3fff::/20").Contains(ip))) {
			return errors.New("feed destination refused")
		}
	}
	return nil
}
func feedLookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	// Absolute DNS name: no resolver search-domain expansion.
	ips, e := net.DefaultResolver.LookupNetIP(ctx, network, host+".")
	if e != nil {
		return nil, errors.New("feed DNS refused")
	}
	if e = feedCheckDNS(ips); e != nil {
		return nil, e
	}
	return ips, nil
}
func feedFetch(a feedApproval) ([]byte, error) {
	if !feedURL(a.SourceURL) {
		return nil, errors.New("feed URL refused")
	}
	dialer := net.Dialer{Timeout: 4 * time.Second}
	client, transport := webhookClientWithNetwork(NotifyConfig{}, feedLookup, dialer.DialContext)
	defer transport.CloseIdleConnections()
	transport.DisableCompression = true
	transport.MaxResponseHeaderBytes = 32 << 10
	client.Timeout = 10 * time.Second
	req, err := http.NewRequest(http.MethodGet, a.SourceURL, nil)
	if err != nil {
		return nil, errors.New("feed request refused")
	}
	req.Header.Set("Accept-Encoding", "identity")
	want := "application/json"
	if a.Format == "ip-lines-v1" {
		want = "text/plain"
	}
	req.Header.Set("Accept", want)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("feed retrieval failed")
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	enc := resp.Header.Get("Content-Encoding")
	if resp.StatusCode != http.StatusOK || len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) > 1 || err != nil || media != want || (enc != "" && !strings.EqualFold(enc, "identity")) || resp.ContentLength > feedMaxPayload {
		return nil, errors.New("feed response status, type, encoding or size refused")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, feedMaxPayload+1))
	if err != nil || len(raw) > feedMaxPayload {
		return nil, errors.New("feed response read refused")
	}
	return raw, nil
}

func feedPrivateRead(path string, limit int64) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !securityHistoryOwned(st) || st.Mode().Perm() != 0600 {
		return nil, errors.New("feed input requires owner-private regular file")
	}
	return packageReadState(path, limit, true)
}
func feedDirectory(raw string) (string, error) {
	d, e := filepath.Abs(raw)
	if e != nil || raw == "" {
		return "", errors.New("explicit feed directory required")
	}
	resolved, e := filepath.EvalSymlinks(d)
	if e != nil || resolved != d {
		return "", errors.New("feed directory must exist without symlinks")
	}
	st, e := os.Lstat(d)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !securityHistoryOwned(st) {
		return "", errors.New("feed directory must be owner-private 0700")
	}
	// No group/world-writable ancestors; use a dedicated trusted local directory.
	for p := filepath.Dir(d); ; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return "", errors.New("unsafe feed directory ancestor")
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Geteuid())) {
			return "", errors.New("untrusted feed directory ancestor owner")
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	return d, nil
}
func feedWrite(dir string, s feedStore) error {
	if e := feedValidateStore(s); e != nil {
		return e
	}
	b, e := json.Marshal(s)
	if e != nil || len(b) > feedMaxState {
		return errors.New("feed state serialization refused")
	}
	f, e := os.CreateTemp(dir, ".feed-state.tmp-")
	if e != nil {
		return e
	}
	st := &stagedConfigWrite{path: filepath.Join(dir, "feed-state.json"), tmp: f.Name()}
	defer st.abort()
	defer f.Close()
	if e = f.Chmod(0600); e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	_, e = st.commit()
	if e != nil {
		return errors.New("feed publication uncertain; inspect exact state, do not replay")
	}
	return nil
}
func feedReadStore(dir string) (feedStore, string, error) {
	var s feedStore
	b, e := feedPrivateRead(filepath.Join(dir, "feed-state.json"), feedMaxState)
	if e != nil {
		return s, "", e
	}
	if feedDecode(b, &s) != nil || feedValidateStore(s) != nil {
		return s, "", errors.New("feed state corrupt; no automatic reset or fallback")
	}
	canonical, e := json.Marshal(s)
	if e != nil || !bytes.Equal(canonical, b) {
		return s, "", errors.New("noncanonical feed state")
	}
	return s, reviewHash(b), nil
}
func feedInspect(s feedStore, pin string, now int64) error {
	_, v, status := feedEffective(s, now)
	if v == nil {
		v = []feedIndicator{}
	}
	metadata := func(p *feedSnapshot) any {
		if p == nil {
			return nil
		}
		a, indicators, err := feedValidateSnapshot(p, s.Identity)
		if err != nil {
			return nil
		}
		return map[string]any{"feed_id": a.FeedID, "provider": a.Provider, "source_url": a.SourceURL, "format": a.Format, "approval_sha256": p.ApprovalSHA, "payload_sha256": a.PayloadSHA, "issued_at_unix": a.IssuedAt, "expires_at_unix": a.ExpiresAt, "license_until_unix": a.LicenseUntil, "acquired_at_unix": p.AcquiredAt, "acquisition": p.Acquisition, "retained_count": len(indicators), "within_original_validity": a.live(now)}
	}
	// Local operator-only output; raw bytes and private review/license references
	// remain in the store, not stdout. Expired/withdrawn entries never exported.
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema": 1, "observed_at_unix": now, "state_sha256": pin, "identity_sha256": s.Identity, "status": status, "retained_current": metadata(s.Current), "retained_previous": metadata(s.Previous), "highest_issued_unix": s.HighestIssued, "last_result": s.LastResult, "last_attempt_unix": s.LastAttempt, "attempt_day": s.AttemptDay, "attempts": s.Attempts, "indicators": v, "enforcement": false})
}

func runThreatFeed(args []string) error {
	if len(args) == 0 {
		return errors.New("threat-feed requires init, refresh, import, inspect, rollback or withdraw")
	}
	op := args[0]
	f := flag.NewFlagSet("threat-feed "+op, flag.ContinueOnError)
	dirArg := f.String("dir", "", "private local feed directory")
	approval := f.String("approval", "", "independently reviewed approval JSON")
	approvalPin := f.String("approval-sha256", "", "independent approval SHA-256")
	statePin := f.String("state-sha256", "", "independently reviewed current state SHA-256")
	previousPin := f.String("previous-sha256", "", "exact previous payload SHA-256")
	input := f.String("input", "", "private previously acquired raw payload for import")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 {
		return errors.New("invalid threat-feed arguments")
	}
	allowed := map[string]map[string]bool{"init": {"dir": true, "approval": true, "approval-sha256": true}, "refresh": {"dir": true, "approval": true, "approval-sha256": true, "state-sha256": true}, "import": {"dir": true, "approval": true, "approval-sha256": true, "state-sha256": true, "input": true}, "inspect": {"dir": true}, "rollback": {"dir": true, "state-sha256": true, "previous-sha256": true}, "withdraw": {"dir": true, "state-sha256": true}}
	keys, ok := allowed[op]
	if !ok {
		return errors.New("unknown feed operation")
	}
	bad := false
	f.Visit(func(v *flag.Flag) {
		if !keys[v.Name] || v.Value.String() == "" {
			bad = true
		}
	})
	if bad {
		return errors.New("unexpected or empty feed option")
	}
	dir, e := feedDirectory(*dirArg)
	if e != nil {
		return e
	}
	now := time.Now().Unix()
	var a feedApproval
	var ap []byte
	if op == "init" || op == "refresh" || op == "import" {
		ap, e = feedPrivateRead(*approval, feedMaxApproval)
		if e != nil {
			return errors.New("approval file refused")
		}
		a, e = feedParseApproval(ap, *approvalPin)
		if e != nil || !a.live(now) {
			return errors.New("approval invalid, not yet valid or expired")
		}
	}
	lockPath := filepath.Join(dir, "feed.lock")
	var lock *os.File
	if op == "init" {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			return errors.New("init requires a new empty directory; do not reset interrupted or lost state")
		}
		created, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return errors.New("initialization reservation refused")
		}
		if err = created.Close(); err != nil {
			return err
		}
		if err = syncDeliveryDir(dir); err != nil {
			return err
		}
		lock, e = lockExistingEvidence(lockPath)
	} else {
		lock, e = lockExistingEvidence(lockPath)
	}
	if e != nil {
		return e
	}
	defer lock.Close()
	st, e := lock.Stat()
	if e != nil || !securityHistoryOwned(st) {
		return errors.New("feed lock owner refused")
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if entry.Name() != "feed.lock" && entry.Name() != "feed-state.json" {
			return errors.New("unexpected or interrupted feed store member; retain for independent review")
		}
	}
	now = time.Now().Unix()
	if (op == "init" || op == "refresh" || op == "import") && !a.live(now) {
		return errors.New("approval expired before operation")
	}
	if op == "init" {
		if len(entries) != 1 {
			return errors.New("init refuses existing state")
		}
		if e = syncDeliveryDir(dir); e != nil {
			return e
		}
		s := feedStore{Schema: 1, Identity: a.identity(), LastClock: now, LastResult: "INITIALIZED"}
		if e = feedWrite(dir, s); e != nil {
			return e
		}
		fmt.Println("FEED_INITIALIZED_DATA_ONLY")
		return nil
	}
	s, pin, e := feedReadStore(dir)
	if e != nil {
		return e
	}
	if op == "inspect" {
		return feedInspect(s, pin, now)
	}
	if !feedDigestPattern.MatchString(*statePin) || *statePin != pin || now < s.LastClock {
		return errors.New("exact reviewed state pin or clock refused")
	}
	switch op {
	case "withdraw":
		if e = s.withdraw(now); e != nil {
			return e
		}
	case "rollback":
		if e = s.rollback(now, *previousPin); e != nil {
			return e
		}
	case "refresh", "import":
		if a.identity() != s.Identity || a.IssuedAt <= s.HighestIssued {
			return errors.New("source identity change or old feed version refused")
		}
		if op == "import" && *input == "" {
			return errors.New("explicit import file required")
		}
		// Persist reservation before reading untrusted input or dialing. A failed
		// or interrupted attempt consumes its budget and does not replace LKG.
		if e = s.reserve(now); e != nil {
			return e
		}
		if e = feedWrite(dir, s); e != nil {
			return e
		}
		acquisition := "https"
		var raw []byte
		if op == "import" {
			acquisition = "local_import"
			raw, e = feedPrivateRead(*input, feedMaxPayload)
		} else {
			raw, e = feedFetch(a)
		}
		if e != nil {
			return errors.New("feed acquisition refused; attempt retained, current unchanged")
		}
		if _, e = feedParse(a, raw); e != nil {
			return e
		}
		end := time.Now().Unix()
		if end < now || !a.live(end) {
			return errors.New("approval expired or clock moved during acquisition")
		}
		// Never make a withdrawn snapshot an eligible rollback target.
		s.Previous = s.Current
		if s.Withdrawn {
			s.Previous = nil
		}
		s.Current = &feedSnapshot{Approval: ap, ApprovalSHA: *approvalPin, Payload: raw, AcquiredAt: end, Acquisition: acquisition}
		s.HighestIssued = a.IssuedAt
		s.LastClock = end
		s.Withdrawn = false
		s.LastResult = "UPDATED"
	}
	if e = feedWrite(dir, s); e != nil {
		return e
	}
	fmt.Println("FEED_STATE_COMMITTED_DATA_ONLY; inspect for exact new state pin")
	return nil
}

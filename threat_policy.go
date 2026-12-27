package main

// E10.2: separately reviewed, data-only DETECT. Never changes a response,
// bypasses a security control, or asserts that a source is an attacker.
import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"time"
)

const threatPolicyMaxSites = 8
const threatPolicyMaxOverrides = 512
const threatPolicyMaxASNPrefixes = 512
const threatPolicyFreshness = 15 * time.Second
const threatPolicyPoll = 5 * time.Second

type threatPolicyConfig struct {
	Mode          string                  `json:"mode"`
	Directory     string                  `json:"directory"`
	IdentitySHA   string                  `json:"identity_sha256"`
	ApprovalSHA   string                  `json:"approval_sha256"`
	PayloadSHA    string                  `json:"payload_sha256"`
	AuthorizedUse string                  `json:"authorized_use"`
	LicenseRef    string                  `json:"license_ref"`
	ReviewRef     string                  `json:"review_ref"`
	Until         int64                   `json:"expires_at_unix"`
	BlockStatus   int                     `json:"block_status,omitempty"` // ENFORCE only: 403 (default) or 429
	Exceptions    []threatPolicyException `json:"exceptions,omitempty"`
	Entries       []threatPolicyEntry     `json:"entries,omitempty"`
	ASNMapping    *threatASNMapping       `json:"asn_mapping,omitempty"`
}
type threatPolicyException struct {
	CIDR   string `json:"cidr"`
	Until  int64  `json:"expires_at_unix"`
	Reason string `json:"reason"`
}
type threatPolicyEntry struct {
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Until     int64  `json:"expires_at_unix"`
	Withdrawn bool   `json:"withdrawn"`
	Reason    string `json:"reason"`
}
type threatASNPrefix struct {
	CIDR string `json:"cidr"`
	ASN  string `json:"asn"`
}
type threatASNMapping struct {
	SourceRef  string            `json:"source_ref"`
	LicenseRef string            `json:"license_ref"`
	ReviewRef  string            `json:"review_ref"`
	Until      int64             `json:"expires_at_unix"`
	Prefixes   []threatASNPrefix `json:"prefixes"`
}

func validateThreatPolicy(p *threatPolicyConfig) error {
	if p == nil {
		return nil
	}
	modeAuthOK := (p.Mode == "DETECT" && p.AuthorizedUse == "LOCAL_TRAFFIC_DETECT" && p.BlockStatus == 0) ||
		(p.Mode == "ENFORCE" && p.AuthorizedUse == "LOCAL_TRAFFIC_ENFORCE" && (p.BlockStatus == 0 || p.BlockStatus == http.StatusForbidden || p.BlockStatus == http.StatusTooManyRequests))
	if !modeAuthOK || !feedSafeRef(p.LicenseRef) || !feedSafeRef(p.ReviewRef) || p.Until <= 0 || !filepath.IsAbs(p.Directory) || filepath.Clean(p.Directory) != p.Directory || len(p.Directory) > 1024 || !feedDigestPattern.MatchString(p.IdentitySHA) || !feedDigestPattern.MatchString(p.ApprovalSHA) || !feedDigestPattern.MatchString(p.PayloadSHA) {
		return errors.New("threat policy requires exact source pins and distinct DETECT/ENFORCE license review")
	}
	if len(p.Entries) > threatPolicyMaxOverrides || len(p.Exceptions) > threatPolicyMaxOverrides {
		return errors.New("threat policy override limit")
	}
	seen := map[feedIndicator]bool{}
	for _, x := range p.Entries {
		v, e := feedCanonical(x.Kind, x.Value)
		if e != nil || v.Value != x.Value || seen[v] || x.Until <= 0 || x.Until > p.Until || !feedSafeRef(x.Reason) {
			return errors.New("invalid threat entry restriction")
		}
		seen[v] = true
	}
	seen = map[feedIndicator]bool{}
	for _, x := range p.Exceptions {
		v, e := feedCanonical("cidr", x.CIDR)
		if e != nil || v.Value != x.CIDR || seen[v] || x.Until <= 0 || x.Until > p.Until || !feedSafeRef(x.Reason) {
			return errors.New("invalid threat exception")
		}
		seen[v] = true
	}
	if m := p.ASNMapping; m != nil {
		if !feedSafeRef(m.SourceRef) || !feedSafeRef(m.LicenseRef) || !feedSafeRef(m.ReviewRef) || m.Until <= 0 || m.Until > p.Until || len(m.Prefixes) == 0 || len(m.Prefixes) > threatPolicyMaxASNPrefixes {
			return errors.New("invalid ASN mapping contract")
		}
		seen = map[feedIndicator]bool{}
		for _, x := range m.Prefixes {
			v, e := feedCanonical("cidr", x.CIDR)
			a, ae := feedCanonical("asn", x.ASN)
			if e != nil || ae != nil || v.Value != x.CIDR || a.Value != x.ASN || seen[v] {
				return errors.New("invalid or duplicate ASN mapping prefix")
			}
			seen[v] = true
		}
	}
	return nil
}
func validateThreatPolicies(c Config) error {
	n := 0
	names := map[string]int{}
	for _, s := range c.Sites {
		names[s.Name]++
	}
	for _, s := range c.Sites {
		if s.ThreatPolicy == nil {
			continue
		}
		n++
		if n > threatPolicyMaxSites || c.HA.Enabled || s.Name == "" || names[s.Name] != 1 {
			return errors.New("threat DETECT requires unique standalone sites (max 8)")
		}
		if e := validateThreatPolicy(s.ThreatPolicy); e != nil {
			return e
		}
	}
	return nil
}

// Review-time admission is distinct from runtime use. Recheck exact live source
// at Submit and Apply; an unavailable or expired source can always be disabled
// by removing the entire site policy through the existing review.
func reviewThreatPolicyChanges(current, candidate Config, now time.Time) error {
	if siteLifecycleChanged(current, candidate) {
		if exactSiteLifecycleDelta(current, candidate) {
			return nil
		}
		return errors.New("invalid site lifecycle transition")
	}
	if len(current.Sites) != len(candidate.Sites) {
		return errors.New("site inventory changed")
	}
	for i, s := range candidate.Sites {
		if current.Sites[i].Name != s.Name {
			return errors.New("site inventory changed")
		}
		if s.ThreatPolicy == nil || reflect.DeepEqual(current.Sites[i].ThreatPolicy, s.ThreatPolicy) {
			continue
		}
		if idx, _ := threatLoad(s.ThreatPolicy, now); idx == nil {
			return errors.New("exact live threat source required for changed policy")
		}
	}
	return nil
}

type threatRule struct {
	until     int64
	withdrawn bool
}
type threatIndex struct {
	feedID, provider, sourceURL string
	sourceExpiry, licenseExpiry int64
	until                       int64
	observed                    time.Time
	ip                          map[netip.Addr]threatRule
	cidr                        map[netip.Prefix]threatRule
	asn                         map[string]threatRule
	exceptions                  map[netip.Prefix]int64
	mapping                     map[netip.Prefix]string
	mappingUntil                int64
}

func threatLoad(p *threatPolicyConfig, now time.Time, previewPrevious ...bool) (*threatIndex, string) {
	if validateThreatPolicy(p) != nil || p == nil || now.Unix() >= p.Until {
		return nil, "POLICY_UNAVAILABLE_OR_EXPIRED"
	}
	dir, e := feedDirectory(p.Directory)
	if e != nil {
		return nil, "STORE_UNAVAILABLE"
	}
	lock, e := lockExistingEvidence(filepath.Join(dir, "feed.lock"))
	if e != nil {
		return nil, "STORE_BUSY_OR_UNAVAILABLE"
	}
	defer lock.Close()
	st, e := lock.Stat()
	if e != nil || !securityHistoryOwned(st) || st.Mode().Perm() != 0600 {
		return nil, "STORE_UNAVAILABLE"
	}
	members, e := os.ReadDir(dir)
	if e != nil || len(members) != 2 {
		return nil, "STORE_UNAVAILABLE"
	}
	for _, m := range members {
		if m.Name() != "feed.lock" && m.Name() != "feed-state.json" {
			return nil, "STORE_UNAVAILABLE"
		}
	}
	s, _, e := feedReadStore(dir)
	if e != nil {
		return nil, "STORE_UNAVAILABLE"
	}
	return threatCompile(p, s, now, len(previewPrevious) == 1 && previewPrevious[0])
}

// Pure index assembly from an already validated store. Previous is eligible
// ONLY as a historical preview baseline, never for runtime or candidate use.
func threatCompile(p *threatPolicyConfig, s feedStore, now time.Time, previewPrevious bool) (*threatIndex, string) {
	if validateThreatPolicy(p) != nil || p == nil || now.Unix() >= p.Until {
		return nil, "POLICY_UNAVAILABLE_OR_EXPIRED"
	}
	if feedValidateStore(s) != nil {
		return nil, "STORE_UNAVAILABLE"
	}
	a, items, status := feedEffective(s, now.Unix())
	if status != "AVAILABLE_DATA_ONLY" {
		return nil, status
	}
	if s.Identity != p.IdentitySHA {
		return nil, "VERSION_REVIEW_REQUIRED"
	}
	if s.Current.ApprovalSHA != p.ApprovalSHA || a.PayloadSHA != p.PayloadSHA {
		if !previewPrevious || s.Previous == nil || s.Previous.ApprovalSHA != p.ApprovalSHA {
			return nil, "VERSION_REVIEW_REQUIRED"
		}
		previous, v, e := feedValidateSnapshot(s.Previous, s.Identity)
		if e != nil || previous.PayloadSHA != p.PayloadSHA || !previous.live(now.Unix()) {
			return nil, "VERSION_REVIEW_REQUIRED"
		}
		a, items = previous, v
	}
	until := min(p.Until, a.ExpiresAt, a.LicenseUntil)
	t := &threatIndex{feedID: a.FeedID, provider: a.Provider, sourceURL: a.SourceURL, sourceExpiry: a.ExpiresAt, licenseExpiry: a.LicenseUntil, until: until, observed: now, ip: map[netip.Addr]threatRule{}, cidr: map[netip.Prefix]threatRule{}, asn: map[string]threatRule{}, exceptions: map[netip.Prefix]int64{}, mapping: map[netip.Prefix]string{}}
	overrides := map[feedIndicator]threatPolicyEntry{}
	for _, x := range p.Entries {
		overrides[feedIndicator{x.Kind, x.Value}] = x
	}
	for _, v := range items {
		r := threatRule{until: until}
		if x, ok := overrides[v]; ok {
			r.until = min(r.until, x.Until)
			r.withdrawn = x.Withdrawn
			delete(overrides, v)
		}
		switch v.Kind {
		case "ip":
			ip, _ := netip.ParseAddr(v.Value)
			t.ip[ip] = r
		case "cidr":
			cidr, _ := netip.ParsePrefix(v.Value)
			t.cidr[cidr] = r
		case "asn":
			t.asn[v.Value] = r
		}
	}
	// Restrictions must refer to exact admitted entries, not guessed values.
	if len(overrides) != 0 {
		return nil, "ENTRY_REVIEW_REQUIRED"
	}
	for _, x := range p.Exceptions {
		prefix, _ := netip.ParsePrefix(x.CIDR)
		t.exceptions[prefix] = min(until, x.Until)
	}
	if m := p.ASNMapping; m != nil {
		t.mappingUntil = min(until, m.Until)
		for _, x := range m.Prefixes {
			prefix, _ := netip.ParsePrefix(x.CIDR)
			t.mapping[prefix] = x.ASN
		}
	}
	return t, "AVAILABLE_DETECT_ONLY"
}

type threatDecision struct {
	Status     string `json:"status"`
	IP         bool   `json:"ip_match"`
	CIDR       bool   `json:"cidr_match"`
	ASN        bool   `json:"asn_match"`
	ASNMissing bool   `json:"asn_mapping_missing"`
}

func (t *threatIndex) decide(now time.Time, ip netip.Addr, applicable bool) threatDecision {
	if t == nil || now.Unix() < t.observed.Unix() || now.Before(t.observed) || now.Sub(t.observed) >= threatPolicyFreshness || now.Unix() >= t.until {
		return threatDecision{Status: "UNAVAILABLE"}
	}
	if !applicable || !ip.IsValid() || ip.Zone() != "" {
		return threatDecision{Status: "SOURCE_NOT_APPLICABLE"}
	}
	ip = ip.Unmap()
	sec := now.Unix()
	d := threatDecision{Status: "NO_MATCH_OBSERVED"}
	// A live reviewed exception suppresses all intelligence observations only.
	// It is never an allowlist for CIDR, WAF, rate limit or other enforcement.
	for bits := ip.BitLen(); bits >= 0; bits-- {
		prefix := netip.PrefixFrom(ip, bits).Masked()
		if t.exceptions[prefix] > sec {
			return threatDecision{Status: "EXCEPTION"}
		}
	}
	live := func(r threatRule) bool { return !r.withdrawn && r.until > sec }
	d.IP = live(t.ip[ip])
	mapped := ""
	for bits := ip.BitLen(); bits >= 0; bits-- {
		prefix := netip.PrefixFrom(ip, bits).Masked()
		if live(t.cidr[prefix]) {
			d.CIDR = true
		}
		if mapped == "" && t.mappingUntil > sec {
			mapped = t.mapping[prefix]
		}
	}
	d.ASNMissing = len(t.asn) > 0 && mapped == ""
	if mapped != "" {
		d.ASN = live(t.asn[mapped])
	}
	if d.IP || d.CIDR || d.ASN {
		d.Status = "INTELLIGENCE_MATCH_NOT_ATTACK"
	}
	return d
}

// Direct peer only for the initial bounded admission. Forwarded/ambiguous
// clients and local TLS frontend are deliberately not treated as origin proof.
func threatRequestSource(r *http.Request) (netip.Addr, bool) {
	d, ok := clientIdentityFromContext(r.Context())
	if !ok || d.TrustedProxy || d.Decision != "ACCEPTED" || d.Source != "REMOTE_ADDR" || d.ResolvedClientIP != d.RemoteAddr {
		return netip.Addr{}, false
	}
	src := classifySignal(r).Source
	if src != signalDirectTLS && src != signalPlainPeer {
		return netip.Addr{}, false
	}
	ip, e := netip.ParseAddr(d.ResolvedClientIP)
	return ip, e == nil
}

type threatPolicyObserver struct {
	mu           sync.Mutex
	site         string
	policy       *threatPolicyConfig
	index        *threatIndex
	status       string
	closed       bool
	wallHigh     int64
	clockInvalid bool
	counts       map[string]uint64
}

func newThreatPolicyObserver(ctx context.Context, site string, p *threatPolicyConfig) *threatPolicyObserver {
	o := &threatPolicyObserver{site: site, policy: p, status: "NOT_CHECKED", counts: map[string]uint64{}}
	// Existing runtime cancellation owns this bounded local read-only poller.
	// Never performs disk or network work in the request path.
	go func() {
		ticker := time.NewTicker(threatPolicyPoll)
		defer ticker.Stop()
		for {
			if ctx.Err() != nil {
				return
			}
			idx, status := threatLoad(p, time.Now())
			o.mu.Lock()
			if o.closed || ctx.Err() != nil {
				o.mu.Unlock()
				return
			}
			if o.checkClockLocked(time.Now()) {
				o.index, o.status = idx, status
			}
			o.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return o
}

// A backwards observed wall clock retires this generation's DETECT state.
// This is not privileged or cross-restart anti-rollback protection.
func (o *threatPolicyObserver) checkClockLocked(now time.Time) bool {
	if o.clockInvalid || now.Unix() < o.wallHigh {
		o.clockInvalid = true
		o.index = nil
		o.status = "CLOCK_ROLLBACK"
		return false
	}
	o.wallHigh = now.Unix()
	return true
}
func (o *threatPolicyObserver) close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.closed = true
	o.index = nil
	o.status = "CLOSED"
	o.counts = nil
}
func (o *threatPolicyObserver) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockStatus := 0
		privacyReq := signalPrivacyRequested(r)
		enforcing := o.policy != nil && o.policy.Mode == "ENFORCE"
		if !privacyReq || enforcing {
			ip, ok := threatRequestSource(r)
			o.mu.Lock()
			if !o.closed {
				now := time.Now()
				o.checkClockLocked(now)
				d := o.index.decide(now, ip, ok)
				inc := func(k string) {
					if o.counts[k] != ^uint64(0) {
						o.counts[k]++
					}
				}
				if !privacyReq {
					inc(d.Status)
					if d.IP {
						inc("IP_MATCH")
					}
					if d.CIDR {
						inc("CIDR_MATCH")
					}
					if d.ASN {
						inc("ASN_MATCH")
					}
					if d.ASNMissing {
						inc("ASN_MAPPING_MISSING")
					}
				}
				// Opt-in ENFORCE blocks active non-exception matches even when DNT/Sec-GPC is set; fail-open on UNAVAILABLE/EXPIRED.
				if enforcing && d.Status != "EXCEPTION" && (d.IP || d.CIDR || d.ASN) {
					if !privacyReq {
						inc("ENFORCED_BLOCK")
					}
					blockStatus = o.policy.BlockStatus
					if blockStatus == 0 {
						blockStatus = http.StatusForbidden
					}
				}
			}
			o.mu.Unlock()
		}
		if blockStatus != 0 {
			http.Error(w, "blocked by threat intelligence policy", blockStatus)
			return
		}
		next.ServeHTTP(w, r)
	})
}
func (o *threatPolicyObserver) report(now time.Time) map[string]any {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.closed {
		o.checkClockLocked(now)
	}
	status := o.status
	if o.index != nil && o.index.decide(now, netip.Addr{}, false).Status == "UNAVAILABLE" {
		status = "STALE_OR_EXPIRED"
	}
	counts := map[string]uint64{}
	for k, v := range o.counts {
		counts[k] = v
	}
	mode := "DETECT"
	if o.policy != nil && o.policy.Mode != "" {
		mode = o.policy.Mode
	}
	out := map[string]any{"site": o.site, "mode": mode, "status": status, "identity_sha256": o.policy.IdentitySHA, "approval_sha256": o.policy.ApprovalSHA, "payload_sha256": o.policy.PayloadSHA, "policy_expires_at_unix": o.policy.Until, "counts": counts, "enforcement": mode == "ENFORCE"}
	if o.index != nil {
		out["feed_id"] = o.index.feedID
		out["provider"] = o.index.provider
		out["source_url"] = o.index.sourceURL
		out["source_expires_at_unix"] = o.index.sourceExpiry
		out["license_until_unix"] = o.index.licenseExpiry
		out["checked_at_unix"] = o.index.observed.Unix()
	}
	return out
}
func (a *adminServer) handleThreatPolicy(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.reviewIdentity(r, roleReviewer) {
		http.Error(w, "named global OIDC MFA reviewer required", http.StatusForbidden)
		return
	}
	rt := a.srv.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	rows := make([]map[string]any, 0, len(rt.threatObservers))
	for _, o := range rt.threatObservers {
		rows = append(rows, o.report(time.Now()))
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["site"].(string) < rows[j]["site"].(string) })
	writeJSON(w, rows)
}

// Explicit offline impact comparison. Both policy files independently pinned;
// a null baseline means disabled, not an invented current runtime policy.
// No raw sample IPs in output; input corpus is synthetic/approved offline.
type threatPreviewSample struct {
	IP     string `json:"ip"`
	Source string `json:"source"`
}

func runThreatPolicyPreview(args []string) error {
	f := flag.NewFlagSet("threat-policy-preview", flag.ContinueOnError)
	base := f.String("baseline", "", "private baseline policy JSON")
	bp := f.String("baseline-sha256", "", "baseline pin")
	cand := f.String("candidate", "", "private candidate policy JSON")
	cp := f.String("candidate-sha256", "", "candidate pin")
	input := f.String("corpus", "", "private synthetic corpus JSON")
	pin := f.String("corpus-sha256", "", "corpus pin")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return errors.New("invalid preview options")
	}
	read := func(path, pin string) ([]byte, error) {
		b, e := feedPrivateRead(path, 1<<20)
		if e != nil || !feedDigestPattern.MatchString(pin) || reviewHash(b) != pin {
			return nil, errors.New("preview input pin refused")
		}
		return b, nil
	}
	now := time.Now()
	load := func(path, pin string, previous bool) (*threatIndex, error) {
		b, e := read(path, pin)
		if e != nil {
			return nil, e
		}
		var p *threatPolicyConfig
		var tree any
		if json.Unmarshal(b, &tree) != nil || !reviewCanonicalKeys(tree) || feedDecode(b, &p) != nil || validateThreatPolicy(p) != nil {
			return nil, errors.New("preview policy refused")
		}
		if p == nil {
			return nil, nil
		}
		idx, _ := threatLoad(p, now, previous)
		if idx == nil {
			return nil, errors.New("preview source unavailable")
		}
		return idx, nil
	}
	before, e := load(*base, *bp, true)
	if e != nil {
		return e
	}
	after, e := load(*cand, *cp, false)
	if e != nil {
		return e
	}
	raw, e := read(*input, *pin)
	if e != nil {
		return e
	}
	var samples []json.RawMessage
	if feedDecode(raw, &samples) != nil || len(samples) == 0 || len(samples) > 2000 {
		return errors.New("preview corpus refused")
	}
	type row struct {
		Sample int            `json:"sample"`
		Before threatDecision `json:"before"`
		After  threatDecision `json:"after"`
	}
	rows := make([]row, 0, len(samples))
	changed, newly, removed := 0, 0, 0
	decide := func(i *threatIndex, ip netip.Addr, ok bool) threatDecision {
		if i == nil {
			return threatDecision{Status: "DISABLED"}
		}
		return i.decide(now, ip, ok)
	}
	for i, v := range samples {
		var x threatPreviewSample
		if !feedExactKeys(v, "ip", "source") || feedDecode(v, &x) != nil {
			return errors.New("preview sample schema refused")
		}
		ip, e := netip.ParseAddr(x.IP)
		if e != nil || ip.Zone() != "" || (x.Source != "DIRECT" && x.Source != "PROXY_OR_UNKNOWN") {
			return errors.New("preview sample refused")
		}
		a, b := decide(before, ip, x.Source == "DIRECT"), decide(after, ip, x.Source == "DIRECT")
		if a != b {
			changed++
		}
		if a.Status != "INTELLIGENCE_MATCH_NOT_ATTACK" && b.Status == "INTELLIGENCE_MATCH_NOT_ATTACK" {
			newly++
		}
		if a.Status == "INTELLIGENCE_MATCH_NOT_ATTACK" && b.Status != "INTELLIGENCE_MATCH_NOT_ATTACK" {
			removed++
		}
		rows = append(rows, row{i + 1, a, b})
	}
	if time.Now().Unix() < now.Unix() || time.Since(now) >= threatPolicyFreshness {
		return errors.New("preview exceeded freshness budget")
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema": 1, "status": "PREVIEW_NOT_APPROVED", "observed_at_unix": now.Unix(), "baseline_sha256": *bp, "candidate_sha256": *cp, "corpus_sha256": *pin, "changed_samples": changed, "new_matches": newly, "removed_matches": removed, "samples": rows, "enforcement": false})
}

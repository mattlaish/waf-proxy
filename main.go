// waf-proxy: a multi-site, load-balancing reverse proxy with an embedded
// Coraza WAF engine and a local admin console.
//
//	                          ┌ site blog (:443, blog.example.com) ─┐
//	client ─▶ listener :443 ──┤                                     ├─▶ pool ─▶ member (node:port)
//	          (SNI, WAF)       └ site shop (:443, shop.example.com) ┘         └▶ member (node:port)
//	client ─▶ listener :8443 ─ site api  (:8443, api.example.com) ──▶ pool ─▶ ...
//
// Objects (F5-style): node → member → pool → site.
//
//	node   = backend server address (reusable)
//	member = node + port + weight in a pool
//	pool   = members + LB method + health monitor
//	site   = listen address + hostnames + one pool
//
// Each site has its own WAF instance and its own listen address; sites that
// share an address are demultiplexed by Host (and SNI for TLS). Pools, nodes,
// members, LB method, monitors, engine modes, and certificates are all hot.
// Listen addresses and HTTP/TLS mode reconcile live during an atomic Apply.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"waf-proxy/internal/hsm"
	"waf-proxy/internal/rulebundle"
	"waf-proxy/internal/tlsfront"
	"waf-proxy/internal/vectoraccel"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins"
	txhttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
)

// ── configuration ───────────────────────────────────────────────────────

type NodeConfig struct {
	Name string `json:"name"`
	Host string `json:"host"` // IP or hostname, no port, no scheme
}

type MemberConfig struct {
	Node   string `json:"node"`   // references NodeConfig.Name
	Port   int    `json:"port"`   // backend port
	Weight int    `json:"weight"` // relative weight for round-robin (default 1)
}

type MonitorConfig struct {
	Type         string `json:"type"` // none | tcp | http
	Path         string `json:"path,omitempty"`
	IntervalSec  int    `json:"interval_sec,omitempty"`
	TimeoutSec   int    `json:"timeout_sec,omitempty"`
	ExpectStatus int    `json:"expect_status,omitempty"`
	Rise         int    `json:"rise,omitempty"`
	Fall         int    `json:"fall,omitempty"`
}

type BackendTransportConfig struct {
	MaxIdleConns        int `json:"max_idle_conns,omitempty"`
	MaxIdleConnsPerHost int `json:"max_idle_conns_per_host,omitempty"`
	MaxConnsPerHost     int `json:"max_conns_per_host,omitempty"` // 0 = unlimited
	IdleConnTimeoutSec  int `json:"idle_conn_timeout_sec,omitempty"`
	DialTimeoutSec      int `json:"dial_timeout_sec,omitempty"`
	KeepAliveSec        int `json:"keep_alive_sec,omitempty"`
}

type PoolConfig struct {
	Name       string                 `json:"name"`
	Scheme     string                 `json:"scheme"`    // http | https (to the backend)
	LBMethod   string                 `json:"lb_method"` // round_robin | least_conn | ip_hash | random
	Monitor    MonitorConfig          `json:"monitor"`
	Members    []MemberConfig         `json:"members"`
	BackendTLS BackendTLSConfig       `json:"backend_tls,omitempty"`
	Transport  BackendTransportConfig `json:"transport,omitempty"`
}

// PolicyExclusion removes a CRS rule (or a specific target of it), optionally
// scoped to a URL path prefix. This is exactly what the site-map policy
// learner emits when it recommends tuning for a page.
type PolicyExclusion struct {
	PathPrefix string   `json:"path_prefix,omitempty"` // "" or "/" = whole site
	RuleIDs    []int    `json:"rule_ids"`
	Targets    []string `json:"targets,omitempty"` // e.g. "ARGS:body_html"; if set, remove targets not whole rule
	Note       string   `json:"note,omitempty"`
}

// PolicyConfig is a named WAF ruleset + tuning that sites reference. Each site
// compiles its own engine from its policy (so per-site engine mode and correct
// per-site match attribution are preserved).
type PolicyConfig struct {
	Name                   string            `json:"name"`
	RulesPath              string            `json:"rules_path"`                         // SecLang file (usually includes CRS)
	ParanoiaLevel          int               `json:"paranoia_level"`                     // 1-4, 0 = leave file default
	RequestBodyLimit       int               `json:"request_body_limit"`                 // 0 = leave file default
	ResponseBodyInspection string            `json:"response_body_inspection,omitempty"` // ""/inherit | on | off
	ResponseBodyLimit      int               `json:"response_body_limit,omitempty"`      // 0 = leave file default
	Exclusions             []PolicyExclusion `json:"exclusions,omitempty"`
}

// PageExcludeTarget removes a specific target of a rule (vs the whole rule).
type PageExcludeTarget struct {
	RuleID int    `json:"rule_id"`
	Target string `json:"target"`
}

// FieldPolicy validates one request field on one page. Profiles remain the
// safe defaults; AllowPattern adds a validated per-field regular expression
// without exposing raw SecLang.
type FieldPolicy struct {
	Name           string `json:"name"`
	Source         string `json:"source,omitempty"`  // ARGS_POST (default) | ARGS
	Profile        string `json:"profile,omitempty"` // identifier | password | free_text | email | numeric
	AllowPattern   string `json:"allow_pattern,omitempty"`
	Required       bool   `json:"required,omitempty"`
	MinLength      int    `json:"min_length,omitempty"`
	MaxLength      int    `json:"max_length,omitempty"`
	ExcludeRuleIDs []int  `json:"exclude_rule_ids,omitempty"`
}

// PagePolicy is a URL-scoped ruleset bound to a path within a site. It compiles
// to path-gated SecLang inside the site's engine, so each URL effectively has
// its own policy without needing its own engine.
type PagePolicy struct {
	Path           string              `json:"path"`                     // path to bind to
	Match          string              `json:"match,omitempty"`          // prefix (default) | exact
	Action         string              `json:"action,omitempty"`         // "" tune (default) | deny (virtual patch)
	DenyStatus     int                 `json:"deny_status,omitempty"`    // 403 (default) or 404
	Mode           string              `json:"mode,omitempty"`           // "" inherit | Off | DetectionOnly | On
	ParanoiaLevel  int                 `json:"paranoia_level,omitempty"` // 0 = inherit
	ExcludeRuleIDs []int               `json:"exclude_rule_ids,omitempty"`
	ExcludeTargets []PageExcludeTarget `json:"exclude_targets,omitempty"`
	Methods        []string            `json:"methods,omitempty"` // defaults to POST when fields are present
	Fields         []FieldPolicy       `json:"fields,omitempty"`
	Note           string              `json:"note,omitempty"`
	Source         string              `json:"source,omitempty"` // learned | manual
}

type SiteConfig struct {
	Name           string        `json:"name"`
	Listen         string        `json:"listen"` // address THIS site binds, e.g. ":443"
	Hostnames      []string      `json:"hostnames"`
	Pool           string        `json:"pool"`   // references PoolConfig.Name
	Policy         string        `json:"policy"` // references PolicyConfig.Name (base ruleset)
	PreserveHost   bool          `json:"preserve_host"`
	EngineMode     string        `json:"engine_mode,omitempty"`     // "" inherits global
	AIMode         string        `json:"ai_mode,omitempty"`         // off | advisory | block ("" = off)
	TLSLeafSHA256  string        `json:"tls_leaf_sha256,omitempty"` // exact native TLS leaf for reviewed site generation
	TLSCert        string        `json:"tls_cert,omitempty"`
	TLSKey         string        `json:"tls_key,omitempty"`
	TLSKeyProvider hsm.KeyConfig `json:"tls_key_provider,omitempty"`
	// ManageIP: when true and Listen has a concrete IP not on any interface,
	// the WAF assigns it to the matching NIC on Apply (and removes it when the
	// site goes away). Requires CAP_NET_ADMIN. Off for VIPs owned by keepalived.
	ManageIP bool `json:"manage_ip,omitempty"`
	// ManageInterface pins the listen IP to a specific data-plane NIC. When
	// empty, the legacy same-subnet auto-detection remains as a fallback.
	ManageInterface string `json:"manage_interface,omitempty"`
	// ManagePrefixLen is the CIDR prefix used when assigning the address.
	// Zero means: inherit the selected interface's IPv4/IPv6 prefix.
	ManagePrefixLen int `json:"manage_prefix_len,omitempty"`
	// PagePolicies are URL-scoped overrides managed from the Site Map.
	PagePolicies       []PagePolicy             `json:"page_policies,omitempty"`
	TemporaryException *reviewException         `json:"temporary_exception,omitempty"`
	RuleVersion        *siteRuleVersion         `json:"rule_version,omitempty"`
	LoginObservation   *loginObservationConfig  `json:"login_observation,omitempty"`
	SignalObservation  *signalObservationConfig `json:"signal_observation,omitempty"`
	ThreatPolicy       *threatPolicyConfig      `json:"threat_policy,omitempty"`
	CSRFContract       *csrfContractConfig      `json:"csrf_contract,omitempty"`
	CookieContract     *cookieContractConfig    `json:"cookie_contract,omitempty"`
	WebSocketProtocol  *websocketProtocolConfig `json:"websocket_protocol,omitempty"`
	UploadPolicy       *uploadSitePolicy        `json:"upload_policy,omitempty"`
	LoginCaptcha       *loginCaptchaConfig      `json:"login_captcha,omitempty"`
}

type Config struct {
	UploadScanning                *uploadScanningConfig `json:"upload_scanning,omitempty"`
	SiteLifecycleVersion          int                   `json:"site_lifecycle_version,omitempty"`
	RetiredSiteNames              []string              `json:"retired_site_names,omitempty"`
	Rules                         string                `json:"rules"`
	EngineMode                    string                `json:"engine_mode"`
	RequestBodyLimit              int                   `json:"request_body_limit"`
	ReadTimeoutSec                int                   `json:"read_timeout_sec"`
	IdleTimeoutSec                int                   `json:"idle_timeout_sec"`
	BackendTimeoutSec             int                   `json:"backend_timeout_sec"`
	PassiveDiscoveryEnabled       bool                  `json:"passive_discovery_enabled"`
	DurableSecurityHistoryIngress bool                  `json:"durable_security_history_ingress,omitempty"`
	// TrustedProxyCIDRs controls which immediate network peers may supply the
	// X-Forwarded-For chain used as the authoritative client address.
	TrustedProxyCIDRs []string `json:"trusted_proxy_cidrs,omitempty"`
	// Phase 4 Slice B L7 abuse controls. Disabled by default until configured.
	L7Abuse            L7AbuseConfig               `json:"l7_abuse,omitempty"`
	CIDRPolicy         CIDRPolicyConfig            `json:"cidr_policy,omitempty"`
	Nodes              []NodeConfig                `json:"nodes"`
	Pools              []PoolConfig                `json:"pools"`
	Policies           []PolicyConfig              `json:"policies"`
	Sites              []SiteConfig                `json:"sites"`
	Profiles           []Profile                   `json:"profiles,omitempty"` // custom page profiles (built-ins always available)
	Users              []UserConfig                `json:"users,omitempty"`
	AI                 AIConfig                    `json:"ai"`
	Notify             NotifyConfig                `json:"notify"`
	HA                 HAConfig                    `json:"ha"`
	Syslog             SyslogConfig                `json:"syslog"`
	HSM                hsm.RuntimeConfig           `json:"hsm,omitempty"`
	TLSAcceleration    tlsfront.AccelerationConfig `json:"tls_acceleration,omitempty"`
	VectorAcceleration vectoraccel.Config          `json:"vector_acceleration,omitempty"`

	// Legacy v2 fields, migrated on load.
	LegacyListen string `json:"listen,omitempty"`
}

// Build metadata, stamped by build.sh via -ldflags -X.
var (
	buildVersion = "dev"
	buildCommit  = "unknown"
)

const (
	defaultBackendMaxIdleConns        = 2048
	defaultBackendMaxIdleConnsPerHost = 256
	defaultBackendIdleConnTimeoutSec  = 90
	defaultBackendDialTimeoutSec      = 5
	defaultBackendKeepAliveSec        = 30
)

func defaultBackendTransportConfig() BackendTransportConfig {
	return BackendTransportConfig{
		MaxIdleConns:        defaultBackendMaxIdleConns,
		MaxIdleConnsPerHost: defaultBackendMaxIdleConnsPerHost,
		IdleConnTimeoutSec:  defaultBackendIdleConnTimeoutSec,
		DialTimeoutSec:      defaultBackendDialTimeoutSec,
		KeepAliveSec:        defaultBackendKeepAliveSec,
	}
}

func defaultConfig() Config {
	return Config{
		Rules:                   "coraza.conf",
		EngineMode:              "DetectionOnly",
		ReadTimeoutSec:          15,
		IdleTimeoutSec:          60,
		BackendTimeoutSec:       30,
		PassiveDiscoveryEnabled: true,
		Nodes:                   []NodeConfig{{Name: "app1", Host: "127.0.0.1"}},
		Pools: []PoolConfig{{
			Name:      "default-pool",
			Scheme:    "http",
			LBMethod:  "round_robin",
			Monitor:   MonitorConfig{Type: "tcp", IntervalSec: 5, TimeoutSec: 2, Rise: 2, Fall: 3},
			Members:   []MemberConfig{{Node: "app1", Port: 8080, Weight: 1}},
			Transport: defaultBackendTransportConfig(),
		}},
		Policies: []PolicyConfig{{
			Name:          "default",
			RulesPath:     "coraza.conf",
			ParanoiaLevel: 1,
		}},
		Sites: []SiteConfig{{
			Name:         "default",
			Listen:       ":8443",
			Hostnames:    []string{"*"},
			Pool:         "default-pool",
			Policy:       "default",
			PreserveHost: true,
		}},
		AI:                 defaultAIConfig(),
		Notify:             defaultNotifyConfig(),
		HA:                 defaultHAConfig(),
		Syslog:             defaultSyslogConfig(),
		HSM:                hsm.DefaultRuntimeConfig(),
		TLSAcceleration:    tlsfront.AccelerationConfig{Mode: tlsfront.ModeGo, KTLS: tlsfront.AccelOff, QAT: tlsfront.AccelOff},
		VectorAcceleration: vectoraccel.Defaults(),
	}
}

func validEngineMode(m string, allowEmpty bool) bool {
	switch m {
	case "On", "DetectionOnly", "Off":
		return true
	case "":
		return allowEmpty
	}
	return false
}

func validLBMethod(m string) bool {
	switch m {
	case "round_robin", "least_conn", "ip_hash", "random":
		return true
	}
	return false
}

func validMonitorType(t string) bool {
	switch t {
	case "", "none", "tcp", "http", "https":
		return true
	}
	return false
}

func validFieldSource(v string) bool {
	return v == "" || v == "ARGS_POST" || v == "ARGS"
}

func validFieldProfile(v string) bool {
	switch v {
	case "", "identifier", "password", "free_text", "email", "numeric":
		return true
	}
	return false
}

func validPolicyMethod(v string) bool {
	switch strings.ToUpper(v) {
	case "GET", "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func validResponseBodyInspection(v string) bool {
	switch v {
	case "", "inherit", "on", "off":
		return true
	}
	return false
}

func validateBackendTransport(t BackendTransportConfig) error {
	for name, value := range map[string]int{
		"max_idle_conns":          t.MaxIdleConns,
		"max_idle_conns_per_host": t.MaxIdleConnsPerHost,
		"max_conns_per_host":      t.MaxConnsPerHost,
		"idle_conn_timeout_sec":   t.IdleConnTimeoutSec,
		"dial_timeout_sec":        t.DialTimeoutSec,
		"keep_alive_sec":          t.KeepAliveSec,
	} {
		if value < 0 {
			return fmt.Errorf("%s must be >= 0", name)
		}
	}
	if t.MaxIdleConns > 65536 || t.MaxIdleConnsPerHost > 16384 || t.MaxConnsPerHost > 65536 {
		return errors.New("connection pool limits exceed supported maximum")
	}
	if t.IdleConnTimeoutSec > 3600 || t.DialTimeoutSec > 300 || t.KeepAliveSec > 3600 {
		return errors.New("backend transport timeouts exceed supported maximum")
	}
	return nil
}

func effectiveBackendTransport(t BackendTransportConfig) BackendTransportConfig {
	if t.MaxIdleConns == 0 {
		t.MaxIdleConns = defaultBackendMaxIdleConns
	}
	if t.MaxIdleConnsPerHost == 0 {
		t.MaxIdleConnsPerHost = defaultBackendMaxIdleConnsPerHost
	}
	if t.IdleConnTimeoutSec == 0 {
		t.IdleConnTimeoutSec = defaultBackendIdleConnTimeoutSec
	}
	if t.DialTimeoutSec == 0 {
		t.DialTimeoutSec = defaultBackendDialTimeoutSec
	}
	if t.KeepAliveSec == 0 {
		t.KeepAliveSec = defaultBackendKeepAliveSec
	}
	return t
}

func validFieldName(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || strings.ContainsRune("_.-", r) {
			continue
		}
		return false
	}
	return true
}

// validate is also the injection barrier between the admin API and SecLang:
// engine modes are interpolated into directives, so they are allow-listed.
// validateDraft is the light check for a DRAFT save (work-in-progress). It
// verifies each entity is internally well-formed — names present, no duplicate
// names, valid enum values, sane numbers — but deliberately does NOT enforce
// cross-references (member->node, site->pool/policy), the "at least one policy"
// rule, or that rules files exist on disk. That's what lets you build a config
// incrementally and save at every step. Full validate() still gates apply.
func (c Config) validateDraft() error {
	if err := validateUploadScanning(c); err != nil {
		return err
	}
	if err := validateWebSocketProtocols(c); err != nil {
		return err
	}
	if err := validateCookieContracts(c); err != nil {
		return err
	}
	if err := validateCSRFContracts(c); err != nil {
		return err
	}
	if err := validateThreatPolicies(c); err != nil {
		return err
	}
	if err := validateSiteCaptchas(c); err != nil {
		return err
	}
	if err := validateSignalObservations(c); err != nil {
		return err
	}
	if err := validateLoginObservations(c); err != nil {
		return err
	}
	if err := validateListenerTimeouts(c.ReadTimeoutSec, c.IdleTimeoutSec, c.BackendTimeoutSec, true); err != nil {
		return err
	}
	if c.EngineMode != "" && !validEngineMode(c.EngineMode, false) {
		return fmt.Errorf("engine_mode must be On, DetectionOnly, or Off (got %q)", c.EngineMode)
	}
	if err := validateTrustedProxyCIDRs(c.TrustedProxyCIDRs); err != nil {
		return err
	}
	if _, err := newCIDRPolicyEngine(c.CIDRPolicy); err != nil {
		return err
	}
	if err := validateL7AbuseConfig(c.L7Abuse, c.TLSAcceleration); err != nil {
		return err
	}
	if err := validateL7ConfigScopes(c); err != nil {
		return err
	}
	if err := tlsfront.Validate(c.TLSAcceleration); err != nil {
		return err
	}
	if err := c.HSM.Validate(); err != nil {
		return err
	}
	if err := vectoraccel.Validate(c.VectorAcceleration); err != nil {
		return err
	}
	seen := func(kind string) func(string) error {
		m := map[string]bool{}
		return func(name string) error {
			if name == "" {
				return nil // empty names are allowed mid-draft
			}
			if m[name] {
				return fmt.Errorf("duplicate %s name %q", kind, name)
			}
			m[name] = true
			return nil
		}
	}
	np, npool, nnode := seen("policy"), seen("pool"), seen("node")
	for _, p := range c.Policies {
		if err := np(p.Name); err != nil {
			return err
		}
		if p.ParanoiaLevel < 0 || p.ParanoiaLevel > 4 {
			return fmt.Errorf("policy %q: paranoia_level must be 0-4", p.Name)
		}
		if !validResponseBodyInspection(p.ResponseBodyInspection) {
			return fmt.Errorf("policy %q: response_body_inspection must be inherit, on, or off", p.Name)
		}
		if p.ResponseBodyLimit < 0 {
			return fmt.Errorf("policy %q: response_body_limit must be >= 0", p.Name)
		}
	}
	for _, n := range c.Nodes {
		if err := nnode(n.Name); err != nil {
			return err
		}
		if n.Host != "" && (strings.Contains(n.Host, "/") || strings.Contains(n.Host, ":")) {
			return fmt.Errorf("node %q: host must be a bare IP or hostname (no scheme, no port)", n.Name)
		}
	}
	for _, p := range c.Pools {
		if err := npool(p.Name); err != nil {
			return err
		}
		if p.Scheme != "" && p.Scheme != "http" && p.Scheme != "https" {
			return fmt.Errorf("pool %q: scheme must be http or https", p.Name)
		}
		if p.LBMethod != "" && !validLBMethod(p.LBMethod) {
			return fmt.Errorf("pool %q: invalid lb_method", p.Name)
		}
		if err := validateBackendTLSDraft(p.Scheme, p.BackendTLS); err != nil {
			return fmt.Errorf("pool %q: backend_tls: %w", p.Name, err)
		}
		if err := validateBackendTransport(p.Transport); err != nil {
			return fmt.Errorf("pool %q: transport: %w", p.Name, err)
		}
		for j, m := range p.Members {
			if m.Port != 0 && (m.Port < 1 || m.Port > 65535) {
				return fmt.Errorf("pool %q member %d: port must be 1-65535", p.Name, j+1)
			}
		}
	}
	nsite := seen("site")
	for _, s := range c.Sites {
		if err := nsite(s.Name); err != nil {
			return err
		}
		if s.ManagePrefixLen < 0 || s.ManagePrefixLen > 128 {
			return fmt.Errorf("site %q: manage_prefix_len must be 0-128", s.Name)
		}
		if err := validateSiteTLSKeyProvider(s, c.TLSAcceleration, false); err != nil {
			return fmt.Errorf("site %q: %w", s.Name, err)
		}
	}
	return nil
}

func (c Config) validate() error {
	if err := validateHAExternalAdmission(c); err != nil {
		return err
	}
	if err := validateUploadScanning(c); err != nil {
		return err
	}
	if err := validateSiteLifecycleState(c); err != nil {
		return err
	}
	if (c.Notify.DurableIngress || c.DurableSecurityHistoryIngress) && c.HA.Enabled {
		return errors.New("durable ingress requires standalone mode")
	}
	if err := validateWebSocketProtocols(c); err != nil {
		return err
	}
	if err := validateCookieContracts(c); err != nil {
		return err
	}
	if err := validateCSRFContracts(c); err != nil {
		return err
	}
	if err := validateThreatPolicies(c); err != nil {
		return err
	}
	if err := validateSiteCaptchas(c); err != nil {
		return err
	}
	if err := validateSignalObservations(c); err != nil {
		return err
	}
	if err := validateLoginObservations(c); err != nil {
		return err
	}
	if err := validateRuleVersions(c); err != nil {
		return err
	}
	if !validEngineMode(c.EngineMode, false) {
		return fmt.Errorf("engine_mode must be On, DetectionOnly, or Off (got %q)", c.EngineMode)
	}
	if err := validateTrustedProxyCIDRs(c.TrustedProxyCIDRs); err != nil {
		return err
	}
	if _, err := newCIDRPolicyEngine(c.CIDRPolicy); err != nil {
		return err
	}
	if err := validateL7AbuseConfig(c.L7Abuse, c.TLSAcceleration); err != nil {
		return err
	}
	if err := validateL7ConfigScopes(c); err != nil {
		return err
	}
	if err := tlsfront.Validate(c.TLSAcceleration); err != nil {
		return err
	}
	if err := c.HSM.Validate(); err != nil {
		return err
	}
	if err := vectoraccel.Validate(c.VectorAcceleration); err != nil {
		return err
	}
	if err := validateListenerTimeouts(c.ReadTimeoutSec, c.IdleTimeoutSec, c.BackendTimeoutSec, false); err != nil {
		return err
	}
	if c.RequestBodyLimit < 0 {
		return errors.New("request_body_limit must be >= 0")
	}

	// policies
	if len(c.Policies) == 0 {
		return errors.New("at least one policy is required")
	}
	policySet := map[string]bool{}
	for i, p := range c.Policies {
		where := fmt.Sprintf("policy %d (%q)", i+1, p.Name)
		if strings.TrimSpace(p.Name) == "" {
			return fmt.Errorf("policy %d: name is required", i+1)
		}
		if policySet[p.Name] {
			return fmt.Errorf("duplicate policy name %q", p.Name)
		}
		policySet[p.Name] = true
		if p.RulesPath == "" {
			return fmt.Errorf("%s: rules_path is required", where)
		}
		if _, err := os.Stat(p.RulesPath); err != nil {
			return fmt.Errorf("%s: rules_path: %w", where, err)
		}
		if p.ParanoiaLevel < 0 || p.ParanoiaLevel > 4 {
			return fmt.Errorf("%s: paranoia_level must be 0-4", where)
		}
		if p.RequestBodyLimit < 0 {
			return fmt.Errorf("%s: request_body_limit must be >= 0", where)
		}
		if !validResponseBodyInspection(p.ResponseBodyInspection) {
			return fmt.Errorf("%s: response_body_inspection must be inherit, on, or off", where)
		}
		if p.ResponseBodyLimit < 0 {
			return fmt.Errorf("%s: response_body_limit must be >= 0", where)
		}
		for j, ex := range p.Exclusions {
			for _, id := range ex.RuleIDs {
				if id <= 0 {
					return fmt.Errorf("%s exclusion %d: rule ids must be positive", where, j+1)
				}
			}
		}
	}

	// nodes
	nodeSet := map[string]bool{}
	for i, n := range c.Nodes {
		if strings.TrimSpace(n.Name) == "" {
			return fmt.Errorf("node %d: name is required", i+1)
		}
		if nodeSet[n.Name] {
			return fmt.Errorf("duplicate node name %q", n.Name)
		}
		if strings.TrimSpace(n.Host) == "" {
			return fmt.Errorf("node %q: host is required", n.Name)
		}
		if strings.Contains(n.Host, "/") || strings.Contains(n.Host, ":") {
			return fmt.Errorf("node %q: host must be a bare IP or hostname (no scheme, no port)", n.Name)
		}
		nodeSet[n.Name] = true
	}

	// pools
	poolSet := map[string]bool{}
	for i, p := range c.Pools {
		where := fmt.Sprintf("pool %d (%q)", i+1, p.Name)
		if strings.TrimSpace(p.Name) == "" {
			return fmt.Errorf("pool %d: name is required", i+1)
		}
		if poolSet[p.Name] {
			return fmt.Errorf("duplicate pool name %q", p.Name)
		}
		poolSet[p.Name] = true
		if p.Scheme != "http" && p.Scheme != "https" {
			return fmt.Errorf("%s: scheme must be http or https", where)
		}
		if !validLBMethod(p.LBMethod) {
			return fmt.Errorf("%s: lb_method must be round_robin, least_conn, ip_hash, or random", where)
		}
		if err := validateBackendTLS(p.Scheme, p.BackendTLS); err != nil {
			return fmt.Errorf("%s: backend_tls: %w", where, err)
		}
		if err := validateBackendTransport(p.Transport); err != nil {
			return fmt.Errorf("%s: transport: %w", where, err)
		}
		if !validMonitorType(p.Monitor.Type) {
			return fmt.Errorf("%s: monitor type must be none, tcp, or http", where)
		}
		if len(p.Members) == 0 {
			return fmt.Errorf("%s: at least one member is required", where)
		}
		for j, m := range p.Members {
			if strings.TrimSpace(m.Node) == "" {
				return fmt.Errorf("%s member %d: no node selected — pick a node", where, j+1)
			}
			if !nodeSet[m.Node] {
				return fmt.Errorf("%s member %d: unknown node %q (not in your nodes list)", where, j+1, m.Node)
			}
			if m.Port < 1 || m.Port > 65535 {
				return fmt.Errorf("%s member %d: port must be 1-65535", where, j+1)
			}
		}
	}

	// sites
	if len(c.Sites) == 0 {
		return errors.New("at least one site is required")
	}
	// hostname uniqueness is PER LISTEN ADDRESS (same name can live on two ports)
	claimed := map[string]map[string]string{} // listen -> host -> site
	for i, s := range c.Sites {
		where := fmt.Sprintf("site %d (%q)", i+1, s.Name)
		if strings.TrimSpace(s.Name) == "" {
			return fmt.Errorf("site %d: name is required", i+1)
		}
		if strings.TrimSpace(s.Listen) == "" {
			return fmt.Errorf("%s: listen address is required (e.g. :443)", where)
		}
		if len(s.Hostnames) == 0 {
			return fmt.Errorf("%s: at least one hostname is required", where)
		}
		if strings.TrimSpace(s.Pool) == "" {
			return fmt.Errorf("%s: no pool selected — pick a pool", where)
		}
		if !poolSet[s.Pool] {
			return fmt.Errorf("%s: unknown pool %q (not in your pools list)", where, s.Pool)
		}
		if strings.TrimSpace(s.Policy) == "" {
			return fmt.Errorf("%s: no policy selected — pick a policy", where)
		}
		if !policySet[s.Policy] {
			return fmt.Errorf("%s: unknown policy %q (not in your policies list)", where, s.Policy)
		}
		if !validEngineMode(s.EngineMode, true) {
			return fmt.Errorf("%s: engine_mode must be On, DetectionOnly, Off, or empty to inherit", where)
		}
		if err := s.TemporaryException.validate(); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if !validAIMode(s.AIMode) {
			return fmt.Errorf("%s: ai_mode must be off, advisory, block, or empty", where)
		}
		if s.ManageInterface != "" && !s.ManageIP {
			return fmt.Errorf("%s: manage_interface requires manage_ip", where)
		}
		if s.ManagePrefixLen != 0 && !s.ManageIP {
			return fmt.Errorf("%s: manage_prefix_len requires manage_ip", where)
		}
		if s.ManageIP {
			ip := net.ParseIP(listenIP(s.Listen))
			if ip == nil {
				return fmt.Errorf("%s: manage_ip requires a concrete IP listen address", where)
			}
			maxPrefix := 128
			if ip.To4() != nil {
				maxPrefix = 32
			}
			if s.ManagePrefixLen < 0 || s.ManagePrefixLen > maxPrefix {
				return fmt.Errorf("%s: manage_prefix_len must be 0-%d for this address", where, maxPrefix)
			}
		}
		for j, pp := range s.PagePolicies {
			pw := fmt.Sprintf("%s page policy %d", where, j+1)
			if strings.TrimSpace(pp.Path) == "" {
				return fmt.Errorf("%s: path is required", pw)
			}
			if pp.Match != "" && pp.Match != "prefix" && pp.Match != "exact" {
				return fmt.Errorf("%s: match must be prefix or exact", pw)
			}
			if pp.Action != "" && pp.Action != "deny" {
				return fmt.Errorf("%s: action must be empty (tune) or deny", pw)
			}
			if pp.DenyStatus != 0 && pp.DenyStatus != 403 && pp.DenyStatus != 404 {
				return fmt.Errorf("%s: deny_status must be 403 or 404", pw)
			}
			if !validEngineMode(pp.Mode, true) {
				return fmt.Errorf("%s: mode must be On, DetectionOnly, Off, or empty", pw)
			}
			if pp.ParanoiaLevel < 0 || pp.ParanoiaLevel > 4 {
				return fmt.Errorf("%s: paranoia_level must be 0-4", pw)
			}
			for _, method := range pp.Methods {
				if !validPolicyMethod(method) {
					return fmt.Errorf("%s: unsupported method %q", pw, method)
				}
			}
			fieldNames := map[string]bool{}
			for k, fp := range pp.Fields {
				fw := fmt.Sprintf("%s field %d", pw, k+1)
				if !validFieldName(fp.Name) {
					return fmt.Errorf("%s: name must use only letters, digits, dot, underscore, or hyphen", fw)
				}
				key := fieldTarget(fp)
				if fieldNames[key] {
					return fmt.Errorf("%s: duplicate field %q", pw, fp.Name)
				}
				fieldNames[key] = true
				if !validFieldSource(fp.Source) {
					return fmt.Errorf("%s: source must be ARGS_POST or ARGS", fw)
				}
				if !validFieldProfile(fp.Profile) {
					return fmt.Errorf("%s: unsupported profile %q", fw, fp.Profile)
				}
				if err := validateFieldPattern(fp.AllowPattern); err != nil {
					return fmt.Errorf("%s: allow_pattern: %w", fw, err)
				}
				if err := validateFieldLengths(fp); err != nil {
					return fmt.Errorf("%s: %w", fw, err)
				}
				for _, rid := range fp.ExcludeRuleIDs {
					if rid <= 0 {
						return fmt.Errorf("%s: exclude rule ids must be positive", fw)
					}
				}
			}
			for _, id := range pp.ExcludeRuleIDs {
				if id <= 0 {
					return fmt.Errorf("%s: exclude rule ids must be positive", pw)
				}
			}
		}
		if err := validateSiteTLSKeyProvider(s, c.TLSAcceleration, true); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if claimed[s.Listen] == nil {
			claimed[s.Listen] = map[string]string{}
		}
		for _, h := range s.Hostnames {
			key := normalizeHost(h)
			if key == "" {
				return fmt.Errorf("%s: empty hostname", where)
			}
			if owner, dup := claimed[s.Listen][key]; dup {
				return fmt.Errorf("%s: hostname %q on %s already claimed by site %q", where, h, s.Listen, owner)
			}
			claimed[s.Listen][key] = s.Name
		}
	}
	if err := c.AI.validate(); err != nil {
		return err
	}
	if err := c.HA.validate(); err != nil {
		return err
	}
	if err := c.validateUsers(); err != nil {
		return err
	}
	if err := c.Syslog.validate(); err != nil {
		return err
	}
	if err := c.Notify.validate(); err != nil {
		return err
	}
	return nil
}

func loadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	c := defaultConfig()
	c.Nodes, c.Pools, c.Policies, c.Sites = nil, nil, nil, nil
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, err
	}
	migrateConfig(&c)
	return c, nil
}

// migrateConfig upgrades older single-backend / global-listen configs into
// the node/pool/site model so existing files keep working.
func migrateConfig(c *Config) {
	migrateTrustedProxyConfig(c)

	// Synthesize a default policy from the legacy top-level rules/body-limit,
	// and point any policy-less site at it.
	if len(c.Policies) == 0 {
		rules := firstNonEmpty(c.Rules, "coraza.conf")
		c.Policies = []PolicyConfig{{
			Name:             "default",
			RulesPath:        rules,
			ParanoiaLevel:    1,
			RequestBodyLimit: c.RequestBodyLimit,
		}}
	}
	if len(c.Sites) > 0 {
		for i := range c.Sites {
			if c.Sites[i].Listen == "" {
				c.Sites[i].Listen = firstNonEmpty(c.LegacyListen, ":8443")
			}
			if c.Sites[i].Policy == "" {
				c.Sites[i].Policy = c.Policies[0].Name
			}
		}
	}
	c.LegacyListen = ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

type stagedConfigWrite struct {
	path string
	tmp  string
}

func stageConfig(path string, c Config) (*stagedConfigWrite, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	return stagePrivateConfigBytes(path, b)
}

func stagePrivateConfigBytes(path string, b []byte) (*stagedConfigWrite, error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return nil, err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return nil, err
	}
	if _, err := f.Write(b); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	ok = true
	return &stagedConfigWrite{path: path, tmp: tmp}, nil
}

func (s *stagedConfigWrite) abort() {
	if s != nil && s.tmp != "" {
		_ = os.Remove(s.tmp)
	}
}

// commit returns committed=true once rename succeeded. A directory fsync error
// after rename is a durability warning, not a reason to roll live state back to
// an older config while the filesystem already exposes the new one.
func (s *stagedConfigWrite) commit() (committed bool, err error) {
	if s == nil {
		return false, errors.New("nil staged config")
	}
	if err := os.Rename(s.tmp, s.path); err != nil {
		return false, err
	}
	s.tmp = ""
	d, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return true, err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return true, err
	}
	return true, nil
}

func saveConfig(path string, c Config) error {
	staged, err := stageConfig(path, c)
	if err != nil {
		return err
	}
	defer staged.abort()
	_, err = staged.commit()
	return err
}

func draftConfigPath(path string) string {
	return path + ".draft"
}

// removeConfigFileDurable removes an auxiliary control-plane state file and
// fsyncs the parent directory so a successful Apply cannot resurrect a stale
// draft after a crash/restart. Missing files are already converged.
func removeConfigFileDurable(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// loadDraftConfig returns a draft only when it is newer than the authoritative
// config. This makes best-effort cleanup safe: an old draft left behind after a
// committed Apply is ignored on the next Console load and is never startup
// authority.
func loadDraftConfig(configPath string) (Config, bool, error) {
	draftPath := draftConfigPath(configPath)
	draftInfo, err := os.Stat(draftPath)
	if err != nil {
		if os.IsNotExist(err) {
			return Config{}, false, nil
		}
		return Config{}, false, err
	}
	if liveInfo, liveErr := os.Stat(configPath); liveErr == nil && !draftInfo.ModTime().After(liveInfo.ModTime()) {
		return Config{}, false, nil
	}
	c, err := loadConfig(draftPath)
	if err != nil {
		return Config{}, false, err
	}
	return c, true, nil
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	return strings.TrimSuffix(h, ".")
}

// publicListenerSet returns the configured/public listen addresses and whether
// each one is TLS (any site on it has a certificate). In frontend TLS mode the
// public socket is owned by waf-tlsfront while waf-proxy serves the same Host
// routing over a private Unix-domain socket.
func publicListenerSet(c Config) map[string]bool {
	out := map[string]bool{}
	for _, s := range c.Sites {
		if _, ok := out[s.Listen]; !ok {
			out[s.Listen] = false
		}
		if siteTLSEnabled(s) {
			out[s.Listen] = true
		}
	}
	return out
}

func tlsFrontendSites(c Config) []tlsfront.Site {
	out := make([]tlsfront.Site, 0, len(c.Sites))
	for _, s := range c.Sites {
		out = append(out, tlsfront.Site{Name: s.Name, Listen: s.Listen, Hostnames: append([]string(nil), s.Hostnames...), TLSCert: s.TLSCert, TLSKey: s.TLSKey})
	}
	return out
}

// listenerSet returns the actual sockets owned by waf-proxy. With the optional
// TLS frontend enabled, public TLS listeners become private Unix-domain HTTP
// listeners; non-TLS listeners remain ordinary TCP sockets.
func listenerSet(c Config) map[string]bool {
	public := publicListenerSet(c)
	out := make(map[string]bool, len(public))
	for addr, isTLS := range public {
		if tlsfront.FrontendEnabled(c.TLSAcceleration) && isTLS {
			out[tlsfront.InternalListenerKey(addr)] = false
			continue
		}
		out[addr] = isTLS
	}
	return out
}

func runtimeListenerKey(c Config, publicAddr string) string {
	if tlsfront.FrontendEnabled(c.TLSAcceleration) && publicListenerSet(c)[publicAddr] {
		return tlsfront.InternalListenerKey(publicAddr)
	}
	return publicAddr
}

// ── hot-swappable runtime ───────────────────────────────────────────────

type siteRuntime struct {
	handler http.Handler
	cfg     SiteConfig
	cert    *tls.Certificate
	mode    string
}

type listenerRuntime struct {
	exact       map[string]*siteRuntime
	wildcard    map[string]*siteRuntime // ".example.com"
	catchAll    *siteRuntime
	defaultCert *tls.Certificate
	tls         bool
}

func (lr *listenerRuntime) lookup(host string) *siteRuntime {
	host = normalizeHost(host)
	if s, ok := lr.exact[host]; ok {
		return s
	}
	rest := host
	for {
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			break
		}
		if s, ok := lr.wildcard[rest[i:]]; ok {
			return s
		}
		rest = rest[i+1:]
	}
	return lr.catchAll
}

type runtimeState struct {
	haAdmission          *haAdmissionEvidence
	haAdmissionCommitted atomic.Bool
	wsLifecycle          *wsLifecycle
	auditScopeEpoch      *auditScopeEpoch
	listeners            map[string]*listenerRuntime
	pools                map[string]*poolRuntime
	cfg                  Config
	builtAt              time.Time
	cancel               context.CancelFunc // stops this runtime's health monitors
	vector               *vectoraccel.Manager
	l7Abuse              *l7AbuseController
	hsmSigners           []hsm.Signer
	reviewExceptions     *exceptionActivation
	ruleSnapshots        map[string]ruleSnapshot
	loginObservers       map[string]*loginObserver
	signalObservers      map[string]*signalObserver
	threatObservers      map[string]*threatPolicyObserver
	botObservers         map[string]*botObserver
	csrfObservers        map[string]*csrfObserver
	cookieObservers      map[string]*cookieObserver
}

func (rt *runtimeState) close() {
	if rt == nil {
		return
	}
	rt.wsLifecycle.drain(wsEndDrain)
	for _, o := range rt.botObservers {
		o.close()
	}
	for _, o := range rt.threatObservers {
		o.close()
	}
	for _, o := range rt.signalObservers {
		o.close()
	}
	for _, o := range rt.loginObservers {
		o.close()
	}
	rt.reviewExceptions.revoke()
	if rt.cancel != nil {
		rt.cancel()
	}
	for _, signer := range rt.hsmSigners {
		if signer != nil {
			_ = signer.Close()
		}
	}
	if rt.vector != nil {
		_ = rt.vector.Close()
	}
	for _, pool := range rt.pools {
		if pool != nil && pool.httpTransport != nil {
			pool.httpTransport.CloseIdleConnections()
		}
	}
}

type server struct {
	wsAudit             atomic.Pointer[auditLog]
	applyMu             sync.Mutex
	rt                  atomic.Pointer[runtimeState]
	matches             *matchRing
	access              *accessRing
	securityHistory     *securityHistory
	maps                *siteMaps
	signals             *signalStore
	ai                  *aiEngine
	learn               *learnStore
	notify              *notifier
	ha                  *haEngine
	syslog              *syslogEngine
	hosts               *hostObserver
	observations        *observationPlane
	matchLogs           *matchLogPlane
	metrics             *metrics
	debug               *DebugEvidenceStore
	hsmAudit            *hsm.AuditRing
	apiOps              *apiOperationStore
	schema              *schemaStore
	contracts           *contractStore
	positiveSchema      *positiveSchemaStore
	identity            *apiIdentityStore
	sequence            *sequenceStore
	objectLocators      *objectLocatorStore
	objectRelationships *objectRelationshipStore
	bolaCandidates      *bolaDetectionStore
	bolaPolicy          *bolaPolicyStore
	graphql             *graphqlStore
	ipmgr               *ipManager
	listenMgr           *listenerManager
	draining            atomic.Bool
	log                 *slog.Logger
	configPath          string
	adminListen         string
	adminTLS            bool
	tlsBrowseRoot       string
	tlsFrontend         *tlsFrontendPublisher
	tlsTickets          *tlsSessionTicketManager
	bootCfg             Config
	// apiStateStartup is set once at startup, before the admin server runs.
	apiStateStartup *apiStateStartupStatus
	dashboard       *owiConnector
	scanner         *scannerAdapter // immutable local startup scanner, nil when OFF
	uploadGate      *uploadScanGate // immutable eligible-site startup gate, nil when scanner OFF
}

// Listener address/protocol changes reconcile live; immutable bound-server
// deadline changes require an explicit restart/rebind to become effective.
func (s *server) restartPending(cfg Config) bool {
	return s.listenMgr.timeoutsPending(cfg)
}

func (s *server) apply(cfg Config) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.rt.Load() != nil {
		return errors.New("runtime reload requires authorized policy transaction")
	}
	// Owner decision 2026-12-23: upload scanning OFF means no scanning, at
	// any time, including startup. A site configured OFF serves immediately
	// without scanning; it is not held pending review history. (The brief
	// drain during a reviewed OFF/ENFORCE transition is unchanged.)
	if err := s.applyEx(cfg, false); err != nil {
		return err
	}
	if rt := s.rt.Load(); rt != nil && rt.haAdmission != nil && s.confirmHAStartupAdmission(rt) {
		rt.haAdmissionCommitted.Store(true)
	}
	return nil
}

// applyEx applies config; when fromSync is true the change originated from the
// HA peer, so we don't push it back (loop guard).
func (s *server) applyEx(cfg Config, fromSync bool, activation ...*exceptionActivation) error {
	return s.applyExWithRulePins(cfg, fromSync, nil, activation...)
}
func (s *server) applyExWithRulePins(cfg Config, fromSync bool, pins map[string]ruleSnapshot, activation ...*exceptionActivation) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if cfg.DurableSecurityHistoryIngress && s.securityHistory == nil {
		return errors.New("durable history store unavailable")
	}
	rt, err := s.buildRuntimeWithRulePins(cfg, pins, activation...)
	if err != nil {
		return err
	}
	if s.tlsFrontend != nil {
		if err := s.tlsFrontend.preflight(cfg); err != nil {
			rt.close()
			return fmt.Errorf("TLS frontend preflight: %w", err)
		}
	}

	oldCfg := cfg
	if old := s.rt.Load(); old != nil {
		oldCfg = old.cfg
	}
	oldFrontend := tlsfront.FrontendEnabled(oldCfg.TLSAcceleration)
	newFrontend := tlsfront.FrontendEnabled(cfg.TLSAcceleration)
	frontendPublished := false

	// The external frontend owns the public TLS port. When handing ownership
	// back to Go crypto/tls, stop it and wait for acknowledgement before the
	// listener manager attempts to bind the public socket. Without this ordering,
	// a valid frontend->go transition deterministically fails with EADDRINUSE.
	if oldFrontend && !newFrontend {
		if s.tlsFrontend == nil || !s.tlsFrontend.enabled() {
			rt.close()
			return errors.New("cannot disable TLS frontend: control publisher is unavailable")
		}
		if err := s.tlsFrontend.publishAndWait(cfg, 8*time.Second); err != nil {
			// Best effort restore of the previously active frontend specification.
			_ = s.tlsFrontend.publishAndWait(oldCfg, 8*time.Second)
			rt.close()
			return fmt.Errorf("disable TLS frontend: %w", err)
		}
		frontendPublished = true
	}

	listenersChanged := false
	frontendRollback := func() {
		if !frontendPublished || s.tlsFrontend == nil || !s.tlsFrontend.enabled() {
			return
		}
		// If the attempted config enabled the external frontend while the old
		// config used Go TLS, stop the frontend first so the old public socket can
		// be rebound. If the old config used the frontend, restore it only after
		// the old internal listener topology is back in place.
		if !oldFrontend && newFrontend {
			if rbErr := s.tlsFrontend.publishAndWait(oldCfg, 8*time.Second); rbErr != nil {
				s.log.Error("TLS frontend rollback/stop failed", "err", rbErr)
			}
		}
	}
	frontendRestoreAfterListeners := func() {
		if frontendPublished && oldFrontend && s.tlsFrontend != nil && s.tlsFrontend.enabled() {
			if rbErr := s.tlsFrontend.publishAndWait(oldCfg, 8*time.Second); rbErr != nil {
				s.log.Error("TLS frontend rollback/restore failed", "err", rbErr)
			}
		}
	}
	rollbackNetwork := func() {
		frontendRollback()
		if s.ipmgr != nil {
			if rbErr := s.ipmgr.reconcile(oldCfg); rbErr != nil {
				s.log.Error("managed IP rollback failed", "err", rbErr)
			}
		}
		if listenersChanged && s.listenMgr != nil {
			if rbErr := s.listenMgr.reconcile(oldCfg); rbErr != nil {
				s.log.Error("listener rollback failed", "err", rbErr)
			}
		}
		frontendRestoreAfterListeners()
	}

	if s.listenMgr != nil {
		if err := s.listenMgr.reconcile(cfg); err != nil {
			frontendRestoreAfterListeners()
			rt.close()
			return err
		}
		listenersChanged = true
	}
	if s.ipmgr != nil {
		if err := s.ipmgr.reconcile(cfg); err != nil {
			rollbackNetwork()
			rt.close()
			return err
		}
	}
	if s.tlsFrontend != nil && !frontendPublished {
		if newFrontend {
			if err := s.tlsFrontend.publishAndWait(cfg, 8*time.Second); err != nil {
				// The frontend may have partially activated. Restore old ownership
				// before returning Apply failure.
				frontendPublished = true
				rollbackNetwork()
				rt.close()
				return fmt.Errorf("publish TLS frontend config: %w", err)
			}
			frontendPublished = true
		} else if err := s.tlsFrontend.publish(cfg); err != nil {
			rollbackNetwork()
			rt.close()
			return fmt.Errorf("publish TLS frontend config: %w", err)
		}
	}

	// Bind incident state before publishing the new runtime. Retired request stamps are refused.
	s.notify.configureIncidentRuntime(cfg, rt.auditScopeEpoch, time.Time{})
	// Fence old WebSocket admission and close old tunnels before publishing replacement.
	if old := s.rt.Load(); old != nil {
		old.wsLifecycle.drain(wsEndDrain)
	}
	if s.securityHistory != nil {
		s.securityHistory.syncIngress.Store(cfg.DurableSecurityHistoryIngress)
	}
	old := s.rt.Swap(rt)
	if old != nil {
		old.close()
	}
	s.ai.configure(cfg.AI)
	s.ha.configure(cfg.HA)
	s.syslog.configure(cfg.Syslog)
	_ = fromSync // loop prevention is handled by applyPersisted after durable commit.
	return nil
}

// applyPersisted stages the config durably before changing live state, applies
// the full runtime/listener transaction, then atomically renames the staged
// config. If commit fails before rename, live state is rolled back. HA sync is
// emitted only after local persistence succeeded.
func (s *server) applyPersisted(cfg Config, fromSync bool) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.applyPersistedLocked(cfg, fromSync)
}

// applyPersistedLocked is the lock-assumed implementation shared by direct
// full-config Apply and read-modify-write control-plane mutations. Keeping the
// lock across stage -> live reconcile -> rename -> HA enqueue prevents a second
// mutation from rolling back or publishing across the first transaction.
func (s *server) applyPersistedLocked(cfg Config, fromSync bool) error {
	return errors.New("direct config mutation requires authorized policy transaction")
}

// Only the reviewed decision handler may call this transaction under applyMu.
func (s *server) applyReviewedPersistedLocked(cfg Config, activation ...*exceptionActivation) error {
	return s.applyReviewedPersistedWithPeerLocked(cfg, false, activation...)
}

// Only the dedicated sender/receiver journal paths may call this entry,
// while holding Apply and the existing review journal lock.
func (s *server) applyHAPeerReviewedLocked(cfg Config, activation ...*exceptionActivation) error {
	old := s.rt.Load()
	if old == nil || !haPeerLaneConfig(cfg.HA) || !haPeerPolicyOnly(old.cfg, cfg) {
		return errors.New("HA peer mutation not admitted")
	}
	return s.applyReviewedPersistedWithPeerLocked(cfg, true, activation...)
}

func (s *server) applyReviewedPersistedWithPeerLocked(cfg Config, peerAdmitted bool, activation ...*exceptionActivation) error {
	if cfg.HA.Enabled && cfg.HA.SyncConfig && !peerAdmitted {
		return errors.New("HA policy replication unavailable")
	}
	if cfg.Notify.ClearWebhook {
		return errors.New("unresolved configuration intent")
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	if old := s.rt.Load(); old != nil && !s.uploadModeChangesQuiesced(old.cfg, cfg) {
		return errors.New("upload mode change requires quiesced site admission")
	}
	staged, err := stageConfig(s.configPath, cfg)
	if err != nil {
		return fmt.Errorf("stage config: %w", err)
	}
	defer staged.abort()
	oldCfg := cfg
	if old := s.rt.Load(); old != nil {
		oldCfg = old.cfg
	}
	// A new reviewed runtime never silently carries over a temporary grant.
	if old := s.rt.Load(); old != nil {
		old.reviewExceptions.revoke()
	}
	// A rule-only batch rebuilds the whole runtime. Bind every site's loaded
	// rule bytes, including unchanged legacy sites, to avoid accidental rollout.
	var targetPins, rollbackPins map[string]ruleSnapshot
	ruleBatch := false
	if old := s.rt.Load(); old != nil {
		ruleBatch = ruleVersionsChanged(old.cfg, cfg)
		// An isolated policy inventory change is not a rule rollout. Still
		// pin every site's loaded rule bytes through rebuild and rollback.
		if peerAdmitted || ruleBatch || len(old.cfg.Policies) != len(cfg.Policies) || reviewedRuntimeSettingsChanged(old.cfg, cfg) || reviewAdminOnlyChanged(old.cfg, cfg) || scopedDenyChanged(old.cfg, cfg) {
			targetPins, rollbackPins, err = ruleTransitionPins(old, cfg)
		}
		if err == nil && ruleBatch {
			if healthErr := checkRuleBatchHealth(old, cfg); healthErr != nil {
				err = fmt.Errorf("%w: before apply: %v", errRuleBatchHealth, healthErr)
			}
		}
		if err != nil {
			return err
		}
	}
	if err := s.reviewedListenerBoundary(oldCfg, cfg); err != nil {
		return err
	}
	if err := s.applyExWithRulePins(cfg, true, targetPins, activation...); err != nil {
		return err
	}
	committed, err := staged.commit()
	if err != nil && !committed {
		if rbErr := s.applyExWithRulePins(oldCfg, true, rollbackPins); rbErr != nil {
			return fmt.Errorf("persist config: %v; live rollback also failed: %v", err, rbErr)
		}
		return fmt.Errorf("persist config: %w", err)
	}
	if err != nil && committed {
		return fmt.Errorf("config renamed but directory fsync failed: %w", err)
	}
	// After durable publication a fresh health failure is intentionally an
	// unresolved intent, not a fabricated successful batch or auto-rollback.
	if ruleBatch {
		if err := checkRuleBatchHealth(s.rt.Load(), cfg); err != nil {
			return fmt.Errorf("%w: after commit: %v", errRuleBatchHealth, err)
		}
	}

	return nil
}

// cloneConfig creates an ownership-independent copy suitable for control-plane
// read-modify-write operations. Config contains nested slices/maps; assigning it
// by value is not enough and can mutate the active runtime before Apply.
func cloneConfig(cfg Config) (Config, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return Config{}, fmt.Errorf("clone config: %w", err)
	}
	var out Config
	if err := json.Unmarshal(b, &out); err != nil {
		return Config{}, fmt.Errorf("clone config: %w", err)
	}
	return out, nil
}

// mutatePersisted serializes a partial config change and derives it from the
// newest live runtime while holding applyMu, preventing shallow-copy mutation
// of live state and avoiding lost updates between independent partial handlers.
func (s *server) mutatePersisted(fromSync bool, mutate func(*Config) error) (Config, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil {
		return Config{}, errors.New("runtime unavailable")
	}
	cfg, err := cloneConfig(rt.cfg)
	if err != nil {
		return Config{}, err
	}
	if err := mutate(&cfg); err != nil {
		return Config{}, err
	}
	if err := s.applyPersistedLocked(cfg, fromSync); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) reviewExceptionRuntimeAllowed() bool {
	return vectoraccel.Effective(c.VectorAcceleration).Mode == vectoraccel.ModeOff
}

func (s *server) buildRuntime(cfg Config, activation ...*exceptionActivation) (*runtimeState, error) {
	return s.buildRuntimeWithRulePins(cfg, nil, activation...)
}
func (s *server) buildRuntimeWithRulePins(cfg Config, pins map[string]ruleSnapshot, activation ...*exceptionActivation) (*runtimeState, error) {
	if (s.bootCfg.HA.RequireExternalAdmission || cfg.HA.RequireExternalAdmission) && cfg.HA != s.bootCfg.HA {
		return nil, errors.New("external HA admission binding requires restart")
	}
	if err := validateHAExternalAdmission(cfg); err != nil {
		return nil, err
	}
	if err := s.uploadStartupBoundary(cfg); err != nil {
		return nil, err
	}
	if err := validateWebSocketProtocols(cfg); err != nil {
		return nil, err
	}
	if err := validateCookieContracts(cfg); err != nil {
		return nil, err
	}
	if err := validateCSRFContracts(cfg); err != nil {
		return nil, err
	}
	// An immutable startup binding may not silently disappear on reload or
	// enable AI transmission on the protected site.
	if g := s.uploadGate; g != nil {
		if g.scanner != s.scanner || !g.scanner.configured() || g.slot == nil || g.failure == nil {
			return nil, errors.New("invalid upload gate binding")
		}
		found := 0
		for _, site := range cfg.Sites {
			if g.matches(site.Name) {
				found++
				if site.AIMode != "" && site.AIMode != "off" {
					return nil, errors.New("upload gate requires AI off on protected site")
				}
			}
		}
		if found != len(g.siteNames()) {
			return nil, errors.New("upload gate site binding missing or ambiguous")
		}
	}
	var grants *exceptionActivation
	if len(activation) == 1 {
		grants = activation[0]
	}
	if grants != nil && len(grants.leases) > 0 && !cfg.reviewExceptionRuntimeAllowed() {
		return nil, errors.New("temporary exceptions require vector acceleration off")
	}
	sites, tlsListeners := l7ConfiguredScopes(cfg)
	l7Abuse, err := newL7AbuseController(cfg.L7Abuse, sites, tlsListeners)
	if err != nil {
		return nil, err
	}
	cidrEngine, err := newCIDRPolicyEngine(cfg.CIDRPolicy)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	clientIPs, err := newClientIPResolver(cfg.TrustedProxyCIDRs)
	if err != nil {
		cancel()
		return nil, err
	}
	vectorMgr, err := vectoraccel.NewManager(cfg.VectorAcceleration)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("vector acceleration: %w", err)
	}
	historyEpoch, _ := newDeliveryEventID()
	rt := &runtimeState{
		auditScopeEpoch:  &auditScopeEpoch{marker: 1, id: historyEpoch},
		wsLifecycle:      newWSLifecycle(historyEpoch, &s.wsAudit),
		listeners:        map[string]*listenerRuntime{},
		pools:            map[string]*poolRuntime{},
		cfg:              cfg,
		builtAt:          time.Now(),
		cancel:           cancel,
		vector:           vectorMgr,
		l7Abuse:          l7Abuse,
		reviewExceptions: grants,
		ruleSnapshots:    map[string]ruleSnapshot{},
		loginObservers:   map[string]*loginObserver{},
		signalObservers:  map[string]*signalObserver{},
		threatObservers:  map[string]*threatPolicyObserver{},
		botObservers:     map[string]*botObserver{},
		csrfObservers:    map[string]*csrfObserver{},
		cookieObservers:  map[string]*cookieObserver{},
	}

	nodeHost := map[string]string{}
	for _, n := range cfg.Nodes {
		nodeHost[n.Name] = n.Host
	}

	// Build pools and start their monitors.
	for _, pc := range cfg.Pools {
		backendTLS, err := buildBackendTLSConfig(pc.BackendTLS, pc.Scheme)
		if err != nil {
			rt.close()
			return nil, fmt.Errorf("pool %q: backend TLS: %w", pc.Name, err)
		}
		pr := &poolRuntime{name: pc.Name, method: pc.LBMethod, monitor: pc.Monitor, transport: effectiveBackendTransport(pc.Transport), backendTLS: backendTLS}
		pr.httpTransport = buildBackendTransport(pr, cfg)
		for _, mc := range pc.Members {
			w := mc.Weight
			if w < 1 {
				w = 1
			}
			target := &url.URL{
				Scheme: pc.Scheme,
				Host:   net.JoinHostPort(nodeHost[mc.Node], fmt.Sprintf("%d", mc.Port)),
			}
			pr.members = append(pr.members, &memberRuntime{node: mc.Node, target: target, weight: w})
		}
		pr.startMonitor(ctx, s.log, s.notify)
		rt.pools[pc.Name] = pr
	}

	// Index policies for lookup.
	policyByName := map[string]PolicyConfig{}
	for _, p := range cfg.Policies {
		policyByName[p.Name] = p
	}

	// Build sites onto their listeners.
	capturedBytes := 0
	legacyRules := map[string]*ruleSnapshot{}
	for _, sc := range cfg.Sites {
		mode := sc.EngineMode
		if mode == "" {
			mode = cfg.EngineMode
		}
		policy := policyByName[sc.Policy]
		var snapshot *ruleSnapshot
		if sc.RuleVersion != nil {
			if !validRuleVersion(sc.RuleVersion) {
				rt.close()
				return nil, errors.New("invalid managed rule version")
			}
			snapshot = &sc.RuleVersion.Current
		} else {
			var found bool
			snapshot, found = legacyRules[policy.RulesPath]
			if !found {
				snapshot = captureEffectiveRules(policy.RulesPath)
				legacyRules[policy.RulesPath] = snapshot
			}
		}
		if pins != nil {
			expected, ok := pins[sc.Name]
			if !ok || snapshot == nil || *snapshot != expected {
				rt.close()
				return nil, errors.New("rule bytes changed during batch runtime construction")
			}
		}
		if snapshot != nil {
			capturedBytes += len(snapshot.Text)
			if capturedBytes > ruleVersionMaxTotal && sc.RuleVersion == nil && pins == nil {
				snapshot = nil
			}
		}
		var vectorPlan *vectoraccel.SitePlan
		var err error
		var snapshotText []string
		context := policyDirectives(policy, mode) + pagePolicyDirectives(sc.PagePolicies)
		if snapshot != nil {
			snapshotText = []string{snapshot.Text}
			vectorText := snapshot.Text
			if rulebundle.Is(snapshot.Text) {
				b, e := rulebundle.Decode(snapshot.Text)
				if e != nil {
					rt.close()
					return nil, errors.New("invalid captured rule bundle")
				}
				vectorText, e = b.VectorText()
				if e != nil {
					rt.close()
					return nil, errors.New("ambiguous bundled vector rule expansion")
				}
				context += "\nrule-bundle-sha256=" + snapshot.SHA
			}
			vectorPlan, err = vectorMgr.BuildSiteForRuntimeSnapshot(sc.Name, vectorText, context)
			rt.ruleSnapshots[sc.Name] = *snapshot
		} else {
			vectorPlan, err = vectorMgr.BuildSiteForRuntime(sc.Name, policy.RulesPath, context)
		}
		if err != nil {
			rt.close()
			return nil, fmt.Errorf("site %q: vector acceleration: %w", sc.Name, err)
		}
		waf, err := s.buildWAF(policy, sc.PagePolicies, mode, sc.AIMode, sc.Name, vectorPlan.ControlDirectives(), snapshotText...)
		if err != nil {
			rt.close()
			return nil, fmt.Errorf("site %q: %w", sc.Name, err)
		}
		waf = observeCorazaWAF(waf, vectorPlan)
		pool := rt.pools[sc.Pool]
		siteName := sc.Name
		siteUploadGate := runtimeUploadGate(s.uploadGate.forSite(siteName), sc.UploadPolicy)
		record := func(method, path, rawQuery, contentType string, code int, fields []DiscoveredField, meta apiObservationMeta) {
			s.observeRequest(siteName, method, path, rawQuery, contentType, code, fields, meta)
		}
		var login *loginObserver
		if sc.LoginObservation != nil {
			login = newLoginObserver(sc.Name, *sc.LoginObservation)
			rt.loginObservers[sc.Name] = login
		}
		var csrf *csrfObserver
		if sc.CSRFContract != nil {
			csrf = newCSRFObserver(sc.Name, sc.CSRFContract)
			if sc.CSRFContract.Mode == "ENFORCE" {
				if s.uploadGate.matches(siteName) {
					rt.close()
					return nil, errors.New("CSRF enforcement and upload gate co-binding not qualified")
				}
				v, err := newCSRFTokenVerifier(sc.Name, sc.CSRFContract)
				if err != nil {
					rt.close()
					return nil, err
				}
				csrf.verifier = v
			}
			rt.csrfObservers[sc.Name] = csrf
		}
		if sc.WebSocketProtocol != nil && s.uploadGate.matches(siteName) {
			rt.close()
			return nil, errors.New("websocket and upload gate co-binding not qualified")
		}
		proxy := buildProxy(pool, sc, cfg, s.log, record, login)
		var proxyTarget http.Handler = proxy
		if sc.CookieContract != nil {
			if sc.CookieContract.Mode == "ENFORCE" && s.uploadGate.matches(siteName) {
				rt.close()
				return nil, errors.New("cookie integrity and upload gate co-binding not qualified")
			}
			observer := newCookieObserver(sc.Name, sc.CookieContract)
			rt.cookieObservers[sc.Name] = observer
			proxyTarget = observer.bindProxy(proxy)
		}
		var proxyHandler http.Handler = vectoraccel.StripEgress(wsBindProxy(ctx, sc.WebSocketProtocol, proxy, proxyTarget, wsGovernanceBinding{lifecycle: rt.wsLifecycle, site: sc.Name, shutdown: &s.draining}))
		if csrf != nil && csrf.verifier != nil {
			proxyHandler = csrf.verifier.forward(proxyHandler)
		}
		if g := siteUploadGate; g != nil {
			proxyHandler = g.forward(proxyHandler)
		}
		if login != nil {
			proxyHandler = login.wrap(proxyHandler)
		}
		if sc.SignalObservation != nil && sc.SignalObservation.Challenge != nil {
			proxyHandler = observationChallengeWrap(proxyHandler)
		}
		var baseHandler http.Handler = vectorPlan.Wrap(txhttp.WrapHandler(waf, proxyHandler))
		if grants.matches(sc.Name, sc.TemporaryException) {
			e := sc.TemporaryException
			if mode != "On" || e.validate() != nil {
				rt.close()
				return nil, errors.New("temporary exception requires enforced baseline")
			}
			pages := append(append([]PagePolicy(nil), sc.PagePolicies...), PagePolicy{Path: e.Path, Match: "exact", ExcludeTargets: []PageExcludeTarget{{RuleID: e.RuleID, Target: e.Target}}})
			exceptionWAF, err := s.buildWAF(policy, pages, mode, sc.AIMode, sc.Name, "", snapshotText...)
			if err != nil {
				rt.close()
				return nil, fmt.Errorf("site %q temporary exception: %w", sc.Name, err)
			}
			baseHandler = grants.wrap(sc.Name, baseHandler, txhttp.WrapHandler(observeCorazaWAF(exceptionWAF, nil), proxyHandler))
		}
		aiHandler := s.ai.wrap(sc, baseHandler)
		passiveHandler := passiveDiscoveryWrap(cfg.PassiveDiscoveryEnabled, aiHandler)
		positiveHandler := passiveHandler
		if s.positiveSchema != nil {
			positiveHandler = s.positiveSchema.wrap(siteName, positiveHandler)
		}
		// API-7.2 relationship telemetry runs inside the bounded body-prefix
		// capture but downstream of API-5 identity. It only enqueues compact
		// pseudonymous evidence and never participates in request authorization.
		relationshipHandler := positiveHandler
		if s.objectRelationships != nil {
			relationshipHandler = s.objectRelationships.wrap(siteName, relationshipHandler)
		}
		// API-8 GraphQL analysis runs after the shared bounded body capture and
		// after API-5 identity verification, but before API-7.2 REST relationship
		// telemetry. Explicit GraphQL ENFORCE policy may reject a request;
		// learned API-6/API-7 evidence remains non-enforcing.
		graphqlHandler := relationshipHandler
		if s.graphql != nil {
			graphqlHandler = s.graphql.wrap(siteName, graphqlHandler)
		}
		captureForAI := cfg.AI.Enabled && cfg.AI.IncludeBody && sc.AIMode != "" && sc.AIMode != "off"
		handler := requestBodyPrefixWrap(captureForAI, cfg.PassiveDiscoveryEnabled, true, graphqlHandler)
		// API-6.1 sequence telemetry runs downstream of API-5 identity so only a
		// cryptographically verified identity context can select identity
		// correlation. It is asynchronous visibility state and never blocks.
		if s.sequence != nil {
			handler = s.sequence.wrap(siteName, handler)
		}
		// API-5 identity verification runs outside body/schema middleware so only
		// cryptographically verified claims are attached before downstream policy,
		// Coraza, AI, or the backend can observe identity context.
		if s.identity != nil {
			handler = s.identity.wrap(siteName, handler)
		}
		if g := siteUploadGate; g != nil {
			handler = g.capture(handler)
		}
		if l7Abuse != nil {
			handler = l7Abuse.wrap(siteName, handler)
		}
		if cidrEngine != nil {
			handler = cidrEngine.wrap(handler)
		}
		handler = vectoraccel.SanitizeIngress(handler)
		handler = correlationWrap(handler)
		if !s.uploadGate.matches(siteName) {
			handler = debugEvidenceWrap(s.debug, sc.Name, handler)
		}
		_, auditBinding, _ := siteScopeBinding(cfg, sc.Name)
		handler = s.logWrap(sc.Name, handler, auditScopeStamp{auditBinding, rt.auditScopeEpoch})
		var threat *threatPolicyObserver
		if sc.ThreatPolicy != nil {
			threat = newThreatPolicyObserver(ctx, sc.Name, sc.ThreatPolicy)
			rt.threatObservers[sc.Name] = threat
		}
		if sc.SignalObservation != nil {
			if sc.SignalObservation.Bot != nil {
				b := newBotObserver(sc, threat)
				rt.botObservers[sc.Name] = b
				handler = b.wrap(handler)
			}
			observer := newSignalObserver(sc)
			rt.signalObservers[sc.Name] = observer
			handler = observer.wrap(handler)
		}
		if threat != nil {
			handler = threat.wrap(handler)
		}
		if csrf != nil {
			if csrf.verifier != nil {
				handler = csrf.verifier.capture(handler)
			}
			handler = csrf.wrap(handler)
		}
		if sc.LoginCaptcha != nil && sc.LoginCaptcha.Enabled {
			cv, err := newCaptchaVerifier(*sc.LoginCaptcha)
			if err != nil {
				rt.close()
				return nil, fmt.Errorf("site %q login captcha: %w", sc.Name, err)
			}
			cv.audit = &s.wsAudit
			handler = cv.wrap(sc.Name, handler)
		}
		sr := &siteRuntime{
			handler: clientIPs.wrap(wsIngress(sc.WebSocketProtocol, handler)),
			cfg:     sc,
			mode:    mode,
		}
		if g := s.uploadGate.forSite(siteName); g != nil {
			if g.drain == nil {
				rt.close()
				return nil, errors.New("upload admission tracker unavailable")
			}
			sr.handler = g.drain.wrap(func() bool { return s.rt.Load() == rt }, sr.handler)
		}
		if sc.TLSCert != "" {
			if sc.TLSKeyProvider.Configured() {
				cert, signer, err := hsm.LoadTLSCertificate(ctx, hsm.PKCS11Provider{}, cfg.HSM, sc.TLSKeyProvider, sc.TLSCert, s.recordHSMAudit)
				if err != nil {
					rt.close()
					return nil, fmt.Errorf("site %q: HSM TLS: %w", sc.Name, err)
				}
				rt.hsmSigners = append(rt.hsmSigners, signer)
				sr.cert = cert
			} else {
				var cert tls.Certificate
				var err error
				if sc.TLSLeafSHA256 != "" {
					root, e := os.OpenRoot("/etc/waf")
					if e != nil {
						rt.close()
						return nil, e
					}
					cert, err = lifecycleTLSLoad(root, sc)
					root.Close()
					if err == nil {
						pin, e := lifecycleTLSLeaf(cert, sc.Hostnames, time.Now())
						if e != nil || pin != sc.TLSLeafSHA256 {
							err = errors.New("reviewed TLS leaf identity refused")
						}
					}
				} else {
					cert, err = tls.LoadX509KeyPair(sc.TLSCert, sc.TLSKey)
				}
				if err != nil {
					rt.close()
					return nil, fmt.Errorf("site %q: tls: %w", sc.Name, err)
				}
				if cert.Leaf == nil && len(cert.Certificate) > 0 {
					cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
					if err != nil {
						rt.close()
						return nil, fmt.Errorf("site %q: tls leaf certificate: %w", sc.Name, err)
					}
				}
				sr.cert = &cert
			}
		}

		listenerKey := runtimeListenerKey(cfg, sc.Listen)
		lr := rt.listeners[listenerKey]
		if lr == nil {
			lr = &listenerRuntime{exact: map[string]*siteRuntime{}, wildcard: map[string]*siteRuntime{}}
			rt.listeners[listenerKey] = lr
		}
		if sr.cert != nil {
			lr.tls = true
			if lr.defaultCert == nil {
				lr.defaultCert = sr.cert
			}
		}
		for _, h := range sc.Hostnames {
			key := normalizeHost(h)
			switch {
			case key == "*":
				lr.catchAll = sr
			case strings.HasPrefix(key, "*."):
				lr.wildcard[key[1:]] = sr
			default:
				lr.exact[key] = sr
			}
		}
	}
	if cfg.HA.RequireExternalAdmission {
		evidence, err := buildHAAdmissionEvidence(rt, s.tlsTickets, time.Now())
		if err != nil {
			rt.close()
			return nil, err
		}
		rt.haAdmission = evidence
	}
	return rt, nil
}

// logWrap is the outermost handler layer: it records every request to the
// access log with the final status (after WAF/AI decisions) and client IP.
// It reuses statusRecorder (defined in ai.go) to capture the status code.
// adminPlaneCheck enforces management/data-plane separation at startup. It
// returns a fatal error when the admin console would be reachable somewhere it
// must not be — fail-closed, because a mistake here exposes full control on the
// traffic-facing NIC. Rules:
//   - admin must not bind the same IP as any data-plane site listener
//   - admin bound off-loopback must have TLS
//
// Loopback admin (the default) is always allowed.
func adminPlaneCheck(adminAddr string, tls bool, sites []SiteConfig) error {
	aHost, aPort, err := net.SplitHostPort(adminAddr)
	if err != nil {
		return fmt.Errorf("admin address %q is not host:port: %w", adminAddr, err)
	}
	aHost = strings.TrimSpace(aHost)
	aIP := net.ParseIP(aHost)
	allIfaces := aHost == "" || aHost == "0.0.0.0" || aHost == "::" || aHost == "*"
	loopback := aIP != nil && aIP.IsLoopback()

	// Off-loopback (or all-interfaces) requires TLS.
	if (allIfaces || (aIP != nil && !loopback)) && !tls {
		return fmt.Errorf("admin console bound off-loopback (%s) without TLS: set -admin-cert/-admin-key (WAF_ADMIN_TLS_CERT/KEY)", adminAddr)
	}

	// Never share an IP:port or IP with a data-plane site.
	for _, s := range sites {
		dHost, dPort, err := net.SplitHostPort(s.Listen)
		if err != nil {
			continue
		}
		dHost = strings.TrimSpace(dHost)
		// All-interfaces admin would blanket every data NIC — forbidden.
		if allIfaces {
			return fmt.Errorf("admin console on all interfaces (%s) would also serve the data-plane NIC; bind it to the management IP instead", adminAddr)
		}
		// Same explicit IP as a data listener = admin riding the data NIC.
		if aIP != nil && dHost != "" && dHost != "0.0.0.0" && dHost != "::" {
			if dIP := net.ParseIP(dHost); dIP != nil && dIP.Equal(aIP) {
				return fmt.Errorf("admin console IP %s is also a data-plane listener (%s); the data NIC must not serve the console — use the management IP", aHost, s.Listen)
			}
		}
		// A data-plane site on all-interfaces will occupy the mgmt IP's port too.
		if (dHost == "" || dHost == "0.0.0.0" || dHost == "::") && dPort == aPort {
			return fmt.Errorf("data-plane site listens on all interfaces at port %s, which collides with the admin console; give sites explicit data-NIC IPs", aPort)
		}
	}
	return nil
}

// envOr returns the environment variable value or a fallback.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func debugEvidenceMaxFromEnv() int {
	if v := strings.TrimSpace(os.Getenv("WAF_DEBUG_MAX_ENTRIES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 10 && n <= 100000 {
			return n
		}
	}
	return 1000
}

func debugEvidenceTTLFromEnv() time.Duration {
	if v := strings.TrimSpace(os.Getenv("WAF_DEBUG_TTL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= time.Minute && d <= 7*24*time.Hour {
			return d
		}
	}
	return 24 * time.Hour
}

// adminExposed reports whether the admin bind address is reachable off-loopback,
// so startup can warn about network exposure.
func adminExposed(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSpace(host)
	if host == "" || host == "0.0.0.0" || host == "::" || host == "*" {
		return true // all-interfaces
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false // a hostname; don't cry wolf
	}
	return !ip.IsLoopback()
}

// drainDelay is how long to advertise unhealthy before closing listeners, so
// upstream failover (keepalived/VRRP, LB, bypass NIC) can react first.
// Configurable via WAF_DRAIN_SECONDS (default 3s, 0 to disable).
func drainDelay() time.Duration {
	if v := os.Getenv("WAF_DRAIN_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 3 * time.Second
}

func (s *server) observeHost(listener, host string, declared bool) {
	if s.observations != nil {
		s.observations.noteHost(listener, host, declared)
		return
	}
	// Unit-test/minimal-server fallback. Production initializes the bounded
	// observation plane before listeners are exposed.
	if s.hosts != nil {
		s.hosts.note(listener, host, declared)
	}
}

func (s *server) observeRequest(site, method, path, rawQuery, contentType string, code int, fields []DiscoveredField, metas ...apiObservationMeta) {
	var meta apiObservationMeta
	if len(metas) > 0 {
		meta = metas[0]
	}
	if s.observations != nil {
		s.observations.noteRequest(site, method, path, rawQuery, contentType, code, fields, meta)
		return
	}
	if s.maps != nil {
		s.maps.record(site, method, path, code, srcObserved)
	}
	if s.learn != nil {
		s.learn.noteRequest(site, path, code)
	}
	if s.signals != nil {
		s.signals.noteRequestShape(site, path, method, rawQuery, contentType, fields)
	}
	noteOperationReferences(s.apiOps, s.schema, s.objectLocators, site, method, path, rawQuery, contentType, code, meta)
}

func (s *server) observeMatch(site, path string, ruleID int, client, severity string) {
	if s.observations != nil {
		s.observations.noteMatch(site, path, ruleID, client, severity)
		return
	}
	if s.learn != nil {
		s.learn.noteMatch(site, path, ruleID, client, severity)
	}
}

func (s *server) logWrap(siteName string, next http.Handler, binding ...auditScopeStamp) http.Handler {
	var auditBinding auditScopeStamp
	if len(binding) == 1 {
		auditBinding = binding[0]
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusRecorder{ResponseWriter: w, code: 200}
		r, signals := requestAttackSignals(r)
		next.ServeHTTP(sw, r)
		// One observation per request: blocked requests count as blocks, other
		// requests by their highest matched rule severity.
		var incidentID string
		if blocked, severity := signals.snapshot(); blocked {
			incidentID = s.notify.observeAttack(siteName, "block", "", time.Time{}, auditBinding)
		} else if severity != "" {
			incidentID = s.notify.observeAttack(siteName, "match", severity, time.Time{}, auditBinding)
		}
		// metrics: count the request, approximate in/out bytes
		s.metrics.addReq()
		if r.ContentLength > 0 {
			s.metrics.addIn(r.ContentLength)
		}
		s.metrics.addOut(sw.nbytes)
		client := clientIP(r)
		rec := accessRec{
			AuditSiteBinding: auditBinding.binding,
			AuditSiteEpoch:   auditBinding.epoch,
			Audit:            signals.auditEvidence(incidentID),
			At:               time.Now(),
			Site:             siteName,
			Client:           client,
			Method:           r.Method,
			Path:             r.URL.Path,
			Status:           sw.code,
		}
		if validDeliveryEventID(rec.Audit.RequestID) {
			rec.historyAdmission = &historyAdmissionObservation{}
		}
		s.access.add(rec)
		s.securityHistory.recordAccess(rec)
		s.syslog.forwardAccess(rec)
	})
}

func (s *server) buildWAF(policy PolicyConfig, pages []PagePolicy, mode, aiMode, siteName, vectorControl string, snapshot ...string) (coraza.WAF, error) {
	// Load directives from an absolute path (e.g. /etc/waf/coraza.conf) using
	// Coraza's default OS filesystem, which resolves absolute paths and their
	// absolute Include lines (the CRS files). Do NOT set WithRootFS(os.DirFS("/")):
	// os.DirFS follows io/fs rules that reject any leading slash as
	// "invalid argument", which breaks both this file and its CRS includes.
	wc := coraza.NewWAFConfig().WithDirectives(vectorControl)
	var frozen *rulebundle.Filesystem
	if len(snapshot) == 1 && rulebundle.Is(snapshot[0]) {
		b, err := rulebundle.Decode(snapshot[0])
		if err != nil {
			return nil, err
		}
		frozen = b.FS()
		wc = wc.WithRootFS(frozen).WithDirectivesFromFile(b.Entry)
	} else if len(snapshot) == 1 {
		wc = wc.WithDirectives(snapshot[0])
	} else {
		wc = wc.WithDirectivesFromFile(policy.RulesPath)
	}
	wc = wc.WithErrorCallback(func(rule types.MatchedRule) {
		matchAt := time.Now().UTC()
		rec := matchRec{
			OccurredAt: matchAt.Format(time.RFC3339Nano),
			Time:       matchAt.Format("15:04:05"),
			Site:       siteName,
			RuleID:     rule.Rule().ID(),
			Severity:   rule.Rule().Severity().String(),
			Phase:      int(rule.Rule().Phase()),
			Client:     rule.ClientIPAddress(),
			URI:        rule.URI(),
			Msg:        rule.Message(),
			Data:       rule.Data(),
		}
		if s.uploadGate.matches(siteName) {
			// Do not expose upload bytes through Coraza match details.
			rec.Data = ""
			rec.Msg = ""
		}
		s.matches.add(rec)
		s.observeMatch(siteName, rec.URI, rec.RuleID, rec.Client, rec.Severity)
		s.syslog.forwardMatch(rec)
		if s.matchLogs != nil {
			s.matchLogs.enqueue(rec)
		}
		if s.dashboard != nil {
			s.dashboard.noteWAFMatch(rec, matchAt)
		}
		// Join the match to the live request so DetectionOnly analysis gets
		// method/query/headers/body as well as the rule and matched value.
		if !s.uploadGate.matches(siteName) {
			s.ai.enqueueMatch(siteName, aiMode, rec.Client, rec.URI, rec.RuleID, rec.Data)
		}
	})

	wc = wc.WithDirectives(policyDirectives(policy, mode) + pagePolicyDirectives(pages))
	waf, err := coraza.NewWAF(wc)
	if err != nil {
		return nil, err
	}
	if frozen != nil {
		if err = frozen.Check(); err != nil {
			if c, ok := waf.(interface{ Close() error }); ok {
				_ = c.Close()
			}
			return nil, err
		}
	}
	return waf, nil
}

// pagePolicyDirectives compiles URL-scoped page policies into path-gated
// SecLang, appended after the base policy so page rules win. Each page emits
// one phase-1 SecRule matching REQUEST_FILENAME that can flip engine mode
// (ctl:ruleEngine), remove rules/targets (ctl:ruleRemove*), and set paranoia.
//
// Reliability note: ctl:ruleEngine and ctl:ruleRemoveById take effect for the
// whole transaction from phase 1, so mode + exclusions are exact. Paranoia is
// set late (after CRS's own phase-1 init) so it reliably affects phase-2
// (body) rules; a handful of phase-1 rules may already have evaluated. For
// strict phase-1 paranoia, set it on the base policy/crs-setup.
func pagePolicyDirectives(pages []PagePolicy) string {
	var b strings.Builder
	id := 9100000
	for _, pp := range pages {
		op := "@beginsWith"
		if pp.Match == "exact" {
			op = "@streq"
		}
		path := sanitizePrefix(pp.Path)

		if pp.Action == "deny" {
			status := pp.DenyStatus
			if status != 404 {
				status = 403
			}
			// Two rules: force the engine On for this transaction first, so the
			// virtual patch blocks even when the site runs DetectionOnly; then
			// deny with the chosen status. Logged so it shows in the match feed.
			fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"%s %s\" \"id:%d,phase:1,pass,nolog,ctl:ruleEngine=On\"\n",
				op, path, id)
			id++
			fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"%s %s\" \"id:%d,phase:1,deny,status:%d,log,msg:'virtual patch: blocked path %s'\"\n",
				op, path, id, status, path)
			id++
			continue
		}

		var acts strings.Builder
		if pp.Mode != "" {
			fmt.Fprintf(&acts, ",ctl:ruleEngine=%s", pp.Mode) // On|Off|DetectionOnly
		}
		for _, rid := range sanitizeIDs(pp.ExcludeRuleIDs) {
			fmt.Fprintf(&acts, ",ctl:ruleRemoveById=%d", rid)
		}
		for _, et := range pp.ExcludeTargets {
			if et.RuleID <= 0 {
				continue
			}
			t := sanitizeTarget(et.Target)
			if t == "" {
				continue
			}
			fmt.Fprintf(&acts, ",ctl:ruleRemoveTargetById=%d;%s", et.RuleID, t)
		}
		if pp.ParanoiaLevel >= 1 && pp.ParanoiaLevel <= 4 {
			fmt.Fprintf(&acts, ",setvar:tx.paranoia_level=%d,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d",
				pp.ParanoiaLevel, pp.ParanoiaLevel, pp.ParanoiaLevel)
		}
		if acts.Len() == 0 && len(pp.Fields) == 0 {
			continue // nothing to do for this page
		}
		if acts.Len() > 0 {
			fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"%s %s\" \"id:%d,phase:1,pass,nolog%s\"\n",
				op, path, id, acts.String())
			id++
		}

		// Field exceptions must use the same method scope as validation. Keep
		// page-wide controls above unchanged; execute field target removals
		// only on the terminal link of a path+method chain in phase 1.
		methods := policyMethods(pp)
		if len(methods) == 0 {
			continue // invalid explicit methods must never broaden exceptions
		}
		methodRX := "^(?:" + strings.Join(methods, "|") + ")$"
		var fieldActs strings.Builder
		for _, fp := range pp.Fields {
			for _, rid := range sanitizeIDs(fp.ExcludeRuleIDs) {
				fmt.Fprintf(&fieldActs, ",ctl:ruleRemoveTargetById=%d;%s", rid, fieldTarget(fp))
			}
		}
		if fieldActs.Len() > 0 {
			fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"%s %s\" \"id:%d,phase:1,pass,nolog,chain\"\n", op, path, id)
			fmt.Fprintf(&b, " SecRule REQUEST_METHOD \"@rx %s\" \"t:none%s\"\n", methodRX, fieldActs.String())
			id++
		}
		// Coraza removes targets by exact variable, and CRS rules inspect the
		// ARGS collection, so an ARGS_POST:<name> removal alone never reaches
		// them. Also remove ARGS:<name>, but only when the query string carries
		// no argument of the same name: ARGS:<name> covers query values too,
		// and a same-named query argument must stay inspected.
		for _, fp := range pp.Fields {
			ids := sanitizeIDs(fp.ExcludeRuleIDs)
			if len(ids) == 0 || (fp.Source != "" && fp.Source != "ARGS_POST") {
				continue
			}
			var argActs strings.Builder
			for _, rid := range ids {
				fmt.Fprintf(&argActs, ",ctl:ruleRemoveTargetById=%d;ARGS:%s", rid, fp.Name)
			}
			fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"%s %s\" \"id:%d,phase:1,pass,nolog,chain\"\n", op, path, id)
			fmt.Fprintf(&b, " SecRule REQUEST_METHOD \"@rx %s\" \"t:none,chain\"\n", methodRX)
			fmt.Fprintf(&b, "  SecRule &ARGS_GET:%s \"@eq 0\" \"t:none%s\"\n", fp.Name, argActs.String())
			id++
		}

		// A partial argument collection must not be treated as a successful field
		// validation. Keep this guard inside the same page and method scope.
		if len(pp.Fields) > 0 {
			fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"%s %s\" \"id:%d,phase:2,deny,status:400,log,t:none,msg:'field policy parse incomplete',chain\"\n", op, path, id)
			fmt.Fprintf(&b, " SecRule REQUEST_METHOD \"@rx %s\" \"t:none,chain\"\n", methodRX)
			b.WriteString("  SecRule REQBODY_ERROR|INBOUND_DATA_ERROR|ARGUMENTS_LIMIT_REACHED|MULTIPART_STRICT_ERROR \"@gt 0\" \"t:none\"\n")
			id++
		}

		// Field validation runs in phase 2, after URL-encoded, multipart, and
		// supported structured request bodies have been parsed into ARGS.
		for _, fp := range pp.Fields {
			variable := fieldTarget(fp)
			if fp.Required {
				fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"%s %s\" \"id:%d,phase:2,deny,status:403,log,msg:'required field missing: %s',chain\"\n",
					op, path, id, fp.Name)
				fmt.Fprintf(&b, " SecRule REQUEST_METHOD \"@rx %s\" \"chain\"\n", methodRX)
				fmt.Fprintf(&b, "  SecRule &%s \"@eq 0\"\n", variable)
				id++
			}
			if minLen, maxLen, enabled := fieldLengthBounds(fp); enabled {
				// Numeric comparisons avoid RE2's repeat ceiling and regex programs
				// proportional to configured limits. Compare each decoded value.
				for _, bound := range []struct {
					operator string
					value    int
				}{{"@lt", minLen}, {"@gt", maxLen}} {
					if bound.operator == "@lt" && bound.value == 0 {
						continue
					}
					fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"%s %s\" \"id:%d,phase:2,deny,status:403,log,t:none,msg:'field policy violation: %s',chain\"\n", op, path, id, fp.Name)
					fmt.Fprintf(&b, " SecRule REQUEST_METHOD \"@rx %s\" \"t:none,chain\"\n", methodRX)
					fmt.Fprintf(&b, "  SecRule %s \"%s %d\" \"t:none,t:waffieldrunelength\"\n", variable, bound.operator, bound.value)
					id++
				}
			}
			for _, pattern := range fieldPatterns(fp) {
				fmt.Fprintf(&b, "SecRule REQUEST_FILENAME \"%s %s\" \"id:%d,phase:2,deny,status:403,log,msg:'field policy violation: %s',chain\"\n",
					op, path, id, fp.Name)
				fmt.Fprintf(&b, " SecRule REQUEST_METHOD \"@rx %s\" \"chain\"\n", methodRX)
				fmt.Fprintf(&b, "  SecRule %s \"!@rx %s\"\n", variable, pattern)
				id++
			}
		}
	}
	return b.String()
}

func fieldTarget(fp FieldPolicy) string {
	source := fp.Source
	if source == "" {
		source = "ARGS_POST"
	}
	return source + ":" + fp.Name
}

func policyMethods(pp PagePolicy) []string {
	if len(pp.Methods) == 0 {
		return []string{"POST"}
	}
	seen := map[string]bool{}
	var out []string
	for _, method := range pp.Methods {
		method = strings.ToUpper(method)
		if validPolicyMethod(method) && !seen[method] {
			seen[method] = true
			out = append(out, method)
		}
	}
	return out
}

const maxFieldLength = 1048576

// Register only our namespaced, deterministic transformation before any WAF
// construction. Coraza v3.8.1's experimental plugin API is version-pinned.
func init() {
	plugins.RegisterTransformation("waffieldrunelength", fieldRuneLength)
}

func fieldRuneLength(value string) (string, bool, error) {
	// An invalid UTF-8 value cannot satisfy any enabled length policy. A
	// numeric out-of-range sentinel is used instead of a transformation error
	// (Coraza logs transformation errors but does not abort rule evaluation).
	n := maxFieldLength + 1
	if utf8.ValidString(value) {
		n = utf8.RuneCountInString(value)
	}
	result := strconv.Itoa(n)
	return result, result != value, nil
}

func validateFieldLengths(fp FieldPolicy) error {
	if fp.MinLength < 0 || fp.MinLength > maxFieldLength || fp.MaxLength < 0 || fp.MaxLength > maxFieldLength {
		return fmt.Errorf("lengths must be between 0 and %d", maxFieldLength)
	}
	if fp.MaxLength > 0 && fp.MinLength > fp.MaxLength {
		return errors.New("min_length cannot exceed max_length")
	}
	return nil
}

func fieldLengthBounds(fp FieldPolicy) (minLen, maxLen int, enabled bool) {
	minLen, maxLen = fp.MinLength, fp.MaxLength
	enabled = fp.Required || minLen > 0 || maxLen > 0
	if fp.Required && minLen < 1 {
		minLen = 1
	}
	if maxLen == 0 {
		maxLen = maxFieldLength
	}
	return
}

func fieldPatterns(fp FieldPolicy) []string {
	var patterns []string
	switch fp.Profile {
	case "identifier":
		patterns = append(patterns, "^[A-Za-z0-9._-]*$")
	case "numeric":
		patterns = append(patterns, "^[0-9]*$")
	case "email":
		// Kept intentionally practical rather than pretending to implement all
		// of RFC 5322. Applications remain responsible for canonical validation.
		patterns = append(patterns, "^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$")
	}
	if fp.AllowPattern != "" {
		patterns = append(patterns, fp.AllowPattern)
	}
	return patterns
}

func validateFieldPattern(pattern string) error {
	if pattern == "" {
		return nil
	}
	if len(pattern) > 512 {
		return errors.New("must be 512 bytes or fewer")
	}
	if strings.ContainsAny(pattern, "\"\r\n") {
		return errors.New("must not contain quotes or line breaks")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("invalid regular expression: %w", err)
	}
	return nil
}

// policyDirectives builds the SecLang overrides appended AFTER the policy's
// rules file (last directive wins): engine mode, paranoia level, request/response
// body controls, and path-scoped exclusions. Values are allow-listed / integer, never raw
// user strings, so this is not a directive-injection surface.
func policyDirectives(p PolicyConfig, mode string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "SecRuleEngine %s\n", mode)
	if p.RequestBodyLimit > 0 {
		fmt.Fprintf(&b, "SecRequestBodyLimit %d\n", p.RequestBodyLimit)
	}
	switch p.ResponseBodyInspection {
	case "on":
		b.WriteString("SecResponseBodyAccess On\n")
	case "off":
		b.WriteString("SecResponseBodyAccess Off\n")
	}
	if p.ResponseBodyLimit > 0 {
		fmt.Fprintf(&b, "SecResponseBodyLimit %d\n", p.ResponseBodyLimit)
	}
	if p.ParanoiaLevel >= 1 && p.ParanoiaLevel <= 4 {
		// CRS 4 reads these tx vars; setting them after crs-setup overrides it.
		fmt.Fprintf(&b, "SecAction \"id:9000001,phase:1,pass,nolog,"+
			"setvar:tx.paranoia_level=%d,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d\"\n",
			p.ParanoiaLevel, p.ParanoiaLevel, p.ParanoiaLevel)
	}
	id := 9000100
	for _, ex := range p.Exclusions {
		ids := sanitizeIDs(ex.RuleIDs)
		if len(ids) == 0 {
			continue
		}
		prefix := ex.PathPrefix
		global := prefix == "" || prefix == "/"
		if len(ex.Targets) > 0 {
			// remove specific targets from each rule
			for _, id2 := range ids {
				for _, t := range ex.Targets {
					t = sanitizeTarget(t)
					if t == "" {
						continue
					}
					if global {
						fmt.Fprintf(&b, "SecRuleUpdateTargetById %d \"!%s\"\n", id2, t)
					} else {
						fmt.Fprintf(&b, "SecRule REQUEST_URI \"@beginsWith %s\" \"id:%d,phase:2,pass,nolog,ctl:ruleRemoveTargetById=%d;%s\"\n",
							sanitizePrefix(prefix), id, id2, t)
						id++
					}
				}
			}
			continue
		}
		if global {
			fmt.Fprintf(&b, "SecRuleRemoveById %s\n", joinIDs(ids))
		} else {
			var ctl strings.Builder
			for _, id2 := range ids {
				fmt.Fprintf(&ctl, ",ctl:ruleRemoveById=%d", id2)
			}
			fmt.Fprintf(&b, "SecRule REQUEST_URI \"@beginsWith %s\" \"id:%d,phase:1,pass,nolog%s\"\n",
				sanitizePrefix(prefix), id, ctl.String())
			id++
		}
	}
	return b.String()
}

func sanitizeIDs(ids []int) []int {
	out := make([]int, 0, len(ids))
	for _, id := range ids {
		if id > 0 && id < 1_000_000_000 {
			out = append(out, id)
		}
	}
	return out
}

func joinIDs(ids []int) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = fmt.Sprintf("%d", id)
	}
	return strings.Join(parts, " ")
}

// sanitizePrefix strips anything that could break out of the @beginsWith
// argument or the double-quoted directive.
func sanitizePrefix(p string) string {
	p = strings.ReplaceAll(p, "\"", "")
	p = strings.ReplaceAll(p, "\n", "")
	p = strings.ReplaceAll(p, " ", "")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

// sanitizeTarget keeps only a conservative charset for a rule target.
func sanitizeTarget(t string) string {
	t = strings.TrimSpace(t)
	for _, r := range t {
		if !(r == ':' || r == '_' || r == '-' || r == '.' ||
			(r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
			return ""
		}
	}
	return t
}

// ── reverse proxy (pooled) ──────────────────────────────────────────────

func buildBackendTransport(pool *poolRuntime, cfg Config) *http.Transport {
	backendTO := time.Duration(cfg.BackendTimeoutSec) * time.Second
	tune := defaultBackendTransportConfig()
	if pool != nil {
		tune = effectiveBackendTransport(pool.transport)
	}
	var backendTLS *tls.Config
	if pool != nil {
		backendTLS = pool.backendTLS
	}
	return &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(tune.DialTimeoutSec) * time.Second,
			KeepAlive: time.Duration(tune.KeepAliveSec) * time.Second,
		}).DialContext,
		MaxIdleConns:          tune.MaxIdleConns,
		MaxIdleConnsPerHost:   tune.MaxIdleConnsPerHost,
		MaxConnsPerHost:       tune.MaxConnsPerHost,
		IdleConnTimeout:       time.Duration(tune.IdleConnTimeoutSec) * time.Second,
		ResponseHeaderTimeout: backendTO,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       backendTLS,
	}
}

func buildProxy(pool *poolRuntime, site SiteConfig, cfg Config, log *slog.Logger, record func(method, path, rawQuery, contentType string, code int, fields []DiscoveredField, meta apiObservationMeta), observers ...*loginObserver) *httputil.ReverseProxy {
	var login *loginObserver
	if len(observers) == 1 {
		login = observers[0]
	}
	base := (*http.Transport)(nil)
	if pool != nil {
		base = pool.httpTransport
	}
	if base == nil {
		base = buildBackendTransport(pool, cfg)
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			if login != nil {
				pr.Out.Header.Del(loginOutcomeHeader)
				pr.Out.Trailer.Del(loginOutcomeHeader)
			}
			ip := clientIP(pr.In)
			// Do not append to a client-supplied chain. The outer client-IP
			// resolver has already reduced it to the one authoritative address.
			pr.Out.Header.Del("X-Forwarded-For")
			pr.SetXForwarded()
			if scheme := originalRequestScheme(pr.In); scheme != "" {
				pr.Out.Header.Set("X-Forwarded-Proto", scheme)
			}
			if site.PreserveHost {
				pr.Out.Host = pr.In.Host
			}
			for _, h := range []string{"X-Real-IP", "Forwarded"} {
				pr.Out.Header.Del(h)
			}
			pr.Out.Header.Set("X-Real-IP", ip)
		},
		Transport: lbTransport{base: base, pool: pool, preserveHost: site.PreserveHost},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if login != nil {
				login.record(r, "UNKNOWN", time.Now())
			}
			log.Error("backend error", "site", site.Name, "pool", pool.name,
				"err", err, "uri", r.URL.RequestURI(), "client", clientIP(r))
			http.Error(w, "backend unavailable", http.StatusBadGateway)
		},
		ModifyResponse: func(resp *http.Response) error {
			signalResponse(resp, time.Now())
			if login != nil {
				login.response(resp, time.Now())
			}
			resp.Header.Del("Server")
			resp.Header.Del("X-Powered-By")
			if resp.Header.Get("X-Content-Type-Options") == "" {
				resp.Header.Set("X-Content-Type-Options", "nosniff")
			}
			if record != nil && resp.Request != nil && resp.Request.URL != nil {
				contentType := resp.Request.Header.Get("Content-Type")
				record(resp.Request.Method, resp.Request.URL.Path, resp.Request.URL.RawQuery, contentType, resp.StatusCode,
					passiveFieldsFromRequest(resp.Request), buildAPIObservationMeta(resp.Request, resp.Request.URL.RawQuery, contentType))
			}
			return nil
		},
		// P0-A: reuse the 32 KiB response copy buffer instead of allocating one
		// per response. Leave FlushInterval at zero; ReverseProxy still switches
		// to immediate flushing for recognized streaming responses.
		BufferPool:    reverseProxyCopyBuffers,
		FlushInterval: 0,
		ErrorLog:      slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return strings.Trim(host, "[]")
}

// getCertificate selects a certificate for a given listener by SNI.
func (s *server) getCertificate(addr string) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		rt := s.rt.Load()
		if rt == nil {
			return nil, fmt.Errorf("runtime unavailable")
		}
		lr := rt.listeners[addr]
		if lr == nil {
			// When ownership is moving from the external TLS frontend back to
			// Go crypto/tls, the public socket can be bound just before the
			// runtime pointer swaps. Reuse the equivalent internal-listener
			// certificate table from the previous runtime for that handoff.
			lr = rt.listeners[tlsfront.InternalListenerKey(addr)]
		}
		if lr == nil {
			return nil, fmt.Errorf("no listener for %s", addr)
		}
		if site := lr.lookup(hello.ServerName); site != nil && site.cert != nil {
			return site.cert, nil
		}
		if lr.defaultCert != nil {
			return lr.defaultCert, nil
		}
		return nil, fmt.Errorf("no certificate for %q", hello.ServerName)
	}
}

// ── main ────────────────────────────────────────────────────────────────

func main() {
	if len(os.Args) > 1 && os.Args[1] == "threat-policy-preview" {
		if err := runThreatPolicyPreview(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "THREAT_PREVIEW_REFUSED:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "threat-feed" {
		if err := runThreatFeed(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "FEED_REFUSED:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "platform-readback" {
		if err := runPlatformReadback(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "PLATFORM_READBACK_REFUSED:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "platform-content" {
		if err := runPlatformContent(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "PLATFORM_CONTENT_REFUSED:", err)
			os.Exit(1)
		}
		return
	}
	var (
		packageCapability         = flag.Bool("package-lifecycle-capability", false, "read-only managed package compatibility capability")
		packageRuleDependencies   = flag.String("verify-package-rule-dependencies-dir", "", "read-only captured rule dependency closure; no activation")
		packageReviewCheck        = flag.String("verify-package-review-journal-dir", "", "read-only policy journal compatibility; no activation")
		packageHAPeerCheck        = flag.String("verify-package-ha-peer-dir", "", "read-only HA peer transaction compatibility; no activation")
		packageHAAuditCheck       = flag.String("verify-package-ha-audit-dirs", "", "read-only captured HA and Audit linkage; no activation")
		packageLocalIdentityCheck = flag.String("verify-package-local-identity-dir", "", "read-only stable local account compatibility; no activation")
		packageEvidenceLinksCheck = flag.String("verify-package-evidence-links-dir", "", "read-only captured preservation receipt and audit compatibility; no activation")
		packageHistoryCheck       = flag.String("verify-package-history-dir", "", "read-only committed history compatibility; no activation")
		packageIncidentCheck      = flag.String("verify-package-incident-dir", "", "read-only committed incident compatibility; no activation")
		packageGovernanceCheck    = flag.String("verify-package-governance-dir", "", "read-only committed retention/preservation compatibility; no activation")
		packageAPIStateCheck      = flag.String("verify-package-api-state-dir", "", "read-only API state format compatibility; no activation")
		packageAPILocalCheck      = flag.String("verify-package-api-local-actors-dir", "", "read-only API local actor compatibility; no activation")
		packageOutboxCheck        = flag.String("verify-package-outbox", "", "read-only committed outbox compatibility; no activation")
		ruleVersionCheck          = flag.String("verify-rule-version-config", "", "read-only managed rule compatibility; no activation")
		socWorkflowCheck          = flag.String("verify-soc-workflow-dir", "", "read-only SOC journal verification; no activation")
		metadataRetentionCheck    = flag.String("plan-metadata-retention-dir", "", "read-only active metadata TTL admission; no activation")
		retentionRehearsalCheck   = flag.String("plan-evidence-retention-dir", "", "read-only isolated evidence retention rehearsal plan; no activation")
		deliveryEvidenceCheck     = flag.String("verify-delivery-evidence-dir", "", "read-only incident and delivery evidence admission; replay prohibited")
		evidenceCheck             = flag.String("verify-evidence-dir", "", "read-only offline evidence image admission; no service activation")
		haClaimActiveCmd          = flag.String("ha-claim-active", "", "failover tool: claim the active HA role for the node whose config path is given; prints the new epoch and exits")
		configPath                = flag.String("config", "config.json", "path to JSON config (created with defaults if missing)")
		adminAddr                 = flag.String("admin", envOr("WAF_ADMIN_ADDR", "127.0.0.1:9090"), "admin console listen address, e.g. 127.0.0.1:9090, 0.0.0.0:9090, or a mgmt IP")
		adminCert                 = flag.String("admin-cert", os.Getenv("WAF_ADMIN_TLS_CERT"), "TLS cert for the admin console (recommended when binding off-loopback)")
		adminKey                  = flag.String("admin-key", os.Getenv("WAF_ADMIN_TLS_KEY"), "TLS key for the admin console")
		adminToken                = flag.String("admin-token", os.Getenv("WAF_ADMIN_TOKEN"), "bearer token for the admin API (random if empty)")
		haPeerToken               = flag.String("ha-peer-token", os.Getenv("WAF_HA_PEER_TOKEN"), "dedicated bearer token accepted only by the HA replication endpoint")
		browseRoot                = flag.String("tls-browse-root", "/etc", "directory the console's cert/key file browser is allowed to list (read-only)")
	)
	flag.Parse()
	if *haClaimActiveCmd != "" {
		// Run by the failover tool on the node taking over; never contacts the peer.
		if flag.NFlag() != 1 || flag.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "HA_CLAIM_REFUSED: use alone")
			os.Exit(2)
		}
		epoch, err := haClaimActive(*haClaimActiveCmd)
		if err != nil {
			fmt.Fprintln(os.Stderr, "HA_CLAIM_REFUSED:", err)
			os.Exit(1)
		}
		fmt.Printf("HA_ACTIVE_CLAIMED epoch=%d\n", epoch)
		return
	}
	packageRequested := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "package-lifecycle-capability" || f.Name == "verify-package-outbox" || f.Name == "verify-package-api-state-dir" || f.Name == "verify-package-api-local-actors-dir" || f.Name == "verify-package-review-journal-dir" || f.Name == "verify-package-local-identity-dir" || f.Name == "verify-package-governance-dir" || f.Name == "verify-package-history-dir" || f.Name == "verify-package-evidence-links-dir" || f.Name == "verify-package-incident-dir" || f.Name == "verify-package-ha-peer-dir" || f.Name == "verify-package-ha-audit-dirs" || f.Name == "verify-package-rule-dependencies-dir" {
			packageRequested = true
		}
	})
	if packageRequested {
		if flag.NFlag() != 1 || flag.NArg() != 0 || (!*packageCapability && *packageOutboxCheck == "" && *packageAPIStateCheck == "" && *packageAPILocalCheck == "" && *packageReviewCheck == "" && *packageLocalIdentityCheck == "" && *packageGovernanceCheck == "" && *packageHistoryCheck == "" && *packageEvidenceLinksCheck == "" && *packageIncidentCheck == "" && *packageHAPeerCheck == "" && *packageHAAuditCheck == "" && *packageRuleDependencies == "") {
			fmt.Fprintln(os.Stderr, "PACKAGE_COMPATIBILITY_REFUSED")
			os.Exit(1)
		}
		if *packageCapability {
			fmt.Println("PACKAGE_LIFECYCLE_V1_NO_ACTIVATION")
			return
		}
		if *packageRuleDependencies != "" {
			var lifecycle, pinnedTLS bool
			if verifyPackageRuleDependencies(*packageRuleDependencies, &lifecycle, &pinnedTLS) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_RULE_DEPENDENCIES_REFUSED")
				os.Exit(1)
			}
			if pinnedTLS {
				fmt.Println("PACKAGE_RULE_DEPENDENCIES_CORE_A_TLS_V1_VERIFIED_NO_ACTIVATION")
			} else if lifecycle {
				fmt.Println("PACKAGE_RULE_DEPENDENCIES_CORE_A_STATE_V1_VERIFIED_NO_ACTIVATION")
			} else {
				fmt.Println("PACKAGE_RULE_DEPENDENCIES_VERIFIED_NO_ACTIVATION")
			}
			return
		}
		if *packageHAAuditCheck != "" {
			if verifyPackageHAAuditDirs(*packageHAAuditCheck) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_HA_AUDIT_LINKS_REFUSED")
				os.Exit(1)
			}
			fmt.Println("PACKAGE_HA_AUDIT_LINKS_V1_VERIFIED_NO_ACTIVATION")
			return
		}
		if *packageHAPeerCheck != "" {
			if verifyPackageHAPeerDir(*packageHAPeerCheck) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_HA_PEER_REFUSED")
				os.Exit(1)
			}
			fmt.Println("PACKAGE_HA_PEER_V1_VERIFIED_NO_ACTIVATION")
			return
		}
		if *packageEvidenceLinksCheck != "" {
			if verifyPackageEvidenceLinks(*packageEvidenceLinksCheck) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_EVIDENCE_LINKS_REFUSED")
				os.Exit(1)
			}
			fmt.Println("PACKAGE_EVIDENCE_LINKS_V1_VERIFIED_NO_ACTIVATION")
			return
		}
		if *packageHistoryCheck != "" {
			if verifyPackageHistoryDir(*packageHistoryCheck) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_HISTORY_REFUSED")
				os.Exit(1)
			}
			fmt.Println("PACKAGE_HISTORY_V1_VERIFIED_NO_ACTIVATION")
			return
		}
		if *packageIncidentCheck != "" {
			if verifyPackageIncidentDir(*packageIncidentCheck) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_INCIDENT_REFUSED")
				os.Exit(1)
			}
			fmt.Println("PACKAGE_INCIDENT_V1_VERIFIED_NO_ACTIVATION")
			return
		}
		if *packageGovernanceCheck != "" {
			if verifyPackageGovernanceDir(*packageGovernanceCheck) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_GOVERNANCE_REFUSED")
				os.Exit(1)
			}
			fmt.Println("PACKAGE_GOVERNANCE_V1_VERIFIED_NO_ACTIVATION")
			return
		}
		if *packageLocalIdentityCheck != "" {
			if verifyPackageLocalIdentityDir(*packageLocalIdentityCheck) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_LOCAL_IDENTITY_REFUSED")
				os.Exit(1)
			}
			fmt.Println("PACKAGE_LOCAL_IDENTITY_V1_VERIFIED_NO_ACTIVATION")
			return
		}
		if *packageReviewCheck != "" {
			if verifyPackageReviewJournalDir(*packageReviewCheck) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_REVIEW_JOURNAL_REFUSED")
				os.Exit(1)
			}
			fmt.Println("PACKAGE_REVIEW_JOURNAL_VERIFIED_NO_ACTIVATION")
			return
		}
		if *packageAPILocalCheck != "" {
			if verifyPackageAPIStateDir(*packageAPILocalCheck) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_API_LOCAL_ACTORS_REFUSED")
				os.Exit(1)
			}
			fmt.Println("PACKAGE_API_LOCAL_ACTORS_V1_VERIFIED_NO_ACTIVATION")
			return
		}
		if *packageAPIStateCheck != "" {
			if verifyPackageAPIStateDir(*packageAPIStateCheck) != nil {
				fmt.Fprintln(os.Stderr, "PACKAGE_API_STATE_REFUSED")
				os.Exit(1)
			}
			fmt.Println("PACKAGE_API_STATE_VERIFIED_NO_ACTIVATION")
			return
		}
		if verifyPackageOutbox(*packageOutboxCheck) != nil {
			fmt.Fprintln(os.Stderr, "PACKAGE_COMPATIBILITY_REFUSED")
			os.Exit(1)
		}
		fmt.Println("PACKAGE_OUTBOX_VERIFIED_NO_ACTIVATION")
		return
	}
	if *ruleVersionCheck != "" {
		if flag.NFlag() != 1 || flag.NArg() != 0 || verifyRuleVersionConfig(*ruleVersionCheck) != nil {
			fmt.Fprintln(os.Stderr, "RULE_VERSION_CONFIG_REFUSED")
			os.Exit(1)
		}
		fmt.Println("RULE_VERSION_CONFIG_VERIFIED_NO_ACTIVATION")
		return
	}
	// An explicit empty capability request must never fall through to startup.
	emptyRuleCheck := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "verify-rule-version-config" {
			emptyRuleCheck = true
		}
	})
	if emptyRuleCheck {
		fmt.Fprintln(os.Stderr, "RULE_VERSION_CONFIG_REFUSED")
		os.Exit(1)
	}
	evidenceRequested := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "verify-soc-workflow-dir" || f.Name == "verify-evidence-dir" || f.Name == "verify-delivery-evidence-dir" || f.Name == "plan-evidence-retention-dir" || f.Name == "plan-metadata-retention-dir" {
			evidenceRequested = true
		}
	})
	if evidenceRequested {
		if (*socWorkflowCheck == "" && *evidenceCheck == "" && *deliveryEvidenceCheck == "" && *retentionRehearsalCheck == "" && *metadataRetentionCheck == "") || flag.NArg() != 0 || flag.NFlag() != 1 {
			fmt.Fprintln(os.Stderr, "EVIDENCE_ADMISSION_REFUSED")
			os.Exit(1)
		}
		if *socWorkflowCheck != "" {
			if verifySOCWorkflowImage(*socWorkflowCheck) != nil {
				fmt.Fprintln(os.Stderr, "SOC_JOURNAL_REFUSED")
				os.Exit(1)
			}
			fmt.Println("SOC_JOURNAL_VERIFIED_NO_ACTIVATION")
			return
		}
		if *retentionRehearsalCheck != "" || *metadataRetentionCheck != "" {
			var p retentionRehearsalPlan
			var e error
			if *metadataRetentionCheck != "" {
				p, e = planMetadataRetention(*metadataRetentionCheck)
			} else {
				p, e = planEvidenceRetention(*retentionRehearsalCheck)
			}
			if e != nil {
				fmt.Fprintln(os.Stderr, "EVIDENCE_RETENTION_REFUSED")
				os.Exit(1)
			}
			if json.NewEncoder(os.Stdout).Encode(p) != nil {
				os.Exit(1)
			}
			return
		}
		root := *evidenceCheck
		if *deliveryEvidenceCheck != "" {
			root = *deliveryEvidenceCheck
		}
		v, e := verifyEvidenceProfile(root, *deliveryEvidenceCheck != "")
		if e != nil {
			fmt.Fprintln(os.Stderr, "EVIDENCE_ADMISSION_REFUSED")
			os.Exit(1)
		}
		if json.NewEncoder(os.Stdout).Encode(v) != nil {
			os.Exit(1)
		}
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)

	outboxPath, err := guardedRuntimeOutboxPath(*configPath, os.Getenv("WAF_NOTIFICATION_OUTBOX_DIR"))
	if err != nil {
		log.Error("invalid notification state path or restored evidence activation HOLD; runtime not started")
		os.Exit(1)
	}

	if err := verifyAPIStateDir(filepath.Dir(*configPath), true); err != nil {
		log.Error("persisted API state compatibility HOLD; runtime not started", "err", err)
		os.Exit(1)
	}
	cfg, err := loadConfig(*configPath)
	if errors.Is(err, os.ErrNotExist) {
		cfg = defaultConfig()
		if err := saveConfig(*configPath, cfg); err != nil {
			log.Error("could not write default config", "err", err)
			os.Exit(1)
		}
		log.Info("wrote default config", "path", *configPath)
	} else if err != nil {
		log.Error("could not load config", "path", *configPath, "err", err)
		os.Exit(1)
	}
	if cfg.HA.Enabled && cfg.HA.SyncConfig && strings.TrimSpace(*haPeerToken) == "" {
		log.Error("HA config sync requires a stable dedicated replication token", "hint", "set WAF_HA_PEER_TOKEN or -ha-peer-token")
		os.Exit(1)
	}
	tlsTicketSecret, err := loadTLSSessionTicketSecret()
	if err != nil {
		log.Error("invalid TLS session-ticket secret configuration", "err", err)
		os.Exit(1)
	}
	tlsTickets, err := newTLSSessionTicketManager(tlsTicketSecret, defaultTLSSessionTicketRotation, defaultTLSSessionTicketRetained)
	if err != nil {
		log.Error("invalid TLS session-ticket secret", "err", err)
		os.Exit(1)
	}
	// On an HA pair with a pinned peer lane and no shared secret, the active
	// node generates ticket keys and the standby copies them (ha_ticket_sync.go).
	useTicketRing := cfg.HA.Enabled && haPeerLaneConfig(cfg.HA) && !tlsTickets.enabled()
	if cfg.HA.Enabled && !tlsTickets.enabled() && !useTicketRing {
		log.Warn("HA TLS session resumption is process-local; configure the same purpose-separated WAF_TLS_SESSION_TICKET_SECRET on both nodes, or typed peer transactions with a pinned peer certificate for shared ticket keys")
	}

	root, err := filepath.Abs(*browseRoot)
	if err != nil {
		root = "/etc"
	}
	notifier := newPersistentNotifier(log, outboxPath)
	aiEng := newAIEngine(log)
	aiEng.notify = notifier
	s := &server{
		matches:             newMatchRing(250),
		access:              newAccessRing(1000),
		maps:                newSiteMaps(5000),
		signals:             newSignalStore(),
		ai:                  aiEng,
		learn:               newLearnStore(),
		notify:              notifier,
		ha:                  newHAEngine(log, notifier),
		syslog:              newSyslogEngine(log),
		hosts:               newHostObserver(log),
		metrics:             newMetrics(),
		apiOps:              newAPIOperationStore(),
		schema:              newSchemaStore(),
		contracts:           newContractStore(),
		positiveSchema:      newPositiveSchemaStore(),
		identity:            newAPIIdentityStore(),
		sequence:            newSequenceStore(),
		objectLocators:      newObjectLocatorStore(),
		objectRelationships: newObjectRelationshipStore(),
		bolaCandidates:      newBOLADetectionStore(),
		bolaPolicy:          newBOLAPolicyStore(),
		graphql:             newGraphQLStore(),
		debug:               NewDebugEvidenceStore(debugEvidenceMaxFromEnv(), debugEvidenceTTLFromEnv()),
		hsmAudit:            hsm.NewAuditRing(500),
		ipmgr:               newIPManager(log, *adminAddr, os.Getenv("WAF_DATA_INTERFACE")),
		log:                 log,
		configPath:          *configPath,
		adminListen:         *adminAddr,
		adminTLS:            *adminCert != "" && *adminKey != "",
		tlsBrowseRoot:       filepath.Clean(root),
		tlsFrontend:         newTLSFrontendPublisher(log),
		tlsTickets:          tlsTickets,
		bootCfg:             cfg,
	}
	if useTicketRing {
		if err := tlsTickets.enableTicketRing(tlsTicketRingPath(*configPath), func() bool {
			rt := s.rt.Load()
			return rt != nil && rt.cfg.HA.Role == "primary"
		}); err != nil {
			log.Error("HA TLS ticket ring unavailable", "err", err)
			os.Exit(1)
		}
	}
	s.scanner, s.uploadGate, err = configuredUploadScanning(cfg)
	if err != nil {
		log.Error("invalid local upload scanning startup contract", "err", err)
		os.Exit(1)
	}
	history, historyErr := openSecurityHistory(filepath.Join(filepath.Dir(outboxPath), "security-event-history"))
	if historyErr != nil {
		log.Error("persistent security event history unavailable")
	}
	s.securityHistory = history
	notifier.securityHistory = history
	notifier.node = s.nodeLabel // before any background notifier work starts
	s.syslog.node = s.nodeLabel
	notifier.startIncidentRecovery(filepath.Join(filepath.Dir(outboxPath), "active-incidents"))
	notifier.sink = s.syslog.forwardNotify // fan notifications out to syslog
	s.objectRelationships.locators = s.objectLocators
	s.objectRelationships.detector = s.bolaCandidates
	s.graphql.objectLocators = s.objectLocators
	s.graphql.objectRelationships = s.objectRelationships
	SetDebugEvidenceStore(s.debug)
	// ── persisted discovery/API intelligence: restore before traffic mutates it ──
	if err := s.maps.load(*configPath); err != nil {
		log.Error("could not load saved site map")
		os.Exit(1)
	}
	if err := s.apiOps.loadHeld(*configPath); err != nil {
		log.Error("held HA operation decisions unreadable", "err", err)
		os.Exit(1)
	}
	if err := s.apiOps.load(*configPath); err != nil {
		log.Error("could not load saved API operations")
		os.Exit(1)
	}
	if err := s.schema.load(*configPath); err != nil {
		log.Error("could not load saved API schema learning state")
		os.Exit(1)
	}
	if err := s.contracts.load(*configPath); err != nil {
		log.Error("could not load saved API contracts")
		os.Exit(1)
	}
	if err := s.positiveSchema.load(*configPath); err != nil {
		log.Error("could not load saved positive schema enforcement state")
		os.Exit(1)
	}
	if err := s.identity.load(*configPath); err != nil {
		log.Error("could not load saved API identity state")
		os.Exit(1)
	}
	if err := s.sequence.load(*configPath); err != nil {
		log.Error("could not load saved API sequence state")
		os.Exit(1)
	}
	if err := s.objectLocators.load(*configPath); err != nil {
		log.Error("could not load saved API object locator state")
		os.Exit(1)
	}
	s.objectLocators.refreshContractSources(s.contracts)
	if err := s.objectRelationships.load(*configPath); err != nil {
		log.Error("could not load saved API object relationship state")
		os.Exit(1)
	}
	if err := s.bolaCandidates.load(*configPath); err != nil {
		log.Error("could not load saved API BOLA candidate state")
		os.Exit(1)
	}
	if err := s.bolaPolicy.load(*configPath); err != nil {
		log.Error("could not load saved API BOLA policy/evidence state")
		os.Exit(1)
	}
	if err := s.graphql.load(*configPath); err != nil {
		log.Error("could not load saved GraphQL security state")
		os.Exit(1)
	}
	apiStart := checkAPIStateAtStartup(*configPath, time.Now())
	s.apiStateStartup = &apiStart
	if apiStart.Error != "" {
		log.Warn("could not verify API state manifest", "err", apiStart.Error)
	} else if apiStart.MixedSet {
		log.Warn("API state files are from different saves (crash during a save); they loaded and the next periodic save settles them", "missing", apiStart.Report.Missing, "mismatched", apiStart.Report.Mismatched, "added", apiStart.Report.Added)
	}
	if err := s.apply(cfg); err != nil {
		log.Error("initial build failed", "err", err)
		os.Exit(1)
	}

	s.sequence.start()
	s.objectRelationships.start()
	s.graphql.start()

	// ── bounded observation plane ──
	// Visibility/learning telemetry is fail-open: queue saturation drops and
	// counts observations rather than blocking the WAF data plane.
	s.observations = newObservationPlane(s.hosts, s.maps, s.learn, s.signals, log, observationQueueCapacity)
	s.observations.apiOps = s.apiOps
	s.observations.schema = s.schema
	s.observations.objectLocators = s.objectLocators
	s.observations.start()

	// ── bounded asynchronous match-log aggregation ──
	// Structured console logging is visibility-only. Attack floods enqueue a
	// compact match record without waiting for JSON encoding/stdout I/O.
	s.matchLogs = newMatchLogPlane(log, matchLogQueueCapacity, matchLogMaxGroups, matchLogFlushInterval)
	s.matchLogs.start()

	// ── Operator Workspace / Dashboard machine-reader connector ──
	// This is a separate read-only management plane. It never accepts the
	// browser/admin bearer and never shares request-path enforcement authority.
	dashboardCfg, err := loadOWIConnectorConfig(*configPath)
	if err != nil {
		log.Error("invalid Dashboard reader configuration", "err", err)
		os.Exit(1)
	}
	var dashboardSrv *http.Server
	if dashboardCfg.Enabled {
		if err := owiPlaneCheck(dashboardCfg.Addr, *adminAddr, cfg.Sites); err != nil {
			log.Error("refusing to start Dashboard reader: management/data-plane separation violated", "err", err)
			os.Exit(1)
		}
		connector, err := newOWIConnector(s, dashboardCfg, log)
		if err != nil {
			log.Error("Dashboard reader initialization failed", "err", err)
			os.Exit(1)
		}
		s.dashboard = connector
		dashboardSrv = &http.Server{Addr: dashboardCfg.Addr, Handler: connector.handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		go func() {
			scheme := "https"
			var serveErr error
			if dashboardCfg.AllowInsecureTest && dashboardCfg.TLSCert == "" {
				scheme = "http"
				serveErr = dashboardSrv.ListenAndServe()
			} else {
				serveErr = dashboardSrv.ListenAndServeTLS(dashboardCfg.TLSCert, dashboardCfg.TLSKey)
			}
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				log.Error("Dashboard reader server error", "err", serveErr)
			}
			log.Info("Dashboard reader stopped", "addr", scheme+"://"+dashboardCfg.Addr)
		}()
		log.Info("Dashboard reader", "addr", dashboardCfg.Addr, "base_path", owiBasePath, "auth", "opaque_bearer", "source_instance", dashboardCfg.SourceInstanceID)
	}

	// ── data-plane listeners (dynamic: opened/closed on config apply) ──
	tlsTicketStop := make(chan struct{})
	s.tlsTickets.start(tlsTicketStop)
	s.listenMgr = newListenerManager(s, log)
	s.listenMgr.startAll(cfg)

	// ── discovery/API intelligence autosave ──
	sitemapStop := make(chan struct{})
	var sitemapWG sync.WaitGroup
	sitemapFinal := s.maps.startAutosave(*configPath, 60*time.Second, sitemapStop, &sitemapWG)
	apiStateStop := make(chan struct{})
	var apiStateWG sync.WaitGroup
	apiStateFinal := startAPISecurityAutosave(*configPath, 60*time.Second, apiStateStop, &apiStateWG, s.apiOps, s.schema, s.contracts, s.positiveSchema, s.identity, s.sequence, s.objectLocators, s.objectRelationships, s.bolaCandidates, s.bolaPolicy, s.graphql)

	// ── metrics sampler (CPU/mem/throughput/rates for the dashboard) ──
	metricsStop := make(chan struct{})
	s.metrics.startSampler(3*time.Second, metricsStop)

	// ── bounded debug-evidence retention ──
	debugStop := make(chan struct{})
	go s.debug.RunCleanup(debugStop, time.Minute)

	// ── admin listener ──
	admin := newAdminServer(s, *adminToken, *haPeerToken, log)
	if apiStart.MixedSet {
		admin.audit.add("system:startup", "api_state.mixed_set_detected", apiStart.detail())
	}
	admin.socDir = filepath.Join(filepath.Dir(outboxPath), "soc-workflow")
	admin.socOutbox = outboxPath
	adminSrv := &http.Server{
		Addr:              *adminAddr,
		Handler:           admin.handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	adminTLS := *adminCert != "" && *adminKey != ""
	admin.configureOIDC(strings.TrimSpace(*adminToken) != "", adminTLS)
	admin.configureScope(strings.TrimSpace(*adminToken) != "", adminTLS)
	admin.configureBreakGlass(strings.TrimSpace(*adminToken) != "", adminTLS, *adminAddr)
	if err := adminPlaneCheck(*adminAddr, adminTLS, cfg.Sites); err != nil {
		log.Error("refusing to start: management/data-plane separation violated", "err", err)
		os.Exit(1)
	}
	if adminExposed(*adminAddr) {
		if adminTLS {
			log.Warn("admin console is bound OFF-LOOPBACK — reachable from the network",
				"addr", *adminAddr, "tls", true,
				"reminder", "restrict with a firewall/mgmt-VLAN; signed-update endpoints remain localhost-only")
		} else {
			log.Warn("admin console is bound OFF-LOOPBACK WITHOUT TLS — session tokens and the LLM key would traverse the network in cleartext",
				"addr", *adminAddr,
				"fix", "set -admin-cert/-admin-key (or WAF_ADMIN_TLS_CERT/KEY), and firewall this port")
		}
	}
	go func() {
		scheme := "http"
		if adminTLS {
			scheme = "https"
		}
		log.Info("admin console", "addr", scheme+"://"+*adminAddr)
		var err error
		if adminTLS {
			err = adminSrv.ListenAndServeTLS(*adminCert, *adminKey)
		} else {
			err = adminSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("admin server error", "err", err)
		}
	}()

	log.Info("waf-proxy starting",
		"version", buildVersion, "commit", buildCommit,
		"listeners", s.listenMgr.count(), "sites", len(cfg.Sites),
		"pools", len(cfg.Pools), "nodes", len(cfg.Nodes), "engine", cfg.EngineMode)

	// ── graceful shutdown ──
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Epoch-fenced active role (failover tool claims; heartbeat exchanges epochs).
	s.ha.epochOut = s.haLocalEpoch
	s.ha.epochIn = func(e uint64) {
		if _, err := s.haReconcileRole(e); err != nil {
			s.log.Error("HA epoch reconcile failed", "err", err)
		}
	}
	// Standby pulls the active node's API authoring settings (step 2).
	s.ha.storeSync = func(ctx context.Context) {
		if changed, err := admin.haSyncStores(ctx); err != nil {
			s.log.Warn("HA store sync incomplete", "err", err)
		} else if len(changed) != 0 {
			s.log.Info("HA store settings synced from active node", "stores", changed)
		}
	}
	go s.ha.run(ctx)       // peer health polling + role computation
	go s.learnScanner(ctx) // periodic learner → notification (never auto-applies)
	wdStop := make(chan struct{})
	go s.runWatchdog(wdStop) // opt-in hardware watchdog feeder (no-op unless configured)
	<-ctx.Done()
	log.Info("shutting down")
	// One deadline for the whole stop, inside systemd's TimeoutStopSec.
	drain, shutDeadline, drainCapped := shutdownPlan(time.Now(), drainDelay())
	disarmWatchdog := armShutdownWatchdog(shutDeadline, os.Exit, func() {
		log.Error("shutdown overran its deadline; exiting with retained state requiring review")
	})
	defer disarmWatchdog()
	close(metricsStop)
	close(debugStop)
	// Managed service IPs intentionally survive a routine stop/restart. They are
	// removed when manage_ip is disabled or the site is deleted, not merely
	// because the process is being upgraded.
	// Mark unhealthy first and pause so keepalived/VRRP / a bypass NIC poller
	// sees /healthz go 503 and fails over BEFORE we stop accepting connections.
	s.draining.Store(true)
	if rt := s.rt.Load(); rt != nil {
		rt.wsLifecycle.drain(wsEndShutdown)
	}
	close(wdStop) // stop feeding the hardware watchdog on clean shutdown
	if drainCapped {
		log.Warn("WAF_DRAIN_SECONDS shortened so shutdown finishes inside the service stop timeout", "seconds", int(drain.Seconds()))
	}
	if drain > 0 {
		log.Info("draining", "seconds", int(drain.Seconds()))
		time.Sleep(drain)
	}
	shutCtx, cancel := context.WithDeadline(context.Background(), shutDeadline)
	defer cancel()
	// Preserve the existing cleanup sequence even when an individual component
	// cannot confirm shutdown. A completed wait is not a persistence receipt.
	shutdownIncomplete := false
	recordShutdownResult := func(component string, err error) {
		if err != nil {
			shutdownIncomplete = true
			log.Error("shutdown component incomplete", "component", component, "err", err)
		}
	}
	recordShutdownResult("admin listener", adminSrv.Shutdown(shutCtx))
	if dashboardSrv != nil {
		recordShutdownResult("dashboard listener", dashboardSrv.Shutdown(shutCtx))
	}
	recordShutdownResult("data-plane listeners", s.listenMgr.shutdown(shutCtx))
	if s.dashboard != nil {
		recordShutdownResult("dashboard final persistence", runBounded(shutCtx, s.dashboard.close))
	}
	close(tlsTicketStop)
	if rt := s.rt.Load(); rt != nil {
		recordShutdownResult("runtime close", runBounded(shutCtx, func() error { rt.close(); return nil }))
	}
	// Drain existing observation queues before the final persistence snapshots.
	// If listener shutdown timed out, active producers may still exist; the
	// incomplete outcome above must not be represented as a complete drain.
	// Each drain is bounded: a worker stuck on disk is recorded, not waited on.
	for _, d := range []struct {
		name string
		on   bool
		fn   func()
	}{
		{"observation drain", s.observations != nil, func() { s.observations.stopAndDrain() }},
		{"sequence drain", s.sequence != nil, func() { s.sequence.stopAndDrain() }},
		{"GraphQL drain", s.graphql != nil, func() { s.graphql.stopAndDrain() }},
		{"object relationship drain", s.objectRelationships != nil, func() { s.objectRelationships.stopAndDrain() }},
		{"match log drain", s.matchLogs != nil, func() { s.matchLogs.stopAndDrain() }},
	} {
		if d.on {
			fn := d.fn
			recordShutdownResult(d.name, runBounded(shutCtx, func() error { fn(); return nil }))
		}
	}
	close(sitemapStop)  // final site-map flush includes drained observations
	close(apiStateStop) // final API intelligence flush includes drained observations
	// Bound final snapshot waits with shutCtx so a stalled filesystem cannot
	// block shutdown indefinitely; a timeout leaves shutdownIncomplete=true.
	recordShutdownResult("site map final snapshot", awaitFinalSnapshot(shutCtx, sitemapFinal))
	recordShutdownResult("API state final snapshots", awaitFinalSnapshot(shutCtx, apiStateFinal))
	// Persist accepted ingress without making additional delivery attempts on shutdown.
	recordShutdownResult("active incident final custody", notifier.finishIncidentRecovery(shutCtx))
	drained := true
	if err := notifier.stopOutbox(shutCtx); err != nil {
		drained = false
		log.Error("notification ingress drain or accepted queue durability incomplete; uncommitted events may be lost", "reason", err.Error())
	}
	if err := s.securityHistory.stop(shutCtx); err != nil {
		drained = false
		log.Error("security history drain or accepted queue durability incomplete; queued events may be lost", "reason", err.Error())
	}
	if !drained {
		shutdownIncomplete = true
	}
	// Standard Syslog has only a volatile queue; do not silently describe
	// pending lines as sent or durable, and do not retry them on shutdown.
	if discarded, err := s.syslog.stop(shutCtx); err != nil {
		recordShutdownResult("syslog worker stop", err)
		log.Warn("syslog shutdown observation incomplete; volatile lines may be lost", "discarded_observed", discarded)
	} else if discarded != 0 {
		log.Warn("syslog volatile lines discarded on shutdown; receiver delivery unconfirmed", "discarded", discarded)
	}
	if shutdownIncomplete {
		log.Error("stopped with incomplete tracked shutdown or persistence; retained state requires review")
		// main has finished its existing cleanup path. Report an unsuccessful
		// tracked shutdown to the caller/supervisor, not a clean process exit.
		cancel()
		stop()
		os.Exit(1)
	}
	log.Info("stopped; tracked shutdown operations confirmed; pre-enqueue refusals, synchronous admissions and external delivery remain separate")
}

// learnScanner periodically checks each site for actionable policy-fit
// suggestions and raises a notification (with an apply action payload) for new
// ones. It never applies anything — the operator acts from the console.
func (s *server) learnScanner(ctx context.Context) {
	t := time.NewTicker(90 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cfg := s.rt.Load().cfg
			for _, sc := range cfg.Sites {
				rec := s.learn.recommend(sc.Name)
				for _, pg := range rec.Pages {
					if len(pg.SuggestExcl) == 0 && pg.Risk != "hostile" {
						continue
					}
					key := "learn:" + sc.Name + "|" + pg.Path + "|" + fmt.Sprint(pg.SuggestExcl)
					title := "Policy suggestion: " + sc.Name
					body := pg.Path + " — " + pg.Risk + "; " + pg.SuggestNote
					var action string
					var payload map[string]any
					if len(pg.SuggestExcl) > 0 {
						action = "apply_exclusion"
						payload = map[string]any{
							"site": sc.Name, "path": pg.Path, "rule_ids": pg.SuggestExcl,
						}
					}
					s.notify.push(notifySuggestion, "info", title, body, key, action, payload)
				}
			}
		}
	}
}

// sortedListenAddrs is used by the admin API for stable display.
func sortedListenAddrs(c Config) []string {
	set := map[string]bool{}
	for _, s := range c.Sites {
		set[s.Listen] = true
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

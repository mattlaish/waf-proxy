package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"waf-proxy/internal/tlsfront"
)

// L7AbuseConfig defines bounded application-layer controls. Disabled by
// default so existing deployments keep the Slice A behavior until configured.
//
// RequestsPerWindow and WindowSeconds configure a token bucket for backward
// configuration compatibility: RequestsPerWindow is the bucket capacity and
// tokens refill continuously at RequestsPerWindow / WindowSeconds.
type L7AbuseConfig struct {
	Enabled                  bool `json:"enabled,omitempty"`
	RequestsPerWindow        int  `json:"requests_per_window,omitempty"`
	WindowSeconds            int  `json:"window_seconds,omitempty"`
	MaxConcurrentConnections int  `json:"max_concurrent_connections,omitempty"`
	TLSHandshakePerWindow    int  `json:"tls_handshake_per_window,omitempty"`
	IPv6PrefixLength         int  `json:"ipv6_prefix_length,omitempty"` // 0 = /64; /128 is an explicit per-address trade-off
}

const (
	l7AbuseShardCount         = 64
	l7AbuseMaxEntriesPerShard = 1024
	l7AbusePruneEvery         = 256
	l7AbuseMinIdleTTL         = 5 * time.Minute
	l7AbusePruneInterval      = time.Second
	l7AbuseMaxScopes          = l7AbuseMaxEntriesPerShard
)

type abuseClientKey struct {
	site     string
	identity string
}

type abuseClientState struct {
	mu         sync.Mutex
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
	active     int
}

type l7AbuseShard struct {
	mu        sync.Mutex
	clients   map[abuseClientKey]*abuseClientState // lazy; only this configured scope
	ops       uint64
	nextPrune time.Time
}

// A scope has a reserved share of the existing plane-wide entry budget.
// No request can create a scope or consume another scope's reserved slots.
// HTTP sites and public TLS listeners have separate budgets.
type l7AbuseScope struct {
	shards           [l7AbuseShardCount]l7AbuseShard
	perShard         int
	overflow         abuseClientState
	entries          atomic.Int64
	overflowAdmitted atomic.Uint64
	overflowRefused  atomic.Uint64
	lastOverflow     atomic.Int64
}

type l7AbuseController struct {
	cfg                 L7AbuseConfig
	httpScopes          map[string]*l7AbuseScope // immutable after construction
	tlsScopes           map[string]*l7AbuseScope
	unknownScopeRefused atomic.Uint64
}

func (s *l7AbuseScope) noteOverflow(allowed bool) {
	s.lastOverflow.Store(time.Now().UnixNano())
	if allowed {
		s.overflowAdmitted.Add(1)
	} else {
		s.overflowRefused.Add(1)
	}
}

type l7ScopeStats struct {
	Kind             string `json:"kind"`
	Scope            string `json:"scope"`
	Entries          int64  `json:"entries"`
	EntryCapacity    int    `json:"entry_capacity"`
	PerShardCapacity int    `json:"per_shard_capacity"`
	Active           bool   `json:"active"`
	OverflowAdmitted uint64 `json:"overflow_admitted"`
	OverflowRefused  uint64 `json:"overflow_refused"`
	LastOverflow     string `json:"last_overflow"`
}

// Only aggregate counters and configured scope names are exposed. No client
// identities. The snapshot is observational, not an atomic cross-scope view.
func (c *l7AbuseController) saturationStats() map[string]any {
	if c == nil || !c.cfg.Enabled {
		return map[string]any{"enabled": false, "active": false}
	}
	rows := make([]l7ScopeStats, 0, len(c.httpScopes)+len(c.tlsScopes))
	var admitted, refused uint64
	var last int64
	now := time.Now()
	for _, plane := range []struct {
		kind   string
		scopes map[string]*l7AbuseScope
	}{{"http", c.httpScopes}, {"tls", c.tlsScopes}} {
		names := make([]string, 0, len(plane.scopes))
		for name := range plane.scopes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			s := plane.scopes[name]
			ts := s.lastOverflow.Load()
			stamp := ""
			if ts != 0 {
				stamp = time.Unix(0, ts).UTC().Format(time.RFC3339)
			}
			a, r := s.overflowAdmitted.Load(), s.overflowRefused.Load()
			rows = append(rows, l7ScopeStats{Kind: plane.kind, Scope: name, Entries: s.entries.Load(), EntryCapacity: s.perShard * l7AbuseShardCount, PerShardCapacity: s.perShard, Active: ts != 0 && now.Sub(time.Unix(0, ts)) < 10*time.Minute, OverflowAdmitted: a, OverflowRefused: r, LastOverflow: stamp})
			admitted += a
			refused += r
			if ts > last {
				last = ts
			}
		}
	}
	stamp := ""
	if last != 0 {
		stamp = time.Unix(0, last).UTC().Format(time.RFC3339)
	}
	return map[string]any{"enabled": true, "active": last != 0 && now.Sub(time.Unix(0, last)) < 10*time.Minute, "overflow_admitted": admitted, "overflow_refused": refused, "last_overflow": stamp, "unknown_scope_refused": c.unknownScopeRefused.Load(), "scopes": rows, "plane_entry_budget": l7AbuseShardCount * l7AbuseMaxEntriesPerShard, "capacity_policy": "equal_reserved_per_shard", "state_scope": "node_local_runtime"}
}

func validateL7ScopeNames(names []string) error {
	if len(names) > l7AbuseMaxScopes {
		return fmt.Errorf("l7_abuse supports at most %d configured scopes per enabled plane", l7AbuseMaxScopes)
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if name == "" || seen[name] {
			return errors.New("l7_abuse scope names must be nonempty and unique")
		}
		seen[name] = true
	}
	return nil
}

func makeL7Scopes(names []string) map[string]*l7AbuseScope {
	scopes := make(map[string]*l7AbuseScope, len(names))
	if len(names) == 0 {
		return scopes
	}
	for _, name := range names {
		scopes[name] = &l7AbuseScope{perShard: l7AbuseMaxEntriesPerShard / len(names)}
	}
	return scopes
}

func newL7AbuseController(cfg L7AbuseConfig, sites, listeners []string) (*l7AbuseController, error) {
	c := &l7AbuseController{cfg: cfg}
	if cfg.Enabled && (cfg.RequestsPerWindow > 0 || cfg.MaxConcurrentConnections > 0) {
		if err := validateL7ScopeNames(sites); err != nil {
			return nil, err
		}
		c.httpScopes = makeL7Scopes(sites)
	}
	if cfg.Enabled && cfg.TLSHandshakePerWindow > 0 {
		if err := validateL7ScopeNames(listeners); err != nil {
			return nil, err
		}
		c.tlsScopes = makeL7Scopes(listeners)
	}
	return c, nil
}

func validateL7AbuseConfig(cfg L7AbuseConfig, accel tlsfront.AccelerationConfig) error {
	if cfg.IPv6PrefixLength != 0 && (cfg.IPv6PrefixLength < 64 || cfg.IPv6PrefixLength > 128) {
		return errors.New("l7_abuse.ipv6_prefix_length must be 0 (default /64) or 64..128")
	}
	if cfg.RequestsPerWindow < 0 || cfg.RequestsPerWindow > 10_000_000 {
		return errors.New("l7_abuse.requests_per_window must be 0..10000000")
	}
	if cfg.WindowSeconds < 0 || cfg.WindowSeconds > 86_400 {
		return errors.New("l7_abuse.window_seconds must be 0..86400")
	}
	if cfg.MaxConcurrentConnections < 0 || cfg.MaxConcurrentConnections > 1_000_000 {
		return errors.New("l7_abuse.max_concurrent_connections must be 0..1000000")
	}
	if cfg.TLSHandshakePerWindow < 0 || cfg.TLSHandshakePerWindow > 10_000_000 {
		return errors.New("l7_abuse.tls_handshake_per_window must be 0..10000000")
	}
	if cfg.Enabled && cfg.TLSHandshakePerWindow > 0 && tlsfront.FrontendEnabled(accel) {
		return errors.New("l7_abuse.tls_handshake_per_window requires tls_acceleration.mode=go; external TLS frontend handshakes are outside the Go enforcement path")
	}
	return nil
}

// allowTLSHandshakeAt enforces the configured TLS ClientHello rate before the
// expensive certificate/signature path. The identity is the direct TCP peer
// because no HTTP forwarding metadata exists before the TLS handshake. The
// scope is the public listener rather than SNI so rotating hostnames cannot
// evade the bucket.
func (c *l7AbuseController) allowTLSHandshakeAt(scope, identity string, now time.Time) (allowed bool) {
	if c == nil || !c.cfg.Enabled || c.cfg.TLSHandshakePerWindow <= 0 {
		return true
	}
	scopeState := c.tlsScopes[scope]
	if scopeState == nil {
		c.unknownScopeRefused.Add(1)
		return false
	}
	key := abuseClientKey{site: scope, identity: c.limiterIdentity(identity)}
	shard := &scopeState.shards[l7AbuseShardIndex(key)]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	st, overflow := c.clientStateLocked(scopeState, shard, key, now, c.cfg.TLSHandshakePerWindow)
	if overflow {
		defer func() { scopeState.noteOverflow(allowed) }()
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if now.After(st.lastSeen) {
		st.lastSeen = now
	}
	window := c.windowDuration()
	capacity := float64(c.cfg.TLSHandshakePerWindow)
	if st.lastRefill.IsZero() {
		st.tokens = capacity
		st.lastRefill = now
	} else if now.After(st.lastRefill) {
		st.tokens += now.Sub(st.lastRefill).Seconds() * (capacity / window.Seconds())
		if st.tokens > capacity {
			st.tokens = capacity
		}
		st.lastRefill = now
	}
	if st.tokens < 1 {
		return false
	}
	st.tokens--
	return true
}

func (c *l7AbuseController) wrap(site string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c == nil || !c.cfg.Enabled {
			next.ServeHTTP(w, r)
			return
		}
		identity := r.RemoteAddr
		if d, ok := clientIdentityFromContext(r.Context()); ok && d.ResolvedClientIP != "" {
			identity = d.ResolvedClientIP
		}
		state, allowed := c.allowAt(site, identity, time.Now())
		if !allowed {
			// API clients keep the machine-readable JSON body; browsers get the
			// visitor page explaining the limit.
			writeBlockResponse(w, r, http.StatusTooManyRequests, "l7_abuse_limit", !acceptsHTML(r))
			return
		}
		if state != nil {
			// Release must run even when a downstream handler panics. For a
			// long-lived/hijacked handler that does not return, the active slot
			// intentionally remains occupied for the lifetime of that handler.
			defer c.releaseState(state)
		}
		next.ServeHTTP(w, r)
	})
}

func (c *l7AbuseController) allowAt(site, identity string, now time.Time) (state *abuseClientState, allowed bool) {
	if c == nil || !c.cfg.Enabled || (c.cfg.RequestsPerWindow <= 0 && c.cfg.MaxConcurrentConnections <= 0) {
		return nil, true
	}
	scopeState := c.httpScopes[site]
	if scopeState == nil {
		c.unknownScopeRefused.Add(1)
		return nil, false
	}
	key := abuseClientKey{site: site, identity: c.limiterIdentity(identity)}
	shard := &scopeState.shards[l7AbuseShardIndex(key)]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	st, overflow := c.clientStateLocked(scopeState, shard, key, now, c.cfg.RequestsPerWindow)
	if overflow {
		defer func() { scopeState.noteOverflow(allowed) }()
	}

	// The shard lock pins the map entry until active has been incremented, so
	// an eviction cannot orphan a state pointer between lookup and admission.
	st.mu.Lock()
	defer st.mu.Unlock()
	if now.After(st.lastSeen) {
		st.lastSeen = now
	}

	if c.cfg.MaxConcurrentConnections > 0 && st.active >= c.cfg.MaxConcurrentConnections {
		return nil, false
	}

	if c.cfg.RequestsPerWindow > 0 {
		window := c.windowDuration()
		capacity := float64(c.cfg.RequestsPerWindow)
		if st.lastRefill.IsZero() {
			st.tokens = capacity
			st.lastRefill = now
		} else if now.After(st.lastRefill) {
			refillPerSecond := capacity / window.Seconds()
			st.tokens += now.Sub(st.lastRefill).Seconds() * refillPerSecond
			if st.tokens > capacity {
				st.tokens = capacity
			}
			st.lastRefill = now
		}
		if st.tokens < 1 {
			return nil, false
		}
		st.tokens--
	}

	st.active++
	return st, true
}

func (c *l7AbuseController) releaseState(st *abuseClientState) {
	if st == nil {
		return
	}
	st.mu.Lock()
	if st.active > 0 {
		st.active--
	}
	st.mu.Unlock()
}

// Called under the scope-shard lock. A full shard is pruned at most once per
// second, rather than scanning the entire table on every unknown request.
// Known entries are never evicted just to admit a new identity.
func (c *l7AbuseController) clientStateLocked(scope *l7AbuseScope, shard *l7AbuseShard, key abuseClientKey, now time.Time, capacity int) (*abuseClientState, bool) {
	shard.ops++
	st := shard.clients[key]
	if (shard.ops%l7AbusePruneEvery == 0 || (st == nil && len(shard.clients) >= scope.perShard)) && !now.Before(shard.nextPrune) {
		c.pruneShardLocked(scope, shard, now)
		shard.nextPrune = now.Add(l7AbusePruneInterval)
		st = shard.clients[key]
	}
	if st != nil {
		return st, false
	}
	if len(shard.clients) >= scope.perShard {
		return &scope.overflow, true
	}
	st = &abuseClientState{lastSeen: now}
	if capacity > 0 {
		st.tokens = float64(capacity)
		st.lastRefill = now
	}
	if shard.clients == nil {
		shard.clients = make(map[abuseClientKey]*abuseClientState)
	}
	shard.clients[key] = st
	scope.entries.Add(1)
	return st, false
}

func (c *l7AbuseController) pruneShardLocked(scope *l7AbuseScope, shard *l7AbuseShard, now time.Time) {
	cutoff := now.Add(-c.idleTTL())
	for key, st := range shard.clients {
		st.mu.Lock()
		idle := st.active == 0 && st.lastSeen.Before(cutoff)
		st.mu.Unlock()
		if idle {
			delete(shard.clients, key)
			scope.entries.Add(-1)
		}
	}
}

func (c *l7AbuseController) windowDuration() time.Duration {
	window := time.Duration(c.cfg.WindowSeconds) * time.Second
	if window <= 0 {
		return time.Second
	}
	return window
}

// Only limiter identity is aggregated; logs/ACLs retain the original client IP.
func (c *l7AbuseController) limiterIdentity(identity string) string {
	if host, _, err := net.SplitHostPort(identity); err == nil {
		identity = host
	}
	ip, err := netip.ParseAddr(identity)
	if err != nil {
		return identity
	}
	ip = ip.Unmap().WithZone("")
	if ip.Is4() {
		return ip.String()
	}
	bits := c.cfg.IPv6PrefixLength
	if bits == 0 {
		bits = 64
	}
	return netip.PrefixFrom(ip, bits).Masked().String()
}

func (c *l7AbuseController) idleTTL() time.Duration {
	window := c.windowDuration()
	ttl := 2 * window
	if ttl < l7AbuseMinIdleTTL {
		return l7AbuseMinIdleTTL
	}
	return ttl
}

func l7AbuseShardIndex(key abuseClientKey) uint64 {
	// Allocation-free FNV-1a over site and trusted identity. Keeping site in
	// the key spreads identities; each configured scope owns its own shards.
	const (
		offset64 = uint64(14695981039346656037)
		prime64  = uint64(1099511628211)
	)
	h := offset64
	for i := 0; i < len(key.site); i++ {
		h ^= uint64(key.site[i])
		h *= prime64
	}
	h ^= 0
	h *= prime64
	for i := 0; i < len(key.identity); i++ {
		h ^= uint64(key.identity[i])
		h *= prime64
	}
	return h % l7AbuseShardCount
}

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Deterministic valid IPv4 sources, deliberately exercise the same shard index.
func e031IDs(c *l7AbuseController, site string, target uint64, n int) []string {
	ids := make([]string, 0, n)
	for i := 0; len(ids) < n; i++ {
		id := fmt.Sprintf("198.%d.%d.%d", 18+i/65536, (i/256)%256, i%256)
		if l7AbuseShardIndex(abuseClientKey{site: site, identity: c.limiterIdentity(id)}) == target {
			ids = append(ids, id)
		}
	}
	return ids
}

func e031Allow(t *testing.T, c *l7AbuseController, site, id string, now time.Time) *abuseClientState {
	t.Helper()
	st, ok := c.allowAt(site, id, now)
	if !ok || st == nil {
		t.Fatalf("unexpected refusal site=%s", site)
	}
	return st
}

func TestE031ReservedCapacityAndKnownQuota(t *testing.T) {
	c := mustL7Controller(t, L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60}, []string{"a", "b"}, nil)
	now := time.Now()
	a, b := c.httpScopes["a"], c.httpScopes["b"]
	if a.perShard != 512 || b.perShard != 512 {
		t.Fatal("unexpected allocation")
	}
	ids := e031IDs(c, "a", 0, a.perShard+3)
	var known *abuseClientState
	for i, id := range ids[:a.perShard] {
		st := e031Allow(t, c, "a", id, now)
		if i == 0 {
			known = st
		}
		c.releaseState(st)
	}
	st := e031Allow(t, c, "a", ids[a.perShard], now)
	if st != &a.overflow {
		t.Fatal("not overflow")
	}
	c.releaseState(st)
	if _, ok := c.allowAt("a", ids[a.perShard+1], now); ok {
		t.Fatal("overflow minted a token")
	}
	if _, ok := c.allowAt("a", ids[0], now); ok {
		t.Fatal("known quota reset")
	}
	if a.shards[0].clients[abuseClientKey{"a", ids[0]}] != known {
		t.Fatal("known state evicted")
	}
	other := e031IDs(c, "b", 0, 2)
	for _, id := range other {
		st = e031Allow(t, c, "b", id, now)
		if st == &b.overflow {
			t.Fatal("cross-site saturation")
		}
		c.releaseState(st)
	}
	if a.entries.Load() != 512 || b.entries.Load() != 2 {
		t.Fatalf("entries %d %d", a.entries.Load(), b.entries.Load())
	}
	st = e031Allow(t, c, "a", ids[0], now.Add(time.Minute))
	if st != known {
		t.Fatal("refilled state changed")
	}
	c.releaseState(st)
	stats := c.saturationStats()
	rows := stats["scopes"].([]l7ScopeStats)
	if len(rows) != 2 || rows[0].Scope != "a" || rows[0].OverflowAdmitted != 1 || rows[0].OverflowRefused != 1 || !rows[0].Active || rows[1].Active || rows[1].OverflowAdmitted != 0 {
		t.Fatalf("scope stats %+v", rows)
	}
	wire, err := json.Marshal(stats)
	if err != nil || strings.Contains(string(wire), ids[0]) {
		t.Fatal("identity leaked into status")
	}
}

func TestE031ExpiryActiveAndPruneBudget(t *testing.T) {
	c := mustL7Controller(t, L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60, MaxConcurrentConnections: 1}, []string{"a", "b"}, nil)
	a := c.httpScopes["a"]
	now := time.Now()
	ids := e031IDs(c, "a", 0, a.perShard+3)
	active := e031Allow(t, c, "a", ids[0], now)
	for _, id := range ids[1:a.perShard] {
		c.releaseState(e031Allow(t, c, "a", id, now))
	}
	st := e031Allow(t, c, "a", ids[a.perShard], now)
	c.releaseState(st)
	deadline := a.shards[0].nextPrune
	for i := 0; i < 1000; i++ {
		if _, ok := c.allowAt("a", ids[a.perShard+1], now); ok {
			t.Fatal("unexpected overflow token")
		}
	}
	if !a.shards[0].nextPrune.Equal(deadline) {
		t.Fatal("repeated full scan before time budget")
	}
	later := now.Add(c.idleTTL() + time.Second)
	st = e031Allow(t, c, "a", ids[a.perShard+2], later)
	if st == &a.overflow {
		t.Fatal("expired slots not reclaimed")
	}
	c.releaseState(st)
	if a.entries.Load() != 2 {
		t.Fatalf("active entry lost or expired entries retained: %d", a.entries.Load())
	}
	if _, ok := c.allowAt("a", ids[0], later); ok {
		t.Fatal("in-flight quota bypass")
	}
	c.releaseState(active)
	st = e031Allow(t, c, "a", ids[0], later)
	if st != active {
		t.Fatal("active identity replaced")
	}
	c.releaseState(st)
}

func TestE031TLSIsolation(t *testing.T) {
	c := mustL7Controller(t, L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60, TLSHandshakePerWindow: 1}, []string{"site"}, []string{":443", ":8443"})
	now := time.Now()
	a := c.tlsScopes[":443"]
	b := c.tlsScopes[":8443"]
	ids := e031IDs(c, ":443", 0, a.perShard+2)
	for _, id := range ids[:a.perShard+1] {
		if !c.allowTLSHandshakeAt(":443", id, now) {
			t.Fatal("unexpected TLS refusal")
		}
	}
	if c.allowTLSHandshakeAt(":443", ids[a.perShard+1], now) || c.allowTLSHandshakeAt(":443", ids[0], now) {
		t.Fatal("TLS quota reset")
	}
	if !c.allowTLSHandshakeAt(":8443", e031IDs(c, ":8443", 0, 1)[0], now) || b.entries.Load() != 1 || b.overflowAdmitted.Load() != 0 {
		t.Fatal("listener capacity coupled")
	}
	c.releaseState(e031Allow(t, c, "site", ids[0], now))
	if c.httpScopes["site"].entries.Load() != 1 {
		t.Fatal("HTTP capacity coupled to TLS")
	}
}

func TestE031ScopeAdmissionAndDisabled(t *testing.T) {
	cfg := L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, TLSHandshakePerWindow: 1}
	for _, names := range [][]string{{"a", "a"}, {""}, make([]string, l7AbuseMaxScopes+1)} {
		if _, err := newL7AbuseController(cfg, names, nil); err == nil {
			t.Fatal("invalid HTTP scope set accepted")
		}
		if _, err := newL7AbuseController(cfg, nil, names); err == nil {
			t.Fatal("invalid TLS scope set accepted")
		}
	}
	c := mustL7Controller(t, cfg, []string{"a"}, []string{":443"})
	now := time.Now()
	for i := 0; i < 2000; i++ {
		name := fmt.Sprintf("unknown-%d", i)
		if _, ok := c.allowAt(name, "192.0.2.1", now); ok || c.allowTLSHandshakeAt(name, "192.0.2.1", now) {
			t.Fatal("unknown scope admitted")
		}
	}
	if len(c.httpScopes) != 1 || len(c.tlsScopes) != 1 || c.unknownScopeRefused.Load() != 4000 {
		t.Fatal("unknown scopes allocated")
	}
	off := mustL7Controller(t, L7AbuseConfig{}, nil, nil)
	if st, ok := off.allowAt("any", "any", now); !ok || st != nil || !off.allowTLSHandshakeAt("any", "any", now) {
		t.Fatal("disabled limiter changed traffic")
	}
	noLimits := mustL7Controller(t, L7AbuseConfig{Enabled: true}, nil, nil)
	if st, ok := noLimits.allowAt("any", "any", now); !ok || st != nil {
		t.Fatal("zero limits allocated state")
	}
}

func TestE031NetworkIdentityAndFairness(t *testing.T) {
	for _, tc := range []struct {
		name          string
		prefix        int
		first, second string
		shared        bool
	}{
		{"NAT and port rotation", 0, "192.0.2.1:1234", "192.0.2.1:4321", true},
		{"mapped IPv4", 0, "::ffff:192.0.2.1", "192.0.2.1", true},
		{"IPv6 default /64", 0, "2001:db8::1", "2001:db8::abcd", true},
		{"IPv6 separate /64", 0, "2001:db8::1", "2001:db8:0:1::1", false},
		{"IPv6 explicit /128", 128, "2001:db8::1", "2001:db8::2", false},
		{"IPv6 /80", 80, "2001:db8::1", "2001:db8::2", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := mustL7Controller(t, L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60, IPv6PrefixLength: tc.prefix}, []string{"a", "b"}, nil)
			now := time.Now()
			c.releaseState(e031Allow(t, c, "a", tc.first, now))
			st, ok := c.allowAt("a", tc.second, now)
			if ok == tc.shared {
				t.Fatal("unexpected identity grouping")
			}
			c.releaseState(st)
			c.releaseState(e031Allow(t, c, "b", tc.second, now))
		})
	}
}

func TestE031ConcurrentOverflowAndIndependentSite(t *testing.T) {
	c := mustL7Controller(t, L7AbuseConfig{Enabled: true, RequestsPerWindow: 10, WindowSeconds: 60, MaxConcurrentConnections: 3}, []string{"a", "b"}, nil)
	a := c.httpScopes["a"]
	now := time.Now()
	ids := e031IDs(c, "a", 0, a.perShard+64)
	for _, id := range ids[:a.perShard] {
		c.releaseState(e031Allow(t, c, "a", id, now))
	}
	var wg sync.WaitGroup
	var admitted atomic.Int64
	release := make(chan struct{})
	ready := make(chan struct{}, 64)
	for _, id := range ids[a.perShard:] {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			st, ok := c.allowAt("a", id, now)
			if ok {
				admitted.Add(1)
			}
			ready <- struct{}{}
			if ok {
				<-release
				c.releaseState(st)
			}
		}(id)
	}
	for range 64 {
		<-ready
	}
	got := admitted.Load()
	other, ok := c.allowAt("b", "192.0.2.1", now)
	close(release)
	wg.Wait()
	c.releaseState(other)
	if got != 3 || !ok || a.overflowRefused.Load() != 61 || a.overflowAdmitted.Load() != 3 || a.entries.Load() != int64(a.perShard) {
		t.Fatalf("overflow admitted=%d other=%v", got, ok)
	}
}

// Actual HTTP requests and real upstream receipts, using production limiter,
// trusted client resolver and stdlib reverse proxy. Routing is a test fixture.
func TestE031LoopbackHTTPReceipts(t *testing.T) {
	c := mustL7Controller(t, L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60}, []string{"a", "b"}, nil)
	a := c.httpScopes["a"]
	now := time.Now()
	ids := e031IDs(c, "a", 0, a.perShard+3)
	for _, id := range ids[:a.perShard] {
		c.releaseState(e031Allow(t, c, "a", id, now))
	}
	var received atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1); w.WriteHeader(204) }))
	defer backend.Close()
	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(u)
	resolver, err := newClientIPResolver([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	hA, hB := c.wrap("a", proxy), c.wrap("b", proxy)
	front := httptest.NewServer(resolver.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b" {
			hB.ServeHTTP(w, r)
		} else {
			hA.ServeHTTP(w, r)
		}
	})))
	defer front.Close()
	for _, tc := range []struct {
		path, id string
		status   int
		receipts int64
	}{
		{"/a", ids[0], 429, 0}, {"/a", ids[a.perShard], 204, 1}, {"/a", ids[a.perShard+1], 429, 1}, {"/b", e031IDs(c, "b", 0, 1)[0], 204, 2},
	} {
		req, err := http.NewRequest(http.MethodGet, front.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", tc.id)
		res, err := front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != tc.status || received.Load() != tc.receipts {
			t.Fatalf("path=%s got=%d receipts=%d", tc.path, res.StatusCode, received.Load())
		}
	}
}

func BenchmarkE031SaturatedNewIdentity(b *testing.B) {
	c := mustL7Controller(b, L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60}, []string{"a", "b"}, nil)
	scope := c.httpScopes["a"]
	now := time.Now()
	ids := e031IDs(c, "a", 0, scope.perShard+2)
	for _, id := range ids[:scope.perShard+1] {
		st, ok := c.allowAt("a", id, now)
		if !ok {
			b.Fatal("fixture")
		}
		c.releaseState(st)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := c.allowAt("a", ids[scope.perShard+1], now); ok {
			b.Fatal("quota reset")
		}
	}
}

func TestE031PlaneBudget(t *testing.T) {
	for _, n := range []int{1, 3, l7AbuseMaxScopes} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			names := make([]string, n)
			for i := range names {
				names[i] = fmt.Sprintf("scope-%d", i)
			}
			c := mustL7Controller(t, L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, TLSHandshakePerWindow: 1}, names, names)
			for _, plane := range []map[string]*l7AbuseScope{c.httpScopes, c.tlsScopes} {
				capacity := 0
				for _, scope := range plane {
					if scope.perShard <= 0 || scope.entries.Load() != 0 {
						t.Fatal("invalid reserved capacity")
					}
					capacity += scope.perShard * l7AbuseShardCount
				}
				if capacity > l7AbuseMaxEntriesPerShard*l7AbuseShardCount || capacity != n*(l7AbuseMaxEntriesPerShard/n)*l7AbuseShardCount {
					t.Fatal("plane budget exceeded")
				}
			}
		})
	}
}

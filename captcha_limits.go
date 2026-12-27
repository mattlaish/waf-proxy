package main

// Bounded CAPTCHA client accounting that cannot be turned into a lockout.
//
//   - Clients are counted by network, not by exact address: an IPv6 client is
//     its /64 (one allocation hands out 2^64 addresses), an IPv4 client is its
//     address. IPv4 /24 ranges get an additional, larger shared budget so an
//     attacker spreading over a range is capped without punishing one NAT.
//   - Full tables evict their OLDEST entries instead of refusing everyone who
//     is not already tracked. Eviction is O(1) amortized (FIFO with lazy
//     removal of stale positions) so a flood cannot buy CPU per request.

import (
	"net/netip"
	"sort"
	"time"
)

// captchaClientKey returns the identity CAPTCHA limits and pass cookies use:
// the /64 for IPv6, the address for IPv4 (IPv4-mapped IPv6 is treated as IPv4).
func captchaClientKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return addr.String()
	}
	return p.String()
}

// captchaRangeKey returns the shared IPv4 /24 budget key, or "" when the
// client has no range layer (IPv6 is already aggregated to its /64).
func captchaRangeKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return ""
	}
	p, err := addr.Prefix(24)
	if err != nil {
		return ""
	}
	return "v4net:" + p.String()
}

type captchaOrderEntry struct {
	key   string
	stamp time.Time
}

// captchaFIFO is an insertion-ordered queue of keys. Positions can go stale
// (entry removed or renewed); owners skip those when popping.
type captchaFIFO struct {
	items []captchaOrderEntry
	head  int
}

func (q *captchaFIFO) push(e captchaOrderEntry) { q.items = append(q.items, e) }
func (q *captchaFIFO) len() int                 { return len(q.items) - q.head }

func (q *captchaFIFO) pop() (captchaOrderEntry, bool) {
	if q.head >= len(q.items) {
		q.items, q.head = q.items[:0], 0
		return captchaOrderEntry{}, false
	}
	e := q.items[q.head]
	q.items[q.head] = captchaOrderEntry{}
	q.head++
	if q.head > 1024 && q.head*2 > len(q.items) {
		q.items = append(q.items[:0:0], q.items[q.head:]...)
		q.head = 0
	}
	return e, true
}

func (q *captchaFIFO) peek() (captchaOrderEntry, bool) {
	if q.head >= len(q.items) {
		return captchaOrderEntry{}, false
	}
	return q.items[q.head], true
}

// captchaWindowTable counts events per key in fixed windows and holds at most
// max keys, evicting the oldest window when a new key arrives at capacity.
type captchaWindowTable struct {
	max     int
	entries map[string]captchaClientWindow
	order   captchaFIFO // by window start == by reset (constant window length)
}

func newCaptchaWindowTable(max int) *captchaWindowTable {
	return &captchaWindowTable{max: max, entries: map[string]captchaClientWindow{}}
}

// count returns the events recorded for key in its live window.
func (t *captchaWindowTable) count(key string, now time.Time) int {
	w, ok := t.entries[key]
	if !ok || !now.Before(w.reset) {
		return 0
	}
	return w.count
}

// add records one event for key and returns the new count in its window.
func (t *captchaWindowTable) add(key string, now time.Time, win time.Duration) int {
	w, ok := t.entries[key]
	if ok && now.Before(w.reset) {
		w.count++
		t.entries[key] = w
		return w.count
	}
	if !ok {
		t.evictForInsert(now)
	}
	w = captchaClientWindow{count: 1, reset: now.Add(win)}
	t.entries[key] = w
	t.order.push(captchaOrderEntry{key: key, stamp: w.reset})
	t.compact()
	return 1
}

func (t *captchaWindowTable) live(e captchaOrderEntry) bool {
	w, ok := t.entries[e.key]
	return ok && w.reset.Equal(e.stamp)
}

func (t *captchaWindowTable) evictForInsert(now time.Time) {
	// Expired windows are at the front; drop them first, then the oldest live.
	for {
		e, ok := t.order.peek()
		if !ok {
			break
		}
		if !t.live(e) {
			t.order.pop()
			continue
		}
		if !now.Before(e.stamp) || len(t.entries) >= t.max {
			t.order.pop()
			delete(t.entries, e.key)
			continue
		}
		break
	}
}

// compact rebuilds the queue when renewals have left too many stale positions.
func (t *captchaWindowTable) compact() {
	if t.order.len() <= 4*t.max+64 {
		return
	}
	items := make([]captchaOrderEntry, 0, len(t.entries))
	for k, w := range t.entries {
		items = append(items, captchaOrderEntry{key: k, stamp: w.reset})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].stamp.Before(items[j].stamp) })
	t.order = captchaFIFO{items: items}
}

// captchaNonceCache is the self-provider replay guard with per-client and
// per-range active counts. At capacity it evicts the oldest nonce instead of
// refusing every solver. An evicted, still-unexpired nonce could be accepted
// once more; that yields only a pass cookie for the replaying client, which
// one fresh proof-of-work would buy anyway, so availability wins here.
type captchaNonceCache struct {
	max      int
	used     map[string]captchaUsedNonce
	perKey   map[string]int
	perRange map[string]int
	order    captchaFIFO // insertion order, stamp = expiry
}

type captchaUsedNonce struct {
	expiry int64
	key    string // captchaClientKey
	rng    string // captchaRangeKey
}

func newCaptchaNonceCache(max int) *captchaNonceCache {
	return &captchaNonceCache{max: max, used: map[string]captchaUsedNonce{}, perKey: map[string]int{}, perRange: map[string]int{}}
}

func (c *captchaNonceCache) remove(nonce string) {
	n, ok := c.used[nonce]
	if !ok {
		return
	}
	delete(c.used, nonce)
	if n.key != "" {
		if c.perKey[n.key] <= 1 {
			delete(c.perKey, n.key)
		} else {
			c.perKey[n.key]--
		}
	}
	if n.rng != "" {
		if c.perRange[n.rng] <= 1 {
			delete(c.perRange, n.rng)
		} else {
			c.perRange[n.rng]--
		}
	}
}

// prune drops expired nonces from the front of the queue (bounded work: each
// nonce is popped at most once). Nonces are queued roughly in expiry order.
func (c *captchaNonceCache) prune(now int64) {
	for {
		e, ok := c.order.peek()
		if !ok {
			return
		}
		n, live := c.used[e.key]
		if live && n.expiry >= now {
			return
		}
		c.order.pop()
		if live {
			c.remove(e.key)
		}
	}
}

func (c *captchaNonceCache) seen(nonce string) bool {
	_, ok := c.used[nonce]
	return ok
}

func (c *captchaNonceCache) add(nonce string, n captchaUsedNonce) {
	for len(c.used) >= c.max {
		e, ok := c.order.pop()
		if !ok {
			break
		}
		c.remove(e.key)
	}
	c.used[nonce] = n
	if n.key != "" {
		c.perKey[n.key]++
	}
	if n.rng != "" {
		c.perRange[n.rng]++
	}
	c.order.push(captchaOrderEntry{key: nonce, stamp: time.Unix(n.expiry, 0)})
}

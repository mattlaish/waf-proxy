package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"path"
	"reflect"
	"strconv"
	"strings"
	"time"
	"waf-proxy/internal/tlsfront"
)

// Native TLS only. Paths are pre-existing administrative material in the
// captured config tree; the management request never supplies a key path.
func lifecycleTLSRelative(name string) (string, bool) {
	if name == "" || path.Clean(name) != name || strings.ContainsAny(name, "\\\x00\r\n") {
		return "", false
	}
	if !strings.HasPrefix(name, "/etc/waf/") {
		return "", false
	}
	name = strings.TrimPrefix(name, "/etc/waf/")
	return name, name != "." && name != ".." && !strings.HasPrefix(name, "../")
}
func lifecycleTLSRead(root *os.Root, name string) ([]byte, error) {
	rel, ok := lifecycleTLSRelative(name)
	if !ok {
		return nil, errors.New("TLS material outside managed root")
	}
	for p := rel; p != "."; p = path.Dir(p) {
		st, e := root.Lstat(p)
		if e != nil || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 {
			return nil, errors.New("unsafe TLS material path")
		}
	}
	st, e := root.Lstat(rel)
	if e != nil || !st.Mode().IsRegular() || !deliverySingleLink(st) || st.Size() <= 0 || st.Size() > 1<<20 {
		return nil, errors.New("unsafe TLS material")
	}
	f, e := root.Open(rel)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	got, e := f.Stat()
	if e != nil || !os.SameFile(st, got) {
		return nil, errors.New("TLS material changed")
	}
	raw, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil || int64(len(raw)) != st.Size() {
		return nil, errors.New("TLS material changed")
	}
	return raw, nil
}
func lifecycleTLSLoad(root *os.Root, s SiteConfig) (tls.Certificate, error) {
	keyRel, ok := lifecycleTLSRelative(s.TLSKey)
	if !ok {
		return tls.Certificate{}, errors.New("TLS key path refused")
	}
	ks, e := root.Lstat(keyRel)
	if e != nil || ks.Mode().Perm()&0007 != 0 {
		return tls.Certificate{}, errors.New("TLS key permissions refused")
	}
	cert, e := lifecycleTLSRead(root, s.TLSCert)
	if e != nil {
		return tls.Certificate{}, e
	}
	key, e := lifecycleTLSRead(root, s.TLSKey)
	if e != nil {
		return tls.Certificate{}, e
	}
	defer clear(key)
	return tls.X509KeyPair(cert, key)
}
func lifecycleTLSLeaf(cert tls.Certificate, hosts []string, now time.Time) (string, error) {
	if len(cert.Certificate) == 0 {
		return "", errors.New("missing TLS leaf")
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		return "", e
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return "", errors.New("TLS leaf outside validity")
	}
	for _, host := range hosts {
		if leaf.VerifyHostname(host) != nil {
			return "", errors.New("TLS leaf does not cover site")
		}
	}
	return reviewHash(cert.Certificate[0]), nil
}
func verifyLifecycleTLS(root *os.Root, s SiteConfig) error {
	cert, e := lifecycleTLSLoad(root, s)
	if e != nil {
		return e
	}
	pin, e := lifecycleTLSLeaf(cert, s.Hostnames, time.Now())
	if e != nil || pin != s.TLSLeafSHA256 {
		return errors.New("TLS leaf identity refused")
	}
	return nil
}
func nativeLifecycleAllowed(c Config) bool { return !tlsfront.FrontendEnabled(c.TLSAcceleration) }
func exactLifecycleHosts(s SiteConfig) bool {
	if len(s.Hostnames) == 0 || len(s.Hostnames) > 16 {
		return false
	}
	for _, h := range s.Hostnames {
		if h != strings.ToLower(h) || !coreNodeHost(h) || !strings.Contains(h, ".") || strings.ContainsAny(h, "*:") {
			return false
		}
	}
	return true
}

// A new socket may reuse a pre-existing concrete IPv4 data-plane address;
// never widen a wildcard binding or introduce a new interface/IP. The live
// admin/reader separation check runs again before publication.
func lifecycleListenTemplate(prior, next string) bool {
	if prior == next {
		return true
	}
	a, _, e := net.SplitHostPort(prior)
	b, p, e2 := net.SplitHostPort(next)
	port, e3 := strconv.Atoi(p)
	ip := net.ParseIP(a)
	return e == nil && e2 == nil && e3 == nil && ip != nil && ip.To4() != nil && !ip.IsUnspecified() && !ip.IsLoopback() && a == b && ip.String() == a && port >= 1024 && port <= 65535 && strconv.Itoa(port) == p
}
func lifecycleTemplate(c Config, entry reviewSiteInventoryEntry) (*SiteConfig, error) {
	// On an existing socket the template must come from that socket. A new
	// socket may reuse only a known concrete address, with an unambiguous template.
	existing := false
	for _, s := range c.Sites {
		if s.Listen == entry.Listen {
			existing = true
		}
	}
	var chosen *SiteConfig
	for _, s := range c.Sites {
		if !lifecycleListenTemplate(s.Listen, entry.Listen) || existing && s.Listen != entry.Listen || !simpleLifecycleSite(c, s) || s.Pool != entry.Pool || s.Policy != entry.Policy || s.PreserveHost != entry.PreserveHost {
			continue
		}
		candidate := s
		candidate.Name = entry.Name
		candidate.Listen = entry.Listen
		candidate.Hostnames = append([]string(nil), entry.Hostnames...)
		candidate.TLSLeafSHA256 = entry.TLSLeafSHA256
		if chosen != nil && !reflect.DeepEqual(*chosen, candidate) {
			return nil, errors.New("ambiguous site template")
		}
		chosen = &candidate
	}
	if chosen == nil {
		return nil, errors.New("missing site template")
	}
	return chosen, nil
}

var (
	errTLSRotationPredecessor = errors.New("TLS rotation refused: retained predecessor pair unavailable or invalid; safe rollback not established")
	errTLSLifecycleTarget     = errors.New("TLS lifecycle refused: staged or new-site pinned pair unavailable or invalid")
)

// Read-only readiness from the actual published listener, not filesystem or
// external CA evidence. Existing submission and apply checks still validate
// the managed on-disk pairs independently.
func reviewedTLSRotationReadiness(rt *runtimeState, site SiteConfig, now time.Time) (string, time.Time) {
	if site.TLSLeafSHA256 == "" || site.ManageIP || site.TLSKeyProvider.Configured() {
		return "unsupported_site", time.Time{}
	}
	lr := rt.listeners[runtimeListenerKey(rt.cfg, site.Listen)]
	if lr == nil || !lr.tls || len(site.Hostnames) == 0 {
		return "runtime_pair_unavailable", time.Time{}
	}
	var active *siteRuntime
	for _, host := range site.Hostnames {
		entry := lr.exact[normalizeHost(host)]
		if entry == nil || entry.cfg.Name != site.Name || entry.cert == nil || (active != nil && entry != active) {
			return "runtime_pair_unavailable", time.Time{}
		}
		active = entry
	}
	if len(active.cert.Certificate) == 0 {
		return "runtime_pair_unavailable", time.Time{}
	}
	leaf, err := x509.ParseCertificate(active.cert.Certificate[0])
	if err != nil || reviewHash(active.cert.Certificate[0]) != site.TLSLeafSHA256 {
		return "runtime_pair_unavailable", time.Time{}
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return "predecessor_outside_validity", leaf.NotAfter.UTC()
	}
	for _, host := range site.Hostnames {
		if leaf.VerifyHostname(host) != nil {
			return "runtime_pair_unavailable", leaf.NotAfter.UTC()
		}
	}
	return "runtime_pair_observed", leaf.NotAfter.UTC()
}

func (s *server) reviewedListenerBoundary(before, after Config) error {
	if !siteLifecycleChanged(before, after) {
		return nil
	}
	// Reuse the existing pinned-pair validation for every newly introduced
	// pinned site and both sides of a rotation. Recheck before proposal,
	// decision and publication; an expired predecessor is not a safe rollback.
	prior := make(map[string]SiteConfig, len(before.Sites))
	for _, site := range before.Sites {
		prior[site.Name] = site
	}
	for _, next := range after.Sites {
		old, exists := prior[next.Name]
		if exists && old.TLSLeafSHA256 == next.TLSLeafSHA256 {
			continue
		}
		if !exists && next.TLSLeafSHA256 == "" {
			continue
		}
		root, err := os.OpenRoot("/etc/waf")
		if err != nil {
			return errTLSLifecycleTarget
		}
		if exists && verifyLifecycleTLS(root, old) != nil {
			root.Close()
			return errTLSRotationPredecessor
		}
		err = verifyLifecycleTLS(root, next)
		root.Close()
		if err != nil {
			return errTLSLifecycleTarget
		}
	}
	old, new := publicListenerSet(before), publicListenerSet(after)
	if reflect.DeepEqual(old, new) {
		return nil
	}
	if s.adminListen == "" {
		return errors.New("management listener identity unavailable")
	}
	if err := adminPlaneCheck(s.adminListen, s.adminTLS, after.Sites); err != nil {
		return err
	}
	if s.dashboard != nil {
		if err := owiPlaneCheck(s.dashboard.cfg.Addr, s.adminListen, after.Sites); err != nil {
			return err
		}
	}
	return nil
}

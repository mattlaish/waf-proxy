package main

// A reviewed, bounded deny-list for application-owned opaque session cookies.
// This is not a session store, an authentication result, or a backend logout.
import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

const applicationSessionRevocationLimit = 256

type applicationSessionRevocation struct {
	CookieName string `json:"cookie_name"`
	Digest     string `json:"session_sha256"`
}

type applicationSessionRevocationKey struct {
	name   string
	digest [32]byte
}

type applicationSessionRevocations map[applicationSessionRevocationKey]struct{}

// Session values are existing bounded URL-safe opaque ASCII. Domain separation
// avoids using the same digest across site/origin/cookie bindings. The operator
// must obtain digests from the trusted application, never submit raw cookies.
func applicationSessionDigest(site, origin, name, value string) [32]byte {
	return sha256.Sum256([]byte(strings.Join([]string{"WAF-APPLICATION-SESSION-REVOCATION-V1", site, origin, name, value}, "\n")))
}

func compileApplicationSessionRevocations(entries []applicationSessionRevocation, allowed map[string]bool) (applicationSessionRevocations, error) {
	if len(entries) > applicationSessionRevocationLimit {
		return nil, errors.New("application session revocation capacity exceeded")
	}
	out := make(applicationSessionRevocations, len(entries))
	for _, e := range entries {
		if !allowed[e.CookieName] || !csrfName(e.CookieName) || len(e.Digest) != 64 || e.Digest != strings.ToLower(e.Digest) {
			return nil, errors.New("invalid application session revocation binding")
		}
		var digest [32]byte
		if n, err := hex.Decode(digest[:], []byte(e.Digest)); err != nil || n != len(digest) {
			return nil, errors.New("invalid application session revocation digest")
		}
		k := applicationSessionRevocationKey{e.CookieName, digest}
		if _, exists := out[k]; exists {
			return nil, errors.New("duplicate application session revocation")
		}
		out[k] = struct{}{}
	}
	return out, nil
}

func csrfSessionRevocationNames(p *csrfContractConfig) map[string]bool {
	names := make(map[string]bool, len(p.Routes))
	for _, r := range p.Routes {
		names[r.SessionCookie] = true
	}
	return names
}

func (v applicationSessionRevocations) revoked(site, origin, name, value string) bool {
	if len(v) == 0 {
		return false
	}
	_, found := v[applicationSessionRevocationKey{name, applicationSessionDigest(site, origin, name, value)}]
	return found
}

// Preserve already-reviewed revocations in normal online policy proposals.
// Retirement/compaction requires separately controlled offline preparation after
// application invalidation. This is not an anti-rollback authority: existing
// restore, rollback and operator-owned startup state remain separate contracts.
func reviewApplicationSessionRevocations(current, candidate Config) error {
	next := make(map[string]SiteConfig, len(candidate.Sites))
	for _, s := range candidate.Sites {
		next[s.Name] = s
	}
	preserves := func(old, proposed []applicationSessionRevocation) bool {
		have := make(map[applicationSessionRevocation]bool, len(proposed))
		for _, e := range proposed {
			have[e] = true
		}
		for _, e := range old {
			if !have[e] {
				return false
			}
		}
		return true
	}
	for _, s := range current.Sites {
		n := next[s.Name]
		if p := s.CSRFContract; p != nil && p.Validation != nil && len(p.Validation.RevokedSessions) != 0 {
			q := n.CSRFContract
			if q == nil || q.Mode != "ENFORCE" || q.TargetOrigin != p.TargetOrigin || q.Validation == nil || !preserves(p.Validation.RevokedSessions, q.Validation.RevokedSessions) {
				return errors.New("review cannot remove or detach retained CSRF session revocations")
			}
		}
		if p := s.CookieContract; p != nil && p.Integrity != nil && len(p.Integrity.RevokedSessions) != 0 {
			q := n.CookieContract
			if q == nil || q.Mode != "ENFORCE" || q.TargetOrigin != p.TargetOrigin || q.Integrity == nil || q.Integrity.Cookie != p.Integrity.Cookie || !preserves(p.Integrity.RevokedSessions, q.Integrity.RevokedSessions) {
				return errors.New("review cannot remove or detach retained cookie session revocations")
			}
		}
	}
	return nil
}

package main

import (
	"crypto/x509"
	"strings"
	"time"
)

func coreEnforcementReason(reason string) bool {
	return reason != "" && len(reason) <= 512 && strings.TrimSpace(reason) == reason && !strings.ContainsAny(reason, "\x00\r\n")
}

// No existing exception may silently become effective blocking policy relief
// at promotion. Expired exceptions are still refused if enabled, since a wall
// clock rollback can make them active again. Disable explicitly first.
func corePositiveHasEnabledException(base positiveSchemaStateFile, op string) bool {
	for _, ex := range base.Exceptions {
		if ex.OperationID == op && ex.Enabled {
			return true
		}
	}
	return false
}

// Caller owns identity store lock. Inspect only its existing ephemeral cache;
// no fetch, external trust qualification, or promise that later keys stay fresh.
func coreIdentityFreshKeys(s *apiIdentityStore, p APIIdentityPolicy, now time.Time) bool {
	rt := s.runtimes[p.IssuerID]
	issuer, ok := s.issuers[p.IssuerID]
	if !ok || !issuer.Enabled || rt == nil || !sameIssuerRuntimeConfig(rt.config, issuer) {
		return false
	}
	keys := rt.keys.Load()
	return keys != nil && len(keys.Keys) > 0 && !keys.FetchedAt.IsZero() && !keys.FetchedAt.After(now) && keys.ExpiresAt.After(now) && keys.ExpiresAt.After(keys.FetchedAt)
}

// Caller owns the existing store lock and issuer refresh lock. Bind only the
// observed public key set, not an assertion of external trust. Include time
// metadata so a replacement/refresh invalidates a previous preview.
func coreIdentityKeyCacheDigest(s *apiIdentityStore, p APIIdentityPolicy, now time.Time) (string, bool) {
	if !coreIdentityFreshKeys(s, p, now) {
		return "", false
	}
	rt := s.runtimes[p.IssuerID]
	keys := rt.keys.Load()
	if keys == nil || len(keys.Keys) == 0 || len(keys.Keys) > 256 || keys.FetchedAt.IsZero() || keys.FetchedAt.After(now) || !keys.ExpiresAt.After(now) {
		return "", false
	}
	type publicIdentity struct{ Kid, Alg, SHA string }
	rows := make([]publicIdentity, 0, len(keys.Keys))
	for _, key := range keys.Keys {
		der, err := x509.MarshalPKIXPublicKey(key.Key)
		if err != nil || len(der) == 0 {
			return "", false
		}
		rows = append(rows, publicIdentity{key.Kid, key.Alg, reviewHash(der)})
	}
	return investigationHash(struct {
		Source           string
		Fetched, Expires time.Time
		Keys             []publicIdentity
	}{keys.SourceSHA, keys.FetchedAt, keys.ExpiresAt, rows}), true
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Deferred source-only cases; no external identity provider or network.
func TestReviewedLocalIssuerSnapshotLifecycle(t *testing.T) {
	i := api5Issuer()
	i.LocalJWKS = true
	i.JWKSURL = "local-jwks"
	i.Enabled = false
	i, err := normalizeIssuerConfig(i, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	doc := localIssuerSnapshot{Version: 1, Binding: localIssuerBinding(i), Issued: now.Add(-time.Minute), Expires: now.Add(time.Minute), JWKS: newAPI5JWTFixture("local", 9).jwks()}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	set, digest, err := parseLocalIssuerSnapshot(raw, i, now)
	if err != nil || digest != reviewHash(raw) || set.SourceSHA != digest || !set.ExpiresAt.Equal(doc.Expires) {
		t.Fatalf("local snapshot: %v", err)
	}
	changed := i
	changed.Audiences = []string{"another"}
	if _, _, err := parseLocalIssuerSnapshot(raw, changed, now); err == nil {
		t.Fatal("binding mismatch accepted")
	}
	if _, _, err := parseLocalIssuerSnapshot(raw, i, doc.Expires); err == nil {
		t.Fatal("expired snapshot accepted")
	}
	rt := &jwtIssuerRuntime{config: i}
	calls := 0
	fetch := func(context.Context, string) ([]byte, error) { calls++; return nil, errors.New("network forbidden") }
	if _, err := rt.refresh(context.Background(), fetch, false); err == nil {
		t.Fatal("empty cache accepted")
	}
	rt.keys.Store(set)
	if got, err := rt.refresh(context.Background(), fetch, false); err != nil || got != set {
		t.Fatal("valid local cache refused")
	}
	if _, err := rt.refreshForKeyMiss(context.Background(), fetch, set); err == nil {
		t.Fatal("key miss refreshed")
	}
	rt.keys.Store(nil)
	if _, err := rt.refresh(context.Background(), fetch, false); err == nil || calls != 0 {
		t.Fatal("withdrawal or no-network contract violated")
	}
	base := newAPIIdentityStore()
	v := base.coreSnapshotLocked()
	v.Issuers[i.ID] = i
	q := coreIssuerStageRequest{Activate: true, SnapshotSHA: strings.Repeat("a", 64), Reason: "review local trust", Issuer: JWTIssuerConfig{ID: i.ID}}
	next, err := coreIssuerStageCandidate(v, q, "test")
	if err != nil || !next.Issuers[i.ID].Enabled || !sameIssuerRuntimeConfig(i, next.Issuers[i.ID]) {
		t.Fatalf("activation candidate: %v", err)
	}
	q.SnapshotSHA = ""
	if _, err := coreIssuerStageCandidate(v, q, "test"); err == nil {
		t.Fatal("missing exact snapshot accepted")
	}
}

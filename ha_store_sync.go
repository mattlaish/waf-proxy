package main

// HA replication step 2 (owner decision 2026-12-23): API authoring settings
// are changed on the active node and synced to the standby.
//
// Only the settings ("intent") part of each store replicates. Observations
// learned from each node's own traffic (violations, observed operations) stay
// node-local. The standby pulls: on each heartbeat it compares the digest of
// its intent with the active node's and, when they differ, fetches the
// active node's intent and applies it with a durable audit record before and
// after. Any crash simply repeats on the next heartbeat; the pair converges on
// what the active node holds. The active node serves its intent only while it
// is primary and has no unresolved local transaction marker.
//
// Local issuer trust snapshots (/run/waf-issuer-trust) are node-local and
// must be provisioned on both nodes; a synced issuer that uses one fails
// closed on a node that lacks it.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
)

const haStoreIntentMax = packageAPIStateMax

// haSyncedStore adapts one store's intent projection.
type haSyncedStore struct {
	name string
	// intent returns the canonical intent bytes; ok is false while the store
	// carries an unresolved local transaction marker.
	intent func(s *server) (raw []byte, ok bool)
	// apply replaces the local intent with raw, keeping node-local
	// observations, validates the result, persists and adopts it.
	apply func(s *server, raw []byte) error
}

type haGraphQLIntent struct {
	Contracts []GraphQLSchemaContract `json:"schema_contracts"`
	Policies  []GraphQLPolicy         `json:"policies"`
}

type haPositiveIntent struct {
	Profiles            map[string]PositiveSchemaProfileVersion `json:"profiles"`
	VersionsByOperation map[string][]string                     `json:"versions_by_operation"`
	Deployments         map[string]PositiveSchemaDeployment     `json:"deployments"`
	Exceptions          map[string]PositiveSchemaException      `json:"exceptions"`
}

type haIdentityIntent struct {
	Issuers  map[string]JWTIssuerConfig   `json:"issuers"`
	Policies map[string]APIIdentityPolicy `json:"policies"`
}

func haSyncedStores() []haSyncedStore {
	return []haSyncedStore{
		{name: "identity",
			intent: func(s *server) ([]byte, bool) {
				if s.identity == nil {
					return nil, false
				}
				s.identity.mu.Lock()
				v := s.identity.coreSnapshotLocked()
				s.identity.mu.Unlock()
				if v.Pending != nil {
					return nil, false
				}
				raw, err := json.Marshal(haIdentityIntent{Issuers: v.Issuers, Policies: v.Policies})
				return raw, err == nil
			},
			apply: func(s *server, raw []byte) error {
				var in haIdentityIntent
				if err := haDecodeIntent(raw, &in); err != nil || in.Issuers == nil || in.Policies == nil {
					return errors.New("invalid identity intent")
				}
				st := s.identity
				st.mu.Lock()
				defer st.mu.Unlock()
				v := st.coreSnapshotLocked()
				if v.Pending != nil {
					return errors.New("local identity transaction unresolved")
				}
				v.Issuers, v.Policies = in.Issuers, in.Policies
				v = cloneCoreIdentity(v)
				if err := validateCoreIdentityState(v); err != nil {
					return err
				}
				if err := atomicWriteJSONMode(apiSecurityStatePath(s.configPath, "api-identity.json"), v, true, packageAPIStateMax); err != nil {
					return err
				}
				st.coreAdoptLocked(v)
				return nil
			}},
		{name: "graphql",
			intent: func(s *server) ([]byte, bool) {
				if s.graphql == nil {
					return nil, false
				}
				s.graphql.mu.Lock()
				v := s.graphql.coreSnapshotLocked()
				s.graphql.mu.Unlock()
				if v.Pending != nil {
					return nil, false
				}
				raw, err := json.Marshal(haGraphQLIntent{Contracts: v.Contracts, Policies: v.Policies})
				return raw, err == nil
			},
			apply: func(s *server, raw []byte) error {
				var in haGraphQLIntent
				if err := haDecodeIntent(raw, &in); err != nil || in.Contracts == nil || in.Policies == nil {
					return errors.New("invalid GraphQL intent")
				}
				st := s.graphql
				st.mu.Lock()
				defer st.mu.Unlock()
				v := st.coreSnapshotLocked()
				if v.Pending != nil {
					return errors.New("local GraphQL transaction unresolved")
				}
				v.Contracts, v.Policies = in.Contracts, in.Policies
				if err := validateCoreGraphQLState(v); err != nil {
					return err
				}
				if err := atomicWriteJSONMode(apiSecurityStatePath(s.configPath, "api-graphql.json"), v, true, packageAPIStateMax); err != nil {
					return err
				}
				st.coreAdoptLocked(v)
				return nil
			}},
		{name: "positive_schema",
			intent: func(s *server) ([]byte, bool) {
				if s.positiveSchema == nil {
					return nil, false
				}
				s.positiveSchema.mu.Lock()
				v := s.positiveSchema.coreSnapshotLocked()
				s.positiveSchema.mu.Unlock()
				if v.Pending != nil {
					return nil, false
				}
				raw, err := json.Marshal(haPositiveIntent{Profiles: v.Profiles, VersionsByOperation: v.VersionsByOperation, Deployments: v.Deployments, Exceptions: v.Exceptions})
				return raw, err == nil
			},
			apply: func(s *server, raw []byte) error {
				var in haPositiveIntent
				if err := haDecodeIntent(raw, &in); err != nil || in.Profiles == nil || in.VersionsByOperation == nil || in.Deployments == nil || in.Exceptions == nil {
					return errors.New("invalid positive schema intent")
				}
				st := s.positiveSchema
				st.mu.Lock()
				defer st.mu.Unlock()
				v := st.coreSnapshotLocked()
				if v.Pending != nil {
					return errors.New("local positive schema transaction unresolved")
				}
				v.Profiles, v.VersionsByOperation, v.Deployments, v.Exceptions = in.Profiles, in.VersionsByOperation, in.Deployments, in.Exceptions
				if err := validateCorePositiveState(v); err != nil {
					return err
				}
				if err := atomicWriteJSONMode(apiSecurityStatePath(s.configPath, "api-positive-schema.json"), v, true, packageAPIStateMax); err != nil {
					return err
				}
				st.coreAdoptLocked(v)
				return nil
			}},
	}
}

// haDecodeIntent rejects unknown fields and trailing data.
func haDecodeIntent(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing intent data")
	}
	return nil
}

func haFindSyncedStore(name string) (haSyncedStore, bool) {
	for _, st := range haSyncedStores() {
		if st.name == name {
			return st, true
		}
	}
	return haSyncedStore{}, false
}

// coreStoreReady admits authoring for a store: the standalone conditions, or
// the active (primary) node of a typed-peer HA pair for a synced store. The
// standby stays read-only for authoring.
func (a *adminServer) coreStoreReady(store string) bool {
	if a.coreReviewStoreReady() {
		return true
	}
	if _, ok := haFindSyncedStore(store); !ok || a.srv == nil {
		return false
	}
	rt := a.srv.rt.Load()
	dir, err := filepath.Abs(filepath.Dir(a.srv.configPath))
	return rt != nil && haPeerLaneConfig(rt.cfg.HA) && rt.cfg.HA.Role == "primary" && err == nil && a.srv.configPath != "" &&
		a.socOutbox != "" && checkRestoreHold(dir) == nil && runtimeRestoreGuard(a.socOutbox) == nil
}

type haStoreIntentReply struct {
	Name   string          `json:"name"`
	SHA256 string          `json:"sha256"`
	Intent json.RawMessage `json:"intent"`
}

// handleHAPeerStore serves this node's intent for one synced store, only
// while it is the active node.
func (a *adminServer) handleHAPeerStore(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	st, ok := haFindSyncedStore(q.Get("name"))
	rt := a.srv.rt.Load()
	if err != nil || len(q) != 1 || !ok || rt == nil || !haPeerLaneConfig(rt.cfg.HA) || rt.cfg.HA.Role != "primary" {
		http.Error(w, "store intent unavailable", http.StatusConflict)
		return
	}
	raw, ok := st.intent(a.srv)
	if !ok {
		http.Error(w, "store has an unresolved local transaction", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, haStoreIntentReply{Name: st.name, SHA256: reviewHash(raw), Intent: raw})
}

// haSyncStores runs on the standby: converge each synced store's intent on
// the active node's. It returns the names of the stores it changed.
func (a *adminServer) haSyncStores(ctx context.Context) ([]string, error) {
	s := a.srv
	rt := s.rt.Load()
	if rt == nil || !haPeerLaneConfig(rt.cfg.HA) || rt.cfg.HA.Role != "secondary" || a.audit == nil {
		return nil, nil
	}
	c := rt.cfg.HA
	client := haPeerClient(c)
	defer client.CloseIdleConnections()
	var changed []string
	var firstErr error
	for _, st := range haSyncedStores() {
		local, ok := st.intent(s)
		if !ok {
			continue // unresolved local marker: recovery first
		}
		reply, err := haPeerGetStore(ctx, client, c, st.name, s)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if reply.SHA256 == reviewHash(local) {
			continue
		}
		if err := a.haApplyStoreIntent(st, reviewHash(local), reply); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		changed = append(changed, st.name)
	}
	return changed, firstErr
}

func (a *adminServer) haApplyStoreIntent(st haSyncedStore, localSHA string, reply haStoreIntentReply) error {
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	rt := s.rt.Load()
	if rt == nil || rt.cfg.HA.Role != "secondary" || reviewHash(reply.Intent) != reply.SHA256 || reply.Name != st.name {
		return errors.New("store sync refused")
	}
	detail := "store=" + st.name + " from=" + localSHA + " to=" + reply.SHA256 + " source=" + rt.cfg.HA.PeerNodeID
	if !a.audit.add("system:ha_store_sync", "ha_store.sync_intent", detail) {
		return errors.New("store sync intent audit not durable")
	}
	if err := st.apply(s, reply.Intent); err != nil {
		a.audit.add("system:ha_store_sync", "ha_store.sync_refused", detail+" reason=apply_refused")
		return err
	}
	if !a.audit.add("system:ha_store_sync", "ha_store.synced", detail) {
		return errors.New("store sync terminal audit not durable")
	}
	return nil
}

func haPeerGetStore(ctx context.Context, client *http.Client, c HAConfig, name string, s *server) (haStoreIntentReply, error) {
	var out haStoreIntentReply
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, trimSlash(c.PeerURL)+"/api/ha/peer-store?name="+url.QueryEscape(name), nil)
	if err != nil {
		return out, err
	}
	req.Header.Set("Authorization", "Bearer "+c.PeerToken)
	req.Header.Set("X-WAF-HA-Sync", "v2")
	if s != nil {
		req.Header.Set(haEpochHeader, strconv.FormatUint(s.haLocalEpoch(), 10))
	}
	resp, err := client.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if s != nil {
		if pe, ok := parseHAEpoch(resp.Header.Get(haEpochHeader)); ok && pe > 0 {
			_, _ = s.haReconcileRole(pe)
		}
	}
	if resp.StatusCode != http.StatusOK {
		return out, errors.New("peer store intent unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, haStoreIntentMax+4096))
	if err != nil || len(raw) > haStoreIntentMax || json.Unmarshal(raw, &out) != nil || !scopeDigest(out.SHA256) || out.Name != name {
		return haStoreIntentReply{}, errors.New("invalid peer store intent")
	}
	return out, nil
}

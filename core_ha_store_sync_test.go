package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// HA step 2: API authoring settings change on the active node and the
// standby pulls them; node-local observations never move.

func haStoreNodes(t *testing.T, nodes ...*haTwoNode) {
	t.Helper()
	for _, n := range nodes {
		s := n.a.srv
		s.apiOps, s.schema, s.contracts, s.positiveSchema = newAPIOperationStore(), newSchemaStore(), newContractStore(), newPositiveSchemaStore()
		s.identity, s.sequence, s.objectLocators, s.objectRelationships = newAPIIdentityStore(), newSequenceStore(), newObjectLocatorStore(), newObjectRelationshipStore()
		s.bolaCandidates, s.bolaPolicy, s.graphql = newBOLADetectionStore(), newBOLAPolicyStore(), newGraphQLStore()
		n.a.socOutbox = filepath.Join(n.dir, "notification-outbox")
	}
}

// Simulates a committed identity authoring transaction on a node.
func haAuthorIssuer(t *testing.T, n *haTwoNode, id string) {
	t.Helper()
	st := n.a.srv.identity
	st.mu.Lock()
	defer st.mu.Unlock()
	v := st.coreSnapshotLocked()
	v.Issuers[id] = JWTIssuerConfig{ID: id, Name: id, Issuer: "https://" + id + ".example.invalid", JWKSURL: "https://" + id + ".example.invalid/jwks", Enabled: true}
	v = cloneCoreIdentity(v)
	if err := validateCoreIdentityState(v); err != nil {
		t.Fatal(err)
	}
	if err := atomicWriteJSONMode(apiSecurityStatePath(n.cfgPath, "api-identity.json"), v, true, packageAPIStateMax); err != nil {
		t.Fatal(err)
	}
	st.coreAdoptLocked(v)
}

func haHasIssuer(n *haTwoNode, id string) bool {
	st := n.a.srv.identity
	st.mu.Lock()
	defer st.mu.Unlock()
	_, ok := st.issuers[id]
	return ok
}

func TestHAStoreSyncIdentity(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	haStoreNodes(t, pri, sec)

	// Authoring is allowed on the active node only.
	if !pri.a.coreStoreReady("identity") || sec.a.coreStoreReady("identity") {
		t.Fatalf("authoring readiness: active=%v standby=%v", pri.a.coreStoreReady("identity"), sec.a.coreStoreReady("identity"))
	}
	if pri.a.coreStoreReady("graphql-not-synced") {
		t.Fatal("a store that does not sync was opened for HA authoring")
	}

	// The standby has its own observation that must survive the sync.
	sec.a.srv.identity.mu.Lock()
	sec.a.srv.identity.violations = append(sec.a.srv.identity.violations, APIIdentityViolation{ID: "v1", Time: time.Now().UTC(), OperationID: strings.Repeat("a", 32), Mode: "DETECT", Action: "log", Type: "missing_token"})
	sec.a.srv.identity.mu.Unlock()

	haAuthorIssuer(t, pri, "issuer-a")
	changed, err := sec.a.haSyncStores(t.Context())
	if err != nil || len(changed) != 1 || changed[0] != "identity" {
		t.Fatalf("sync: changed=%v err=%v", changed, err)
	}
	if !haHasIssuer(sec, "issuer-a") {
		t.Fatal("standby did not receive the issuer")
	}
	sec.a.srv.identity.mu.Lock()
	kept := len(sec.a.srv.identity.violations)
	sec.a.srv.identity.mu.Unlock()
	if kept != 1 {
		t.Fatalf("standby observations changed by the sync: %d violations", kept)
	}
	var disk apiIdentityStateFile
	if err := readJSONIfExists(apiSecurityStatePath(sec.cfgPath, "api-identity.json"), &disk); err != nil || disk.Issuers["issuer-a"].ID != "issuer-a" || disk.Pending != nil {
		t.Fatalf("standby did not persist the synced settings: %v", err)
	}
	if !haTwoAuditHas(sec, "ha_store.sync_intent") || !haTwoAuditHas(sec, "ha_store.synced") {
		t.Fatal("standby audit trail incomplete")
	}
	// Converged: nothing more to do.
	if changed, err := sec.a.haSyncStores(t.Context()); err != nil || len(changed) != 0 {
		t.Fatalf("second sync: changed=%v err=%v", changed, err)
	}

	// An unresolved local transaction on the active node blocks serving.
	pri.a.srv.identity.mu.Lock()
	pri.a.srv.identity.corePending = &coreIdentityPending{Phase: "prepared"}
	pri.a.srv.identity.mu.Unlock()
	if changed, err := sec.a.haSyncStores(t.Context()); err == nil || len(changed) != 0 {
		t.Fatalf("synced from an active node with an unresolved transaction: %v %v", changed, err)
	}
	pri.a.srv.identity.mu.Lock()
	pri.a.srv.identity.corePending = nil
	pri.a.srv.identity.mu.Unlock()

	// The standby never serves its settings.
	c := pri.a.srv.rt.Load().cfg.HA
	if _, err := haPeerGetStore(t.Context(), haPeerClient(c), c, "identity", nil); err == nil {
		t.Fatal("standby served store settings")
	}
}

// After a handover the direction reverses: the new active node's settings
// reach the former primary.
func TestHAStoreSyncAfterHandover(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	haStoreNodes(t, pri, sec)
	if _, err := haClaimActive(sec.cfgPath); err != nil {
		t.Fatal(err)
	}
	if _, err := sec.a.srv.haReconcileRole(0); err != nil {
		t.Fatal(err)
	}
	haAuthorIssuer(t, sec, "issuer-b")
	// The heartbeat (simulated here) carries the new epoch: the former
	// primary steps down, and its next pull applies the settings.
	c := pri.a.srv.rt.Load().cfg.HA
	_, _ = haPeerRequest(t.Context(), haPeerClient(c), c, "GET", "/api/ha/peer-status?transaction_id="+strings.Repeat("0", 32), nil, pri.a.srv)
	if haRole(pri) != "secondary" {
		t.Fatalf("former primary did not step down: %s", haRole(pri))
	}
	changed, err := pri.a.haSyncStores(t.Context())
	if err != nil || len(changed) != 1 || !haHasIssuer(pri, "issuer-b") {
		t.Fatalf("sync after handover: changed=%v err=%v", changed, err)
	}
}

func TestHAStoreSyncGraphQLAndPositiveSchema(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	haStoreNodes(t, pri, sec)
	for _, store := range []string{"graphql", "positive_schema"} {
		if !pri.a.coreStoreReady(store) || sec.a.coreStoreReady(store) {
			t.Fatalf("%s authoring readiness wrong on HA", store)
		}
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	endpoint := strings.Repeat("a", 32)
	// Committed GraphQL policy on the active node.
	g := pri.a.srv.graphql
	g.mu.Lock()
	gv := g.coreSnapshotLocked()
	gv.Policies = []GraphQLPolicy{{ID: graphqlPolicyID(endpoint, ""), EndpointOperationID: endpoint, Mode: graphqlModeDetect, BlockStatus: 403, CreatedAt: now, UpdatedAt: now}}
	if err := validateCoreGraphQLState(gv); err != nil {
		t.Fatal(err)
	}
	g.coreAdoptLocked(gv)
	g.mu.Unlock()
	// Committed positive schema profile on the active node.
	op := strings.Repeat("b", 32)
	id := positiveSchemaProfileID(op, 1)
	p := pri.a.srv.positiveSchema
	p.mu.Lock()
	pv := p.coreSnapshotLocked()
	pv.Profiles = map[string]PositiveSchemaProfileVersion{id: {ID: id, OperationID: op, CandidateID: strings.Repeat("1", 32), CandidateVersion: 1, Version: 1,
		Fields: []PositiveSchemaField{{Path: "name", Location: "body", AllowedTypes: []string{"string"}}}, UnknownFields: "allow", CreatedAt: now}}
	pv.VersionsByOperation = map[string][]string{op: {id}}
	if err := validateCorePositiveState(pv); err != nil {
		t.Fatal(err)
	}
	p.coreAdoptLocked(pv)
	p.mu.Unlock()

	changed, err := sec.a.haSyncStores(t.Context())
	if err != nil || strings.Join(changed, ",") != "graphql,positive_schema" {
		t.Fatalf("sync: changed=%v err=%v", changed, err)
	}
	sec.a.srv.graphql.mu.Lock()
	gotPolicies := len(sec.a.srv.graphql.policies)
	sec.a.srv.graphql.mu.Unlock()
	sec.a.srv.positiveSchema.mu.Lock()
	_, gotProfile := sec.a.srv.positiveSchema.profiles[id]
	sec.a.srv.positiveSchema.mu.Unlock()
	if gotPolicies != 1 || !gotProfile {
		t.Fatalf("standby missing synced settings: graphql policies=%d profile=%v", gotPolicies, gotProfile)
	}
	if changed, err := sec.a.haSyncStores(t.Context()); err != nil || len(changed) != 0 {
		t.Fatalf("second sync: changed=%v err=%v", changed, err)
	}
}

// Step 3: decisions on learned data. Each is its own keyed list, so a
// decision about something the standby has not observed waits there.
func TestHAStoreSyncDecisions(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	haStoreNodes(t, pri, sec)
	for _, n := range []*haTwoNode{pri, sec} {
		if err := n.a.srv.objectLocators.ensureFingerprintKey(n.cfgPath, true); err != nil {
			t.Fatal(err)
		}
		if err := n.a.srv.sequence.ensureCorrelationKey(n.cfgPath, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, store := range []string{"object_locator_overrides", "sequence_decisions", "bola_decisions"} {
		if !pri.a.coreStoreReady(store) || sec.a.coreStoreReady(store) {
			t.Fatalf("%s authoring readiness wrong on HA", store)
		}
	}
	if pri.a.coreStoreReady("api_operations") {
		t.Fatal("operation decisions opened on HA before they sync")
	}
	now := time.Now().UTC().Truncate(time.Second)
	unseenOp := strings.Repeat("c", 32) // never observed on the standby
	// Active node decisions.
	ov, err := pri.a.srv.objectLocators.upsertOverride(ObjectLocatorOverride{OperationID: unseenOp, Location: "query", Field: "account_id", Action: objectLocatorOverrideSuppress})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pri.a.srv.sequence.setSequenceMode("site-a", "LEARN", now); err != nil {
		t.Fatal(err)
	}
	pol := BOLAPolicy{ID: bolaPolicyID(unseenOp, "", "", "HIGH"), OperationID: unseenOp, MinConfidence: "HIGH", Action: bolaPolicyActionReview, Enabled: true, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}
	if !validBOLAPolicy(pol, now) {
		t.Fatal("fixture BOLA policy invalid")
	}
	pri.a.srv.bolaPolicy.mu.Lock()
	pri.a.srv.bolaPolicy.policies[pol.ID] = &pol
	pri.a.srv.bolaPolicy.mu.Unlock()

	changed, err := sec.a.haSyncStores(t.Context())
	if err != nil {
		t.Fatalf("sync: %v (changed %v)", err, changed)
	}
	want := map[string]bool{"object_locator_overrides": true, "sequence_decisions": true, "bola_decisions": true}
	for _, c := range changed {
		delete(want, c)
	}
	if len(want) != 0 {
		t.Fatalf("decision stores not synced: %v (changed %v)", want, changed)
	}
	sec.a.srv.objectLocators.mu.RLock()
	_, hasOverride := sec.a.srv.objectLocators.overrides[ov.ID]
	sec.a.srv.objectLocators.mu.RUnlock()
	sec.a.srv.sequence.stateMu.Lock()
	mode := sec.a.srv.sequence.controls["site-a"].Mode
	sec.a.srv.sequence.stateMu.Unlock()
	sec.a.srv.bolaPolicy.mu.RLock()
	_, hasPolicy := sec.a.srv.bolaPolicy.policies[pol.ID]
	sec.a.srv.bolaPolicy.mu.RUnlock()
	if !hasOverride || mode != "LEARN" || !hasPolicy {
		t.Fatalf("standby decisions: override=%v mode=%q policy=%v", hasOverride, mode, hasPolicy)
	}
	// Persisted on the standby, and converged.
	var lf objectLocatorStateFile
	if err := readJSONIfExists(apiSecurityStatePath(sec.cfgPath, "api-object-locators.json"), &lf); err != nil || len(lf.Overrides) != 1 {
		t.Fatalf("standby did not persist the override: %v %d", err, len(lf.Overrides))
	}
	if changed, err := sec.a.haSyncStores(t.Context()); err != nil || len(changed) != 0 {
		t.Fatalf("second sync: changed=%v err=%v", changed, err)
	}
}

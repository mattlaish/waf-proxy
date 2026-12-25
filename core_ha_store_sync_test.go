package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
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
	for _, store := range []string{"object_locator_overrides", "sequence_decisions", "bola_decisions", "api_operations"} {
		if !pri.a.coreStoreReady(store) || sec.a.coreStoreReady(store) {
			t.Fatalf("%s authoring readiness wrong on HA", store)
		}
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

// Endpoint decisions: ignore and reclassify reach endpoints the standby has
// seen; a decision for an endpoint it has not seen is held until its traffic
// first shows it; a decision withdrawn on the active node is reset.
func TestHAStoreSyncOperationDecisions(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	haStoreNodes(t, pri, sec)
	note := func(n *haTwoNode, path string) apiOperation {
		return n.a.srv.apiOps.note("site-a", "a.example", "GET", path, "application/json", "none", 200)
	}
	seenA, seenB := note(pri, "/api/a"), note(pri, "/api/b")
	unseen := note(pri, "/api/later")
	note(sec, "/api/a")
	note(sec, "/api/b")
	if _, err := pri.a.srv.apiOps.ignore(seenA.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := pri.a.srv.apiOps.reclassify(seenB.ID, "/api/{id}", "NON_API"); err != nil {
		t.Fatal(err)
	}
	if _, err := pri.a.srv.apiOps.ignore(unseen.ID, true); err != nil {
		t.Fatal(err)
	}
	if !pri.a.coreStoreReady("api_operations") || sec.a.coreStoreReady("api_operations") {
		t.Fatal("operation decision authoring readiness wrong on HA")
	}
	changed, err := sec.a.haSyncStores(t.Context())
	if err != nil || !slices.Contains(changed, "api_operations") {
		t.Fatalf("sync: changed=%v err=%v", changed, err)
	}
	a, _ := sec.a.srv.apiOps.get(seenA.ID)
	b, _ := sec.a.srv.apiOps.get(seenB.ID)
	if !a.Ignored || b.Classification != "NON_API" || b.Path != "/api/{id}" || b.DiscoveryPath != "/api/b" || !validRetainedOperationIdentity(b.ID, b) {
		t.Fatalf("standby decisions: a=%+v b=%+v", a, b)
	}
	if _, ok := sec.a.srv.apiOps.get(unseen.ID); ok {
		t.Fatal("held decision created an endpoint the standby never saw")
	}
	// Held across a restart, then applied when the endpoint first appears.
	fresh := newAPIOperationStore()
	if err := fresh.loadHeld(sec.cfgPath); err != nil || len(fresh.held) != 1 {
		t.Fatalf("held decision not persisted: %v %d", err, len(fresh.held))
	}
	if later := note(sec, "/api/later"); !later.Ignored {
		t.Fatalf("held decision not applied on first sight: %+v", later)
	}
	if changed, err := sec.a.haSyncStores(t.Context()); err != nil || len(changed) != 0 {
		t.Fatalf("converged sync: changed=%v err=%v", changed, err)
	}
	// Withdrawn on the active node.
	if _, err := pri.a.srv.apiOps.ignore(seenA.ID, false); err != nil {
		t.Fatal(err)
	}
	if changed, err := sec.a.haSyncStores(t.Context()); err != nil || !slices.Contains(changed, "api_operations") {
		t.Fatalf("withdraw sync: changed=%v err=%v", changed, err)
	}
	if a, _ := sec.a.srv.apiOps.get(seenA.ID); a.Ignored {
		t.Fatal("withdrawn ignore still applied on the standby")
	}
	// The standby refuses a forged decision whose id does not match.
	bad, _ := json.Marshal(haOpIntent{Decisions: []haOpDecision{{ID: strings.Repeat("d", 32), Site: "site-a", Method: "GET", DiscoveryPath: "/x", Path: "/x", Classification: "API", Ignored: true}}})
	for _, st := range haSyncedStores() {
		if st.name == "api_operations" && st.apply(sec.a.srv, bad) == nil {
			t.Fatal("forged operation decision accepted")
		}
	}
}

// Contracts: the imported contract reaches the standby, which rematches it
// against its own traffic instead of copying the active node's match.
func TestHAStoreSyncContractsRematchLocally(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	haStoreNodes(t, pri, sec)
	note := func(n *haTwoNode, path string) {
		n.a.srv.apiOps.note("site-a", "a.example", "GET", path, "application/json", "none", 200)
	}
	note(pri, "/api/a")
	note(pri, "/api/b")
	note(sec, "/api/a") // the standby has not seen /api/b
	if !pri.a.coreStoreReady("api_contracts") || sec.a.coreStoreReady("api_contracts") {
		t.Fatal("contract authoring readiness wrong on HA")
	}
	doc := `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/api/a":{"get":{"responses":{"200":{"description":"ok"}}}},"/api/b":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
	cs := pri.a.srv.contracts
	importAndMatch := func(name, doc string) APIContractVersion {
		ver, err := cs.importDocument(name, "checkout", doc)
		if err != nil {
			t.Fatal(err)
		}
		cs.mu.Lock()
		base := cs.snapshotLocked()
		base.Version = contractReviewStateVersion
		v, _, _, err := prepareContractDerived(base, ver.ContractID, "match", contractDerivedRequest{Site: "site-a"}, pri.a.srv.apiOps.snapshot())
		if err == nil {
			err = validateContractV3State(v)
		}
		if err == nil {
			cs.adoptLocked(v)
		}
		cs.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		return ver
	}
	ver := importAndMatch("payments", doc)
	// A contract whose endpoint only the active node has seen: the standby
	// matches nothing and must still remember which site to rematch against.
	note(pri, "/api/c")
	verC := importAndMatch("orders", `{"openapi":"3.0.3","info":{"title":"c","version":"1"},"paths":{"/api/c":{"get":{"responses":{"200":{"description":"ok"}}}}}}`)
	matched := func(n *haTwoNode) int {
		c := 0
		for _, b := range n.a.srv.contracts.listBindings(ver.ContractID) {
			if b.Status == "MATCHED" {
				c++
			}
		}
		return c
	}
	if matched(pri) != 2 {
		t.Fatalf("active node match fixture: %d", matched(pri))
	}
	changed, err := sec.a.haSyncStores(t.Context())
	if err != nil || !slices.Contains(changed, "api_contracts") {
		t.Fatalf("sync: changed=%v err=%v", changed, err)
	}
	if _, ok := sec.a.srv.contracts.get(ver.ContractID); !ok {
		t.Fatal("contract not on the standby")
	}
	if got := matched(sec); got != 1 {
		t.Fatalf("standby did not rematch against its own traffic: %d matched", got)
	}
	var onDisk contractStateFile
	if err := readJSONIfExists(apiSecurityStatePath(sec.cfgPath, "api-contracts.json"), &onDisk); err != nil || len(onDisk.Contracts) != 2 {
		t.Fatalf("standby did not persist the contract: %v", err)
	}
	if len(sec.a.srv.contracts.listBindings(verC.ContractID)) != 1 {
		t.Fatal("standby did not rematch the second contract")
	}
	if changed, err := sec.a.haSyncStores(t.Context()); err != nil || len(changed) != 0 {
		t.Fatalf("converged sync: changed=%v err=%v", changed, err)
	}
}

// Schema review: an approval applies on the standby only to a candidate of
// the same learned shape; otherwise it is held until that shape is learned.
func TestHAStoreSyncSchemaReviews(t *testing.T) {
	pair := haTwoNodePair(t, "")
	pri, sec := pair.primary, pair.secondary
	haStoreNodes(t, pri, sec)
	opA, opB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	cand := func(op string, types map[string]int64) *SchemaCandidate {
		return &SchemaCandidate{ID: schemaCandidateID(op), OperationID: op, Status: "CANDIDATE", Version: 1,
			Fields: []SchemaFieldObservation{{Path: "id", Location: "body", TypeCounts: types}}}
	}
	put := func(n *haTwoNode, c *SchemaCandidate) {
		n.a.srv.schema.mu.Lock()
		n.a.srv.schema.candidates[c.ID] = c
		n.a.srv.schema.mu.Unlock()
	}
	approve := func(n *haTwoNode, id string, ok bool) {
		st := n.a.srv.schema
		st.mu.Lock()
		c := cloneSchemaCandidate(st.candidates[id])
		if ok {
			c.Status, c.Review = "REVIEWED", &SchemaReviewRecommendation{Recommendation: "approved", Source: "operator", CandidateVersion: c.Version}
		} else {
			c.Status, c.Review = "CANDIDATE", &SchemaReviewRecommendation{Recommendation: "returned_to_candidate", Source: "operator", CandidateVersion: c.Version}
		}
		st.candidates[id] = c
		st.mu.Unlock()
	}
	approved := func(n *haTwoNode, id string) bool {
		n.a.srv.schema.mu.RLock()
		defer n.a.srv.schema.mu.RUnlock()
		return haSchemaApproved(n.a.srv.schema.candidates[id])
	}
	str, num := map[string]int64{"string": 30}, map[string]int64{"number": 30}
	put(pri, cand(opA, str))
	put(pri, cand(opB, str))
	put(sec, cand(opA, map[string]int64{"string": 7})) // same shape, different counts
	put(sec, cand(opB, num))                           // different shape
	if !pri.a.coreStoreReady("schema_reviews") || sec.a.coreStoreReady("schema_reviews") {
		t.Fatal("schema review readiness wrong on HA")
	}
	approve(pri, schemaCandidateID(opA), true)
	approve(pri, schemaCandidateID(opB), true)
	if changed, err := sec.a.haSyncStores(t.Context()); err != nil || !slices.Contains(changed, "schema_reviews") {
		t.Fatalf("sync: changed=%v err=%v", changed, err)
	}
	if !approved(sec, schemaCandidateID(opA)) || approved(sec, schemaCandidateID(opB)) {
		t.Fatal("approval must apply only to the same reviewed shape")
	}
	if changed, err := sec.a.haSyncStores(t.Context()); err != nil || len(changed) != 0 {
		t.Fatalf("held approval should converge: changed=%v err=%v", changed, err)
	}
	// The standby's learning reaches the reviewed shape: the held approval applies.
	put(sec, cand(opB, map[string]int64{"string": 3}))
	if changed, err := sec.a.haSyncStores(t.Context()); err != nil || !slices.Contains(changed, "schema_reviews") || !approved(sec, schemaCandidateID(opB)) {
		t.Fatalf("held approval not applied once seen: changed=%v err=%v", changed, err)
	}
	// Returned to candidate on the active node.
	approve(pri, schemaCandidateID(opA), false)
	if _, err := sec.a.haSyncStores(t.Context()); err != nil || approved(sec, schemaCandidateID(opA)) {
		t.Fatalf("withdrawn approval still applied: %v", err)
	}
	var disk schemaStateFile
	if err := readJSONIfExists(apiSecurityStatePath(sec.cfgPath, "api-schema.json"), &disk); err != nil || len(disk.Candidates) != 2 {
		t.Fatalf("standby schema not persisted: %v", err)
	}
}

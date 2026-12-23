package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// C3: a real crash/restart journey for managed stores. The test writes
// exactly what the authoring transaction leaves on disk and in the retained
// audit at each crash point, "restarts" by loading a fresh store from disk,
// and settles the transaction through the shipping recovery route.
//
//   prepared  - intent audited, marker written, state still the base
//   published - state is the result, marker published, terminal missing
//   terminal  - state is the result, terminal audited, marker not cleared

// c3Pend is the store-independent part of a pending marker.
type c3Pend struct{ Kind, Phase, Actor, IntentID, BaseSHA, ResultSHA string }

func (c c3Pend) graphql() coreGraphQLPending {
	return coreGraphQLPending{Kind: c.Kind, Phase: c.Phase, Actor: c.Actor, IntentID: c.IntentID, BaseSHA: c.BaseSHA, ResultSHA: c.ResultSHA,
		InputSHA: strings.Repeat("c", 64), Endpoint: strings.Repeat("a", 32), Binding: strings.Repeat("e", 64)}
}

// c3Store adapts one store family to the shared crash journey.
type c3Store struct {
	family, route, kind string
	baseSHA, resultSHA  string // marker digests
	// stateBase/stateResult are whole-state digests compared on disk; empty
	// means the same as the marker digests.
	stateBase, stateResult string
	// markerBase is the base digest the marker records (and recovery must
	// echo); empty means baseSHA.
	markerBase string
	// early is the marker phase of the first crash point ("prepared" when
	// empty; observation stores use "reserved").
	early string
	// terminalNeedsResult: a plain reconcile must still echo the result.
	terminalNeedsResult bool
	// setup prepares the server before the crash image is written.
	setup func(e c2Env)
	// details returns the store's exact intent and terminal audit details.
	details func(c c3Pend) (intent, terminal string)
	// write stores the base or result image with the marker on disk.
	write func(e c2Env, result bool, c c3Pend) error
	// restart loads a fresh store from disk.
	restart func(e c2Env) error
	// disk returns the on-disk state digest and whether a marker remains.
	disk func(e c2Env) (digest string, pending bool)
	// memory reports whether the in-memory store holds the result change
	// and whether its marker is cleared.
	memory func(e c2Env) (hasResult, clean bool)
}

func c3IdentityStore() c3Store {
	base := apiIdentityStateFile{Version: coreIdentityVersion, Issuers: map[string]JWTIssuerConfig{}, Policies: map[string]APIIdentityPolicy{}}
	result := cloneCoreIdentity(base)
	result.Issuers["issuer-a"] = JWTIssuerConfig{ID: "issuer-a", Name: "issuer a", Issuer: "https://idp.example.invalid", JWKSURL: "https://idp.example.invalid/jwks"}
	path := func(e c2Env) string { return apiSecurityStatePath(e.a.srv.configPath, "api-identity.json") }
	return c3Store{family: coreIdentityAction, route: "/api/security/identity/recovery", kind: "identity_issuer_stage",
		baseSHA: coreIdentityStateDigest(base), resultSHA: coreIdentityStateDigest(result),
		details: func(c c3Pend) (string, string) { p := c.graphql(); return p.intentDetail(), p.terminalDetail() },
		write: func(e c2Env, res bool, c c3Pend) error {
			p := c.graphql()
			v := cloneCoreIdentity(base)
			if res {
				v = cloneCoreIdentity(result)
			}
			v.Pending, v.Saved = &p, time.Now().UTC()
			return atomicWriteJSONMode(path(e), v, true, packageAPIStateMax)
		},
		restart: func(e c2Env) error {
			e.a.srv.identity = newAPIIdentityStore()
			return e.a.srv.identity.load(e.a.srv.configPath)
		},
		disk: func(e c2Env) (string, bool) {
			var v apiIdentityStateFile
			_ = readJSONIfExists(path(e), &v)
			return coreIdentityStateDigest(v), v.Pending != nil
		},
		memory: func(e c2Env) (bool, bool) {
			s := e.a.srv.identity
			s.mu.Lock()
			defer s.mu.Unlock()
			_, ok := s.issuers["issuer-a"]
			return ok, s.corePending == nil
		}}
}

func c3GraphQLStore() c3Store {
	endpoint := strings.Repeat("a", 32)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	base := graphqlStateFile{Version: graphqlStateVersion, Operations: []GraphQLOperation{}, Persisted: []GraphQLPersistedProfile{}, Contracts: []GraphQLSchemaContract{}, Policies: []GraphQLPolicy{}, Violations: []GraphQLViolation{}}
	result := base
	result.Policies = []GraphQLPolicy{{ID: graphqlPolicyID(endpoint, ""), EndpointOperationID: endpoint, Mode: graphqlModeDetect, BlockStatus: 403, CreatedAt: now, UpdatedAt: now}}
	path := func(e c2Env) string { return apiSecurityStatePath(e.a.srv.configPath, "api-graphql.json") }
	return c3Store{family: coreGraphQLAction, route: "/api/security/graphql/recovery", kind: "policy",
		baseSHA: coreGraphQLStateDigest(base), resultSHA: coreGraphQLStateDigest(result),
		details: func(c c3Pend) (string, string) { p := c.graphql(); return p.intentDetail(), p.terminalDetail() },
		write: func(e c2Env, res bool, c c3Pend) error {
			p := c.graphql()
			v := base
			if res {
				v = result
			}
			v.Pending, v.Saved = &p, time.Now().UTC()
			return atomicWriteJSONMode(path(e), v, true, packageAPIStateMax)
		},
		restart: func(e c2Env) error {
			e.a.srv.graphql = newGraphQLStore()
			return e.a.srv.graphql.load(e.a.srv.configPath)
		},
		disk: func(e c2Env) (string, bool) {
			var v graphqlStateFile
			_ = readJSONIfExists(path(e), &v)
			return coreGraphQLStateDigest(v), v.Pending != nil
		},
		memory: func(e c2Env) (bool, bool) {
			s := e.a.srv.graphql
			s.mu.Lock()
			defer s.mu.Unlock()
			return len(s.policies) == 1, s.corePending == nil
		}}
}

func c3PositiveStore() c3Store {
	op := strings.Repeat("b", 32)
	cand := strings.Repeat("1", 32)
	base := positiveSchemaStateFile{Version: corePositiveVersion, Profiles: map[string]PositiveSchemaProfileVersion{}, VersionsByOperation: map[string][]string{},
		Deployments: map[string]PositiveSchemaDeployment{}, Exceptions: map[string]PositiveSchemaException{}}
	clone := func(v positiveSchemaStateFile) positiveSchemaStateFile {
		v.Profiles, v.VersionsByOperation = cloneMap(v.Profiles), cloneMap(v.VersionsByOperation)
		v.Deployments, v.Exceptions = cloneMap(v.Deployments), cloneMap(v.Exceptions)
		return v
	}
	result := clone(base)
	id := positiveSchemaProfileID(op, 1)
	result.Profiles[id] = PositiveSchemaProfileVersion{ID: id, OperationID: op, CandidateID: cand, CandidateVersion: 1, Version: 1,
		Fields: []PositiveSchemaField{{Path: "name", Location: "body", AllowedTypes: []string{"string"}}}, UnknownFields: "allow",
		CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	result.VersionsByOperation[op] = []string{id}
	conv := func(c c3Pend) corePositivePending {
		return corePositivePending{Kind: c.Kind, Phase: c.Phase, Actor: c.Actor, IntentID: c.IntentID, BaseSHA: c.BaseSHA, ResultSHA: c.ResultSHA,
			InputSHA: strings.Repeat("c", 64), OperationID: op, CandidateID: cand, CandidateSHA: strings.Repeat("d", 64), Binding: strings.Repeat("e", 64)}
	}
	path := func(e c2Env) string { return apiSecurityStatePath(e.a.srv.configPath, "api-positive-schema.json") }
	return c3Store{family: corePositiveAction, route: "/api/security/schema/enforcement/recovery", kind: "",
		baseSHA: corePositiveStateDigest(base), resultSHA: corePositiveStateDigest(result),
		details: func(c c3Pend) (string, string) { p := conv(c); return p.intentDetail(), p.terminalDetail() },
		write: func(e c2Env, res bool, c c3Pend) error {
			p := conv(c)
			v := clone(base)
			if res {
				v = clone(result)
			}
			v.Pending, v.Saved = &p, time.Now().UTC()
			return atomicWriteJSONMode(path(e), v, true, packageAPIStateMax)
		},
		restart: func(e c2Env) error {
			e.a.srv.positiveSchema = newPositiveSchemaStore()
			return e.a.srv.positiveSchema.load(e.a.srv.configPath)
		},
		disk: func(e c2Env) (string, bool) {
			var v positiveSchemaStateFile
			_ = readJSONIfExists(path(e), &v)
			return corePositiveStateDigest(v), v.Pending != nil
		},
		memory: func(e c2Env) (bool, bool) {
			s := e.a.srv.positiveSchema
			s.mu.Lock()
			defer s.mu.Unlock()
			_, ok := s.profiles[id]
			return ok, s.corePending == nil
		}}
}

func c3SchemaReviewStore() c3Store {
	created := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	baseCand := &SchemaCandidate{ID: strings.Repeat("2", 32), OperationID: strings.Repeat("b", 32), Status: "CANDIDATE", Confidence: 0.9, SampleCount: 20,
		Fields: []SchemaFieldObservation{}, CreatedAt: created, UpdatedAt: created, Version: 1}
	resCand := cloneSchemaCandidate(baseCand)
	resCand.Status = "REVIEWED"
	resCand.Review = &SchemaReviewRecommendation{Recommendation: "approved", Reason: "fixture", ReviewedAt: created, Source: "operator", CandidateVersion: 1}
	state := func(c *SchemaCandidate) schemaStateFile {
		return schemaStateFile{Version: schemaReviewStateVersion, Candidates: []*SchemaCandidate{cloneSchemaCandidate(c)}, Aggregates: []schemaAggregateState{}}
	}
	base, result := state(baseCand), state(resCand)
	conv := func(c c3Pend) schemaReviewPending {
		return schemaReviewPending{Phase: c.Phase, BaseSHA: schemaPreparedDigest(base), CandidateID: baseCand.ID, PriorSHA: c.BaseSHA,
			Decision: "approve", Actor: c.Actor, IntentID: c.IntentID, ResultSHA: c.ResultSHA}
	}
	path := func(e c2Env) string { return apiSecurityStatePath(e.a.srv.configPath, "api-schema.json") }
	return c3Store{family: "api_schema_review", route: "/api/security/schema/recovery",
		baseSHA: investigationHash(cloneSchemaCandidate(baseCand)), resultSHA: investigationHash(cloneSchemaCandidate(resCand)),
		stateBase: schemaPreparedDigest(base), stateResult: schemaPreparedDigest(result), markerBase: schemaPreparedDigest(base),
		details: func(c c3Pend) (string, string) { p := conv(c); return p.intentDetail(), p.terminalDetail() },
		write: func(e c2Env, res bool, c c3Pend) error {
			p := conv(c)
			v := state(baseCand)
			if res {
				v = state(resCand)
			}
			v.Pending, v.Saved = &p, time.Now().UTC()
			return atomicWriteJSONMode(path(e), v, true, packageAPIStateMax)
		},
		restart: func(e c2Env) error { e.a.srv.schema = newSchemaStore(); return e.a.srv.schema.load(e.a.srv.configPath) },
		disk: func(e c2Env) (string, bool) {
			var v schemaStateFile
			_ = readJSONIfExists(path(e), &v)
			return schemaPreparedDigest(v), v.Pending != nil
		},
		memory: func(e c2Env) (bool, bool) {
			s := e.a.srv.schema
			s.mu.RLock()
			defer s.mu.RUnlock()
			c := s.candidates[baseCand.ID]
			return c != nil && c.Status == "REVIEWED", s.pending == nil
		}}
}

func c3ContractImportStore(t *testing.T) c3Store {
	t.Helper()
	roundtrip := func(v contractStateFile) contractStateFile {
		raw, _ := json.Marshal(v)
		var out contractStateFile
		_ = json.Unmarshal(raw, &out)
		return out
	}
	empty := newContractStore()
	empty.mu.Lock()
	base := roundtrip(empty.snapshotLocked())
	// The store's own detached import produces a real, valid result graph.
	doc := `{"openapi":"3.0.3","info":{"title":"fixture","version":"1"},"paths":{"/items":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
	resultRaw, version, err := empty.prepareImportLocked(coreContractRequest{Name: "fixture", Application: "shop", Document: doc})
	empty.mu.Unlock()
	if err != nil {
		t.Fatalf("fixture import: %v", err)
	}
	result := roundtrip(resultRaw)
	conv := func(c c3Pend) contractImportPending {
		return contractImportPending{Kind: "import", Phase: c.Phase, Actor: c.Actor, IntentID: c.IntentID, BaseSHA: c.BaseSHA,
			InputSHA: strings.Repeat("c", 64), ResultSHA: c.ResultSHA, VersionID: version.ID}
	}
	path := func(e c2Env) string { return apiSecurityStatePath(e.a.srv.configPath, "api-contracts.json") }
	return c3Store{family: "api_contract_import", route: "/api/security/contracts/recovery",
		baseSHA: contractStateDigest(base), resultSHA: contractStateDigest(result),
		details: func(c c3Pend) (string, string) { p := conv(c); return p.intentDetail(), p.terminalDetail() },
		write: func(e c2Env, res bool, c c3Pend) error {
			p := conv(c)
			v := roundtrip(base)
			if res {
				v = roundtrip(result)
			}
			v.Pending, v.Saved = &p, time.Now().UTC()
			return atomicWriteJSONMode(path(e), v, true, packageAPIStateMax)
		},
		restart: func(e c2Env) error {
			e.a.srv.contracts = newContractStore()
			return e.a.srv.contracts.load(e.a.srv.configPath)
		},
		disk: func(e c2Env) (string, bool) {
			var v contractStateFile
			_ = readJSONIfExists(path(e), &v)
			return contractStateDigest(v), v.Pending != nil
		},
		memory: func(e c2Env) (bool, bool) {
			s := e.a.srv.contracts
			s.mu.RLock()
			defer s.mu.RUnlock()
			_, ok := s.versions[version.ID]
			return ok, s.pending == nil && !s.importUncertain
		}}
}

// c3AllStores creates every API store, as production main does; the
// observation recovery holds references across all of them.
func c3AllStores(e c2Env) {
	s := e.a.srv
	s.apiOps, s.schema, s.contracts, s.positiveSchema = newAPIOperationStore(), newSchemaStore(), newContractStore(), newPositiveSchemaStore()
	s.identity, s.sequence, s.objectLocators, s.objectRelationships = newAPIIdentityStore(), newSequenceStore(), newObjectLocatorStore(), newObjectRelationshipStore()
	s.bolaCandidates, s.bolaPolicy, s.graphql = newBOLADetectionStore(), newBOLAPolicyStore(), newGraphQLStore()
}

// c3ObservationStore adapts one of the three observation stores; base and
// result are clean typed images built by the store's own code.
func c3ObservationStore(t *testing.T, name, query, kind string, base, result any, restart func(e c2Env) error, memory func(e c2Env) (bool, bool)) c3Store {
	t.Helper()
	cleanBase, err1 := observationCleanImage(name, base)
	cleanResult, err2 := observationCleanImage(name, result)
	if err1 != nil || err2 != nil {
		t.Fatalf("%s fixture images: %v %v", name, err1, err2)
	}
	conv := func(c c3Pend) observationStorePending {
		return observationStorePending{Phase: c.Phase, Actor: c.Actor, IntentID: c.IntentID, Kind: kind, TargetSHA: strings.Repeat("c", 64),
			BaseSHA: c.BaseSHA, ResultSHA: c.ResultSHA, Base: json.RawMessage(cleanBase)}
	}
	return c3Store{family: observationStoreFamily(name), route: "/api/security/investigation/recovery?store=" + query, kind: kind,
		baseSHA: reviewHash(cleanBase), resultSHA: reviewHash(cleanResult), early: "reserved", terminalNeedsResult: true, setup: c3AllStores,
		details: func(c c3Pend) (string, string) { p := conv(c); return p.intentDetail(), p.terminalDetail() },
		write: func(e c2Env, res bool, c c3Pend) error {
			p := conv(c)
			clean := cleanBase
			if res {
				clean = cleanResult
			}
			marked, err := observationMarkedImage(name, clean, &p)
			if err != nil {
				return err
			}
			return writeObservationImage(e.a.srv.configPath, name, marked)
		},
		restart: restart,
		disk: func(e c2Env) (string, bool) {
			raw, err := packageReadState(apiSecurityStatePath(e.a.srv.configPath, name), packageAPIStateMax, false)
			if err != nil {
				return "", false
			}
			clean, _, p, err := decodeObservationImage(name, raw)
			if err != nil {
				return "", p != nil
			}
			return reviewHash(clean), p != nil
		},
		memory: memory}
}

func c3OperationsStore(t *testing.T) c3Store {
	t.Helper()
	ops := newAPIOperationStore()
	op := ops.note("site-a", "a.example.invalid", "GET", "/items", "application/json", "", 200)
	saved := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	base := apiOperationsStateFile{Version: apiOperationsStateVersion, Saved: saved, Ops: ops.snapshot()}
	if _, err := ops.ignore(op.ID, true); err != nil {
		t.Fatal(err)
	}
	result := apiOperationsStateFile{Version: apiOperationsStateVersion, Saved: saved.Add(time.Second), Ops: ops.snapshot()}
	return c3ObservationStore(t, "api-operations.json", "operation", "ignore", base, result,
		func(e c2Env) error {
			e.a.srv.apiOps = newAPIOperationStore()
			return e.a.srv.apiOps.load(e.a.srv.configPath)
		},
		func(e c2Env) (bool, bool) {
			got, ok := e.a.srv.apiOps.get(op.ID)
			e.a.srv.apiOps.saveMu.Lock()
			defer e.a.srv.apiOps.saveMu.Unlock()
			return ok && got.Ignored, e.a.srv.apiOps.pending == nil
		})
}

func c3LocatorStore(t *testing.T) c3Store {
	t.Helper()
	ls := newObjectLocatorStore()
	saved := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	base := objectLocatorStateFile{Version: objectLocatorStateVersion, Saved: saved, Locators: []ObjectLocator{}, Overrides: []ObjectLocatorOverride{}}
	ov, err := ls.upsertOverride(ObjectLocatorOverride{OperationID: strings.Repeat("b", 32), Location: "query", Field: "account_id", Action: objectLocatorOverrideSuppress})
	if err != nil {
		t.Fatal(err)
	}
	result := objectLocatorStateFile{Version: objectLocatorStateVersion, Saved: saved.Add(time.Second), Locators: []ObjectLocator{}, Overrides: []ObjectLocatorOverride{ov}}
	st := c3ObservationStore(t, "api-object-locators.json", "locator", "override_upsert", base, result,
		func(e c2Env) error {
			e.a.srv.objectLocators = newObjectLocatorStore()
			return e.a.srv.objectLocators.load(e.a.srv.configPath)
		},
		func(e c2Env) (bool, bool) {
			s := e.a.srv.objectLocators
			s.saveMu.Lock()
			defer s.saveMu.Unlock()
			s.mu.RLock()
			defer s.mu.RUnlock()
			_, ok := s.overrides[ov.ID]
			return ok, s.pending == nil
		})
	// The store's fingerprint key exists from its first use, before any
	// state file; create it the way the store does.
	st.setup = func(e c2Env) {
		c3AllStores(e)
		if err := e.a.srv.objectLocators.ensureFingerprintKey(e.a.srv.configPath, true); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func c3SequenceStore(t *testing.T) c3Store {
	t.Helper()
	seq := newSequenceStore()
	saved := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	image := func(m SequenceModel, at time.Time) sequenceStateFile {
		return sequenceStateFile{Version: sequenceStateVersion, Saved: at, Sessions: m.Sessions, Transitions: m.Transitions, Workflows: m.Workflows,
			Violations: m.Violations, Exceptions: m.Exceptions, RecentSessions: m.RecentSessions, Controls: m.Controls}
	}
	base := image(seq.snapshot(), saved)
	if _, err := seq.setSequenceMode("site-a", "LEARN", saved); err != nil {
		t.Fatal(err)
	}
	result := image(seq.snapshot(), saved.Add(time.Second))
	st := c3ObservationStore(t, "api-sequence.json", "sequence", "mode", base, result,
		func(e c2Env) error {
			e.a.srv.sequence = newSequenceStore()
			return e.a.srv.sequence.load(e.a.srv.configPath)
		},
		func(e c2Env) (bool, bool) {
			s := e.a.srv.sequence
			s.saveMu.Lock()
			defer s.saveMu.Unlock()
			s.stateMu.Lock()
			defer s.stateMu.Unlock()
			_, ok := s.controls["site-a"]
			return ok, s.pending == nil
		})
	// The correlation key exists from the store's first use.
	st.setup = func(e c2Env) {
		c3AllStores(e)
		if err := e.a.srv.sequence.ensureCorrelationKey(e.a.srv.configPath, true); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func c3BOLAInvestigationStore(t *testing.T) c3Store {
	t.Helper()
	key := strings.Repeat("ab", 20) // 40 hex: BOLA candidate and evidence ID
	evidence := strings.Repeat("9", 64)
	actor := policyReviewActor(identity{user: e052User("d"), role: roleAdmin, method: "oidc_mfa"})
	now := time.Now().UTC().Truncate(time.Second)
	base := bolaPolicyStateFile{Version: bolaPolicyStateVersion, Policies: []BOLAPolicy{}, Reviews: []BOLAEvidenceReview{}}
	row := BOLAEvidenceReview{CandidateID: key, EvidenceKind: "BOLA", EvidenceSHA256: evidence, Reviewer: actor, State: bolaWorkflowAcknowledged,
		ReasonCode: "INVESTIGATING", EvidenceCountAtReview: 1, CandidateLastSeen: now, UpdatedAt: now, ExpiresAt: now.Add(72 * time.Hour)}
	result := bolaPolicyStateFile{Version: bolaPolicyStateVersion, Policies: []BOLAPolicy{}, Reviews: []BOLAEvidenceReview{row}}
	conv := func(c c3Pend) investigationPending {
		// The marker's base is the whole retained image; its result is the
		// exact review row. No prior row: an empty prior revision.
		return investigationPending{Phase: c.Phase, BaseSHA: investigationPreparedDigest(base), Key: key, EvidenceID: key, Kind: "BOLA",
			EvidenceSHA: evidence, State: row.State, Reason: row.ReasonCode, Actor: c.Actor, IntentID: c.IntentID, ResultSHA: investigationHash(row)}
	}
	path := func(e c2Env) string { return apiSecurityStatePath(e.a.srv.configPath, "api-bola-policy.json") }
	return c3Store{family: "api_investigation", route: "/api/security/investigation/recovery",
		baseSHA: investigationPreparedDigest(base), resultSHA: investigationHash(row),
		stateBase: investigationPreparedDigest(base), stateResult: investigationPreparedDigest(result), setup: c3AllStores,
		details: func(c c3Pend) (string, string) { p := conv(c); return p.intentDetail(), p.terminalDetail() },
		write: func(e c2Env, res bool, c c3Pend) error {
			p := conv(c)
			v := base
			if res {
				v = result
			}
			v.Pending, v.Saved = &p, time.Now().UTC()
			return atomicWriteJSONMode(path(e), v, true, packageAPIStateMax)
		},
		restart: func(e c2Env) error {
			e.a.srv.bolaPolicy = newBOLAPolicyStore()
			return e.a.srv.bolaPolicy.load(e.a.srv.configPath)
		},
		disk: func(e c2Env) (string, bool) {
			var v bolaPolicyStateFile
			_ = readJSONIfExists(path(e), &v)
			return investigationPreparedDigest(v), v.Pending != nil
		},
		memory: func(e c2Env) (bool, bool) {
			s := e.a.srv.bolaPolicy
			s.mu.RLock()
			defer s.mu.RUnlock()
			_, ok := s.reviews[key]
			return ok, s.pending == nil
		}}
}

func c3Stores(t *testing.T) []c3Store {
	return []c3Store{c3IdentityStore(), c3GraphQLStore(), c3PositiveStore(), c3SchemaReviewStore(), c3ContractImportStore(t), c3OperationsStore(t), c3LocatorStore(t), c3SequenceStore(t), c3BOLAInvestigationStore(t)}
}

func TestC3StoreCrashRecovery(t *testing.T) {
	for _, store := range c3Stores(t) {
		for _, phase := range []string{"prepared", "published", "terminal"} {
			t.Run(store.family+"/"+phase, func(t *testing.T) { c3CrashJourney(t, store, phase) })
		}
	}
}

func c3CrashJourney(t *testing.T, st c3Store, phase string) {
	e := c2Setup(t)
	actor := policyReviewActor(identity{user: e052User("d"), role: roleAdmin, method: "oidc_mfa"})
	intentID, err := newDeliveryEventID()
	if err != nil {
		t.Fatal(err)
	}
	early := st.early
	if early == "" {
		early = "prepared"
	}
	if st.setup != nil {
		st.setup(e)
	}
	p := c3Pend{Kind: st.kind, Phase: early, Actor: actor, IntentID: intentID, BaseSHA: st.baseSHA, ResultSHA: st.resultSHA}
	intentDetail, terminalDetail := st.details(p)
	if !e.a.audit.addReservedEntry(actor, st.family+".intent", intentDetail, intentID, nil).Durable {
		t.Fatal("intent audit unavailable")
	}
	if phase != "prepared" {
		p.Phase = "published"
	}
	if phase == "terminal" && !e.a.audit.add(actor, st.family+".committed", terminalDetail) {
		t.Fatal("terminal audit unavailable")
	}
	if err := st.write(e, phase != "prepared", p); err != nil {
		t.Fatal(err)
	}
	if err := st.restart(e); err != nil {
		t.Fatalf("restart load refused the crash image: %v", err)
	}
	tok := func() string { return e.tok(t, e052User("d"), roleAdmin) }
	if code, body := e.do(t, tok(), "GET", st.route, nil); code != 200 || !strings.Contains(body, intentID) {
		t.Fatalf("pending marker not visible after restart: %d %s", code, body)
	}
	req := map[string]any{"intent_id": intentID}
	switch phase {
	case "prepared":
		mb := st.markerBase
		if mb == "" {
			mb = p.BaseSHA
		}
		req["accept_prepared_base"], req["base_sha256"] = true, mb
	case "published":
		req["accept_published_state"], req["result_sha256"] = true, p.ResultSHA
	case "terminal":
		if st.terminalNeedsResult {
			req["result_sha256"] = p.ResultSHA
		}
	}
	if phase != "terminal" { // a wrong digest is refused before anything is written
		bad := map[string]any{}
		for k, v := range req {
			bad[k] = v
		}
		key := map[string]string{"prepared": "base_sha256", "published": "result_sha256"}[phase]
		bad[key] = strings.Repeat("f", 64)
		// Refused (409 or 503 depending on the store) with the marker kept.
		if code, body := e.do(t, tok(), "POST", st.route, bad); code != 409 && code != 503 {
			t.Fatalf("wrong digest: %d %s, want a refusal", code, body)
		}
		if _, pending := st.disk(e); !pending {
			t.Fatal("wrong digest cleared the marker")
		}
	}
	code, body := e.do(t, tok(), "POST", st.route, req)
	if code != 200 || !strings.Contains(body, `"reconciled":true`) || !strings.Contains(body, `"replayed":false`) {
		t.Fatalf("recovery: %d %s", code, body)
	}
	stateBase, stateResult := st.stateBase, st.stateResult
	if stateBase == "" {
		stateBase, stateResult = st.baseSHA, st.resultSHA
	}
	want := stateResult
	if phase == "prepared" {
		want = stateBase // canceled: the result is never replayed
	}
	if digest, pending := st.disk(e); pending || digest != want {
		t.Fatalf("disk after recovery: pending=%v proven side=%v", pending, digest == want)
	}
	if hasResult, clean := st.memory(e); !clean || hasResult != (phase != "prepared") {
		t.Fatalf("memory after recovery: clean=%v hasResult=%v", clean, hasResult)
	}
	receipt := map[string]string{"prepared": st.family + "." + early + "_base_canceled", "published": st.family + ".published_state_recovered"}[phase]
	n := 0
	for _, en := range e.a.audit.list(1000) {
		if receipt != "" && en.Action == receipt && strings.Contains(en.Detail, intentID) {
			n++
		}
	}
	if receipt != "" && n != 1 {
		t.Fatalf("recovery receipt count %d, want 1", n)
	}
	if code, _ := e.do(t, tok(), "POST", st.route, req); code == 200 {
		t.Fatal("second recovery accepted")
	}
}

// An orphan intent: audited, but the crash came before any marker reached
// disk. Absence of a marker is not proof the change never ran, so recovery
// must refuse, write no receipt, and leave the store untouched.
func TestC3OrphanIntentIsNeverFabricated(t *testing.T) {
	for _, st := range c3Stores(t) {
		t.Run(st.family, func(t *testing.T) {
			e := c2Setup(t)
			actor := policyReviewActor(identity{user: e052User("d"), role: roleAdmin, method: "oidc_mfa"})
			intentID, _ := newDeliveryEventID()
			if st.setup != nil {
				st.setup(e)
			}
			p := c3Pend{Kind: st.kind, Phase: "prepared", Actor: actor, IntentID: intentID, BaseSHA: st.baseSHA, ResultSHA: st.resultSHA}
			intentDetail, _ := st.details(p)
			if !e.a.audit.addReservedEntry(actor, st.family+".intent", intentDetail, intentID, nil).Durable {
				t.Fatal("intent audit unavailable")
			}
			if err := st.restart(e); err != nil { // nothing on disk
				t.Fatal(err)
			}
			tok := func() string { return e.tok(t, e052User("d"), roleAdmin) }
			if code, body := e.do(t, tok(), "GET", st.route, nil); code != 200 || strings.Contains(body, intentID) {
				t.Fatalf("orphan shown as a recoverable marker: %d %s", code, body)
			}
			before := len(e.a.audit.list(1000))
			for _, req := range []map[string]any{
				{"intent_id": intentID, "accept_prepared_base": true, "base_sha256": p.BaseSHA},
				{"intent_id": intentID, "accept_published_state": true, "result_sha256": p.ResultSHA},
			} {
				if code, body := e.do(t, tok(), "POST", st.route, req); code == 200 {
					t.Fatalf("orphan intent reconciled without a marker: %s", body)
				}
			}
			for _, en := range e.a.audit.list(1000)[before:] {
				if strings.Contains(en.Detail, intentID) {
					t.Fatalf("receipt fabricated for an orphan intent: %s %s", en.Action, en.Detail)
				}
			}
			if hasResult, clean := st.memory(e); hasResult || !clean {
				t.Fatal("store changed by an orphan recovery attempt")
			}
		})
	}
}

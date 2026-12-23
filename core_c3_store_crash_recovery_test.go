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

func c3Stores(t *testing.T) []c3Store {
	return []c3Store{c3IdentityStore(), c3GraphQLStore(), c3PositiveStore(), c3SchemaReviewStore(), c3ContractImportStore(t)}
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
	p := c3Pend{Kind: st.kind, Phase: "prepared", Actor: actor, IntentID: intentID, BaseSHA: st.baseSHA, ResultSHA: st.resultSHA}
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
	receipt := map[string]string{"prepared": st.family + ".prepared_base_canceled", "published": st.family + ".published_state_recovered"}[phase]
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

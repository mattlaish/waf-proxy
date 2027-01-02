package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Cross-store consistency (owner decision 2027-01-02: prove, do not make
// atomic). The periodic save writes the 11 API store files one by one, so a
// crash part way leaves some files one save older than others. This test
// builds two real generations, where the newer one adds decisions that refer
// to data only the newer operations file has, then restarts from every one of
// the 2^11 old/new mixes and checks that the stores load, keep every decision
// (held until the data it refers to is seen), save again without a fence, and
// end with a consistent manifest.

type apiStateSet struct {
	ops           *apiOperationStore
	schema        *schemaStore
	contracts     *contractStore
	positive      *positiveSchemaStore
	identity      *apiIdentityStore
	sequence      *sequenceStore
	locators      *objectLocatorStore
	relationships *objectRelationshipStore
	bolaCand      *bolaDetectionStore
	bolaPolicy    *bolaPolicyStore
	graphql       *graphqlStore
}

func newAPIStateSet() *apiStateSet {
	s := &apiStateSet{newAPIOperationStore(), newSchemaStore(), newContractStore(), newPositiveSchemaStore(), newAPIIdentityStore(),
		newSequenceStore(), newObjectLocatorStore(), newObjectRelationshipStore(), newBOLADetectionStore(), newBOLAPolicyStore(), newGraphQLStore()}
	// Wired as in main.
	s.relationships.locators, s.relationships.detector = s.locators, s.bolaCand
	s.graphql.objectLocators, s.graphql.objectRelationships = s.locators, s.relationships
	return s
}

// load follows main's startup order.
func (s *apiStateSet) load(cfg string) error {
	for _, f := range []func(string) error{s.ops.loadHeld, s.ops.load, s.schema.load, s.contracts.load, s.positive.load, s.identity.load, s.sequence.load, s.locators.load} {
		if err := f(cfg); err != nil {
			return err
		}
	}
	s.locators.refreshContractSources(s.contracts)
	for _, f := range []func(string) error{s.relationships.load, s.bolaCand.load, s.bolaPolicy.load, s.graphql.load} {
		if err := f(cfg); err != nil {
			return err
		}
	}
	return nil
}

func (s *apiStateSet) save(cfg string) error {
	for _, item := range apiStateSaveItems(s.ops, s.schema, s.contracts, s.positive, s.identity, s.sequence, s.locators, s.relationships, s.bolaCand, s.bolaPolicy, s.graphql) {
		if err := item.save(cfg); err != nil {
			return err
		}
	}
	_, err := writeAPIStateManifest(cfg)
	return err
}

func (s *apiStateSet) keys(t *testing.T, cfg string) {
	t.Helper()
	if err := s.locators.ensureFingerprintKey(cfg, true); err != nil {
		t.Fatal(err)
	}
	if err := s.sequence.ensureCorrelationKey(cfg, true); err != nil {
		t.Fatal(err)
	}
	if err := s.relationships.ensureKey(cfg, true); err != nil {
		t.Fatal(err)
	}
}

func (s *apiStateSet) addIssuer(t *testing.T, id string) {
	t.Helper()
	st := s.identity
	st.mu.Lock()
	defer st.mu.Unlock()
	v := st.coreSnapshotLocked()
	v.Issuers[id] = JWTIssuerConfig{ID: id, Name: id, Issuer: "https://" + id + ".example.invalid", JWKSURL: "https://" + id + ".example.invalid/jwks", Enabled: true}
	v = cloneCoreIdentity(v)
	if err := validateCoreIdentityState(v); err != nil {
		t.Fatal(err)
	}
	st.coreAdoptLocked(v)
}

func (s *apiStateSet) addDecisions(t *testing.T, op apiOperation, now time.Time) {
	t.Helper()
	if _, err := s.locators.upsertOverride(ObjectLocatorOverride{OperationID: op.ID, Location: "query", Field: "account_id", Action: objectLocatorOverrideSuppress}); err != nil {
		t.Fatal(err)
	}
	pol := BOLAPolicy{ID: bolaPolicyID(op.ID, "", "", "HIGH"), OperationID: op.ID, MinConfidence: "HIGH", Action: bolaPolicyActionReview, Enabled: true, CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}
	if !validBOLAPolicy(pol, now) {
		t.Fatal("fixture BOLA policy invalid")
	}
	s.bolaPolicy.mu.Lock()
	s.bolaPolicy.policies[pol.ID] = &pol
	s.bolaPolicy.mu.Unlock()
}

func (s *apiStateSet) observe(method, path string) apiOperation {
	op := s.ops.note("site-a", "a.example", method, path, "application/json", "none", 200)
	samples := []schemaFieldSample{{Path: "account_id", Location: "query", Type: "string"}}
	s.schema.note(op, samples)
	s.locators.noteObservation(op, samples)
	return op
}

func (s *apiStateSet) graphqlPolicies() int {
	s.graphql.mu.Lock()
	defer s.graphql.mu.Unlock()
	return len(s.graphql.policies)
}

func (s *apiStateSet) counts() (ops, overrides, policies, issuers int) {
	ops = len(s.ops.snapshot())
	s.locators.mu.RLock()
	overrides = len(s.locators.overrides)
	s.locators.mu.RUnlock()
	s.bolaPolicy.mu.RLock()
	policies = len(s.bolaPolicy.policies)
	s.bolaPolicy.mu.RUnlock()
	s.identity.mu.Lock()
	issuers = len(s.identity.issuers)
	s.identity.mu.Unlock()
	return
}

func apiStateFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, name := range apiStateManifestTrackedNames() {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out[name] = b
	}
	return out
}

func TestAPIStateMixedSetsLoadAndRecover(t *testing.T) {
	src := t.TempDir()
	cfg := filepath.Join(src, "config.json")
	gen := newAPIStateSet()
	gen.keys(t, cfg)
	if err := gen.load(cfg); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)

	// Generation A: one operation, its decisions, an issuer, a sequence mode.
	op1 := gen.observe("GET", "/accounts/1")
	gen.addDecisions(t, op1, now)
	gen.addIssuer(t, "issuer-a")
	if _, err := gen.sequence.setSequenceMode("site-a", "LEARN", now); err != nil {
		t.Fatal(err)
	}
	if err := gen.save(cfg); err != nil {
		t.Fatal(err)
	}
	genA := apiStateFiles(t, src)
	manifestA, _ := os.ReadFile(filepath.Join(src, apiStateManifestName))

	// Generation B: a second operation with decisions that only make sense
	// with B's operations file, a decision on A's operation, more settings.
	op2 := gen.observe("POST", "/transfers")
	gen.addDecisions(t, op2, now)
	if _, err := gen.ops.ignore(op1.ID, true); err != nil {
		t.Fatal(err)
	}
	gen.addIssuer(t, "issuer-b")
	if _, err := gen.contracts.importDocument("payments", "checkout", api3TestDocV1); err != nil {
		t.Fatal(err)
	}
	gc, err := gen.graphql.upsertSchemaContract("pilot", op2.ID, `type Query { viewer: User } type User { id: ID! name: String }`, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gen.graphql.upsertPolicy(GraphQLPolicy{EndpointOperationID: op2.ID, SchemaContractID: gc.ID, MaxDepth: 2, MaxComplexity: 3, BlockStatus: 422}, "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := gen.sequence.setSequenceMode("site-b", "LEARN", now); err != nil {
		t.Fatal(err)
	}
	if err := gen.save(cfg); err != nil {
		t.Fatal(err)
	}
	genB := apiStateFiles(t, src)
	manifestB, _ := os.ReadFile(filepath.Join(src, apiStateManifestName))

	names := apiStateManifestTrackedNames()
	if len(names) != 11 {
		t.Fatalf("tracked stores: %d", len(names))
	}
	var differ []string
	for _, n := range names {
		if !bytes.Equal(genA[n], genB[n]) {
			differ = append(differ, n)
		}
	}
	// The stores this fixture changes must really differ between generations.
	for _, n := range []string{"api-operations.json", "api-schema.json", "api-object-locators.json", "api-bola-policy.json", "api-identity.json", "api-sequence.json", "api-contracts.json", "api-graphql.json"} {
		if !slices.Contains(differ, n) {
			t.Fatalf("%s did not change between generations", n)
		}
	}
	keys, _ := filepath.Glob(filepath.Join(src, "api-*.key"))
	if len(keys) != 3 {
		t.Fatalf("key files: %v", keys)
	}

	for _, mask := range apiStateMixMasks(len(names)) {
		dir := t.TempDir()
		mixed := filepath.Join(dir, "config.json")
		for _, k := range keys {
			b, _ := os.ReadFile(k)
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(k)), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var fromA []string
		for i, n := range names {
			b := genB[n]
			if mask&(1<<i) == 0 {
				b = genA[n]
				if slices.Contains(differ, n) {
					fromA = append(fromA, n)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, n), b, 0o640); err != nil {
				t.Fatal(err)
			}
		}
		// A crash after some of B's files: B's manifest was never written,
		// so A's manifest is the one on disk, and the B files are reported.
		if err := os.WriteFile(filepath.Join(dir, apiStateManifestName), manifestA, 0o640); err != nil {
			t.Fatal(err)
		}
		rep, err := verifyAPIStateManifest(mixed)
		if err != nil {
			t.Fatalf("mask %d: manifest: %v", mask, err)
		}
		var fromB []string
		for _, n := range differ {
			if !slices.Contains(fromA, n) {
				fromB = append(fromB, n)
			}
		}
		if !slices.Equal(rep.Mismatched, fromB) || rep.Consistent != (len(fromB) == 0) {
			t.Fatalf("mask %d: manifest report %+v, want mismatched %v", mask, rep, fromB)
		}

		st := newAPIStateSet()
		if err := st.load(mixed); err != nil {
			t.Fatalf("mask %d (old: %v): load: %v", mask, fromA, err)
		}
		// Every decision is kept, whether or not its operation is present.
		ops, overrides, policies, issuers := st.counts()
		wantOps, wantOverrides, wantPolicies, wantIssuers := 2, 2, 2, 2
		if slices.Contains(fromA, "api-operations.json") {
			wantOps = 1
		}
		if slices.Contains(fromA, "api-object-locators.json") {
			wantOverrides = 1
		}
		if slices.Contains(fromA, "api-bola-policy.json") {
			wantPolicies = 1
		}
		if slices.Contains(fromA, "api-identity.json") {
			wantIssuers = 1
		}
		wantGraphQL := 1
		if slices.Contains(fromA, "api-graphql.json") {
			wantGraphQL = 0
		}
		if got := st.graphqlPolicies(); got != wantGraphQL {
			t.Fatalf("mask %d (old: %v): graphql policies=%d", mask, fromA, got)
		}
		if ops != wantOps || overrides != wantOverrides || policies != wantPolicies || issuers != wantIssuers {
			t.Fatalf("mask %d (old: %v): ops=%d overrides=%d policies=%d issuers=%d", mask, fromA, ops, overrides, policies, issuers)
		}
		// The next periodic save succeeds (no store fenced) and settles the set.
		if err := st.save(mixed); err != nil {
			t.Fatalf("mask %d (old: %v): save after restart: %v", mask, fromA, err)
		}
		if rep, err := verifyAPIStateManifest(mixed); err != nil || !rep.Consistent {
			t.Fatalf("mask %d: manifest after save: %+v %v", mask, rep, err)
		}
		// Traffic for an operation the older operations file lacks recreates
		// it, and its held decisions then apply to it.
		if wantOps == 1 {
			op := st.observe("POST", "/transfers")
			if op.ID != op2.ID {
				t.Fatalf("mask %d: operation identity changed: %s != %s", mask, op.ID, op2.ID)
			}
		}
	}
	_ = manifestB
}

// apiStateMixMasks picks which mixes to test (bit i set: file i is from the
// newer generation). Always: every point a crash inside one save cycle can
// leave, in both directions of the save order, every single-file swap, and a
// fixed pseudo-random sample. WAF_API_STATE_EXHAUSTIVE=1 tests all 2^n.
func apiStateMixMasks(n int) []int {
	all := 1<<n - 1
	if os.Getenv("WAF_API_STATE_EXHAUSTIVE") == "1" {
		out := make([]int, 0, all+1)
		for m := 0; m <= all; m++ {
			out = append(out, m)
		}
		return out
	}
	seen := map[int]bool{}
	var out []int
	add := func(m int) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	names := apiStateManifestTrackedNames()
	order := map[string]int{}
	for i, n := range names {
		order[n] = i
	}
	// The save cycle writes in apiStateSaveItems order; map it to file bits.
	fileOf := map[string]string{"operation": "api-operations.json", "schema": "api-schema.json", "contract": "api-contracts.json",
		"positive_schema": "api-positive-schema.json", "identity": "api-identity.json", "sequence": "api-sequence.json",
		"object_locator": "api-object-locators.json", "object_relationship": "api-object-relationships.json",
		"bola_candidate": "api-bola-candidates.json", "bola_policy": "api-bola-policy.json", "graphql": "api-graphql.json"}
	prefix := 0
	add(0)
	for _, item := range apiStateSaveItems(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil) {
		prefix |= 1 << order[fileOf[item.name]]
		add(prefix)
		add(all &^ prefix)
	}
	for i := 0; i < n; i++ {
		add(1 << i)
		add(all &^ (1 << i))
	}
	x := uint32(2027)
	for len(out) < 240 {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		add(int(x) & all)
	}
	return out
}

func TestAPIStateStartupCheckReportsMixedSet(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	now := time.Now()
	if st := checkAPIStateAtStartup(cfg, now); st.MixedSet || st.Error != "" || st.Report.Present {
		t.Fatalf("empty directory: %+v", st)
	}
	set := newAPIStateSet()
	set.keys(t, cfg)
	if err := set.load(cfg); err != nil {
		t.Fatal(err)
	}
	set.observe("GET", "/a")
	if err := set.save(cfg); err != nil {
		t.Fatal(err)
	}
	if st := checkAPIStateAtStartup(cfg, now); st.MixedSet || !st.Report.Present {
		t.Fatalf("settled set: %+v", st)
	}
	// One store saved again after the manifest, as a crash mid-cycle leaves it.
	set.observe("GET", "/b")
	beginAPIStateSaveCycle(cfg) // the cycle starts, one store is written, then the crash
	t.Cleanup(func() {
		apiManifestMu.Lock()
		delete(apiManifestUnsettled, filepath.Clean(dir))
		apiManifestMu.Unlock()
	})
	if err := set.ops.save(cfg); err != nil {
		t.Fatal(err)
	}
	st := checkAPIStateAtStartup(cfg, now)
	if !st.MixedSet || !slices.Equal(st.Report.Mismatched, []string{"api-operations.json"}) {
		t.Fatalf("mixed set: %+v", st)
	}
	if d := st.detail(); !strings.Contains(d, "api-operations.json") || strings.Contains(d, "/b") {
		t.Fatalf("detail: %q", d)
	}
	// Startup records a mixed set in the audit log and the status.
	src, err := os.ReadFile("main.go")
	if err != nil || !strings.Contains(string(src), `"api_state.mixed_set_detected", apiStart.detail()`) || !strings.Contains(string(src), "s.apiStateStartup = &apiStart") {
		t.Fatal("startup no longer records a mixed API state set")
	}
}

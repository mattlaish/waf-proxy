package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"unicode/utf8"
)

const packageAPIStateMax = 32 << 20

// The same persisted Go types and version constants used by the live loaders.
// This is format compatibility, not a proof of every cross-store invariant.
func packageAPIStateTypes() map[string]struct {
	value   any
	version int
	key     string
} {
	return map[string]struct {
		value   any
		version int
		key     string
	}{
		"sitemap.json":                  {&siteMapsFile{}, -1, ""},
		"api-operations.json":           {&apiOperationsStateFile{}, apiOperationsPendingVersion, ""},
		"api-schema.json":               {&schemaStateFile{}, schemaReviewStateVersion, ""},
		"api-contracts.json":            {&contractStateFile{}, contractReviewStateVersion, ""},
		"api-positive-schema.json":      {&positiveSchemaStateFile{}, corePositiveVersion, ""},
		"api-identity.json":             {&apiIdentityStateFile{}, coreIdentityVersion, ""},
		"api-sequence.json":             {&sequenceStateFile{}, sequencePendingVersion, "api-sequence.key"},
		"api-object-locators.json":      {&objectLocatorStateFile{}, objectLocatorPendingVersion, "api-object-locator.key"},
		"api-object-relationships.json": {&objectRelationshipStateFile{}, objectRelationshipStateVersion, "api-object-relationship.key"},
		"api-bola-candidates.json":      {&bolaCandidateStateFile{}, bolaCandidateStateVersion, ""},
		"api-bola-policy.json":          {&bolaPolicyStateFile{}, bolaPolicyHistoryPendingVersion, ""},
		"api-graphql.json":              {&graphqlStateFile{}, graphqlStateVersion, ""},
		"api-state-manifest.json":       {&apiStateManifest{}, apiStateManifestVersion, ""},
	}
}

// Reject duplicate object keys and excessive nesting before typed decoding.
func packageJSONValue(d *json.Decoder, depth int) error {
	if depth > 128 {
		return errors.New("state nesting limit")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return e
			}
			s, ok := k.(string)
			if !ok || seen[s] {
				return errors.New("duplicate state key")
			}
			seen[s] = true
			if e = packageJSONValue(d, depth+1); e != nil {
				return e
			}
		}
		_, err = d.Token()
		return err
	case json.Delim('['):
		for d.More() {
			if err = packageJSONValue(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	return nil
}

func packageReadState(path string, limit int64, key bool) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || !deliverySingleLink(st) || st.Mode().Perm()&0022 != 0 || st.Size() <= 0 || st.Size() > limit || (key && st.Mode().Perm() != 0600) {
		return nil, errors.New("unsafe state file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	got, err := f.Stat()
	if err != nil || !os.SameFile(st, got) {
		return nil, errors.New("state identity changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != st.Size() {
		return nil, errors.New("state read changed")
	}
	end, err := f.Stat()
	last, e := os.Lstat(path)
	if err != nil || e != nil || !os.SameFile(st, end) || !os.SameFile(st, last) || end.Size() != st.Size() || end.ModTime() != st.ModTime() || last.Size() != st.Size() || last.ModTime() != st.ModTime() {
		return nil, errors.New("state changed")
	}
	return b, nil
}

func packageDecodeAPIState(name string, raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid UTF-8 state")
	}
	spec, ok := packageAPIStateTypes()[name]
	if !ok {
		return errors.New("unknown state kind")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := packageJSONValue(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing state JSON")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj) == 0 {
		return errors.New("state object required")
	}
	for k := range obj {
		if strings.EqualFold(k, "version") && k != "version" {
			return errors.New("noncanonical version key")
		}
	}
	if v, exists := obj["version"]; exists {
		var n int
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) || json.Unmarshal(v, &n) != nil || spec.version < 0 || n < 0 || n > spec.version {
			return errors.New("unsupported state version")
		}
	}
	// Enforce canonical top-level fields and required payload members. Legacy
	// only exempts the version and saved envelope; never infer missing data.
	typ := reflect.TypeOf(spec.value).Elem()
	fields := map[string]bool{}
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")
		fields[tag[0]] = true
		if tag[0] != "version" && tag[0] != "saved" && (len(tag) == 1 || tag[1] != "omitempty") {
			if _, ok := obj[tag[0]]; !ok {
				return errors.New("missing state payload field")
			}
		}
	}
	for k := range obj {
		if !fields[k] {
			return errors.New("unknown state envelope field")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(spec.value); err != nil {
		return err
	}
	if v, ok := spec.value.(*apiOperationsStateFile); ok {
		if err := validateObservationStorePending(name, v.Version, v.Pending, *v); err != nil {
			return err
		}
		_, err := capturedOperationMethods(*v)
		return err
	}
	if v, ok := spec.value.(*sequenceStateFile); ok {
		return validateObservationStorePending(name, v.Version, v.Pending, *v)
	}
	if v, ok := spec.value.(*objectLocatorStateFile); ok {
		if err := validateRetainedLocatorRows(*v); err != nil {
			return err
		}
		return validateObservationStorePending(name, v.Version, v.Pending, *v)
	}
	if v, ok := spec.value.(*bolaPolicyStateFile); ok {
		if err := validateCapturedInvestigationKeys(*v); err != nil {
			return err
		}
		return validateInvestigationPending(*v)
	}
	if v, ok := spec.value.(*contractStateFile); ok {
		if err := validateContractV3State(*v); err != nil {
			return err
		}
		return validateContractImportPending(*v)
	}
	if v, ok := spec.value.(*graphqlStateFile); ok {
		if v.Pending != nil && !exactScopeFields(obj["pending"], "kind", "phase", "actor", "intent_id", "base_sha256", "input_sha256", "result_sha256", "endpoint_operation_id", "site_binding_sha256") {
			return errors.New("noncanonical GraphQL pending marker")
		}
		return validateCoreGraphQLPending(*v)
	}
	if v, ok := spec.value.(*apiIdentityStateFile); ok {
		if v.Version != coreIdentityVersion {
			if v.Pending != nil {
				return errInvestigationUncertain
			}
			return nil
		}
		if v.Pending != nil && !exactScopeFields(obj["pending"], "kind", "phase", "actor", "intent_id", "base_sha256", "input_sha256", "result_sha256", "endpoint_operation_id", "site_binding_sha256") {
			return errors.New("noncanonical identity marker")
		}
		return validateCoreIdentityState(*v)
	}
	if v, ok := spec.value.(*positiveSchemaStateFile); ok {
		if v.Version != corePositiveVersion {
			if v.Pending != nil {
				return errInvestigationUncertain
			}
			return nil
		}
		if v.Pending != nil {
			keys := []string{"phase", "actor", "intent_id", "base_sha256", "input_sha256", "result_sha256", "operation_id", "candidate_id", "candidate_sha256", "site_binding_sha256"}
			if v.Pending.Kind != "" {
				keys = append(keys, "kind")
			}
			if !exactScopeFields(obj["pending"], keys...) {
				return errors.New("noncanonical positive schema marker")
			}
		}
		return validateCorePositiveState(*v)
	}
	if v, ok := spec.value.(*schemaStateFile); ok {
		return validateSchemaReviewPending(*v)
	}
	return nil
}

// No loader, key generator, autosave or service is invoked by this checker.
// A /proc/self/fd directory path may be supplied by the offline parent.
// Captured schema rows are keyed by candidate, operation and field in the
// existing loader. Refuse images that would silently collapse distinct rows.
func validateCapturedSchemaKeys(v schemaStateFile) error {
	candidates := map[string]bool{}
	aggregates := map[string]bool{}
	for _, c := range v.Candidates {
		if c == nil || c.ID == "" || c.OperationID == "" || candidates[c.ID] {
			return errors.New("schema candidate identity refused")
		}
		candidates[c.ID] = true
	}
	for _, a := range v.Aggregates {
		if a.OperationID == "" || aggregates[a.OperationID] {
			return errors.New("schema aggregate identity refused")
		}
		aggregates[a.OperationID] = true
		fields := map[string]bool{}
		for _, f := range a.Fields {
			k := f.Location + "|" + f.Path
			if fields[k] {
				return errors.New("schema aggregate field identity refused")
			}
			fields[k] = true
		}
	}
	return nil
}

func validateCapturedInvestigationKeys(v bolaPolicyStateFile) error {
	if validateBOLAPolicyHistory(v.PolicyHistory) != nil {
		return errors.New("investigation policy history refused")
	}
	policies, reviews := map[string]bool{}, map[string]bool{}
	if len(v.Policies) > bolaPolicyMaxRules || len(v.Reviews) > bolaReviewMaxRecords {
		return errors.New("investigation capacity refused")
	}
	for _, p := range v.Policies {
		if policies[p.ID] || !validBOLAPolicy(p, p.UpdatedAt) || bolaPolicyID(p.OperationID, p.LocatorID, p.CandidateType, p.MinConfidence) != p.ID {
			return errors.New("investigation policy identity refused")
		}
		policies[p.ID] = true
	}
	for _, r := range v.Reviews {
		if reviews[r.CandidateID] || !validBOLAEvidenceReview(r, r.UpdatedAt) {
			return errors.New("investigation review identity refused")
		}
		reviews[r.CandidateID] = true
	}
	return nil
}

// Existing contract matching requires method agreement. Check captured
// observations when present, without treating expired/missing observations
// as authoritative evidence of deletion or rebuilding historical bindings.
func capturedOperationMethods(v apiOperationsStateFile) (map[string]string, error) {
	methods := make(map[string]string, len(v.Ops))
	for _, op := range v.Ops {
		if op.DiscoveryPath != "" && ((v.Version != apiOperationsStateVersion && v.Version != apiOperationsPendingVersion) || op.ID == "" || op.Fingerprint == "" || !validOperationDiscoveryPath(op)) {
			return nil, errors.New("captured discovery identity refused")
		}
		id := retainedOperationIdentity(op)
		if op.ID != "" && op.ID != id {
			return nil, errors.New("captured operation identity disagrees with site/method/path")
		}
		if op.Fingerprint != "" && op.Fingerprint != operationFingerprint(op.Method, op.Path) {
			return nil, errors.New("captured operation fingerprint disagrees with method/path")
		}
		if _, ok := methods[id]; ok {
			return nil, errors.New("captured operation identity collision")
		}
		methods[id] = op.Method
	}
	return methods, nil
}
func validateCapturedContractBindings(v contractStateFile, observed map[string]string) error {
	for version, rows := range v.Bindings {
		ops := map[string]ContractOperation{}
		for _, op := range v.Operations[version] {
			ops[op.ID] = op
		}
		for _, row := range rows {
			op, ok := ops[row.ContractOperationID]
			if !ok || row.Method != op.Method || row.Path != op.Path {
				return errors.New("captured contract binding identity refused")
			}
			if method, ok := observed[row.APIOperationID]; row.APIOperationID != "" && ok && !strings.EqualFold(method, row.Method) {
				return errors.New("captured contract observation method conflict")
			}
		}
	}
	return nil
}

// Captured rows must not silently replace other rows when the existing
// loaders rebuild their maps. Check only the actual map identities, not
// wall-clock expiry, historical observation references or new policy rules.
func uniqueCapturedKeys[T any, K comparable](rows []T, key func(T) K) bool {
	seen := make(map[K]struct{}, len(rows))
	for _, row := range rows {
		k := key(row)
		if _, exists := seen[k]; exists {
			return false
		}
		seen[k] = struct{}{}
	}
	return true
}

func uniqueCapturedSiteTree(n nodeJSON) bool {
	// Retain the conservative case-folded collision restriction for existing
	// maintenance compatibility, including predecessors that folded restored
	// names. The current loader preserves exact case-sensitive path keys.
	if !uniqueCapturedKeys(n.Children, func(v nodeJSON) string { return strings.ToLower(v.Name) }) {
		return false
	}
	for _, child := range n.Children {
		if !uniqueCapturedSiteTree(child) {
			return false
		}
	}
	return true
}

func validateCapturedMapIdentities(name string, raw []byte) error {
	refused := errors.New("captured state map identity collision")
	switch name {
	case "sitemap.json":
		var v siteMapsFile
		if json.Unmarshal(raw, &v) != nil || !uniqueCapturedKeys(v.Sites, func(r siteMapJSON) string { return r.Site }) {
			return refused
		}
		for _, site := range v.Sites {
			if !uniqueCapturedSiteTree(site.Tree) {
				return refused
			}
		}
	case "api-sequence.json":
		var v sequenceStateFile
		if json.Unmarshal(raw, &v) != nil ||
			!uniqueCapturedKeys(v.Sessions, func(r SequenceSession) string { return r.Key }) ||
			!uniqueCapturedKeys(v.Workflows, func(r SequenceWorkflowModel) string { return r.ID }) ||
			!uniqueCapturedKeys(v.Exceptions, func(r SequenceException) string { return r.ID }) ||
			!uniqueCapturedKeys(v.Controls, func(r SequenceSiteControl) string { return r.Site }) {
			return refused
		}
		if v.Version == 1 {
			// The existing v1 migration rekeys transitions by site and endpoints;
			// the old ID is not the effective map key in that migration.
			type legacyEdge struct{ site, from, to string }
			if !uniqueCapturedKeys(v.Transitions, func(r SequenceTransition) legacyEdge {
				return legacyEdge{r.Site, r.FromOperationID, r.ToOperationID}
			}) {
				return refused
			}
		} else if !uniqueCapturedKeys(v.Transitions, func(r SequenceTransition) string { return r.ID }) {
			return refused
		}
		for _, w := range v.Workflows {
			key := func(r SequenceWorkflowOperation) string { return r.OperationID }
			if !uniqueCapturedKeys(w.EntryOperations, key) || !uniqueCapturedKeys(w.TerminalOperations, key) {
				return refused
			}
		}
	case "api-object-locators.json":
		var v objectLocatorStateFile
		if json.Unmarshal(raw, &v) != nil ||
			!uniqueCapturedKeys(v.Locators, func(r ObjectLocator) string { return r.ID }) ||
			!uniqueCapturedKeys(v.Overrides, func(r ObjectLocatorOverride) string { return r.ID }) {
			return refused
		}
	case "api-object-relationships.json":
		var v objectRelationshipStateFile
		if json.Unmarshal(raw, &v) != nil || !uniqueCapturedKeys(v.Relationships, func(r IdentityObjectRelationship) string { return r.ID }) {
			return refused
		}
	case "api-bola-candidates.json":
		var v bolaCandidateStateFile
		if json.Unmarshal(raw, &v) != nil || !uniqueCapturedKeys(v.Candidates, func(r BOLACandidate) string { return r.ID }) {
			return refused
		}
	}
	return nil
}

func verifyPackageAPIStateDir(dir string) error { return verifyAPIStateDir(dir, false) }

// Live startup can load a valid pending marker in a fenced store so a named
// administrator can reconcile it. Offline target/restore admission stays strict.
func verifyAPIStateDir(dir string, allowPending bool) error {
	if _, err := os.Lstat(filepath.Join(dir, restoreHoldName)); !os.IsNotExist(err) {
		return errRestoreHold
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, ".api-") && strings.Contains(n, ".tmp-") || strings.HasPrefix(n, ".sitemap.json.tmp-") {
			return errors.New("incomplete API state write")
		}
	}
	total := 0
	var observed map[string]string
	var contracts *contractStateFile
	captured := map[string]string{}
	for name, spec := range packageAPIStateTypes() {
		raw, e := packageReadState(filepath.Join(dir, name), packageAPIStateMax, false)
		if os.IsNotExist(e) {
			captured[name] = ""
			continue
		}
		if e != nil || packageDecodeAPIState(name, raw) != nil {
			return fmt.Errorf("API state refused: %s", name)
		}
		captured[name] = reviewHash(raw)
		if !allowPending && observationStoreFamily(name) != "" {
			var envelope struct {
				Pending *observationStorePending `json:"pending"`
			}
			if json.Unmarshal(raw, &envelope) != nil || envelope.Pending != nil {
				return errors.New("observation store recovery pending; replacement refused")
			}
		}
		if !allowPending {
			if e := validateCapturedMapIdentities(name, raw); e != nil {
				return fmt.Errorf("API state refused: %s: %w", name, e)
			}
		}
		if !allowPending && name == "api-operations.json" {
			var v apiOperationsStateFile
			if json.Unmarshal(raw, &v) != nil {
				return errors.New("captured operation state refused")
			}
			observed, e = capturedOperationMethods(v)
			if e != nil {
				return e
			}
		}
		if name == "api-bola-policy.json" {
			var v bolaPolicyStateFile
			if json.Unmarshal(raw, &v) != nil || (!allowPending && v.Pending != nil) {
				return errors.New("investigation recovery pending; replacement refused")
			}
			if !allowPending && validateCapturedInvestigationKeys(v) != nil {
				return errors.New("investigation captured identity graph refused")
			}
		}
		if name == "api-contracts.json" {
			var v contractStateFile
			if json.Unmarshal(raw, &v) != nil || (!allowPending && v.Pending != nil) {
				return errors.New("contract import recovery pending; replacement refused")
			}
			if !allowPending {
				v.Version = contractReviewStateVersion
				v.Contracts = cloneMap(v.Contracts)
				v.Versions = cloneMap(v.Versions)
				v.ContractVersions = cloneStringSliceMap(v.ContractVersions)
				v.Operations = cloneContractOperationsMap(v.Operations)
				v.Bindings = cloneBindingsMap(v.Bindings)
				v.Diffs = cloneDiffsMap(v.Diffs)
				if validateContractV3State(v) != nil {
					return errors.New("contract captured reference graph refused")
				}
				contracts = &v
			}
		}
		if name == "api-graphql.json" {
			var v graphqlStateFile
			if json.Unmarshal(raw, &v) != nil || !allowPending && v.Pending != nil {
				return errors.New("GraphQL authoring recovery pending; replacement refused")
			}
			if !allowPending && validateCoreGraphQLState(v) != nil {
				return errors.New("GraphQL captured reference graph refused")
			}
		}
		if name == "api-identity.json" {
			var v apiIdentityStateFile
			if json.Unmarshal(raw, &v) != nil || !allowPending && v.Pending != nil {
				return errors.New("identity recovery pending; replacement refused")
			}
			if !allowPending {
				// Validate the exact clean captured graph using the current typed
				// validator, not merely the source/target version token.
				v.Version = coreIdentityVersion
				if validateCoreIdentityState(v) != nil {
					return errors.New("identity captured reference graph refused")
				}
			}
		}
		if name == "api-positive-schema.json" {
			var v positiveSchemaStateFile
			if json.Unmarshal(raw, &v) != nil || !allowPending && v.Pending != nil {
				return errors.New("positive schema recovery pending; replacement refused")
			}
			if !allowPending {
				// Validate the exact clean captured graph using the current typed
				// validator, not merely the source/target version token.
				v.Version = corePositiveVersion
				if validateCorePositiveState(v) != nil {
					return errors.New("positive schema captured reference graph refused")
				}
			}
		}
		if name == "api-schema.json" {
			var v schemaStateFile
			if json.Unmarshal(raw, &v) != nil || (!allowPending && v.Pending != nil) {
				return errors.New("schema review recovery pending; replacement refused")
			}
			if !allowPending && validateCapturedSchemaKeys(v) != nil {
				return errors.New("schema captured identity graph refused")
			}
		}
		total += len(raw)
		if total > 128<<20 {
			return errors.New("API state aggregate limit")
		}
		if spec.key != "" {
			key, e := packageReadState(filepath.Join(dir, spec.key), 32, true)
			if e != nil || len(key) != 32 {
				return fmt.Errorf("API state key refused: %s", spec.key)
			}
			captured[spec.key] = reviewHash(key)
		}
	}
	if !allowPending && contracts != nil {
		if err := validateCapturedContractBindings(*contracts, observed); err != nil {
			return err
		}
	}
	// Validate existing keys even before their first state snapshot.
	for _, name := range []string{"api-sequence.key", "api-object-locator.key", "api-object-relationship.key"} {
		key, e := packageReadState(filepath.Join(dir, name), 32, true)
		if !os.IsNotExist(e) && (e != nil || len(key) != 32) {
			return fmt.Errorf("API state key refused: %s", name)
		}
		digest := ""
		if !os.IsNotExist(e) {
			digest = reviewHash(key)
		}
		if prior, ok := captured[name]; ok && prior != digest {
			return errors.New("captured state key changed during validation")
		}
		captured[name] = digest
	}
	if !allowPending {
		// A cooperative offline capture must remain stable across the entire
		// inspection; this is not a transaction or a defense against root ABA.
		for name, digest := range captured {
			key := strings.HasSuffix(name, ".key")
			limit := int64(packageAPIStateMax)
			if key {
				limit = 32
			}
			raw, err := packageReadState(filepath.Join(dir, name), limit, key)
			if digest == "" && os.IsNotExist(err) {
				continue
			}
			if err != nil || digest == "" || reviewHash(raw) != digest {
				return errors.New("captured state inventory changed during validation")
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, restoreHoldName)); !os.IsNotExist(err) {
			return errRestoreHold
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			n := e.Name()
			if strings.HasPrefix(n, ".api-") && strings.Contains(n, ".tmp-") || strings.HasPrefix(n, ".sitemap.json.tmp-") {
				return errors.New("incomplete API state write during validation")
			}
		}
	}
	return nil
}

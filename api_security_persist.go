package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const apiSecurityStateVersion = 1

// Version 2 is restricted to API Operation discovery/effective-path separation.
// The old version-1 loader refuses it rather than silently losing identity.
const apiOperationsStateVersion = 2
const apiOperationsPendingVersion = 3

func validateAPISecurityStateVersion(kind string, version int) error {
	// Version 0 is the pre-versioning legacy form and remains readable for
	// upgrade compatibility. Any future/non-canonical version fails closed so
	// a downgraded binary cannot silently reinterpret newer durable state.
	if version != 0 && version != apiSecurityStateVersion {
		return fmt.Errorf("%s state version %d is unsupported (expected %d or legacy 0)", kind, version, apiSecurityStateVersion)
	}
	return nil
}

type apiOperationsStateFile struct {
	Version int                      `json:"version"`
	Saved   time.Time                `json:"saved"`
	Ops     []apiOperation           `json:"operations"`
	Pending *observationStorePending `json:"pending,omitempty"`
}

type schemaStateFile struct {
	Version    int                    `json:"version"`
	Saved      time.Time              `json:"saved"`
	Candidates []*SchemaCandidate     `json:"candidates"`
	Aggregates []schemaAggregateState `json:"aggregates"`
	Pending    *schemaReviewPending   `json:"pending,omitempty"`
}

type contractStateFile struct {
	Pending          *contractImportPending         `json:"pending,omitempty"`
	Version          int                            `json:"version"`
	Saved            time.Time                      `json:"saved"`
	Contracts        map[string]APIContract         `json:"contracts"`
	Versions         map[string]APIContractVersion  `json:"versions"`
	ContractVersions map[string][]string            `json:"contract_versions"`
	Operations       map[string][]ContractOperation `json:"operations"`
	Bindings         map[string][]OperationBinding  `json:"bindings"`
	Diffs            map[string][]ContractDiff      `json:"diffs"`
}

func apiSecurityStatePath(configPath, name string) string {
	return filepath.Join(filepath.Dir(configPath), name)
}

// Bind the existing key once, before loading durable rows. Later saves must
// use that same key; adopting another on save would mix fingerprint lineages.
// The caller owns its existing keyMu exclusively. No historical key rotation,
// data transformation or external lineage proof is implied.
func bindAPIStateKey(configPath, keyName, stateName string, key *[]byte, bound *bool, startup bool) error {
	path := apiSecurityStatePath(configPath, keyName)
	raw, err := packageReadState(path, 32, true)
	if err == nil {
		if len(raw) != 32 || ((*bound || !startup) && !bytes.Equal(raw, *key)) {
			return errors.New("API state key differs from bound key")
		}
		if !*bound {
			// Also settle a first publication interrupted before its directory sync.
			if err := syncDeliveryDir(filepath.Dir(path)); err != nil {
				return err
			}
			observed, err := packageReadState(path, 32, true)
			if err != nil || !bytes.Equal(observed, raw) {
				return errors.New("API state key changed during binding")
			}
			*key = append((*key)[:0], raw...)
			*bound = true
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	if *bound {
		return errors.New("bound API state key is missing")
	}
	if _, err := os.Lstat(apiSecurityStatePath(configPath, stateName)); !os.IsNotExist(err) {
		return errors.New("existing API state requires its original key")
	}
	if len(*key) != 32 {
		return errors.New("API state key unavailable")
	}
	// Initial publication only: a competing existing key must never be replaced.
	// Preserve the existing private temp namespace and maintenance HOLD semantics.
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+keyName+".tmp-*")
	if err != nil {
		return err
	}
	temp := f.Name()
	defer os.Remove(temp)
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	n, err := f.Write(*key)
	if err != nil {
		return err
	}
	if n != len(*key) {
		return io.ErrShortWrite
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := os.Lstat(apiSecurityStatePath(configPath, stateName)); !os.IsNotExist(err) {
		return errors.New("API state appeared during key initialization")
	}
	if err := os.Link(temp, path); err != nil {
		return err
	}
	if err := os.Remove(temp); err != nil {
		return err
	}
	if err := syncDeliveryDir(dir); err != nil {
		return err
	}
	observed, err := packageReadState(path, 32, true)
	if err != nil || !bytes.Equal(observed, *key) {
		return errors.New("API state key publication uncertain")
	}
	*bound = true
	return nil
}

// The existing writer now exposes the post-rename durability boundary for
// callers that must distinguish a refused write from an uncertain commit.
var errStateDirectorySync = errors.New("state renamed; directory sync uncertain")

func atomicWriteJSON(path string, value any) error {
	return atomicWriteJSONMode(path, value, false)
}

func atomicWriteJSONMode(path string, value any, requireDurable bool, maxBytes ...int) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if len(maxBytes) == 1 && len(b) > maxBytes[0] {
		return errors.New("state snapshot size limit exceeded")
	}
	dirPath := filepath.Dir(path)
	base := filepath.Base(path)
	// Use a unique same-directory temporary file. A fixed path+".tmp" races
	// when an operator-triggered save overlaps the periodic autosave and can
	// also follow a pre-created symlink. CreateTemp gives each writer its own
	// O_EXCL-created inode while preserving atomic same-filesystem rename.
	f, err := os.CreateTemp(dirPath, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o640); err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	if err := syncDeliveryDir(dirPath); err != nil && requireDurable {
		return errStateDirectorySync
	}
	if isAPIStateManifestTracked(base) {
		_ = refreshAPIStateManifestIfPresent(dirPath)
	}
	return nil
}

func readJSONIfExists(path string, value any) error {
	// Known API snapshots must also pass the same compatibility check at the
	// actual load, not just the earlier startup or package preflight.
	name := filepath.Base(path)
	if _, known := packageAPIStateTypes()[name]; known {
		b, err := packageReadState(path, packageAPIStateMax, false)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if err = packageDecodeAPIState(name, b); err != nil {
			return err
		}
		return json.Unmarshal(b, value)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return json.Unmarshal(b, value)
}

func (s *apiOperationStore) save(configPath string) error {
	if s == nil {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.pending != nil || s.runtimeMismatchFence {
		return errInvestigationUncertain
	}
	state := apiOperationsStateFile{Version: apiSecurityStateVersion, Saved: time.Now().UTC(), Ops: s.snapshot()}
	for _, op := range state.Ops {
		if op.DiscoveryPath != "" {
			state.Version = apiOperationsStateVersion
			break
		}
	}
	if _, err := capturedOperationMethods(state); err != nil {
		return err
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return saveSettledObservation(configPath, "api-operations.json", raw, &s.settledObservationSHA, &s.runtimeMismatchFence, nil)
}

func (s *apiOperationStore) load(configPath string) error {
	if s == nil {
		return nil
	}
	var state apiOperationsStateFile
	digest, err := readSettledObservationState(configPath, "api-operations.json", &state)
	if err != nil {
		return err
	}
	if state.Version != apiOperationsStateVersion && state.Version != apiOperationsPendingVersion {
		if err := validateAPISecurityStateVersion("api-operations", state.Version); err != nil {
			return err
		}
	}
	if validateObservationStorePending("api-operations.json", state.Version, state.Pending, state) != nil {
		return errInvestigationUncertain
	}
	if len(state.Ops) == 0 {
		if state.Pending != nil {
			return errInvestigationUncertain
		}
		s.settledObservationSHA = digest
		return nil
	}
	// Restore the same observation identities accepted by offline custody.
	// Validate the complete input before modifying the live map.
	methods, err := capturedOperationMethods(state)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(methods) > s.cap {
		return errors.New("saved API operation inventory exceeds capacity")
	}
	count := len(s.ops)
	for id := range methods {
		if _, exists := s.ops[id]; !exists {
			count++
		}
	}
	if count > s.cap {
		return errors.New("restored API operation inventory exceeds capacity")
	}
	for i := range state.Ops {
		op := cloneAPIOperation(state.Ops[i])
		if op.ID == "" {
			op.ID = retainedOperationIdentity(op)
		}
		if op.Fingerprint == "" {
			op.Fingerprint = operationFingerprint(op.Method, op.Path)
		}
		if op.Status == nil {
			op.Status = map[string]int64{}
		}
		if op.ContentTypes == nil {
			op.ContentTypes = map[string]int64{}
		}
		if op.AuthObserved == nil {
			op.AuthObserved = map[string]int64{}
		}
		s.ops[op.ID] = &op
	}
	s.pending = state.Pending
	s.settledObservationSHA = digest
	return nil
}

func (s *schemaStore) save(configPath string) error {
	if s == nil {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.RLock()
	if s.pending != nil || s.reviewUncertain {
		s.mu.RUnlock()
		return errInvestigationUncertain
	}
	state := s.persistenceSnapshotLocked()
	s.mu.RUnlock()
	state.Version = schemaReviewStateVersion
	state.Saved = time.Now().UTC()
	return atomicWriteJSONMode(apiSecurityStatePath(configPath, "api-schema.json"), state, false, packageAPIStateMax)
}
func (s *schemaStore) load(configPath string) error {
	if s == nil {
		return nil
	}
	var state schemaStateFile
	if err := readJSONIfExists(apiSecurityStatePath(configPath, "api-schema.json"), &state); err != nil {
		return err
	}
	if state.Version != 0 && state.Version != 1 && state.Version != 2 && state.Version != schemaReviewStateVersion {
		return errors.New("unsupported schema state version")
	}
	return s.restorePersistence(state)
}

func (s *contractStore) save(configPath string) error {
	if s == nil {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.pending != nil || s.importUncertain {
		return errInvestigationUncertain
	}
	state := s.snapshotLocked()
	if err := validateContractV3State(state); err != nil {
		return err
	}
	return atomicWriteJSONMode(apiSecurityStatePath(configPath, "api-contracts.json"), state, true, packageAPIStateMax)
}

func (s *contractStore) load(configPath string) error {
	if s == nil {
		return nil
	}
	var state contractStateFile
	if err := readJSONIfExists(apiSecurityStatePath(configPath, "api-contracts.json"), &state); err != nil {
		return err
	}
	if state.Version != 0 && state.Version != 1 && state.Version != 2 && state.Version != contractReviewStateVersion {
		return errors.New("unsupported contract state version")
	}
	if err := validateContractImportPending(state); err != nil {
		return err
	}
	if len(state.Contracts) == 0 && len(state.Versions) == 0 && state.Pending == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = state.Pending
	s.importUncertain = state.Pending != nil
	s.contracts = state.Contracts
	s.versions = state.Versions
	s.contractVersions = state.ContractVersions
	s.operations = state.Operations
	s.bindings = state.Bindings
	s.diffs = state.Diffs
	if s.contracts == nil {
		s.contracts = map[string]APIContract{}
	}
	if s.versions == nil {
		s.versions = map[string]APIContractVersion{}
	}
	if s.contractVersions == nil {
		s.contractVersions = map[string][]string{}
	}
	if s.operations == nil {
		s.operations = map[string][]ContractOperation{}
	}
	if s.bindings == nil {
		s.bindings = map[string][]OperationBinding{}
	}
	if s.diffs == nil {
		s.diffs = map[string][]ContractDiff{}
	}
	return nil
}

func cloneMap[K comparable, V any](in map[K]V) map[K]V {
	out := make(map[K]V, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneStringSliceMap(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func cloneContractOperationsMap(in map[string][]ContractOperation) map[string][]ContractOperation {
	out := make(map[string][]ContractOperation, len(in))
	for k, v := range in {
		out[k] = append([]ContractOperation(nil), v...)
	}
	return out
}

func cloneBindingsMap(in map[string][]OperationBinding) map[string][]OperationBinding {
	out := make(map[string][]OperationBinding, len(in))
	for k, v := range in {
		out[k] = append([]OperationBinding(nil), v...)
	}
	return out
}

func cloneDiffsMap(in map[string][]ContractDiff) map[string][]ContractDiff {
	out := make(map[string][]ContractDiff, len(in))
	for k, v := range in {
		out[k] = append([]ContractDiff(nil), v...)
	}
	return out
}

// apiStateSaveItem is one store in the periodic API state save cycle.
type apiStateSaveItem struct {
	name string
	save func(string) error
}

// apiStateSaveItems lists the 11 stores the periodic save writes, in order.
// Each file is written on its own; a crash part way leaves a mixed set, which
// the stores tolerate (TestAPIStateMixedSetsLoadAndRecover).
func apiStateSaveItems(ops *apiOperationStore, schema *schemaStore, contracts *contractStore, positive *positiveSchemaStore, identity *apiIdentityStore, sequence *sequenceStore, objectLocators *objectLocatorStore, objectRelationships *objectRelationshipStore, bolaCandidates *bolaDetectionStore, bolaPolicy *bolaPolicyStore, graphql *graphqlStore) []apiStateSaveItem {
	return []apiStateSaveItem{
		{"operation", ops.save}, {"schema", schema.save},
		{"contract", contracts.save}, {"positive_schema", positive.save},
		{"identity", identity.save}, {"sequence", sequence.save},
		{"object_locator", objectLocators.save}, {"object_relationship", objectRelationships.save},
		{"bola_candidate", bolaCandidates.save}, {"bola_policy", bolaPolicy.save},
		{"graphql", graphql.save},
	}
}

func startAPISecurityAutosave(configPath string, every time.Duration, stop <-chan struct{}, wg *sync.WaitGroup, ops *apiOperationStore, schema *schemaStore, contracts *contractStore, positive *positiveSchemaStore, identity *apiIdentityStore, sequence *sequenceStore, objectLocators *objectLocatorStore, objectRelationships *objectRelationshipStore, bolaCandidates *bolaDetectionStore, bolaPolicy *bolaPolicyStore, graphql *graphqlStore) <-chan error {
	if every <= 0 {
		every = time.Minute
	}
	final := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(every)
		defer t.Stop()
		save := func() error {
			// Single-file manifest refreshes pause until this cycle ends cleanly.
			beginAPIStateSaveCycle(configPath)
			// Keep attempting every existing store even if an earlier store fails.
			var errs []error
			for _, item := range apiStateSaveItems(ops, schema, contracts, positive, identity, sequence, objectLocators, objectRelationships, bolaCandidates, bolaPolicy, graphql) {
				if err := item.save(configPath); err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", item.name, err))
				}
			}
			if len(errs) == 0 {
				if _, err := writeAPIStateManifest(configPath); err != nil {
					errs = append(errs, fmt.Errorf("manifest: %w", err))
				}
			}
			return errors.Join(errs...)
		}
		for {
			select {
			case <-t.C:
				if err := save(); err != nil {
					slog.Error("API security state persistence failed", "err", err)
				}
			case <-stop:
				final <- save()
				return
			}
		}
	}()
	return final
}

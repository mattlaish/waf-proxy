package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	objectLocatorStateVersion     = 1
	objectLocatorDefaultTTL       = 30 * 24 * time.Hour
	objectLocatorMaxLocators      = 4096
	objectLocatorMaxPerOperation  = 32
	objectLocatorMaxFingerprints  = 8
	objectLocatorMaxOverrides     = 1024
	objectLocatorSourceAPI1       = "API1_NORMALIZED_PATH"
	objectLocatorSourceAPI2       = "API2_TYPED_SCHEMA"
	objectLocatorSourceAPI3       = "API3_OPENAPI_CONTRACT"
	objectLocatorSourceOperator   = "OPERATOR"
	objectLocatorSourceAPI8       = "API8_GRAPHQL_VARIABLE"
	objectLocatorOverrideInclude  = "INCLUDE"
	objectLocatorOverrideSuppress = "SUPPRESS"
	objectLocatorStatusActive     = "ACTIVE"
	objectLocatorStatusSuppressed = "SUPPRESSED"
)

// ObjectValueFingerprint is bounded keyed evidence that a locator has observed
// values. The raw object value is never copied into this durable model.
type ObjectValueFingerprint struct {
	Digest    string    `json:"digest"`
	Count     uint64    `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// ObjectLocator is the API-7.1 discovery primitive. It identifies where an
// object selector exists in a normalized API-1 operation without making any
// statement about ownership or authorization.
type ObjectLocator struct {
	ID                string                   `json:"id"`
	OperationID       string                   `json:"operation_id"`
	Location          string                   `json:"location"` // path | query | body
	Field             string                   `json:"field"`
	SchemaType        string                   `json:"schema_type,omitempty"`
	SemanticName      string                   `json:"semantic_name"`
	Confidence        float64                  `json:"confidence"`
	Sources           []string                 `json:"sources"`
	Status            string                   `json:"status"`
	ObservationCount  uint64                   `json:"observation_count"`
	ValueFingerprints []ObjectValueFingerprint `json:"value_fingerprints,omitempty"`
	FirstSeen         time.Time                `json:"first_seen"`
	LastSeen          time.Time                `json:"last_seen"`
	ExpiresAt         time.Time                `json:"expires_at"`
}

// ObjectLocatorOverride is operator configuration, not an ownership policy.
// INCLUDE explicitly declares a locator. SUPPRESS hides a false-positive
// discovery. Neither action can authorize or block a request.
type ObjectLocatorOverride struct {
	ID           string    `json:"id"`
	OperationID  string    `json:"operation_id"`
	Location     string    `json:"location"`
	Field        string    `json:"field"`
	SchemaType   string    `json:"schema_type,omitempty"`
	SemanticName string    `json:"semantic_name,omitempty"`
	Action       string    `json:"action"` // INCLUDE | SUPPRESS
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

const objectLocatorPendingVersion = objectLocatorStateVersion + 1

type objectLocatorStateFile struct {
	Pending   *observationStorePending `json:"pending,omitempty"`
	Version   int                      `json:"version"`
	Saved     time.Time                `json:"saved"`
	Locators  []ObjectLocator          `json:"locators"`
	Overrides []ObjectLocatorOverride  `json:"overrides"`
}

type objectLocatorStore struct {
	pending              *observationStorePending // under saveMu
	runtimeMismatchFence bool                     // under saveMu; reconciled disk phase differs from runtime
	settledObservationSHA string                  // under saveMu; last decoded or confirmed settled file bytes
	saveMu               sync.Mutex               // serializes capture through publication of the existing snapshot
	mu        sync.RWMutex
	keyMu     sync.RWMutex
	key       []byte
	keyBound  bool
	locators  map[string]*ObjectLocator
	overrides map[string]ObjectLocatorOverride
	now       func() time.Time
}

func newObjectLocatorStore() *objectLocatorStore {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic("object locator fingerprint key generation failed: " + err.Error())
	}
	return newObjectLocatorStoreWithKey(key)
}

func newObjectLocatorStoreWithKey(key []byte) *objectLocatorStore {
	if len(key) != 32 {
		panic("object locator fingerprint key must be exactly 32 bytes")
	}
	return &objectLocatorStore{
		key:       append([]byte(nil), key...),
		locators:  map[string]*ObjectLocator{},
		overrides: map[string]ObjectLocatorOverride{},
		now:       func() time.Time { return time.Now().UTC() },
	}
}

func objectLocatorID(operationID, location, field string) string {
	h := sha256.Sum256([]byte("object-locator|" + operationID + "|" + strings.ToLower(location) + "|" + field))
	return hex.EncodeToString(h[:16])
}

func objectLocatorOverrideID(operationID, location, field string) string {
	h := sha256.Sum256([]byte("object-locator-override|" + operationID + "|" + strings.ToLower(location) + "|" + field))
	return hex.EncodeToString(h[:16])
}

func validObjectLocatorLocation(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "path", "query", "body", "graphql_variable":
		return true
	default:
		return false
	}
}

func validObjectLocatorField(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 256 {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validObjectLocator(v ObjectLocator, now time.Time) bool {
	if len(v.ID) != 32 || !validSequenceOperationID(v.OperationID) || !validObjectLocatorLocation(v.Location) ||
		!validObjectLocatorField(v.Field) || v.Confidence < 0 || v.Confidence > 1 || v.FirstSeen.IsZero() || v.LastSeen.IsZero() || !v.ExpiresAt.After(now) ||
		len(v.Sources) == 0 || len(v.ValueFingerprints) > objectLocatorMaxFingerprints {
		return false
	}
	if _, err := hex.DecodeString(v.ID); err != nil {
		return false
	}
	for _, fp := range v.ValueFingerprints {
		if len(fp.Digest) != 40 {
			return false
		}
		if _, err := hex.DecodeString(fp.Digest); err != nil {
			return false
		}
	}
	return true
}

func validObjectLocatorOverride(v ObjectLocatorOverride) bool {
	if len(v.ID) != 32 || !validSequenceOperationID(v.OperationID) || !validObjectLocatorLocation(v.Location) ||
		!validObjectLocatorField(v.Field) || (v.Action != objectLocatorOverrideInclude && v.Action != objectLocatorOverrideSuppress) {
		return false
	}
	if _, err := hex.DecodeString(v.ID); err != nil {
		return false
	}
	return v.Action != objectLocatorOverrideInclude || (strings.TrimSpace(v.SemanticName) != "" && len(v.SemanticName) <= 128)
}

func objectSemanticName(path string) string {
	path = strings.TrimSpace(path)
	if path == "" || path == "$" || strings.HasPrefix(strings.ToLower(path), "variables.") || isSensitiveFieldName(path) {
		return ""
	}
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '.' || r == '[' || r == ']' || r == '/' })
	if len(parts) == 0 {
		return ""
	}
	leaf := strings.TrimSpace(parts[len(parts)-1])
	canonical := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(leaf))
	if canonical == "id" || canonical == "uuid" || (len(canonical) > 2 && strings.HasSuffix(canonical, "id")) {
		return leaf
	}
	return ""
}

func objectLocatorTypeEligible(typ, format string) bool {
	typ = strings.ToLower(strings.TrimSpace(typ))
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "uuid" || format == "ulid" {
		return true
	}
	switch typ {
	case "integer", "number", "string":
		return true
	default:
		return false
	}
}

func (s *objectLocatorStore) digestValue(operationID, location, field, raw string) string {
	if s == nil || raw == "" {
		return ""
	}
	s.keyMu.RLock()
	key := append([]byte(nil), s.key...)
	s.keyMu.RUnlock()
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(operationID + "\x00" + location + "\x00" + field + "\x00" + raw))
	return hex.EncodeToString(h.Sum(nil)[:20])
}

func appendLocatorSource(sources []string, source string) []string {
	for _, v := range sources {
		if v == source {
			return sources
		}
	}
	return append(sources, source)
}

func locatorConfidence(sources []string) float64 {
	best := 0.0
	for _, source := range sources {
		var v float64
		switch source {
		case objectLocatorSourceOperator:
			v = 1.0
		case objectLocatorSourceAPI3:
			v = 0.95
		case objectLocatorSourceAPI1:
			v = 0.85
		case objectLocatorSourceAPI2:
			v = 0.75
		case objectLocatorSourceAPI8:
			v = 0.95
		}
		if v > best {
			best = v
		}
	}
	return best
}

func (s *objectLocatorStore) countOperationLocked(operationID string) int {
	n := 0
	for _, v := range s.locators {
		if v.OperationID == operationID {
			n++
		}
	}
	return n
}

func (s *objectLocatorStore) mergeLocked(operationID, location, field, schemaType, semanticName, source, rawValue string, at time.Time) *ObjectLocator {
	location = strings.ToLower(strings.TrimSpace(location))
	field = strings.TrimSpace(field)
	semanticName = strings.TrimSpace(semanticName)
	if !validSequenceOperationID(operationID) || !validObjectLocatorLocation(location) || !validObjectLocatorField(field) || semanticName == "" {
		return nil
	}
	id := objectLocatorID(operationID, location, field)
	v := s.locators[id]
	if v == nil {
		if len(s.locators) >= objectLocatorMaxLocators || s.countOperationLocked(operationID) >= objectLocatorMaxPerOperation {
			return nil
		}
		v = &ObjectLocator{ID: id, OperationID: operationID, Location: location, Field: field, SemanticName: semanticName, FirstSeen: at.UTC()}
		s.locators[id] = v
	}
	s.mergeLocatorObservation(v, operationID, location, field, schemaType, semanticName, source, rawValue, at)
	return v
}

// Apply the existing observation semantics to an owned row. Management may
// prepare a detached copy without changing the live locator on refusal.
func (s *objectLocatorStore) mergeLocatorObservation(v *ObjectLocator, operationID, location, field, schemaType, semanticName, source, rawValue string, at time.Time) {
	if schemaType != "" {
		v.SchemaType = strings.ToLower(strings.TrimSpace(schemaType))
	}
	if v.SemanticName == "" || source == objectLocatorSourceAPI3 || source == objectLocatorSourceOperator {
		v.SemanticName = semanticName
	}
	v.Sources = appendLocatorSource(v.Sources, source)
	sort.Strings(v.Sources)
	v.Confidence = locatorConfidence(v.Sources)
	v.Status = objectLocatorStatusActive
	v.ObservationCount++
	v.LastSeen = at.UTC()
	v.ExpiresAt = at.UTC().Add(objectLocatorDefaultTTL)
	if digest := s.digestValue(operationID, location, field, rawValue); digest != "" {
		found := false
		for i := range v.ValueFingerprints {
			if v.ValueFingerprints[i].Digest == digest {
				v.ValueFingerprints[i].Count++
				v.ValueFingerprints[i].LastSeen = at.UTC()
				found = true
				break
			}
		}
		if !found && len(v.ValueFingerprints) < objectLocatorMaxFingerprints {
			v.ValueFingerprints = append(v.ValueFingerprints, ObjectValueFingerprint{Digest: digest, Count: 1, FirstSeen: at.UTC(), LastSeen: at.UTC()})
		}
	}
}

func (s *objectLocatorStore) noteObservation(op apiOperation, samples []schemaFieldSample) {
	if s == nil || op.ID == "" || op.Ignored {
		return
	}
	at := s.now()
	// The passive consumer uses the same existing publication boundary as
	// managed overrides and downstream relationship recording.
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(at)

	// API-1 path parameters are normalized before they become locator nodes.
	for _, p := range op.PathParameters {
		if p.Kind != "identifier" && p.Kind != "opaque_token" {
			continue
		}
		field := p.Name
		semantic := objectSemanticName(field)
		if semantic == "" {
			semantic = field
		}
		var raw string
		for _, sample := range samples {
			if sample.Location == "path" && sample.Path == field {
				raw = sample.objectValue
				break
			}
		}
		s.mergeLocked(op.ID, "path", field, p.Kind, semantic, objectLocatorSourceAPI1, raw, at)
	}

	// API-2 contributes typed query/body candidates. Headers/cookies are never
	// object locators in API-7.1, and GraphQL variables are deferred to API-8.
	for _, sample := range samples {
		if sample.Location != "path" && sample.Location != "query" && sample.Location != "body" {
			continue
		}
		if sample.Location == "body" && strings.HasPrefix(strings.ToLower(sample.Path), "variables.") {
			continue
		}
		semantic := objectSemanticName(sample.Path)
		if sample.Location == "path" && semantic == "" {
			semantic = sample.Path
		}
		if semantic == "" || !objectLocatorTypeEligible(sample.Type, sample.Format) {
			continue
		}
		s.mergeLocked(op.ID, sample.Location, sample.Path, sample.Type, semantic, objectLocatorSourceAPI2, sample.objectValue, at)
	}
}

func (s *objectLocatorStore) pruneLocked(now time.Time) {
	for id, v := range s.locators {
		if v == nil || !v.ExpiresAt.After(now) {
			if v != nil && (containsLocatorSource(v.Sources, objectLocatorSourceOperator) || containsLocatorSource(v.Sources, objectLocatorSourceAPI3)) {
				continue
			}
			delete(s.locators, id)
		}
	}
}

func containsLocatorSource(in []string, source string) bool {
	for _, v := range in {
		if v == source {
			return true
		}
	}
	return false
}

func cloneObjectLocator(v ObjectLocator) ObjectLocator {
	v.Sources = append([]string(nil), v.Sources...)
	v.ValueFingerprints = append([]ObjectValueFingerprint(nil), v.ValueFingerprints...)
	return v
}

func (s *objectLocatorStore) snapshot() []ObjectLocator {
	if s == nil {
		return []ObjectLocator{}
	}
	now := s.now()
	s.mu.Lock()
	out := s.snapshotLocatorsLocked(now)
	s.mu.Unlock()
	sortObjectLocatorSnapshot(out)
	return out
}

// Caller owns the existing state mutex. Keep the projected status and the
// persisted override rows in the same observation when saving.
func (s *objectLocatorStore) snapshotLocatorsLocked(now time.Time) []ObjectLocator {
	s.pruneLocked(now)
	out := make([]ObjectLocator, 0, len(s.locators))
	for _, p := range s.locators {
		v := cloneObjectLocator(*p)
		if ov, ok := s.overrides[objectLocatorOverrideID(v.OperationID, v.Location, v.Field)]; ok && ov.Action == objectLocatorOverrideSuppress {
			v.Status = objectLocatorStatusSuppressed
		} else {
			v.Status = objectLocatorStatusActive
		}
		out = append(out, v)
	}
	return out
}

func sortObjectLocatorSnapshot(out []ObjectLocator) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].OperationID != out[j].OperationID {
			return out[i].OperationID < out[j].OperationID
		}
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		return out[i].Field < out[j].Field
	})
}

func (s *objectLocatorStore) persistenceSnapshot() objectLocatorStateFile {
	now := s.now()
	s.mu.Lock()
	locators := s.snapshotLocatorsLocked(now)
	overrides := make([]ObjectLocatorOverride, 0, len(s.overrides))
	for _, v := range s.overrides {
		overrides = append(overrides, v)
	}
	s.mu.Unlock()
	sortObjectLocatorSnapshot(locators)
	sort.Slice(overrides, func(i, j int) bool { return overrides[i].ID < overrides[j].ID })
	return objectLocatorStateFile{Version: objectLocatorStateVersion, Saved: now.UTC(), Locators: locators, Overrides: overrides}
}

func (s *objectLocatorStore) listOverrides() []ObjectLocatorOverride {
	if s == nil {
		return []ObjectLocatorOverride{}
	}
	s.mu.RLock()
	out := make([]ObjectLocatorOverride, 0, len(s.overrides))
	for _, v := range s.overrides {
		out = append(out, v)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func removeLocatorOperatorSource(loc *ObjectLocator) bool {
	filtered := loc.Sources[:0]
	for _, source := range loc.Sources {
		if source != objectLocatorSourceOperator {
			filtered = append(filtered, source)
		}
	}
	loc.Sources = filtered
	loc.Confidence = locatorConfidence(loc.Sources)
	return len(loc.Sources) != 0
}

func (s *objectLocatorStore) upsertOverride(v ObjectLocatorOverride) (ObjectLocatorOverride, error) {
	if s == nil {
		return ObjectLocatorOverride{}, errors.New("object locator store unavailable")
	}
	v.OperationID = strings.TrimSpace(v.OperationID)
	v.Location = strings.ToLower(strings.TrimSpace(v.Location))
	v.Field = strings.TrimSpace(v.Field)
	v.SchemaType = strings.ToLower(strings.TrimSpace(v.SchemaType))
	v.SemanticName = strings.TrimSpace(v.SemanticName)
	v.Action = strings.ToUpper(strings.TrimSpace(v.Action))
	if v.Action != objectLocatorOverrideInclude && v.Action != objectLocatorOverrideSuppress {
		return ObjectLocatorOverride{}, errors.New("action must be INCLUDE or SUPPRESS")
	}
	if !validSequenceOperationID(v.OperationID) || !validObjectLocatorLocation(v.Location) || !validObjectLocatorField(v.Field) {
		return ObjectLocatorOverride{}, errors.New("valid normalized operation_id, location, and field are required")
	}
	if v.Action == objectLocatorOverrideInclude {
		if v.SemanticName == "" {
			v.SemanticName = objectSemanticName(v.Field)
		}
		if v.SemanticName == "" || len(v.SemanticName) > 128 {
			return ObjectLocatorOverride{}, errors.New("INCLUDE requires a bounded semantic_name")
		}
	}
	id := objectLocatorOverrideID(v.OperationID, v.Location, v.Field)
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	old, exists := s.overrides[id]
	if exists {
		if old.ID != id || old.OperationID != v.OperationID || old.Location != v.Location || old.Field != v.Field {
			return ObjectLocatorOverride{}, errors.New("override identity inconsistent; retain existing evidence")
		}
		v.CreatedAt = old.CreatedAt
	} else {
		if len(s.overrides) >= objectLocatorMaxOverrides {
			return ObjectLocatorOverride{}, errors.New("maximum object locator overrides reached")
		}
		v.CreatedAt = now
	}
	v.ID = id
	v.UpdatedAt = now
	if !validObjectLocatorOverride(v) {
		return ObjectLocatorOverride{}, errors.New("invalid retained override")
	}
	locatorID := objectLocatorID(v.OperationID, v.Location, v.Field)
	prior := s.locators[locatorID]
	if prior != nil && (prior.ID != locatorID || prior.OperationID != v.OperationID || prior.Location != v.Location || prior.Field != v.Field) {
		return ObjectLocatorOverride{}, errors.New("locator identity inconsistent; retain existing evidence")
	}
	var next *ObjectLocator
	if prior != nil {
		cp := cloneObjectLocator(*prior)
		next = &cp
	}
	changeLocator := false
	if v.Action == objectLocatorOverrideInclude {
		if next == nil {
			if len(s.locators) >= objectLocatorMaxLocators || s.countOperationLocked(v.OperationID) >= objectLocatorMaxPerOperation {
				return ObjectLocatorOverride{}, errors.New("locator capacity reached; override not applied")
			}
			next = &ObjectLocator{ID: locatorID, OperationID: v.OperationID, Location: v.Location, Field: v.Field, SemanticName: v.SemanticName, FirstSeen: now}
		}
		s.mergeLocatorObservation(next, v.OperationID, v.Location, v.Field, v.SchemaType, v.SemanticName, objectLocatorSourceOperator, "", now)
		if !validObjectLocator(*next, now) {
			return ObjectLocatorOverride{}, errors.New("derived locator refused; override not applied")
		}
		changeLocator = true
	} else if exists && old.Action == objectLocatorOverrideInclude && next != nil {
		if !removeLocatorOperatorSource(next) {
			next = nil
		}
		changeLocator = true
	}
	// Both candidate rows are ready before adopting either. The management
	// transaction invokes this primitive on a detached Store; admission remains fenced.
	if changeLocator {
		if next == nil {
			delete(s.locators, locatorID)
		} else {
			s.locators[locatorID] = next
		}
	}
	s.overrides[id] = v
	return v, nil
}

func (s *objectLocatorStore) deleteOverride(id string) (ObjectLocatorOverride, error) {
	if s == nil {
		return ObjectLocatorOverride{}, errors.New("object locator store unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.overrides[id]
	if !ok {
		return ObjectLocatorOverride{}, errors.New("object locator override not found")
	}
	if v.ID != id || objectLocatorOverrideID(v.OperationID, v.Location, v.Field) != id || !validObjectLocatorOverride(v) {
		return ObjectLocatorOverride{}, errors.New("override identity inconsistent; retain existing evidence")
	}
	if v.Action == objectLocatorOverrideInclude {
		locatorID := objectLocatorID(v.OperationID, v.Location, v.Field)
		if prior := s.locators[locatorID]; prior != nil {
			if prior.ID != locatorID || prior.OperationID != v.OperationID || prior.Location != v.Location || prior.Field != v.Field {
				return ObjectLocatorOverride{}, errors.New("locator identity inconsistent; retain existing evidence")
			}
			next := cloneObjectLocator(*prior)
			if removeLocatorOperatorSource(&next) {
				s.locators[locatorID] = &next
			} else {
				delete(s.locators, locatorID)
			}
		}
	}
	delete(s.overrides, id)
	return v, nil
}

type contractLocatorCandidate struct {
	OperationID  string
	Location     string
	Field        string
	SchemaType   string
	SemanticName string
}

func (s *contractStore) objectLocatorCandidates() []contractLocatorCandidate {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.pending != nil || s.importUncertain {
		return nil
	}
	var out []contractLocatorCandidate
	for versionID, bindings := range s.bindings {
		ops := s.operations[versionID]
		byID := make(map[string]ContractOperation, len(ops))
		for _, op := range ops {
			byID[op.ID] = op
		}
		for _, binding := range bindings {
			if binding.Status != "MATCHED" || !validSequenceOperationID(binding.APIOperationID) {
				continue
			}
			op, ok := byID[binding.ContractOperationID]
			if !ok {
				continue
			}
			for _, p := range op.Parameters {
				if p.In != "path" && p.In != "query" {
					continue
				}
				semantic := objectSemanticName(p.Name)
				if p.In == "path" && semantic == "" {
					semantic = p.Name
				}
				if semantic == "" || (p.In != "path" && !objectLocatorTypeEligible(p.Type, p.Format)) {
					continue
				}
				out = append(out, contractLocatorCandidate{OperationID: binding.APIOperationID, Location: p.In, Field: p.Name, SchemaType: p.Type, SemanticName: semantic})
			}
			for _, f := range op.RequestFields {
				if strings.HasPrefix(strings.ToLower(f.Path), "variables.") {
					continue
				}
				semantic := objectSemanticName(f.Path)
				if semantic == "" || !objectLocatorTypeEligible(f.Type, f.Format) {
					continue
				}
				out = append(out, contractLocatorCandidate{OperationID: binding.APIOperationID, Location: "body", Field: f.Path, SchemaType: f.Type, SemanticName: semantic})
			}
		}
	}
	return out
}

func (s *objectLocatorStore) refreshContractSources(contracts *contractStore) {
	if s == nil || contracts == nil {
		return
	}
	candidates := contracts.objectLocatorCandidates()
	if len(candidates) == 0 {
		return
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range candidates {
		s.mergeLocked(c.OperationID, c.Location, c.Field, c.SchemaType, c.SemanticName, objectLocatorSourceAPI3, "", now)
	}
}

// noteGraphQLVariable is API-8's bounded bridge into the API-7.1 locator
// inventory. The raw variable value is used only to derive the existing keyed
// fingerprint and is never copied into durable state.
func (s *objectLocatorStore) noteGraphQLVariable(operationID, field, schemaType, rawValue string, at time.Time) (ObjectLocator, bool) {
	if s == nil || !validSequenceOperationID(operationID) || !validGraphQLName(field) || rawValue == "" {
		return ObjectLocator{}, false
	}
	semantic := graphqlVariableSemantic(field, schemaType)
	if semantic == "" {
		return ObjectLocator{}, false
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(at)
	v := s.mergeLocked(operationID, "graphql_variable", field, schemaType, semantic, objectLocatorSourceAPI8, rawValue, at)
	if v == nil {
		return ObjectLocator{}, false
	}
	cp := cloneObjectLocator(*v)
	if ov, ok := s.overrides[objectLocatorOverrideID(operationID, "graphql_variable", field)]; ok && ov.Action == objectLocatorOverrideSuppress {
		return ObjectLocator{}, false
	}
	return cp, true
}

func (s *objectLocatorStore) activeLocator(operationID, location, field string) (ObjectLocator, bool) {
	if s == nil {
		return ObjectLocator{}, false
	}
	location = strings.ToLower(strings.TrimSpace(location))
	field = strings.TrimSpace(field)
	id := objectLocatorID(operationID, location, field)
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	v := s.locators[id]
	if v == nil {
		return ObjectLocator{}, false
	}
	if ov, ok := s.overrides[objectLocatorOverrideID(operationID, location, field)]; ok && ov.Action == objectLocatorOverrideSuppress {
		return ObjectLocator{}, false
	}
	cp := cloneObjectLocator(*v)
	cp.Status = objectLocatorStatusActive
	return cp, true
}

// activePathLocator resolves the locator for one dynamic segment of an
// observed request path. Raw-path samples are positional (param_N), while
// contract- and operator-declared path locators carry the declared parameter
// name (orderId, id). A named path locator is bound to the segment only when
// the operation has exactly one dynamic segment; with several segments the
// name-to-position mapping is ambiguous and only the positional locator is
// trusted.
func (s *objectLocatorStore) activePathLocator(operationID, positional string, dynamicSegments int) (ObjectLocator, bool) {
	if loc, ok := s.activeLocator(operationID, "path", positional); ok {
		return loc, true
	}
	if s == nil || dynamicSegments != 1 {
		return ObjectLocator{}, false
	}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	var found *ObjectLocator
	for _, v := range s.locators {
		if v == nil || v.OperationID != operationID || v.Location != "path" || v.Field == positional {
			continue
		}
		if ov, ok := s.overrides[objectLocatorOverrideID(operationID, "path", v.Field)]; ok && ov.Action == objectLocatorOverrideSuppress {
			continue
		}
		if found != nil {
			return ObjectLocator{}, false
		}
		found = v
	}
	if found == nil {
		return ObjectLocator{}, false
	}
	cp := cloneObjectLocator(*found)
	cp.Status = objectLocatorStatusActive
	return cp, true
}

func (s *objectLocatorStore) ensureFingerprintKey(configPath string, startup bool) error {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	return bindAPIStateKey(configPath, "api-object-locator.key", "api-object-locators.json", &s.key, &s.keyBound, startup)
}

func (s *objectLocatorStore) save(configPath string) error {
	if s == nil {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.pending != nil || s.runtimeMismatchFence {
		return errInvestigationUncertain
	}
	if err := s.ensureFingerprintKey(configPath, false); err != nil {
		return err
	}
	state := s.persistenceSnapshot()
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return saveSettledObservation(configPath, "api-object-locators.json", raw, &s.settledObservationSHA, &s.runtimeMismatchFence, nil)
}

// The typed package decoder and runtime load share the same retained row
// checks. Normal expiration is evaluated separately by the runtime loader.
func validateRetainedLocatorRows(state objectLocatorStateFile) error {
	// Do not silently drop malformed or duplicate retained identities at load.
	// A valid expired observation may still retire under the existing TTL.
	if len(state.Locators) > objectLocatorMaxLocators || len(state.Overrides) > objectLocatorMaxOverrides {
		return errInvestigationUncertain
	}
	seenLocators, seenOverrides := map[string]bool{}, map[string]bool{}
	counts := map[string]int{}
	for _, v := range state.Locators {
		if seenLocators[v.ID] || v.ID != objectLocatorID(v.OperationID, v.Location, v.Field) || !validObjectLocator(v, v.FirstSeen) {
			return errInvestigationUncertain
		}
		seenLocators[v.ID] = true
		counts[v.OperationID]++
		if counts[v.OperationID] > objectLocatorMaxPerOperation {
			return errInvestigationUncertain
		}
	}
	for _, v := range state.Overrides {
		if seenOverrides[v.ID] || v.ID != objectLocatorOverrideID(v.OperationID, v.Location, v.Field) || !validObjectLocatorOverride(v) {
			return errInvestigationUncertain
		}
		seenOverrides[v.ID] = true
	}
	return nil
}

func (s *objectLocatorStore) load(configPath string) error {
	if s == nil {
		return nil
	}
	if err := s.ensureFingerprintKey(configPath, true); err != nil {
		return err
	}
	var state objectLocatorStateFile
	digest, err := readSettledObservationState(configPath, "api-object-locators.json", &state)
	if err != nil {
		return err
	}
	if state.Version != 0 && state.Version != objectLocatorStateVersion && state.Version != objectLocatorPendingVersion {
		return fmt.Errorf("unsupported object locator state version %d", state.Version)
	}
	now := s.now()
	if validateObservationStorePending("api-object-locators.json", state.Version, state.Pending, state) != nil {
		return errInvestigationUncertain
	}
	if state.Pending != nil {
		clean, e := observationCleanImage("api-object-locators.json", state)
		if e != nil || !locatorPendingLoadable(clean) {
			return errInvestigationUncertain
		}
		now = state.Saved
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range state.Locators {
		if len(s.locators) >= objectLocatorMaxLocators || !validObjectLocator(v, now) || s.countOperationLocked(v.OperationID) >= objectLocatorMaxPerOperation {
			continue
		}
		cp := cloneObjectLocator(v)
		s.locators[v.ID] = &cp
	}
	for _, v := range state.Overrides {
		if len(s.overrides) >= objectLocatorMaxOverrides || !validObjectLocatorOverride(v) {
			continue
		}
		s.overrides[v.ID] = v
		if state.Pending != nil {
			continue
		} // retained pending image is already derived
		if v.Action == objectLocatorOverrideInclude {
			// A matching restored declaration is already represented by the
			// retained row. Loading it is not a fresh observation or edit.
			id := objectLocatorID(v.OperationID, strings.ToLower(strings.TrimSpace(v.Location)), strings.TrimSpace(v.Field))
			if loc := s.locators[id]; loc != nil &&
				containsLocatorSource(loc.Sources, objectLocatorSourceOperator) &&
				loc.SemanticName == strings.TrimSpace(v.SemanticName) &&
				(strings.TrimSpace(v.SchemaType) == "" || loc.SchemaType == strings.ToLower(strings.TrimSpace(v.SchemaType))) {
				continue
			}
			// Preserve the existing reconstruction path for missing or
			// unmatched derived rows; do not invent a historical migration.
			s.mergeLocked(v.OperationID, v.Location, v.Field, v.SchemaType, v.SemanticName, objectLocatorSourceOperator, "", now)
		}
	}
	if state.Pending != nil && (len(s.locators) != len(state.Locators) || len(s.overrides) != len(state.Overrides)) {
		return errInvestigationUncertain
	}
	s.pending = state.Pending
	s.settledObservationSHA = digest
	return nil
}

func (a *adminServer) handleObjectLocators(w http.ResponseWriter, r *http.Request) {
	a.srv.objectLocators.refreshContractSources(a.srv.contracts)
	rows := a.srv.objectLocators.snapshot()
	a.audit.add(who(r).user, "api_object_locator.view", fmt.Sprintf("count=%d", len(rows)))
	writeJSON(w, rows)
}

func (a *adminServer) handleObjectLocatorOverrides(w http.ResponseWriter, r *http.Request) {
	rows := a.srv.objectLocators.listOverrides()
	a.audit.add(who(r).user, "api_object_locator.override_view", fmt.Sprintf("count=%d", len(rows)))
	writeJSON(w, rows)
}

func (a *adminServer) handleObjectLocatorOverrideUpsert(w http.ResponseWriter, r *http.Request) {
	if !a.requireNamedGovernance(w, r, roleReviewer) {
		return
	}
	var req ObjectLocatorOverride
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	if !reviewJSON(w, r, &req, 1<<14) {
		return
	}
	if req.Action != objectLocatorOverrideInclude || isSensitiveFieldName(req.Field) || isSensitiveFieldName(req.SemanticName) || !objectLocatorTypeEligible(req.SchemaType, "") {
		http.Error(w, "only new INCLUDE for a non-sensitive identifier field is available", http.StatusUnprocessableEntity)
		return
	}
	result, ok := a.runObservationManagement(w, r, "object_locator_overrides", func(actor string, audit func(string, string, string) auditEntry, authorize func() bool) (any, error) {
		// Same source-lock ordering as the existing BOLA policy transaction.
		ops := a.srv.apiOps
		if ops == nil || !ops.saveMu.TryLock() {
			return nil, errInvestigationConflict
		}
		defer ops.saveMu.Unlock()
		if !ops.mu.TryRLock() {
			return nil, errInvestigationConflict
		}
		defer ops.mu.RUnlock()
		id := strings.TrimSpace(req.OperationID)
		row := ops.ops[id]
		if ops.pending != nil || ops.runtimeMismatchFence || row == nil || !validRetainedOperationIdentity(id, *row) {
			return nil, errInvestigationConflict
		}
		locator := objectLocatorID(id, strings.ToLower(strings.TrimSpace(req.Location)), strings.TrimSpace(req.Field))
		target := objectLocatorOverrideID(id, strings.ToLower(strings.TrimSpace(req.Location)), strings.TrimSpace(req.Field))
		return a.srv.objectLocators.commitManagement(a.srv.configPath, "override_upsert", target, actor, func(live *objectLocatorStore) bool {
			_, exists := live.overrides[target]
			return !exists && live.locators[locator] == nil && !a.retainedObjectReference("", locator)
		}, func(cp *objectLocatorStore) (ObjectLocatorOverride, error) { return cp.upsertOverride(req) }, audit, authorize)
	})
	if ok {
		writeJSON(w, result)
	}
}

func (a *adminServer) handleObjectLocatorOverrideDelete(w http.ResponseWriter, r *http.Request) {
	if !a.requireNamedGovernance(w, r, roleReviewer) {
		return
	}
	id := r.PathValue("override_id")
	if r.URL.RawQuery != "" || !validSequenceOperationID(id) {
		http.Error(w, "invalid override selector", 400)
		return
	}
	result, ok := a.runObservationManagement(w, r, "object_locator_overrides", func(actor string, audit func(string, string, string) auditEntry, authorize func() bool) (any, error) {
		if a.srv.objectLocators == nil {
			return nil, errInvestigationConflict
		}
		return a.srv.objectLocators.commitManagement(a.srv.configPath, "override_delete", id, actor, func(live *objectLocatorStore) bool {
			prior, found := live.overrides[id]
			return found && prior.ID == id && prior.Action == objectLocatorOverrideSuppress && validObjectLocatorOverride(prior) && !a.retainedObjectReference("", objectLocatorID(prior.OperationID, prior.Location, prior.Field))
		}, func(cp *objectLocatorStore) (ObjectLocatorOverride, error) { return cp.deleteOverride(id) }, audit, authorize)
	})
	if ok {
		if v, valid := result.(ObjectLocatorOverride); valid {
			writeJSON(w, map[string]any{"ok": true, "id": v.ID})
		} else {
			http.Error(w, "result unavailable", 503)
		}
	}
}

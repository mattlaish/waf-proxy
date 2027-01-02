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
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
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

// Step 3 decision stores: decisions are kept as their own keyed lists, so a
// decision about something the standby has not observed yet simply waits
// there until it appears (owner decision: hold until seen). Lists are sorted
// so the digest is stable.
type haLocatorIntent struct {
	Overrides []ObjectLocatorOverride `json:"overrides"`
}

type haSequenceIntent struct {
	Controls   []SequenceSiteControl `json:"controls"`
	Exceptions []SequenceException   `json:"exceptions"`
}

type haBOLAIntent struct {
	Policies []BOLAPolicy         `json:"policies"`
	Reviews  []BOLAEvidenceReview `json:"reviews"`
}

// haOpDecision is an operator decision on one observed operation, keyed by
// its stable discovery identity.
type haOpDecision struct {
	ID             string `json:"id"`
	Site           string `json:"site"`
	Method         string `json:"method"`
	DiscoveryPath  string `json:"discovery_path"`
	Path           string `json:"path"`
	Classification string `json:"classification"`
	Ignored        bool   `json:"ignored"`
}

type haOpIntent struct {
	Decisions []haOpDecision `json:"decisions"`
}

// opDecisionOf reports the decision carried by an operation, if any. A new
// operation is classified API, not ignored and not reclassified.
func opDecisionOf(op *apiOperation) (haOpDecision, bool) {
	if !op.Ignored && op.DiscoveryPath == "" && op.Classification == "API" {
		return haOpDecision{}, false
	}
	disc := op.Path
	if op.DiscoveryPath != "" {
		disc = op.DiscoveryPath
	}
	return haOpDecision{ID: op.ID, Site: op.Site, Method: op.Method, DiscoveryPath: disc, Path: op.Path, Classification: op.Classification, Ignored: op.Ignored}, true
}

func validOpDecision(d haOpDecision) bool {
	switch d.Classification {
	case "API", "NON_API", "STATIC", "UNKNOWN":
	default:
		return false
	}
	return d.ID == apiOperationID(d.Site, d.Method, d.DiscoveryPath) && strings.HasPrefix(d.Path, "/") && len(d.Path) <= 2048 &&
		!strings.ContainsAny(d.Path, "\x00\r\n\t ?#") && strings.HasPrefix(d.DiscoveryPath, "/") && normalizeAPIOperationPath(d.DiscoveryPath) == d.DiscoveryPath
}

func applyOpDecision(op *apiOperation, d haOpDecision) {
	op.Ignored, op.Classification = d.Ignored, d.Classification
	if d.Path != d.DiscoveryPath {
		op.DiscoveryPath, op.Path, op.Confidence = d.DiscoveryPath, d.Path, 1.0
	} else {
		op.DiscoveryPath, op.Path = "", d.DiscoveryPath
	}
	op.Fingerprint = operationFingerprint(op.Method, op.Path)
}

// retainedPath is the operation's discovery path (its original identity).
func retainedPath(op *apiOperation) string {
	if op.DiscoveryPath != "" {
		return op.DiscoveryPath
	}
	return op.Path
}

func haHeldOpsPath(configPath string) string { return configPath + ".ha-held-operations.json" }

func (s *apiOperationStore) loadHeld(configPath string) error {
	var in haOpIntent
	raw, err := packageReadState(haHeldOpsPath(configPath), packageAPIStateMax, false)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := haDecodeIntent(raw, &in); err != nil {
		return err
	}
	held := map[string]haOpDecision{}
	for _, d := range in.Decisions {
		if !validOpDecision(d) {
			return errors.New("invalid held operation decision")
		}
		held[d.ID] = d
	}
	s.mu.Lock()
	s.held = held
	s.mu.Unlock()
	return nil
}

// haContractIntent carries imported contracts and version comparisons. Match
// results stay local: the standby rematches against its own observations of
// the same site. Rows that matched nothing carry no operation identity and are
// copied as-is.
type haContractIntent struct {
	Contracts         map[string]APIContract         `json:"contracts"`
	Versions          map[string]APIContractVersion  `json:"versions"`
	ContractVersions  map[string][]string            `json:"contract_versions"`
	Operations        map[string][]ContractOperation `json:"operations"`
	Diffs             map[string][]ContractDiff      `json:"diffs"`
	MatchSites        map[string]string              `json:"match_sites"`
	UnmatchedBindings map[string][]OperationBinding  `json:"unmatched_bindings"`
}

func haContractSitesPath(configPath string) string { return configPath + ".ha-contract-sites.json" }

// haContractMatchSite finds the site a binding set was matched against from
// this node's own observed operations.
func haContractMatchSite(ops *apiOperationStore, rows []OperationBinding) string {
	for _, b := range rows {
		if b.Status != "MATCHED" || b.APIOperationID == "" {
			continue
		}
		if op, ok := ops.get(b.APIOperationID); ok && scopeName(op.Site) {
			return op.Site
		}
	}
	return ""
}

func (s *server) haContractSites() (map[string]string, bool) {
	sites := map[string]string{}
	raw, err := packageReadState(haContractSitesPath(s.configPath), packageAPIStateMax, false)
	if os.IsNotExist(err) {
		return sites, true
	}
	if err != nil || haDecodeIntent(raw, &sites) != nil || sites == nil {
		return nil, false
	}
	return sites, true
}

// Schema review approvals. An approval is bound to the learned field shape it
// reviewed; the standby applies it only to a candidate of the same shape and
// otherwise holds it until its own learning reaches that shape.
type haSchemaField struct {
	Path      string   `json:"path"`
	Location  string   `json:"location"`
	Sensitive bool     `json:"sensitive"`
	Required  bool     `json:"required"`
	Types     []string `json:"types"`
	Dominant  string   `json:"dominant"`
	Formats   []string `json:"formats"`
	Enum      []string `json:"enum"`
}

type haSchemaApproval struct {
	ID          string          `json:"id"`
	OperationID string          `json:"operation_id"`
	Shape       []haSchemaField `json:"shape"`
}

type haSchemaIntent struct {
	Approvals []haSchemaApproval `json:"approvals"`
}

func haSchemaShape(c *SchemaCandidate) []haSchemaField {
	out := make([]haSchemaField, 0, len(c.Fields))
	for _, f := range c.Fields {
		out = append(out, haSchemaField{Path: f.Path, Location: f.Location, Sensitive: f.Sensitive, Required: f.RequiredCandidate,
			Types: append([]string{}, sortedCountKeys(f.TypeCounts)...), Dominant: dominantObservedType(f.TypeCounts),
			Formats: append([]string{}, f.Formats...), Enum: append([]string{}, f.EnumCandidate...)})
	}
	return out
}

func haSchemaShapeEqual(a, b []haSchemaField) bool {
	x, e1 := json.Marshal(a)
	y, e2 := json.Marshal(b)
	return e1 == nil && e2 == nil && string(x) == string(y)
}

// haSchemaApproved reports a current operator approval of this exact version.
func haSchemaApproved(c *SchemaCandidate) bool {
	return c != nil && c.Status == "REVIEWED" && c.Review != nil && c.Review.Source == "operator" && c.Review.Recommendation == "approved" && c.Review.CandidateVersion == c.Version
}

func haHeldSchemaPath(configPath string) string { return configPath + ".ha-held-schema-reviews.json" }

func (s *server) haHeldSchema() (map[string]haSchemaApproval, bool) {
	held := map[string]haSchemaApproval{}
	raw, err := packageReadState(haHeldSchemaPath(s.configPath), packageAPIStateMax, false)
	if os.IsNotExist(err) {
		return held, true
	}
	var in haSchemaIntent
	if err != nil || haDecodeIntent(raw, &in) != nil {
		return nil, false
	}
	for _, a := range in.Approvals {
		held[a.ID] = a
	}
	return held, true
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
		{name: "object_locator_overrides",
			intent: func(s *server) ([]byte, bool) {
				st := s.objectLocators
				if st == nil {
					return nil, false
				}
				st.saveMu.Lock()
				pending := st.pending != nil || st.runtimeMismatchFence
				st.saveMu.Unlock()
				if pending {
					return nil, false
				}
				st.mu.RLock()
				out := make([]ObjectLocatorOverride, 0, len(st.overrides))
				for _, v := range st.overrides {
					out = append(out, v)
				}
				st.mu.RUnlock()
				sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
				raw, err := json.Marshal(haLocatorIntent{Overrides: out})
				return raw, err == nil
			},
			apply: func(s *server, raw []byte) error {
				var in haLocatorIntent
				if err := haDecodeIntent(raw, &in); err != nil || in.Overrides == nil || len(in.Overrides) > objectLocatorMaxOverrides {
					return errors.New("invalid locator override intent")
				}
				next := make(map[string]ObjectLocatorOverride, len(in.Overrides))
				for _, v := range in.Overrides {
					if !validObjectLocatorOverride(v) || next[v.ID].ID != "" {
						return errors.New("invalid locator override")
					}
					next[v.ID] = v
				}
				st := s.objectLocators
				st.mu.Lock()
				prev := st.overrides
				st.overrides = next
				st.mu.Unlock()
				if err := st.save(s.configPath); err != nil {
					st.mu.Lock()
					st.overrides = prev
					st.mu.Unlock()
					return err
				}
				return nil
			}},
		{name: "sequence_decisions",
			intent: func(s *server) ([]byte, bool) {
				st := s.sequence
				if st == nil {
					return nil, false
				}
				st.saveMu.Lock()
				pending := st.pending != nil || st.runtimeMismatchFence
				st.saveMu.Unlock()
				if pending {
					return nil, false
				}
				st.stateMu.Lock()
				in := haSequenceIntent{Controls: make([]SequenceSiteControl, 0, len(st.controls)), Exceptions: make([]SequenceException, 0, len(st.exceptions))}
				for _, v := range st.controls {
					in.Controls = append(in.Controls, v)
				}
				for _, v := range st.exceptions {
					in.Exceptions = append(in.Exceptions, v)
				}
				st.stateMu.Unlock()
				sort.Slice(in.Controls, func(i, j int) bool { return in.Controls[i].Site < in.Controls[j].Site })
				sort.Slice(in.Exceptions, func(i, j int) bool { return in.Exceptions[i].ID < in.Exceptions[j].ID })
				raw, err := json.Marshal(in)
				return raw, err == nil
			},
			apply: func(s *server, raw []byte) error {
				var in haSequenceIntent
				if err := haDecodeIntent(raw, &in); err != nil || in.Controls == nil || in.Exceptions == nil {
					return errors.New("invalid sequence decision intent")
				}
				now := time.Now()
				controls := make(map[string]SequenceSiteControl, len(in.Controls))
				for _, c := range in.Controls {
					// Owner decision: apply DETECT even before the standby's own
					// workflow matures (detect only alerts, never blocks).
					if !validSequenceSite(c.Site) || !validSequenceMode(c.Mode) || controls[c.Site].Site != "" {
						return errors.New("invalid sequence site control")
					}
					controls[c.Site] = c
				}
				exceptions := make(map[string]SequenceException, len(in.Exceptions))
				for _, x := range in.Exceptions {
					if !validSequenceException(x, now) || exceptions[x.ID].ID != "" {
						return errors.New("invalid sequence exception")
					}
					exceptions[x.ID] = x
				}
				st := s.sequence
				st.stateMu.Lock()
				prevC, prevE := st.controls, st.exceptions
				st.controls, st.exceptions = controls, exceptions
				st.stateMu.Unlock()
				if err := st.save(s.configPath); err != nil {
					st.stateMu.Lock()
					st.controls, st.exceptions = prevC, prevE
					st.stateMu.Unlock()
					return err
				}
				return nil
			}},
		{name: "bola_decisions",
			intent: func(s *server) ([]byte, bool) {
				st := s.bolaPolicy
				if st == nil {
					return nil, false
				}
				st.mu.RLock()
				defer st.mu.RUnlock()
				if st.pending != nil || st.persistenceUncertain || st.runtimeMismatchFence {
					return nil, false
				}
				in := haBOLAIntent{Policies: make([]BOLAPolicy, 0, len(st.policies)), Reviews: make([]BOLAEvidenceReview, 0, len(st.reviews))}
				for _, p := range st.policies {
					in.Policies = append(in.Policies, *p)
				}
				for _, r := range st.reviews {
					in.Reviews = append(in.Reviews, *r)
				}
				sort.Slice(in.Policies, func(i, j int) bool { return in.Policies[i].ID < in.Policies[j].ID })
				sort.Slice(in.Reviews, func(i, j int) bool { return in.Reviews[i].CandidateID < in.Reviews[j].CandidateID })
				raw, err := json.Marshal(in)
				return raw, err == nil
			},
			apply: func(s *server, raw []byte) error {
				var in haBOLAIntent
				if err := haDecodeIntent(raw, &in); err != nil || in.Policies == nil || in.Reviews == nil || len(in.Policies) > bolaPolicyMaxRules || len(in.Reviews) > bolaReviewMaxRecords {
					return errors.New("invalid BOLA decision intent")
				}
				now := time.Now().UTC()
				policies := make(map[string]*BOLAPolicy, len(in.Policies))
				for i := range in.Policies {
					p := in.Policies[i]
					if !validBOLAPolicy(p, now) || policies[p.ID] != nil {
						return errors.New("invalid BOLA policy")
					}
					policies[p.ID] = &p
				}
				reviews := make(map[string]*BOLAEvidenceReview, len(in.Reviews))
				for i := range in.Reviews {
					r := in.Reviews[i]
					if !validBOLAEvidenceReview(r, now) || reviews[r.CandidateID] != nil {
						return errors.New("invalid BOLA evidence review")
					}
					reviews[r.CandidateID] = &r
				}
				st := s.bolaPolicy
				st.mu.Lock()
				defer st.mu.Unlock()
				if st.pending != nil {
					return errors.New("local BOLA transaction unresolved")
				}
				prevP, prevR := st.policies, st.reviews
				st.policies, st.reviews = policies, reviews
				if err := st.saveLocked(s.configPath, now); err != nil {
					st.policies, st.reviews = prevP, prevR
					return err
				}
				return nil
			}},
		{name: "api_operations",
			intent: func(s *server) ([]byte, bool) {
				st := s.apiOps
				if st == nil {
					return nil, false
				}
				st.saveMu.Lock()
				pending := st.pending != nil || st.runtimeMismatchFence
				st.saveMu.Unlock()
				if pending {
					return nil, false
				}
				st.mu.RLock()
				in := haOpIntent{Decisions: []haOpDecision{}}
				for _, op := range st.ops {
					if d, ok := opDecisionOf(op); ok {
						in.Decisions = append(in.Decisions, d)
					}
				}
				for _, d := range st.held {
					in.Decisions = append(in.Decisions, d)
				}
				st.mu.RUnlock()
				sort.Slice(in.Decisions, func(i, j int) bool { return in.Decisions[i].ID < in.Decisions[j].ID })
				raw, err := json.Marshal(in)
				return raw, err == nil
			},
			apply: func(s *server, raw []byte) error {
				var in haOpIntent
				if err := haDecodeIntent(raw, &in); err != nil || in.Decisions == nil || len(in.Decisions) > 10000 {
					return errors.New("invalid operation decision intent")
				}
				want := map[string]haOpDecision{}
				for _, d := range in.Decisions {
					if !validOpDecision(d) || want[d.ID].ID != "" {
						return errors.New("invalid operation decision")
					}
					want[d.ID] = d
				}
				st := s.apiOps
				st.mu.Lock()
				prevOps := map[string]*apiOperation{} // only the records this apply replaces
				prevHeld := st.held
				held := map[string]haOpDecision{}
				for id, d := range want {
					if op := st.ops[id]; op != nil {
						next := cloneAPIOperation(*op)
						applyOpDecision(&next, d)
						prevOps[id], st.ops[id] = op, &next
					} else {
						held[id] = d // hold until seen
					}
				}
				for id, op := range st.ops {
					if _, keep := want[id]; keep {
						continue
					}
					if _, has := opDecisionOf(op); has { // withdrawn on the active node
						next := cloneAPIOperation(*op)
						applyOpDecision(&next, haOpDecision{Path: retainedPath(op), DiscoveryPath: retainedPath(op), Classification: "API"})
						prevOps[id], st.ops[id] = op, &next
					}
				}
				st.held = held
				st.mu.Unlock()
				restore := func() {
					st.mu.Lock()
					for id, op := range prevOps {
						st.ops[id] = op
					}
					st.held = prevHeld
					st.mu.Unlock()
				}
				// Held list first: a decision the standby has acknowledged must
				// survive a restart before the observed records change.
				list := haOpIntent{Decisions: make([]haOpDecision, 0, len(held))}
				for _, d := range held {
					list.Decisions = append(list.Decisions, d)
				}
				sort.Slice(list.Decisions, func(i, j int) bool { return list.Decisions[i].ID < list.Decisions[j].ID })
				if err := atomicWriteJSONMode(haHeldOpsPath(s.configPath), list, true, packageAPIStateMax); err != nil {
					restore()
					return err
				}
				if err := st.save(s.configPath); err != nil {
					restore()
					return err
				}
				return nil
			}},
		{name: "api_contracts",
			intent: func(s *server) ([]byte, bool) {
				st := s.contracts
				if st == nil || s.apiOps == nil {
					return nil, false
				}
				rt := s.rt.Load()
				standby := rt != nil && rt.cfg.HA.Enabled && rt.cfg.HA.Role != "primary"
				var local map[string]string
				if standby {
					var ok bool
					if local, ok = s.haContractSites(); !ok {
						return nil, false
					}
				}
				st.mu.RLock()
				if st.pending != nil || st.importUncertain {
					st.mu.RUnlock()
					return nil, false
				}
				v := st.snapshotLocked()
				st.mu.RUnlock()
				in := haContractIntent{Contracts: v.Contracts, Versions: v.Versions, ContractVersions: v.ContractVersions, Operations: v.Operations, Diffs: v.Diffs, MatchSites: map[string]string{}, UnmatchedBindings: map[string][]OperationBinding{}}
				for ver, rows := range v.Bindings {
					site := ""
					if standby {
						site = local[ver]
					} else {
						site = haContractMatchSite(s.apiOps, rows)
					}
					if site != "" {
						in.MatchSites[ver] = site
					} else {
						in.UnmatchedBindings[ver] = rows
					}
				}
				raw, err := json.Marshal(in)
				return raw, err == nil
			},
			apply: func(s *server, raw []byte) error {
				var in haContractIntent
				if err := haDecodeIntent(raw, &in); err != nil || in.MatchSites == nil || in.UnmatchedBindings == nil {
					return errors.New("invalid contract intent")
				}
				v := contractStateFile{Version: contractReviewStateVersion, Saved: time.Now().UTC(), Contracts: in.Contracts, Versions: in.Versions, ContractVersions: in.ContractVersions, Operations: in.Operations, Diffs: in.Diffs, Bindings: map[string][]OperationBinding{}}
				observed := s.apiOps.snapshot()
				for ver, site := range in.MatchSites {
					x, ok := v.Versions[ver]
					if _, dup := in.UnmatchedBindings[ver]; !ok || dup || !scopeName(site) {
						return errors.New("invalid contract match site")
					}
					rows := matchContractOperations(x, v.Operations[ver], reviewedMatchObservations(observed, site)) // rematch locally
					for i := range rows {
						if rows[i].Status != "MATCHED" {
							rows[i].APIOperationID = ""
						}
					}
					if rows == nil {
						rows = []OperationBinding{}
					}
					v.Bindings[ver] = rows
				}
				for ver, rows := range in.UnmatchedBindings {
					if rows == nil {
						rows = []OperationBinding{}
					}
					v.Bindings[ver] = rows
				}
				if err := validateContractV3State(v); err != nil {
					return err
				}
				st := s.contracts
				st.mu.Lock()
				defer st.mu.Unlock()
				if st.pending != nil || st.importUncertain {
					return errors.New("contract store requires recovery")
				}
				if err := atomicWriteJSONMode(haContractSitesPath(s.configPath), in.MatchSites, true, packageAPIStateMax); err != nil {
					return err
				}
				if err := atomicWriteJSONMode(apiSecurityStatePath(s.configPath, "api-contracts.json"), v, true, packageAPIStateMax); err != nil {
					if errors.Is(err, errStateDirectorySync) {
						st.adoptLocked(v)
						st.importUncertain = true
					}
					return err
				}
				st.adoptLocked(v)
				return nil
			}},
		{name: "schema_reviews",
			intent: func(s *server) ([]byte, bool) {
				st := s.schema
				if st == nil {
					return nil, false
				}
				rt := s.rt.Load()
				standby := rt != nil && rt.cfg.HA.Enabled && rt.cfg.HA.Role != "primary"
				held := map[string]haSchemaApproval{}
				if standby {
					var ok bool
					if held, ok = s.haHeldSchema(); !ok {
						return nil, false
					}
				}
				st.mu.RLock()
				if st.pending != nil || st.reviewUncertain {
					st.mu.RUnlock()
					return nil, false
				}
				in := haSchemaIntent{Approvals: []haSchemaApproval{}}
				for id, c := range st.candidates {
					if haSchemaApproved(c) {
						in.Approvals = append(in.Approvals, haSchemaApproval{ID: id, OperationID: c.OperationID, Shape: haSchemaShape(c)})
					}
				}
				for id, a := range held {
					// A held approval whose candidate has now reached the
					// reviewed shape is left out, so the next sync applies it.
					if c := st.candidates[id]; c != nil && (c.Status == "CANDIDATE" || c.Status == "REVIEWED") && haSchemaShapeEqual(haSchemaShape(c), a.Shape) {
						continue
					}
					in.Approvals = append(in.Approvals, a)
				}
				st.mu.RUnlock()
				sort.Slice(in.Approvals, func(i, j int) bool { return in.Approvals[i].ID < in.Approvals[j].ID })
				raw, err := json.Marshal(in)
				return raw, err == nil
			},
			apply: func(s *server, raw []byte) error {
				var in haSchemaIntent
				if err := haDecodeIntent(raw, &in); err != nil || in.Approvals == nil || len(in.Approvals) > 10000 {
					return errors.New("invalid schema review intent")
				}
				want := map[string]haSchemaApproval{}
				for _, a := range in.Approvals {
					if !validSchemaReviewID(a.ID) || a.ID != schemaCandidateID(a.OperationID) || a.Shape == nil || len(a.Shape) > 4096 || want[a.ID].ID != "" {
						return errors.New("invalid schema approval")
					}
					want[a.ID] = a
				}
				st := s.schema
				st.saveMu.Lock()
				defer st.saveMu.Unlock()
				st.mu.Lock()
				defer st.mu.Unlock()
				if st.pending != nil || st.reviewUncertain {
					return errors.New("schema store requires recovery")
				}
				now := time.Now().UTC()
				prev := map[string]*SchemaCandidate{}
				held := haSchemaIntent{Approvals: []haSchemaApproval{}}
				for id, a := range want {
					c := st.candidates[id]
					if c == nil || c.OperationID != a.OperationID || !(c.Status == "CANDIDATE" || c.Status == "REVIEWED") || !haSchemaShapeEqual(haSchemaShape(c), a.Shape) {
						held.Approvals = append(held.Approvals, a) // hold until the same shape is learned here
						continue
					}
					if haSchemaApproved(c) {
						continue
					}
					next := cloneSchemaCandidate(c)
					next.Status, next.UpdatedAt = "REVIEWED", now
					next.Review = &SchemaReviewRecommendation{Recommendation: "approved", Confidence: 100, Reason: "exact operator review on the active HA node", ReviewedAt: now, Source: "operator", CandidateVersion: next.Version}
					prev[id], st.candidates[id] = c, next
				}
				for id, c := range st.candidates {
					if _, keep := want[id]; keep || !haSchemaApproved(c) {
						continue
					}
					next := cloneSchemaCandidate(c) // withdrawn on the active node
					next.Status, next.UpdatedAt = "CANDIDATE", now
					next.Review = &SchemaReviewRecommendation{Recommendation: "returned_to_candidate", Confidence: 100, Reason: "returned on the active HA node", ReviewedAt: now, Source: "operator", CandidateVersion: next.Version}
					prev[id], st.candidates[id] = c, next
				}
				restore := func() {
					for id, c := range prev {
						st.candidates[id] = c
					}
				}
				sort.Slice(held.Approvals, func(i, j int) bool { return held.Approvals[i].ID < held.Approvals[j].ID })
				if err := atomicWriteJSONMode(haHeldSchemaPath(s.configPath), held, true, packageAPIStateMax); err != nil {
					restore()
					return err
				}
				if err := st.writeExactSchemaSnapshotLocked(s.configPath); err != nil {
					if errors.Is(err, errStateDirectorySync) {
						st.reviewUncertain = true
					} else {
						restore()
					}
					return err
				}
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
	if ticketsChanged, err := a.haSyncTicketKeys(ctx, client, c); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	} else if ticketsChanged {
		changed = append(changed, "tls_ticket_keys")
	}
	if totpChanged, err := a.haSyncTOTPState(ctx, client, c); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	} else if totpChanged {
		changed = append(changed, "totp_state")
	}
	return changed, firstErr
}

const haTOTPStateMaxBytes = 1 << 20 // 1 MiB safety bound

// handleHAPeerTOTPState exchanges TOTP state snapshots with the standby node
// over the authenticated HA peer lane. Merges are strictly monotonic so replay
// guards and spent recovery codes never regress on failover.
func (a *adminServer) handleHAPeerTOTPState(w http.ResponseWriter, r *http.Request) {
	rt := a.srv.rt.Load()
	if rt == nil || !haPeerLaneConfig(rt.cfg.HA) || rt.cfg.HA.Role != "primary" {
		http.Error(w, "totp state sync unavailable", http.StatusConflict)
		return
	}
	var peer totpPersistedState
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, haTOTPStateMaxBytes+1))
		if err != nil || len(raw) > haTOTPStateMaxBytes {
			http.Error(w, "totp state payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &peer); err != nil {
				http.Error(w, "invalid totp state payload", http.StatusBadRequest)
				return
			}
			if _, err := a.mergeTOTPStateSnapshot(peer); err != nil {
				http.Error(w, "failed to persist merged totp state", http.StatusInternalServerError)
				return
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(haEpochHeader, strconv.FormatUint(a.srv.haLocalEpoch(), 10))
	writeJSON(w, a.exportTOTPStateSnapshot())
}

// haSyncTOTPState runs on the standby inside haSyncStores: pushes local TOTP
// state to the active node and monotonically merges the active node's snapshot.
// HTTP 404 is treated as a no-op for rolling-upgrade compatibility.
func (a *adminServer) haSyncTOTPState(ctx context.Context, client *http.Client, c HAConfig) (bool, error) {
	local := a.exportTOTPStateSnapshot()
	body, err := json.Marshal(local)
	if err != nil {
		return false, err
	}
	if len(body) > haTOTPStateMaxBytes {
		return false, errors.New("local totp state exceeds sync size limit")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, trimSlash(c.PeerURL)+"/api/ha/peer-totp-state", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.PeerToken)
	req.Header.Set("X-WAF-HA-Sync", "v2")
	req.Header.Set(haEpochHeader, strconv.FormatUint(a.srv.haLocalEpoch(), 10))
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if pe, ok := parseHAEpoch(resp.Header.Get(haEpochHeader)); ok && pe > 0 {
		if _, rerr := a.srv.haReconcileRole(pe); rerr != nil && a.srv.log != nil {
			a.srv.log.Error("HA epoch reconcile failed", "err", rerr)
		}
	}
	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, errors.New("peer totp state sync unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, haTOTPStateMaxBytes+1))
	if err != nil || len(raw) > haTOTPStateMaxBytes {
		return false, errors.New("invalid peer totp state response")
	}
	var peer totpPersistedState
	if err := json.Unmarshal(raw, &peer); err != nil {
		return false, errors.New("invalid peer totp state json")
	}
	return a.mergeTOTPStateSnapshot(peer)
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
			if _, err := s.haReconcileRole(pe); err != nil && s.log != nil {
				s.log.Error("HA epoch reconcile failed", "err", err)
			}
		}
	}
	if resp.StatusCode != http.StatusOK {
		return out, errors.New("peer store intent unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, haStoreIntentMax+4096+1))
	if err != nil || len(raw) > haStoreIntentMax+4096 || json.Unmarshal(raw, &out) != nil || len(out.Intent) > haStoreIntentMax || !scopeDigest(out.SHA256) || out.Name != name {
		return haStoreIntentReply{}, errors.New("invalid peer store intent")
	}
	return out, nil
}

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

// Only policy-owned fields are editable. All other Config fields (including
// credentials, identity, HA and network topology) remain unchanged.
type reviewSitePolicy struct {
	Name               string                   `json:"name"`
	Policy             string                   `json:"policy"`
	EngineMode         string                   `json:"engine_mode"`
	PagePolicies       []PagePolicy             `json:"page_policies"`
	TemporaryException *reviewException         `json:"temporary_exception,omitempty"`
	RuleVersion        *siteRuleVersion         `json:"rule_version,omitempty"`
	LoginObservation   *loginObservationConfig  `json:"login_observation,omitempty"`
	SignalObservation  *signalObservationConfig `json:"signal_observation,omitempty"`
	ThreatPolicy       *threatPolicyConfig      `json:"threat_policy,omitempty"`
	CSRFContract       *csrfContractConfig      `json:"csrf_contract,omitempty"`
	CookieContract     *cookieContractConfig    `json:"cookie_contract,omitempty"`
	WebSocketProtocol  *websocketProtocolConfig `json:"websocket_protocol,omitempty"`
	UploadPolicy       *uploadSitePolicy        `json:"upload_policy,omitempty"`
}
type reviewPolicySet struct {
	EngineMode       string                   `json:"engine_mode"`
	Policies         []PolicyConfig           `json:"policies"`
	Sites            []reviewSitePolicy       `json:"sites"`
	RuntimeSettings  *reviewRuntimeSettings   `json:"runtime_settings,omitempty"`
	Routing          *reviewRouting           `json:"routing,omitempty"`
	Topology         *reviewTopologyInventory `json:"topology,omitempty"`
	SiteInventory    *reviewSiteInventory     `json:"site_inventory,omitempty"`
	ProfileInventory *[]Profile               `json:"profile_inventory,omitempty"`
	ServiceSettings  *reviewServiceSettings   `json:"service_settings,omitempty"`
}

func policyProjection(c Config) reviewPolicySet {
	p := reviewPolicySet{EngineMode: c.EngineMode, Policies: c.Policies, Sites: make([]reviewSitePolicy, 0, len(c.Sites)), RuntimeSettings: reviewedRuntimeSettings(c), Routing: reviewedRouting(c), Topology: reviewedTopology(c), SiteInventory: reviewedSiteInventory(c), ProfileInventory: reviewedProfiles(c), ServiceSettings: reviewedServiceSettings(c)}
	for _, s := range c.Sites {
		p.Sites = append(p.Sites, reviewSitePolicy{s.Name, s.Policy, s.EngineMode, s.PagePolicies, s.TemporaryException, s.RuleVersion, s.LoginObservation, s.SignalObservation, s.ThreatPolicy, s.CSRFContract, s.CookieContract, s.WebSocketProtocol, s.UploadPolicy})
	}
	return p
}
func reviewCandidate(current Config, p reviewPolicySet) (Config, error) {
	return reviewCandidateWithDraft(current, p, nil)
}

// reviewCandidateWithDraft builds the candidate; draft may supply new secret
// values for a reviewed service settings change (see reviewServiceSettings).
func reviewCandidateWithDraft(current Config, p reviewPolicySet, draft *Config) (Config, error) {
	serviceChanged := p.ServiceSettings != nil && !sameJSON(p.ServiceSettings, reviewedServiceSettings(current))
	if p.RuntimeSettings != nil && p.RuntimeSettings.DurableSecurityHistoryIngress == nil {
		settings := *p.RuntimeSettings
		value := current.DurableSecurityHistoryIngress
		settings.DurableSecurityHistoryIngress = &value
		p.RuntimeSettings = &settings
	}
	c, err := cloneConfig(current)
	if err != nil {
		return Config{}, err
	}
	if changed, err := applyReviewedSiteInventory(current, &c, p); changed || err != nil {
		if err == nil && serviceChanged {
			err = serviceErr("service settings change must be reviewed on its own; apply the other changes first")
		}
		if err != nil {
			return Config{}, err
		}
		if err = c.validate(); err != nil {
			return Config{}, err
		}
		if err := reviewApplicationSessionRevocations(current, c); err != nil {
			return Config{}, err
		}
		return c, nil
	}
	if changed, err := applyReviewedProfiles(current, &c, p); changed || err != nil {
		if err == nil && serviceChanged {
			err = serviceErr("service settings change must be reviewed on its own; apply the other changes first")
		}
		if err != nil {
			return Config{}, err
		}
		if err = c.validate(); err != nil {
			return Config{}, err
		}
		if err := reviewApplicationSessionRevocations(current, c); err != nil {
			return Config{}, err
		}
		return c, nil
	}
	if p.Policies == nil || p.Sites == nil || len(p.Sites) != len(c.Sites) {
		return Config{}, errors.New("complete policy projection required")
	}
	if err := applyReviewedRuntimeSettings(current, &c, p); err != nil {
		return Config{}, err
	}
	if err := applyReviewedServiceSettings(current, &c, p, draft); err != nil {
		return Config{}, err
	}
	topology, err := applyReviewedTopology(current, &c, p)
	if err != nil {
		return Config{}, err
	}
	if !topology {
		if err := applyReviewedRouting(current, &c, p); err != nil {
			return Config{}, err
		}
	}
	// Inventory authoring uses the same proposal/intent/apply authority. A
	// new name may clone one existing policy; arbitrary paths are never added.
	if err := validateReviewedPolicyInventory(current, p); err != nil {
		return Config{}, err
	}
	byName := map[string]reviewSitePolicy{}
	for _, v := range p.Sites {
		if _, ok := byName[v.Name]; ok {
			return Config{}, errors.New("duplicate site")
		}
		byName[v.Name] = v
	}
	for i := range c.Sites {
		v, ok := byName[c.Sites[i].Name]
		if !ok {
			return Config{}, errors.New("site inventory changed")
		}
		c.Sites[i].Policy = v.Policy
		c.Sites[i].EngineMode = v.EngineMode
		c.Sites[i].PagePolicies = v.PagePolicies
		c.Sites[i].TemporaryException = v.TemporaryException
		c.Sites[i].RuleVersion = v.RuleVersion
		c.Sites[i].LoginObservation = v.LoginObservation
		c.Sites[i].SignalObservation = v.SignalObservation
		c.Sites[i].ThreatPolicy = v.ThreatPolicy
		c.Sites[i].CSRFContract = v.CSRFContract
		c.Sites[i].CookieContract = v.CookieContract
		c.Sites[i].WebSocketProtocol = v.WebSocketProtocol
		c.Sites[i].UploadPolicy = v.UploadPolicy
		delete(byName, v.Name)
	}
	c.EngineMode = p.EngineMode
	c.Policies = p.Policies
	if err := reviewUploadPolicyChanges(current, c); err != nil {
		return Config{}, err
	}
	if p.SiteInventory != nil && !reflect.DeepEqual(p.SiteInventory, reviewedSiteInventory(current)) && !reflect.DeepEqual(p.SiteInventory, reviewedSiteInventory(c)) {
		return Config{}, errors.New("site inventory projection mismatch")
	}
	if c.HA.Enabled && c.HA.SyncConfig && (!haPeerLaneConfig(c.HA) || c.HA.Role != "primary" || !haPeerPolicyOnly(current, c)) {
		return Config{}, errors.New("HA review supports only admitted primary typed permanent policy transactions")
	}
	if c.Notify.ClearWebhook {
		return Config{}, errors.New("unresolved configuration intent")
	}
	if err := c.validate(); err != nil {
		return Config{}, err
	}
	if err := reviewApplicationSessionRevocations(current, c); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Changes to temporary exceptions must be isolated from permanent policy edits.
// Retained/expired metadata is not an activation grant. A new review may remove
// a grant or submit a different explicit specification, never silently renew it.
func reviewExceptionChanges(current, candidate Config, emergency *reviewEmergency, now time.Time) (map[string]reviewException, error) {
	if siteLifecycleChanged(current, candidate) {
		if !exactSiteLifecycleDelta(current, candidate) || emergency != nil {
			return nil, errors.New("invalid site lifecycle exception boundary")
		}
		return map[string]reviewException{}, nil
	}
	before, after := policyProjection(current), policyProjection(candidate)
	grants := map[string]reviewException{}
	changed, configured := false, 0
	for i := range after.Sites {
		a, b := before.Sites[i].TemporaryException, after.Sites[i].TemporaryException
		before.Sites[i].TemporaryException = nil
		after.Sites[i].TemporaryException = nil
		if b != nil {
			configured++
			if b.validate() != nil {
				return nil, errors.New("invalid temporary exception")
			}
		}
		if sameReviewException(a, b) {
			continue
		}
		changed = true
		if b == nil {
			continue
		}
		deadline, _ := b.expiry()
		limit := maxReviewExceptionTTL
		if emergency != nil {
			limit = maxEmergencyExceptionTTL
		}
		if !now.Before(deadline) || deadline.After(now.Add(limit)) {
			return nil, errors.New("temporary exception deadline outside allowed window")
		}
		mode := after.Sites[i].EngineMode
		if mode == "" {
			mode = after.EngineMode
		}
		if mode != "On" {
			return nil, errors.New("enforced baseline required")
		}
		for _, p := range after.Sites[i].PagePolicies {
			if p.Mode != "" && p.Mode != "On" {
				return nil, errors.New("site has weaker page mode")
			}
		}
		grants[after.Sites[i].Name] = *b
	}
	if len(grants) > 0 && !candidate.reviewExceptionRuntimeAllowed() {
		return nil, errors.New("temporary exceptions require vector acceleration off")
	}
	if configured > maxReviewExceptionSites {
		return nil, errors.New("too many temporary exceptions")
	}
	if changed && !reflect.DeepEqual(before, after) {
		return nil, errors.New("temporary and permanent policy changes must be separate")
	}
	if emergency != nil && (!changed || !validReviewReason(emergency.Ticket, emergency.Reason)) {
		return nil, errors.New("invalid emergency exception change")
	}
	return grants, nil
}
func reviewCanonicalKeys(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if k == "" {
				return false
			}
			for _, r := range k {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
					return false
				}
			}
			if !reviewCanonicalKeys(child) {
				return false
			}
		}
	case []any:
		for _, child := range x {
			if !reviewCanonicalKeys(child) {
				return false
			}
		}
	}
	return true
}
func reviewJSON(w http.ResponseWriter, r *http.Request, dst any, limits ...int64) bool {
	limit := int64(1 << 20)
	if len(limits) == 1 {
		limit = limits[0]
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil || validateBoundedAPIJSON(raw, true, 32, 512) != nil {
		http.Error(w, "invalid review request", 400)
		return false
	}
	// Reject case aliases at every nesting level before typed decode.
	var tree any
	if json.Unmarshal(raw, &tree) != nil || !reviewCanonicalKeys(tree) {
		http.Error(w, "invalid review request", 400)
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid review request", 400)
		return false
	}
	return true
}
func (a *adminServer) reviewIdentity(r *http.Request, min string) bool {
	return a.namedAuditIdentity(r, min, scopeGlobal)
}

// This extension is deliberately confined to the existing global policy
// proposal/decision workflow. Other durable stores keep their own validators
// and admission requirements until their compatibility is implemented.
// requireNamedGovernance answers 403 before any input parsing when the caller
// is not a live named governance identity, so unauthorized callers learn
// nothing about input shape or store state. Handlers still re-check under
// their own locks.
func (a *adminServer) requireNamedGovernance(w http.ResponseWriter, r *http.Request, min string) bool {
	if a.policyReviewIdentity(r, min) {
		return true
	}
	http.Error(w, "named governance identity required", http.StatusForbidden)
	return false
}

func (a *adminServer) policyReviewIdentity(r *http.Request, min string) bool {
	if a.reviewIdentity(r, min) {
		return true
	}
	id := who(r)
	if a.oidcRequired || a.scopeRequired || a.srv == nil || r.TLS == nil ||
		id.method != "password" || id.scope != scopeGlobal ||
		!validLocalAccountID(id.accountID) || roleRank(id.role) < roleRank(min) {
		return false
	}
	token := r.Header.Get("Authorization")
	if !strings.HasPrefix(token, "Bearer ") || len(r.Header.Values("Authorization")) != 1 || len(token) <= 7 {
		return false
	}
	sess, ok := a.sessions.lookup(token[7:])
	if !ok || sess.method != "password" || sess.user != id.user ||
		sess.accountID != id.accountID || sess.role != id.role {
		return false
	}
	rt := a.srv.rt.Load()
	if rt == nil {
		return false
	}
	for _, u := range rt.cfg.Users {
		if u.Username == sess.user && u.AccountID == sess.accountID &&
			u.Role == sess.role && !u.Disabled {
			return true
		}
	}
	return false
}

func policyReviewActor(id identity) string {
	if id.method == "password" && validLocalAccountID(id.accountID) {
		return localReviewActor(id.accountID)
	}
	return id.user
}

func (a *adminServer) namedAuditIdentity(r *http.Request, min, scope string) bool {
	id := who(r)
	if !a.scopeRequired || a.scopePolicy == nil || id.method != "oidc_mfa" || id.scope != scope || !scopeOIDCUser(id.user) || !a.oidc.correctOrigin(r) || roleRank(id.role) < roleRank(min) {
		return false
	}
	// Check again under applyMu, after waiting behind another review/revocation.
	token := r.Header.Get("Authorization")
	if !strings.HasPrefix(token, "Bearer ") || len(r.Header.Values("Authorization")) != 1 || len(token) <= 7 {
		return false
	}
	s, ok := a.sessions.lookup(token[7:])
	if !ok || s.user != id.user || s.method != id.method || s.role != id.role {
		return false
	}
	fresh, ok := a.scopeIdentity(id, r)
	return ok && fresh.scope == scope
}
func reviewAuditDetail(p policyReview) string {
	detail := fmt.Sprintf("version=%s base=%s target=%s author=%s expires=%s", p.Version, p.Base, p.Target, p.Author, p.Expires.UTC().Format(time.RFC3339))
	if p.Account != nil && p.Account.valid() {
		detail += " account_operation=" + p.Account.Operation + " account_id=" + p.Account.targetID()
	}
	if p.Emergency != nil {
		detail += " emergency_ticket=" + p.Emergency.Ticket
	}
	return detail
}
func (a *adminServer) reviewAudit(id identity, action string, p policyReview) bool {
	return a.audit != nil && a.audit.add(policyReviewActor(id), "policy_review."+action, reviewAuditDetail(p))
}

// policyReviewRuleBases is each site's running rule snapshot as Policy Review
// shows it (also read back by platform-readback).
func policyReviewRuleBases(rt *runtimeState) map[string]any {
	ruleBases := map[string]any{}
	for _, site := range rt.cfg.Sites {
		if snap, ok := rt.ruleSnapshots[site.Name]; ok {
			ruleBases[site.Name] = map[string]any{"snapshot": snap, "context_sha256": ruleContext(rt.cfg, site), "effective_directives": ruleEffectiveDirectives(rt.cfg, site), "effective_directives_sha256": reviewHash([]byte(ruleEffectiveDirectives(rt.cfg, site)))}
		}
	}
	return ruleBases
}

func (a *adminServer) handlePolicyReview(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if !a.policyReviewIdentity(r, roleReviewer) {
		http.Error(w, "named global OIDC MFA reviewer required", 403)
		return
	}
	rt := s.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	base, err := json.Marshal(rt.cfg)
	if err != nil {
		http.Error(w, "configuration unavailable", 503)
		return
	}
	status := map[string]string{}
	for _, site := range rt.cfg.Sites {
		if site.TemporaryException != nil {
			state := "inactive_requires_new_review"
			deadline, err := site.TemporaryException.expiry()
			if err != nil || !time.Now().Before(deadline) {
				state = "expired"
			} else if rt.reviewExceptions.active(site.Name, time.Now()) {
				state = "active_for_matching_requests"
			}
			status[site.Name] = state
		}
	}
	ruleBases := policyReviewRuleBases(rt)
	siteLifecycleAdmitted := a.policyReviewIdentity(r, roleAdmin) && !rt.cfg.HA.Enabled && nativeLifecycleAllowed(rt.cfg) && rt.cfg.reviewExceptionRuntimeAllowed() && validateSiteLifecycleState(rt.cfg) == nil
	for _, site := range rt.cfg.Sites {
		if site.TemporaryException != nil {
			siteLifecycleAdmitted = false
		}
	}
	type siteLifecycleChoices struct {
		Add, Retire, Rotate bool
		RotationStatus      string `json:"rotation_status"`
		RuntimeNotAfter     string `json:"runtime_not_after,omitempty"`
	}
	choices := map[string]siteLifecycleChoices{}
	if siteLifecycleAdmitted {
		now := time.Now()
		for _, site := range rt.cfg.Sites {
			status, expiry := reviewedTLSRotationReadiness(rt, site, now)
			choice := siteLifecycleChoices{Add: len(rt.cfg.Sites) < 128 && simpleLifecycleSite(rt.cfg, site), Retire: len(rt.cfg.Sites) > 1 && len(rt.cfg.RetiredSiteNames) < 4096 && lifecycleRetirable(rt.cfg, site), Rotate: status == "runtime_pair_observed", RotationStatus: status}
			if !expiry.IsZero() {
				choice.RuntimeNotAfter = expiry.Format(time.RFC3339)
			}
			choices[site.Name] = choice
		}
	}
	if r.Context().Err() != nil || !a.policyReviewIdentity(r, roleReviewer) || (siteLifecycleAdmitted && !a.policyReviewIdentity(r, roleAdmin)) {
		http.Error(w, "policy review authority changed", 403)
		return
	}
	// The saved draft's projection lets the console turn form edits into one
	// isolated proposal per scope. Secrets appear only as fingerprints.
	var draftProjection any
	if s.configPath != "" {
		if d, ok, err := loadDraftConfig(s.configPath); err == nil && ok {
			draftProjection = policyProjection(d)
		}
	}
	writeJSON(w, map[string]any{"draft_projection": draftProjection, "site_lifecycle_admitted": siteLifecycleAdmitted, "site_lifecycle_choices": choices, "ha_policy_transfer": buildHAPolicyTransfer(rt, time.Now()), "rule_version_bases": ruleBases, "temporary_exception_status": status, "active": policyProjection(rt.cfg), "base_sha256": reviewHash(base), "review": a.review, "mandatory": false, "authorization_mode": "single_actor", "emergency_bypass": false})
}

// Shared submission checks: preparation has no proposal or apply authority.
func (a *adminServer) checkedReviewCandidate(w http.ResponseWriter, r *http.Request, rt *runtimeState, policy reviewPolicySet, emergency *reviewEmergency, now time.Time) (Config, bool) {
	c, err := reviewCandidateWithDraft(rt.cfg, policy, readConfigDraftForReview(a.srv.configPath))
	if err != nil {
		var se serviceSettingsError
		if errors.As(err, &se) {
			http.Error(w, "invalid or unsupported policy candidate: "+se.msg, 422)
		} else {
			http.Error(w, "invalid or unsupported policy candidate", 422)
		}
		return Config{}, false
	}
	if c.HA.Enabled && c.HA.SyncConfig && (!a.haPeerReady(c.HA) || c.HA.Role != "primary" || emergency != nil || !haPeerPolicyOnly(rt.cfg, c)) {
		http.Error(w, "HA reviewed transaction requires configured peer authority and an admitted typed permanent policy change", 422)
		return Config{}, false
	}
	if reviewAdminOnlyChanged(rt.cfg, c) && (emergency != nil || !a.policyReviewIdentity(r, roleAdmin)) {
		http.Error(w, "routing/site/profile/upload policy changes require named global MFA administrator", 403)
		return Config{}, false
	}
	if err := a.srv.reviewedListenerBoundary(rt.cfg, c); err != nil {
		if errors.Is(err, errTLSRotationPredecessor) || errors.Is(err, errTLSLifecycleTarget) {
			http.Error(w, err.Error(), 422)
		} else {
			http.Error(w, "listener boundary refused", 422)
		}
		return Config{}, false
	}
	if err := reviewBotChanges(rt.cfg, c, time.Now()); err != nil {
		http.Error(w, "bot credential or crawler exception no longer admissible", 422)
		return Config{}, false
	}
	if err := reviewThreatPolicyChanges(rt.cfg, c, time.Now()); err != nil {
		http.Error(w, "threat intelligence source or policy no longer admissible", 422)
		return Config{}, false
	}
	if err := reviewRuleChanges(rt, c); err != nil {
		http.Error(w, "invalid or unsupported rule version transition", 422)
		return Config{}, false
	}
	if _, err := reviewExceptionChanges(rt.cfg, c, emergency, now); err != nil {
		http.Error(w, "invalid temporary or emergency change", 422)
		return Config{}, false
	}
	return c, true
}

func (a *adminServer) handlePolicyReviewSubmit(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if !a.policyReviewIdentity(r, roleReviewer) {
		http.Error(w, "named global reviewer or operator required", 403)
		return
	}

	var in struct {
		Base                 string           `json:"base_sha256"`
		ExpectedTargetPolicy string           `json:"expected_target_policy_sha256,omitempty"`
		ExpectedTargetConfig string           `json:"expected_target_config_sha256,omitempty"`
		ReplaceVersion       string           `json:"replace_version"`
		ReplaceTarget        string           `json:"replace_target_sha256"`
		Policy               reviewPolicySet  `json:"policy"`
		Emergency            *reviewEmergency `json:"emergency,omitempty"`
	}
	if !reviewJSON(w, r, &in, 40<<20) {
		return
	}
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	id := who(r)
	if !a.policyReviewIdentity(r, roleReviewer) {
		http.Error(w, "named global reviewer or operator required", 403)
		return
	}
	if in.Emergency != nil && !a.reviewIdentity(r, roleAdmin) {
		http.Error(w, "named global OIDC MFA administrator required for emergency change", 403)
		return
	}
	now := time.Now()
	if a.review.State == "apply_failed_or_uncertain" || a.review.State == "applied_audit_uncertain" {
		http.Error(w, "prior apply uncertain; offline reconciliation required", 503)
		return
	}
	journal, err := openReviewJournal(s.configPath)
	if err != nil {
		http.Error(w, "review journal unavailable or unresolved; offline reconciliation required", 503)
		return
	}
	defer journal.close()
	if a.review.State == "pending" && now.Before(a.review.Expires) {
		if a.review.check(in.ReplaceVersion, in.ReplaceTarget, policyReviewActor(id), "replace", now) != nil {
			http.Error(w, "pending proposal must be resolved or explicitly replaced by author", 409)
			return
		}
	} else if in.ReplaceVersion != "" || in.ReplaceTarget != "" {
		http.Error(w, "replacement is stale", 409)
		return
	}
	rt := s.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	base, err := json.Marshal(rt.cfg)
	if err != nil || in.Base != reviewHash(base) {
		http.Error(w, "active base changed", 409)
		return
	}
	if in.ExpectedTargetPolicy != "" || in.ExpectedTargetConfig != "" {
		if !scopeDigest(in.ExpectedTargetPolicy) || !scopeDigest(in.ExpectedTargetConfig) || rt.cfg.HA.Enabled || a.review.State == "pending" || a.review.Emergency != nil || in.Emergency != nil || in.ReplaceVersion != "" || in.ReplaceTarget != "" {
			http.Error(w, "prepared stage requires a fresh standalone non-emergency review", 409)
			return
		}
	}
	if err := materializeSiteGeneration(rt.cfg, &in.Policy); err != nil {
		http.Error(w, "site generation refused", 422)
		return
	}
	c, ok := a.checkedReviewCandidate(w, r, rt, in.Policy, in.Emergency, now)
	if !ok {
		return
	}
	if !a.policyReviewIdentity(r, roleOperator) && !reviewPagePolicyOnlyChanged(rt.cfg, c) {
		http.Error(w, "non-page-policy changes require operator or administrator", 403)
		return
	}
	target, err := json.Marshal(c)
	if err != nil || bytes.Equal(base, target) {
		http.Error(w, "no reviewable change", 422)
		return
	}
	before, e1 := json.Marshal(policyProjection(rt.cfg))
	after, e2 := json.Marshal(policyProjection(c))
	if e1 != nil || e2 != nil {
		http.Error(w, "review unavailable", 503)
		return
	}
	if !fleetTargetMatches(in.ExpectedTargetPolicy, in.ExpectedTargetConfig, after, target) {
		http.Error(w, "prepared target changed", 409)
		return
	}
	version, e3 := newDeliveryEventID()
	if e3 != nil {
		http.Error(w, "review unavailable", 503)
		return
	}
	p := newPolicyReview(version, policyReviewActor(id), base, target, before, after, now)
	p.Emergency = in.Emergency
	// Preparation can include local material reads. Reobserve the same
	// minimum role before recording submission or replacing a prior proposal.
	minRole := roleReviewer
	if !reviewPagePolicyOnlyChanged(rt.cfg, c) {
		minRole = roleOperator
	}
	if reviewAdminOnlyChanged(rt.cfg, c) || in.Emergency != nil {
		minRole = roleAdmin
	}
	if r.Context().Err() != nil || !a.policyReviewIdentity(r, minRole) || (in.Emergency != nil && !a.reviewIdentity(r, roleAdmin)) {
		http.Error(w, "policy review authority changed before submission", 403)
		return
	}
	if !a.reviewAudit(id, "submitted", p) {
		http.Error(w, "durable audit unavailable", 503)
		return
	}
	// Close the previous version before publishing a replacement. A failed
	// replacement must never leave the old version approvable.
	if a.review.State == "pending" && now.Before(a.review.Expires) {
		if !a.reviewAudit(id, "replaced", a.review) || journal.closeProposal(a.review, policyReviewActor(id), "replaced") != nil {
			a.review.State = "inactive"
			http.Error(w, "replacement history unavailable", 503)
			return
		}
		a.review.State = "replaced"
	}
	if err := journal.saveProposal(p); err != nil {
		http.Error(w, "proposal history unavailable or full", 503)
		return
	}
	a.clearAccountReview()
	a.review = p
	writeJSON(w, p)
}
func (a *adminServer) handlePolicyReviewDecision(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	var in struct {
		Version    string `json:"version"`
		Target     string `json:"target_sha256"`
		Action     string `json:"action"`
		IntentSHA  string `json:"intent_sha256,omitempty"`
		TerminalID string `json:"terminal_event_id,omitempty"`
	}
	if !reviewJSON(w, r, &in) {
		return
	}
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	id := who(r)
	accountRoute := r.URL.Path == "/api/users/decision"
	account := a.review.Account != nil
	// Do not tell an unauthorized caller whether an account review is
	// pending: without one, only a named admin may learn that state. A
	// pending review is then checked against its author below.
	if accountRoute && !account && !a.policyReviewIdentity(r, roleAdmin) {
		http.Error(w, "account authority required", http.StatusForbidden)
		return
	}
	if accountRoute && (r.URL.RawQuery != "" || !account || (in.Action != "apply" && in.Action != "withdraw")) {
		http.Error(w, "account decision required", 409)
		return
	}
	if in.Action == "reconcile_outcome" {
		a.reconcileReviewOutcome(w, r, in.Version, in.Target, in.IntentSHA, in.TerminalID)
		return
	}
	if in.IntentSHA != "" || in.TerminalID != "" {
		http.Error(w, "unexpected recovery fields", 400)
		return
	}
	min := roleReviewer
	if account {
		if !a.accountReviewAuthority(r, a.review) || (in.Action != "apply" && in.Action != "withdraw") {
			http.Error(w, "account author confirmation required", 403)
			return
		}
	} else if !a.policyReviewIdentity(r, min) {
		http.Error(w, "named global actor required", 403)
		return
	}
	p := &a.review
	if p.Emergency != nil && (in.Action == "approve" || in.Action == "apply") && !a.reviewIdentity(r, roleAdmin) {
		http.Error(w, "named global OIDC MFA administrator required for emergency change", 403)
		return
	}
	if in.Action != "approve" && in.Action != "apply" && in.Action != "reject" && in.Action != "withdraw" {
		http.Error(w, "invalid decision", 400)
		return
	}
	if !samePolicyReviewMethod(p.Author, policyReviewActor(id)) || p.check(in.Version, in.Target, policyReviewActor(id), in.Action, time.Now()) != nil {
		http.Error(w, "decision denied: identity, version or expiry", 409)
		return
	}
	journal, err := openReviewJournal(s.configPath)
	if err != nil {
		http.Error(w, "review journal unavailable or unresolved; offline reconciliation required", 503)
		return
	}
	defer journal.close()
	// Only the exact persisted R3 proposal can be decided. R2 historical
	// receipts are readable, but cannot authorize new dispatch.
	history, _, err := journal.history()
	entry, ok := history[p.Version]
	raw, marshalErr := json.Marshal(*p)
	if err != nil || marshalErr != nil || !ok || entry.State != "inactive" || entry.Digest != reviewHash(raw) {
		http.Error(w, "proposal history unavailable or mismatched", 503)
		return
	}
	if !account && in.Action == "withdraw" && !a.policyReviewIdentity(r, roleOperator) {
		rt := s.rt.Load()
		var proposal reviewPolicySet
		var c Config
		if rt == nil || json.Unmarshal(p.After, &proposal) != nil {
			http.Error(w, "operator required", 403)
			return
		}
		c, err = reviewCandidate(rt.cfg, proposal)
		if err != nil || !reviewPagePolicyOnlyChanged(rt.cfg, c) {
			http.Error(w, "operator required to withdraw non-page-policy proposal", 403)
			return
		}
	}
	if in.Action != "approve" && in.Action != "apply" {
		if !a.reviewAudit(id, in.Action, *p) {
			http.Error(w, "durable audit unavailable", 503)
			return
		}
		state := "withdrawn"
		if in.Action == "reject" {
			state = "rejected"
		}
		if journal.closeProposal(*p, policyReviewActor(id), state) != nil {
			p.State = "inactive"
			http.Error(w, "decision history unavailable", 503)
			return
		}
		p.State = state
		if account {
			a.clearAccountReview()
			a.accountReviewResponse(w, *p)
			return
		}
		writeJSON(w, p)
		return
	}
	rt := s.rt.Load()
	if rt == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	base, err := json.Marshal(rt.cfg)
	if err != nil || reviewHash(base) != p.Base {
		http.Error(w, "active base changed", 409)
		return
	}
	var proposal reviewPolicySet
	if json.Unmarshal(p.After, &proposal) != nil {
		http.Error(w, "proposal invalid", 503)
		return
	}
	var c Config
	if account {
		var ok bool
		c, ok = a.accountCandidate(rt, *p)
		if !ok {
			http.Error(w, "account candidate unavailable; prepare again", 409)
			return
		}
	} else {
		c, err = reviewCandidateWithDraft(rt.cfg, proposal, readConfigDraftForReview(s.configPath))
	}
	if err != nil {
		http.Error(w, "candidate invalid", 409)
		return
	}
	// A draft whose edits produced this change stays offered afterwards, so
	// its remaining sections can be reviewed next.
	freshDraft, hasFreshDraft, _ := loadDraftConfig(s.configPath)
	keepDraft := !account && hasFreshDraft && draftCoversChange(rt.cfg, c, freshDraft)
	if !account && in.Action == "apply" && !a.policyReviewIdentity(r, roleOperator) && !reviewPagePolicyOnlyChanged(rt.cfg, c) {
		http.Error(w, "non-page-policy changes require operator or administrator", 403)
		return
	}
	if !account && reviewAdminOnlyChanged(rt.cfg, c) && (p.Emergency != nil || in.Action != "apply" || !a.policyReviewIdentity(r, roleAdmin)) {
		http.Error(w, "routing/site/profile/upload policy changes require named global administrator single-actor apply", 403)
		return
	}
	if err := a.srv.reviewedListenerBoundary(rt.cfg, c); err != nil {
		if errors.Is(err, errTLSRotationPredecessor) || errors.Is(err, errTLSLifecycleTarget) {
			http.Error(w, err.Error(), 422)
		} else {
			http.Error(w, "listener boundary refused", 422)
		}
		return
	}
	if err := reviewBotChanges(rt.cfg, c, time.Now()); err != nil {
		http.Error(w, "bot credential or crawler exception no longer admissible", 422)
		return
	}
	if err := reviewThreatPolicyChanges(rt.cfg, c, time.Now()); err != nil {
		http.Error(w, "threat intelligence source or policy no longer admissible", 422)
		return
	}
	if err := reviewRuleChanges(rt, c); err != nil {
		http.Error(w, "rule version transition no longer valid", 409)
		return
	}
	changes, err := reviewExceptionChanges(rt.cfg, c, p.Emergency, time.Now())
	if err != nil {
		http.Error(w, "temporary exception expired or invalid", 409)
		return
	}
	target, err := json.Marshal(c)
	if err != nil || reviewHash(target) != p.Target {
		http.Error(w, "candidate digest changed", 409)
		return
	}

	peerApply := c.HA.Enabled && c.HA.SyncConfig
	if peerApply && (!a.haPeerReady(c.HA) || c.HA.Role != "primary" || p.Emergency != nil || !haPeerPolicyOnly(rt.cfg, c)) {
		http.Error(w, "HA reviewed transaction unavailable", 409)
		return
	}
	// A mode change must quiesce the affected sites across all generations.
	// Acquire before the intent; no policy dispatch has occurred on refusal.
	uploadDrains, err := s.holdUploadModeChanges(rt.cfg, c)
	if err != nil {
		http.Error(w, "upload admission held; inspect existing transaction", 503)
		return
	}
	if !waitUploadDrains(r.Context(), uploadDrains) {
		releaseUploadDrains(uploadDrains)
		http.Error(w, "upload request drain timed out; no policy dispatch", 409)
		return
	}
	// From the original journal reservation onward, uncertainty retains hold.
	// Only a confirmed cancellation or committed exact result releases it.
	auditAction := "apply_intent"
	if in.Action == "apply" {
		auditAction = "single_actor_apply_intent"
	}
	// Reserve the durable journal location before emitting the apply audit.
	// Neither an ambiguous reservation nor an ambiguous audit permits dispatch.
	digest, err := journal.beginAudited(*p, policyReviewActor(id), time.Now(), in.Action, func() bool {
		return a.reviewAudit(id, auditAction, *p)
	})
	if err != nil {
		p.State = "apply_failed_or_uncertain"
		http.Error(w, "review reservation or intent audit uncertain; do not retry", 503)
		return
	}
	// Consume before invoking the existing transaction. Never retry an uncertain
	// result with an old approval, including after a process restart.
	p.State = "consumed"
	if account {
		defer a.clearAccountReview()
	}
	approvalRole := roleReviewer
	if in.Action == "apply" && !reviewPagePolicyOnlyChanged(rt.cfg, c) {
		approvalRole = roleOperator
	}
	if p.Emergency != nil || reviewAdminOnlyChanged(rt.cfg, c) {
		approvalRole = roleAdmin
	}
	authorized := func() bool {
		if account {
			return a.accountReviewAuthority(r, *p)
		}
		return a.policyReviewIdentity(r, approvalRole)
	}
	changes, changeErr := reviewExceptionChanges(rt.cfg, c, p.Emergency, time.Now())
	if changeErr != nil || !time.Now().Before(p.Expires) || !authorized() || (account && (r.Context().Err() != nil || !confirmReviewConfig(s.configPath, rt.cfg, p.Base))) || (p.Emergency != nil && !a.reviewIdentity(r, roleAdmin)) {
		if !a.reviewAudit(id, "intent_expired_or_session_revoked", *p) || journal.finish(p.Version, digest, "not_dispatched") != nil {
			p.State = "apply_failed_or_uncertain"
			http.Error(w, "review cancellation receipt unavailable", 503)
			return
		}
		releaseUploadDrains(uploadDrains)
		http.Error(w, "review expired or session revoked before apply", 409)
		return
	}
	if peerApply {
		prepare, err := a.reserveHAPeerSender(journal, rt, c, *p, digest)
		if err != nil {
			p.State = "apply_failed_or_uncertain"
			http.Error(w, "HA reservation unavailable; original review held for reconciliation", 503)
			return
		}
		if !time.Now().Before(p.Expires) || !a.policyReviewIdentity(r, approvalRole) || !a.haPeerReady(c.HA) || r.Context().Err() != nil {
			if !a.reviewAudit(id, "intent_expired_or_session_revoked", *p) || journal.finish(p.Version, digest, "not_dispatched") != nil {
				p.State = "apply_failed_or_uncertain"
				http.Error(w, "HA cancellation uncertain", 503)
				return
			}
			releaseUploadDrains(uploadDrains)
			if a.cancelHAPeerSender(journal, rt, p.Version) != nil {
				p.State = "apply_failed_or_uncertain"
				http.Error(w, "local cancellation retained; HA reconciliation required", 503)
				return
			}
			http.Error(w, "review expired or session revoked before HA apply", 409)
			return
		}
		// Two-phase commit (owner decision 2027-01-01): the standby must
		// validate and prepare the exact change before this node commits.
		// If it cannot, nothing is applied on either node.
		if reason := a.haPeerPrepare(r.Context(), c.HA, prepare); reason != "" {
			if a.audit != nil {
				a.audit.add("system:ha_peer", "ha_peer.prepare_refused", "transaction="+p.Version+" reason="+reason)
			}
			if !a.reviewAudit(id, "intent_expired_or_session_revoked", *p) || journal.finish(p.Version, digest, "not_dispatched") != nil {
				p.State = "apply_failed_or_uncertain"
				http.Error(w, "HA cancellation uncertain", 503)
				return
			}
			releaseUploadDrains(uploadDrains)
			if a.cancelHAPeerSender(journal, rt, p.Version) != nil {
				p.State = "apply_failed_or_uncertain"
				http.Error(w, "local cancellation retained; HA reconciliation required", 503)
				return
			}
			http.Error(w, "HA standby did not prepare this change ("+reason+"); nothing was applied on either node. Bring the standby back, then submit the change again.", 409)
			return
		}
	}
	activation := newExceptionActivation(changes, time.Now())
	ruleBatch := ruleVersionsChanged(rt.cfg, c)
	// Once dispatch starts, the prior external permit cannot admit new work.
	// A failed/ambiguous rebuild stays held, even when the old pointer survives.
	haWasCommitted := rt.haAdmissionCommitted.Swap(false)
	var applyErr error
	if peerApply {
		applyErr = s.applyHAPeerReviewedLocked(c, activation)
	} else {
		applyErr = s.applyReviewedPersistedLocked(c, activation)
	}
	if account {
		a.sessions.revokeAccountID(p.Account.targetID())
	}
	if err := applyErr; err != nil {
		if errors.Is(err, errRuleBatchHealth) {
			a.reviewAudit(id, "rule_batch_health_refused", *p)
		}
		p.State = "apply_failed_or_uncertain"
		a.reviewAudit(id, p.State, *p)
		http.Error(w, "apply failed or uncertain; inspect runtime and audit", 503)
		return
	}
	if account {
		live := s.rt.Load()
		if live == nil || !confirmReviewConfig(s.configPath, live.cfg, p.Target) {
			p.State = "apply_failed_or_uncertain"
			a.reviewAudit(id, p.State, *p)
			http.Error(w, "account outcome uncertain; inspect journal", 503)
			return
		}
	}
	p.State = "applied"
	if ruleBatch && !a.reviewAudit(id, "rule_batch_backend_health_observed", *p) {
		p.State = "applied_audit_uncertain"
		http.Error(w, "batch health observed but durable audit unavailable; do not retry", 503)
		return
	}
	if !a.reviewAudit(id, "applied", *p) {
		p.State = "applied_audit_uncertain"
		http.Error(w, "apply completed but terminal audit unavailable; do not retry", 503)
		return
	}
	if err := journal.finish(p.Version, digest, "applied"); err != nil {
		p.State = "applied_audit_uncertain"
		http.Error(w, "apply completed but durable outcome unavailable; do not retry", 503)
		return
	}
	// Activation is the last step, after durable audit and outcome; a crash
	// or ambiguous apply cannot resurrect it on startup.
	if live := s.rt.Load(); live != nil && live.reviewExceptions == activation {
		activation.enabled.Store(true)
		// A fresh external grant is still required. Never publish admission
		// evidence from a partially committed or audit-uncertain review.
		if live.haAdmission != nil && haWasCommitted && confirmReviewConfig(s.configPath, live.cfg, p.Target) {
			live.haAdmissionCommitted.Store(true)
		}
	}
	if len(uploadDrains) != 0 {
		live := s.rt.Load()
		if live == nil || !confirmReviewConfig(s.configPath, live.cfg, p.Target) {
			http.Error(w, "applied outcome retained; upload admission held pending exact config evidence", 503)
			return
		}
		releaseUploadDrains(uploadDrains)
	}
	if peerApply {
		// The existing journal outcome is durable now. Dispatch reacquires the
		// existing lock to verify it, then performs network work outside Apply.
		go a.dispatchHAPeerWithRetry(p.Version)
	}
	if account {
		a.accountReviewResponse(w, *p)
		return
	}
	if keepDraft {
		keepDraftCurrent(s.configPath)
	}
	writeJSON(w, p)
}

// Metadata history plus one exact selected version; no full Config exposure.
// An unresolved journal never reports an applied outcome as verified.
func (a *adminServer) handlePolicyReviewHistory(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if !a.policyReviewIdentity(r, roleReviewer) {
		http.Error(w, "named global OIDC MFA reviewer required", 403)
		return
	}
	// Explicit diagnostic mode must not initialize missing journal storage.
	q, queryErr := url.ParseQuery(r.URL.RawQuery)
	if queryErr != nil {
		http.Error(w, "invalid history query", 400)
		return
	}
	if _, requested := q["disposition"]; requested {
		if len(q) != 2 || len(q["disposition"]) != 1 || q.Get("disposition") != "1" || len(q["version"]) != 1 || !validDeliveryEventID(q.Get("version")) {
			http.Error(w, "invalid disposition selector", 400)
			return
		}
		a.handleReviewDisposition(w, r, q.Get("version"))
		return
	}
	version := q.Get("version")
	if version != "" && !validDeliveryEventID(version) {
		http.Error(w, "invalid version", 400)
		return
	}
	j, err := lockReviewJournal(s.configPath)
	if err != nil {
		http.Error(w, "review history unavailable", 503)
		return
	}
	defer j.close()
	entries, _, err := j.history()
	if err != nil {
		http.Error(w, "review history unavailable", 503)
		return
	}
	healthy := j.check() == nil
	if a.review.State == "pending" && time.Now().Before(a.review.Expires) {
		live, ok := entries[a.review.Version]
		b, e := json.Marshal(a.review)
		if !ok || e != nil || live.State != "inactive" || live.Digest != reviewHash(b) {
			healthy = false
		}
	}
	if healthy {
		files, err := os.ReadDir(j.dir)
		if err != nil {
			http.Error(w, "review history unavailable", 503)
			return
		}
		for _, f := range files {
			id, suffix, ok := strings.Cut(f.Name(), ".")
			if !ok || suffix != "intent.json" {
				continue
			}
			var in reviewIntent
			var out reviewOutcome
			if _, err := reviewJournalRead(filepath.Join(j.dir, f.Name()), &in); err != nil {
				http.Error(w, "review history unavailable", 503)
				return
			}
			if _, err := reviewJournalRead(filepath.Join(j.dir, id+".outcome.json"), &out); err != nil {
				http.Error(w, "review history unavailable", 503)
				return
			}
			e, ok := entries[id]
			if !ok { // legacy R2 digest-only history, never invent snapshots
				e.Proposal = policyReview{Version: id, Base: in.Base, Target: in.Target, Author: in.Author, Expires: in.Expires}
			}
			e.State = out.State
			e.Actor = in.Reviewer
			e.Authorization = in.Authorization
			e.At = out.At
			entries[id] = e
		}
	}
	result := map[string]any{"versions": reviewHistoryList(entries, a.review, healthy), "journal_healthy": healthy, "legacy_receipts_have_snapshots": false, "pending_survives_restart": false}
	if version != "" {
		entry, ok := entries[version]
		if !ok || len(entry.Proposal.Before) == 0 {
			http.Error(w, "version snapshot unavailable", 404)
			return
		}
		entry.State = reviewHistoryState(entry, a.review, healthy, time.Now())
		result["snapshot"] = entry
		if !healthy && a.policyReviewIdentity(r, roleAdmin) && samePolicyReviewMethod(entry.Proposal.Author, policyReviewActor(who(r))) {
			pending, pendingErr := j.reviewRecoveryPending(version)
			var in reviewIntent
			if b, e := reviewJournalRead(filepath.Join(j.dir, version+".intent.json"), &in); pendingErr == nil && e == nil && in.ProposalSHA == entry.Digest && in == pending[version] {
				// This is an input binding, NOT authorization to reconstruct a
				// result. The decision handler independently proves the terminal.
				result["recovery_candidate"] = map[string]any{"version": version, "target_sha256": in.Target, "intent_sha256": reviewHash(b), "requires_original_terminal_event_id": true, "not_dispatched_only": len(pending) > 1}
			}
		}
	}
	writeJSON(w, result)
}

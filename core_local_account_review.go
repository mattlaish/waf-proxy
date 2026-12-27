package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"
)

// This metadata contains no passwords, verifiers, salts or full Config.
// The exact target Config digest is already bound by the existing journal.
type reviewAccountPublic struct {
	AccountID string `json:"account_id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	Disabled  bool   `json:"disabled"`
}
type reviewAccountChange struct {
	Operation string               `json:"operation"`
	Before    *reviewAccountPublic `json:"before,omitempty"`
	After     *reviewAccountPublic `json:"after,omitempty"`
}

func accountPublic(u UserConfig) *reviewAccountPublic {
	return &reviewAccountPublic{u.AccountID, u.Username, u.Role, u.Disabled}
}
func validReviewAccountPublic(u *reviewAccountPublic) bool {
	if u == nil || !validLocalAccountID(u.AccountID) || !validRole(u.Role) || u.Username == "" || len(u.Username) > 128 || !utf8.ValidString(u.Username) || strings.TrimSpace(u.Username) != u.Username || strings.HasPrefix(strings.ToLower(u.Username), oidcUserPrefix) {
		return false
	}
	for _, c := range u.Username {
		if c < 32 || c == 127 || c == '\uFFFD' {
			return false
		}
	}
	return true
}
func (v *reviewAccountChange) valid() bool {
	if v == nil {
		return false
	}
	switch v.Operation {
	case "create":
		return v.Before == nil && validReviewAccountPublic(v.After) && !v.After.Disabled
	case "delete":
		return validReviewAccountPublic(v.Before) && v.After == nil
	case "update", "password":
		if !validReviewAccountPublic(v.Before) || !validReviewAccountPublic(v.After) || v.Before.AccountID != v.After.AccountID || v.Before.Username != v.After.Username {
			return false
		}
		if v.Operation == "password" {
			return *v.Before == *v.After
		}
		return *v.Before != *v.After
	}
	return false
}
func (v *reviewAccountChange) targetID() string {
	if v.After != nil {
		return v.After.AccountID
	}
	return v.Before.AccountID
}
func (v *reviewAccountChange) matches(before, after []UserConfig) bool {
	if !v.valid() {
		return false
	}
	old, new := append([]UserConfig(nil), before...), append([]UserConfig(nil), after...)
	var a, b *UserConfig
	for i, u := range old {
		if u.AccountID == v.targetID() {
			copy := u
			a = &copy
			old = append(old[:i], old[i+1:]...)
			break
		}
	}
	for i, u := range new {
		if u.AccountID == v.targetID() {
			copy := u
			b = &copy
			new = append(new[:i], new[i+1:]...)
			break
		}
	}
	if len(old) != len(new) || (a == nil) != (v.Before == nil) || (b == nil) != (v.After == nil) {
		return false
	}
	for i := range old {
		if !reflect.DeepEqual(old[i], new[i]) {
			return false
		}
	}
	if a != nil && *accountPublic(*a) != *v.Before || b != nil && *accountPublic(*b) != *v.After {
		return false
	}
	if a != nil && b != nil {
		if v.Operation == "password" {
			return a.PasswordHash != b.PasswordHash
		}
		return a.PasswordHash == b.PasswordHash
	}
	return true
}
func (a *adminServer) accountReviewAuthority(r *http.Request, p policyReview) bool {
	if p.Account == nil || !p.Account.valid() || p.Author != policyReviewActor(who(r)) || a.accountReviewVersion != p.Version || a.accountReviewSession == "" || a.accountReviewSession != reviewHash([]byte(r.Header.Get("Authorization"))) {
		return false
	}
	id := who(r)
	if p.Account.Operation == "password" && id.method == "password" && id.accountID == p.Account.targetID() {
		return a.policyReviewIdentity(r, roleViewer)
	}
	return a.policyReviewIdentity(r, roleAdmin)
}
func (a *adminServer) clearAccountReview() {
	a.accountReviewUsers = nil
	a.accountReviewVersion = ""
	a.accountReviewSession = ""
}
func (a *adminServer) accountCandidate(rt *runtimeState, p policyReview) (Config, bool) {
	if rt == nil || rt.cfg.HA.Enabled || p.Account == nil || p.Emergency != nil || a.accountReviewVersion != p.Version || !p.Account.matches(rt.cfg.Users, a.accountReviewUsers) {
		return Config{}, false
	}
	if a.breakGlassAccount != "" && p.Account.targetID() == a.breakGlassAccount {
		return Config{}, false
	}
	for _, s := range rt.cfg.Sites {
		if s.TemporaryException != nil {
			return Config{}, false
		}
	}
	c, e := cloneConfig(rt.cfg)
	if e != nil {
		return Config{}, false
	}
	c.Users = append([]UserConfig(nil), a.accountReviewUsers...)
	if c.validate() != nil {
		return Config{}, false
	}
	if !a.oidcRequired && !a.scopeRequired {
		admins := 0
		for _, u := range c.Users {
			if validLocalAccountID(u.AccountID) && u.Role == roleAdmin && !u.Disabled && u.AccountID != a.breakGlassAccount {
				admins++
			}
		}
		if admins == 0 {
			return Config{}, false
		}
	}
	return c, true
}

// The old POST routes prepare, but never apply, one exact account change.
// A second explicit decision uses the existing Review Journal and executor.
func (a *adminServer) prepareAccountReview(w http.ResponseWriter, r *http.Request, op string) {
	oidcHeaders(w)
	var in struct {
		Username  string `json:"username"`
		AccountID string `json:"account_id,omitempty"`
		Password  string `json:"password,omitempty"`
		Role      string `json:"role,omitempty"`
		Disabled  *bool  `json:"disabled,omitempty"`
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid account selector", 400)
		return
	}
	if !reviewJSON(w, r, &in, 1<<16) {
		return
	}
	id := who(r)
	self := op == "password" && id.method == "password" && in.AccountID == id.accountID && validLocalAccountID(id.accountID)
	min := roleAdmin
	if self {
		min = roleViewer
	}
	if !a.policyReviewIdentity(r, min) {
		http.Error(w, "named account authority required", 403)
		return
	}
	if (op == "create" && (in.AccountID != "" || in.Disabled != nil || in.Role == "" || in.Password == "")) || (op == "update" && (in.Password != "" || (in.Role == "" && in.Disabled == nil))) || (op == "delete" && (in.Password != "" || in.Role != "" || in.Disabled != nil)) || (op == "password" && (in.Password == "" || in.Role != "" || in.Disabled != nil)) {
		http.Error(w, "invalid account change", 400)
		return
	}
	if op != "create" && !validLocalAccountID(in.AccountID) {
		http.Error(w, "exact migrated account identity required", 409)
		return
	}
	var hash string
	if op == "create" || op == "password" {
		var e error
		hash, e = hashPassword(in.Password)
		in.Password = ""
		if e != nil {
			http.Error(w, "password policy refused", 400)
			return
		}
	}
	s := a.srv
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if !a.policyReviewIdentity(r, min) || r.Context().Err() != nil {
		http.Error(w, "account authority changed", 403)
		return
	}
	rt := s.rt.Load()
	now := time.Now()
	if rt == nil || rt.cfg.HA.Enabled || a.review.State == "apply_failed_or_uncertain" || a.review.State == "applied_audit_uncertain" || (a.review.State == "pending" && now.Before(a.review.Expires)) {
		http.Error(w, "resolve existing transaction; standalone account review required", 409)
		return
	}
	j, e := openReviewJournal(s.configPath)
	if e != nil {
		http.Error(w, "review journal unavailable", 503)
		return
	}
	defer j.close()
	a.clearAccountReview()
	users := append([]UserConfig(nil), rt.cfg.Users...)
	v := &reviewAccountChange{Operation: op}
	if op == "create" {
		aid, e := newLocalAccountID()
		if e != nil {
			http.Error(w, "account identity unavailable", 503)
			return
		}
		u := UserConfig{AccountID: aid, Username: in.Username, PasswordHash: hash, Role: in.Role}
		v.After = accountPublic(u)
		for _, old := range users {
			if strings.EqualFold(old.Username, u.Username) || old.AccountID == aid {
				http.Error(w, "account already exists", 409)
				return
			}
		}
		// New IDs must not collide with any retained account-change identity.
		hist, _, e := j.history()
		if e != nil {
			http.Error(w, "account history unavailable", 503)
			return
		}
		for _, entry := range hist {
			if x := entry.Proposal.Account; x != nil && x.targetID() == aid {
				http.Error(w, "account identity collision", 503)
				return
			}
		}
		users = append(users, u)
	} else {
		i := -1
		for k, u := range users {
			if u.AccountID == in.AccountID && u.Username == in.Username {
				i = k
				break
			}
		}
		if i < 0 || in.AccountID == a.breakGlassAccount {
			http.Error(w, "account generation changed or protected", 409)
			return
		}
		v.Before = accountPublic(users[i])
		switch op {
		case "update":
			if in.Role != "" {
				users[i].Role = in.Role
			}
			if in.Disabled != nil {
				users[i].Disabled = *in.Disabled
			}
			v.After = accountPublic(users[i])
		case "password":
			users[i].PasswordHash = hash
			v.After = accountPublic(users[i])
		case "delete":
			users = append(users[:i], users[i+1:]...)
		default:
			http.Error(w, "unknown account operation", 400)
			return
		}
	}
	if !v.valid() || !v.matches(rt.cfg.Users, users) {
		http.Error(w, "invalid or empty account change", 422)
		return
	}
	version, e := newDeliveryEventID()
	if e != nil {
		http.Error(w, "review unavailable", 503)
		return
	}
	p := policyReview{Version: version, Author: policyReviewActor(id), Account: v}
	a.accountReviewVersion = version
	a.accountReviewSession = reviewHash([]byte(r.Header.Get("Authorization")))
	a.accountReviewUsers = users
	c, ok := a.accountCandidate(rt, p)
	if !ok {
		a.clearAccountReview()
		http.Error(w, "account transition refused", 422)
		return
	}
	base, e1 := json.Marshal(rt.cfg)
	target, e2 := json.Marshal(c)
	projection, e3 := json.Marshal(policyProjection(rt.cfg))
	if e1 != nil || e2 != nil || e3 != nil || bytes.Equal(base, target) || !confirmReviewConfig(s.configPath, rt.cfg, reviewHash(base)) {
		a.clearAccountReview()
		http.Error(w, "exact account predecessor unavailable", 503)
		return
	}
	p = newPolicyReview(version, policyReviewActor(id), base, target, projection, projection, now)
	p.Account = v
	if !a.accountReviewAuthority(r, p) || !a.reviewAudit(id, "submitted", p) || j.saveProposal(p) != nil {
		a.clearAccountReview()
		http.Error(w, "account proposal persistence uncertain", 503)
		return
	}
	a.review = p
	// Do not return the entire policy projection to a self-password viewer.
	writeJSON(w, map[string]any{"version": p.Version, "target_sha256": p.Target, "state": p.State, "account_change": v, "expires_at": p.Expires})
}

// Inspect only the current, same-session pending account proposal. This is
// an in-memory observation, not proof of journal durability or apply outcome.
// The existing decision handler remains the sole authority to withdraw/apply.
func (a *adminServer) handlePendingAccountReview(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if r.URL.RawQuery != "" || r.Method != http.MethodGet {
		http.Error(w, "invalid account inspection", 400)
		return
	}
	if a.srv == nil {
		http.Error(w, "runtime unavailable", 503)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	p := a.review
	if r.Context().Err() != nil || !a.accountReviewAuthority(r, p) ||
		!validDeliveryEventID(p.Version) || !scopeDigest(p.Target) ||
		p.check(p.Version, p.Target, policyReviewActor(who(r)), "withdraw", time.Now()) != nil {
		// Do not distinguish another author's/session's proposal from absence.
		writeJSON(w, map[string]any{"state": "unavailable"})
		return
	}
	a.accountReviewResponse(w, p)
}

func (a *adminServer) accountReviewResponse(w http.ResponseWriter, p policyReview) {
	writeJSON(w, map[string]any{"version": p.Version, "target_sha256": p.Target, "state": p.State, "account_change": p.Account, "expires_at": p.Expires})
}

func (a *adminServer) accountReviewAvailable(r *http.Request, min string) bool {
	if a.srv == nil {
		return false
	}
	rt := a.srv.rt.Load()
	return rt != nil && !rt.cfg.HA.Enabled && a.policyReviewIdentity(r, min)
}

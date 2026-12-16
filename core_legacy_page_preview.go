package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
)

type legacyPagePreviewRequest struct {
	Site    string `json:"site"`
	Path    string `json:"path"`
	Profile string `json:"profile,omitempty"`
	RuleIDs []int  `json:"rule_ids,omitempty"`
}
type legacyPagePreview struct {
	Site        string      `json:"site"`
	Path        string      `json:"path"`
	Match       string      `json:"match"`
	BaseSHA     string      `json:"base_sha256"`
	Prior       *PagePolicy `json:"prior"`
	Replacement PagePolicy  `json:"replacement"`
}

// A read-only draft from the current config. It grants no write authority:
// the existing complete projection / version / intent must still be applied.
func prepareLegacyPagePreview(cfg Config, req legacyPagePreviewRequest) (legacyPagePreview, error) {
	var out legacyPagePreview
	if !scopeName(req.Site) || !scopedDenyPath(req.Path) || (req.Profile == "") == (len(req.RuleIDs) == 0) || len(req.RuleIDs) > 64 {
		return out, errors.New("unsupported preview")
	}
	var site *SiteConfig
	for i := range cfg.Sites {
		if cfg.Sites[i].Name == req.Site {
			if site != nil {
				return out, errors.New("ambiguous site")
			}
			site = &cfg.Sites[i]
		}
	}
	if site == nil {
		return out, errors.New("unknown site")
	}
	var prior *PagePolicy
	for i := range site.PagePolicies {
		v := site.PagePolicies[i]
		if v.Path == req.Path && (v.Match == "" || v.Match == "prefix") {
			if prior != nil || v.Action == "deny" || v.Source == scopedDenySource {
				return out, errors.New("ambiguous or protected page")
			}
			prior = &v
		}
	}
	var replacement PagePolicy
	if req.Profile != "" {
		if !scopeName(req.Profile) {
			return out, errors.New("invalid profile")
		}
		profiles := builtinProfiles()
		// Match the existing custom override semantics, but refuse duplicates.
		found := false
		var chosen Profile
		for _, p := range cfg.Profiles {
			if p.Name == req.Profile {
				if found {
					return out, errors.New("ambiguous profile")
				}
				chosen = p
				found = true
			}
		}
		if !found {
			chosen, found = profileByName(profiles, req.Profile)
		}
		if !found {
			return out, errors.New("unknown profile")
		}
		replacement = chosen.toPagePolicy(req.Path)
	} else {
		seen := map[int]bool{}
		for _, id := range req.RuleIDs {
			if id <= 0 || id > 999999999 || seen[id] {
				return out, errors.New("invalid rule IDs")
			}
			seen[id] = true
		}
		if prior != nil {
			replacement = *prior
			replacement.ExcludeRuleIDs = append([]int(nil), prior.ExcludeRuleIDs...)
		} else {
			replacement = PagePolicy{Path: req.Path, Match: "prefix", Source: "learned"}
		}
		replacement.ExcludeRuleIDs = unionInts(replacement.ExcludeRuleIDs, req.RuleIDs)
		replacement.Note = "learned exclusion (reviewed projection)"
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return out, err
	}
	if prior != nil && reflect.DeepEqual(*prior, replacement) {
		return out, errors.New("no change")
	}
	return legacyPagePreview{req.Site, req.Path, "prefix", reviewHash(raw), prior, replacement}, nil
}
func (a *adminServer) handleLegacyPagePreview(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	if a.srv == nil || !a.policyReviewIdentity(r, roleOperator) {
		http.Error(w, "forbidden", 403)
		return
	}
	var req legacyPagePreviewRequest
	if !reviewJSON(w, r, &req, 8192) {
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "invalid query", 400)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.policyReviewIdentity(r, roleOperator) {
		http.Error(w, "forbidden", 403)
		return
	}
	rt := a.srv.rt.Load()
	if rt == nil || rt.cfg.HA.Enabled {
		http.Error(w, "preview unavailable", 503)
		return
	}
	out, err := prepareLegacyPagePreview(rt.cfg, req)
	if err != nil {
		http.Error(w, "unsupported page preview", 422)
		return
	}
	writeJSON(w, out)
}

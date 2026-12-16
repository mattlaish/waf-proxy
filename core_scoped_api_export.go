package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
)

type scopedAPIOperationRow struct {
	ID                 string         `json:"operation_id"`
	Method             string         `json:"method"`
	Path               string         `json:"normalized_path"`
	Samples            int64          `json:"samples"`
	Ignored            bool           `json:"ignored"`
	IdentityMode       string         `json:"identity_mode,omitempty"`
	PositiveSchemaMode string         `json:"positive_schema_mode,omitempty"`
	PositiveProfileID  string         `json:"positive_profile_id,omitempty"`
	GraphQLPolicyModes map[string]int `json:"graphql_policy_modes,omitempty"`
}

// Export only the selected current site identity's bounded, normalized
// operation inventory. No raw examples, headers, auth observations, values,
// schema or shared/global state. Refuse oversize rather than silently truncate.
func (s *apiOperationStore) scopedOperationRows(site string) ([]scopedAPIOperationRow, error) {
	if s == nil {
		return nil, errors.New("operation store unavailable")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows := make([]scopedAPIOperationRow, 0)
	for _, op := range s.ops {
		if op == nil || op.Site != site {
			continue
		}
		if len(rows) >= 512 || op.ID != apiOperationID(site, op.Method, op.Path) || len(op.Method) > 16 || len(op.Path) > 1024 || strings.ContainsAny(op.Path, "\x00\r\n?#") {
			return nil, errors.New("operation inventory outside export bounds")
		}
		rows = append(rows, scopedAPIOperationRow{ID: op.ID, Method: op.Method, Path: op.Path, Samples: op.Samples, Ignored: op.Ignored})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, nil
}
func (a *adminServer) handleScopedAPIOperationExport(w http.ResponseWriter, r *http.Request) {
	oidcHeaders(w)
	name, ok := scopeQuerySite(r)
	if !ok {
		http.Error(w, "invalid site selector", 400)
		return
	}
	if a.srv == nil || !a.namedAuditIdentity(r, roleReviewer, scopeSite) {
		http.Error(w, "forbidden", 403)
		return
	}
	a.srv.applyMu.Lock()
	defer a.srv.applyMu.Unlock()
	if !a.namedAuditIdentity(r, roleReviewer, scopeSite) || !a.coreReviewStoreReady() {
		http.Error(w, "export unavailable", 503)
		return
	}
	id, ok := a.scopeIdentity(who(r), r)
	rt := a.srv.rt.Load()
	if !ok || rt == nil {
		http.Error(w, "export unavailable", 503)
		return
	}
	if _, ok = scopedSite(rt.cfg, id, name); !ok {
		http.Error(w, "forbidden", 403)
		return
	}
	rows, e := a.srv.apiOps.scopedOperationRows(name)
	if e != nil {
		http.Error(w, "bounded export unavailable", 503)
		return
	}
	a.srv.scopedProtectionMetadata(rows)
	raw, e := json.Marshal(rows)
	if e != nil || len(raw) > 1<<20 {
		http.Error(w, "export unavailable", 503)
		return
	}
	eventID, confirmed := a.scopedDisclosureAudit(r, id.user, "rbac.site.api_operation_export", "site="+name+" binding="+id.grants[name]+" sha256="+reviewHash(raw))
	if !confirmed || a.srv.rt.Load() != rt {
		http.Error(w, "export unavailable", 503)
		return
	}
	writeJSON(w, map[string]any{"site": name, "site_binding_sha256": id.grants[name], "operations_sha256": reviewHash(raw), "operations": rows, "audit_event_id": eventID, "admin_audit_durable_this_response": true, "coverage": "retained_normalized_observations_and_settled_protection_metadata_for_current_site_name"})
}

// Enrich only the already-authorized exact operation IDs, under each original
// store lock. Pending stores are omitted, not claimed as absent/settled.
// No issuer configuration, roles, schemas, field values or cross-site rows.
func (s *server) scopedProtectionMetadata(rows []scopedAPIOperationRow) {
	if v := s.identity; v != nil {
		v.mu.RLock()
		if v.corePending == nil {
			for i := range rows {
				if p, ok := v.policies[rows[i].ID]; ok && p.OperationID == rows[i].ID {
					rows[i].IdentityMode = p.Mode
				}
			}
		}
		v.mu.RUnlock()
	}
	if v := s.positiveSchema; v != nil {
		v.mu.RLock()
		if v.corePending == nil {
			for i := range rows {
				if d, ok := v.deployments[rows[i].ID]; ok && d.OperationID == rows[i].ID {
					rows[i].PositiveSchemaMode = d.Mode
					rows[i].PositiveProfileID = d.ProfileVersionID
				}
			}
		}
		v.mu.RUnlock()
	}
	if v := s.graphql; v != nil {
		v.mu.RLock()
		if v.corePending == nil {
			selected := map[string]int{}
			for i := range rows {
				selected[rows[i].ID] = i
			}
			for _, p := range v.policies {
				if p == nil {
					continue
				}
				if i, ok := selected[p.EndpointOperationID]; ok {
					if rows[i].GraphQLPolicyModes == nil {
						rows[i].GraphQLPolicyModes = map[string]int{}
					}
					rows[i].GraphQLPolicyModes[p.Mode]++
				}
			}
		}
		v.mu.RUnlock()
	}
}

package main

import (
	"sort"
	"time"
)

// Canonical predecessor digests exclude only envelope timestamp and marker.
// All retained rows remain bound to the cancellation, not just one object.
func schemaPreparedDigest(v schemaStateFile) string {
	v.Version = schemaReviewStateVersion
	v.Saved = time.Time{}
	v.Pending = nil
	v.Candidates = append(make([]*SchemaCandidate, 0, len(v.Candidates)), v.Candidates...)
	v.Aggregates = append(make([]schemaAggregateState, 0, len(v.Aggregates)), v.Aggregates...)
	for _, c := range v.Candidates {
		if c == nil {
			return ""
		}
	}
	sort.Slice(v.Candidates, func(i, j int) bool { return v.Candidates[i].ID < v.Candidates[j].ID })
	sort.Slice(v.Aggregates, func(i, j int) bool { return v.Aggregates[i].OperationID < v.Aggregates[j].OperationID })
	for i, c := range v.Candidates {
		if c.ID == "" || i > 0 && v.Candidates[i-1].ID == c.ID {
			return ""
		}
	}
	for i, a := range v.Aggregates {
		if a.OperationID == "" || i > 0 && v.Aggregates[i-1].OperationID == a.OperationID {
			return ""
		}
	}
	return investigationHash(v)
}
func settledInvestigationVersion(v bolaPolicyStateFile) int {
	if len(v.PolicyHistory) != 0 {
		return bolaPolicyHistoryVersion
	}
	return bolaPolicyStateVersion
}

func investigationPreparedDigest(v bolaPolicyStateFile) string {
	if validateBOLAPolicyHistory(v.PolicyHistory) != nil {
		return ""
	}
	v.Version = settledInvestigationVersion(v)
	v.PolicyHistory = append([]bolaPolicyPredecessor(nil), v.PolicyHistory...)
	sort.Slice(v.PolicyHistory, func(i, j int) bool { return v.PolicyHistory[i].IntentID < v.PolicyHistory[j].IntentID })
	v.Saved = time.Time{}
	v.Pending = nil
	v.Policies = append(make([]BOLAPolicy, 0, len(v.Policies)), v.Policies...)
	v.Reviews = append(make([]BOLAEvidenceReview, 0, len(v.Reviews)), v.Reviews...)
	sort.Slice(v.Policies, func(i, j int) bool { return v.Policies[i].ID < v.Policies[j].ID })
	sort.Slice(v.Reviews, func(i, j int) bool { return v.Reviews[i].CandidateID < v.Reviews[j].CandidateID })
	for i, p := range v.Policies {
		if p.ID == "" || i > 0 && v.Policies[i-1].ID == p.ID {
			return ""
		}
	}
	for i, r := range v.Reviews {
		if r.CandidateID == "" || i > 0 && v.Reviews[i-1].CandidateID == r.CandidateID {
			return ""
		}
	}
	return investigationHash(v)
}
func coreDispatchAuthorized(authorize []func() bool) bool {
	return len(authorize) == 0 || len(authorize) == 1 && authorize[0] != nil && authorize[0]()
}

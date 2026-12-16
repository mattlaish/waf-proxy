package main

import "time"

// Bounded, metadata-only evidence captured from the actual Coraza transaction.
// The access ring owns this value; no independent store or lifetime is added.
const auditRequestRuleLimit = 16

type auditTransactionRule struct {
	ID       int
	Severity string
	At       time.Time
}
type auditRequestEvidence struct {
	RequestID      string
	IncidentID     string
	CorazaObserved bool
	Blocked        bool
	RuleCount      int
	RulesTruncated bool
	Rules          [auditRequestRuleLimit]auditTransactionRule
}

func (a *attackSignals) noteAuditTransaction() {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.audit.CorazaObserved = true
}
func (a *attackSignals) noteAuditRule(id int, severity string, at time.Time) {
	if a == nil || id <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.audit.RequestID == "" {
		return
	}
	for i := 0; i < a.audit.RuleCount; i++ {
		if a.audit.Rules[i].ID == id {
			return
		}
	}
	if a.audit.RuleCount == auditRequestRuleLimit {
		a.audit.RulesTruncated = true
		return
	}
	if severityRank(severity) < 0 {
		severity = ""
	}
	a.audit.Rules[a.audit.RuleCount] = auditTransactionRule{ID: id, Severity: severity, At: at.UTC()}
	a.audit.RuleCount++
}
func (a *attackSignals) auditEvidence(incident string) auditRequestEvidence {
	a.mu.Lock()
	defer a.mu.Unlock()
	e := a.audit
	e.Blocked = a.blocked
	if validDeliveryEventID(incident) {
		e.IncidentID = incident
	}
	return e
}

package main

import "net/http"

// Existing scoped exports/previews already require durable management Audit.
// Reserve one ordinary record and return its actual identity; no new output,
// authority, or evidence claim when the local writer cannot confirm it.
func (a *adminServer) scopedDisclosureAudit(r *http.Request, actor, action, detail string) (string, bool) {
	if a.audit == nil {
		return "", false
	}
	reservation, err := a.audit.reserveAuditWrites(1)
	if err != nil {
		return "", false
	}
	defer a.audit.releaseAuditWrites(reservation)
	if _, ok := a.currentScopedIdentity(r, roleReviewer, false); !ok {
		return "", false
	}
	id, err := newDeliveryEventID()
	if err != nil {
		return "", false
	}
	entry := a.audit.addCapacityEntry(actor, action, detail, id, nil, reservation)
	if !entry.Durable || entry.Truncated || entry.EventID != id {
		return "", false
	}
	if _, ok := a.currentScopedIdentity(r, roleReviewer, false); !ok {
		return "", false
	}
	return id, true
}

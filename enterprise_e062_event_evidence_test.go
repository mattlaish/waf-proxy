package main

import "testing"

func TestEventEvidenceExactQuery(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	for _, key := range []string{"event_id", "request_id", "incident_id"} {
		q, ok := parseEventEvidence("evidence=correlation&" + key + "=" + id)
		if !ok || q.kind != key || q.id != id {
			t.Fatal("exact identity refused")
		}
	}
	for _, raw := range []string{"evidence=correlation", "evidence=correlation&event_id=" + id + "&incident_id=" + id, "evidence=correlation&event_id=" + id + "&site=x", "evidence=correlation&event_id=x", "evidence=correlation&event_id=" + id + "&event_id=" + id} {
		if _, ok := parseEventEvidence(raw); ok {
			t.Fatal("invalid selector admitted")
		}
	}
}

func TestHistoryAdmissionObservationDoesNotRegress(t *testing.T) {
	for _, final := range []eventAdmission{admissionCommitted, admissionRefused, admissionUncertain} {
		o := &historyAdmissionObservation{}
		o.finish(final)
		o.finish(admissionVolatile)
		if o.value() != final {
			t.Fatal("late enqueue regressed completion")
		}
	}
	o := &historyAdmissionObservation{}
	o.finish(admissionVolatile)
	o.finish(admissionCommitted)
	if o.value() != admissionCommitted {
		t.Fatal("completion missing")
	}
}

func TestEventEvidenceDeliveryDoesNotInferRequestLink(t *testing.T) {
	v := collectEventEvidenceDelivery(nil, eventEvidenceQuery{"request_id", "0123456789abcdef0123456789abcdef"})
	if v.State != "not_applicable_no_exact_link" || v.Matched != 0 || len(v.Rows) != 0 {
		t.Fatal("invented delivery link")
	}
}

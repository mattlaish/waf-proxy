package main

import (
	"strings"
	"testing"
)

func TestE022ValidInvestigationChangeMatrix(t *testing.T) {
	dig := strings.Repeat("a", 64)
	rev := strings.Repeat("b", 64)

	valid := []investigationChange{
		{State: bolaWorkflowOpen, ReasonCode: "", EvidenceSHA256: dig},
		{State: bolaWorkflowAcknowledged, ReasonCode: "INVESTIGATING", EvidenceSHA256: dig},
		{State: bolaWorkflowAcknowledged, ReasonCode: "CONFIRMED_OBSERVATION", EvidenceSHA256: dig, ReviewRevision: rev},
		{State: bolaWorkflowDismissed, ReasonCode: "FALSE_POSITIVE", EvidenceSHA256: dig},
		{State: bolaWorkflowDismissed, ReasonCode: "EXPECTED_SHARED_RESOURCE", EvidenceSHA256: dig},
		{State: bolaWorkflowDismissed, ReasonCode: "TEST_TRAFFIC", EvidenceSHA256: dig},
		{State: bolaWorkflowDismissed, ReasonCode: "OTHER_REVIEWED", EvidenceSHA256: dig},
		{State: bolaWorkflowResolved, ReasonCode: "FIX_DEPLOYED", EvidenceSHA256: dig},
		{State: bolaWorkflowResolved, ReasonCode: "OTHER_REVIEWED", EvidenceSHA256: dig},
	}
	for _, c := range valid {
		if !validInvestigationChange(c) {
			t.Fatalf("expected valid investigation change: %+v", c)
		}
	}

	invalid := []investigationChange{
		{State: bolaWorkflowOpen, ReasonCode: "INVESTIGATING", EvidenceSHA256: dig},
		{State: bolaWorkflowAcknowledged, ReasonCode: "", EvidenceSHA256: dig},
		{State: bolaWorkflowAcknowledged, ReasonCode: "FALSE_POSITIVE", EvidenceSHA256: dig},
		{State: bolaWorkflowDismissed, ReasonCode: "FIX_DEPLOYED", EvidenceSHA256: dig},
		{State: bolaWorkflowResolved, ReasonCode: "TEST_TRAFFIC", EvidenceSHA256: dig},
		{State: "UNKNOWN", ReasonCode: "", EvidenceSHA256: dig},
		{State: bolaWorkflowOpen, ReasonCode: "", EvidenceSHA256: "short"},
		{State: bolaWorkflowOpen, ReasonCode: "", EvidenceSHA256: dig, ReviewRevision: "bad-rev"},
	}
	for _, c := range invalid {
		if validInvestigationChange(c) {
			t.Fatalf("expected invalid investigation change to be refused: %+v", c)
		}
	}
}

func TestE022ProjectInvestigationNilAndWrongKind(t *testing.T) {
	dig := strings.Repeat("c", 64)
	v := projectInvestigation("BOLA", dig, nil)
	if v.State != bolaWorkflowOpen || v.AuthorizationEstablished || v.Reopened {
		t.Fatalf("unexpected nil projection: %+v", v)
	}
	if v.EvidenceSHA256 != dig {
		t.Fatalf("missing evidence digest: %+v", v)
	}
	if investigationExplanation("UNKNOWN_TYPE") == "" {
		t.Fatal("expected non-empty fallback explanation")
	}
}

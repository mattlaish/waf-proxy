package main

import (
	"fmt"
	"sync/atomic"
)

// Process-local accounting only: a queued item is not a durable admission.
// No extra disk or network work is introduced on the producer path. Live
// counters can be observed between enqueue and completion; only the drained
// view is exact, after ingress has closed and the single worker has exited.
type queuedAdmissionAccounting struct {
	accepted, committed, refused, uncertain, unknown atomic.Uint64
	finished                                         atomic.Bool
	completedOffers, preAdmissionRefused              atomic.Uint64
	syncCommitted, syncRefused, syncUncertain          atomic.Uint64
	offerUnknown                                     atomic.Uint64
}

type queuedAdmissionView struct {
	Coverage            string `json:"coverage"`
	WorkerDrained       bool   `json:"worker_drained"`
	Accepted            uint64 `json:"accepted"`
	Committed           uint64 `json:"committed"`
	Refused             uint64 `json:"refused"`
	Uncertain           uint64 `json:"uncertain"`
	Unknown             uint64 `json:"unknown"`
	OfferCoverage       string `json:"offer_coverage"`
	CompletedOffers     uint64 `json:"completed_offers"`
	PreAdmissionRefused uint64 `json:"pre_admission_refused"`
	SyncCommitted       uint64 `json:"sync_committed"`
	SyncRefused         uint64 `json:"sync_refused"`
	SyncUncertain       uint64 `json:"sync_uncertain"`
	OfferUnknown        uint64 `json:"offer_unknown"`
}

func (a *queuedAdmissionAccounting) record(result eventAdmission) {
	switch result {
	case admissionCommitted:
		a.committed.Add(1)
	case admissionRefused:
		a.refused.Add(1)
	case admissionUncertain:
		a.uncertain.Add(1)
	default:
		a.unknown.Add(1)
	}
}

// Record the initial offer exactly once, separately from queued worker results.
// A synchronous attempt starts only when the existing commit path is entered;
// validation, ingress-lock and capacity-at-enqueue refusals are pre-admission.
// These process counters are not a durable loss ledger and exclude producers
// that never reach the instrumented offer path (disabled, deduplicated, etc.).
func (a *queuedAdmissionAccounting) recordOffer(result eventAdmission, synchronousAttempt bool) {
	if synchronousAttempt {
		switch result {
		case admissionCommitted:
			a.syncCommitted.Add(1)
		case admissionRefused:
			a.syncRefused.Add(1)
		case admissionUncertain:
			a.syncUncertain.Add(1)
		default:
			a.offerUnknown.Add(1)
		}
	} else {
		switch result {
		case admissionVolatile: // existing accepted counter records this enqueue
		case admissionRefused:
			a.preAdmissionRefused.Add(1)
		default:
			a.offerUnknown.Add(1)
		}
	}
	a.completedOffers.Add(1)
}

func (a *queuedAdmissionAccounting) view() queuedAdmissionView {
	drained := a.finished.Load()
	return queuedAdmissionView{
		Coverage:      "process_local_volatile_queue_only",
		WorkerDrained: drained,
		Accepted:      a.accepted.Load(), Committed: a.committed.Load(),
		Refused: a.refused.Load(), Uncertain: a.uncertain.Load(), Unknown: a.unknown.Load(),
		OfferCoverage: "process_local_completed_store_offers_only", CompletedOffers: a.completedOffers.Load(),
		PreAdmissionRefused: a.preAdmissionRefused.Load(), SyncCommitted: a.syncCommitted.Load(),
		SyncRefused: a.syncRefused.Load(), SyncUncertain: a.syncUncertain.Load(), OfferUnknown: a.offerUnknown.Load(),
	}
}

// Called only after worker completion. This checks the lifetime of accepted
// volatile work, not just the final shutdown interval; pre-enqueue losses,
// synchronous admissions and external delivery are separate observations.
func (a *queuedAdmissionAccounting) drainResult() error {
	v := a.view()
	if !v.WorkerDrained || v.Accepted != v.Committed || v.Refused != 0 || v.Uncertain != 0 || v.Unknown != 0 {
		return fmt.Errorf("volatile ingress durability incomplete: accepted=%d committed=%d refused=%d uncertain=%d unknown=%d worker_drained=%t", v.Accepted, v.Committed, v.Refused, v.Uncertain, v.Unknown, v.WorkerDrained)
	}
	return nil
}

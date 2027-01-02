package main

import (
	"context"
	"sync"
	"time"

	"waf-proxy/internal/vectoraccel"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
)

// observedCorazaWAF preserves Coraza's public WAF contract while wrapping each
// transaction so the VectorScan learner gets the authoritative final
// MatchedRules set after ProcessLogging. The HTTP connector recognizes the
// experimental WAFWithOptions interface and therefore passes request.Context,
// giving us exact request<->transaction correlation even under HTTP/2.
type observedCorazaWAF struct {
	coraza.WAF
	plan *vectoraccel.SitePlan
}

func observeCorazaWAF(w coraza.WAF, plan *vectoraccel.SitePlan) coraza.WAF {
	if w == nil {
		return w
	}
	// Always wrap so transaction-final Coraza evidence remains available to the
	// debug plane even when VectorScan is disabled or no eligible plan exists.
	return &observedCorazaWAF{WAF: w, plan: plan}
}

func (w *observedCorazaWAF) NewTransaction() types.Transaction {
	return w.wrap(w.WAF.NewTransaction(), context.Background())
}
func (w *observedCorazaWAF) NewTransactionWithID(id string) types.Transaction {
	return w.wrap(w.WAF.NewTransactionWithID(id), context.Background())
}
func (w *observedCorazaWAF) NewTransactionWithOptions(opts experimental.Options) types.Transaction {
	var tx types.Transaction
	if ow, ok := w.WAF.(experimental.WAFWithOptions); ok {
		tx = ow.NewTransactionWithOptions(opts)
	} else {
		tx = w.WAF.NewTransaction()
	}
	return w.wrap(tx, opts.Context)
}
func (w *observedCorazaWAF) wrap(tx types.Transaction, ctx context.Context) types.Transaction {
	if ctx == nil {
		ctx = context.Background()
	}
	dc, _ := debugContextFrom(ctx)
	attack, _ := ctx.Value(attackSignalKey{}).(*attackSignals)
	return &observedCorazaTx{Transaction: tx, plan: w.plan, obs: vectoraccel.ObservationFromContext(ctx), debug: dc, attack: attack}
}

// auditRuleOrder is the order in which a request's matched rules are recorded.
// The record has few places, and the silent setup rules of a large rule set
// match first and would fill them all. Rules with a message come first.
func auditRuleOrder(matches []types.MatchedRule) []types.MatchedRule {
	out := make([]types.MatchedRule, 0, len(matches))
	for _, silent := range []bool{false, true} {
		for _, m := range matches {
			if (m.Message() == "") == silent {
				out = append(out, m)
			}
		}
	}
	return out
}

// auditRuleSilent tells a rule that only sets something up (no message and no
// logging) from one worth recording. The history never frees a row, and a large
// rule set has far more silent matches than others on every request.
func auditRuleSilent(m types.MatchedRule) bool {
	l, ok := m.(interface{ Log() bool }) // not yet in Coraza's public interface
	return m.Message() == "" && ok && !l.Log()
}

type observedCorazaTx struct {
	types.Transaction
	plan   *vectoraccel.SitePlan
	obs    *vectoraccel.Observation
	debug  debugRequestContext
	once   sync.Once
	attack *attackSignals
}

func (t *observedCorazaTx) observe() {
	t.once.Do(func() {
		// Use the authoritative interruption, not response status: an application
		// 403 is not a WAF block; response-phase denies count as well as requests.
		in := t.Transaction.Interruption()
		if in != nil && t.attack != nil && (in.Action == "deny" || in.Action == "drop") {
			t.attack.mu.Lock()
			t.attack.blocked = true
			t.attack.mu.Unlock()
		}
		matches := t.Transaction.MatchedRules()
		if t.attack != nil {
			t.attack.noteAuditTransaction()
			observedAt := time.Now().UTC()
			for _, m := range auditRuleOrder(matches) {
				t.attack.noteSeverity(m.Rule().Severity().String())
				if auditRuleSilent(m) && (in == nil || in.RuleID != m.Rule().ID()) {
					continue // but the rule that stopped the request is always recorded
				}
				t.attack.noteAuditRule(m.Rule().ID(), m.Rule().Severity().String(), observedAt)
			}
		}
		ids := make([]int, 0, len(matches))
		seen := make(map[int]struct{}, len(matches))
		for _, m := range matches {
			id := m.Rule().ID()
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			ids = append(ids, id)
		}

		var candidates, eligibleActual, falseNegatives []int
		vectorObserved := t.plan != nil && t.obs != nil
		if vectorObserved {
			candidates = t.obs.CandidateRuleIDs()
			eligibleActual = t.plan.EligibleMatchedRuleIDs(ids)
			falseNegatives = VectorScanDifferential(candidates, eligibleActual)
			t.plan.Observe(t.obs, ids)
		}

		if t.debug.TransactionID != "" {
			if store := currentDebugEvidenceStore(); store != nil {
				store.Merge(t.debug.Tenant, t.debug.TransactionID, func(b *DebugBundle) {
					b.Coraza = map[string]any{
						"matched_rules": ids,
						"source":        "tx.MatchedRules-after-ProcessLogging",
					}
					if vectorObserved {
						b.Coraza["eligible_matched_rules"] = eligibleActual
						b.VectorScan = map[string]any{
							"observed":             true,
							"candidate_rules":      candidates,
							"false_negative_rules": falseNegatives,
							"zero_false_negative":  len(falseNegatives) == 0,
						}
					} else {
						b.VectorScan = map[string]any{"observed": false}
					}
				})
			}
		}
	})
}
func (t *observedCorazaTx) ProcessLogging() { t.Transaction.ProcessLogging(); t.observe() }
func (t *observedCorazaTx) Close() error    { t.observe(); return t.Transaction.Close() }

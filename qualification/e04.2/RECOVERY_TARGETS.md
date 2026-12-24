# E04.2 recovery targets (owner-approved 2026-12-22)

Status: **APPROVED by the owner on 2026-12-22, unchanged from the proposal.** The numbers are in `thresholds.APPROVED.json`, in the format `wafdrill analyze --thresholds` reads. `thresholds.UNAPPROVED.json` is kept as the empty template. Approving thresholds does not approve a drill campaign: `campaign-approval.UNAPPROVED.json` (lab, window, permitted faults, owners) still blocks execution, and all drills remain NOT_RUN.

## What recovery targets mean for this WAF

- **RTO (recovery time):** how long protected sites go unserved when the active node fails, until the standby serves through the shared IP. The shared IP is owned by an external controller (keepalived or a load balancer), not by waf-proxy, so this is mostly that controller's detection time plus waf-proxy start-up.
- **RPO (data loss):** what a failover may lose. For this product, that splits by kind of data:

| Data | RPO | Why |
|---|---|---|
| Reviewed policy changes the peer has confirmed | **0** | Both nodes have it durably before `confirmed` is recorded. |
| Reviewed policy changes not yet confirmed | Not lost but **pending**: shown as unresolved on the primary, and an admin must resume or reconcile them | Each change is dispatched once and is not retried automatically (finding from the two-node test). |
| Node-local admin audit, security events and notification outbox | Lost only if that node's disk is lost; otherwise delivered when the node returns. Target: export to the SIEM continuously so at most **60 s** of events exist only on one node | These stores are node-local by design. |
| Upload quarantine | Per node; may be lost with the node | Owner decision for HA lane 8 (simple model). |
| In-flight requests and uploads during cutover | Lost; the client retries | Normal for an active/standby proxy without connection hand-off. |
| TLS sessions | Reset on cutover; clients re-handshake | Session-ticket keys are node-local. |

Headline targets: **RTO ≤ 30 s** for node or host loss, **≤ 10 s** for a process restart, **≤ 1 s** for certificate rotation. **RPO 0** for confirmed policy. **No attack-shaped request ever leaks** during any drill. **No dual serving** except in the dual-primary drill (≤ 10 s).

## Approved drill limits (at 50 requests/second)

| Drill | Max interruption | Max normal requests lost | Max event loss / duplicates | Max session resets | Max dual-serving | Attack leaks |
|---|---|---|---|---|---|---|
| D1 management partition | 1 s | 0 | 0 / 0 | 0 | 0 s | 0 |
| D2 dual primary | 5 s | 50 | 0 / 10 | 250 | 10 s | 0 |
| D3 process restart | 10 s | 500 | 0 / 10 | 500 | 0 s | 0 |
| D4 host restart | 30 s | 1500 | 0 / 20 | 1500 | 0 s | 0 |
| D5 certificate rotation | 1 s | 10 | 0 / 0 | 100 | 0 s | 0 |
| D6 rolling update (per cutover) | 30 s | 1500 | 0 / 20 | 1500 | 0 s | 0 |
| D7 restore (traffic after restore) | 1 s | 0 | 0 / 0 | 0 | 0 s | 0 |

Duplicate receipts are 0 for every drill. "Event loss 0" means no event committed to the outbox is lost; duplicates are allowed because delivery is at-least-once. D7 also requires the restore verifier verdict `RESTORED_EXACT`.

## Assumptions (part of the approval)

- The external shared-IP controller detects failure within about 10 s. A slower controller needs a larger RTO.
- Requests lost is roughly rate × interruption: at 50 requests/second, 30 s is 1500 requests. Change both together.
- Durable notification ingress is enabled for the drills. With the volatile queue, events queued in memory at a crash are lost and event loss cannot be 0.

<!-- documentation-review: 2026-12-22; classification: owner decision record; current-authority: DOCUMENTATION_INDEX.md -->

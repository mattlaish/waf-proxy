# Convergence A C4 — event durability inventory and evidence (2026-12-22)

C4 remains OPEN until owner and external obligations close (receiver ACK/dedup, retention policy, acceptable loss and throughput are external or qualification items). This records the producer-to-outcome inventory and what is now tested.

## Producer → admission → persistence → outcome

| Producer class | Producers in source | Admission | Persistence | Failure is identifiable as | Terminal outcome |
|---|---|---|---|---|---|
| Admin audit, governance paths | 44 calls via `addEntry` / `addReservedEntry` / `addCapacityEntry` | synchronous, per entry | appended and synced to bounded non-destructive segments; capacity reservations for terminal records | `Durable=false` on the entry, `failed_this_process` and `last_error` in persistence stats, error log; reviewed paths refuse (503) instead of claiming success | entry with stable event ID; reviewed handlers report `admin_audit_durable_this_response` only after checking `Durable` |
| Admin audit, observation and legacy paths | 61 calls via `add` (result not used by the handler) | synchronous | same store | same counters and log; the response does not claim durability | same |
| Generic mutation audit (`http.mutation`) | 1 (wrapper for every admitted state-changing request) | after the response | same store | same counters | same |
| Notifications (bell, webhook, SIEM) | 7 push sites | default: bounded in-memory queue; opt-in durable ingress commits to the outbox before returning | outbox with fsync snapshot, retry, TTL, event ID (durable mode) | per-event `webhook_admission`: `refused` (queue full, durable ingress unavailable or busy, shutdown, oversized), `commit_uncertain`; drop counter in delivery stats | delivery and receipt tracked separately from admission; receipt only for receivers that return one |
| Security history (attack notifications, incidents, access) | 3 entry points | synchronous admission or bounded queue | durable security-history store when enabled | per-event `history_admission` (`refused`, `commit_uncertain`, `durably_admitted`) | stable event IDs |
| Syslog | export sink | best effort | none (standard syslog has no receipt) | `delivery_status: UNCONFIRMED`, `state: sent_unconfirmed` | never claimed delivered |

## Review of false success claims

Every response field that asserts durability (`admin_audit_durable_this_response`, `audit_durable`) was checked. Where the value is the literal `true`, it sits behind an earlier check that the terminal audit entry is durable, untruncated and carries the expected event ID, with a 503 otherwise. No response claims durability without that check. No silent-loss path was found: each refusal or failure is counted and marked on the event.

## Tests added (`core_c4_event_loss_paths_test.go`)

- An audit entry whose event identity is unusable is not persisted, is marked non-durable in the audit view, and is counted in `failed_this_process`.
- A full volatile notification queue marks the overflow event `refused` (never silently queued), keeps its event ID, and counts the drop in delivery stats.
- A queued event discarded because notification settings changed is counted.
- Durable ingress requested without an outbox refuses the event and does not fall back to the volatile queue.
- Existing: syslog delivery stats report `UNCONFIRMED`; durable outbox admission, uncertainty and receipt paths have their own tests.

## Still open

- External: receiver acknowledgement and deduplication, retention policy, acceptable loss, throughput and RPO (now approved as targets in `qualification/e04.2/RECOVERY_TARGETS.md`, not yet measured).
- The default notification mode is a bounded in-memory queue by design; events in it are lost on a crash. Durable ingress is the opt-in alternative.

<!-- documentation-review: 2026-12-22; classification: Convergence A C4 evidence; current-authority: DOCUMENTATION_INDEX.md -->

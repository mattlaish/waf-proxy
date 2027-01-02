# Convergence A–F — executed evidence and what remains (2026-12-22)

A–F remain PARTIAL. C1–C5 remain OPEN. This records what now runs and passes, the fixes made, and the remaining obligations by who can close them.

## Executed now (Go 1.26.9, `go test ./...` all 18 packages green; race and real-Coraza green)

| Package | Tests run and passing | Change in this pass |
|---|---|---|
| A — core governance and state recovery | 139 (`core_*`), plus `TestCoreRouteAuthorizationMatrix` over 198 routes | Fixed account-review state disclosure; eight reviewed routes now check named identity before parsing input |
| B — upload malware scanning | 26 (upload / clamd / scanner) | — |
| C — application security integration | 38 (CSRF, cookie, bot, session binding, signals, login and risk observation) | — |
| D — WebSocket security | 28 | — |
| E — fleet management | 2 in the root package, plus `cmd/waffleet` | — |
| F — HA external admission | 24 (HA peer lanes, rejoin, admission, E04.1) | HA hardening gate now checks the real reviewed publication order: reserve peer send → HA reviewed apply → terminal audit → journal outcome → dispatch |

These package documents had recorded their tests as NOT_RUN. They now run in the normal suite and CI. Source gates: 26 of 27 pass; only the markdown review gate fails (147 imported documents never reviewed).

## What still stands between A–F and "done"

**Needs external systems or a lab (cannot be honestly faked here)**
- A/C: real IdP/JWKS, external revocation and key rotation; real provider and feed contracts (E08–E10).
- B: a real ClamAV deployment and signature-update custody.
- C4/E06: receiver acknowledgement and deduplication from real webhook or SIEM endpoints.
- F/E04.1: an external controller with fencing or a witness that owns the VIP; independent verification of keys, rules and binaries on each node.
- All packages: native qualification, browser end-to-end, throughput, and the E04.2 two-node drills.

**Needs owner decisions**
- ~~Break-glass may mark notifications read or dismissed: confirm or remove.~~ **Decided 2026-12-22: keep** (owner). No code change.
- Whether to review, or explicitly exempt, the 147 unreviewed imported documents.
- RPO/RTO, loss tolerance and the drill and performance thresholds. **Approved by the owner 2026-12-22** (`qualification/e04.2/RECOVERY_TARGETS.md`, `thresholds.APPROVED.json`). The drill campaign itself (lab, window, owners) is still unapproved and the drills are NOT_RUN.

**HA lane 7 — shared runtime settings (implemented)**
- Read/idle/backend timeouts and passive discovery are shared intent but had no peer lane, so a reviewed change to them was refused on an HA pair. They now replicate through typed peer lane 7 (`core_ha_peer_runtime.go`), with the same reservation, durable commit, audit and dispatch order as the other lanes. The receiver rebuilds the change from its own config and refuses it if its current values have drifted.
- The durable notification and security-history ingress switches remain standalone-only (node-local storage behaviour). HA runtime reviews also require typed peer transactions to be configured.
- Tests: lane selection (including refusal of durable ingress, mixed changes and invalid timeouts), receiver exact apply and drift refusal, payload shape, sender/receiver page equality, and the review guard. There is no live two-node transfer test.
- Other settings outside lanes 1–8 (application-security features and the API governance stores) are standalone-only by design. Each needs an owner decision before it can become HA-capable.

**HA lane 8 — upload scanning, simple model (implemented)**
- Owner decision: keep HA upload scanning simple. Local upload scanning (`upload_scanning`) is now allowed on an HA node configured for typed peer transactions; before, it was standalone-only. Each node keeps its own ClamAV socket and its own approved local boundary, which never replicate. Only each site's reviewed `upload_policy` (OFF / ENFORCE, size and timeout limits, quarantine settings) replicates, through typed peer lane 8 (`core_ha_peer_upload.go`).
- Nothing else is shared. A node whose scanner is missing, broken or out of date fails closed and blocks uploads. An upload in flight when a node fails is lost: the client retries and the other node scans the file again from scratch. Quarantined files stay on the node that quarantined them. A receiver whose local boundary cannot hold the shared policy refuses it, as does a receiver whose current policy has drifted, or one asked to drop an explicit policy (implicit reset).
- The receiver holds and drains upload admission for affected sites before applying a mode change, as the primary does. If the apply or the readback fails, admission stays held (fail closed).
- Tests (`core_ha_peer_upload_test.go`): HA upload scanning allowed only with typed peer transactions; lane selection (mixed changes and local scanner boundary changes refused); receiver exact apply, drift refusal, local-boundary refusal and implicit-reset refusal; lane-8 row shape and lane-1 rows carrying upload policy refused; sender/receiver page equality. There is no live two-node test and no test of the receiver drain under load.

**In-process two-node publication test (implemented)**
- `core_ha_two_node_test.go` runs two real nodes in one process. Each node has its own config directory, review journal, durable audit and real runtime. The secondary's admin handler is served over real TLS. The primary publishes a reviewed page-policy change through the shipping login, policy-review and decision routes, and its real peer client sends it with the leaf pin enforced.
- Covered: the change reaches the secondary and is persisted there; the primary records `confirmed` and both nodes record the durable audit trail (`ha_peer.intent`, `ha_peer.applied`, `ha_peer.confirmed`); the secondary's node-local settings are untouched; both nodes end on the same shared digest; a repeat dispatch is idempotent; a second change chains from the new base. Refusals: a wrong certificate pin never sends anything, and a secondary that has drifted refuses while the primary does not claim success.
- Production change: one test-only hook, `haPeerTestRoots` (nil in production, which means system roots), so the test CA can be verified. The leaf pin and hostname checks still apply.
- Findings from the test:
  - ~~Each reviewed change is dispatched exactly once, with no automatic retry.~~ **Owner decision 2026-12-22: bounded automatic retry, implemented** (`core_ha_peer_retry.go`). After a failed send the primary retries after 2, 5, 10, 20 and 30 s (about a minute), each time querying the peer for the exact transaction before resending the same payload. It stops when the ledger is terminal or no longer pending, the node drains, the HA settings change, or the config is gone; after that the existing manual resume applies. Tests: a peer that is down for the first attempts still converges without a manual resume, and a peer that never returns leaves the change pending after a bounded number of attempts. Removing the retry makes the first test fail.
  - Rules-file paths are part of the shared state the nodes compare, so both nodes must load rules from the same path.
- Lanes 2–8 over the wire (`core_ha_two_node_lanes_test.go`): each lane is sent between the two real nodes through the shipping routes. Covered: engine modes (2), named policy tuning (3), routing (4), a managed rule version with its replay report (5), topology (6), runtime timeouts (7) and upload policy (8). For each lane the test checks that the dispatcher picks that lane, the secondary applies exactly that change and nothing node-local, both nodes end on the same lane digest, and the audit trail exists on both. For lane 8 it also checks that both nodes paused and then resumed upload admission. The fixture now has a real backend with a TCP health monitor, because a rule rollout requires one.
- Not covered: a node crash mid-transaction, and a real network partition.
- **Resolved 2026-12-23 (owner decision): upload scanning OFF means no scanning, at any time.** Before, a node that started with OFF set directly in its config held the whole site (every request answered 503) until review history proved OFF, and no reviewed change could release it. The startup hold is removed: an OFF site serves immediately without scanning. The brief drain during a reviewed OFF/ENFORCE switch is unchanged. Test: two nodes start with OFF, neither is held or scanning, and a reviewed OFF → ENFORCE change is confirmed and applied on both.

**HA active/standby handover (step 1 of `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`, implemented)**
- The failover tool runs `waf-proxy -ha-claim-active <config>` on the node taking over; epochs carried on every peer request, response and heartbeat make the former active node step down and refuse stale senders. With no claims, behaviour is unchanged. Tested two-node in both directions, with mutation checks.

**HA API settings sync (step 2, implemented)**
- Identity, GraphQL and positive schema settings are authored on the active node and pulled by the standby on each heartbeat (settings only; each node's observations stay local), with durable audit before and after each apply. Tested two-node, including after a handover.

**Further code (large design items, not started here)**
- F: replication of the node-local API governance stores, audit and outbox; coordinated cross-node policy commit; TLS key and session-ticket secret provisioning and rotation. Peer lanes 1–8 exist and all are covered by the in-process two-node tests below. **Update 2027-01-01:** two-phase policy commit and shared session-ticket keys implemented (owner decisions: standby must prepare; certificate private keys stay per node with a parity check; audit and outbox stay per node). See `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`.
- A C2: site resource authorization for scoped identities and the operation catalogue are now tested (`CORE_A_C2_ROUTE_AUTHORIZATION_EVIDENCE.md`). The six refused console actions were restored by owner decision (five admitted, one routed through Policy Review). Open: a side-effect review of each global handler. **Update 2027-01-02:** done for every immediate-effect global action (`CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`); one defect fixed (AI unblock with an empty site lifted the block on every site). Break-glass notification read/dismiss confirmed by the owner (2027-01-02).
- A C4: producer inventory and failure-path tests done (`CORE_A_C4_EVENT_DURABILITY_EVIDENCE.md`); no silent loss or false durability claim found. Remaining C4 items are external (receiver ACK/dedup, retention, measured loss).
- A C3: crash-and-restart journeys tested end to end for all 9 managed API stores at every crash point, including orphan intents (`CORE_A_C3_CRASH_RECOVERY_EVIDENCE.md`). Remaining C3 items are qualification (shutdown I/O bounds, real power loss).
- A C5: preservation matrix and backup-consistency tests (`CORE_A_C5_STATE_PRESERVATION_MATRIX.md`). Certificates and keys outside `/etc/waf` are now listed at backup and must be acknowledged before restore (owner decision: warn and confirm).
- A C3/C5 remaining: hard I/O bounds on shutdown, and atomic cross-store snapshot and restore. **Update 2027-01-02 (owner decision: prove, not make atomic):** a crash during the periodic save leaves the 11 API store files from different saves; `TestAPIStateMixedSetsLoadAndRecover` shows every such mix loads, keeps every decision (held until its data is seen), saves again without a fence and settles the manifest. All 2,048 mixes pass (`WAF_API_STATE_EXHAUSTIVE=1`); CI runs the crash-order mixes, single swaps and a fixed sample. Startup now records a mixed set in the admin status (`api_state_startup`) and the audit log (`api_state.mixed_set_detected`). The offline backup is already consistent (service stopped, source re-checked). **Update 2027-01-02:** hard I/O bounds on shutdown done: one deadline 26 s after the signal (inside `TimeoutStopSec=30`), a capped drain delay, every blocking stop step under that deadline, and a watchdog that exits with status 1 at deadline + 2 s. Remaining for C3/C5: qualification only (real power loss and a real stuck disk).

<!-- documentation-review: 2026-12-22; classification: Convergence A–F evidence summary; current-authority: DOCUMENTATION_INDEX.md -->

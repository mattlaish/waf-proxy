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
- Break-glass may mark notifications read or dismissed (deliberate today): confirm or remove.
- Whether to review, or explicitly exempt, the 147 unreviewed imported documents.
- RPO/RTO, loss tolerance and the drill and performance thresholds (all templates null).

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

**Further code (large design items, not started here)**
- F: replication of the node-local API governance stores, audit and outbox; coordinated cross-node policy commit; TLS key and session-ticket secret provisioning and rotation. Peer lanes cover only existing-site page and named policy tuning today, and there is no in-process two-node publication test (the peer client trusts system roots only).
- A C2: per-handler resource and side-effect authorization for scoped reviewers. The route matrix proves who can reach each route, not what the handler then touches.
- A C3/C4/C5: complete crash reconciliation across stores, hard I/O bounds on shutdown, and atomic cross-store snapshot and restore.

<!-- documentation-review: 2026-12-22; classification: Convergence A–F evidence summary; current-authority: DOCUMENTATION_INDEX.md -->

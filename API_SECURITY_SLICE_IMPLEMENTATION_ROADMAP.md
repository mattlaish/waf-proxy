# API Security Slice Implementation Roadmap

## 2026-12-09 — Current authority: E06.3 local SOC lifecycle implementation closure

Exact immediate input SOC Workflow worktree SHA-256 `82caa34c516b37d2e7b6c63d9e9b1192e4209f0226d9143412d5c1d12389af35`; R33 remains sole numbered ancestor. Owner explicitly confirmed WAF built-in local SOC ticket management is sufficient; no external Ticket Adapter or provider/API integration. **E06.3 IMPLEMENTATION_COMPLETE within owner-approved bounded source scope (UNTESTED); formal acceptance PARTIAL / DEFERRED.** E06.2 bounded implementation complete, untested. E06.1/E06.2 formal dependencies remain PARTIAL, not waived. 37 original scope/dependency/acceptance contracts, 36 other ledger rows and all 87 inherited gates preserved. Formal ledger 13 PARTIAL / 24 PLANNED / 0 accepted; all release flags false, Production NO-GO. No next slice automatically.

- Existing full-image offline maintenance schema 1 is the SOC backup path (no second backup engine, no schema migration). Fixed managed `/var/lib/waf-proxy/soc-workflow` includes exactly `workflow.lock` and `workflow.v1`. Reject incomplete/extra inventory, nonprivate modes, unexpected ownership, oversized journal, nonzero lock size; existing full-image inventory rejects symlinks/hardlinks/mount boundaries. CLI uses existing offline ACK and maintenance lock plus SOC lock; absent directory is legacy/never-initialized compatible, present without lock refused. All writers must be independently fenced; custom notification-state roots outside fixed full-image inventory are unsupported and must be separately reviewed, not silently deemed backed up. Full-image includes secrets: retain root-private custody. Evidence-only schemas 2/3 and retention inputs are unchanged and are not SOC backups.
- `backup --soc-checker <absolute-binary> --soc-checker-sha256 <independent-pin> --ack OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED` (plus existing backup positional path) when SOC present: validate trusted binary before capture, run as non-root `waf` on copied private SOC directory via passed FD; `-verify-soc-workflow-dir` is a standalone pre-runtime flag, reuses canonical checksum/replay validator and read-only lock, rejects unexpected or held directory contents, emits only fixed success/refusal. Check exact source inventory again before publication, root-private stage and atomic no-clobber publication. CLI prints manifest SHA and checker SHA if SOC present. Independent pin means externally reviewed exact binary, not self-pinning. `verify` remains byte/metadata verification, not new semantic admission.
- `stage-restore <backup> <destination> --manifest-sha256 <independent-pin> --soc-checker <absolute-binary> --soc-checker-sha256 <independent-pin>` when SOC present: independently pinned original full-image manifest, semantic replay on copy, existing base/delivery HOLD and additional SOC-directory HOLD bound to manifest. Reverification preserves bytes, metadata and exact overlay; no activation, replay, migration or live overwrite. Runtime startup guard and managed maintenance guard reject SOC directory-only HOLD. Existing source replacement checks approved candidate binary with pinned SOC checker against backup before replacement, preserving original full-image comparison and approval. Existing pre-activation source recovery remains restricted and does not restore journal. No new downgrade permission. Capture/stage/target checks are source paths only; no checker executed. Retain checker output independently; no new signed receipt or immutable custody claim.
- Two additional deferred cases authored (one Go semantic checker/HOLD, one Python mocked checker wiring/full image staging); NOT_RUN. Formatting only; no compile, product tests, formal Code Review, native/environment probes, Git, real backup/restore, deployment, installation, service activation or deletion. Existing earlier tests/evidence unchanged.
- Remaining boundaries (not waived): fixed-path cooperative offline fencing, cross-restart whole-directory disappearance or privileged coherent rollback, power-loss and filesystem/ownership qualification, bounded journal capacity, standalone write/HA node-local read-only behavior, custom-state backup coverage, separately approved live restore/activation and downgrade, actual adapter lifecycle/security/browser and proxy acceptance, inherited E06.1/E06.2 and 87 historical gates. No external provider is required in approved scope, no external ticket assertion; Webhook 200 is not a ticket. This implementation label is not formal scope_complete or readiness. All product tests, Code Review, Native Qualification and deployment continue deferred per owner.

Current source authority: `E06.3_IMPLEMENTATION_FIRST.md`, `E06.3_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Previous checkpoints below are historical, not current authority.

---

## 2026-12-09 — Previous checkpoint: E06.3 SOC reader and local ticket workflow implementation (historical)

Owner explicitly authorized E06.3 after E06.2 bounded Syslog closure; exact sole input worktree SHA-256 `0ae24870520f753af4a7c6e24b57327eea09319c8e4c4b7eb67192bbabdb70c3`; R33 remains the sole numbered ancestor, not a new release. Implementation First: formal product tests/build, Code Review, Native Qualification, installation and deployment remain deferred. E06.2 approved bounded IMPLEMENTATION_COMPLETE (untested), acceptance PARTIAL, 0/9. E06.3 IMPLEMENTATION_PARTIAL / local ticket adapter source implemented, NOT_RUN. 37 original contracts and all 87 inherited gates retained; formal ledger 13 PARTIAL / 24 PLANNED / 0 accepted. Production NO-GO and scope_complete/full_regression_green/release_eligible/installation_approved=false. E06.1/E06.2 dependencies remain formally unaccepted, not waived.

- New default-OFF SOC reader and local workflow in `admin_soc.go`, `soc_workflow.go`, existing Console and admin router. Existing named global OIDC MFA Reviewer+ authorization runs before feature/state checks; no break-glass, service-token or site-scoped access. Administrator-only node-local switch, explicitly confirmed operations. GET settings reports only feature/coverage; disabled reader rejects incident/ticket routes. All queries and responses are bounded; existing seven-day persistent incident history and correlation-only mask are reused. No new listener, dependency, detector, SIEM connector, or Central/Probe.
- Real local file-backed adapter (not a mock): exactly one ticket per unambiguous locally observed incident, explicit create → open → acknowledge → acknowledged → resolve → resolved → reopen → open. No automatic creation, WAF rule change, notification dismissal or raw evidence mutation. Operation ID, exact expected journal revision, actor, UTC, fixed reason and committed receipt; same operation/actor/request can retrieve existing receipt without reapplying, stale/conflicting requests rejected. Cross-session lost-response recovery requires the original exact operation; no automatic retry. Console displays local receipts, history and exact manual retry. Local IDs `local:<incident_id>` never imply an external provider ticket.
- Private node-local `soc-workflow/workflow.v1` under guarded notification-state parent, 0600 checksummed canonical journal, 0700 owned directory and existing Linux exclusive file lock, temp/fsync/atomic rename/directory fsync/readback. Bounded 4096 operations / 1024 tickets / 4 MiB; reserve final operation for disable, no automatic eviction/deletion. Nonmonotonic clock and malformed/missing initialized evidence refuse; uncertain commits fence the process; restart reads observed committed state, not proof of power-loss durability. Existing retention/restore HOLD checked, including exact configured outbox path. No cross-store atomic commit or rollback resistance claim; admin audit is secondary projection, local journal authoritative for local workflow. SOC journal is not yet integrated into existing evidence backup/restore packages; preserve as separate state, no migration/restore approval; disappearance of whole directory or privileged coherent rollback cannot be distinguished from initial state across restart. Full storage/capacity/concurrency recovery and backup/upgrade/downgrade qualification remain open.
- HA scope is explicitly node-local, not replicated: incident reads allowed if enabled; ticket writes refused while HA enabled, administrator may turn this node's reader on/off. No cross-node dedup/failover claim. External ticket adapter not implemented: no provider API, credential or acknowledgement schema supplied. Webhook 2xx remains transport-only; no fabricated external ticket or receipt. Existing Syslog/HTTPS/Webhook/readback code retained and SIEM scope unchanged.
- Existing optional webhook proxy must have explicit `notify.webhook_proxy_trusted=true` before any send; default false. No direct fallback for configured invalid/unapproved proxy; URL/DNS destination checks and no redirects retained. Console explains trusted proxy must enforce destination policy at its own DNS resolution, clears checkbox when address edited. Existing unapproved proxy configuration remains loadable but delivery is refused; trust must be explicitly approved through existing config governance. Policy digest changes keep existing outbox mismatch fences; pending old-policy jobs are not automatically replayed. No proxy DNS pinning claim. Existing SIEM receipt HTTPS path still forbids proxy as before.
- Three deferred Go test methods authored (`enterprise_e063_soc_test.go`); existing proxy positive fixture explicitly opts into trust, assertions retained. NOT_RUN; gofmt only; no compilation, product tests, formal Code Review, native/environment probes, Git, deployment, activation, installation, deletion or waiver. Original acceptance unchanged: actual adapter lifecycle/retry/HA/authorization and trusted proxy tests still required, plus external ticket contract if needed. Continue E06.3 implementation closure on explicit external ticket scope, and address actual remaining lifecycle/backup requirements; do not automatically advance another slice.

Current source authority: `E06.3_IMPLEMENTATION_FIRST.md`, `E06.3_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. E06.2 status and earlier sections are historical checkpoints, not superseded evidence. No numbered release.

---

Historical content follows; previous current-authority headings describe their own checkpoints.


## 2026-12-09 — E06.2 Implementation First (R33 parent; unqualified worktree)

Owner directs implementation first, all formal tests, Native Qualification and Code Review deferred until complete product implementation, before any separately authorized deployment. Exact R33 source parent `cff04d5e3b49bf083b36111b4bb5544d1e62355b75ed654a0962132af91603e1`. New capture-only and independently pinned atomic scheduler-input publication actions, plus fixed tick input SHA-256 recheck, reuse existing offline helper/locks/Schema 3/planner/approval and transaction; no new deletion scope or automatic approval. New deferred cases authored, not run. E06.2 IMPLEMENTATION_PARTIAL, qualification DEFERRED, Production NO-GO, 0/9 formal, 37 slices 12 PARTIAL/25 PLANNED/0 formally accepted. E06.3 not started. 87 inherited gates retained. No source test/build/import, review, installer, deployment, activation, Git, production deletion, environment probe or waiver. Continue E06.2 original-scope residual functionality, not qualification setup. Online mutation not authorized. See `E06.2_IMPLEMENTATION_FIRST.md` and `E06.2_IMPLEMENTATION_FIRST_STATUS.json`; prior records remain historical.


## 2026-12-09 — M2 / E06.2 R33 Residual Audit Integrity & Delivery Privacy

[E06.2_R33_RESIDUAL_HARDENING_QUALIFICATION.md](E06.2_R33_RESIDUAL_HARDENING_QUALIFICATION.md) and [current scope status](E06.2_R33_SCOPE_STATUS.json); sole exact R32 parent `b93f8dcd022b23f0694aef05cd5363531a1c0aa52ba8107ce25f96c47f37aca2`. Owner authorized E06.2 residual convergence only. R33 strengthens schedule audit capacity/plan/policy and terminal receipt consistency, and projects fixed secret-safe delivery/storage/background syslog diagnostic reasons. No change to planner, approved retention authority, backup requirement, default OFF, data mutation/recovery fences, RBAC or actual production scope. F1 bounded implemented; F2 bounded offline hardening, overall PARTIAL; Q1 BLOCKED_ENVIRONMENT unchanged; Q2 actual integration and Q3 native NOT_RUN; Q4 partial selected privacy, native NOT_RUN; Q5 OPEN. 37 rows, 12 PARTIAL/25 PLANNED/0 accepted; 0/9 E06.2 formal acceptance and 87 inherited gates preserved. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. scope_complete/full_regression_green/release_eligible/installation_approved all false. Exact selected tests and limitations in detached Verification/Gate. No install, deployment, activation, restore/replay, production deletion, Git or E06.3. Continue with owner-approved changed native qualification environment; earlier records below historical.


## 2026-12-09 — M2 / E06.2 R32 Scheduled Metadata TTL & Protected Capacity Policy

[E06.2_R32_SCHEDULED_METADATA_TTL_PROTECTED_CAPACITY.md](E06.2_R32_SCHEDULED_METADATA_TTL_PROTECTED_CAPACITY.md) and [current scope status](E06.2_R32_SCOPE_STATUS.json), sole exact R31 parent `393bb633531956e33735827337d91008484a5294f89685659f91733c7507e5cc`. Explicit owner R32 authorization only. Existing root offline helper now supports bounded scheduled active-only TTL, fresh independently pinned Schema 3 backup/checker, independent expiring recurring approval, run/row/byte/interval/reserve bounds, per-attempt audit, protected capacity diagnostics, no catch-up/replay. R31 one-shot and transaction/HOLD/recovery preserved, no sealed/held/linked/uncertain deletion. Optional source-only timer/oneshot examples NOT installed/enabled; no auto backup, service control, production deletion, deploy, Git, restore/replay or E06.3. Exact current tests and limitations in detached verification/gate; selected component evidence only. F1 BOUNDED_IMPLEMENTED; F2 BOUNDED_SCHEDULED_OFFLINE_ACTIVE_RECLAIM_IMPLEMENTED_PARTIAL_OVERALL; Q1 BLOCKED_ENVIRONMENT, Q2–Q4 NOT_RUN, Q5 OPEN. 37 rows, 12 PARTIAL/25 PLANNED/0 accepted, 0/9 E06.2 formal criteria, 87 inherited gates retained. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO, all scope_complete/full_regression_green/release_eligible/installation_approved false. Continue E06.2 residual qualification only with owner direction; all prior records below are historical.



## Current canonical addendum — 2026-09-30 — TLS Session Resumption + Handshake Observability

This source now includes the **TLS Session Resumption + Handshake Observability**
slice on top of `waf-proxy-build-admin-startup-blocker-fix-2026-09-30.zip`
(parent SHA-256 `49450dfffeca2e45f17def136e122fac115c8fba4e8beb70a9307fe5eb6cb0e3`).
Project state remains **IMPLEMENTED_TESTING_DEFERRED**. This is an operational
TLS/performance slice, **not API-9**; API-1 through API-8 enforcement and state
authority boundaries are unchanged.

The built-in Go TLS path can now use a purpose-separated runtime-only shared
session-ticket secret to derive a deterministic rotating current+previous key
ring for restart-stable and HA cross-node resumption. The secret is supplied by
`WAF_TLS_SESSION_TICKET_SECRET` or a private
`WAF_TLS_SESSION_TICKET_SECRET_FILE`; it is not persisted in Config, returned by
Admin APIs, HA-synchronized, or logged, and must not reuse the HA peer-token
value. When unset, Go process-local automatic tickets remain the compatibility
fallback and cross-node/restart resumption is not claimed. External TLS frontend
termination remains outside this key manager.

Handshake observability now records authoritative successful full/resumed state
from `tls.ConnectionState.DidResume`, TLS 1.2/1.3, full-handshake certificate key
algorithm, handshake-processing average/p95, and policy rejects. `/api/metrics`,
`/api/status`, and the shipping Console expose the new data. See
`TLS_SESSION_RESUMPTION_HANDSHAKE_OBSERVABILITY.md`.

Current evidence: dedicated TLS source gate **33/33 PASS**, root Go source-shape
**99 files PASS**, existing API/static source gates remain PASS, duplication and
route gate remains **80/80 with 139 Admin/update patterns**, blocker-fix route
gate remains **13/13 with 139 patterns**, package-source PASS, and package-builder
**9/9 PASS**. A dependency-free isolated exact-core TLS probe on Go 1.23.2 passed all five
repository TLS tests, including TLS 1.2/TLS 1.3 cross-config resumption, and
passed `go test -race`; it is not canonical repository qualification. Exact-source Go 1.25 tidy/build/vet/test/race
and runtime package qualification remain **BLOCKED_ENVIRONMENT / NOT_RUN** here
because the required toolchain/modules cannot be retrieved on this host. No
`TESTED` or `RELEASED` promotion is made.

This section supersedes earlier sections labelled current/canonical when they
conflict; dated historical evidence below remains historical.

## Current canonical baseline — 2026-09-28

The current source is the **Code Duplication Review and Consolidation** working
baseline derived byte-for-byte from the Production Correctness & Control-Plane
Hardening parent artifact (`90acc977db2998f4a3c1c4cacc07e19f0087f8bc033bce6b9934b83415957be8`)
before the changes documented in `CODE_DUPLICATION_REVIEW.md`. Status remains
**IMPLEMENTED_TESTING_DEFERRED**. No API-9 is defined.

The review removed only source layers proven to be unwired, superseded or
functionally duplicative, and consolidated the duplicated SecLang action/token
parser into `internal/capability`. Distinct API-6/API-7/API-8 state machines,
workers and authority boundaries remain separate. The shipping Console remains
`static/admin.html` + `static/theme.css`; the previously removed experimental
`web/` tree is not part of the current source.

Current dependency-free evidence: API source gates
**69/47/46/72/33/56/45/58/83/100/110/156/259/134/190 PASS**, code-duplication
source gate **80/80 PASS with 139 unique Admin/update routes**, OpenAI source
contract **16/16 PASS** plus isolated tests PASS, WAF package-source PASS,
package-builder **9/9 PASS**, and root Go source-shape **95 files PASS**. An
isolated dependency-free `internal/capability` test also passes. Canonical Go
1.25 tidy/build/vet/test/race remains **BLOCKED_ENVIRONMENT / NOT_RUN** on this
host; none of these static/source results promotes the product to TESTED or
RELEASED.

Dated sections below are retained as historical engineering/evidence records.
When an older section conflicts with this section, `CODE_DUPLICATION_REVIEW.md`,
`DOCUMENTATION_INDEX.md`, and the current source tree are authoritative.

## Purpose

This document is the canonical implementation blueprint for API-aware WAF security evolution.

Each slice defines scope, architecture, components, APIs, tests, dependencies, and security boundaries.

## Slice Status

| Slice | Name | Status |
|---|---|---|
| API-1 | API Discovery + Operation Normalization | IMPLEMENTED_TESTING_DEFERRED |
| API-2 | Typed Schema Learning | IMPLEMENTED_TESTING_DEFERRED |
| API-3 | OpenAPI Contract Management | IMPLEMENTED_TESTING_DEFERRED |
| API-4 | Positive Schema Enforcement | IMPLEMENTED_TESTING_DEFERRED |
| API-5 | JWT + Identity-aware API Security | IMPLEMENTED_TESTING_DEFERRED |
| API-6.1 | Sequence Foundation | IMPLEMENTED_TESTING_DEFERRED |
| API-6.2 | Workflow Learning | IMPLEMENTED_TESTING_DEFERRED |
| API-6.3 | Sequence Anomaly Detection | IMPLEMENTED_TESTING_DEFERRED |
| API-6.4 | Sequence Operations + Hardening | IMPLEMENTED_TESTING_DEFERRED |
| API-7.1 | Object Locator Discovery | IMPLEMENTED_TESTING_DEFERRED |
| API-7.2 | Identity/Object Relationship | IMPLEMENTED_TESTING_DEFERRED |
| API-7.3 | BOLA Detection | IMPLEMENTED_TESTING_DEFERRED |
| API-7.4 | BOLA Policy/Evidence/Console | IMPLEMENTED_TESTING_DEFERRED |
| API-8 | GraphQL Security | IMPLEMENTED_TESTING_DEFERRED |

## API-1 — API Discovery + Operation Normalization

Goal:
- discover API operations
- normalize paths
- maintain stable operation identity

Implemented components:
- operation discovery and normalization engine
- site-scoped stable operation identity/fingerprinting
- integer/UUID/ULID/hex/date/opaque-token path classification
- host/status/content-type/auth-family metadata
- bounded raw path examples and path-parameter metadata
- durable `api-operations.json` state
- detail/ignore/reclassify APIs and embedded inventory UI

Current evidence:
- exact-source isolated deterministic API-1 tests: 5/5 PASS, including concurrent atomic persistence
- source integration gate included in `tools/tests/test-api12-source.py`
- root Go 1.25 qualification: BLOCKED/NOT_RUN

## API-2 — Typed Schema Learning

Goal:
Learn application request schema characteristics from observations without storing sensitive values.

Implemented components:
- live bounded schema observation collector independent of Passive Discovery/AI enablement
- recursive JSON/array, query, path, header, form and multipart metadata inference
- type/format stability, presence/confidence, bounded cardinality, conservative enum and required detection
- privacy-first value handling and body-sample backlog shedding
- semantic `LEARNING → CANDIDATE → REVIEWED` lifecycle
- durable `api-schema.json` state and restart continuation
- OpenAI Responses API Structured Outputs review adapter, advisory only
- bounded aggregate field growth and review invalidation on dominant-type changes
- composite auth-family telemetry (`bearer`, API key, mTLS) without secret values

Data:
- SchemaObservation
- SchemaFieldObservation
- SchemaCandidate
- SchemaVersion
- SchemaReview

Boundary:
- learning only
- no automatic enforcement
- no automatic blocking
- no raw secret/value storage

## API-3 — OpenAPI Contract Management

Goal:
- correlate declared OpenAPI contracts with API-1 observed operations and API-2 learned schema metadata.

Components:
- OpenAPI 3.0/3.1 YAML/JSON parser and validation
- bounded local `$ref` resolution
- content-hash immutable contract versions
- operation matcher and binding confidence
- request/response/parameter/security contract comparator
- multi-content-type inventory/drift and OpenAPI OR/AND/anonymous auth-requirement semantics
- undeclared-endpoint drift scoped to matched site/host traffic
- external `$ref` rejection and normalized-operation ambiguity rejection
- declared-vs-live API-1/API-2 drift reporter
- durable `api-contracts.json` state
- OpenAPI JSON/YAML exporter

Data:
- `APIContract`
- `APIContractVersion`
- `ContractOperation`
- `ContractSchemaField`
- `OperationBinding`
- `ContractDiff`
- `DriftEvent`

API surface:
- `GET /api/security/contracts`
- `POST /api/security/contracts/import`
- `GET /api/security/contracts/{id}`
- `GET /api/security/contracts/{id}/versions`
- `POST /api/security/contracts/{id}/match`
- `GET /api/security/contracts/{id}/bindings`
- `POST /api/security/contracts/{id}/compare`
- `GET /api/security/contracts/{id}/diffs`
- `GET /api/security/contracts/{id}/drift`
- `GET /api/security/contracts/{id}/export`

Security boundary:
- intelligence only; no blocking or policy activation
- direct upload only; no remote `$ref` fetch
- import body bounded to 8 MiB
- ambiguous operation matches remain reviewable instead of auto-selected

Tests/evidence:
- `api3_contract_test.go`
- `api_security_integration_test.go`
- `tools/tests/test-api3-source.py`
- `API3_TEST_MATRIX.md`
- `API3_ACCEPTANCE_CRITERIA.md`
- API-3 source gate: 47 checks PASS
- exact-source API-3 compile-only gate: PASS (minimal YAML shim; no YAML runtime claim)
- four deterministic API-3 runtime/integration tests not requiring YAML behavior: PASS
- API-1 → API-2 → API-3 deterministic integration: PASS

Status: `IMPLEMENTED_TESTING_DEFERRED`; Go 1.25 execution is deferred to the final qualification gate.

## API-4 — Positive Schema Enforcement

Implemented with immutable reviewed profiles, LEARN/DETECT/ENFORCE lifecycle, scoped exceptions, rollback, bounded durable violation evidence, and atomic runtime policy snapshots. API-4 deterministic tests 7/7 PASS, targeted race PASS, source gate 46 checks PASS.

Status: `IMPLEMENTED_TESTING_DEFERRED`.

## API-5 — JWT + Identity-aware API Security

Implemented with trusted issuer/JWKS configuration, HTTPS-only bounded JWKS cache/rotation, verified-claims-only request context, issuer/audience/exp/nbf/algorithm/signature validation, role/scope/tenant/client policy, DETECT→ENFORCE lifecycle, semantic-change rollback to DETECT, bounded privacy-preserving violation evidence, and Admin API/UI. Unknown-`kid` refresh is serialized and rate-bounded.

Evidence: 17 deterministic API-5 test functions PASS, targeted race PASS, source gate 72 checks PASS, admin inline JavaScript syntax PASS, and whole-repository compile-shape build/vet/test-binary compilation PASS with external dependencies stubbed.

Status: `IMPLEMENTED_TESTING_DEFERRED`; canonical Go 1.25 real-dependency qualification remains blocked on this host.

## API-6.1 — Sequence Foundation

Implemented with a bounded non-blocking telemetry queue, `SequenceSession` / `SequenceTransition` / immutable atomic `SequenceModel`, API-1 normalized operation nodes, API-5 verified-identity-only correlation, HMAC anonymous correlation, TTL/cardinality/history controls, durable restart state, final drain, and Reviewer-gated/audited read-only admin visibility. It is visibility-only and has no anomaly or block path.

Evidence: API-6.1 source gate 33 checks PASS. Five targeted deterministic/restart/bounded/concurrency tests exist; Go/race execution is `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has no Go toolchain.

Status: `IMPLEMENTED_TESTING_DEFERRED`.

## API-6.2 — Workflow Learning

Implemented as a LEARN-only extension to API-6.1. `SequenceTransition` now records observation count, bounded unique-session count, first/last seen, frequency-derived confidence and `LEARNING` / `MATURE` / `STALE` maturity. `SequenceWorkflowModel` records bounded cohort observations/sessions, workflow depth and entry/terminal operation summaries. Cold-start thresholds require minimum observations, sessions and learning duration; transitions also require confidence threshold. Sessions have idle and absolute lifetime limits. State is bounded, durable and restart-safe with an explicit v1->v2 migration. Identity cohorting consumes only API-5 `VerifiedAPIIdentity`; raw tokens/claims are not persisted, and subject is excluded from workflow cohort material.

Evidence: API-6.1 source gate 33 PASS; API-6.2 source gate 56 PASS; Admin JS syntax PASS. Seven targeted API-6.2 Go tests are present. Canonical Go 1.25 targeted/race execution is `BLOCKED_ENVIRONMENT/NOT_RUN` because only Go 1.23.2 is locally available and dependency/toolchain retrieval is unavailable.

Status: `IMPLEMENTED_TESTING_DEFERRED`. No anomaly verdict, block path, reset/relearn control or ENFORCE mode exists.

## API-6.3 — Sequence Anomaly Detection

Implemented as a DETECT-only extension to the mature API-6.2 workflow model. It emits bounded privacy-preserving evidence for `UNKNOWN_TRANSITION`, `PREREQUISITE_SKIPPED`, `UNEXPECTED_ENTRY_POINT`, `SEQUENCE_REVERSAL`, `ABNORMAL_REPETITION`, and `WORKFLOW_DIVERGENCE`. Detection requires mature workflow and applicable sample/session/age/confidence evidence; probability zero alone is insufficient for workflow divergence. Bounded persisted exception primitives are consumed by the detector, but operator CRUD remains API-6.4 scope. Durable state advances to v3 with v1/v2 restore compatibility. The sequence engine still has no BLOCK/DENY/403 or ENFORCE authority.

Evidence: API-6.3 source gate 45 PASS; retained API-6.1/API-6.2 gates 33/56 PASS; seven targeted Go tests are present; canonical Go 1.25 targeted/race is `BLOCKED_ENVIRONMENT/NOT_RUN` on the local Go 1.23.2 host.

Status: `IMPLEMENTED_TESTING_DEFERRED`.

## API-6.4 — Sequence Operations + Hardening

Implemented with explicit site-scoped `LEARN` / `DETECT` controls, mature-only DETECT promotion, v4 durable control/recent-session state with v1/v2/v3 restore compatibility, bounded recent-session summaries, site-scoped reset/relearn, bounded exception CRUD, Reviewer RBAC + audit, and the complete embedded Sequence Operations console. API-6 learned sequence evidence still has no BLOCK/DENY/403 or ENFORCE authority.

Evidence: API-6.4 source gate 58 PASS; retained API-6.1/API-6.2/API-6.3 gates 33/56/45 PASS; canonical Go 1.25 targeted/race is `BLOCKED_ENVIRONMENT/NOT_RUN` on the local Go 1.23.2 host.

Status: `IMPLEMENTED_TESTING_DEFERRED`.

## Roadmap completion / remaining qualification

API-7.1 through API-7.4 and API-8 GraphQL Security are implemented with testing deferred. The documented API-security implementation roadmap is complete through API-8. No API-9 is defined here. Remaining work is canonical Go 1.25/runtime/race/real-dependency qualification and release promotion only if all required gates pass.

## API-8 — GraphQL Security

Status: `IMPLEMENTED_TESTING_DEFERRED`.

Implemented as six integrated capabilities: bounded parsing/normalization; SDL contract import and deterministic field-topology validation; depth/complexity/field/mutation/subscription controls; introspection and persisted-query policy; verified GraphQL-variable integration into API-7 keyed evidence; and Reviewer-gated deterministic `LEARN -> DETECT -> ENFORCE` policy/evidence/console. Policy edits and bound-contract changes force LEARN; referenced contracts cannot be deleted. Only explicit GraphQL ENFORCE policy can block. API-6/API-7 learned evidence and OpenAI have no GraphQL enforcement authority.

Evidence: API-8 source gate 259 PASS; 22 targeted API-8 Go tests present; all prior API source gates remain PASS. Canonical Go 1.25 targeted/race/build qualification remains `BLOCKED_ENVIRONMENT/NOT_RUN`.

## Design Principles

1. Learn before enforce.
2. AI assists review; AI does not become policy authority.
3. Sensitive values are not stored as evidence.
4. Every slice maintains source, tests, documentation, and handover state.


## API-7.1 Object Locator Discovery checkpoint — 2026-09-24

API-7.1 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It adds bounded `ObjectLocator` discovery from API-1 normalized path parameters, API-2 typed path/query/body evidence, matched API-3 OpenAPI contracts, and explicit Reviewer-gated operator INCLUDE/SUPPRESS configuration. Locators are keyed by normalized API-1 operation ID plus location/field; raw object values are transient only and durable value evidence is bounded HMAC-SHA256 fingerprint data protected by a separate mode-0600 key. Client-supplied ownership/tenant headers are not authority, and GraphQL `variables.*` discovery is deferred to API-8.

API-7.1 has no identity/object relationship verdict, tenant-boundary verdict, `BOLA_CANDIDATE`, ownership verdict, BLOCK/DENY/403 path, or ENFORCE authority. OpenAI is absent from the locator authority path. State is bounded by global/per-operation/fingerprint/override caps, 30-day learned TTL, versioned restart validation, existing non-blocking observation-plane ingestion, immediate mutation persistence, RBAC and audit.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83 PASS** from API-1/2 through API-7.1; API-7.1 has **9 targeted test functions present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; root Go shape **107 files PASS**; package-builder **9/9 PASS**; changed-file gofmt, Admin JavaScript and primary shell syntax PASS. Canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain retrieval is unavailable. Next slice: **API-7.2 Identity/Object Relationship**. API-7.3/API-7.4 and API-8 remain `PLANNED`.

## API-7.1 — Object Locator Discovery

Implemented as a bounded discovery-only foundation for later BOLA analytics. Sources are API-1 normalized path parameters, API-2 typed path/query/body evidence, matched API-3 OpenAPI contracts, and explicit operator INCLUDE/SUPPRESS configuration. Durable values are keyed fingerprints only; raw object values, client-reported ownership/tenant headers, and GraphQL variables are excluded from authority. No relationship, BOLA verdict, or blocking primitive exists.

Status: `IMPLEMENTED_TESTING_DEFERRED`. Source gate 83 PASS; nine targeted Go tests are present; canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN` on the Go 1.23.2 host.

## API-7.2 — Identity/Object Relationship

Status: `IMPLEMENTED_TESTING_DEFERRED`. Correlates API-5 cryptographically verified identity context with ACTIVE API-7.1 keyed object evidence using dedicated keyed pseudonyms. Durable state contains no raw subject, tenant, client_id, JWT, cookie, owner header, or object value. The bounded async model has TTL/global/per-identity/per-object caps, restart validation, Reviewer read-only visibility, audit, and no ownership/tenant-boundary/BOLA/blocking authority. Canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN`. Next: API-7.3 BOLA Detection.

## API-7.3 — BOLA Detection

Status: `IMPLEMENTED_TESTING_DEFERRED`. Bounded non-enforcing BOLA candidate evidence is implemented from API-5 verified identity pseudonyms, ACTIVE API-7.1 keyed object evidence and mature API-7.2 relationship history. Candidate classes are identity/object divergence, verified-tenant/object divergence and recent per-locator object enumeration. State is TTL/cardinality bounded and restart-safe; read-only Reviewer APIs are audited. No ownership verdict, tenant-boundary verdict, BOLA blocking, `DENY`, request-path `403` or `ENFORCE` authority exists. Source gate 110 PASS; nine targeted Go tests are present; canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN`. Next: API-7.4 BOLA Policy/Evidence/Console.

## API-7.4 — BOLA Policy/Evidence/Console

Status: `IMPLEMENTED_TESTING_DEFERRED`. Adds bounded `REVIEW`/`SUPPRESS` evidence-routing policy, structured `OPEN`/`ACKNOWLEDGED`/`DISMISSED`/`RESOLVED` operator workflow, recurrence-driven reopen behavior, Reviewer RBAC/audit, restart-safe bounded persistence and the complete BOLA evidence/policy console. Inferred BOLA anomaly remains non-enforcing and cannot directly block, deny, return request-path 403, enter ENFORCE, or declare ownership. Source gate 156 PASS; ten targeted Go tests are present; canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN`. Next: API-8 GraphQL Security.

## API-8 GraphQL Security checkpoint — 2026-09-24

API-8 is implemented across parsing/normalization, SDL contract binding, deterministic complexity/field/mutation/subscription/introspection policy, Apollo persisted-query support, verified GraphQL-variable integration into API-7 evidence, and Reviewer-gated `LEARN` / `DETECT` / `ENFORCE` policy plus Admin Console. Any policy edit or bound contract content change returns the policy to `LEARN`; a referenced schema contract cannot be deleted. Only explicit deterministic GraphQL policy in `ENFORCE` may reject traffic. API-6/API-7 learned or inferred evidence and OpenAI cannot promote, mutate or bypass GraphQL enforcement.

Durable GraphQL state excludes raw query documents, literals, raw variable values, Authorization/Cookie/JWT data and unverified claims. SDL is reduced to a digest plus normalized topology; GraphQL object values use API-7 keyed fingerprints and API-5 verified identity only. State and parser resources are bounded, versioned, restart-revalidated, autosaved/final-flushed, and strict mutation APIs are Reviewer-gated and audited.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100/110/156/259 PASS** through API-8; **22 targeted API-8 Go test functions are present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; package-builder **9/9 PASS**; root Go source shape **115 files PASS**; changed API-8 Go files `gofmt`, Admin embedded JavaScript, relevant shell and Python syntax PASS. Canonical Go 1.25 `go mod tidy -diff`, root build/vet/test, API-8 targeted tests and race tests remain `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain retrieval is unavailable. API-8 remains `IMPLEMENTED_TESTING_DEFERRED`, not `TESTED` or `RELEASED`.

The documented API-security implementation roadmap is now complete through API-8. No API-9 is defined. Next gate: canonical Go 1.25 qualification of the exact source/artifact, followed by release promotion only if all required gates pass.

## 2026-09-25 — Production Correctness & Control-Plane Hardening

Current implementation baseline adds the post-audit production/control-plane hardening described in `PRODUCTION_CONTROL_PLANE_HARDENING.md`. Status remains **IMPLEMENTED_TESTING_DEFERRED**. Exact-source source gates pass through API-8 plus post-audit and production-hardening gates (`190/190` for the new hardening gate), but canonical Go 1.25 build/test/race is still BLOCKED_ENVIRONMENT / NOT_RUN. No API-9 is defined and API-6/API-7 learned/inferred signals retain no direct enforcement authority. The source artifact has no `.git` metadata, so source identity is the parent artifact SHA/manifests rather than Git branch/commit provenance.

## 2026-09-28 maintenance note

The repository-wide duplicate-functionality cleanup does not add, remove or
reorder API-security slices. API-1 through API-8 remain implemented with testing
deferred. No API-9 has been defined.

## 2026-09-30 — Build and Admin Startup Blocker Fix

The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.

`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.

This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.

API contract note: this maintenance fix changes only the versionless Admin Console Positive-Schema exception toggle endpoint from `/api/security/schema/enforcement/exceptions/{exception_id}` to `/api/security/schema/enforcement/exceptions/{exception_id}/toggle`. Positive-Schema authority, RBAC, persistence, audit semantics, API-4 enforcement, and API-8 GraphQL authority are unchanged. No API-9 is defined.
## 2026-09-30 — OWI-1.0 R3 Dashboard Connector

Status remains **IMPLEMENTED_TESTING_DEFERRED**. This is a product integration slice, **not API-9**, and it does not change API-1 through API-8 enforcement authority. The WAF now exposes a separate read-only management reader at `/api/integrations/dashboard/v1` for required ASSET, DETECTION, POLICY and HEALTH lanes using a dedicated digest-only opaque bearer identity. Optional EVENT/ACTION_STATUS remain disabled and `actions=[]`.

R3 controls implemented in source include per-tenant+principal rate/concurrency plus a global ceiling, strict GET-only handling including HEAD rejection, an 8s default request deadline propagated into source sync and context-aware store-lock acquisition, hard snapshot/export/response bounds, durable cursor/snapshot/revision state, non-blocking WAF security export with explicit GAP semantics, fail-closed durability after write errors, opaque-token expiry/rotation/revoke, owner-only non-symlink token/cursor-secret files, TLS >=1.2 on the built-in reader listener, tenant/scope-bound cursors, and allow-listed sanitization. No Dashboard registry/validator/UI code is modified.

Supporting exact connector-source evidence on the available Go 1.23.2 host is **25 PASS / 2 intentional SKIP**, with the same set passing under `-race`; real subprocess SIGKILL→restart/GAP, store contention deadline/retry, injected write failure/recovery, client cancellation, oversize failure, scope reduction, and accelerated retention expiry are covered. The R3 source gate is **38/38 PASS**. The regenerated product return validates **61 files, 18 positive responses, 15 negative cases and 11 transport cases**. Integrated repository Go 1.25 build/vet/test/race remains `BLOCKED_ENVIRONMENT / NOT_RUN`; G2 Dashboard offline acceptance and G3 live TLS/ACL/intended-runtime qualification remain `NOT_RUN`.

<!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->

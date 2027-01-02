# Convergence A C2 — Global Handler Side-Effect Review (2026-12-25)

Scope: classification of all 199 routes from `CORE_A_C2_OPERATION_CATALOGUE.md` (111 read, 64 admitted state-changing, 2 draft-only, 19 refused for every caller, 3 public/peer). C1–C5 remain OPEN; Merge HOLD / Production NO-GO.

## Summary by Side-Effect Class (66 Mutable Routes)

| Class | Count | Representative Routes | Persistence / External Effect |
|---|---:|---|---|
| Config / Policy Review & Journal | 4 | `POST /api/policy-review`, `.../decision`, `.../page-preview`, `POST /api/fleet/policy-prepare` | Review journal + durable Audit; reviewed `apply` persists config and (on HA) dispatches typed peer lanes |
| Draft Config Only (No Live Apply) | 2 | `PUT /api/config`, `DELETE /api/config` | Local draft state only (`draft only` fence) |
| Local Account / Session / OIDC Governance | 6 | `POST /api/users/{create,update,password,delete,decision}`, `POST /api/admin/oidc/revoke` | Users/review proposal or local OIDC session revocation + durable Audit |
| API Security Governed Stores (Prepared/Published/Recovery) | 24 | `contracts/{import,recovery,{id}/match,{id}/compare}`, `schema/{enforcement/*,recovery,{id}/review,{id}/enforcement}`, `identity/{recovery,issuers,issuers/{issuer_id}/refresh,policies/{operation_id}}`, `graphql/{schema-contracts,policies,recovery}`, `security/{core-recovery/draft,investigation/recovery}` | Per-store JSON v2/v3 snapshots with markers + durable Audit (active-only on HA) |
| API Observation / Advisory Controls | 10 | `sequence/{violations/{id}/workflow,mode,exceptions/{id}}`, `object-locators/overrides*`, `bola/{evidence/{id}/workflow,policies*}`, `operations/{id}/ignore`, `learn/clear` | Store JSON / in-memory advisory state + mutation Audit |
| Site-Scoped Delegated Actions | 4 | `POST /api/scoped/{rule-test,pagepolicy/preview,virtual-patch}`, `DELETE /api/scoped/virtual-patch` | Site-bound grant + binding rechecked; `virtual-patch` uses policy review / audit |
| Retention / Audit / SOC Governance | 5 | `POST /api/audit/retention{,/export,/receipt}`, `POST /api/soc/{settings,incidents}` | Retention/custody metadata, preservation export/receipt, SOC journal + durable Audit |
| Operational / Runtime / Notification / HA Actions | 11 | `POST /api/ai/{unblock,test}`, `POST /api/syslog/test`, `POST /api/notifications/{read,handle,test,dismiss}`, `POST /api/ha/sync`, `POST /api/crawl`, `POST /api/sitemap/clear`, `POST /api/logout`, `POST /api/security/{websocket-governance/terminate,upload-quarantine/delete}` | Runtime blocklist/socket/quarantine, crawler, sitemap snapshot, or outbound test webhook/syslog; `POST /api/ha/sync` triggers manual peer resume |

*(Note: Total admitted + draft-only = 66 routes; `logout` is `self`-scoped and `scoped/*` are site-scoped, leaving 61 global mutable routes — 59 admitted + 2 draft-only.)*

## Refused Routes (19) — Verified Fenced

All 19 direct-mutation/unsafe routes remain fenced for every caller (`POST /api/reload`, `POST /api/learn/apply`, `DELETE /api/notifications/webhook`, `POST /api/notifications/apply`, `POST /api/security/schema/{id}/ai-review`, `POST /api/security/identity/policies/{operation_id}/mode`, `DELETE /api/security/identity/policies/{operation_id}`, `POST /api/security/sequence/{relearn,exceptions}`, `DELETE /api/security/graphql/schema-contracts/{contract_id}`, `POST /api/security/graphql/policies/{policy_id}/mode`, `DELETE /api/security/graphql/policies/{policy_id}`, `POST /api/pagepolicy/{upsert,delete}`, `POST /api/profiles/{apply,auto}`, `POST /api/security/operations/reclassify`, `POST /api/vector-acceleration/reset`, `POST /api/debug/capture`).

## Residual Review Notes (Not Closed Here)
- This document classifies routes from the generated catalogue (`CORE_A_C2_OPERATION_CATALOGUE.md`) without asserting line-by-line runtime proof of every indirect background effect (e.g., outbound webhook latency, crawler resource ceilings, or HA retry timing).
- `TestCoreRouteAuthorizationMatrix` and `TestCoreC2ScopedReviewerNeverReachesGlobalRoutes` remain the automated authorization boundary checks.


## Source-Level Handler Audit (66/66 Mutable Routes, 62 Unique Handlers)

Verified directly in `*.go` (2026-12-25):
- **Matched**: 66/66 routes from `CORE_A_C2_OPERATION_CATALOGUE.md` resolved to `admin.go` lines 424–604 (`0` unmatched).
- **Direct audit in handler body**: 35 handlers directly call `audit`/`reserve*`/`recordMutation`.
- **Delegated audit / recovery proof**: 26 handlers delegate to audited or recovery-journal helpers:
  - `handleSyslogTest` (`admin.go:1962`), `handleNotifyTest` (`console_workflow.go:263`) → `runReviewedDeliveryTest` (`console_workflow.go:174`, `reserveAuditWrites` / `releaseAuditWrites`).
  - `handleBOLAPolicyUpsert` / `Delete` (`bola_policy_api74.go:830,863`) → `requireNamedGovernance` + `runBOLAPolicyMutation` (`bola_policy_api74.go:715`, `reserveAuditWrites` / `releaseAuditWrites`).
  - `handleUser{Create,Update,Password,Delete}` (`admin.go:884–893`) → `prepareAccountReview` (`core_local_account_review.go:158`, `reviewAudit`).
  - `handle{Investigation,ContractImport,PositiveAuthoring,SchemaReview,IdentityAuthoring,GraphQLAuthoring}Recovery` → `recoverCoreMarker`.
  - `handleHASync` (`admin.go:1053`) → `handleHAPeerResume` (`core_ha_peer_transaction.go:1851`, named operator required).
  - `handleContractImport` (`api3_contract.go:1386`) → `handleReviewedContractImport` (`core_contract_authoring.go:146`, exact preview + `apiGovernanceIdentity` + `a.audit != nil`).
  - `handlePositiveSchema{Mode,Activate,Rollback,ExceptionCreate,ExceptionToggle}` (`positive_schema_api4.go:991–1007`) → `handleCorePositiveLifecycle` (`core_positive_lifecycle.go:205`, exact preview + endpoint binding).
  - `handle{Sequence,BOLA}EvidenceWorkflow` (`investigation_e022.go:254`, `bola_policy_api74.go:885`) → `handleInvestigationWorkflow` (`investigation_e022.go:258`, named global MFA required).
  - `handleReviewedIssuerStage` (`core_identity_issuer_stage.go:116`) → `coreIssuerStageCandidate`.
- **Pure read-only preview (no mutation)**: `handleLegacyPagePreview` (`core_legacy_page_preview.go:105`) checks `policyReviewIdentity(r, roleOperator)` before and after `applyMu` and returns `prepareLegacyPagePreview(rt.cfg, req)` without mutating state or config.
- **Defect count in this static handler scan**: `0` missing-audit or bypassed-fence defects found.

## Per-action side effects beyond the target (2027-01-02)

The question here is what each global action changes beyond the thing the caller named: other sites, other people, outside systems, shared resources, the HA peer. Governed routes (Policy Review, account reviews, API store proposals and recovery) show the reviewer the exact change before it applies, so this pass reads every action that takes effect immediately, in source.

| Action | Role | Affects | Bounded by | Result |
|---|---|---|---|---|
| `POST /api/ai/unblock` | Operator | One IP on one site's AI blocklist, this node only (blocks are not shared between HA nodes) | — | **Defect, fixed.** An empty `site` lifted the block on every site; success was reported when nothing was removed; audit recorded neither IP nor count. Now the site and a valid IP are required, 404 when nothing was removed, audit `site=… ip=… removed=n`. The console always sent the row's site, so only direct API calls could hit it. |
| `POST /api/ai/test` | Operator | One request to the configured AI provider with a fixed sample | 30 s timeout, audit | Each call is a billable provider request; there is no rate limit beyond the operator role. Recorded, not changed. |
| `POST /api/crawl` | Operator | GET requests to the named site's own configured backend, from this node, not inspected by the WAF | 1 crawl per site, ≤2,000 pages, depth ≤12, 2 min, 60 ms between requests, 2 MiB per page, same origin only, no redirects followed, no cookies or credentials | Links containing logout, signout, delete, destroy or remove are skipped; this is a name heuristic, so a backend that changes state on an ordinarily named GET link could still be hit. Seeds from live traffic are only paths that already passed the WAF and reached the backend (recorded in the response hook), re-sent without query or body, so a crawl never replays a blocked request. |
| `POST /api/sitemap/clear` | Reviewer | The named site's map, signals and learning | Refused while a crawl runs; restored if saving fails | Site-local. An unknown site name changes nothing. |
| `POST /api/learn/clear` | Reviewer | The named site's learning state | — | Site-local. An unknown site name changes nothing. |
| `POST /api/notifications/{read,handle,dismiss}` | Reviewer (break-glass admitted for read and dismiss) | The shared notification state every console user sees | Identity re-checked after each wait, audit intent and outcome | Shared by design: one reviewer's dismissal hides the item for everyone. Break-glass admission still awaits owner confirmation (finding 3 of the route matrix). |
| `POST /api/notifications/test`, `POST /api/syslog/test` | Named operator | One message to the active configured destination | Pinned to the destination's generation and token, audit capacity reserved | No caller-supplied destination, so no open relay. |
| `POST /api/ha/sync` | Named operator | Resumes peer synchronization, both nodes | Existing peer transaction checks | Intended to affect the peer. |
| `POST /api/security/websocket-governance/terminate` | Named admin | One live WebSocket session selected by runtime epoch and session ID | Identity re-checked under the apply lock, audit reserved before acting | Only the named session. |
| `POST /api/security/upload-quarantine/delete` | Named admin | One quarantined file by ID | Identity re-checked, audit outcome | Only the named file. |
| `POST /api/admin/oidc/revoke` | Admin or break-glass | One OIDC identity's sessions | TLS, fresh session check | Revocation happens even without audit capacity, by design (protective). |
| `POST /api/security/operations/{id}/ignore` | Named reviewer | One operation | Only restoring observation is accepted | Can only add protection. |
| `POST /api/security/sequence/mode`, `DELETE …/sequence/exceptions/{id}` | Named reviewer | One site's sequence detection | DETECT requires a mature workflow | Detection only; nothing is blocked. |
| `POST/DELETE /api/security/object-locators/overrides` | Named reviewer | One operation's object-ID field | Audit | SUPPRESS hides that field from BOLA detection: less visibility, no blocking change. |
| `POST/DELETE /api/security/bola/policies` | Named reviewer | One operation's BOLA alerts | REVIEW or SUPPRESS only, fixed maximum lifetime | Suppression hides alerts until expiry; never blocks. |
| `POST /api/security/{sequence/violations,bola/evidence}/…/workflow` | Named MFA reviewer | One investigation record | Audit | Record-local. |
| `POST /api/soc/incidents` | Reviewer | SOC journal | Audit | Journal-local. |
| `POST /api/logout` | Self | The caller's session | — | Self only. |

Site-scoped identities cannot reach any of these (`TestCoreC2ScopedReviewerNeverReachesGlobalRoutes`).

Tests: `TestCoreOperationalActionsAdmitted` now blocks one IP on two sites, unblocks it on one, and checks the other stays blocked, that an empty site, a bad IP and a missing block are refused without changing anything, and that the audit records site, IP and count. Making unblock ignore the site fails it.

Left open: finding 3 (break-glass notification read/dismiss) needs owner confirmation; the AI connector test has no rate limit; the crawler's destructive-link filter is a name heuristic.

<!-- documentation-review: 2027-01-02; classification: Convergence A C2 global handler side-effect review; current-authority: DOCUMENTATION_INDEX.md -->

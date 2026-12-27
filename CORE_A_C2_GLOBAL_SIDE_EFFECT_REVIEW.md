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

<!-- documentation-review: 2026-12-25; classification: Convergence A C2 global handler side-effect review; current-authority: DOCUMENTATION_INDEX.md -->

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

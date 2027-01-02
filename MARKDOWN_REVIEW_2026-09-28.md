# Markdown Review Ledger — 2026-09-28

## 2026-11-25 operator-workflow pass

Updated current handover/index/patch, roadmap, operating/install/release/testing
guidance and manifest; appended development/test evidence without rewriting
historical results. No new Markdown files. Current workflow backlog is implemented
but Linux runtime/race/live qualification remains pending; current Windows full
suite FAIL is retained. New API/config intents, role boundaries, HA isolation,
synthetic-test observations, bounded context/history and manual-verification
limitations are documented. See newest AI_HANDOFF.md and patch.md entries.

## 2026-11-19 security-report changes

Synchronized current canonical handover, index, patch, operator/release/install
and testing/roadmap/manifest documents for the approved limiter, alerts, SSRF and
delivery-health changes. Appended results to DEVELOPMENT.md and TESTING_RESULTS.md;
historical evidence remains unchanged. No new Markdown files. Explicitly retain
the /64 shared-user / same-site lockout trade-off, internal-hook exceptions,
missing SOC source, Windows full-suite FAIL, blocked race and pending Linux/live
acceptance. Source/static/browser checks do not close those qualifications.

## 2026-10-24 console workflow follow-up

Re-reviewed and synchronized AI_HANDOFF.md, patch.md, DOCUMENTATION_INDEX.md,
HANDOVER_STATUS.md, HANDOVER_PROMPT.md, NEXT_CHAT_HANDOVER.md, README.md,
INSTALL.md, DEVELOPMENT_ROADMAP.md, TESTING.md, MANIFEST.md, RELEASE_PROCESS.md,
and OPERATOR_GUIDE.md. Appended evidence to DEVELOPMENT.md and TESTING_RESULTS.md
without rewriting historical results. No new Markdown files were introduced.
Current evidence is 21 Node / 27 intercepted browser / 18 Python checks PASS;
four new Go tests and current-byte Go/VM qualification remain deferred. Shared
draft deletion, candidate approval, undo scope and wizard behavior are documented
without claiming new protection capability or a regenerated release package.

This ledger records the requested review of **every Markdown file** in the source
tree after the Code Duplication Review and Consolidation. Current/canonical
documents were synchronized to current source truth. Historical result,
qualification and slice-evidence documents intentionally preserve their original
dated observations; changing those old PASS/FAIL/NOT_RUN statements would
falsify evidence. Repository-policy files were reviewed without altering their
behavioral instructions.

Current truth precedence is: current source tree → `DOCUMENTATION_INDEX.md` →
`CODE_DUPLICATION_REVIEW.md` / current canonical root documents → dated
historical evidence.

| Markdown file | Classification | 2026-09-28 action |
|---|---|---|
| `AGENTS.md` | repository policy | Reviewed; policy/instruction content preserved. |
| `AI_HANDOFF.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `API1_FINAL_QUALIFICATION_REPORT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API1_HARDENING_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API2_CHANGE_SUMMARY.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API2_CONTINUATION_CHANGE_SUMMARY.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API2_DOCUMENTATION_SYNC_CHANGE_SUMMARY.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API2_FINAL_HANDOVER_STATUS.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API2_IMPLEMENTATION_REPORT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API2_TESTING_STATUS.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API2_TYPED_SCHEMA_IMPLEMENTATION.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API3_ACCEPTANCE_CRITERIA.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API3_OPENAPI_CONTRACT_IMPLEMENTATION.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API3_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API3_TEST_MATRIX.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API61_SEQUENCE_FOUNDATION.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API61_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API62_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API62_WORKFLOW_LEARNING.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API63_SEQUENCE_ANOMALY_DETECTION.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API63_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API64_SEQUENCE_OPERATIONS_HARDENING.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API64_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API71_OBJECT_LOCATOR_DISCOVERY.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API71_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API72_IDENTITY_OBJECT_RELATIONSHIP.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API72_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API73_BOLA_DETECTION.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API73_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API74_BOLA_POLICY_EVIDENCE_CONSOLE.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API74_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API8_GRAPHQL_SECURITY.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `API8_POST_AUDIT_HARDENING.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `API8_POST_AUDIT_HARDENING_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API8_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API_SECURITY_CLOSURE_RESULT.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `API_SECURITY_ROADMAP.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `API_SECURITY_ROADMAP_CHANGE.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `CLAUDE.md` | repository policy | Reviewed; policy/instruction content preserved. |
| `CLEAN_HOST_DISTRIBUTION_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `CODE_DUPLICATION_REVIEW.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `CODE_DUPLICATION_REVIEW_SOURCE_GATE_RESULT.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `DEB_PACKAGE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `DEVELOPMENT.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `DEVELOPMENT_ROADMAP.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `DOCUMENTATION_INDEX.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `HANDOVER_PROMPT.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `HANDOVER_STATUS.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `INSTALL.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `MANIFEST.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `MARKDOWN_REVIEW_2026-09-28.md` | current/canonical | Created as the complete Markdown review ledger. |
| `NEXT_CHAT_HANDOVER.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `OPENAI_INTEGRATION_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `PACKAGE_LIFECYCLE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `PACKAGE_TOOL_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `PACKAGING_TOOL.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `PRODUCTION_CONTROL_PLANE_HARDENING.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `PRODUCTION_CONTROL_PLANE_HARDENING_SOURCE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `README.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `RELEASE_PROCESS.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `RPM_PACKAGE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `SOURCE_BASELINE_GATE_RESULT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `TESTING.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `TESTING_RESULTS.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `benchmark/README.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `handover/API_SECURITY_SLICE_ROADMAP.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `handover/CHANGE_SUMMARY.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `handover/NEW_CHAT_HANDOVER_PROMPT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `handover/NEXT_CHAT_HANDOVER.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `handover/NEXT_CHAT_HANDOVER_API2.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `packaging/cleanhost/README.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `packaging/deb/CRS-PROVISIONING.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `packaging/deb/README.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `packaging/qualification/README.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `packaging/rpm/CRS-PROVISIONING.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `packaging/rpm/README.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `packaging/rpm/SELINUX.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `patch.md` | current/canonical | Rebuilt as the slice-local parent→current consolidation diff; generated manifests/self-reference excluded. |
| `qualification/API2_FINAL_QUALIFICATION_REPORT.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `qualification/API2_QUALIFICATION_STATUS.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `qualification/README.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `qualification/RELEASE_DECISION.md` | historical evidence | Reviewed; dated evidence preserved without rewriting past results. |
| `qualification/corpus/README.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `qualification/hsm/README.md` | current/canonical | Reviewed and synchronized where current source truth changed. |
| `qualification/performance/README.md` | current/canonical | Reviewed and synchronized where current source truth changed. |

| `TLS_SESSION_RESUMPTION_HANDSHAKE_OBSERVABILITY.md` | current/canonical | 2026-09-30 TLS session-resumption and handshake-observability design, configuration and qualification truth. |
| `TLS_SESSION_RESUMPTION_HANDSHAKE_OBSERVABILITY_SOURCE_GATE_RESULT.md` | current/canonical | 2026-09-30 dependency-free source-gate evidence; not Go build/test evidence. |

## Review outcome

- Confirmed current/canonical docs no longer require the removed source layers
  for runtime authority.
- Stale current inventory claims in `MANIFEST.md`, `INSTALL.md`, API-8/current
  roadmap material were corrected.
- Historical references to deleted files or earlier PLANNED states remain only
  where they describe the actual state at that historical checkpoint; the top
  current-baseline sections and this ledger prevent them from being interpreted
  as current truth.
- No API-9 was introduced. Status remains `IMPLEMENTED_TESTING_DEFERRED`.
- Canonical Go 1.25 qualification remains `BLOCKED_ENVIRONMENT / NOT_RUN`.

<!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->

### 2026-10-17 console wording review

- `OPERATOR_GUIDE.md` — daily console operations using product labels; verified against the console controls and save/apply handlers.

### 2026-10-18 console workflow review

Re-reviewed current entries in `AI_HANDOFF.md`, `patch.md`,
`DOCUMENTATION_INDEX.md`, `HANDOVER_STATUS.md`, `HANDOVER_PROMPT.md`,
`NEXT_CHAT_HANDOVER.md`, `README.md`, `INSTALL.md`,
`DEVELOPMENT_ROADMAP.md`, `TESTING.md`, `MANIFEST.md`,
`RELEASE_PROCESS.md` and `OPERATOR_GUIDE.md`. Appended dated records to
`DEVELOPMENT.md` and `TESTING_RESULTS.md`; older results remain historical.
No new Markdown file or package identity is introduced. Latest scope is the
approved UX pass with 19 Node/15 mocked browser/18 Python checks, not live Go/VM
or release qualification. See the newest AI_HANDOFF.md continuation point.

### 2026-09-30 R3 connector additions

- `DASHBOARD_CONNECTOR_R3.md` — added after the 2026-09-28 review; carries the review marker and current R3 connector truth.
- `DASHBOARD_CONNECTOR_R3_SOURCE_GATE_RESULT.md` — added after the 2026-09-28 review; carries the review marker and current R3 connector truth.
- `return/waf-proxy/HANDOFF.md` — added after the 2026-09-28 review; carries the review marker and current R3 connector truth.
- `return/waf-proxy/deployment-inputs.md` — added after the 2026-09-28 review; carries the review marker and current R3 connector truth.
- `return/waf-proxy/deployment.md` — added after the 2026-09-28 review; carries the review marker and current R3 connector truth.
- `return/waf-proxy/mapping.md` — added after the 2026-09-28 review; carries the review marker and current R3 connector truth.
- `return/waf-proxy/open-gaps.md` — added after the 2026-09-28 review; carries the review marker and current R3 connector truth.
- `return/waf-proxy/test-results.md` — added after the 2026-09-28 review; carries the review marker and current R3 connector truth.
## 2026-12-08 — Enterprise roadmap documentation review

- `ENTERPRISE_WAF_ROADMAP.md` — new enterprise planning authority: 14 capability
  tracks plus E00, 37 PLANNED slices, dependencies and acceptance criteria.
- `DOCUMENTATION_INDEX.md`, `DEVELOPMENT_ROADMAP.md`, `AI_HANDOFF.md`,
  `HANDOVER_STATUS.md`, `patch.md` — concise planning/continuation links;
  no source, qualification or release-state promotion.

## 2027-01-01 — Signature Platform integration guide

- `PLATFORM_INTEGRATION.md` — guide for the on-demand `platform-content` command (step 1 of 3).
- `STAGE3_DAY0.md` — operator checklist for day 0 of the blocking trial on one test site (documentation only; not run on a real WAF).

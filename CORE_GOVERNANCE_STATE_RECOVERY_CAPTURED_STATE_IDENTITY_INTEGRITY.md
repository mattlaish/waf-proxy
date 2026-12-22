> **Documentation review 2026-12-22:** historical record. Its status lines (counts, NOT_RUN tests, "B–F NOT_STARTED") are dated and are not current truth. Current status: `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md` and `DOCUMENTATION_INDEX.md`. Known stale points: `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`.

# Convergence A — Captured State Identity Integrity

Exact sole parent: `WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-SOC-Evidence-Only-Backup-Worktree-NO-GO.zip`, SHA-256 `95d3653be4f605fad242779f8c3e45f887f12998e8d2719c40ef50225981ebe9`. Filename identifier only; no R34, new phase, Slice, criterion, gate or waiver.

## Source findings and implementation

Original E07.2 forbids silent schema/state damage; fixed C5 requires captured state compatibility with actual supported loader semantics. `package_api_state.go` already checks twelve typed images, three key files, duplicate JSON object keys, existing graph/pending invariants and cooperative offline pre/post byte observation. Five array-based images lacked checks for collisions when converted into existing maps:

- `sitemap_persist.go:load/fromJSON`: site name and lowercased sibling node name; checks recursively within the existing tree, not across unrelated branches.
- `sequence_api61.go:load`: session key, transition ID, workflow ID, exception ID, control site. `sequence_api62.go:workflowRuntimeFromModel` rebuilds separate entry/terminal operation maps. Existing v1 transition migration rekeys by site/from/to (identical tuple deterministically yields the same effective key); check that tuple for v1 rather than treating the old ID as the effective key. No new migration or rekey of actual data.
- `object_locator_api71.go:load`: locator and override ID, independently scoped.
- `object_relationship_api72.go:load`: relationship ID.
- `bola_detection_api73.go:load`: candidate ID.

`package_api_state.go` adds `validateCapturedMapIdentities` inside the existing strict offline `verifyAPIStateDir(..., false)` after typed decode and before existing retained graph/key and re-observation checks. It refuses duplicate effective keys (including identical duplicate rows) conservatively, even if a runtime TTL/capacity filter might discard one. The existing 32 MiB per-image, 128 MiB aggregate and JSON nesting limits bound input, but memory/CPU at the bounds remain unqualified. This is an admission guard against ambiguous replacement, not an evidence repair, separate diagnostic, new state format, general semantic validator or new restore engine. Existing exact target, maintenance lock, restore HOLD and API-state pre/post re-observation remain unchanged. Live `allowPending=true` path is unchanged deliberately, including original historical loading behavior. Does not add enforcement or expand advisory scope. Does not require references to independently expired observations. Does not prove complete legacy migration; generated workflow reconciliation, full cross-store references, semantic/key lineage and actual version pair support remain OPEN. Operator must independently adjudicate ambiguous captures; never silently choose a row or delete data.

`core_captured_map_identity_test.go`: one method with 19 synthetic fixture cases, using existing directory verifier and separate live compatibility path; covers duplicate keys, nested case-normalized siblings, v1 rekey tuple, independent namespace controls and byte preservation. Fixture checks only the selected invariant, not complete runtime row validity. All NOT_RUN; only gofmt/source and packaging checks. No test, build, runtime or target binary invoked.

## Bounded C1–C5 reconciliation (not exhaustive source review)

- C1: existing issuer local retirement and GraphQL lifecycle retained. `core_identity_issuer_stage.go` explicitly refuses new network trust and referenced issuer runtime edits; real external trust, controlled refresh and local lifecycle connection remain OPEN. No mock external authority or activation.
- C2: existing bounded management catalogue and TLS reviewed rotation retained. No newly demonstrated necessary equivalent-route gap addressed here. Handler-level resource/side-effect completeness remains OPEN; do not equate catalogue with authorization proof.
- C3: SOC linkage and evidence-only capture unchanged. Bounded non-destructive Audit rotation still refuses at capacity, not full retention or historic manual repair. All original residuals (missing evidence, partial and overlapping records, other stores, retention) remain OPEN.
- C4: existing Outbox admission/terminal integration and synchronous History retained. Async History `run` still does not connect individual worker outcomes; required producer coverage, retention and capacity remain OPEN; no new UI/diagnostic or promise of zero loss/receiver ACK. Actual Receiver contract external.
- C5: new concrete offline guard above for five existing captures; existing 12 types/3 keys, target checker, Rule/TLS/Generation, Restore predecessor safeguards, and version-token migration unchanged. Remaining cross-reference/lineage/semantic compatibility and native behavior OPEN. No evidence of a new supported version converter requirement in this bounded inspection.

Owner decisions preserved without reopening: historical SOC Journal compatible, historical Audit unverified; historical Restore exact SOC/Audit predecessor preservation with divergent images refused; bounded Evidence-only Backup approved and not restore admission. All historical evidence gaps, original 37 contracts and remaining obligations, fixed C1–C5 and 87 unwaived gates retained. A PARTIAL / IMPLEMENTED_UNTESTED, C1–C5 OPEN 0/5, 36 PARTIAL/1 PLANNED/0 accepted, B–F NOT_STARTED, E04.2 PLANNED. All release flags false; Production NO-GO. Build, formal tests NOT_RUN; formal review/native qualification DEFERRED. No Git/CI, install, deploy, active service changes or external actions.

<!-- documentation-review: 2026-12-22; classification: historical evidence; current-authority: DOCUMENTATION_INDEX.md -->

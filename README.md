# WAF Enterprise R33 — C1+C2 policy and management integration (2026-12-12 Asia/Taipei)

Exact sole A/F parent `623bb626175d3a6485b47d339bffd44ff578eba57557ea9d04bd81d4eb9aa2ba`; independent E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted. Original 37 Slice contracts, 87 gates, Option A, three Owner decisions, single-actor authority and all A–F obligations retained. IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO; all release flags false. No new phase or R34.

## Original C1 and C2, existing capability and actual delta

The original fixed C1/C2 completion criteria in `handover/WAF-Convergence-A-Enforcement-Lifecycle-Final-Completion-Assessment-Implementation-Completion-Criteria.md` were used, not replaced. No new criterion or operation family was introduced. The current source already implements exact Positive Schema creation/activation, advisory and prior blocking restoration, scoped time-limited field exceptions and disable, GraphQL named-policy creation/edit/retirement and guarded mode transitions, local issuer staging/activation/replacement/retirement/refresh/withdrawal, and reviewed Identity authoring. Existing Review, Prepared/Published, Audit, Recovery and standalone/HA fences are not rewritten. Correct actual integration gaps across these families in one candidate.

| Existing operation family | Source evidence and actual change | Remaining original obligation |
|---|---|---|
| Positive Schema (`core_positive_authoring.go`, `core_positive_lifecycle.go`) | Existing activation now refuses reviving an enabled exception applicable to the target profile or a legacy unversioned exception. Exact existing detail UI is the single field-selection workflow; no new exception kind, wildcard or runtime bypass. Preview rechecks existing role and cancellation. Existing indexed and prior-mode rollback unchanged. | Full promised combination/source closure not established. Existing refusal of direct blocking-to-blocking swaps and promotion with enabled exceptions retained. |
| Identity mode (`core_identity_authoring.go`, `core_enforcement_lifecycle.go`) | Existing explicit DETECT-to-ENFORCE preview now binds observed public cache material (DER digests, identifiers, timing and source digest where available) into both existing opaque review base and input digests. TryLock existing refresh lock while checking/committing; no wait for remote refresh under apply lock. Recheck cache identity and current validity at both existing authorization boundaries. No network fetch, new credential, change to verification engine or trust authority. | External keys/trust, expiry after publication and actual concurrency/latency unqualified. Older outstanding previews must be repeated. |
| Local issuer (`core_identity_issuer_stage.go`, `core_issuer_local_trust.go`) | Recheck exact provisioned snapshot and expiry at both existing publication authorization boundaries for local activation/replacement. Existing cache refresh and withdrawal require exact durable Audit content and actor; preview rechecks role. Metadata publication does not publish cache. | Independently provisioned trust and external revocation remain OPEN; snapshot reads are not atomic with external filesystem mutation. Remote trust target authoring remains fenced as before. |
| GraphQL (`core_graphql_authoring.go`, `core_graphql_maintenance.go`) | Existing reviewed schema replacement must preserve unrelated policies and cannot change fallback identity or mode where unbound sibling policies exist. Affected advisory policies may return to LEARN under existing rules; existing refusal of bound ENFORCE preserved. Preview rechecks role/cancellation; commit response no longer labels policy deletion advisory-only. | No arbitrary shared endpoint co-binding or weakening; full original combination coverage not proven. |
| C2 management authority and operator UI (`static/admin.html`, existing `admin.go`, `policy_review.go`) | Use existing whoami flags plus actual minimum role for current C1 and contract management POSTs, including Admin maintenance versus Operator creation and Reviewer review. Render denied controls as unavailable, preserve original server authority and local compatibility. Existing operation-policy editor uses enabled issuers, retains existing DETECT field values and match semantics; enforced edits still refused. Positive profile, GraphQL and issuer controls reflect existing role; invalidate stale API lists/details after gate/session change. Existing known fenced direct routes remain fenced and controls explicitly unavailable (including API observation ignore/classify, AI schema review, sequence direct operations, Locator override, BOLA policy, direct reload, debug and vector reset). | These refusals are not equivalent replacement paths, and no owner scope waiver is inferred. C2 full finite operation-to-handler proof not established. |
| Node/Pool/Site/Listener/Profile/Rule/TLS (`core_site_lifecycle.go`, `core_site_tls.go`, `core_profile_inventory.go`, `admin_policy_review.go`, existing offline maintenance) | Preserve existing reviewed topology, staged TLS, profile inventory and offline rule/custody paths; no repeated implementation or reopening direct write routes. | Expired-predecessor TLS recovery lacks an approved safe replacement lane; original refusal retained. Broader finite management operations, shared dependencies, all equivalent paths and standalone journey still need source closure/qualification. |

## Limitations / decisions
The existing C1+C2 completion conditions are NOT SOURCE_CLOSED. This integrates eight actual product files, but does not demonstrate complete C1 or C2 operation-family coverage. In particular, no new trust source, expired-predecessor replacement authority, new exception class, direct management route reopening, new delegated permission, or arbitrary multi-policy transition was inferred. The selected fenced controls are not a complete catalogue of all unavailable routes. Existing unbound-sibling GraphQL schema replacement may now refuse where fallback would change. Profile activation with applicable retained enabled exceptions now requires their explicit disable before activation; no blanket change to exception runtime. Cache digest computation and the existing refresh lock may increase management latency or temporarily delay key refresh; in-flight refresh causes refusal, and freshness is not guaranteed after publication. Snapshot checks can fail after reserved Intent; existing cancellation/recovery remains necessary. UI checks are advisory, not proof of atomic authorization or browser isolation. No product tests, syntax tests, CI, compilation, build, deployment, Git merge, actual network operations or E04.2; gofmt formatting and artifact integrity only. No qualification promoted. Original Part02–06 and outer checksums remain missing. Do not use repeated small follow-up deliveries as evidence of convergence. Retain C1/C2 OPEN, C3–C5/E04.1 unchanged.

---

# WAF Enterprise R33 — TLS lifecycle admission integration (2026-12-12 Asia/Taipei)

Exact sole A/F parent `9a45078f14f2fe06d07ed89cd92d2465e558b0b8514aee02471910bd01bf7f76`; independent E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted. Original 37 Slice contracts, 87 gates, Option A, three Owner decisions, single-actor authority and all A–F obligations retained. IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO; all release flags false. No new phase or R34.

## Actual C2 source changes
The original C2 criteria require an accurate supported operation catalogue and standalone reviewed TLS journey, including explicit refusal when an expired predecessor cannot be safely replaced under existing rollback requirements. The exact parent advertises rotation using config flags alone, even if the actual active pinned leaf has expired or cannot be observed. The existing listener boundary checks both on-disk rotation pairs, but skips new pinned site pairs at the proposal/decision boundary; the runtime builder ultimately checks those pairs. Existing proposal preparation can perform local material reads before recording submission, after earlier role checks. Correct these existing paths without changing TLS trust, supported path boundaries, or administrative authority.

- `core_site_tls.go`: observe the actual published exact-host listener certificate, require the same site identity, pinned leaf digest, hostname coverage and current validity. Report runtime-only readiness and expiry, not disk or CA readiness. Reuse the existing managed pair validator for newly introduced pinned sites at the existing listener boundary, as well as both sides of rotation. Distinguish predecessor failure (safe rollback not established) from staged/new-site target failure with fixed messages; existing management/reader separation and rotation predecessor validity retained. No direct replacement of expired predecessor or new certificate provisioning.
- `admin_policy_review.go`: existing policy review GET exposes the bounded readiness projection only through its existing admin-admitted choices, rechecks the original reviewer/admin authority before returning. Existing checked candidate and decision surface fixed TLS refusal messages. Reobserve existing minimum submission role and emergency authority immediately before original submission Audit; no change to role model, local compatibility, proposal format, decision or HA authority.
- `static/admin.html`: existing site rotation controls reflect the runtime observation and display expiry/refusal, explicitly distinguish runtime observation from both managed disk-pair checks. No new route, arbitrary file read, upload, key exposure, or automatic apply.

## Limits and verification deferred
Runtime readiness is a snapshot, not a disk-pair check, chain/trust validation, renewal or independent CA proof. New-site proposal/decision may now refuse earlier if the existing pinned material fails validation; the existing builder still checks it again. Existing ordinary rotation refuses expired/unavailable predecessor; no emergency replacement contract inferred, no waiver of the original owner decision. Runtime observation parses the already-loaded leaf; cost under the existing apply lock and actual certificate/clock compatibility are unverified. Managed files are independently read at each boundary; this is not a cross-file atomic snapshot or proof of rollback success. The added final role observation is not distributed atomic revocation. No tests, CI, compile, build, deployment, Git merge, network requests or E04.2; formatting and artifact integrity only. Native certificate/hostname/expiry, TLS listener, review/rollback, permission, filesystem change, authorization and browser qualification NOT_RUN. C1/C3/C4/C5 and E04.1 unchanged; C2 bounded correction, not full completion. Original Part02–06 and outer checksums remain unavailable. Preserve prior accumulated evidence exactly as a separate volume; no historical test promotion.

---

# WAF Enterprise R33 — Retained inventory restore integration (2026-12-12 Asia/Taipei)

Exact sole A/F parent `090286353141290502b72c6b0d032dfaf17072618358377e4f2be985fe406617`; independent E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted. Original 37 Slice contracts, 87 gates, approved Option A, three Owner decisions, single-actor authority and all A–F obligations retained. IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO; all release flags false. No new phase or R34.

## Actual C5 source changes
Original C5 supported-state matrix lists relationship and BOLA candidate semantic/retention integrity as outstanding. In the exact parent, the two startup loaders silently skip invalid or over-capacity rows and overwrite repeated IDs when accepted. Existing offline identity validation rejects duplicate IDs, but live startup intentionally does not call the full offline captured-map validator. On later autosave this can replace the original persisted inventory with a partial image. This correction is limited to the existing two observation-only inventory restoration paths, not detection, probing, traffic, enforcement, new policies or authorization.

- `object_relationship_api72.go`: retain key handling, version and reader. Reuse existing `uniqueCapturedKeys` against the retained rows; stage the existing map and all accepted restored rows under the existing state mutex. Count per-identity and per-object groups using temporary bounded count maps. Preserve the existing TTL retirement boundary, without inventing timestamps or extending lifetime. Reject invalid live rows, duplicate/colliding identities, or excess total/group capacity before replacing the live map. Publish the staged map only after the full inventory succeeds.
- `bola_detection_api73.go`: same existing load contract and staged publication for advisory candidate rows; retain the original validator, clone, TTL and limits. No change to candidate generation, scoring, or detection-only behavior.

Startup already exits on either loader error; no new startup authority or automatic repair. The two stores remain independently restored; the load-time key initialization in the relationship store is not part of a cross-store atomic transaction. No new snapshot format, schema, external dependencies, recovery engine, Checker or producer. No changes to saved key lineage, snapshot save locks, prior readback, Draft, Retention, HA, or Shutdown integration.

## Limits and verification deferred
Existing invalid/unexpired, zero-expiry, duplicate (including expired duplicate), or over-capacity saved inventories may now fail startup rather than silently drop records. This is a source-only data preservation decision; no repair/migration or retroactive correction. Expired rows with nonzero expiry continue to be retired. The original bounded JSON reader is unchanged; temporary maps add memory and load-time work, not a memory allocation limit. Existing validators do not establish full cross-store semantic correctness, historical identity authenticity or power-loss durability. Existing nonempty map conflicts are rejected, not overwritten; existing startup normally initializes empty maps. No guarantee against hostile external writers, cross-process or cross-store atomicity. Deferred cases: valid restoration, empty/missing snapshot, expired rows, duplicate identity, invalid active row after earlier valid rows, total/per-identity/per-object capacity, pre-existing map conflict, native restart and supported restore. All NOT_RUN. No tests, CI, compile, build, deployment, Git merge, live requests or E04.2; artifact integrity only. Part02–06 and original outer checksums remain unavailable. C1–C4 and E04.1 unchanged; C5 bounded correction, not full completion of all local obligations. Do not represent this as complete remaining implementation or acceptance.

---

# WAF Enterprise R33 — Shutdown persistence outcome integration (2026-12-12 Asia/Taipei)

Exact sole A/F parent `3c9303f0c2b0adff65def5d925c7be8afce32b80fe59746238849bf9b351d869`; independent E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged. Fixed C1–C5, original 37 Slices, 87 Gates, Option A, all A–F obligations and three Owner decisions retained. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted. IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO; release flags false. No new phase or R34.

## Actual source change — C5 final persistence and C4 outcome propagation

Original C4 requires truthful admission outcomes; C5 requires preservation of supported state. Direct inspection of the exact parent shows Site Map autosave discards periodic and final errors, API autosave logs its errors without returning the final outcome, and main waits for worker completion but cannot consume actual final save results. Listener shutdown also discards returned errors. These are lifecycle integration gaps, not new state formats or persistence engines.

- `sitemap_persist.go`: keep the existing periodic and final save paths, log periodic errors and return the actual final save result once through a buffered channel.
- `api_security_persist.go`: preserve attempts for all 11 existing stores, associate failures with their store names and return the actual aggregate final save result; periodic failure remains logged. No change to store serialization, key binding, capture or state formats.
- `listeners.go`: retain the existing listener shutdown sequence and collect actual Shutdown errors instead of discarding them; no new listeners or network behavior.
- `main.go`: consume the actual final save results after the existing wait groups; include existing admin/dashboard/data-plane HTTP shutdown, dashboard final persistence and existing History/Outbox drain outcomes in the tracked shutdown disposition. Finish existing cleanup before returning a nonzero process exit on incomplete tracked shutdown. A confirmed tracked shutdown remains exit zero. Do not equate worker completion, tracked shutdown confirmation or fsync with complete cross-store or power-loss durability. No change to queue producers, retry logic, security policies or maintenance checkers.

## Decisions, limits and verification deferred

Exit status now reflects tracked incomplete shutdown. The inherited service unit has Restart=on-failure; depending on how shutdown is initiated, a nonzero exit may cause a supervisor restart. The unit, restart policy and deployment remain unchanged; no actual service stop or restart was executed. This is a source-only behavior decision and requires native supervision/maintenance acceptance. HTTP timeouts can leave handlers active; no new forced termination, timeout, atomic barrier, or claim all producers have stopped. The existing wait groups remain potentially unbounded on blocked filesystem operations; no new retry/replay, all-store atomic commit, persistent shutdown ledger, or recovery of previously lost records. Periodic failure followed by a successful final snapshot does not prove all historical events survived. The incident close API and other untracked cleanup paths are unchanged. The History/Outbox result is the existing process-local result, not remote acknowledgement. C1/C2/C3/E04.1 unchanged; only bounded C4/C5 integration, not full remaining product implementation. Deferred native cases: normal shutdown, individual/all save errors, periodic error and successful final save, listener timeout, dashboard final save error, existing queue failure, maintenance stop, direct signal under supervisor, and actual recovery. All NOT_RUN. No tests, CI, compile, build, deployment, Git merge, live network requests or E04.2. No product execution or formatting tool. Part02–06 and original outer sums still missing; preserve all available prior evidence.

---

# WAF Enterprise R33 — Observation restore integrity (2026-12-12 Asia/Taipei)

Exact sole A/F parent `15548bad5623a832248a0452c97e9b10f566531f30e97505d05dcc1c6714dc05`; independent E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged. Original fixed C1–C5, 37 Slices, 87 Gates, approved Option A, three Owner decisions, single-actor authority and all A–F obligations retained. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted. IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO; all release flags false. No new phase or R34.

## Actual source change — C5 observation restoration

Original C5 completion criteria and CORE_A_STATE_CUSTODY_MATRIX.md identify API operation semantic identity and locator restoration as open obligations. On exact parent inspection, the ordinary API Operation startup loader in api_security_persist.go populated its live map without the existing offline capturedOperationMethods identity validation or the existing live store capacity check. The loader now checks the entire decoded inventory with that existing validator and checks the resulting union cardinality under the existing state mutex before publishing any row. Valid legacy absent derived ID/fingerprint values are still reconstructed using the existing rules; valid ordinary images are still restored. There is no change to discovery, access, enforcement, storage format, capacity, or the offline checker. Refusing conflicting or over-capacity persisted data is a negative path, not itself new product functionality or a completion claim. No new repair/migration tool.

The Object Locator startup loader in object_locator_api71.go replayed an existing INCLUDE declaration through mergeLocked even when the retained matching locator already represented that declaration. For a valid retained locator with the existing operator source and matching semantic/schema fields, restoration now retains its observation count, timestamps and expiry rather than recording another observation on startup. Existing reconstruction remains for missing/unmatched rows; expiry, capacity, override rules, collection, key binding and enforcement remain unchanged. The stored data format stays unchanged; no new authority or history backfill. This is metadata fidelity for matching restored declarations, not a new discovery feature.

## Limits / deferred verification

Bounded actual restoration changes only. C1/C2/C3/C4/E04.1 unchanged; no claim that all necessary local C5 functions, reference graphs, semantic migration or supported maintenance pairs are complete. Existing expired-row and unmatched-declaration reconstruction may still change observation history; original startup contract may refuse invalid/over-capacity legacy inventory and no new repair facility is included. Existing overwrite semantics for an already present in-memory operation with the same identity are retained; no cross-process or cross-store atomicity. Existing tests unchanged. Deferred checks: valid/legacy operation restore, conflicting ID/fingerprint and duplicate effective identity rejection before publication, capacity and union cardinality, exact retained locator matching after restart including count/time/expiry preservation, unmatched/expired cases, actual native restore. All NOT_RUN. Part02–06 and original outer sums remain unavailable; all available cumulative evidence preserved. No product tests, CI, compile, build, deployment, Git merge, live network requests or E04.2. Formatting and artifact checks only.

---

# WAF Enterprise R33 — Site Map restore fidelity (2026-12-12 Asia/Taipei)

Exact sole A/F parent `c240039df2dd483a8e817fdc73877884303e1cd9aa211fe78a2b404335158322`; independent E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged. Original fixed C1–C5, 37 Slices, 87 Gates, approved Option A, three Owner decisions, single-actor authority and all A–F obligations retained. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted. IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO; all release flags false. No new phase or R34.

## Actual source change — C5 Site Map retained-state semantics

The original C5 supported-state matrix lists sitemap.json discovery state and outstanding semantic references/retention. Direct reading of the exact parent shows `sitemap.go` records exact case-sensitive segments, but `sitemap_persist.go:fromJSON` rebuilt map keys using lower-case display names. A retained mixed-case path could fail to match subsequent observations after restart or after the existing in-memory snapshot restoration. Restore now reconstructs the same exact path key used by the live tree, with no change to discovery, collection or access authority. The old case-folded collision restriction in `package_api_state.go:uniqueCapturedSiteTree` is intentionally preserved for maintenance compatibility with predecessor targets; only its explanatory comment is updated. Distinct case-fold-colliding siblings remain outside the supported captured-state contract. No validation relaxation, migration, new storage or crawler behavior.

Startup `load` previously discarded the already persisted crawl summary, including counts and completed/error status. It now restores the existing summary fields. A saved running observation becomes a non-running interrupted observation with completion unconfirmed; progress and existing timestamps are retained without inventing a completion time or automatically resuming the task. The persisted `last_seen` field is only a legacy clock display. Previously `fromJSON` anchored it to the restart date, which was not evidence of the actual date. The restored clock is kept as process-local display data separately from real new observation time; subsequent real observations replace it. Existing JSON field names, structure and clock format stay unchanged. The existing failed-clear `restoreSnapshot` uses the same exact reconstruction; no change to deletion authority or clear transaction implementation.

## Limits / deferred verification

This is a bounded C5 restoration fidelity correction, not completion of C5 or all local source obligations. Case-folded sibling collision restrictions and older target behavior remain; no repair of snapshots previously collapsed or lost. Legacy clock values do not prove historical date/time zone. No new persistent crawl job, automatic restart/resume, cross-process synchronization, cross-store atomicity, semantic migration or power-loss proof. Existing Site Map clear transaction and discovery capacity behavior unchanged. No other C1/C2/C3/C4/E04.1 product functionality implemented. Deferred checks: exact-case path continuity after restart and failed-clear restoration; completed/error/interrupted summary persistence; legacy clock display and new observations; actual supported-target restore and native qualification. All NOT_RUN. Part02–06 and original outer sums remain unavailable; preserve all available cumulative evidence. No product tests, CI, compile, build, deployment, Git merge, live network requests or E04.2. Formatting and artifact checks only.

---

> Current R33 A/F source authority: `handover/R33_AF_EXACT_DURABLE_RECORD_INTEGRATION.md`. Sole parent 8004332ce8b045bf470279f4f4a225bad70efa0a5d377dae9391cd46c9bfd509. C3/C4/E04.1 exact durable record readback in existing Audit, History, Retention and Review/HA writers. C1–C5 OPEN; E04.1 PARTIAL; 36 PARTIAL / 1 PLANNED / 0 accepted; 87 gates retained; IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO. Prior content below is historical.

---

> Current R33 A/F source authority: `handover/R33_AF_QUEUED_ADMISSION_DRAIN_INTEGRATION.md`. Sole parent 7685851e586e76b81233d731dd6b6d52ded2abd24cf3a257205f9d343123bb65. C4 actual volatile queue admission and drain result integration. C1–C5 OPEN; E04.1 PARTIAL; 36 PARTIAL / 1 PLANNED / 0 accepted; 87 gates retained; IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO. Prior content below is historical.

---

> Current R33 A/F source authority: `handover/R33_AF_EMERGENCY_EVIDENCE_INTEGRATION.md`. Sole parent 110ea0ec969bbc9fab2ba3d5b38aa59cd905b1c7d9e98ad1e76000eafb1582d9. Existing emergency grant and protective session revocation Audit evidence integration. C1–C5 OPEN; E04.1 PARTIAL; 36 PARTIAL / 1 PLANNED / 0 accepted; 87 gates retained; IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO. Prior content below is historical.

---

> Current R33 A/F source authority: `handover/R33_AF_SCOPED_MANAGEMENT_AUTHORITY_INTEGRATION.md`. Sole parent 6c79781eb6b6173df2a0c4e489e5899542ccff77ec62964af54a1df54b8c1dc4. Existing scoped credential reobservation, bounded durable disclosure Audit, existing scoped test intent/outcome and stale WebGUI response invalidation. C1–C5 OPEN, E04.1 PARTIAL; 36 PARTIAL / 1 PLANNED / 0 accepted; 87 gates retained; IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO. Prior content below is historical.

---

> Current R33 A/F source authority: `handover/R33_AF_HA_AUDIT_CUSTODY_INTEGRATION.md`. Exact parent 63b7c7a2f3dd0becb29868a4e598e2efcc1c43e6ea0374dc74bfc7a2934870a5. Original/Rejoin HA Audit evidence binding and existing notification known-cancellation evidence; captured maintenance HA/Audit semantic custody. C1–C5 OPEN, E04.1 PARTIAL; 36 PARTIAL / 1 PLANNED / 0 accepted; 87 gates retained; IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO. Product execution NOT_RUN. Prior content below is historical.

---

> Current R33 A/F source authority: `handover/R33_AF_OBLIGATION_CONVERGENCE.md`. Exact parent 3ab132411f9e238212090a83698de7f30e86507c8f7f4d8b32ef1af86a295304. Reviewed indexed retained blocking-profile restoration from DETECT and existing quarantine management Audit admission/terminal linkage. Whole-contract source reconciliation remains partial; C1–C5 OPEN, E04.1 PARTIAL, 36 PARTIAL / 1 PLANNED / 0 accepted, 87 gates retained, Merge HOLD / Production NO-GO. Product execution NOT_RUN. Prior content below remains historical.

---

> Current R33 A/F source continuation: see `handover/R33_AF_POLICY_HISTORY_HA_REJOIN_CONTINUATION.md`. C1 exact retained same-advisory-mode profile restoration; E04.1 correct historical outcome projection and fresh completed-rejoin readback via existing authority. C1–C5 OPEN; E04.1 PARTIAL; 36 PARTIAL / 1 PLANNED / 0 accepted; 87 gates retained; Merge HOLD / Production NO-GO. Product execution NOT_RUN. Prior content remains historical.

---

> Current R33 A/F source continuation: see `handover/R33_AF_RETENTION_GOVERNANCE_CONTINUATION.md`. C2/C3 actual Retention Governance intent-only predecessor reconciliation; C4 durable independent Audit and normal retention Audit admission/projection; existing custody/maintenance retained. Sole parent 68fc7c46b140fc9898d2d94df01699b9cf73635eda06fb2364b1f0fd5982b48a. C1–C5 OPEN, 36 PARTIAL / 1 PLANNED / 0 accepted, 87 gates retained; Merge HOLD / Production NO-GO; product execution NOT_RUN. Earlier records below remain historical.

---

> Current R33 A/F source continuation: see `handover/R33_AF_DRAFT_TRANSACTION_RECOVERY_CONTINUATION.md`. C3 actual auxiliary draft marker and explicit cross-restart predecessor/target observation with independent durable Audit receipt; C4 recovery admission and retained draft linkage; C5 unresolved marker custody. Sole exact parent 759103ee2c1f7253423a1518ccfb897fa527847de313234044c570672b24c717. C1–C5 OPEN, 36 PARTIAL / 1 PLANNED / 0 accepted, 87 gates retained; Merge HOLD / Production NO-GO; product execution NOT_RUN. Earlier records below remain historical.

---

> Current R33 A/F source continuation: see `handover/R33_AF_DURABLE_ADMISSION_EVIDENCE_INTEGRATION.md`. C4 actual auxiliary draft Audit intent/terminal admission and exact private state readback; C5 captured preservation receipt to Admin Audit linkage in existing maintenance target admission. Exact sole parent d6fb0a5d45b695025995c073f2e1a69cae542f731df0ff8ba4dbec2129854946. C1–C5 OPEN, 36 PARTIAL / 1 PLANNED / 0 accepted, 87 gates retained; Merge HOLD / Production NO-GO. Product execution NOT_RUN. Earlier records below remain historical.

---

> Current R33 A/F source continuation: see `handover/R33_AF_STATE_CUSTODY_CONTINUATION.md`. C5 committed History/Incident target checks and config-only custody; C4 exact committed incident checkpoint observation; C1 reviewed named advisory retirement under unchanged actual enforced catch-all. Sole exact parent 56c4b0e42cf703bc6635dd4f6ae467909618fd98d2e7b4c3ed3e52636168021a. All C1–C5 OPEN, 36 PARTIAL / 1 PLANNED, 0 accepted, 87 gates retained; Merge HOLD / Production NO-GO; product execution NOT_RUN. Earlier records below remain historical.

---

> Current R33 A/F source continuation: see `handover/R33_AF_RECOVERY_OPERATIONS_CONTINUATION.md`. C2/C3 six existing recovery operations now have WebGUI access; E04.1 on-demand local peer journal inventory. Sole exact parent e8ac1906fa6f331645b9c0cc5cbc53b013f3e408b0a3f79295c97ce674b2ba63. No acceptance; C1–C5 OPEN, 36 PARTIAL / 1 PLANNED, 87 gates retained, Merge HOLD / Production NO-GO. All product execution NOT_RUN. Earlier records below retained as historical.

---

# Current R33 A/F source authority — 2026-12-11

Exact parent `be2802884302482a4f7539627329afb6aaea5e5d76abd79a1547286081f71caa`; E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged; see `handover/R33_AF_PRODUCT_SOURCE_CONTINUATION.md`. Actual local issuer replacement, exact advisory GraphQL edit and retained outbox read inventory added. C1–C5 OPEN; 36 PARTIAL / 1 PLANNED / 0 accepted; original 87 gates unchanged; Merge HOLD / Production NO-GO; all release flags false. Source-only, product verification NOT_RUN; no E04.2, R34 or new phase. All previous content below is historical.

---

# Current development authority — R33 Upload Mode Drain

Exact sole parent `WAF-Enterprise-R33-Transaction-Recovery-Worktree-NO-GO.zip` SHA-256 `7d5766f6d57f626c9da2fbe3cf5b277693289d5dc9f2b59d99fa232290b09164`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: reviewed explicit upload OFF/ENFORCE, cross-runtime per-site request hold and bounded drain; new admission opens only after existing durable terminal and exact committed config. Startup OFF held on missing/unresolved journal or noncanonical config. No new route, state format, authority, automatic replay or scanner. All A–F residual obligations retained. One new deferred Go test method and adjusted prior transition assertion NOT_RUN; gofmt only. No compile, formal tests, real crash/ENOSPC, network, deployment or E04.2. See `E11_UPLOAD_REVIEWED_MODE_DRAIN.md`. Prior content below remains historical.

---

# Current development authority — R33 Transaction Recovery

Exact sole parent `WAF-Enterprise-R33-Identity-Issuer-Trust-Management-Worktree-NO-GO.zip` SHA-256 `4f41a82cfaf3ff60f5f6b2e285486c33eba5dab4209e6fc5d1b8cc84ec5e9f11`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: common exact retained recovery proof and receipt reuse for six existing API stores; current-format already-clean retry requires whole-image equality and a prior exact receipt. Marker clearing requires exact readback. No new route, state format, authority, automatic replay or historical repair. All A–F residual obligations retained. One deferred Go test method NOT_RUN; gofmt only. No compile, formal tests, real crash/ENOSPC, network, deployment or E04.2. See `CORE_GOVERNANCE_TRANSACTION_MARKER_RECOVERY.md`. Prior content below remains historical.

---

# Current development authority — R33 Identity Issuer Trust Management

Exact sole parent `WAF-Enterprise-R33-Audit-Retention-Management-Worktree-NO-GO.zip` SHA-256 `e33adfaafd9eb4bcdef8d254b5e3e28134e016c038705d7bfde382140b84cfb4`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: existing disabled issuer staging and unused retirement preserved; opt-in root-provisioned local public JWKS activation, exact reviewed local cache refresh and withdrawal integrated into actual verifier and WebGUI. No new network trust or automatic refresh; legacy remote management refresh remains refused. All A–F residual obligations retained. One deferred Go test method NOT_RUN; gofmt only. No compile, formal tests, browser, actual key provisioning, network, deployment or E04.2. See `CORE_GOVERNANCE_ISSUER_LOCAL_TRUST_MANAGEMENT.md`. Prior content below remains historical.

---

# Current development authority — R33 Audit Retention Management

Exact sole parent `WAF-Enterprise-R33-HA-Reviewed-Rejoin-Worktree-NO-GO.zip` SHA-256 `f321ebf8651b451eca1ddd9f07abe633687fcdeebd2d14cb6855349aa14d6cbd`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: explicit one-time local startup digest-bound v1-to-v2 Audit catalog expansion, 4 to 8 writing slots, original segments retained; existing rotation, reservation, SOC readiness, search, status and bounded evidence-only inventory integrated. No physical deletion, retention visibility change or restore authority. All A–F residual obligations retained. Two deferred Go test methods NOT_RUN; gofmt only. No compile, formal tests, browser, storage operation, backup execution, deployment or E04.2. See `CORE_GOVERNANCE_AUDIT_RETENTION_CAPACITY_EXPANSION.md`. Prior content below remains historical.

---

# Current development authority — R33 HA Reviewed Rejoin

Exact sole parent `WAF-Enterprise-R33-Fleet-Plan-Management-Worktree-NO-GO.zip` SHA-256 `d66bcecb1e856c81108e632a4fb6a28eff9b02c984e6547a14433cb23a923c37`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: bounded operator-mediated shared policy tuning export/import in existing Policy Review with matching site, captured rules and loaded certificate chain; optional separately provisioned external reference digest required by existing new-request admission. No peer write, new controller, fencing proof or runtime state/secret replication. All A–F residual obligations retained. One deferred Go test method NOT_RUN; gofmt and static JS syntax parse only. No compile, formal tests, browser or node operation, deployment or E04.2. See `E_HA_REVIEWED_REJOIN.md`. Prior content below remains historical.

---

# Current development authority — R33 Fleet Plan Management

Exact sole parent `WAF-Enterprise-R33-WebSocket-Session-Management-Worktree-NO-GO.zip` SHA-256 `f548c4bead8855edc1cd5ffe49421420b59ffb496296fa88f036695192dbe870`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: existing local Fleet WebGUI controlled node subset and batch editing; exact source digest revalidation, deterministic selected plan digest, selected observation and existing independently approved Stage/Apply and journal. No new target, credential, policy path or dispatch authority. All A–F residual obligations retained. One deferred Go test method NOT_RUN; gofmt only. No compile, formal tests, template/browser or node operation, deployment or E04.2. See `E_FLEET_PLAN_MANAGEMENT.md`. Prior content below remains historical.

---

# Current development authority — R33 WebSocket session management

Exact sole parent `WAF-Enterprise-R33-Application-Session-Revocation-Worktree-NO-GO.zip` SHA-256 `86e646021bf5b59ffa01a54e306dbc150cafa8c56f0f2e1c706a9368001b6e6d`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: exact single current-runtime established WebSocket termination by named global MFA Admin, existing reserved durable Audit, existing socket stop and first-end reason, Console current inventory and confirmation. Existing reviewed policy withdrawal already drains old runtime; retained unchanged. No bulk action, new auth/session store, auto retry, peer closure, copy join or application logout guarantee. Two deferred Go test methods NOT_RUN; gofmt and static JS syntax check only. No compile, formal tests, live application/browser, deployment or E04.2. All A–F residual obligations retained. See `E_WEBSOCKET_SESSION_MANAGEMENT.md`. Prior content below remains historical.

---

# Current development authority — R33 application session revocation

Exact sole parent `WAF-Enterprise-R33-Upload-Site-Policy-Management-Worktree-NO-GO.zip` SHA-256 `8024bcec62e9632590e4437d2ef10732a8b524feb7cc12325a29f715d841e305`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: optional bounded per-site session revocation digest lists in existing CSRF and Cookie Integrity proof gates; existing normal Policy Review preserves retained pairs and bindings. No new auth/session store, network or management API, automatic cleanup, logout or global replay guarantee. Two deferred test methods NOT_RUN; gofmt only. No compile, formal tests, live application/browser, deployment or E04.2. All A–F residual obligations retained. See `E_APPLICATION_SESSION_REVOCATION.md`. Prior content below remains historical.

---

# Current development authority — R33 upload site policy management

Exact sole parent `WAF-Enterprise-R33-Fleet-WebGUI-Integration-Worktree-NO-GO.zip` SHA-256 `37e8a35fa42f4c31aa4362143a1407ebbb1312bb59d929cd3813602249b24276`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: opt-in per-site activation, immutable runtime limits and quarantine policy, exact existing Admin Policy Review with no new API, WebGUI proposal authoring and separate apply. Existing engine and all shared caps retained. No hot disable, bypass, new scanner or route. Two deferred test methods NOT_RUN; gofmt only. No compile, formal tests, live browser/engine, deployment or E04.2. All A–F residual obligations retained. See `E_UPLOAD_SITE_POLICY_MANAGEMENT.md`. Prior content below remains historical.

---

# Current development authority — R33 Fleet WebGUI integration

Exact sole parent `WAF-Enterprise-R33-Upload-MultiSite-Integration-Worktree-NO-GO.zip` SHA-256 `912c21615bb8b18b48ed24e7b1341fc5f009673f6520a79794bf8edabefe6d60`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: optional non-root Linux loopback waffleet UI; fixed private plan paths, local random login/session and CSRF, exact plan digest manual approval, shared original inventory, separate stage/apply, existing per-node retained journal readback. No new node authority, arbitrary targets, automatic actions, central service or remote package mutation. All original A–F residuals retained, including all prior B multi-site limits. No compile, product tests, browser or network execution or deployment. Two deferred test methods NOT_RUN; gofmt only. See `E_FLEET_WEBGUI_INTEGRATION.md`. Prior content below remains historical.

---

# Current development authority — R33 multi-site upload integration

Exact sole parent `WAF-Enterprise-R33-Convergence-F-High-Availability-Worktree-NO-GO.zip` SHA-256 `6ee87ff2811568f08446099d0a25e540f70e3815ab9ca44e1d584889b03bc903`. Owner authorized direct continuation of original A–F product functionality, no added phase or R34, no tests/deployment/E04.2. A–F remain PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN; E04.2 PLANNED and not activated. All 37 original Slice contracts/statuses/remaining obligations, 87 historical gates and three prior Owner decisions preserved. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false.

Actual source: optional up to eight exact dedicated-site bindings in the existing local ClamAV configuration; distinct per-site gate identity for capture/forward and audit; shared original process-wide slots and quarantine budget, site-aware quarantine metadata and deletion, existing Console. Legacy singleton retained. No new engine, HA/co-binding, policy hot edit or unscanned fallback. All original A–F residuals retained, including other E11 product gaps. No compile, product tests, network/daemon or deployment. Two deferred test methods NOT_RUN; gofmt only. See `B_UPLOAD_MULTISITE_INTEGRATION.md`. Prior content below remains historical.

---

# Current development authority — R33 Convergence F High Availability

Exact sole parent `WAF-Enterprise-R33-Convergence-E-Fleet-Management-Worktree-NO-GO.zip` SHA-256 `682dcdc99f7156d91514d7e8fc45d267169ef427c78c86fa726c703e9f23c0ea`. Owner authorized direct F implementation without formal tests or deployment. A–E remain PARTIAL, fixed C1–C5 OPEN; F now PARTIAL / IMPLEMENTED_UNTESTED, E04.2 PLANNED and not activated. Existing 37 Slice contracts and statuses, all 87 historical gates, all A–E residuals and three prior Owner decisions retained. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34, new stage or test campaign.

Actual source: optional Linux native TLS local external admission gate, committed random runtime generation and captured rule/public certificate fingerprints, exact bounded root-controlled short-lived permit, real data-plane new-request and health admission. Existing startup and review evidence authorities retained, no remote replication or external controller authority opened. Previous generation retires before reviewed dispatch; incomplete review stays held. No secret/session replication, no exclusive ownership claim, no forced in-flight termination. All original HA residuals including actual state sync, external controller, cross-node credentials, RPO/RTO, E04.2 remain OPEN. No compile, build, actual controller or network operation, formal tests or deployment. One deferred Go method NOT_RUN, gofmt only. See `F_HA_EXTERNAL_ADMISSION_INTEGRATION.md`. All historical statements below remain historical.

---

# Current development authority — R33 Convergence E Fleet Management

Exact sole parent `WAF-Enterprise-R33-Convergence-D-WebSocket-Security-Worktree-NO-GO.zip` SHA-256 `27ba56be39c4563cd820878bdbfb1acd6f93e752d2963d99a4e97c732f280f4e`. Owner authorized direct E implementation without formal tests or deployment. A–D remain PARTIAL, fixed C1–C5 OPEN; E now PARTIAL / IMPLEMENTED_UNTESTED, F NOT_STARTED, E04.2 PLANNED. Existing 37 Slice contracts and statuses, all 87 historical gates, all A–D residuals and three prior Owner decisions retained. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34, new stage or test campaign.

Actual source: optional existing waffleet stage command submits explicitly pinned per-node policy projections only through existing node-local review authority. Exact plan approval, per-node TLS pin and independent credentials, batch preflight, durable local intent and exact pending proposal readback; no auto apply, replacement, retry, resume or remote package action. Existing inventory and batch apply unchanged. No new server route or standalone dependency. Independent target digest preparation, actual multi-node integration and remote package maintenance remain OPEN. No compilation, formal tests, Build, actual network requests or deployment. Two deferred test methods NOT_RUN, gofmt only. See `E_FLEET_MANAGEMENT_INTEGRATION.md`. All historical statements below remain historical.

---

> Current checkpoint: Convergence A Journal Retention, sole exact Recovery-Custody parent `ace0e92ca635170545c5631efaf115c3bdf82801bf33b5027f8731b69439a984`. Fixed owner-approved C1–C5 each OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. See `CORE_GOVERNANCE_STATE_RECOVERY_JOURNAL_RETENTION.md` and `CORE_GOVERNANCE_STATE_RECOVERY_JOURNAL_RETENTION_STATUS.json`; original five criteria, all earlier evidence and obligations preserved. B–F NOT_STARTED; E04.2 PLANNED. 36 PARTIAL/1 PLANNED/0 accepted; Production NO-GO; all release flags false. No build/formal tests/review/scan/deployment. Earlier statements below historical.

---

> Current checkpoint: Convergence A Recovery Custody, sole exact Completion-Criteria-Integration parent `ddebc84ea4e74a55dafef0fe49e87f11a92d0a66c72162822b1fae0c0a929d2a`. Fixed owner-approved C1–C5 each OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. See `CORE_GOVERNANCE_STATE_RECOVERY_CUSTODY.md` and `CORE_GOVERNANCE_STATE_RECOVERY_CUSTODY_STATUS.json`; original five criteria, all earlier evidence and obligations preserved. B–F NOT_STARTED; E04.2 PLANNED. 36 PARTIAL/1 PLANNED/0 accepted; Production NO-GO; all release flags false. No build/formal tests/review/scan/deployment. Earlier statements below historical.

---

> Current checkpoint: Convergence A Completion Criteria Integration, sole exact Enforcement-Lifecycle parent `a82dd36d847b0122afe68337def3d654cbf7a3886dee183ac30770157175adba`. Owner explicitly adopted C1–C5; each remains OPEN, A PARTIAL / IMPLEMENTED_UNTESTED. See `CORE_GOVERNANCE_STATE_RECOVERY_COMPLETION.md` and `CORE_GOVERNANCE_STATE_RECOVERY_COMPLETION_STATUS.json`, `CORE_A_SUPPORTED_MANAGEMENT_OPERATIONS.md`, `CORE_A_STATE_CUSTODY_MATRIX.md`. No new formal Slice/substage; all original obligations and historical evidence preserved. B–F NOT_STARTED; E04.2 PLANNED. 36 PARTIAL/1 PLANNED/0 accepted; Production NO-GO; scope_complete=false; full_regression_green=false; release_eligible=false; installation_approved=false. No build/formal tests/review/scan/deployment. Earlier statements below historical.

---

> Current checkpoint: Convergence A Enforcement Lifecycle, exact sole parent `7c6e8e8f3b13c5147be9e59f2e1aebbb65f2eebb53127d0bb9c85fb60f0efa2e`. PARTIAL / IMPLEMENTED_UNTESTED. No new formal Slice/substage. See `CORE_GOVERNANCE_STATE_RECOVERY_ENFORCEMENT_LIFECYCLE.md` and `CORE_GOVERNANCE_STATE_RECOVERY_ENFORCEMENT_LIFECYCLE_STATUS.json`. Isolated reviewed mode transitions for Positive Schema, GraphQL and Identity; existing authority and transaction reused. All original obligations and 87 historical gates retained; 36 PARTIAL / 1 PLANNED / 0 accepted; B–F NOT_STARTED, E04.2 PLANNED. Production NO-GO; scope_complete=false; full_regression_green=false; release_eligible=false; installation_approved=false. No build/formal tests/review/scan/deployment. Earlier statements below are historical.

---

## 2026-12-10 — Current authority: Convergence A policy lifecycle (Implementation First)

Exact sole parent Credential-Policy-Authoring `a2bea211cce93b7006af0242adaa8cd4b8e4780f04ed95abf59b97868989074b`. Same work package A, bounded actual product changes, PARTIAL / IMPLEMENTED_UNTESTED. No new Slice/substage. See `CORE_GOVERNANCE_STATE_RECOVERY_POLICY_LIFECYCLE.md` and `CORE_GOVERNANCE_STATE_RECOVERY_POLICY_LIFECYCLE_STATUS.json`. Positive Schema non-ENFORCE lifecycle, GraphQL/Identity DETECT removal, exact referenced profile strengthening and three-store exact-terminal marker-clear recovery; prior TLS/scoped/rule custody preserved. All original obligations and 87 gates retained. 36 PARTIAL / 1 PLANNED / 0 accepted. B–F NOT_STARTED, E04.2 PLANNED. Production NO-GO; scope_complete=false; full_regression_green=false; release_eligible=false; installation_approved=false. No formal tests/build/review/scan/deployment. Earlier checkpoint statements below are historical.

---

## 2026-12-10 — Current authority: Convergence A (current continuation, NOT COMPLETE)


Sole exact parent TLS-Authoring SHA-256 `a258dca2fa20030d610507a093bfeba57453b7066b2cec64260092180944c7ca`. Same work package A, not a new formal slice or substage. IMPLEMENTED_UNTESTED / PARTIAL. Original 37 contracts, 87 historical gates and every inherited open obligation retained. B–F not started, E04.2 PLANNED. R33 sole numbered ancestor; no R34. Production NO-GO, all release flags false. No installation authority.

## Actual source changes

- Native TLS rotation: on an already pinned generated site, exact complete existing global named MFA Admin single-actor review can replace just one leaf pin. New pair is separately staged by trusted offline administration at fixed managed paths `/etc/waf/tls/<lowercase-leaf-SHA256>.crt` and `/etc/waf/tls/<lowercase-leaf-SHA256>.key`; request supplies only the new pin in `site_inventory.sites`, not an arbitrary path, PEM, key, or CA action. Both existing and new native certificate/key pairs must be readable by existing protected path/file custody checks, match their leaf digest, cover exact site hostnames, and remain currently valid at submission/decision and dispatch. Runtime uses existing exact pinned loader; rollback reuses prior paths and rule pins. No in-place overwrite, deletion, issuance, upload, auto-renewal, chain/pair-byte attestation, revocation check, or guarantee expired-old-pair emergency rotation. TLS material directory and files must be provisioned independently and retained for rollback. Existing config generation is unchanged, but existing site scope binding includes the changed TLS config, requiring grant reapproval. Listener and all other policy/topology fields unchanged. No HA, managed IP, HSM, external frontend or temporary exception lane. No actual certificates, CA or live socket operations performed. Existing guarded captured rule/TLS target checks remain applicable to both fixed paths; old pinned-compatible targets can parse the resulting config; this is not proof their authoring interface supports rotation.
- Protected new-generation authoring: existing `site_inventory` create may additionally include one explicit `sites` projection row with name `__new_site__`, exact template policy and engine mode, and at most 64 distinct literal-path manual `DENY` / `exact` / HTTP 403 page rules. Server binds it to the same minted generation. No inherited delegated grants, exceptions, managed rule versions, API issuer/session credentials, arbitrary page tuning or protection bypass. Existing rule pin and full review authority reused. Broader protected-site contracts and referenced profiles still open.
- GraphQL existing maintenance uses existing schema/policy POST authoring routes with exact preview/confirm (`action=delete` or `action=detect`, `target_id`, exact endpoint operation ID). Named global MFA Admin only; delete unreferenced schema, delete LEARN policy or LEARN→DETECT. Any existing ENFORCE on target policy endpoint prevents policy maintenance; no ENFORCE downgrade, deletion, promotion, or change to existing DETECT policies. Reuses detached validators and existing GraphQL v2 Prepared/Published marker, distinct operation kinds, same Audit and recovery routes. Legacy direct mode/delete routes remain fenced; existing WebUI uses preview and explicit confirm. Current endpoint/site binding required. No new runtime blocking authority or external request.
- Positive Schema actual authoring replaces formerly fenced `POST /api/security/schema/{id}/enforcement` with named global MFA Operator preview/confirm. Exact current human-approved candidate revision under schema read lock; current non-ignored site-bound operation, full governance base digest, normalized requested options and observed content-type keys (when selected) included. Detached candidate uses existing `promote` validator; first deployment only LEARN, further profiles are inactive and existing deployment is byte-equivalent in its typed projection (including ENFORCE); no `activate` parameter, mode/exception/rollback activation, or AI-only approval. Commit timestamps assigned at confirmation; preview is input/base approval, not exact resulting serialized timestamp bytes. Existing WebUI integrated. No raw schema sample disclosure added.
- Identity actual authoring replaces formerly fenced `POST /api/security/identity/policies/{operation_id}` with named global MFA Operator preview/confirm. Exact currently observed non-ignored site-bound operation, existing enabled locally canonical issuer config only. Create or edit DETECT policy through existing normalizer; never change ENFORCE policy, issuer trust, JWKS URL or issuer state. Detached candidate and current store reuse existing verification cache authority; unchanged issuer runtime caches retained by existing rebuild. No issuer provisioning/refresh route enabled, network fetch during authoring, real IdP enrollment, key trust attestation or application authorization. Existing WebUI integrated; normal runtime behavior of preconfigured issuer remains existing behavior (not network qualification).
- Positive Schema and Identity each extend the existing `api-positive-schema.json` / `api-identity.json` snapshot to version 2 (clean v0/v1 read remains, normal clean legacy autosave remains v1 until v2 adoption). Existing strict state compatibility checker validates v2 reference graph and exact typed pending marker; live startup permits valid pending for recovery; offline replacement/restore refuses pending; old target refuses new version. Existing offline clean v1→v2 version-token migration adds both state names, not generic semantic conversion. Existing store locks serialize autosave and authoring. Durable Intent → Prepared full base → live auth recheck → Published full result → Terminal → clear marker; reuses existing atomic snapshot writer, audit event identity and recovery proof helpers. Existing global named MFA Admin recovery at GET/POST `/api/security/schema/enforcement/recovery` and `/api/security/identity/recovery` checks exact disk image, digest and retained audit; cancel prepared, observe published missing terminal, or reconcile exact terminal; no replay or fabricated original success. Pending suppresses violation storage and autosave, existing enforcement on unrelated policies preserved. Affected telemetry may be omitted while pending. Intent-before-prepared, marker-clear sync ambiguity, evidence retention, general cross-store atomicity, all-producer durability and external receipt remain open. Old direct mutation methods additionally refuse pending but their old HTTP routes remain fenced. No new database, workers, queue, remote authority or automatic recovery.
- Existing authorized scoped API operation JSON export adds metadata only: current settled identity mode, positive-schema mode/profile ID and GraphQL policy mode counts for selected exact operation IDs. Reuses current named site MFA grant, current binding, existing site-filtered rows, bounded 512 rows/1 MiB, durable export audit/digest. Pending stores omitted; omission means unknown/unavailable or no corresponding policy, not evidence of no enforcement. No raw issuer config, credential, roles/scopes, schema fields, samples or other sites. This is a product export extension, not a full-proxy test/job or new delegated mutation privilege. TLS rotation invalidates changed site binding as above. Existing orphan evidence lookup now recognizes GraphQL/identity/positive markers and terminal/recovery actions in addition to existing three stores, not a new diagnostic endpoint or proof of nonexecution.

## Remaining product / integration / qualification obligations (not waived)
- Actual local functionality still open: broader TLS provisioning/rotation (including expired predecessor, full chain identity, renewal/HSM/external frontend/managed IP); full protected site application-specific contracts and referenced profile lifecycle; GraphQL existing DETECT/ENFORCE policy management, identity issuer provisioning/rotation and ENFORCE transitions, positive-schema activation/mode/exception/rollback governance. Full scoped proxy/test/job/other necessary export and resource-aware authoring remain open. Existing unsafe direct operations stay fenced.
- Cross-backup loss of local lineage requires independently trusted Generation Authority and actual external custody. External IdP/issuer/JWKS trust and revocation/distributed session authority, external Receiver acknowledgements and contracts, all-producer persistence and all-store recovery are unresolved. No invented IdP, Receiver, external authority, or production SLO. Existing E06.2 standard Syslog only and E06.3 local SOC unchanged. E02.2 application authorization remains DESIGN_ONLY; E08/09/10 remain advisory per original decisions.
- State migration remains bounded known-version conversion; semantic migration of all stores, orphan before prepared snapshot, marker-clear ambiguity, retained audit pinning, scratch recovery and transitive external rule/certificate dependencies/custom workdir remain open. Retain E07.1/E07.2/E07.3 and E00.1/E00.2 prerequisites and evidence. No complete state-loss recovery or rollback-resistant whole-root authority claimed.
- Seven new Go test methods authored NOT_RUN (rotation/scope binding, new restrictive generation, GraphQL maintenance, positive pending, positive inactive profile, identity DETECT-only, scoped export); historical test contracts may require adaptation. No compile/build, formal review, formal tests, scans, Git/CI, network requests, native install, release or deployment. Only Go formatting and packaging integrity checks. Matching standalone installer NOT_BUILT; paired delivery incomplete.
- All formal statuses unchanged: 36 PARTIAL, 1 PLANNED, 0 accepted. A PARTIAL. Do not proceed to B–F/E04.2 or formal qualification without explicit new authorization. Do not repeatedly reimplement existing completed bounded functionality.

See `CORE_GOVERNANCE_STATE_RECOVERY_CREDENTIAL_POLICY_AUTHORING.md`, its STATUS JSON, and the exact copied E05.4 Product Implementation Convergence documents under `handover/`. Prior checkpoint statements below are historical.

---

## 2026-12-10 — Current authority: Convergence A (current continuation, NOT COMPLETE)


Sole parent Lifecycle-Recovery SHA-256 `a05e4d8875a59648fb3dc55b2738b10b1ce62d78704c08acf89e64fc8f64248a`. Same work package A, no new formal slice or substage. IMPLEMENTED_UNTESTED / PARTIAL. B–F not started; E04.2 PLANNED. Production NO-GO. All previous evidence and obligations remain, including the original 87 gates and exact convergence documents. No release or installation authority.

## Actual product changes
- Existing global named MFA Admin single-actor site lifecycle lane now supports a basic native HTTP/TLS generation using an unambiguous existing pool/policy/trust template. For native TLS, no caller-supplied key path or pin: server reads existing bounded regular, single-link files at absolute managed `/etc/waf/` paths (no symlink or group/world-write; key no other permissions) and binds the actual matching key pair leaf SHA-256, exact hostname coverage and current validity. On every runtime build, re-read those managed files and compare actual leaf before serving; offline checker reuses the same captured tree checks and exact target capability receipt. No chain-trust or external TLS endpoint attestation; no HSM/external frontend/managed IP lane, new credential provisioning or existing-site rotation. Legacy unpinned TLS unchanged. TLS private keys remain sensitive protected existing material, not returned in projection. Pinned paths must stay unchanged until another approved credential lifecycle is delivered. Native TLS lifecycle is not a browser or live socket qualification.
- New listener may reuse only an existing concrete non-loopback IPv4 data-plane address and canonical unprivileged port (1024–65535), no wildcard widening/new interface, no HTTP/TLS protocol flip on an existing socket. Existing listener reconciliation/rollback and exact rule pins reused. Live admin and optional dashboard separation checked at submission, decision and before apply if listener set changes. Last site on an individual listener can be retired (never final site overall). Protected exact-host site retirement uses original full base/target review; no wildcard/catch-all on its listener, no active temporary exception, HSM or managed-IP deletion. Retirement preserves historical rows and names, does not transfer application secrets or policies to new generation. Existing in-flight work and graceful listener drain remain; no immediate all-request revocation. Generation non-reuse is forward config authority, not a permanent global registry. Scoped authority still includes the new site name/pin via existing digest.
- Existing GraphQL schema import and policy upsert routes now use named global MFA Operator preview/confirmation with exact governance base (contracts/policies plus current endpoint site binding) and input digest. Existing parser and policy validators run on detached in-memory store. Schema import/update only unreferenced contract; policy authoring only endpoints without any DETECT/ENFORCE policy, avoiding a new LEARN override shadowing existing enforcement. No mode/delete lane, no identity or positive schema authoring, no raw SDL persistence. Retain existing runtime enforcement on unrelated endpoints. Candidate timestamps assigned at commit, no claim preview/commit byte identity. Existing WebUI calls preview then explicit confirm. Global OIDC/MFA and restore guards remain. Scope is live normalized endpoint ID/active site; legacy site identity and historical observations have residual generation limitations.
- GraphQL existing state format v2 adds exact Prepared/Published marker, using original audit log and strict atomic snapshot writer. Governance preview digest excludes changing observation rows; durable full-snapshot digest includes retained observations, contracts, policies, violations and persisted profiles. Per-store lock serializes autosave and reviewed dispatch. Pending snapshot freezes observation updates/pruning/violation storage and autosave; queued observations may drop, violations may be omitted while pending. Existing runtime policies still run; authored changes only LEARN/unreferenced schema. Persisted-profile lookup checks expiry even while frozen. Live v0/v1 load remains; v2 pending adopts exact snapshot rather than discarding rows. Offline API admission refuses pending, older targets reject v2; existing explicit clean v1-to-v2 migration uses same version-token workflow (not arbitrary semantic conversion). Admin recovery uses exact typed disk snapshot, fsync/reobservation and original retained audit scanner: cancel prepared base, match original terminal, or explicitly observe published state with independent recovery audit, no replay or fabricated terminal. No new DB, worker or journal. Intent-before-prepared orphan and after-marker-clear sync ambiguity remain. Evidence may age out; no automatic audit retention pin or cross-store atomicity. Clean autosave now writes v2 and holds lock through disk I/O; latency and existing clean loader's filtering require qualification. GraphQL pending API is `/api/security/graphql/recovery` GET/POST; no new recovery GUI.
- Existing scoped site console gains actual bounded API operation JSON export via GET `/api/scoped/api-operations/export?site=...`, named site MFA Reviewer, current scope recheck under apply lock, restore guard, durable metadata-only audit of digest before output, no service token or other site. Max512 rows/1MiB, exact site name and normalized operation ID, method, normalized path, samples, ignored only. No raw samples/auth observations/headers/credentials/global schema; normalized paths are still sensitive. Overlimit refuses rather than silently truncates. Current site name coverage only, not complete historical generation qualification or snapshot-paginated export. Scoped full proxy/jobs/other exports remain open.
- Existing offline stage-restore CLI now requires services inactive and checks available live managed config lineage against exact verified backup: a known lifecycle-v1 target must preserve every current retirement and account for each current active name as active or explicitly retired, never revive a retired identity. Check again before staging publication, no change to backup or live config. Detached stage still carries existing no-activation HOLD. If no live lineage survives (new host/disaster/full rollback), no independent authority established; no cross-host/global non-revival promise, no manual restore/root defense. No backup activation implemented. Captured TLS pin capability receipt `PACKAGE_RULE_DEPENDENCIES_CORE_A_TLS_V1_VERIFIED_NO_ACTIVATION` required on guarded target for pinned sites, original closed rulebundle and older nonpinned receipts retained; rejects old targets lacking capability. External TLS/rule dependencies, custom working directory, full semantic migration and actual native restore remain open.

## Remaining implementation, integrations and qualification (not waived)
- New TLS credential provisioning/rotation, HSM/external frontend/managed IP, full protected site authoring, external/independent generation custody across loss of local lineage and other manual recovery paths. Protected exact-host retirement does not migrate or purge historical grants/data. Existing legacy identity/host-keyed observations remain residual.
- GraphQL mode/delete and broader existing DETECT/ENFORCE policy changes, Identity/Positive Schema authoring, bound profile changes, scoped full-proxy jobs and other necessary exports. No new enforcement for advisory-only modules. Real external IdP/distributed revocation still requires contracts.
- All-producer durability, external receiver acknowledgement, exactly-once and complete retained evidence custody not established; previous opt-in durable Outbox and Security History ingress unchanged. No new notification protocol or sink. Missing preprepared marker/orphan and other stores, non-atomic cross-store state, full migration and external rule custody remain open. No automatic lossless history or permanent retirement guarantee.
- Five new Go and one Python test methods authored, all NOT_RUN. Historical tests may require updates for intentional new lifecycle/GraphQL API contracts. Only source formatting and artifact packaging checks permitted. No build, formal code review, test execution, scans, Git/CI, network, installation, native qualification or deployment. Source-only; paired Installer/Updater NOT_BUILT. R33 sole numbered ancestor; no R34. Original 36 PARTIAL, 1 PLANNED, 0 accepted; all four release flags false.

See `CORE_GOVERNANCE_STATE_RECOVERY_TLS_AUTHORING.md`, its STATUS JSON, and the exact copied E05.4 Product Implementation Convergence documents under `handover/`. Prior checkpoint statements below are historical.

---

## 2026-12-10 — Current authority: Convergence A (current continuation, NOT COMPLETE)


Sole parent: Integrated SHA-256 `f266b3b32356c43712d0eaccb9c0e19df6be7858e059cdb198bc088e42e73927`. Same work package A, no new formal slice or substage. IMPLEMENTED_UNTESTED / PARTIAL. All formal gates and prior obligations remain. B–F not started; E04.2 remains PLANNED. Production NO-GO.

## Product implementation in this delivery
- Existing single-actor review gains optional `site_inventory`: global named MFA Admin, one isolated basic native HTTP site create/delete on an existing listener, using an existing pool/policy/host-preservation template. Create via `__new_site__` at submission only; server mints a 128-bit random `site-` identity. Exact approved generation is journaled. Retired names are persisted in `site_lifecycle_version:1` / `retired_site_names`, never pruned by this lane. Existing names and prior history retained. No caller-chosen generation, reuse of retired name, deletion of last site on listener, wildcard on affected listener, mixed changes, HA, Vector acceleration, TLS/exception/page/managed-rule/application protection changes. Max128 sites/4096 retirements. Existing rule-pin authority validates and reuses exact unambiguous template snapshot and rollback pins. New identity participates in existing site binding digest and name-keyed historical rows; no migration of grants to new site.
- This is a forward reviewed lifecycle boundary, not a universal immutable generation authority: legacy names, old exact backups, external/manual edits, host-keyed historical records, in-flight requests and cross-host/restart lineage can still require reconciliation. Restoring a pre-retirement backup can revive an old identity/grant; no claim of rollback-proof retirement. Nonbasic site CRUD, new listener/TLS/certificates, protected-site retirement, full identity-generation migration remain open.
- `profile_inventory`: global MFA Admin may add/edit/remove one unbound custom On profile with bounded PL/known relaxation families. Existing built-ins and profiles referenced by page policies cannot be modified/deleted here. Existing application review retained; no complete profile mode lifecycle.
- Existing scoped virtual-patch POST/DELETE now supports exact site-binding and page-policy digests, named scoped MFA Reviewer, literal delegated DENY403 create/remove only, existing durable single-actor review proposal/intent/outcome under apply lock and exact rule pins. No arbitrary override, global snapshot export, HA, restore HOLD or temporary exception. Global uncertain review blocks dispatch; failures after dispatch retain uncertainty. Old request bodies without digests refused. Existing scoped WebUI obtains digest and calls this bounded path. Full scoped jobs, exports, full-proxy execution remain open.
- BOLA Investigation and API Schema Review now write v3 Prepared/Published snapshot markers using canonical predecessor digest and exact durable audit intent. Revalidate live authorization before publication. Existing Recovery APIs allow explicit prepared-base cancellation with exact disk image/base digest, fsync/reobservation, unique retained intent, no conflicting terminal, distinct recovery audit. Published and legacy v2 recovery preserved; v0/v1/v2 reads retained, new writes v3. No replay or fabricated terminal. Missing intent-before-prepared marker and other stores remain unresolved; no cross-store atomicity or automatic reconciliation. Older targets cannot admit v3 through existing exact version checker. Clean supported version migrations extended, pending refused. Older backup restore remains a separate decision.
- Optional `durable_security_history_ingress` (default false, standalone only) in existing Runtime Settings and Config reuses existing security history append/fsync/custody checks directly, no added worker/queue; old projections omit/preserve the field. Existing notification Outbox and asynchronous default unchanged. New process-local sync-commit and post-write uncertainty counts, distinct from known refusal. No lossless all-event/receiver ACK/exactly-once promise, no request fail-closed on storage failure, no hard I/O timeout, existing queued work may complete after mode switch; latency and shutdown contention require qualification.
- Guarded existing offline target rule-dependency admission requires a new exact capability receipt for lifecycle v1 or synchronous history mode, from the captured config and existing closed rulebundle parser. Legacy receipt still accepted for legacy state. Older target cannot silently accept these new semantics through this guarded path. External/custom rule dependencies and complete semantic migration/restore remain open; no independent universal migration engine.

## Outstanding implementation and validation (not waived)
- Nonbasic Site CRUD and generation-bound retirement across backups/old grants/host history, listener and TLS trust lifecycle, profile authoring for existing bound profiles.
- Remaining GraphQL, identity and positive schema authoring within original governance; external IdP and distributed revocation. No new enforcement of advisory-only modules.
- Full scoped proxy/job/other exports; end-to-end durable admission across all producers, external receiver acknowledgement and restart-safe reconciliation; Syslog-only scope unchanged.
- Intent-before-prepared orphan, other stores and all failure windows; no atomic cross-store guarantee.
- Full semantic state migration, external rule dependency custody and native restore/rollback; E00.1/E00.2/E07.3 and historical gaps unchanged.
- Five new Go test methods authored, NOT_RUN. Some existing fixtures adapted for exact-digest requests; historical integration tests may need updates during approved qualification. Only gofmt and artifact integrity verification permitted; no build, tests, formal code review, scans, Git/CI, live network, native installation/deployment. Paired Installer/Updater not built; source-only delivery incomplete as installation pair. R33 sole numbered ancestor. 36 PARTIAL, 1 PLANNED, 0 accepted. All four release flags false.

See `CORE_GOVERNANCE_STATE_RECOVERY_LIFECYCLE.md`, its STATUS JSON, and the exact copied E05.4 Product Implementation Convergence documents under `handover/`. Prior checkpoint statements below are historical.

---

## 2026-12-10 — Current authority: Convergence A (current continuation, NOT COMPLETE)


Date: 2026-12-10. This is a continuation of the same work package A, not a new slice, substage, release or R34. Sole parent: `WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Remaining-Worktree-NO-GO.zip`, SHA-256 `d2a6b37e81230ee868556352dba8d39f70481b7a289f4a04c200558ffb21aa73`. R33 remains the sole numbered ancestor. Source-only, PARTIAL / IMPLEMENTED_UNTESTED; all release flags false, Production NO-GO. B–F NOT_STARTED in this convergence campaign; E04.2 PLANNED. Matching independent installer/updater NOT_BUILT.

## Actual product implementation

- Topology: optional `topology` projection in existing single-actor named Global MFA Admin Policy Review, standalone, exact base/target, no emergency. One isolated resource change per review: add/delete an unused node, edit an unreferenced node host, add/delete unused pools, edit existing pool membership/ports/weights/LB method, rebind existing site to pool with equivalent non-member scheme/TLS/transport/monitor trust settings. Pool creation uses an existing trust template. Maximum 128 nodes, 128 pools, 64 members per pool; no implicit endpoint trust, referenced node identity edits, mixed edits, reorder-only, new TLS material, direct config writes, HA mutation or new listener. Scope digest and existing rule pins remain authoritative. Actual site create/delete and persistent site generation identity remain open; existing sites can be rebound, not newly created. Hostnames/IPv4 only in this lane, inherited limitations retained.
- Contract Match/Compare: existing endpoints now preview and actually persist exact approved derived results, named global MFA Operator, existing Apply lock/restore guard and store lock. Match selects explicit current site, binds scope digest, excludes ignored/cross-site/invalid operation observations, latest contract version, refuses ambiguity as an authoritative match. Compare uses exact two versions of one contract. Preview and confirmation bind base/input/result SHA-256; changed input or results refuse. JSON-only existing import retained. Bounded inputs/outputs, advisory only; no positive schema enforcement, application authorization, automatic cross-store binding writes, or external calls. Existing background locator candidate reads refuse pending/uncertain contract state, but previously derived locator data is not automatically revoked. No claim that historical observations prove current application ownership or site identity generation. WebUI preview/confirmation adapted.
- Contract recovery: v3 typed prepared/published markers for import/match/compare. Durable intent then prepared base snapshot, revalidate actor, publish candidate, durable terminal, clear marker. Known pre-prepare failure attempts separate refusal audit. Existing recovery API exact prepared base digest and `accept_prepared_base:true` allows named Admin to verify on-disk typed prepared state, sync/reobserve, unique retained intent/no conflicting terminal or observation, record separate `prepared_base_canceled` audit, clear marker without replay or original success fabrication. Existing published-state and old v2 pending recovery retained. Intent-before-prepared interruption window, missing evidence and other-store prepublication recovery remain open. Uncertainty and competing recovery evidence fail closed. No general cross-store atomicity or end-to-end audit delivery claim.
- Scoped Coraza test: `POST /api/scoped/rule-test`, live named site-scoped MFA Reviewer, exact binding, existing Apply lock (nonwaiting admission), standalone restore guard. Actual request-phase execution using current runtime frozen rule snapshot and effective page directives, GET/HEAD literal path and configured hostname, synthetic connection addresses, no body or arbitrary headers, no reverse proxy/backend/response phases. Existing native Coraza parsing and closed bundle FS reused; bounded source and rule-ID result, no raw payload persistence, durable intent/result with metadata digest. UI invokes existing scoped route with binding check. Not a full-proxy result, generic job or bypass of data-plane policy; synchronous compilation/execution does not supply hard independent compute timeout. Other scoped jobs/exports remain open.
- Rule dependency custody: new offline exact-target binary flag `-verify-package-rule-dependencies-dir`, inherited captured root directory descriptor, current rulebundle/Coraza closed filesystem capture rooted in captured `/etc/waf`, validates configured rule entries and supported transitive Include/data dependencies; rejects missing/untrusted/out-of-root entries. Reused existing Python guarded source/package/restore target checker and manifest/HOLD flow, exact target pin mandatory; older checker without capability refuses. Existing managed version checker retained. Arbitrary external paths, custom WorkingDirectory and unsupported dynamic dependencies are not admitted; no universal parser/custody guarantee.
- State migration: existing offline exact-image migration path supports clean schema/BOLA v1→v2 and contract v1/v2→v3, in addition to original v0→v1. Strict v3 contract graph validation, legacy reads and existing pending refusal. Exact top-level version token rewrite only; no semantic data synthesis, unresolved markers refused, prior bytes/backup and target preflight required. Full semantic migration and native restore remain open. Older targets cannot silently accept new state formats.

## Remaining obligations (not waived)

Full site inventory create/delete, generation-bound grants/history, listener/TLS/profile authoring; GraphQL/identity/positive schema authoring; genuine scoped full proxy test/job/other exports; external/distributed revocation; all-producer/receiver audit/outbox durability; pre-prepared orphan and other-store crash recovery; complete semantic state migration, external rule dependencies and actual native restore. Inherited outbox volatile default and optional durable ingress remain unchanged, no exactly-once/receiver acknowledgement. Current A cannot be called implementation complete. No work in B–F or E04.2. Original 37 contracts, 87 historical gates, prior decisions, all incomplete obligations and historical evidence gaps preserved. No accepted status promotion: 36 PARTIAL, 1 PLANNED, 0 ACCEPTED.

## Verification boundary

Five new Go test methods authored (topology, prepared image, site-bound matching, scoped Coraza, transitive rule include); all NOT_RUN. Existing test fixture adapted to v3 marker. Go formatting and packaging integrity only. No compile/build, syntax scan, formal code review, tests, network operation, scan, Git/CI, native migration/restore, installation or deployment performed. No runtime or security qualification claim. Existing tests/fixtures may require updates during authorized qualification.

See `CORE_GOVERNANCE_STATE_RECOVERY_INTEGRATED.md`, its STATUS JSON, and the exact copied E05.4 Product Implementation Convergence documents under `handover/`. Prior checkpoint statements below are historical.

---

## 2026-12-10 — Current authority: Convergence A (current continuation, NOT COMPLETE)


2026-12-10 | Implementation First | R33 sole numbered ancestor | **PARTIAL / IMPLEMENTED_UNTESTED / Production NO-GO**

## Authority and scope
Sole exact parent Convergence A Continuation `4ed57a08382f5262265feb10e4aae28c567fea1892bbfa359d1d0ce2c61742ba`. Owner authorized continued A only: remaining legacy Site/Pool/API Contract authoring, scoped RBAC, Audit/Outbox, missing terminal/orphan recovery and State Migration/Rule Custody. No new Slice or formal substage, no B–F or E04.2. Original 37 contracts, 87 gates, all prior historical evidence gaps and M/O/X/Q obligations retained. E05.3 single actor, E02.2 DESIGN_ONLY authorization, advisory E08–10, standard Syslog-only E06.2 scope, local SOC, standalone optional HA/Fleet preserved. No live activation or production approval.

## Actual source changes
- Existing policy projection now carries optional `routing` (ordered complete pool traffic weights/LB methods and site-to-pool names). Omission preserves historical projection semantics. Isolated standalone operation, one resource: change an existing pool's LB method and member weights 1–100 (at most 64 existing members), or rebind one existing site to an existing pool with identical backend member identities/order, scheme, TLS, monitor and transport, differing only name/LB/weights. No new endpoints, node or site inventory, listener/TLS/credential changes, new route, temporary exception or other policy/runtime changes. Named global MFA Admin must submit and single-actor apply; recheck at dispatch. Existing exact base/target/journal, rebuild/rollback rule pins used. Site-scope digest incorporates pool and therefore affected delegated grants require reapproval. No claim of current backend availability or healthy migration. Existing UI JSON review projection is the authoring surface, not a new editor.
- Advisory OpenAPI import reuses existing contract store/parser and existing import route, named global MFA Operator with exact previewed whole-store logical base digest and exact name/application/document digest, under apply lock and store lock. JSON OpenAPI 3.x only in this new authorized lane, 1 MiB document / 2 MiB outer request, bounded JSON depth/arrays, ASCII name/application allow-list; no external refs, no YAML import through this lane. Existing parser output reused in a detached in-memory candidate; duplicate versions, ambiguous identity, >128 contracts / >512 versions / >512 operations per import refused; bounded serialized snapshot with typed round-trip digest check. Preview does not write candidate; confirmation binds exact inputs/base and parser output semantics (commit timestamps assigned at commit, not exact preview byte identity). Durable intent includes result digest; existing `api-contracts.json` advances to v2 with pending marker, durable candidate publication, terminal audit, marker clear. On known prepublication failure do not adopt; on directory-sync/terminal/marker-clear uncertainty fence imports and contract read APIs; autosave cannot overwrite pending marker. Existing GET drift no longer saves bindings/refreshes locator sources or persists. Explicit matching/comparison mutations remain fenced. Existing background locator readers continue existing bindings only; no automatic positive schema, identity or GraphQL changes, no new persistent engine. v0/v1 read; v2 write by autosave/import; offline package checker rejects unresolved v2, startup permits fenced pending for recovery, older binary must not reinterpret v2. Existing API migration tooling not a full semantic migration executor. Console exact preview/confirm flow updated.
- Scoped RBAC: new `POST /api/scoped/pagepolicy/preview`, named site MFA Reviewer, live exact binding and provided binding digest, literal bounded path; projects matching current exact/prefix PagePolicy records in original order using existing sanitized prefix representation. Durable metadata audit before return, no raw path in new audit (digest only). No Coraza transaction, backend request, method/body simulation, effective verdict or job creation. No global credential/service token or cross-site resource access. Existing scoped export and deny authority otherwise unchanged. General scoped tests/jobs/exports remain open.
- Missing terminal recovery for BOLA/sequence and schema existing recovery endpoints plus contract import recovery GET/POST. Ordinary exact terminal route preserved, now refuses conflicting same-intent terminal reference. Explicit `accept_published_state:true` requires exact result digest from pending GET, validated typed on-disk pending image and matching marker/result, file and directory sync + repeat observation under existing store lock; retained audit must contain exactly one matching original intent, no matching/conflicting terminal, at most one unique exact prior recovery observation. Existing retained audit custody scanner, cooperative 2-second deadline and sync of observed segments. Named global MFA Admin records distinct `*.published_state_recovered` observation or reuses exact prior observation, then existing marker-clear authority; never forges original committed row, never replays mutation. This is trusted local observed publication, not proof of original response, original commit time, all effects, or external receipt. If pending image absent, conflicting/missing evidence, I/O failure, marker already cleared after uncertain sync, or session revoked, refuse. `GET /api/security/core-recovery/orphan?intent_id=...` targeted diagnostic: retained local audit reference count and three live pending marker count, not proof that an orphan never committed. No orphan auto-resolution, arbitrary older uncertainty recovery or cross-store atomicity. BOLA/schema normal autosave and unrelated stores remain open.
- Outbox v1/v2/v3 representation unchanged; decode now requires exact envelope fields, duplicate/case-alias/unknown/trailing JSON refusal in addition to checksum. After rename with directory sync failure return distinct commit-uncertain error, fence storage and expose uncertainty rather than report that event definitely dropped. Admission uncertainty count process-local; existing default volatile ingress and optional synchronous mode retained. Existing receipt/transport rules and Syslog scope unchanged. No end-to-end zero-loss/receiver acknowledgement/exactly-once claim. Pre-admission producer loss, external Syslog durability, process crash before reporting uncertainty, capacity and real filesystem recovery remain open. Existing historical outbox images with noncanonical fields may be refused; no repair or format expansion.
- Existing offline maintenance (no new backup engine): verify exact fixed config and direct rule entry bytes against captured manifest under `/etc/waf`, relative path interpreted under supported service working directory `/etc/waf`, reject missing/external/noncanonical/symlinked direct entry. Backup itself remains possible for evidence; guarded source replacement/package compatibility/restore staging refuse unbound direct paths. Nonpackaged restore with managed rule version now requires independently pinned target and existing managed-rule native checker before stage publication. This verifies direct entry custody and reuses managed bundle compatibility, not full transitive legacy Include/data dependency custody or actual live WorkingDirectory override. External rules outside captured tree require approved migration/isolated capture before replacement; no path rewrite/host reads/automatic rule capture. Existing package target and HOLD preserved; native qualification and full semantic migration remain open. Historical source/backup fixtures lacking the direct file may require adaptation; one common offline maintenance fixture was updated to include it.

## Remaining A — not complete
- Actual Site/Node/Pool create/delete and endpoint/listener/TLS/profile inventory authoring and arbitrary topology migrations still fenced. Full contract matching/version comparison writes, GraphQL/identity/positive-schema authoring, scoped live tests/jobs and other exports, external IdP/distributed revocation remain open. Do not waive application ownership or other policy requirements.
- Audit/Outbox all-producer/receiver durability, bounded recovery of prepublication orphan intents, missing/damaged evidence, other Store reconciliation and crash/power-loss semantics remain open. Scoped preview is not a product test runner. Synchronous disk and retained scanner may block management; actual capacity/performance not qualified.
- Full semantic migration, exact native restore/rollback, external/transitive legacy rule dependency custody and complete shared state inventory remain open. Existing tests for older contracts/images may need further updates after authorized regression; no PASS asserted. No matching standalone Installer/Updater built; paired installation delivery incomplete.
- A remains PARTIAL. B–F NOT_STARTED in this convergence campaign; E04.2 PLANNED, no other work authorized. Original statuses 36 PARTIAL / 1 PLANNED / 0 accepted. Original dependencies unwaived. scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false; Production NO-GO.

## Verification boundary
Five new Go test methods plus one Python test method authored, NOT_RUN (routing isolation; contract pending image and offline/live distinction; missing terminal proof/conflict; strict outbox image; scoped preview/orphan authorization; direct rule custody). Existing offline fixture adapted. gofmt on touched/new Go only and packaging integrity verification. No build, formal code review, syntax scan beyond gofmt, product tests, benchmarks, scans, Git/CI, network requests, native operations, installer, release or deployment. No R34, new formal Slice or substage.

See `CORE_GOVERNANCE_STATE_RECOVERY_REMAINING.md`, its STATUS JSON, and the exact copied E05.4 Product Implementation Convergence documents under `handover/`. Prior checkpoint statements below are historical.

---

## 2026-12-10 — Current authority: Convergence A (current continuation, NOT COMPLETE)


2026-12-10 | Implementation First | R33 sole numbered ancestor | **PARTIAL / IMPLEMENTED_UNTESTED / Production NO-GO**

## Authority
Exact sole parent Convergence A SHA-256 `6c54fdb8fc8333324a072f4bbac8f0aa6a6b8c80ab5b65cb8a5484d734d54651`. Owner authorized remaining A implementation only, without formal build/test/review/scan or deployment. Original Product Implementation Convergence roadmap and prior A checkpoint remain historical and byte-identical. No R34, no new formal Slice, no B–F or E04.2. Original 37 contracts, 87 gates and historical gaps remain. Original E05.3 single actor, E02.2 DESIGN_ONLY authorization, advisory E08–10, Syslog-only E06.2, local SOC and optional HA/Fleet boundaries unchanged.

## Actual new source scope
- Legacy runtime settings: optional complete `runtime_settings` projection on existing `POST /api/policy-review` and exact apply. Omission preserves current values and old canonical journal snapshots. Read/idle/backend timeout, passive API discovery and opt-in durable notification ingress only; existing timeout validation, standalone, isolated from all site/policy changes and configured temporary exceptions. Existing rule-byte pins used for rebuild and rollback. No new topology, secret or HA authoring.
- Single-page legacy profile/learning: named global MFA operator POST `/api/policy-review/page-preview` is read-only draft preparation from exact current config, bounded literal prefix path, one profile or up to 64 distinct rule IDs. Existing deny/delegated protection and ambiguous entries refused; learning preserves existing page fields and unions rule IDs, profile replacement is explicit. Console shows exact before/after, checks base again and calls existing single-actor submit/decision. No direct legacy writes, no bulk/auto/LLM, no new policy authority. Profile inventory editing and broader site/config lifecycle remain open.
- API schema advisory review: existing `POST /api/security/schema/{id}/review` is now admitted only for named global MFA Reviewer, standalone/HOLD guard and exact complete candidate revision from GET detail. Only approve mature CANDIDATE/REVIEWED or return REVIEWED to CANDIDATE; no enforcement, GraphQL/positive-schema activation, role expansion, inferred application authorization or AI. Exact version/revision conflict refuses. Console previews exact candidate and requires confirmation. Existing schema store owns state and `saveMu` serializes autosaves with reviewed writes. Other API mutations remain fenced.
- Scoped RBAC: named scoped OIDC MFA Reviewer GET `/api/scoped/pagepolicy/export?site=...` revalidates live session under existing apply lock, exact current binding and durable audit before returning current page policy projection + SHA-256. Service credentials, missing/stale scope, shared config and historical resources are not delegated. No scoped test/job, mutation or generalized export. Existing direct scoped deny remains fenced.
- Optional durable notification ingress: false preserves original bounded nonblocking volatile queue. True (standalone only) synchronously commits the existing outbound projection to the existing Outbox before the admission call returns, or records a drop on known failure; no raw fallback, extra queue or worker. Delivery destination digest deliberately excludes admission timing so existing pending records are not invalidated solely by this switch. Mode is captured per event; previously queued jobs retain old behavior. Existing sender/receipt authority unchanged; no guarantee all emitted events reach admission, no receipt/exactly-once, external Syslog durability unchanged. Synchronous disk and lock latency, capacity, failure/backpressure and request-path effect unqualified; opt-in not enabled in any actual site.
- Restart-persistent uncertainty: existing `api-bola-policy.json` and `api-schema.json` state envelopes advance to version 2. Read v0/v1/v2, write v2. Same snapshot atomically contains the candidate and at most one exact pending marker with actor, intent, prior/evidence/result digests and fixed decision. Durable intent before snapshot; durable terminal audit before marker clearing; unknown result fences writes/autosave and suppresses authoritative closure/review. Schema observation pauses while fenced, with potential lost observations; BOLA pending row retained even after expiry. No cross-store atomic transaction. Missing terminal, crash before marker publication (orphan intent), damaged/ambiguous audit, or incomplete scratch remain unresolved; no replay, automatic repair or invented terminal.
- Explicit reconciliation: existing named global MFA Admin, standalone and restore guards, GET/POST `/api/security/investigation/recovery` and `/api/security/schema/recovery`. GET returns marker identity/result digest only; POST exact intent ID. Reuse existing retained audit custody scanner under lock with 2-second cooperative deadline; require exactly one canonical durable intent and one matching later durable terminal with distinct unique ID and exact actor/detail, plus exact retained row digest. Durable reconciliation audit before clearing marker. Missing/malformed/duplicate/timeout evidence refuses. No external receiver proof, no automatic retries, no recovery of arbitrary unknown preexisting state.
- Existing package/state authority: live startup can load well-formed pending marker into fenced store for explicit reconciliation, while existing offline package/restore checker refuses unresolved markers. Previous target rejects newer envelope/unknown field; exact rollback backup may be needed. Existing package target, source replacement, backup and HOLD authority reused. Bound schema/BOLA reviewed snapshots to 32 MiB matching existing file checker; this is a serialized size bound, not a memory bound. Existing aggregate limits/scratch HOLD apply. No migration executor, new backup engine or native qualification. Prior Rule Lifecycle and Policy Journal checker unchanged except existing rule-pin integration above.

## Remaining A work — not complete
- Full legacy Config/site/pool/listener and profile inventory authoring; additional API operation/contract, positive-schema, identity and GraphQL writes require exact safe integration, not simply allowlisting. No broad policy or RBAC bypass. Scoped tests/jobs and other exports still fenced; external IdP/distributed revocation remains open.
- Complete durable event coverage across producers (including pre-admission, default queue and Syslog), receiver acknowledgement, durable ingress load and backpressure; no lossless claim. Pending-marker recovery only for exact proven terminal; orphan intent, missing terminal, other stores, arbitrary uncertain old snapshots, scratch and broader crash/restart reconciliation remain open. Disk I/O may block management and opt-in notification path; schema review can pause observation and frequently conflict on busy candidates.
- Full supported-state semantic migration and exact restoration of all authorities, external rule custody, rollback compatibility for older targets, native recovery and real filesystem failure qualification. New v2 formats intentionally preclude unsafe downgrade. Normal schema telemetry autosave retains existing non-strict directory-sync behavior; other state stores unchanged. No product activation or execution authorized.
- Original E01.2, E02.1, E02.2, E05.1, E05.2, E05.3, E06.1, E07.2 and all other dependencies and 87 historical gates remain unwaived. All historical evidence gaps retained. A PARTIAL; B–F NOT_STARTED under convergence; E04.2 PLANNED.

## Verification boundary
Six new Go test methods authored (runtime settings isolation, page preview, synchronous admission/reopen, BOLA persisted pending/exact audit, schema exact review/pending, scoped unauthenticated export); prior investigation test callbacks adapted, old direct schema handler test now requires authority. All NOT_RUN. gofmt on changed/new Go files and packaging integrity only. No build, syntax scan beyond formatting, formal review, product tests, benchmark, Git/CI, native, installation, network request or deployment. No standalone matching installer/updater built or qualified: source-only development delivery, paired install delivery incomplete. 36 PARTIAL / 1 PLANNED / 0 accepted; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Production NO-GO.

See `CORE_GOVERNANCE_STATE_RECOVERY_CONTINUATION.md`, its STATUS JSON, and the exact copied E05.4 Product Implementation Convergence documents under `handover/`. Prior checkpoint statements below are historical.

---

## 2026-12-10 — Current authority: Convergence A (bounded implementation, NOT COMPLETE)


2026-12-10 | Implementation First | R33 sole numbered ancestor | **PARTIAL / IMPLEMENTED_UNTESTED / Production NO-GO**

## Current Status / Scope
Exact sole parent E05.4 SHA-256 `bf83154c52e2fd700dbb7fbc3c61c9436a1ebc661b7a8281f46fa479cd01db10`. Owner authorized only Convergence A. No new formal slice; E01.2, E02.2, E05.1, E05.2, E05.3, E06.1, E07.2 remain PARTIAL. All original contracts, historical 87 gates and prior evidence gaps remain open. E04.2 remains PLANNED; B–F not started. Standalone, optional HA, single-actor policy review, Syslog-only E06.2, local SOC E06.3, E02.2 application authorization DESIGN_ONLY and advisory E08–10 are unchanged. Fleet original retained scope unchanged.

## Source implementation delivered
- Policy inventory: one isolated exact clone of an existing policy (new name, bounded addition) or deletion of one unused policy. Existing names and file paths cannot be repointed by this projection. No simultaneous site/tuning/engine changes, arbitrary rule paths, HA mutation or direct config PUT. Existing reviewed candidate, global named MFA single-actor exact version/base/target, durable intent/outcome and validation remain authoritative. Inventory changes use existing loaded-rule pins across rebuild/rollback; not a new Rule Lifecycle engine. Existing review JSON editor used; not full legacy UI restoration.
- Authorization: revalidate live bearer identity, current role and scope after waiting for apply serialization; logout serialized with policy apply; exact expiry boundary. Existing OIDC revoke path rechecks current authorization under the same lock and requires audit success for successful HTTP response; local revocation remains effective if audit fails (503). Existing breakglass authority retained. No retraction of already-dispatched work, external IdP revocation, distributed session revocation or blanket change to every management route.
- Investigation: existing BOLA investigation state uses strict post-rename directory sync for its writes. Distinguish before-rename error (restore old memory) from rename-committed/durability-uncertain (fence further writes; expose OPEN with persistence_uncertain, not authoritative closure). Committed audit event refers to exact intent EventID and result digest. Terminal audit failure also fences. UI suppresses workflow action in uncertain state. Flag is runtime-local, not durable cross-restart reconciliation. No new persistent schema or transaction engine. Other existing atomic writers retain prior semantics.
- Outbox: verify service ownership and committed snapshot, reject duplicate recent IDs and pending/recent overlap, reject reuse of retained terminal ID. Preserve scratch if committed snapshot absent/corrupt; discard uncommitted scratch only after valid committed snapshot and sync directory; process-local diagnostic. Existing bounded nonblocking ingress preserved: `volatile_queue_until_outbox_commit`. Queue contents may be lost on power cut; no claim durable admission, exactly-once receiving, or durable Syslog. No new worker.
- Package / Rule Lifecycle: new read-only exact fixed policy journal image checker through existing target binary/nonroot package checker authority. Private service-owned directory/files, bounded canonical journal checks, required empty existing lock, refuse incomplete intent, unknown entries and incompatible history. No activation, lock creation, mutation or rearm. Quiescent trusted image assumption, not protection against live mutable filesystem. Existing offline package/source replacement and staged restore use exact approved target and backup evidence; alternate journal locations under managed config root refuse; restore overlay HOLD preserved. Direct replacement refuses if policy journal exists. Existing managed API/rule/outbox/SOC checkers and package lifecycle unchanged apart from this integration. No new backup or migration engine.

## Supported state inventory (bounded, not whole-machine compatibility)
| Authority / state | Existing or new handling | Remaining obligation |
|---|---|---|
| Fixed etc/waf/config.json | Existing policy/config authority | Complete legacy config authoring, schema and actual rollback |
| Fixed config.json.policy-review directory | New exact offline target compatibility check | Full journal reconciliation and crash recovery, history retention |
| Existing fixed API security/correlation state set | Existing E07.2 checker reused | Complete state semantic migration and preservation |
| Managed CRS / rule version configuration | Existing rule custody and pins reused | External rule source custody and actual replay/rollback |
| Notification outbox | Existing fixed checker, strengthened snapshot open | Durable ingress, acknowledgement and crash/restart validation |
| Local SOC workflow | Existing fixed checker | Actual restore and qualification |
| Audit / security history / incidents | Existing fixed backup evidence paths | Complete durability, reconciliation, retention and recovery |
| Logs, env, credentials, external stores | No broader semantic compatibility asserted | Independently approved inventory, safe preservation and native recovery |

## Remaining A work (not complete)
1. Integrate necessary legacy config/site/API policy/schema/GraphQL and learning/profile authoring through existing scoped projection and authority; keep unintegrated routes fenced. Scoped export/test/job and resource grants require specific contracts, no blanket RBAC widening.
2. Session lifecycle and external IdP revocation integration; authorization race coverage and pending proposal handling.
3. Durable ingress / external delivery acknowledgement as required by actual supported contracts; storage failure, retention and cross-store crash reconciliation including restart-persistent uncertainty. No claim atomic audit+state commit.
4. Complete supported state inventory and semantic compatibility/migration/backup/restore across existing authorities, including full rule custody and exact native recovery. Unknown state must not be silently adopted.
5. All original dependency, security, qualification, historical evidence gaps and E00.1/E00.2 requirements remain. B–F and E04.2 not authorized. No new formal Slice or R34.

## Verification boundary
Four new Go test methods and two new Python test methods authored, NOT_RUN; existing OIDC expectation and existing component runner adjusted. gofmt only on changed Go source, packaging integrity checks only. No compile/build/formal code review/test/scan/Git/CI/network/native/install/deployment. No release status change: 36 PARTIAL / 1 PLANNED / 0 accepted; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Work Package A is not complete. Formal qualification and native recovery remain deferred.

See `CORE_GOVERNANCE_STATE_RECOVERY_IMPLEMENTATION_FIRST.md`, its STATUS JSON, and the exact copied E05.4 Product Implementation Convergence documents under `handover/`. Prior checkpoint statements below are historical.

---

## 2026-12-10 — Current authority: E05.4 optional Fleet Management (Implementation First)

Exact sole parent E07.3 `3a075a94bb8bbb444284490e4400796aeeaef88ec0107b35b614c77708b76a7e`; R33 sole numbered ancestor, no R34. Owner previously retained original Fleet scope and now explicitly authorized E05.4 source implementation only. Optional Linux `cmd/waffleet` workstation CLI and named global OIDC MFA Reviewer+ read-only `GET /api/fleet/inventory`; no new mutation route, daemon, node agent, Central/Probe or standalone data-plane dependency. Independent HTTPS leaf pins plus CA/name validation, distinct node credentials, exact version/commit/policy/config baselines, per-node already prepared own non-emergency reviewed apply through existing E05.3 authority, 1–4 serial batch size, max 16 selected nodes. Local fsynced intent and outcome, fresh exact target readback, stop on refusal/uncertainty, no retries/resume/automatic rollback or false fleet success. Reported monitor health is not qualified or freshly probed. HA inventory only; remote package mutation not implemented, existing E07.2 local guard unchanged. No central WebUI, automated enrollment/credential provisioning, policy staging/distribution, distributed concurrency or remote package orchestration; qualification and remaining functionality OPEN. Seven authored Go methods NOT_RUN; gofmt and packaging only, no build/formal review/tests/scans/Git/CI/network/install/deployment. E05.4 PARTIAL / IMPLEMENTED_UNTESTED, E05.2/E05.3/E07.2 PARTIAL unwaived. 36 PARTIAL / 1 PLANNED (E04.2) / 0 accepted. Original 37 contracts, 87 inherited gates, all prior obligations and historical gaps retained; exact earlier E05.4 decision remains unchanged as historical evidence. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. E04.2 not started, no other slice authorized. Earlier checkpoint statements below are historical.

See `E05.4_IMPLEMENTATION_FIRST.md`, `E05.4_IMPLEMENTATION_FIRST_STATUS.json`, `cmd/waffleet/plan.UNCONFIGURED.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`.

---

## 2026-12-10 — Current authority: E07.3 maintenance policy and EOL (Implementation First)

Exact sole parent E00.2 `bce945493d45b1b52cbaa37699a7c830a98352729c9c1b0bd1ccb6cc6f18d1c7`; R33 sole numbered ancestor, no R34. Owner authorized E07.3 maintenance policy and EOL assets only. `qualification/e07.3/` contains the maintenance contract, 14 proposed platform/architecture rows (7 inherited clean-host platforms), 9 component candidate rows, unapproved roles/support-window/patch-target/disclosure approval, empty vulnerability case, draft release notes, 9 NOT_RUN patch-to-signed-release/recovery procedure rows and source-bound provenance. Existing E07.1/E07.2 release, supply-chain and package tools and E00.2 methodology reused unchanged; no automated gate, new runtime or approved support promise. E07.1/E07.2 PARTIAL unwaived. E07.3 PARTIAL / POLICY_ASSETS_DELIVERED / NOT_RUN; actual maintainer approval, upstream lifecycle evidence, support/SLA/channel values and real rehearsal remain OPEN. No test, build, scan, Git/CI, signing, publication, native operation or deployment. 35 PARTIAL / 2 PLANNED / 0 accepted. E04.2 and E05.4 remain PLANNED. E05.4 original Fleet Management scope explicitly retained by owner; exact decision in `handover/WAF-E05.4-Fleet-Management-Scope-Decision-2026-12-10.md`, NOT_STARTED, no implementation/architecture authorization. Standalone WAF with optional HA independently operable, no Central/Probe introduced. All 37 original contracts, 87 inherited gates and earlier obligations and historical gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Earlier checkpoint statements below are historical.

See `E07.3_IMPLEMENTATION_FIRST.md`, `E07.3_IMPLEMENTATION_FIRST_STATUS.json`, `qualification/e07.3/README.md`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`.

---

## 2026-12-10 — Current authority: E00.2 qualification methodology (Implementation First)

Exact sole parent E14.3 `da6d90dd96c5d48d42b2ecf5faf77027bd2a1be069e4376abefae9bdf1f95da7`; R33 sole numbered ancestor, no R34. Owner authorized E00.2 method and qualification assets only, reusing existing wafbench, corpus and Performance Target. New `qualification/e00.2/` contains methodology, 31 NOT_RUN scenario/procedure rows mapped to all 37 slices, 17 candidate JSONL samples (7 inherited + 10 synthetic), unapproved labels, empty numerical target and campaign approval templates, NOT_RUN evidence template and pinned prior inventory. Existing benchmark/replay tools, runtime/product code, original corpus, example target and prior evidence unchanged. No approved numbers, execution, test, build, benchmark, CI, Git or deployment. Supplemental approval, p95/full-body latency, peak RSS, accuracy and fault evidence are manual obligations, not a new runtime validation engine. E00.2 PARTIAL (METHOD_ASSETS_DELIVERED / NOT_RUN); E00.1 PARTIAL unwaived. 34 PARTIAL / 3 PLANNED / 0 accepted. E04.2/E05.4/E07.3 remain PLANNED; no other slice started. Original 37 contracts, 87 inherited gates, all earlier obligations and historical gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Prior checkpoint statements below are historical.

See `E00.2_IMPLEMENTATION_FIRST.md`, `E00.2_IMPLEMENTATION_FIRST_STATUS.json`, `qualification/e00.2/README.md`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`.

---

## 2026-12-10 — Current authority: E14.3 WebSocket policy governance

Exact sole parent E14.2 `23531189752d775980daf39755a8ecd49aecb1b307c9e284e4195fe78b8dd697`; R33 sole numbered ancestor. Owner authorized E14.3 Implementation First only. Optional endpoint LEARN/DETECT advisory content mismatch or ENFORCE (omitted mode retains ENFORCE); all protocol, DENY and resource limits hard. Durable admission audit required for all configured WebSocket sites including protocol-only; metadata-only correlated session end attempted. Fixed safe reason, peer close text stripped, old runtime fenced and closed before replacement; shutdown drains registered sessions, reconnect required. HA refused, no raw fallback, no actual site enabled. E14.3 PARTIAL; E14.2/E06.1/E04.1 PARTIAL unwaived. 33 PARTIAL / 4 PLANNED / 0 accepted. Original 37 contracts, 87 inherited gates, all earlier obligations and historical gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Prior checkpoint statements below are historical.

See `E14.3_IMPLEMENTATION_FIRST.md`, `E14.3_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. Six authored methods NOT_RUN; no build/formal tests/review/installation/deployment. No other slice authorized or begun.

---

# waf-proxy

## 2026-12-10 — Current authority: E14.2 WebSocket message inspection

Exact sole parent E14.1 `3f9b1db455d33c300a0441eaf8fad507ce3d7cd709b742e72774f51a75145349`; R33 sole numbered ancestor. Owner authorized E14.2 Implementation First only. Optional exact endpoint/direction TEXT allowlist, BINARY prefix/size, flat scalar JSON contract or DENY before complete message frame emission; per-connection/direction fixed-window size/rate, inherited backpressure/lifetime plus bounded ready buffer. Compression REFUSE, zero decompression budget. Omitted inspection remains E14.1 protocol-only, not payload-inspected. No actual site enabled, no universal attack detection or HTTP Coraza payload equivalence. E14.2 PARTIAL; E14.1/E02.1 PARTIAL unwaived. 32 PARTIAL / 5 PLANNED / 0 accepted. Original 37 contracts, 87 inherited gates, earlier obligations and historical gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Prior checkpoint statements below are historical.

See `E14.2_IMPLEMENTATION_FIRST.md`, `E14.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E14.3 PLANNED untouched; separate authorization required. Six authored test methods NOT_RUN; no build/formal tests/review/installation/deployment.

---


## 2026-12-10 — Current authority: E14.1 WebSocket protocol foundation

Exact sole parent E13.2 `0013e134c04d98d2ad05948b1305142c76e93f07131afe598d38fdf3d656a4d7`; R33 sole numbered ancestor. Owner authorized E14.1 Implementation First only. Opt-in exact direct TLS HTTP/1.1 RFC 6455 handshake; absent config and unsupported Upgrade/CONNECT refused, no raw tunnel; existing WAF then final intent/transport/101 validation, bounded masked client and unmasked server parser, text/binary reassembly and UTF-8/close/control checks. Compression/subprotocol/HTTP2 extended CONNECT/HTTP3/frontend/HA and E11/E12.2/E13.2 ENFORCE co-binding unsupported. Fixed process-wide 8 slots, 64 KiB frame/256 KiB message, 64 fragments/1,024 frames/4 MiB per direction, 60s lifetime. No actual site activated, full-stack qualification, payload policy, graceful close/session audit or full-protection claim. E14.1 PARTIAL; E00.2 PLANNED and E03.2 PARTIAL unwaived. 31 PARTIAL / 6 PLANNED / 0 accepted. Original 37 contracts, 87 inherited gates, prior obligations and historical gaps preserved. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Previous checkpoints are historical, including next-slice/status statements.

See `E14.1_IMPLEMENTATION_FIRST.md`, `E14.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E14.2/E14.3 PLANNED untouched; separate authorization required. Eight authored test methods NOT_RUN; no build/formal tests/review/installation/deployment.

---


## 2026-12-10 — Current authority: E13.2 cooperative application cookie integrity

Exact sole parent E13.1 `4a83ad5dcdbca814c06bb05003d59cf2f5debae2dd11fb5c8cfec4cfc5fcc28b`; R33 sole numbered ancestor. Owner authorized E13.2 Implementation First only; default OFF, reviewed server-issued bootstrap and exact cookie scope, application Ed25519 sidecar (public keys only), no theft/stateless replay claim. Optional bounded standalone ENFORCE, DETECT unchanged; one host-only server session pair, explicit absent-pair bootstrap, dedicated keys, time/expiry/scope/signature validation before shared proxy. No actual signer/activation, rewrite, session authentication, replay prevention, HA or cross-runtime revocation guarantee. E13.2 PARTIAL; E13.1/E04.1 PARTIAL unwaived. 30 PARTIAL / 7 PLANNED / 0 accepted. Original 37 contracts, 87 inherited gates and earlier obligations/historical gaps preserved. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Previous checkpoints are historical, including next-slice/status statements.

See `E13.2_IMPLEMENTATION_FIRST.md`, `E13.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E14.1 PLANNED untouched, separate authorization required. Five authored test methods NOT_RUN; no build/formal tests/review/installation/deployment.

---


## 2026-12-10 — Current authority: E13.1 application cookie contract

Exact sole parent E12.2 `df65c57e526fd4cf9fe1eb96cef64c6f44347338bad25a7d833aa7ffb75826b7`; R33 sole numbered ancestor. Owner authorized E13.1 Implementation First only; default OFF, separate application/Admin cookies, no blanket rewrite, no E13.2 or formal tests/deployment. Optional standalone DETECT, exact per-site cookie scope/ownership/value and attribute/lifetime expectations, bounded request/upstream response metadata observation, existing named MFA read-only diagnostics/Console. No mutation, enforcement, JWT validation, MAC/signature or verified browser scope. E13.1 PARTIAL; E01.1/E12.1 PARTIAL unwaived. 29 PARTIAL / 8 PLANNED / 0 accepted; all 37 original contracts, 87 inherited gates, earlier obligations and historical gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Previous checkpoints are historical, including their next-slice/status statements.

See `E13.1_IMPLEMENTATION_FIRST.md`, `E13.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E13.2 remains PLANNED and requires separate owner authorization. No build, formal tests, review, installation or deployment.

---


## 2026-12-10 — Current authority: E12.2 cooperative CSRF token validation

Exact sole parent E12.1 `4215b205e051ba056662d5451dbf4fb6b0c5a326be59217651487ff1fcd4b4a0`; R33 sole numbered ancestor. Owner authorized E12.2 Implementation First only; default OFF, application-cooperative session/token binding, no blind response rewriting, no E13.1, formal tests or deployment. Bounded opt-in standalone ENFORCE for exact cookie-bound unsafe routes: application-issued Ed25519 proof, header or strict URL-encoded form, runtime epoch, local nonce reservation and final pre-proxy receipt, existing named MFA read-only diagnostics. No WAF session authentication, actual application signer/activation, HA, broad exception or full-protection claim. E12.2 PARTIAL; E12.1/E04.1 PARTIAL unwaived. 28 PARTIAL / 9 PLANNED / 0 accepted. All 37 original contracts, 87 inherited gates, earlier obligations and historical intake gaps preserved. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Earlier checkpoints are historical, including prior next-slice statements.

See `E12.2_IMPLEMENTATION_FIRST.md`, `E12.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E13.1 remains PLANNED and requires separate owner authorization. No build, formal tests, review, installation or deployment.

---

## 2026-12-10 — Current authority: E12.1 application CSRF contract

Exact sole parent E11.3 `647dc3db1e8d77892fbe7b3957e023ed5fcf521410eba6f50bd1efd9d7efe0aa`; R33 sole numbered ancestor. Owner authorized E12.1 Implementation First only; no E12.2, formal tests or deployment. Optional per-site DETECT-only application contract, validated origin/route/session/token metadata, bounded runtime observation and separate named MFA read-only diagnostics/Console IMPLEMENTED_UNTESTED; default OFF, no verified session binding, token validation or enforcement. E12.1 PARTIAL; E01.1/E02.1 PARTIAL unwaived. 27 PARTIAL / 10 PLANNED / 0 accepted. All 37 original contracts, 87 inherited gates, earlier obligations and historical intake gaps preserved. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Previous checkpoints are historical, including their earlier next-slice statements.

See `E12.1_IMPLEMENTATION_FIRST.md`, `E12.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E12.2 remains PLANNED and requires separate owner authorization. No build, formal tests, review, installation or deployment.

---

## 2026-12-10 — Current authority: E11.3 quarantine and failure policy

Exact sole parent E11.2 `853f7d89684d371ff566fa434e24ae9676346352b9418176011e2056bc813f02`; R33 sole numbered ancestor. Owner authorized E11.3 Implementation First only, quarantine default OFF, no E12.1, formal tests or deployment. Bounded immutable compiled one-site BLOCK / explicit availability-only ALLOW_UNSCANNED policy, distinct admission receipt/feedback, metadata audit, volatile infected-entity quarantine/TTL/delete and named global MFA diagnostics IMPLEMENTED_UNTESTED. No concrete engine or shipped activation; both gate and scanner remain nil. E11.3 PARTIAL; E11.2/E11.1/E05.2/E06.1 PARTIAL, E00.2 PLANNED unwaived. 26 PARTIAL / 11 PLANNED / 0 accepted. Original 37 contracts, 87 inherited gates, all earlier obligations and historical intake gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Prior sections and per-slice evidence (including earlier next-slice and E11.3 PLANNED statements) are historical checkpoints, not superseding current authority.

See `E11.3_IMPLEMENTATION_FIRST.md`, `E11.3_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E12.1 remains PLANNED and requires separate owner authorization. No formal tests, build, review, installation or deployment.

---

## 2026-12-10 — Current authority: E11.2 upload scan and forwarding gate

Exact sole parent E11.1 `53c42cc3ba969112fd32f5065efc227449c16542b58e3feee08c204e16a1b3f0`; R33 sole numbered ancestor. Owner authorized E11.2 Implementation First only. Bounded memory spool, strict multipart and ZIP subset, original file/entity digest and single-use pre-proxy receipt IMPLEMENTED_UNTESTED. Explicit compiled site binding only; shipped gate and engine nil, no runtime config or activation, no concrete engine, no E11.3 failure policy/quarantine. E11.2 PARTIAL, E11.1 PARTIAL and E00.2 PLANNED unwaived. 25 PARTIAL / 12 PLANNED / 0 accepted. All original 37 contracts, 87 inherited gates, prior obligations and historical intake gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Earlier checkpoints historical, including historical E11.1 statements that E11.2 had not yet been implemented.

See `E11.2_IMPLEMENTATION_FIRST.md` and `E11.2_IMPLEMENTATION_FIRST_STATUS.json` for current scope, limits, residuals and deferred tests. No automatic next slice. No formal tests, build, review, installation or deployment.

---


## 2026-12-10 — Current authority: E11.1 local scanner adapter

Exact sole parent E08.3 `f99ed0231ab2a9a1f222975f5dac3c20396ee77f678978a5e433e215f56417d2`; R33 sole numbered ancestor. Owner authorized E11.1 implementation only. Bounded engine-neutral local adapter and read-only MFA diagnostics IMPLEMENTED_UNTESTED; no concrete engine selected, registered, installed or invoked; no upload gate or quarantine. E00.2 PLANNED, not waived. E11.1 IMPLEMENTATION_PARTIAL / formal PARTIAL / qualification DEFERRED. Ledger 24 PARTIAL / 13 PLANNED / 0 accepted. All original obligations, 87 inherited gates and historical evidence retained. Production NO-GO, scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Earlier checkpoints historical.

See `E11.1_IMPLEMENTATION_FIRST.md` and `E11.1_IMPLEMENTATION_FIRST_STATUS.json` for exact scope, API, remaining implementation and deferred tests. Preserve historical intake gaps. No automatic next slice.

---


## 2026-12-09 — Current authority: E08.3 bot identity and crawler governance

Exact parent `d46d922f20dd8795ee023c979e69a500194d700d427a77d70b55229dc5c6b003`. See `E08.3_IMPLEMENTATION_FIRST.md` and `E08.3_IMPLEMENTATION_FIRST_STATUS.json`: optional reviewed cooperative Ed25519 TLS-connection-bound machine proof, exact crawler path/expiry/revocation, bounded replay and verification budget, tunable LEARN/DETECT advisory exception, existing risk/challenge/intelligence precedence, named MFA read-only Console. No provider selected, UA trust, authorization or enforcement. Overall PARTIAL, 23 PARTIAL / 14 PLANNED / 0 accepted. E08.2/E09.2/E10.2 dependencies PARTIAL not waived. All historical gaps retained; formal qualification deferred, Production NO-GO. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E10.2 threat intelligence policy

Exact parent `667e212688a264454c0f7c1ca468f57174314a213f6518739612d7afa14f449a`. See `E10.2_IMPLEMENTATION_FIRST.md` and `E10.2_IMPLEMENTATION_FIRST_STATUS.json`: optional per-site DETECT, separate use/license approval, exact E10.1 current snapshot pins, bounded local poll and expiry, direct-peer IP/CIDR/ASN reviewed mapping, per-entry withdrawal, expiring exceptions, offline same-corpus preview and named MFA read-only Console. No ENFORCE, provider contract or real traffic. Overall PARTIAL, 22 PARTIAL / 15 PLANNED / 0 accepted; E10.1/E03.1 PARTIAL unwaived. All historical gaps retained, all qualification deferred, NO-GO. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E10.1 threat feed lifecycle

Exact parent `b76f12d96d4ce6b78f793e863c51bc3e44cee97df79a831b483de3137396d79b`. See `E10.1_IMPLEMENTATION_FIRST.md` and `E10.1_IMPLEMENTATION_FIRST_STATUS.json`: operator-invoked data-only HTTPS/local-import adapter, independently pinned source/license/use/expiry contract and raw payload, typed IP/CIDR/ASN, persistent bounded refresh budget, exact current/previous LKG and reviewed rollback/withdrawal. No supplier chosen, automatic scheduler or live enforcement. Bounded implementation untested; original PARTIAL, 21 PARTIAL / 16 PLANNED / 0 accepted. E07.1 PARTIAL not waived; all historical gaps retained. Formal tests/review/native/deployment deferred, NO-GO. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E08.2 voluntary challenge and backoff

Exact parent `0ae1b9c63ecf0db0419509f62913e51506b5e6eb3e695e3c5f9f783483fc67c1`. See `E08.2_IMPLEMENTATION_FIRST.md` and `E08.2_IMPLEMENTATION_FIRST_STATUS.json`: default-off, exact reviewed LEARN/DETECT site config, voluntary expiring single-use nonce, bounded Retry-After, native HTML form and nonbrowser form/JSON alternative, privacy cleanup and named MFA read-only diagnostics. No changes to ordinary request enforcement or authorization. Bounded implementation untested; original PARTIAL, 20 PARTIAL / 17 PLANNED / 0 accepted. E08.1/E09.1/E09.2 PARTIAL and E00.2 PLANNED not waived. All prior gaps and historical gates retained; formal tests/review/native/deployment deferred, NO-GO. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E09.2 risk investigation

Exact parent `6748e8f071043ec42659b7fc2da5f4053d77b54d0d603a32280928920f85349e`. See `E09.2_IMPLEMENTATION_FIRST.md` and `E09.2_IMPLEMENTATION_FIRST_STATUS.json`: explicit default-off site risk aggregation, bounded 10s bins and login/session/source observations, deterministic review reasons and missing evidence, privacy row deletion, named MFA read and UI, no enforcement. Bounded implementation untested; original PARTIAL, 19 PARTIAL / 18 PLANNED / 0 accepted. E09.1/E08.1 PARTIAL and E00.2 PLANNED not waived. All earlier gaps and historical gates retained; all formal tests/review/native/deployment deferred, NO-GO. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E09.1 signal provenance

Exact parent `e097535b2e9a364ef6e056991041b6fb3151cea86a6ac45170522622d5bc02ef`. See `E09.1_IMPLEMENTATION_FIRST.md` and `E09.1_IMPLEMENTATION_FIRST_STATUS.json`: optional per-site observation, fixed source/trust schema, short-lived direct-TLS host-only HMAC hint, fixed expiry, privacy opt-out/deletion-header, named MFA aggregate read, no enforcement or fingerprinting. Bounded implementation untested; original PARTIAL, 18 PARTIAL / 19 PLANNED / 0 accepted. E00.2 PLANNED not waived. E08.1/E02.2 and all historical gaps retained. All formal tests/review/native/deployment deferred, NO-GO. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E08.1 login observation

Exact parent `e325c6a5eb2fb93fdcebf0e0b6cf817989b1b5d9d5f9da6083b79527feb8c1ab`. See `E08.1_IMPLEMENTATION_FIRST.md` and `E08.1_IMPLEMENTATION_FIRST_STATUS.json`: per-site opt-in HTTPS app-marker login observation, actual proxy integration, purpose-separated ephemeral account/source/session pseudonyms, bounded node-local failure-group visibility, named global MFA review and read. No auth authority or blocking. E08.1 bounded implementation untested, original PARTIAL, 17 PARTIAL / 20 PLANNED / 0 accepted. All formal tests/review/native/deployment deferred, NO-GO. E02.2 and all earlier obligations unchanged. E04.2/E07.3 remain PLANNED. Earlier checkpoints below are historical.

---

## 2026-12-09 — Current authority: E02.2 sequence/BOLA investigation

Exact parent `fe62c3a093f0a78fbfbef39b7ea71f13eec76d5c39d3d1c36fd5b0ae7b9bab8e`. See `E02.2_IMPLEMENTATION_FIRST.md` and `E02.2_IMPLEMENTATION_FIRST_STATUS.json`: retained candidate investigation with exact evidence/review binding, named MFA standalone metadata writes, existing review store and audit; optional application authorization design only, not approved or implemented. E02.2 bounded implementation untested, formal PARTIAL; 16 PARTIAL / 21 PLANNED / 0 accepted. All formal tests/review/native/deployment deferred, NO-GO. Prior E07.2 and all other slice obligations unchanged. Earlier checkpoints below are historical.

---

## 2026-12-09 — Current authority: E07.2 state schema and recovery

Exact parent `71b13bb89aac00a22ce4d27463e1f054904e6aafe7e0093acf86db424843123a`. See `E07.2_IMPLEMENTATION_FIRST.md` and `E07.2_IMPLEMENTATION_FIRST_STATUS.json` for the current source contract: 12 API/sitemap formats, 3 existing keys, fail-closed startup/actual loads, known legacy 0-to-1 single-file migration and explicit exact recovery, config-side restore HOLD, managed source/package compatibility. IMPLEMENTED_UNTESTED within supported scope; original E07.2 PARTIAL, 15 PARTIAL/22 PLANNED/0 accepted, all formal tests and review deferred, Production NO-GO. Previous entries are historical. No automatic activation, full live restore, generic migration or native DB repair. All inherited restrictions retained.


---

## 2026-12-09 — Current authority: E07.2 managed native package lifecycle

Exact sole immediate parent E01.2 CRS Bundle Lifecycle Worktree SHA-256 `3af624720336e8632799e714b5c574bb932c7d2641b9bba1cfd7223e6c810300`; R33 sole numbered ancestor. Owner authorizes the next original slice and explicitly transfers package downgrade governance to E07.2, without waiving E01.2 remaining obligations. E07.2 is an already-PARTIAL M1 slice, dependent on E07.1, and a prerequisite for E04.2/E05.4/E07.3. E07.1 full scope is not accepted. **E07.2 IMPLEMENTATION_PARTIAL / qualification DEFERRED / formal PARTIAL.** Managed fixed-path DEB/RPM replacement and compatibility source are IMPLEMENTED_UNTESTED. Ledger 15 PARTIAL / 22 PLANNED / 0 accepted. Production NO-GO; scope_complete, full_regression_green, release_eligible, installation_approved remain false. No R34, no automatic next slice.

### Actual implementation: existing offline maintenance, no second installer

- `tools/waf_offline_maintenance.py` implements `package-replace`, `package-inspect`, `package-reconcile` in the existing trusted-root, fixed-path, externally fenced offline workflow. New full-image inventory includes `/usr/sbin/waf-doctor` and `/usr/sbin/waf-setup-interfaces`. Existing schema 1 full-image backup, original semantic SOC capture, private 0700 maintenance home, maintenance/state locks, independent pins, service inactive checks, restore/raw/metadata HOLDs and source replacement contracts remain. No package database bypass or online update. A package replacement cannot proceed with a prior package result or incomplete source/package replacement; root independently reviews/archives previous terminal receipts before later operations. Visible WAF UID and named native package process checks supplement, not replace, the external fence. Existing custom paths, HSM, OS/package database, global drop-ins and external state remain out of the fixed backup inventory and require separate review.
- Approval is a root-private 0600 JSON document, schema 1, separately supplied SHA-256. Exact fields: `schema`, `format` (deb/rpm), `operation` (upgrade/rollback), `predecessor_version`, `target_version`, `architecture`, `backup_manifest_sha256`, `package_sha256`, `target_files`, `compatibility_review`. Distinct versions, exact native installed and incoming package identity, and exact eight target hashes required. DEB uses native version direction comparison; RPM normal upgrade does not enable older-package replacement, explicit rollback permits `--oldpackage` with the independently reviewed exact reverse pair (wrapper does not independently prove RPM version ordering). Version string is DEB version or RPM epoch:version-release. Target files: `/usr/bin/{waf-proxy,wafctl,waf-tlsfront}`, `/usr/sbin/{waf-doctor,waf-offline-maintenance,waf-setup-interfaces}`, `/usr/lib/systemd/system/{waf-proxy,waf-tls-frontend}.service` (DEB archive uses lib/systemd/system on supported usr-merged host). Target pin set uses these names without leading slash. This deliberately does not assert E07.1 whole-payload SCA/attestation.
- The independently approved package (max 512 MiB) is copied to a fresh private stage. Existing native payload readers are used; DEB tar is read without filesystem extraction, RPM cpio selected members are streamed to private files, not archive path extraction. Payload archive capped at 512 MiB, selected members 128 MiB each, separate control archive bounded. Require incoming pre-replacement guard marker, exact eight member hashes, primary ELF compatibility and nonroot target checker. Marker presence is not proof of script behavior; exact package and scriptlets must be independently reviewed/trusted. A free-space preflight is not a reservation. Private staging/receipts/logs retained on interruption; no automatic cleanup or native replay.
- Go shipping CLI gains `-package-lifecycle-capability` and `-verify-package-outbox <read-only-file>`. These use exact standalone sentinel outputs, refuse mixed/empty flags and do not start a service. Target runs as nonroot waf through inherited read-only executable descriptor; candidate is pinned and identity rechecked. Reuse existing managed CRS current/previous compilation checker and SOC journal checker. New outbox checker decodes the exact committed private `state.json` (schemas 1/2/3), refuses unknown schemas, malformed or missing state, wrong owner/mode, and any pending `state.tmp` or unexpected files in fixed spool inventory. No state initialization, migration, reset, replay or deletion. Capability check also required when managed rule/SOC/outbox fields are absent; old targets without the managed capability refuse. Target compatibility is selected semantic coverage, not full API state/schema migration or compiler attestation. Target executable is independently approved before invocation; nonroot is not a complete hostile-code sandbox.
- New DEB preinst and RPM pre enforce the existing offline checks plus a root-private transaction nonce bound to the format and held maintenance lock for any stateful install/replacement. New DEB installed prerm also refuses unapproved upgrades, including an incoming older DEB while that prerm is intact. Fresh clean install remains the existing path, with no automatic service start. New verifiers require guard marker. Root trusted boundary; no host-global RPM/DNF hook, and old RPM scriptlets cannot be retroactively controlled. A direct old package manager, older source helper, manual root replacement, alternate service units or removed guard remain bypasses outside this supported path. No claim of universal downgrade protection.
- After exact backup/live/config/package/target rechecks, `package-replace` writes a private synced `package-replacement-incomplete.json` with exact approval, backup and stage plus nonce before invoking only local `dpkg --force-confold --install` or `rpm -U` (explicit rollback allows `--oldpackage`). No auto dependency install/download, force/skip-script mode, config overwrite or start/restart/enable. Native logs retained privately and completed native exit record synced. 600-second manager timeout; timeout cannot prove descendant quiescence. Package manager errors, interruption, state mismatch, conflicts or unknown outcomes retain the HOLD. Managed unit `raw-activation-check` now denies incomplete package and source replacement; other maintenance mutations blocked during package HOLD. No automatic replay, package DB surgery or live restoration.
- Postconditions require native installed target identity, all eight target bytes/root ownership/modes, fixed config/keys/rules/state/log/drop-in paths and recorded file bytes/mtime/mode/owner/xattrs unchanged, ignoring only directory mtime. Retained package backup and state rechecked; same target compatibility checks repeated. `.dpkg-dist`/`.rpmnew`, metadata drift, partial package database or changed state are HOLD, not accepted success. No automatic deletion/overwrite of conflict artifacts. Terminal result is synced before intent removal; if both remain after interruption, explicit independent manual review is required. `package-inspect` reports whether exact predecessor or target predicates hold, without modification. `package-reconcile` requires matching original independently pinned approval, retained exact package, backup pin, explicit observed side and review reference; rechecks all applicable predicates and writes terminal observation, never retries native operation. If neither exact side matches, native/manual repair remains an operator task on a fenced host; no claim that arbitrary interrupted package DB can be automatically repaired. Reconciliation is not release acceptance or activation authority.
- Packaged full-image `stage-restore` additionally requires independent full manifest and compatible target executable pins; applies the same target check on the copied image, including SOC if present, before existing restore overlay. No live restore or automatic activation. Existing source full-image/SOC semantics retained. `update.go` serializes existing optional standalone direct install/rollback against `applyMu` and refuses if active managed rule versions exist; `rule_version.go` refuses new governed rule transitions with standalone direct-update mode active. Signed staging/catalog remain, other standalone state compatibility is not universally fenced. No RBAC/HA policy weakening.

### Operator interface (source contract only; NOT_RUN)

Use only an independently reviewed current maintenance helper, verified package artifact and fresh complete full-image backup on a drained, externally fenced host, after future qualification and explicit authorization. Do not execute these commands now. All approval/hash values must be supplied independently; no generated approval or trust root. Archive completed receipts/stage privately after review, never remove an incomplete HOLD just to force progress.

```text
waf-offline-maintenance package-replace BACKUP APPROVAL_JSON PACKAGE --approval-sha256 APPROVED_PIN --ack OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED
waf-offline-maintenance package-inspect BACKUP APPROVAL_JSON --approval-sha256 APPROVED_PIN --ack OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED
waf-offline-maintenance package-reconcile BACKUP APPROVAL_JSON --approval-sha256 APPROVED_PIN --observed target|predecessor --review-reference APPROVED_REVIEW --ack OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED
waf-offline-maintenance stage-restore BACKUP NEW_STAGE --manifest-sha256 APPROVED_MANIFEST --package-target REVIEWED_TARGET --package-target-sha256 APPROVED_BINARY_PIN
```

### Deferred and genuine remaining scope

Three new deferred Python test methods authored for live handoff denial, fixed state projection, and incomplete activation HOLD. Existing positive offline scriptlet fixture now uses a root-owned locked handoff; clean/unsafe/running-state tests retained. No tests invoked. The legacy native direct-replacement qualification runner explicitly blocks execution for guarded packages rather than bypassing admission; a guarded actual native lifecycle campaign (including postinst failure and rollback/restore) remains to be implemented/executed at unified qualification. No syntax/build/product test, formal Code Review, Native Qualification, environment probe, Git, CI, real package manager invocation, backup/restore, target checker execution, install/upgrade/rollback, deployment, service activation or deletion this turn; Go formatting and archive integrity only. Actual dpkg/RPM scriptlet environment, descriptor execution, config-conflict behavior, usr-merge/SELinux, exact target build, native manager recovery and service/backend qualification are unverified.

Original E07.2 state/schema migration, interrupted arbitrary native package DB recovery, live restore, all state semantic compatibility, universal direct old-RPM/root downgrade enforcement, platform/native/whole-artifact supply-chain coverage and native service/traffic matrix remain OPEN. This is a genuine bounded implementation with residual product and qualification gaps; not a source-scope completion or waiver. Original E01.2 unsupported dependencies, client-path health/custody, vector persistence and other residuals retained in exact prior status JSON. Transfer of supported package lifecycle handling to E07.2 does not assert universal downgrade closure. No new numbered release. Continue necessary original product implementation only on owner direction; no repeated environment probes or premature deployment.

Current authority: `E07.2_IMPLEMENTATION_FIRST.md`, `E07.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. All earlier checkpoints are historical.

---


## 2026-12-09 — Current authority: E01.2 native CRS bundle lifecycle

Sole immediate parent Rule Lifecycle Worktree SHA-256 `262d38488dc74660aa1813b1e67b3a45b40f08dcfa70ca85f951bb59f88c2b6e`; R33 sole numbered ancestor. E01.2 ordinary CRS source implementation expanded from a self-contained subset to native Include and file-backed dependency capture, effective request/response replay, governed one-site batches, precise prior snapshot rollback, backend health gating and managed source target compatibility. **IMPLEMENTED_UNTESTED within the supported CRS bundle contract; original E01.2 remains IMPLEMENTATION_PARTIAL where unsupported dependency/rollback/health coverage is retained. Qualification DEFERRED, formal PARTIAL.** E01.1/E07.1 remain formally unaccepted. Formal ledger 15 PARTIAL / 22 PLANNED / 0 accepted. Production NO-GO; all release flags false. No new R34 or next slice automatically.

### Native rule dependency custody
- New `internal/rulebundle` uses Coraza v3.8.1 `WithRootFS` with a confined capture filesystem and then a frozen in-memory filesystem. Ordinary absolute Include, relative files resolved by the native parser, fixed-directory filename globs, conventional `.conf`/`.conf.example`, `.data`, `.txt` dependencies (including pmFromFile/ipMatchFromFile and aliases through native parser) are captured as exact bytes with logical entry path and recorded sorted glob inventory. No custom SecLang engine, no OS fallback in the frozen filesystem. The source capture uses `os.OpenRoot`, refuses symlink components and nonregular/oversized files, rejects unsafe/unknown config directives and nonstandard external operations, and requires native compilation and complete dependency use. Root is the directory of the logical entry; CLI maps staged tree to same logical path. Capture is not a cryptographic trust root or a guarantee against coherent privileged changes. Native parser and operator APIs were checked against upstream v3.8.1 source; actual local compilation and compatibility are NOT_RUN. Standard project coraza.conf uses /etc/waf/crs/crs-setup.conf and /etc/waf/crs/rules/*.conf, now representable. Custom roots outside entry parent, unsupported directives/operators, repeated includes, recursive directory globs, missing/empty globs, plugin-specific IO, large files and nonstandard layouts are refused, not silently accepted. An uncapturable legacy site retains existing legacy behavior but cannot participate in a governed rule batch.
- Canonical `waf-crs-bundle-v1` encoded JSON includes exact file bytes and glob match order; existing `ruleSnapshot.Text` and SHA-256 bind the whole encoded bundle. Same optional site version/current/previous schema and review journal remain. Ordered stable non-rule directives and logical entry must match across versions. No general rule sandbox, arbitrary outside-host data acquisition, or privileged immutable storage proof. Max 1024 files/256 globs, 5 MiB raw / 8 MiB encoded bundle, 2 MiB report, 32 MiB aggregate version state, 40 MiB named operator submission, 80 MiB proposal record/512 MiB retained history. Higher authenticated review memory/storage use is a deliberate bounded tradeoff for normal CRS; capacity/performance and old regression are deferred. Prior small format remains supported.
- Runtime captures eligible legacy policy once per path per build, uses exact frozen bundle for Coraza, and expands the same captured Include order for existing VectorScan classification, including full bundle digest in generation context. Positive learning reset and existing same-group persisted FAILSAFE logic retained; no cross-generation persistence proof or full accelerated equivalence claimed. All-site identity pins preserved on rule batches, uncaptured/drifted sites refuse. Existing one-site OIDC MFA review, fixed policy inventory, no HA/temporary exceptions, durable intent/terminal outcome, exact previous rollback with fresh approval remain. No unreviewed activation, no automatic next site or rollback of earlier batches.

### Effective replay and operator workflow
- Existing `wafqualify capture-rules --source-dir <isolated tree> --logical-entry /etc/waf/coraza.conf --output <new bundle> --isolated-trusted-inputs` saves an independently reviewable candidate, prints SHA, not approved. Console exports exact active snapshot and generated effective site directives. Existing `wafqualify compare` accepts two independently pinned bundle files plus `--policy-directives` and `--policy-directives-sha256`, same independently pinned JSONL corpus, output and isolated acknowledgement. V2 report binds exact policy directives; request/response samples (response status, headers, body) are evaluated with actual configured engine/page-policy mode, audit off, Coraza direct transaction API and no VectorScan skips. Explicit response required per v2 sample; request interruptions stop that sample; inaccessible or partially written nonempty bodies refused. Report contains indices, rule IDs, interruptions/phase, not raw corpus payload. V1 request-only comparison retained for old small format and not accepted as bundle update evidence. CLI results are not authenticated execution attestation, full client-path replay, expected accuracy labels, or auto-approved evidence. Host may be supplied; synthetic connection remains, no actual backend response capture. Existing UI prepares review only. No replay or tests executed in this turn.

### Batch health and downgrade
- Actual configured monitor probes before Apply and after durable config commit, target and all already-managed site pools, at least one member successful per pool, no arbitrary new URL, same backend TLS, no proxy or redirect follow, total 12s/32 attempts and <=3s per attempt. TCP is connectivity only, HTTP(S) follows existing monitor status contract; no monitor/unhealthy/timeout refuses. Health failure leaves existing unresolved durable intent, explicit safe audit reason, no auto-next batch or uncertain replay. Post-commit failure does not auto-revert already-published rule bytes; requires existing reconciliation before a new authorized rollback. Backend health is not through-WAF user traffic/false-positive proof. On observed health, an additional durable audit event precedes terminal outcome.
- Existing offline source upgrade/rollback helper verifies fixed exact backup config and target binary independent SHA, runs `-verify-rule-version-config` via inherited read-only file descriptor under nonroot waf identity, requiring exact compatibility receipt and target identity recheck before five-file replacement. The checker validates stored current/previous snapshots and compiles both with effective policy, audit off; no activation or state mutation. Unsupported target refuses. Ordinary package downgrade/old installers/manual binary replacement/custom config paths not universally fenced; managed source route is implemented, E07.2 package/host policy remains open, never downgrade a managed site through bypass paths. No real target executed this turn.

### Deferred qualification and remaining boundaries
- Four new test methods authored NOT_RUN: TestE012NativeCRSDependencyCapture, TestE012EffectiveReplayContract, TestE012FreshBatchHealth, TestE012BundledResponseReplay. No build, product test, Code Review, Native Qualification, environment probing, Git, deployment, actual capture/replay/health probing, config mutation, rule activation or rollback. Go formatting and artifact integrity only. Remaining actual boundaries: unsupported/custom dependency formats and root layouts; universal package/manual downgrade fence; real client-path post-batch health and privileged/concurrent custody, vector persistence race and full multi-site capacity. Do not claim complete arbitrary CRS or original all-scope acceptance. Do not repeat simplified-rule iterations; qualification deferred and next original product implementation requires owner direction.

Current authority: `E01.2_IMPLEMENTATION_FIRST.md`, `E01.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`.

---


## 2026-12-09 — Current authority: E01.2 bounded governed rule-version lifecycle

Sole immediate parent Rule Replay Worktree SHA-256 `3c454484a6a8a06367ec57acec935ba608da322d697ee50936d82e235fecd025`; R33 sole numbered ancestor. Owner authorizes E01.2 remaining implementation only. **E01.2 IMPLEMENTATION_PARTIAL / qualification DEFERRED / formal PARTIAL.** Bounded standalone, self-contained rule version lifecycle is implemented in source and NOT_RUN; the ordinary full CRS Include/data-file closure and downgrade/health/corpus gaps are genuine unresolved scope, not qualification passes. E01.1/E07.1 formal dependencies remain unaccepted. Formal ledger 15 PARTIAL / 22 PLANNED / 0 accepted. Production NO-GO, scope_complete/full_regression_green/release_eligible/installation_approved false. No next slice or R34 automatically.

- `rule_version.go` adds an optional site-local `rule_version` in existing Config and policy projection. Current/previous exact text and SHA-256, effective policy context digest, exact offline compare report and independently supplied report SHA, and update/rollback action are bound into existing base/target and immutable proposal snapshots. Limits: 128 KiB per rule text and report; 1024 explicit rules per snapshot; 512 KiB aggregate serialized managed version state. Self-contained restricted ASCII single-line SecLang, explicit positive unique IDs, phase and action, small operator/variable/action allowlist; no Include, external operators, continuations, backslash/macros, arbitrary control actions. Non-rule directives must remain identical between versions. No general CRS flattening, external-file snapshot support or sandbox claim. Ordinary unsupported legacy files stay on existing path. Eligible legacy rule text is captured at runtime construction and compiled from those same bytes, not subsequently inferred from disk. Rule snapshots and evidence are not secrets storage; generic config GET omits new raw version field, existing named global review exposes snapshots.
- Both submission and decision validate the transition and exact current runtime snapshot and context. Only one site per proposal, no other configuration changes, no configured temporary exceptions, no HA. Review remains existing named global OIDC MFA operator/reviewer policy, 15-minute authority, existing journal/intent/outcome/audit and single-actor apply or optional independent approval. Existing policy paths/inventory fixed. UI helper in existing Policy Review prepares candidate or exact previous version locally, not dispatch; operator supplies independently reviewed candidate and report pins. Report schema, detail ordering, matched-ID differences and summary counts are checked; the report is operator-supplied evidence, not independently authenticated execution or production accuracy proof. No automatic next batch, no old proposal replay. On update current is new bytes, previous is exact loaded baseline; rollback requires a fresh proposal swapping exact current/previous with matching prior report and unchanged policy context. Old snapshots stay in existing bounded append-only history, not an unlimited separate version store. Changes to policy context can make rollback ineligible until separately governed; no silent reversion of unrelated policy.
- The transaction rebuilds all sites, so it refuses a rule batch if any site lacks a supported known snapshot, or any legacy file differs from its actually loaded snapshot. The existing apply and pre-rename failure rollback paths receive expected rule bytes for every site, and recheck them during construction; managed snapshot is fed directly to Coraza and VectorScan parsing from the same in-memory bytes. Existing generation learning reset and same-group FAILSAFE preservation retained. Runtime publication/persistence remains existing transaction with durable intent and terminal outcome; apply failure/uncertain audit leaves later reviews blocked by existing journal. Earlier successful batches are not automatically reverted. No automated application-health threshold or rollback of a failed/uncertain commit; inspect/reconcile through existing authority. Ordinary restart of unversioned legacy files remains prior behavior. Scope is standalone all-eligible sites and same supported rule subset, NOT general CRS rollout. Older binaries ignore the optional new field, so downgrade after managed activation must be prohibited operationally; independent enforced upgrade/downgrade admission and full backup/restore qualification remain open. No privileged immutable custody or cross-generation persistence proof. No live rule changes or actual deployment.
- Two deferred test methods authored (`TestE012VersionSnapshotAndEvidence`, `TestE012OneSiteVersionAndExactRollback`); NOT_RUN. Go formatting only, no product build/test, Code Review, Native Qualification, environment probe, Git, CI, installation, deployment, actual rule activation/rollback or deletion. Historical evidence and original 37 contracts preserved. Continue genuine E01.2 full effective rules/dependency custody and compatibility/health boundaries before claiming original scope complete, or obtain explicit owner scope decision; do not add unrelated platform.

Current authority: `E01.2_IMPLEMENTATION_FIRST.md`, `E01.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Previous checkpoints retained verbatim except current ledger/status synchronization.

---


## 2026-12-09 — Current authority: E01.2 offline rule replay and learning isolation

Exact sole immediate parent E07.1 Review Closure Worktree SHA-256 `0cf8a683d6f33ecb4af8ae565b1e9582aa630c0de75c00ab26680b6dac27fc7c`. R33 sole numbered ancestor; no R34. Owner authorized the next necessary product function based on the original roadmap. E01.2 is selected because E01.1 already has field-policy source and E07.1 bounded release tooling is implemented; neither dependency is formally accepted, and E07.1 outstanding unsupported coverage remains open. E00.2 remains PLANNED (qualification method/corpus work deferred). **E01.2 IMPLEMENTATION_PARTIAL / qualification DEFERRED / formal PARTIAL**. Formal ledger 15 PARTIAL / 22 PLANNED / 0 accepted. Production NO-GO; all release flags false. No change to E06.2/E06.3/E07.1 implementation records, the 87 inherited gates, or any other slice acceptance row.

- Existing `cmd/wafqualify` gains `compare`, an explicitly offline request-phase preview. Three independent SHA-256 pins are required for exact baseline/candidate flattened SecLang and shared JSONL corpus bytes. Bounded regular inputs (64 MiB each rule file; 16 MiB corpus; 2000 samples; 1 MiB body each), duplicate sample names and ambiguous headers refused. Both engines use the same fixed request inputs and deterministic header order; Coraza in simulated On mode with audit engine Off; record observed request-header/body interruption and matched rule IDs, and per-sample added/removed IDs. No upstream request or live WAF configuration mutation; no raw sample body/header/URI/name in report. A body not accessible or partial write without interruption refuses comparison. Per transaction 4096 distinct rule IDs, aggregate 500000, serialized report max 32 MiB. New private output published via synced temp file and no-clobber hard link in same directory. Report result `COMPARED_NOT_APPROVED`; not PASS, policy approval, activation authority, or production accuracy evidence. Request phase only; no response corpus, per-field site-policy compilation, timing/accuracy threshold or native qualification yet. Sample order number maps to private corpus. Rules must be independently reviewed flattened trusted snapshots in an isolated environment without live mounts/credentials; direct Include/IncludeOptional refused, not a full SecLang sandbox or proof of all external operator data-file dependencies. Rule directives may have other effects; use an isolated least-privileged execution context with external resource/time limits. No automatic flattening or import.
- Production runtime now calls `BuildSiteForRuntime` using expanded parsed statements and generated policy/page directives for fingerprint context. Conservatively start positive learning anew on **every** runtime rebuild/restart because full external data-file semantics are not independently attested. A stored FAILSAFE with the same group key and available scanner remains FAILSAFE; old positive counters/accelerated state are not restored. Standalone existing qualification `BuildSite` path unchanged in intent; old fingerprints are not promoted into the live runtime. This can reduce acceleration availability after ordinary reloads; persistent state remains historical, full external semantic identity and cross-generation state-write race proof are still open. Temporary exception branch now compiles without VectorScan control directives and uses no learning observer plan; normal requests retain their wrapper. Existing ingress/egress header sanitization and policy review/HA restrictions preserved. No new enforcement policy or reduction of Coraza checks authorized.
- Actual staged immutable ruleset storage, policy-review binding to complete rule bytes, governed per-site batch activation, health/failure stop and exact previous active rule rollback are **NOT_IMPLEMENTED**. Existing policy review fixes rule paths; do not bypass it or reinterpret replay as approval. Complete effective site/response replay, file-backed operators and full include closure, E00.2 accuracy corpus, native VectorScan/Coraza and all formal checks remain open. No source update/install/runtime activation performed.
- Three deferred Go test methods authored (two replay, one generation/failsafe); NOT_RUN. Go formatting only. No build, product test, formal Code Review, environment blocker probe, Native Qualification, Git, installation, deployment, live rule update, restore or deletion. No new numbered release.

Current authority: `E01.2_IMPLEMENTATION_FIRST.md`, `E01.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Previous sections are historical, not superseding this checkpoint. Continue E01.2 actual staging/activation/rollback implementation within existing authority boundary; do not advance another slice automatically.

---


## 2026-12-09 — Current authority: E07.1 bounded release review implementation closure

Exact sole parent Artifact & Native Evidence Worktree SHA-256 `226abcdb8cef9bb6c864b93cd6040557d8153ebd08f685a2860343c08cb3eb3b`; R33 sole numbered ancestor. Owner requested remaining necessary original E07.1 implementation without a separate supply-chain platform. **Bounded release evidence tooling: IMPLEMENTATION_COMPLETE_UNTESTED. E07.1 full original acceptance remains PARTIAL / qualification DEFERRED; unsupported artifact/security coverage remains explicitly open, not waived.** Stop repetitive tooling-only iterations; no next slice automatically. Formal ledger remains 14 PARTIAL / 23 PLANNED / 0 accepted. E00.1 dependency not accepted or waived; all release flags false and Production NO-GO.

- `tools/release_admission.py` now requires a structured `RISK_REVIEW.json`, exact per-scan-variant and OSV-ID dispositions for every non-symbol finding, linked to source, artifact, CI run and scan JSON digests. Each requires a nonblank rationale, approval reference and finite validity not exceeding policy evidence age. Repeated OSV IDs in portable and tagged native scans are reviewed separately; review must cover all traces for each ID. Missing, extra, duplicate, unresolved, expired, or mismatched dispositions refuse. Symbol findings and missing/failed/stale scans remain non-waivable. Even a zero-finding report needs the explicit matching empty reviewed inventory. No invented approvals and no independent proof of reachability.
- Actual previous and current CRS file trees are hashed and compared. Per tree max 10,000 regular files and 512 MiB; symlinks/special files refused. Added/removed/modified counts and canonical content delta digest are matched to `CRS_REVIEW.json`, including exact source/artifact/CI identity, independently selected previous tree pin, current CRS identity, scan/review times, scanner version, nonempty `crs-scan.log` digest, zero exit and explicit reviewer disposition. Both trees and review files are rechecked after collection. An unchanged tree can have zero delta, but still requires actual review and scan evidence. No automatic fetch, execution, update or rule correctness claim. Arbitrary external scanner report contents are human-reviewed assertions, not automatically authenticated or interpreted; no initial-baseline bypass.
- Existing prepare/verify now use review packet schema 3, require `--previous-crs` and `--review-evidence-dir` in both modes. Verify recomputes identity and uses existing independently pinned organization trust policy and minisign. Schema 1/2 packets remain historical and are not accepted as current evidence. Trust policy schema 1 unchanged; no keys, policy, review approvals, scanner reports or signatures manufactured. Success still `EVIDENCE_SIGNATURE_VERIFIED_NOT_RELEASE_APPROVAL`.
- Existing canonical source, Source ZIP verifier, SPDX/CycloneDX, binary provenance, static Go/ELF inspection, tagged scan and prior safety controls retained. Scope is existing flat source archive and primary Linux waf-proxy portable/native binaries. Existing E07.2 package verification remains separate, not superseded by this packet. Companion binary, complete DEB/RPM payload, HSM/dlopen/static C, full host/native/CRS coverage and authenticated independent CI/compiler attestation are outstanding; they cannot be represented as passing or silently reclassified as completed. Current independently approved trust pin, risk dispositions, actual scan evidence, full same-version CI and organization key governance are externally supplied qualification prerequisites. No additional infrastructure, installer enforcement, policy head service or GitHub administration assumed. Original acceptance obligations retained.
- Two additional deferred unit methods authored, NOT_RUN. No product syntax/build/tests, scanner, actual verifier execution, Code Review, native environment probe, CI, signature, Git, installation/deployment/activation/deletion. File integrity only.

Current authority: `E07.1_IMPLEMENTATION_FIRST.md`, `E07.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. All prior checkpoints below are historical.

---

## 2026-12-09 — Historical checkpoint: E07.1 artifact and native dependency evidence continuation

Sole immediate parent E07.1 Supply Chain Worktree SHA-256 `51be605216ea0323ab253c9f354f28284a7e47e4c675a0b12cdad5c8b87d15de`. R33 sole numbered ancestor. Owner authorized only remaining E07.1 implementation; no new numbered version. **E07.1 IMPLEMENTATION_PARTIAL / qualification DEFERRED / formal PARTIAL.** Artifact/source and native evidence contracts implemented in source, NOT_RUN. Formal ledger 14 PARTIAL / 23 PLANNED / 0 accepted; all release flags false, Production NO-GO. Original 37 scope/dependency/acceptance contracts and 36 other ledger rows retained; E06.2/E06.3 status JSON and 87 inherited gates unchanged. E00.1 dependency not waived.

- Source archive: review packet schema 2 requires exact builder inventory (non-generated source plus five release evidence files and release manifest), bounded unique safe regular entries, exact embedded/external evidence bytes, then invokes the existing trusted local `verify-release-artifact.sh` with the supplied stable source tree. Existing verifier checks extracted source byte/mode parity, manifest completeness, release metadata, script syntax and SBOM/module consistency. No archived script is executed. Artifact and external evidence digests rechecked after collection; trusted verifier SHA bound in packet. This is for the project's generated flat release ZIP, not an editable handover ZIP. Source archive has no binary/native scan claim.
- Binary: existing `build.sh` records canonical source manifest before tidy/build gates and after compilation, UTC build interval, existing variant/toolchain/commit and three binary hashes; source change refuses provenance publication. Admission checks exact primary `waf-proxy` hash/size, build identity, current source, CI commit and freshness, both SBOM root hashes and Go dependency inventory. Trusted local `go version -m` reads binary metadata (not execution); enforce Go 1.26.9, main package, CGO/tag variant, Linux, declared module/version subset and Coraza presence. Path-independent build-info digest in packet. Does not prove compiler honesty or reproducible source-to-binary compilation; actual runner/build attestation and full binary/package qualification remain pending. Companion binaries not verified by this packet.
- Native: existing `release-security-scan.sh --variant native-vectorscan` emits separately source-bound CGO=1/vectorscan-tagged govulncheck JSON, same run identity; portable scan remains mandatory, missing/failed/stale or reported symbol findings refuse. Native library evidence additionally requires independently collected raw native scanner report, package/version/hash/disposition for each supplied ELF dependency including interpreter, exact artifact and source and same CI identity. Static readelf DT_NEEDED/PT_INTERP discovery walks bounded transitive supplied closure, rejects missing/extra/changed library bytes and requires libhs for native VectorScan. Max 128 components and 512 MiB aggregate; no candidate execution or ldd. Portable Linux binary must have no observed ELF dynamic dependencies, not a native SCA PASS. Native evidence inventory is supplemental to existing Go-only SBOMs, not a fabricated complete SBOM.
- Native report semantics are external scanner/reviewer assertions, not universal machine interpretation of arbitrary scanner output; the raw report and normalized per-component record are bound to the signed review packet. A reviewer must examine scanner identity, coverage, findings, package provenance, effective loader resolution and risk dispositions. No inference of runtime dlopen, static linked C libraries, host packages or actual deployment; HSM/PKCS#11 variants, DEB/RPM whole payload and companion binaries remain outside the existing three-variant admission contract. Full native/CRS SCA and CI provenance/attestation remain open. Actual organization policy, signer/key rotation/revocation operations and independently current pin not supplied; no automatic approval, anti-rollback trust head or installer enforcement. Existing single actor authorization unchanged. No GitHub branch protection changes.
- Three additional deferred unit methods authored; NOT_RUN. No syntax checks, builds, product tests, actual archive verifier invocation, readelf, scans, CI, real signing, formal Code Review, Native Qualification, Git, installation/deployment/activation or deletion. Only source/packaging integrity verified. No next slice automatically.

Current authority: `E07.1_IMPLEMENTATION_FIRST.md`, `E07.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Prior checkpoints below remain historical.

---

## 2026-12-09 — Historical checkpoint: E07.1 supply-chain evidence implementation

Latest immediate parent E06.3 SOC Lifecycle Closure SHA-256 `1ffef6c041c9aeee29312bb5900e7cd09c5907d729ebd267f1c394c599743e5f`; R33 sole numbered ancestor. Owner authorized next necessary slice. Selected original M0 E07.1 common dependency for E01.2/E07.2/E07.3/E10.1; E00.1 remains PARTIAL (not waived); E00.2 qualification deferred, not advanced. E06.2/E06.3 bounded implementation completion unchanged, formal PARTIAL. **E07.1 IMPLEMENTATION_PARTIAL, qualification DEFERRED, NOT_RUN.** All release flags false, Production NO-GO. Formal ledger 14 PARTIAL / 23 PLANNED / 0 accepted. Original 37 scope/dependency/acceptance rows and 36 other ledger rows preserved; E06.2 and E06.3 status JSON and 87 inherited gates unchanged.

- Actual source: existing CI fixed Go 1.26.9 and captures raw logs/records for six checks; scanner source-bound portable source/symbol interpretation blocks malformed, missing or symbol findings even on exit zero. New offline review packet verifier binds existing SBOM/provenance/CRS evidence, CI identity/logs and scan to source and exact artifact digest, independently pinned organization policy and active minisign key. Explicit human risk/CRS/artifact review references required. No automatic approval or installer enforcement. Policy rotation/revocation governed by external latest pin and current clock, no anti-rollback or external attestation guarantee. Native/SCA, artifact/source relationship proof, all CI jobs and approved organization trust remain open. No actual policy, keys, signatures or scans created.
- Three deferred unit methods added, not run. No product syntax/build/test, formal Code Review, native/environment probes, Git, CI execution, real signing, installation/deployment/activation or deletion. No new numbered release; no next slice automatically. Continue E07.1 source implementation, not qualification or invented policy.

Current authority: `E07.1_IMPLEMENTATION_FIRST.md`, `E07.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. All prior checkpoints below are historical, not erased.

---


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


## 2026-12-09 — Current authority: owner-approved Syslog implementation closure

Exact input Terminal Reference worktree SHA-256 `1052f18cc2da0380640f3aef3b3ddf7f940fc3b110d393e09f33bd64d7f2194a`. Sole numbered parent remains R33. Owner explicitly confirmed standard Syslog is sufficient. No new SIEM-specific connector, direct authenticated search, additional HTTPS or Central/Probe product architecture. Existing HTTPS/Webhook/readback source, schema v3 and historical evidence retained. No acceptance criterion or inherited gate waived.

**E06.2 implementation: IMPLEMENTATION_COMPLETE (owner-approved bounded scope, source only, untested). Qualification: DEFERRED; formal 0/9.** This is not overall formal `scope_complete`, release eligibility, executable verification or permission to deploy. Other 36 ledger rows unchanged. Ledger retains PARTIAL as its historical acceptance-state value; separate implementation status records E06.2 completion. E06.3 PLANNED, not started. Production NO-GO; all four release flags false. All previous checkpoints below are historical and superseded for current workflow/owner scope, not erased.

- C01/C09: existing Syslog formatter now escapes control/line separators and quotes unsafe field values, validates bounded printable ASCII header tokens with NILVALUE fallback, uses same formatter for test sends and background output; all wire writes escape raw embedded line separators. Existing opt-in legacy and metadata-only projections stay; no claim all raw evidence anonymized. Syslog test API now emits fixed delivery error categories, not arbitrary dial errors.
- C05/C06: transport diagnostics expose process-lifetime counter scope and explicit external_index_verified=false; TCP/TLS write success is not SIEM receipt, UDP remains sent_unconfirmed. UI labels that distinction. Stale dial failures cannot install retry backoff for changed configuration; failed old connection only closes itself; test send checks generation/token/config again after dial and serializes its write with config change. No new network protocol, service, durable spool or query adapter. Existing newline-framed TCP/TLS and UDP compatibility remains for later actual receiver qualification; no claim RFC5425 octet-counted framing.
- C02–C04/C08: retained exact filters, bounded long-term search, local/external distinction, correlation projections, named Global/Scoped OIDC MFA RBAC and prior readback; C07: existing bounded offline active-unsealed TTL, capture/independent CAS publish, recurring limits, legal hold, capacity, receipt and recovery. No new deletion permission or automatic approval. The original nine criteria and 87 historical gate records remain exact and all formal passes false.
- Scope boundary: no durable Syslog spool or cross-restart end-to-end ingress loss ledger; broader E06.1/HA obligations, external immutable custody, privileged coherent rollback and raw/sealed/backup lifecycle remain unresolved as historical obligations, not silently reclassified as passed or merely tested. No online deletion. Actual external receipt/index, all Q1–Q5, full test/review and native/upgrade/rollback remain deferred. This completion label only applies to the approved bounded E06.2 product scope. Formal review may identify more implementation defects; do not automatically promote acceptance or enter E06.3.
- New deferred `TestE062SyslogSingleFrame` written, NOT_RUN. Go formatting only; no compile/build/product test, Code Review, native/environment probe, Git, installer, deployment, activation or deletion. One editable continuation archive, no numbered release or new historical Evidence ZIP.

Current authority: `E06.2_IMPLEMENTATION_FIRST_STATUS.json`, `E06.2_IMPLEMENTATION_FIRST.md`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. R33 evidence remains unchanged.


## 2026-12-09 — Current Implementation First checkpoint

Latest unqualified editable continuation from exact worktree `9f37537c6cf37e8e4bf42d6510e72f36c469b791ecda8ba67c0546aab278dae3`: terminal intended SIEM payload SHA-256 (outbox v3, older runtimes refuse; no historical backfill), terminal readback diagnostics and correlation-only Console validation. See `E06.2_IMPLEMENTATION_FIRST.md` and `E06.2_IMPLEMENTATION_FIRST_STATUS.json` for current authority, deferred tests, scope and limits. Prior entries below are historical. No build, product tests, formal review, native qualification, deployment, deletion authorization, E06.3 or new numbered release. E06.2 IMPLEMENTATION_PARTIAL; formal 0/9; Production NO-GO.


## 2026-12-09 — Implementation First continuation: SIEM comparison, local health and stricter privacy

Exact input worktree SHA-256 `05f573a3c13fe51f6d3bfc85141fc5aa5f5f9e4b7c46066d1321171d15c046a5`; sole numbered development parent R33 remains `cff04d5e3b49bf083b36111b4bb5544d1e62355b75ed654a0962132af91603e1`. This is a continuation of the same editable source worktree, not R34 or a release. The prior capture and independent input-publish implementation remains intact. No product tests/build, formal Code Review, Native Qualification, environment probing, installation, deployment, activation, Git, deletion or E06.3. All 87 inherited historical gates and original 37 roadmap scope/dependency/acceptance contracts retained.

### Implemented source

- C06/C04: `siem_readback.go`, existing global `GET /api/audit/search?event_id=<32 lowercase hex>&siem_readback=lookup|missing|<comma-separated SHA256s>` and existing Console. Exactly two unique keys, max 16 rows and 4096 query bytes. `lookup` gets local reference; `missing` is operator assertion of a complete successful external exact-ID query returning zero rows. Digests must be original payload SHA-256 values per returned row, not hashes of a reserialized document. Do not use for query errors, incomplete/truncated results or more than 16 rows. Full bounded outbox snapshot under existing mutex (not 20-row UI sample). Pending immutable SIEM projection computes same JSON digest used for sending; accepted local receipt supplies retained digest. Multiple local identities are ambiguous; legacy/no receipt, evicted or broken state cannot prove a match or missing event. Results distinguish no local evidence, reference-only, reported missing/single match/duplicate matches/digest conflict; never set external_index_verified true. No arbitrary URL, raw external row, receiver response body, credential, network request, persistent comparison store, retry, replay or data mutation. Existing Global named OIDC MFA Reviewer+ check and recheck, no scope expansion; scoped parser rejects readback. No provider-specific readback integration or authenticated external query provenance; operator must query chosen SIEM independently. Comparison is advisory only, not signed evidence, no new trust enrollment or acknowledgement authority.
- C05: full bounded local state diagnostics report capacity, due (current policy and unexpired), expired pending, retrying, receipt-failure count, oldest pending, repeated identity rows across retained pending/outcomes. Counts overlap, reset/retention limits remain; not a comprehensive loss ledger. Broken outbox status no longer returns stale snapshot counters or last outcome. Transport failure count/time/reason update under one existing health mutex. No delivery state schema or policy changes.
- C01/C09: optional `mask=correlation` search projection for recent/retained/security/policy-window and already-authorized scoped search; exact filtering precedes masking. Allow-listed source kind, correlation basis, durability, HTTP method/status and valid IDs, times/rule IDs/booleans only; omit IP/actor/site/action/severity free-text. Existing `mask=metadata`, default search, raw evidence, held ZIP schema, receipt payload bytes and retention policy stay unchanged. Global Console allows stricter mask including policy-window, conceals filter values in its display for correlation-only, uses fixed audit/health/readback errors, clears comparison when inputs/session change; no raw receiver data echo. Correlation IDs and times may still be identifying; not anonymization. No blanket privacy claim for unrelated Admin APIs, legacy webhook content, raw backups, or historical records.
- Authored 3 deferred Go test methods for parsing/comparison/ambiguity/receipt/pending/health/mask; NOT_RUN. Formatting is source editing only. No new product validation or compilation credit.

### Remaining implementation versus qualification

C06 now has a usable vendor-neutral, operator-assisted readback comparison, not a receiver API client. Direct authenticated external query/readback requires the selected SIEM query/auth contract and is not silently replaced by an asserted digest. C05 cannot establish an end-to-end loss ledger with process-local ingress or expired evidence; bounded diagnostic scope is implemented, external completeness and crash evidence remain open. C01/C09 bounded correlation-only and existing metadata export surfaces advanced; raw/legacy/other surfaces remain excluded from guaranteed masking. C07 prior capture/publish and bounded offline TTL remain, no automatic self-approval, unattended independent approval service or online deletion. Do not create new deletion authority or require deployment during implementation. E06.2 remains IMPLEMENTATION_PARTIAL, qualification DEFERRED, formal 0/9, Production NO-GO. Q1–Q5 unchanged/deferred; E06.3 PLANNED. No formal acceptance, release eligibility or installation approval. Next resolve exact selected receiver contract if direct authenticated integration is required and genuinely remaining original-scope function; no qualification-only iteration or repeated unchanged environment probes.


## 2026-12-09 — E06.2 Implementation First (R33 parent; unqualified worktree)

Owner directs implementation first, all formal tests, Native Qualification and Code Review deferred until complete product implementation, before any separately authorized deployment. Exact R33 source parent `cff04d5e3b49bf083b36111b4bb5544d1e62355b75ed654a0962132af91603e1`. New capture-only and independently pinned atomic scheduler-input publication actions, plus fixed tick input SHA-256 recheck, reuse existing offline helper/locks/Schema 3/planner/approval and transaction; no new deletion scope or automatic approval. New deferred cases authored, not run. E06.2 IMPLEMENTATION_PARTIAL, qualification DEFERRED, Production NO-GO, 0/9 formal, 37 slices 12 PARTIAL/25 PLANNED/0 formally accepted. E06.3 not started. 87 inherited gates retained. No source test/build/import, review, installer, deployment, activation, Git, production deletion, environment probe or waiver. Continue E06.2 original-scope residual functionality, not qualification setup. Online mutation not authorized. See `E06.2_IMPLEMENTATION_FIRST.md` and `E06.2_IMPLEMENTATION_FIRST_STATUS.json`; prior records remain historical.


## 2026-12-09 — M2 / E06.2 R33 Residual Audit Integrity & Delivery Privacy

[E06.2_R33_RESIDUAL_HARDENING_QUALIFICATION.md](E06.2_R33_RESIDUAL_HARDENING_QUALIFICATION.md) and [current scope status](E06.2_R33_SCOPE_STATUS.json); sole exact R32 parent `b93f8dcd022b23f0694aef05cd5363531a1c0aa52ba8107ce25f96c47f37aca2`. Owner authorized E06.2 residual convergence only. R33 strengthens schedule audit capacity/plan/policy and terminal receipt consistency, and projects fixed secret-safe delivery/storage/background syslog diagnostic reasons. No change to planner, approved retention authority, backup requirement, default OFF, data mutation/recovery fences, RBAC or actual production scope. F1 bounded implemented; F2 bounded offline hardening, overall PARTIAL; Q1 BLOCKED_ENVIRONMENT unchanged; Q2 actual integration and Q3 native NOT_RUN; Q4 partial selected privacy, native NOT_RUN; Q5 OPEN. 37 rows, 12 PARTIAL/25 PLANNED/0 accepted; 0/9 E06.2 formal acceptance and 87 inherited gates preserved. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. scope_complete/full_regression_green/release_eligible/installation_approved all false. Exact selected tests and limitations in detached Verification/Gate. No install, deployment, activation, restore/replay, production deletion, Git or E06.3. Continue with owner-approved changed native qualification environment; earlier records below historical.


## 2026-12-09 — M2 / E06.2 R32 Scheduled Metadata TTL & Protected Capacity Policy

[E06.2_R32_SCHEDULED_METADATA_TTL_PROTECTED_CAPACITY.md](E06.2_R32_SCHEDULED_METADATA_TTL_PROTECTED_CAPACITY.md) and [current scope status](E06.2_R32_SCOPE_STATUS.json), sole exact R31 parent `393bb633531956e33735827337d91008484a5294f89685659f91733c7507e5cc`. Explicit owner R32 authorization only. Existing root offline helper now supports bounded scheduled active-only TTL, fresh independently pinned Schema 3 backup/checker, independent expiring recurring approval, run/row/byte/interval/reserve bounds, per-attempt audit, protected capacity diagnostics, no catch-up/replay. R31 one-shot and transaction/HOLD/recovery preserved, no sealed/held/linked/uncertain deletion. Optional source-only timer/oneshot examples NOT installed/enabled; no auto backup, service control, production deletion, deploy, Git, restore/replay or E06.3. Exact current tests and limitations in detached verification/gate; selected component evidence only. F1 BOUNDED_IMPLEMENTED; F2 BOUNDED_SCHEDULED_OFFLINE_ACTIVE_RECLAIM_IMPLEMENTED_PARTIAL_OVERALL; Q1 BLOCKED_ENVIRONMENT, Q2–Q4 NOT_RUN, Q5 OPEN. 37 rows, 12 PARTIAL/25 PLANNED/0 accepted, 0/9 E06.2 formal criteria, 87 inherited gates retained. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO, all scope_complete/full_regression_green/release_eligible/installation_approved false. Continue E06.2 residual qualification only with owner direction; all prior records below are historical.


## 2026-12-09 — M2 / E06.2 R31 Metadata TTL Enforcement & Safe Capacity Reclamation

[E06.2_R31_METADATA_TTL_SAFE_CAPACITY_RECLAMATION.md](E06.2_R31_METADATA_TTL_SAFE_CAPACITY_RECLAMATION.md) and [current scope status](E06.2_R31_SCOPE_STATUS.json), sole exact R30 parent `4a34c873d4b904d7b02d5254f4333d301bc420ef45aa955b4c81a00e43966832`. Owner selected option two: product TTL/capacity reclamation, disabled by default and tested only on isolated synthetic data. Existing root offline helper requires independent one-shot approval, exact Schema 3 backup/checker/policy/active source/selection/derived digests and fenced writers; reuse complete-batch R30 protections, active unsealed segment 0–3 only, prior seals/linked/uncertain data never rewritten. Durable intent/HOLD/prepared/publication/result, exact Linux exchange and unlink retired inode, explicit bounded recovery, direct/managed startup refusal during unresolved transaction. No background scheduler, archived/linked data reclaim, production deletion, install/deploy/restore/replay/Git or E06.3. F1 BOUNDED_IMPLEMENTED, F2 BOUNDED_OFFLINE_ACTIVE_RECLAIM_IMPLEMENTED (partial overall), Q1–Q5 remain OPEN/NOT_RUN/BLOCKED. Prior 37-row roadmap, 87 gate statements, other36 ledger rows and all historical evidence preserved. 12 entered/25 planned/0 formal accepted. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. See detached verification for actual test evidence and remaining limits.


## 2026-12-09 — M2 / E06.2 R30 Bounded Retention & Historical Search Closure

[E06.2_R30_BOUNDED_RETENTION_HISTORICAL_SEARCH.md](E06.2_R30_BOUNDED_RETENTION_HISTORICAL_SEARCH.md) and [current scope matrix](E06.2_R30_SCOPE_STATUS.json) are the R30 bounded development contract, exact sole R29 parent `53229b68db8f39cf4c592cf08b6c9432a9b4dd48a11c3cf7232cbc1008892882`. Explicit owner authorization covers historical 7–3650 day window and isolated synthetic retention disposition only; no production deletion, deploy, permission widening or waiver. F1 explicit existing Global OIDC MFA Reviewer+ masked policy-window query across retained local history, default/scoped 7 days unchanged. F2 actual selective complete-batch scratch deletion using independently pinned Schema 3, exact policy/source/selection binding and durable local intent/result; held/fresh/uncertain kept byte-identical, sealed or receipt-linked and uncertain delivery stores deny. Source backup unchanged, no activation or live/archived TTL; F2 remains PARTIAL_ISOLATED_EXECUTION. 37 original roadmap rows, R29 nine criteria and all 87 inherited gate statements preserved, other36 ledger rows unchanged. No new API route/role, installer, Git, deployment, service start, production deletion/replay or E06.3. Q1–Q5 remain OPEN/NOT_RUN/BLOCKED. 12/37 entered,25 planned,0 accepted; PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. See detached verification for exact final test counts, source identity, limitations and remaining owner decision.


## 2026-12-09 — M2 / E06.2 R29 Functional Scope Convergence & Qualification Readiness

[E06.2_R29_FUNCTIONAL_SCOPE_CONVERGENCE_QUALIFICATION_READINESS.md](E06.2_R29_FUNCTIONAL_SCOPE_CONVERGENCE_QUALIFICATION_READINESS.md) and [scope matrix](E06.2_R29_SCOPE_CONVERGENCE_MATRIX.json) supersede R28 for development-only readiness; sole exact parent `de334112bc8e4a7b7b1bf2b5138e078136ed01fcfe95be0d8b9168d268997a83`. Original E06.2 acceptance unchanged: bounded local/export implementation, two remaining functional gaps (historical search coverage and enforceable retention/deletion), actual SIEM readback and native qualification OPEN. R29 repairs legacy E051/E052 selected test fixtures/entrypoints and exact explicit global denial matrix (138→150), preserves existing mutation fence, no Runtime changes. R28 previously pending evidence seal reverified. All 87 inherited gates retained with historical/current dispositions. 12/37 entered, 25 planned, 0 accepted; E06.3 PLANNED. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. No production deletion, installation, restore, replay, Git or deployment. See detached verification for actual final test results and digest; no full regression or release claim.


## 2026-12-09 — M2 / E06.2 R28 Runtime Restore Activation & Delivery Replay Guard

[E06.2_R28_RUNTIME_RESTORE_ACTIVATION_DELIVERY_REPLAY_GUARD.md](E06.2_R28_RUNTIME_RESTORE_ACTIVATION_DELIVERY_REPLAY_GUARD.md) supersedes R27 for source development only; sole parent `5ea7d9d8259f85271fa1a5fcb33bcc73b059e2fcf78f5d7788691272976c17b2`. Existing Schema 1/2/3 staging adds exact persistent restore HOLD overlay without changing original payload manifest; Go startup and store open plus existing managed-unit helper refuse guarded data, source replacement refuses HOLD, no release or actual restore/replay. Correct R27 checker audit correlation bound for preparation/local/external. Old unmarked copies, marker stripping, lifetime fencing and native actual activation remain OPEN. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; original 37 slices, single actor, all inherited gates and historical failures retained. See detached verification.


## 2026-12-09 — M2 / E06.2 R27 Masked Preservation Export & External Receipt Registry Integration

[E06.2_R27_MASKED_PRESERVATION_EXTERNAL_RECEIPT_REGISTRY.md](E06.2_R27_MASKED_PRESERVATION_EXTERNAL_RECEIPT_REGISTRY.md) supersedes R26 for source development only; sole parent `9fc6d7c2f3c6fa75d86db9f17b3f4ed3c700d1db175b0a45d962ed478e33b81a`. Existing R14 ZIP verifier and R26 receiver Ed25519 signer bind masked ZIP to case identity and preparation audit; named Global OIDC MFA Admin records separately pinned signature in existing R17/R18 registry, preserves legacy persistence `not_verified` and local report, archive custody and R21/R22 audit correlation. Console explicit import and historical lookup; no ZIP/private-key upload, no external storage proof, no trust enrollment, no deletion/replay/activation. Original 37 slices and inherited failures/gates preserved. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Exact detached verification and next roadmap focus in contract.


## 2026-12-09 — M2 / E06.2 R26 Independent External Evidence Receipt & Backup Custody

[E06.2_R26_EXTERNAL_EVIDENCE_RECEIPT_BACKUP_CUSTODY.md](E06.2_R26_EXTERNAL_EVIDENCE_RECEIPT_BACKUP_CUSTODY.md) supersedes R25 for source development only; sole parent `a929381eb1254308040e566ce8fdafd25fe0bbbdd8452c610adca02c9f614fed`. Existing offline maintenance adds externally pinned Ed25519 signed byte-verification statements for exact schema-2/3/4 backup copies and bounded non-clobber local sender custody by case challenge. No network transfer, runtime receipt promotion, R14 ZIP admission, trusted time, independent receiver persistence, restore, activation, replay or deletion. Independent receiver trust and real external storage qualification remain OPEN, as do all inherited gates. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Single actor, original 37 slices and inherited failures preserved. See detached exact verification.


## 2026-12-09 — M2 / E06.2 R25 Raw Rotation Recovery & Runtime Activation Guard

[E06.2_R25_RAW_ROTATION_RECOVERY_ACTIVATION_GUARD.md](E06.2_R25_RAW_ROTATION_RECOVERY_ACTIVATION_GUARD.md) supersedes R24 for source development only; exact parent `b7dd5cfa0259726e7750ac45e77e7dbf10936614a34e735b1cee09167127b8a4`. Existing private rotation receipts provide persistent HOLD across pins, including R24 post-publication missing result. Explicit pinned forward recovery with exact original inode and successor evidence; legacy unbound prepared/intent-only and malformed states refuse. Both shipping managed systemd units add fixed root helper preflight; no direct launch/lifetime fence or runtime replay guard. Fresh source install helper path aligned with packages; existing five-file source replacement requires exact pre-provisioned helper and refuses raw HOLD. No auto recovery, deletion, online rotation, activation or external proof. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; original 37 slices and inherited gates/failures unchanged. See exact detached verification.


## 2026-12-09 — M2 / E06.2 R24 Raw Log Writer Lifecycle & Rotation Governance

[E06.2_R24_RAW_LOG_WRITER_ROTATION_GOVERNANCE.md](E06.2_R24_RAW_LOG_WRITER_ROTATION_GOVERNANCE.md) supersedes R23 for source development only; sole parent `ff79b3acb761dd2e6f2cbc4e86fa5da9da2e7a0a93fd3b19ceba867d0d5f9026`. Existing offline maintenance adds explicit pinned-backup rotation and capacity plan, operator fence plus visible-process checks, atomic inode exchange then no-clobber archive publication and private intent/result. No online reopen/rotation, automatic recovery, deletion, activation or external proof. Pending evidence retained; native fencing, Coraza, storage, physical hold/TTL and all prior gates remain open. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Single actor, original 37 slices, R19 inherited failures retained. See exact detached verification.


## 2026-12-09 — M2 / E06.2 R23 Raw Evidence Inventory & Non-destructive Log Lifecycle

[E06.2_R23_RAW_EVIDENCE_INVENTORY.md](E06.2_R23_RAW_EVIDENCE_INVENTORY.md) supersedes R22 for source development only; sole parent `3679cc2cb88e2636246d1e66bcc145eaa79cabfeb8a30893c56a707298d918cb`. Existing offline maintenance adds fixed local raw audit inventory, independent schema-4 non-clobber archive and pinned byte verification. Access metadata remains ring/history/syslog, not a raw access.log; Coraza remains writer authority, external rotation not managed. Four slots / 32 MiB each, opaque bytes, no live rotation, restore, deletion, capacity reclaim, external receipt or completeness claim. Explicit all-writer/rotator operator fence; native effective-path and raw retention/hold qualification remain open. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Existing 37-slice roadmap, single actor, all acceptance gates and inherited E05.1/E05.2 failures retained. See detached evidence for exact tests.


## 2026-12-09 — M2 / E06.2 R22 Incident & Delivery Evidence Backup & Replay-safe Admission

[E06.2_R22_INCIDENT_DELIVERY_EVIDENCE_BACKUP.md](E06.2_R22_INCIDENT_DELIVERY_EVIDENCE_BACKUP.md) supersedes R21 for source development only; sole parent `b9261b217ac721d4462f84053f50b9e6cf41afc4444347e2a4fbbc228586f41f`. Existing offline evidence backup gains explicit schema 3 incident/outbox capture and isolation-only semantic admission, preserving all R21 schema 2 behavior. Every pending delivery remains uncertain, including zero attempts; replay prohibited, activation not approved. No runtime replay or external receipt proof. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. All original gates and R19 inherited auxiliary failures retained.

## 2026-12-09 — M2 / E06.2 R21 Non-destructive Evidence Backup & Restore Admission

[E06.2_R21_EVIDENCE_BACKUP_RESTORE_ADMISSION.md](E06.2_R21_EVIDENCE_BACKUP_RESTORE_ADMISSION.md) supersedes R20 for source development only; sole parent `2893bf01f046b6aaab6a9f79e5581b16368a75ccdc1a352fc4a68325d17b2892`. Existing offline maintenance gains scoped schema-2 evidence backup, independently pinned manifest verification and new private non-clobber staging with pinned non-root read-only Go custody/receipt/source-prefix admission. Captures local Admin Audit and Security History/Governance/Receipt custody only; no live restore, activation, deletion, raw/config/outbox/incident/external backup or external receipt. All prior gates, native binary/maintenance and actual restore qualification remain open. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 roadmap rows, 12 entered / 25 planned / 0 accepted; no E06.3, Git, installation or deployment. Exact test evidence in detached Verification/Gate. Historical below.


## 2026-12-09 — M2 / E06.2 R20 Admin Audit Custody Transition Recovery & Orphan Reconciliation

[E06.2_R20_ADMIN_AUDIT_TRANSITION_RECONCILIATION.md](E06.2_R20_ADMIN_AUDIT_TRANSITION_RECONCILIATION.md) supersedes R19 for source development only; sole parent `afde176b13cd04c93422eef50a027ab289b7081c7064c4916e4bd5ada152867c`. R20 adds canonical pending seal in existing audit catalog, exact predecessor and empty-successor recovery, retained health/Console recovery status, and explicitly authorized same-actor local-report-only reconciliation against the committed Registry and exact retained audit. No export preparation adoption, external receipt promotion, original audit replay, evidence deletion, new route path or parallel engine. Torn catalog, ambiguous states, coherent rollback, active authenticity, audit-only preparation and cross-store atomicity, native and all prior acceptance gates remain open. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 roadmap rows, 12 entered / 25 planned / 0 accepted; no E06.3, Git, installation or deployment. Exact test evidence in detached Verification/Gate. Historical below.


## 2026-12-09 — M2 / E06.2 R19 Audit Evidence Lifecycle & Non-destructive Audit Retention

[E06.2_R19_AUDIT_EVIDENCE_LIFECYCLE.md](E06.2_R19_AUDIT_EVIDENCE_LIFECYCLE.md) supersedes R18 for source development only; sole parent `35aaa7cd771de3056793d5d3dab2cac8c83ef8679f265ad876a4a1d5ea58f07b`. Replace destructive admin audit `.1` rotation with four bounded writing segments plus retained legacy `.1`, exact local catalog seals, cross-segment retained search, capacity refusal with healthy reads and API-only read-only receipt/audit orphan candidate diagnostics. No overwrite, physical deletion, reconciliation or external proof. New writes bounded to 4 MiB per segment; legacy read allowances mean at most 22 MiB committed audit data. Existing single actor, RBAC/MFA, R6–R18 history/retention and receipt authority unchanged. Torn catalog, ambiguous rollover, coherent rollback, active-file authenticity, actual reconciliation, native/storage/performance and all prior gates remain open. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 roadmap rows, 12 entered / 25 planned / 0 accepted; no E06.3, Git, installation, deployment or audit deletion. Exact test evidence in detached Verification/Gate. Historical below.


## 2026-12-08 — M2 / E06.2 R18 Non-destructive Receipt Archival & Capacity Lifecycle

[E06.2_R18_NON_DESTRUCTIVE_RECEIPT_ARCHIVAL.md](E06.2_R18_NON_DESTRUCTIVE_RECEIPT_ARCHIVAL.md) supersedes R17 for source development only; sole parent `54cb18aa226fbdc7ad7156d006975cc9a84be75cb51564e285efe84fb302a9d0`. Four fixed 512-preparation groups / 2,048 max, three immutable archive copies pinned in version-2 cumulative index, R17 exact pending/commit recovery, archived first-report continuity and explicit capacity diagnostics. First rollover preserves exact v1 bytes. No deletion, capacity reclaim, new authority or external receipt promotion. Cumulative index and staging up to 8 MiB each, archive copies up to 6 MiB; formal capacity/load and all prior gates remain open. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 roadmap rows, 12 entered / 25 planned / 0 accepted; no E06.3, Git, installation, deployment or audit deletion. Exact test evidence in detached Verification/Gate. Historical below.


## 2026-12-08 — M2 / E06.2 R17 Preservation Receipt Custody & Transaction Recovery

[E06.2_R17_PRESERVATION_RECEIPT_CUSTODY.md](E06.2_R17_PRESERVATION_RECEIPT_CUSTODY.md) supersedes R16 for source development only; sole parent `cc6b64c85d9e4387e332162f4807c6ce0076041c1f274566d1bf235bccc48e19`. Independently bound committed/pending snapshot digest and exact staged snapshot; verified copy-forward and two recoverable publish stages, missing/ambiguous state refused, no audit replay. R16 API, UI, single-actor MFA authorization, masking, receipt capacity and external-not-verified semantics unchanged. Audit-only or intent-only gaps, coherent full rollback, native crash/power loss and all prior gates remain open. No deletion or capacity reclamation. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 roadmap rows, 12 entered / 25 planned / 0 accepted; no E06.3, Git, install, deployment or audit deletion. Exact test evidence in detached Verification/Gate. Historical below.


## 2026-12-08 — M2 / E06.2 R16 Durable Preservation Receipt Registry & Lifecycle Custody

[E06.2_R16_DURABLE_PRESERVATION_RECEIPTS.md](E06.2_R16_DURABLE_PRESERVATION_RECEIPTS.md) supersedes R15 for source development only; sole parent `d956a9099972975424278e9b56b176b7ab9c1378d067a45204d4d20236315ca0`. New exports require the exact existing durable preparation audit plus bounded 512-entry/2 MiB registry commit before disclosure. Exact SHA lookup and single-actor authenticated local-match assertion use named global OIDC MFA Admin, HA writes denied, no upload or automatic retry; old exports not backfilled. Snapshot canonical SHA, history-lock binding, fsync/rename/readback and live custody checks; missing bound file refused, healthy history remains independent. Console adds historical lookup and explicit local report; R15 legacy recent lookup and R14 offline verifier retained. Local report is an operator assertion only, never verified external receipt or backup. Audit and registry not atomic, coherent registry rollback across restart remains possible, no physical deletion or capacity reclamation. All prior formal gates retained; native/full regression deferred. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 roadmap rows, 12 entered / 25 planned / 0 accepted; no E06.3, Git, install, deployment or audit deletion. Exact receipts in detached Verification/Gate. Historical below.


## 2026-12-08 — M2 / E06.2 R15 Preservation Export Console & Independent Receipt Verification

[E06.2_R15_PRESERVATION_EXPORT_CONSOLE_RECEIPT.md](E06.2_R15_PRESERVATION_EXPORT_CONSOLE_RECEIPT.md) supersedes R14 for source development only; sole parent `89998071558e65bf29c9afb413f1e3e45107ebdc0b64ba8128bcda8a7956a302`. Shipping retention Console now displays per-segment inventory and exact-head/source-bound held-only masked ZIP export, validates bounded response length/SHA before initiating download, and verifies an explicitly selected local file against an independently recorded digest and unique recent durable preparation audit. Existing named global OIDC MFA Reviewer+ inventory/Admin export, HA denial, single actor, R14 APIs, source persistence, ordinary seven-day visibility and no physical deletion unchanged. Local byte equality and audit correlation only; no external receipt, internal ZIP authenticity, durable local receipt mutation or backup claim. Offline verifier retained. No auto retry; identity reset clears evidence; native HTTPS browser blocked; isolated browser fixture and native Node Web Crypto checks are selected evidence, not full native qualification. R14 and earlier gates retained including physical TTL/hold, raw/backup/external lifecycle, cross-runtime, coherent rollback, crash/downgrade, performance and external recipient. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 roadmap rows, 12 entered / 25 planned / 0 accepted; no E06.3, Git, install, deployment or audit deletion. Exact current receipts in detached Verification/Gate. Historical below.

## 2026-12-08 — M2 / E06.2 R14 Non-destructive Retention Lifecycle & Preservation Export

[E06.2_R14_NON_DESTRUCTIVE_RETENTION_PRESERVATION_EXPORT.md](E06.2_R14_NON_DESTRUCTIVE_RETENTION_PRESERVATION_EXPORT.md) supersedes R13 for source development only; sole parent `6e2a1937878b65ba1a9cd78a0fc1970d38d846112e199d1d23528cd92844cf9f`. Read-only per-segment inventory and explicitly audited, masked, held-only metadata ZIP export using the same decoded source stream/hash and exact governance head. Named global OIDC MFA Reviewer+ inventory, Admin single actor export, HA/sync-config denied, durable prepared audit required before disclosure; no deletion, no external receipt, no new persisted state. Held-only export may include outside-search-window records; ordinary seven-day history unchanged. Offline verification with independently recorded ZIP SHA-256, manifest/payload hashes and mask/count checks; not signed evidence or proof of external receipt. R13 Console unchanged, export API/CLI only. R9 limits and all prior gates remain; no physical TTL/hold enforcement, raw/backup/external lifecycle, complete runtime/regression, native IdP/HA/Coraza/SIEM, native recovery/performance, cross-runtime scope, whole-state rollback or production approval. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 roadmap rows, 12 entered / 25 planned / 0 accepted; no E06.3, Git, install, deployment or production audit deletion. Exact selected tests and limitations in detached Verification/Gate. Historical below.


## 2026-12-08 — M2 / E06.2 R13 Retention Governance Console & Operator Workflow

[E06.2_R13_RETENTION_GOVERNANCE_CONSOLE.md](E06.2_R13_RETENTION_GOVERNANCE_CONSOLE.md) supersedes R12 for source development only; sole parent `4caa0580ff8dce64721b743f19f99e264d778b644cabd13af50f9a6ad07942e1`. The shipping `static/admin.html` Audit & Investigation view now includes Retention Governance & Legal Hold, explicit refresh, advisory policy editor/impact preview, four exact hold scopes, explicit release, revision and custody diagnostics. Reuses the three R11/R12 API methods without backend, persisted format or authority changes. Named global OIDC MFA Reviewer/Operator/Admin read; Admin alone may submit; HA/sync-config server denial unchanged; no automatic retries or physical deletion. Conflict/unknown outcomes clear the snapshot and require explicit refresh; no stale results after identity/gate reset. Seven-day visibility, preservation bounds, R9 capacity and all R12 custody restrictions remain. Full native Console, IdP, physical TTL/hold, raw/backup/external lifecycle, whole-state rollback, uncertain recovery and all original gates OPEN. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 roadmap rows, 12 entered / 25 planned / 0 accepted; no E06.3, Git, install, deployment or audit deletion. Exact selected tests in detached Verification/Gate. Historical below.


## 2026-12-08 — M2 / E06.2 R12 Governance Custody & Recovery Closure

[E06.2_R12_GOVERNANCE_CUSTODY_RECOVERY.md](E06.2_R12_GOVERNANCE_CUSTODY_RECOVERY.md) supersedes R11 for source development only; sole parent `de65b3fc0328bc00cbf1bee186ef8f1c8638a4e63f271a45965ca6acf119b1b4`. Existing history lock carries a durable governance binding; checksummed custody pins committed head and exact pending revision. Only a complete matching journal tail with authorized intent may complete head/custody publication; no append replay, purge or automatic ambiguous repair. Missing bound governance, mismatched head and unproven tail refuse governance; healthy history remains independent. R11 API, single actor, HA write fence, advisory hold/policy and seven-day visibility retained. Whole-state privileged rollback, marker damage, intent-only/legacy uncertain repair, physical TTL/legal hold, raw/backup/external lifecycle, native and all original gates OPEN. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 roadmap rows, 12 entered / 25 planned / 0 accepted; no E06.3, Git, installation, deployment or audit deletion. Exact selected tests in detached Verification/Gate. Historical below.


## 2026-12-08 — M2 / E06.2 R11 Retention Policy & Legal Hold Governance

[E06.2_R11_RETENTION_POLICY_LEGAL_HOLD_GOVERNANCE.md](E06.2_R11_RETENTION_POLICY_LEGAL_HOLD_GOVERNANCE.md) supersedes R10 for source development only; sole parent `2818fea775917628cb49b82a1103ad18747978cefe1b0f76580de5202262080e`. Advisory local metadata retention policy (7–3650 days, default 7), indefinite all/exact Incident/Request/Event holds, overlap-safe release, immutable bounded chained revisions and committed head, existing named global OIDC MFA Reviewer+ read and single named global Admin POST (HA writes denied), exact-base conflict fence and read-only active/archive impact counts. No event deletion or query visibility change, no raw/external/backup/outbox/admin lifecycle change, API-only; no new dependency or service. Uncertain journal/head fails closed for governance; coherent deletion/rollback of all governance files remains a limitation. Existing R6–R10 and E05.3 single actor retained. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. All 37 original roadmap rows and other 36 statuses retained; 12 entered / 25 planned / 0 accepted, M0 deferred not waived. Native governance recovery/physical TTL and legal hold enforcement, backup/external/raw lifecycle, capacity, cross-runtime and all earlier gates OPEN. No E06.3, Git, install, deployment or audit deletion. Exact selected tests in detached Verification/Gate. Historical below.

## 2026-12-08 — M2 / E06.2 R10 Durable Archive Transition Recovery & Custody Verification

[E06.2_R10_DURABLE_ARCHIVE_TRANSITION_RECOVERY.md](E06.2_R10_DURABLE_ARCHIVE_TRANSITION_RECOVERY.md) supersedes R9 for source development only; sole parent `a3b249d4d94c81b8d41f2e5eddb76ed4e5b2da2697e663ab5cc5b30929df04b0`. Durable exclusive per-segment transition receipt precedes seal and empty successor creation; v2 marker commits last and requires receipts from first R10 ordinal. Valid old-marker intent phases resume after custody and clock verification; committed missing or malformed artifacts and legacy incomplete transitions fail closed; no batch replay or evidence deletion. Complete R9 archives remain readable. Global-only recovery/receipt diagnostics; original limits, seven-day visibility, scope/masking, single actor and R8 recovery/outbox unchanged. No WORM, trusted rollback, native crash or full performance proof; torn metadata/marker may still require independent recovery. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. All 37 roadmap rows and other 36 statuses retained; 12 entered / 25 planned / 0 accepted, M0 deferred not waived. Physical TTL/legal hold, raw/backup/external lifecycle, native recovery/upgrade/downgrade, capacity and all prior formal gates remain OPEN; no E06.3. No Git/install/deployment/audit deletion. Exact selected tests in detached Verification/Gate. Historical below.

## 2026-12-08 — M2 / E06.2 R9 Non-destructive Security History Archival & Capacity Governance

[E06.2_R9_NON_DESTRUCTIVE_SECURITY_HISTORY_ARCHIVAL.md](E06.2_R9_NON_DESTRUCTIVE_SECURITY_HISTORY_ARCHIVAL.md) supersedes R8 for source development only; sole parent `c3e47fac550e03354b8422fb60afc8e1d01dd3f165679922aaec442bb80fd45e`. Original journal permanently retained; up to four 32 MiB / 50,000-row segments, exact sealed SHA-256/byte/row metadata, ordinal lock marker fences R7/R8 after rollover, exclusive creation/fsync/readback, all-segment query and global capacity diagnostics. Full final segment refuses writes; no deletion, purge, automatic repair, new authority or dependency. R7 seven-day visibility and epoch-scoped masking unchanged; R8 active recovery and outbox unchanged. Partial transition fails closed, no native power-loss or downgrade proof; no WORM/privileged rollback claim. Aggregate capacity is bounded, not guaranteed seven-day ingest; linear in-memory query and added disk checks not performance-qualified. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 original roadmap rows and other 36 states retained, 12 entered / 25 planned / 0 accepted, M0 deferred not waived. Physical TTL/legal hold, backup/external/raw lifecycle, native capacity/repair, cross-runtime history, all prior gates OPEN; no E06.3. Single actor, no Git/install/deployment/audit deletion. Exact selected source and clean evidence in detached Verification/Gate. Historical below.

## 2026-12-08 — M2 / E06.2 R8 Durable Active Incident Recovery

[E06.2_R8_DURABLE_ACTIVE_INCIDENT_RECOVERY.md](E06.2_R8_DURABLE_ACTIVE_INCIDENT_RECOVERY.md) supersedes R7 for source development only; sole parent `62373879f1a25aeaaf6f0d976548389af10475a934d13440e3540cfe3ad01491`. Private bounded active-incident checkpoint, same-config/unique-site/epoch admission, idle expiry, initial/reminder reservation before publication, no replay or prior-runtime scoped grant. Prethreshold counters and bell remain volatile. On uncertain storage, fresh process-local alert tracking with explicit degradation, no auto repair; possible duplicate/lost alert on failure, no cross-file commit or delivery guarantee. R6 journal, R7 visibility clock, existing outbox and single actor unchanged. Synchronous checkpoint latency, physical crash/backup/rollback, native runtime/HA/external SIEM and full regression not qualified. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. 37 original rows and other 36 states retained, 12 entered / 25 planned / 0 accepted, M0 deferred not waived. Remaining non-destructive archival/capacity governance, physical TTL/legal hold, raw/backup/external policy, cross-runtime history and all prior formal gates OPEN; no E06.3. No Git/install/deployment/audit deletion. Exact source and clean extract evidence in detached Verification/Gate. Historical below.

## 2026-12-08 — M2 / E06.2 R7 Durable Retention Visibility Clock

[E06.2_R7_DURABLE_RETENTION_VISIBILITY_CLOCK.md](E06.2_R7_DURABLE_RETENTION_VISIBILITY_CLOCK.md) supersedes R6 for development only; sole parent `817122814cfc09298233f106e350b5705963db26bccd58a0d375cda1c51d7e72`. Adds local persisted observed-query high water with R6 migration, lock marker, private checksummed checkpoint and fsync/atomic metadata replacement before response; rollback refuses history query across restart, both scopes share the fence, global expiry/future diagnostics only. Original journal bytes, seven-day visibility, limits, ingest and authorization retained; no deletion or new authority. No trusted wall clock, physical retention closure, malicious/backup rollback or native downgrade proof. Forward clock jump can cause query unavailability; metadata writes under history lock add unmeasured latency. Exact selected source/clean verification in detached report. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Single actor unchanged, 37 roadmap rows retained, 12 entered / 25 planned / 0 accepted. M0 deferred not waived; all earlier gates remain, including capacity, physical TTL/archive/legal hold, active incident recovery, cross-runtime, raw/backup/external, power-loss, native and full regression. Next remains E06.2 residuals, not E06.3. No Git, install, deployment or audit deletion. Historical below.

## 2026-12-08 — M2 / E06.2 R6 Persistent Security Event History & Retention Closure

[E06.2_R6_PERSISTENT_SECURITY_EVENT_HISTORY.md](E06.2_R6_PERSISTENT_SECURITY_EVENT_HISTORY.md) supersedes R5 for source development only, sole parent `a89ba3bbe1e079264380c1991126798062284746eeca4734343ade9ba74f8cd3`. New independent append-only metadata history for completed Access, transaction-final matches, actual incident threshold and admitted attack notifications; existing R1–R5 modes and enforcement remain. Bounded queue, private service-owned Linux file, exclusive writer, fsync, restart observation, capacity refusal, loss/duplicate diagnostics, exact global OIDC MFA Reviewer+ read and masked site/current-runtime grant read; no previous-runtime delegated attribution. Seven-day visibility, no physical deletion; bounded cap may fill before seven days. UI selectors and exact ID drill-down. No new DB/dependency, no active incident recovery, no cross-node/HA or full external indexing claim. Selected test evidence and limitations in detached Verification/Gate; root pinned toolchain and full workflow Chromium policy blockers inherited, not waived. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Owner single-actor unchanged; 37 roadmap rows and other 36 statuses preserved; M0 deferred not waived, M2 entered 4/9 accepted 0/9, enterprise entered 12/37 accepted 0/37. Raw/backup/external physical retention/deletion, legal hold, clock/crash/HA/capacity/native/full regression and prior writer fences OPEN. Next: remaining E06.2 R6 governed retention and durable coverage, not E06.3. No Git, install, deployment or audit deletion. Historical below.


## 2026-12-08 — M2 / E06.2 R5 retained admin audit integration and regression verification

[E06.2_R5_RETAINED_AUDIT_INTEGRATION.md](E06.2_R5_RETAINED_AUDIT_INTEGRATION.md) supersedes E06.2 R4 for source development only; sole parent `0207d72e699eed7ea04771ab86393c458f193911b0c9c36a40c18b241bc9f672`. Optional global named OIDC MFA Reviewer+ history selector reads existing bounded admin current/rotated files, using the existing writer lock and safe leaf observations. No file deletion, no ring/file merging or invented site attribution; retained-file observation not external or commit proof. Console mode switch, health, exact Event ID drill-down and masking. Existing request/incident, scoped RBAC, Syslog/receipt and R4 retention mechanisms preserved. Selected race/vet and browser regression evidence; full workflow hook initialization corrected, actual Chromium policy failure retained; root toolchain, full history/TTL/deletion/HA/native/external SIEM and full regression OPEN. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Owner single-actor unchanged; all 37 original/active acceptance rows and other 36 slice statuses retained; M0 deferred not waived; M2 entered 4/9 accepted 0/9; enterprise entered 12/37 accepted 0/37. No Git, install or deployment. Historical below.


## 2026-12-08 — M2 / E06.2 R4 masking, retention and scoped access

[E06.2_R4_MASKING_RETENTION_SCOPED_ACCESS.md](E06.2_R4_MASKING_RETENTION_SCOPED_ACCESS.md) supersedes E06.2 R3 for source development only; sole parent `87c089c0d34c965607ca309118f2389dead87ebaab3c75fd709b2b9619d8317c`. Optional global metadata masking hides IP/actor and rejects their predicates; opt-in metadata-only Syslog uses strict per-stream projections and exact immutable queued-config binding. Existing durable outbox worker retires terminal outcomes at seven days through existing commit, preserving aggregate counters. Separate named OIDC MFA scoped Reviewer+ query admits only exact current-runtime/site-binding/time access and transaction evidence, mandatory masking, no global health/counters; separate scoped Console. Seven-day scoped visibility is not disk deletion. Full local/raw/history retention, backups, scoped unbound sources, external SIEM verification and native/full regression/capacity remain OPEN. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Owner single-actor unchanged; all 37 original/active acceptance rows and other 36 slice statuses retained; M0 deferred not waived; M2 entered 4/9 accepted 0/9; enterprise entered 12/37 accepted 0/37. No Git, install or deployment. Historical below.

## 2026-12-08 — M2 / E06.2 R3 SIEM export and receipt evidence

[E06.2_R3_SIEM_EXPORT_RECEIPT.md](E06.2_R3_SIEM_EXPORT_RECEIPT.md) supersedes E06.2 R2 for development only; sole parent `dc3059dba6a0ad5a0f2dea2a76fc750012f65b0088a90b6f17cb1de664968ede`. Existing Syslog access/attack notification adds trusted request/incident correlation metadata; transport is not receipt. Opt-in direct verified HTTPS `siem` notification mode uses existing durable Outbox, metadata-only payload and exact Event ID / SHA-256 receipt binding; receiptless 2xx retries, actual local durable receipt assertions and receiver-reported duplicates distinct from independent external index verification. Outbox v1 readable, v2 after SIEM admission fences old readers. Existing read-only global OIDC MFA Reviewer+ search and Console add bounded delivery/transport diagnostics, exact Event/Incident ID lookup; no new authority, no actual external SIEM ingestion claim. Existing full config write fences preserved; no new activation path. Selected source component race/vet E06.2 15 top +51 sub, E05.3 12+68, E06.1 16+8 PASS; actual loopback TCP Syslog, TLS fixture with file persistence, stable replay, receipt commit fence. Chromium fake API 7+10, VM 33 PASS. Root Go toolchain blocked; native/full regression, real external SIEM index/receiver qualification, retained search, full masking/TTL/deletion, scoped reader and prior gates OPEN. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Owner single-actor unchanged; M0 deferred not waived; M2 entered 4/9 accepted 0/9; enterprise entered 12/37 accepted 0/37. No Git, install or deployment. Historical below.


## 2026-12-08 — M2 / E06.2 R2 request and incident correlation

[E06.2_R2_REQUEST_INCIDENT_CORRELATION.md](E06.2_R2_REQUEST_INCIDENT_CORRELATION.md) supersedes E06.2 R1 for source development only; sole parent `cdf2ea3e2f2dfd885f531dc4965be71d4ec214be10a1c782bb2e47c07546e711`. Existing `logWrap` creates a private random request identity independently of caller headers; existing Coraza transaction-final observer records at most 16 distinct rule IDs in the completed access sample. Legacy rule-match callback/ring/syslog remain unchanged and uncorrelated; derived transaction matches and legacy logs may overlap. Existing attack engine generates site incident identity at the actual threshold, carries it through later eligible requests and actual local alert/reminder context, resets on existing idle/config/restart boundaries; no retrospective IDs. Read-only search and Console add exact request/incident filters, identity drill-down and source/truncation/eviction disclosure. No new store, no new public request header, no authority change, no external delivery or complete history claim. Named global OIDC MFA reviewer+ only; owner single-actor management retained. Selected component tests exercise actual logWrap, notifier, management mux, real ring storage and injected Coraza observations; 9 E06.2 top +39 sub and 12 E05.3 top +68 sub PASS in source; browser audit fragment fake API 6, review fragment 10, VM 33 PASS; native Coraza test authored but root toolchain blocked. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Retained search, external receipt, export, full masking/TTL/deletion, loss/duplicate diagnostics, scoped readers, live/native/full regression and capacity remain OPEN. M0 deferred not waived; M2 entered 4/9 accepted 0/9; enterprise entered 12/37 accepted 0/37. No Git, installation or deployment. Historical below.


## 2026-12-08 — M2 / E06.2 R1 unified event schema and centralized local audit search

[E06.2_R1_UNIFIED_LOCAL_AUDIT_SEARCH.md](E06.2_R1_UNIFIED_LOCAL_AUDIT_SEARCH.md) supersedes E05.3 R5 for development only; sole parent `94f8394a6c0660ca911761b10b1fdc7df7f15b7bb0a50b27b46ea0f0d4f679f9`. Read-only `GET /api/audit/search` and Audit & Investigation tab unify existing admin audit (500), match (250), access (1,000) samples; metadata-only, exact filters, UTC/unknown time, capacity and truncation disclosure, source-reported durability and external receipt not verified. Named global OIDC MFA reviewer+ only, no new store or authority. No fabricated request/incident IDs, no complete history claim. E06.2 component 5 top +39 sub PASS and E05.3 12 top +68 sub PASS, race/vet; Chromium fake API 5 new +10 existing scenarios PASS, VM 33 PASS. Root build/test/tidy blocked by pinned Go; full product/live qualification not run. E06.2 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; correlation, complete retained search, export/receipt, masking/TTL/deletion/scoped access and qualification OPEN. Owner single-actor governance and all earlier gaps retained. M0 deferred not waived; M2 entered 4/9 accepted 0/9; enterprise entered 12/37 accepted 0/37. No Git, install or deployment. Historical below.


## 2026-12-08 — M2 / E05.3 R5 owner-approved single-actor authorization

[E05.3_R5_SINGLE_ACTOR_LEGACY_AUTHORING.md](E05.3_R5_SINGLE_ACTOR_LEGACY_AUTHORING.md) supersedes R4 for development only; sole parent `e841d32900d88c006a90e9e678fc3b3266ea46a84a2924d5e1b79a3f23475a60`. Owner A explicitly removes mandatory distinct-actor approval product-wide; active E05.3 roadmap revised, original 37-slice history retained. Existing exact-version policy API supports same named global OIDC MFA operator self-apply, same named administrator emergency prepare/apply, optional independent review only, snapshot-bound `single_actor` receipt; legacy receipts remain distinct-actor evidence. Graphical page Save/Delete/Undo uses exact fresh projection and own apply; other legacy writes remain fenced. Existing MFA, RBAC, validation, audit, expiry, persistence and uncertainty fences retained. Component race/vet 12 top +68 sub PASS (runtime adapter); Chromium fake API 10 PASS, VM 33 PASS; full Node workflow harness inherited startup failure; full product build/test/tidy blocked by Go, live qualification NOT_RUN. E05.3 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO, M2 3/9 entered 0/9 accepted, 11/37 entered 0/37 accepted. No Git, install or deployment. Historical below.


## 2026-12-08 — M2 / E05.3 R4 expiring exceptions and emergency governance

[E05.3 R4 implementation contract](E05.3_R4_EXPIRING_EXCEPTIONS_EMERGENCY.md) supersedes R3 for development only. Sole parent SHA-256 `37c2ebb1caec751695a4de1e5e9a979818d1ac6db35c52d50faf09848b9f273f`. Bounded exact site/path/method single CRS argument-target exception; absolute expiry (60 minutes normal, 15 emergency); independent named administrator approval for emergency; incident evidence bound to snapshot; baseline handler selected on deadline, grant enabled only after durable outcome and not restored on restart or subsequent runtime apply. No emergency bypass or new API routes. Component race/vet 11 top +65 sub PASS (adapter runtime, stub request handlers); offline actual Chromium fragment/fake API 7 PASS, existing VM 33 PASS, full runtime fixture authored NOT_RUN. Root build/test/tidy blocked by pinned Go; full Coraza/apply/HA/IdP/native/full regression, legacy write migration, journal retention/recovery and actual expiry telemetry remain OPEN. E05.3 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; M0 deferred not waived, M1 0/7 accepted, M2 3/9 entered 0/9 accepted, enterprise 11/37 entered 0/37 accepted. No Git, deployment or next slice. Historical below.


## 2026-12-08 — M2 / E05.3 R3 persistent policy history and review workflow

[E05.3 R3 implementation contract](E05.3_R3_PERSISTENT_POLICY_HISTORY.md) supersedes R2 for development only. Exact sole parent SHA-256 `69577f6d74bd259c54d836ae21c0778e14b0f3129ca002d41e88e563172f00f5`. Adds bounded durable before/after proposal and terminal decision snapshots, exact Apply Intent linkage, authenticated history/health API, and dedicated Console projection submit/replace/approve/reject/withdraw/history workflow. R2 digest-only receipts remain readable, never reconstructed; no pending approval resurrection. Source component race/vet 8 top +38 sub PASS (runtime adapter); offline actual Chromium review fragment/fake API 5 scenarios PASS; existing Console VM 33 PASS. Final exact artifact verification is detached. Full root Go build blocked; native/runtime/IdP/HA/full regression, temporary policy exceptions, emergency workflow, retention/recovery and complete legacy write migration remain OPEN. E05.3 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; M0 deferred not waived, M1 0/7 accepted, M2 3/9 entered and 0/9 accepted, 11/37 entered and 0/37 accepted. No Git, deployment or next slice. Historical below.

## 2026-12-08 — M2 / E05.3 R2 durable apply intent development candidate

[E05.3 R2 durable apply intent](E05.3_R2_DURABLE_APPLY_INTENT.md) supersedes R1 for development only. Exact parent SHA-256 `749a97464675cae7fd9055de8f1e5f59d435aae632caabb97f5d6f2b8f00fbff`. Adds config-adjacent exclusive, fsynced intent/outcome receipts and unresolved-receipt fence before submit/approve, including after memory reset; no automatic retry or repair. Pending proposals remain ephemeral; full policy revision history, Console migration, temporary exceptions, emergency governance, HA and native verification remain OPEN. Component race/vet 7 top +29 sub PASS each tree (adapter runtime), full product build blocked by toolchain. E05.3 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. M0 deferred not waived; M1 0/7 accepted; M2 3/9 entered, 0/9 accepted; 11/37 entered, 0/37 accepted. No Git, deployment or next slice. Historical below.

## 2026-12-08 — M2 / E05.3 R1 mandatory four-eyes development candidate

[E05.3 R1 implementation and limitations](E05.3_R1_MANDATORY_FOUR_EYES_APPROVAL.md) supersedes E05.2 R1 for development only. M0 deferred not waived; M1 OPEN (0/7); M2 3/9 entered, 0/9 accepted; 11/37 entered, 0/37 accepted. Mandatory global OIDC MFA policy review, exact base/target/version, distinct reviewer, before/after, expiry, reject/withdraw, atomic lock admission and durable audit intent. Direct writes and HA sync blocked; API-only bounded policy projection, no emergency bypass, temporary policy exceptions or durable revision history. Legacy Console writes blocked; compatibility and native gates OPEN. Component race/vet 4 top +20 sub PASS (runtime adapter), root shape 146 PASS; full root build/test/tidy BLOCKED_ENVIRONMENT. E05.3 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; no Git or deployment. E05.3 corrective continuation only on owner direction; no next slice begun.


## 2026-12-08 — M2 / E05.2 R1 scoped management RBAC development candidate

[E05.2 R1 site/resource authorization contract](E05.2_R1_SITE_RESOURCE_SCOPED_RBAC.md) supersedes E05.1 R1 for development only. M0 deferred not waived; M1 detached closeout OPEN (0/7); M2 2/9 entered, 0/9 accepted. Opt-in node-local strict OIDC scope, explicit global exception, site/dependency binding, expiring read-only scoped service credentials, emergency master audit, default denial of legacy global routes and narrow exact-path deny delegation. Shared resources remain global-only; impact report and scoped Console added. Component HTTPS race/vet and Console passed; successful real apply/persist and cross-site operational effects, full root Go build, browser, real IdP and HA qualification NOT_RUN/BLOCKED. E05.1/E05.2 PARTIAL; IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. No Git or deployment. Next E05.3 on owner direction.

UTM+8: 2026-12-08 11:30:47

## 2026-12-08 — M2 / E05.1 R1 management OIDC MFA development candidate

[E05.1 R1 management OIDC contract](E05.1_R1_ADMIN_OIDC_MFA.md) supersedes E07.2 R1 for development only. M1 detached Closeout PARTIAL / OPEN (0/7 accepted), M0 deferred not waived. Owner directed E05.1; M2 1/9 entered, 0/9 accepted. Single pinned HTTPS OIDC provider, authorization code / S256 / state / nonce / browser binding, signed RS256 ID token with exact issuer/audience/ACR/AMR/auth_time and explicit group-to-existing-role mapping. Uses existing management session, audit and RBAC; no data-plane JWT policy changes. Opt-in node-local environment, local named passwords disabled when requested even if invalid; emergency token retained, not MFA. Local-only logout and admin revocation, 15-minute maximum SSO session, no remote instant revocation or SAML/local MFA. Selected actual loopback HTTPS component race/vet passed; real IdP/browser, root Go build and native qualification remain open. E05.1 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. No Git or deployment. Next E05.2 on owner direction.


## 2026-12-08 — M1 / E07.2 R1 offline lifecycle and recovery candidate

[E07.2 R1 offline lifecycle and recovery contract](E07.2_R1_OFFLINE_LIFECYCLE_AND_RECOVERY.md)
supersedes E06.1 R1 for development only. Fixed-scope private offline backup and
verified staging restore, exact predecessor/target five-file source replacement
with durable incomplete receipt and conservative pre-activation recovery. No
live data restore, no automatic service activation or schema migration. Source
fresh install refuses existing state; DEB/RPM admission refuses mixed/unsafe
paths and active/unknown service state, leaves activation explicit. Native
qualification runner checks actual package versions and persistent/log tree.
Selected local file/metadata, interruption/SIGKILL, package-admission fixture
and DEB fixture checks pass; root Go 1.26.9 build remains blocked. Native
systemd/DEB/RPM lifecycle, SELinux, hard power loss, real state migration and
backend flow remain NOT_RUN. M0 deferred, not waived. M1 7/7 entered
implementation, 0/7 accepted; all seven PARTIAL. IMPLEMENTED_TESTING_DEFERRED /
Production NO-GO. No Git or deployment. Next recommended: M1 closeout and
qualification when prerequisites are available; M2 requires separate direction.


## 2026-12-08 — M1 / E06.1 R1 persistent audit and notification webhook outbox candidate

[E06.1 R1 implementation and recovery contract](E06.1_R1_PERSISTENT_AUDIT_AND_NOTIFICATION_OUTBOX.md)
supersedes E04.1 R1 for development only. Production Linux notification webhook
outbox: private single-writer checksum snapshot, 256 committed events, 256
best-effort ingress slots, atomic file/dir fsync, stable random IDs, policy
binding, persistent retry/TTL and bounded body-free outcomes. Admin audit
retains local JSONL and adds IDs, rotated recovery, bounded append, lock,
visible storage failure. Webhook HTTP 2xx is transport acceptance only. Syslog,
UI action ring and HA remain node/process-local; syslog transport is not durable.
Exact component race/vet with real loopback HTTP, SIGKILL and OS write-limit
failure passed; root product build blocked by Go 1.23.2 vs pinned 1.26.9.
Real ENOSPC, hardware power cut, native lifecycle and downstream idempotency/
terminal receipts remain NOT_RUN. E06.1 PARTIAL. Prior five M1 slices PARTIAL;
M0 deferred not waived. M1 6/7 entered implementation, 0/7 accepted.
IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Next E07.2 on owner direction.
No Git or deployment. Historical E04.1 matrix's volatile webhook row superseded
by this node-local durable outbox; no HA replication added.


## 2026-12-08 — M1 / E04.1 R1 HA state and failure handling candidate

[E04.1 R1 HA state matrix](E04.1_R1_HA_STATE_AND_FAILURE_HANDLING.md) supersedes E03.2 R1
for development only. HA v2 uses authenticated management peer observation,
uncertain on partition/same role, primary-only publication, receiver digest CAS,
exact target receipts and bounded generation-aware pending work. Node-local
NIC/bind/cert/key, identity, AI/Notify/Syslog and hardware settings are preserved;
separate API policy stores are not replicated. External fencing/VIP required;
no automatic promotion or new durable replication journal. Both nodes must migrate
together and reconcile approved baseline. Selected exact component tests with
real loopback TLS passed; full product build blocked by Go 1.23.2 versus pinned
1.26.9; full Apply, native two-node/VIP, policy drift, RPO/RTO gates remain NOT_RUN.
E04.1 PARTIAL; prior E01.1/E02.1/E03.1/E03.2 PARTIAL retained. M0 deferred, not waived.
M1 5/7 entered implementation, 0/7 accepted. IMPLEMENTED_TESTING_DEFERRED /
Production NO-GO. Next proposed E06.1 with owner direction. No Git or deployment.

## 2026-12-08 — M1 / E03.2 R1 resource saturation candidate

[E03.2 R1 implementation](E03.2_R1_RESOURCE_SATURATION.md) supersedes E03.1 R1
for development only. Always-on Go socket/handler admission ceilings with
local+process slots, refusal/recovery counters, bounded accept pacing, effective
deadline mismatch/restart reporting, and separate nginx post-header shared
request cap. Selected stdlib HTTP/TLS/HTTP2 and real nginx reduced-cap fixture
passed; root Go 1.26.9 build blocked, full product and capacity/CPU/RAM/HA
qualification remain NOT_RUN. E03.2 PARTIAL, E01.1/E02.1/E03.1 PARTIAL retained.
M0 deferred, not waived. M1 4/7 entered implementation, 0/7 accepted.
IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Next proposed E04.1 with
owner direction. No Git, deployment or live configuration activation.

## 2026-11-25 — Complete operator-workflow pass

Implemented the approved five workflow fixes plus site-centered navigation,
field workflow/batch review, task-position retention, post-setup readiness and
progressive settings groups. Staged webhook removal, explicit active-target
testing and structured notification handling change underlying config/API state,
not only labels. Read AI_HANDOFF.md and patch.md for fields, API/HA compatibility,
safety boundaries, source scope and exact next qualification.

Verification: pinned portable Go 1.26.9, real dependencies. **32 targeted Go
workflow/security/L7/HA/notification tests PASS** (7 new workflow tests);
**26/26 Node Console**, **40/40 intercepted Edge/Playwright workflows** PASS
(3 new Node, 8 new browser tests). Desktop/390px rendering inspected with
synthetic fixtures. Tidy-diff clean; native Windows build/vet and Linux
cross-build PASS. **19/19 Python source/document gates PASS**, including the
Go-backed route gate; Admin/update inventory is **142** patterns.

The complete Windows `go test ./...` was attempted and **FAILED**, including
Unix private modes, directory fsync, Unix paths/shell/executable bits and
concurrent-rename checks; no new workflow/security test failure was observed.
Race attempt is BLOCKED because gcc is absent; WSL is not installed. Linux
full test/race, VM/HA, real SIEM/webhook/provider/CRS and hardware acceptance
remain NOT_RUN. State remains **IMPLEMENTED_TESTING_DEFERRED**; no release
promotion, generated artifact, deployment or Git action.

Initial browser expansion found a real selector/input redraw race and phantom
monitor-default edits; both were fixed. A test also read the confirmation before
its async status fetch completed; it now waits for the visible dialog without
weakening destination assertions. No tests were skipped to claim success.

## 2026-11-19 — Rate limiter, alert delivery and webhook security

Implemented IPv6-prefix/scoped-overflow limiting, thresholded attack
notifications, HTTPS/DNS-pinned destination restrictions with explicit
exceptions, and observable webhook/SIEM delivery health. This is backend,
configuration and Console work, not a surface-only fix. See AI_HANDOFF.md and
patch.md for configuration fields, migration, residual lockout/SSRF boundaries
and exact evidence. SOC/ticketing reader code is absent: its auth/off-switch
items remain open, not fixed.

Validation on this host using verified portable Go 1.26.9 (windows/amd64):
targeted Go security/L7/notification tests **23 PASS** (13 new security tests,
including actual Coraza inline-rule request/response tests); Node console
**23/23 PASS**, intercepted Edge/Playwright workflows **32/32 PASS**; Python
source gates **18/18 PASS** plus Go-backed route gate **13 checks / 140 routes
PASS**. Root tidy-diff clean, native Windows build/vet and Linux cross-build PASS.
These are not Linux runtime/CRS/hardware qualification.

Full `go test ./...` was actually attempted on Windows and **FAILED**, including
Unix-only permissions/path/fsync, concurrent rename, release executable bits
and unavailable Linux command checks; do not relabel that run PASS or skip
those assertions. Race was attempted but **BLOCKED**: CGO=0 is unsupported;
with CGO=1 gcc is absent. WSL is not installed, so Linux full tests/race,
live VM/HA/webhook/SIEM/CRS/VectorScan/HSM acceptance remain pending.
State: **IMPLEMENTED_TESTING_DEFERRED**. No deployment or new release ZIP.

Next: run exact-source Go 1.26.9 tidy/build/vet/full tests/race on Linux,
real CRS and VM saturation/HA/delivery acceptance; bring the missing SOC
work into this same root before fixing its auth/off-switch semantics.

## Console operation fixes — 2026-10-24

Forms submitting to a different URL now have an explicit **Configure this form**
button. Discovered fields remain suggestions until you add a rule; a field-only
exception does not activate sibling-field restrictions. Wizard Back preserves
inputs; page undo supports removed prefix policies. The action bar separates
loading active settings, continuing a saved draft, and confirmed **Discard saved
draft**. See [operating guide](OPERATOR_GUIDE.md).

Source implementation is tested with mocked-browser/Node/source checks; the new
Go draft-discard operation still needs pinned-toolchain and live-VM qualification.
No newly built binary/package is supplied. See [current status](DOCUMENTATION_INDEX.md).


## Console workflow update — 2026-10-18

The console now protects unsaved edits, distinguishes drafts from active settings,
previews changes before activation, and offers guided site setup. API sections
load independently with actionable errors and searchable endpoint choices. Events
can lead to page/field protection review; page changes support session-local undo.
Page scans report progress and new fields; Dashboard highlights items to review.
See [Console operating guide](OPERATOR_GUIDE.md) for operation and
[verification status](DOCUMENTATION_INDEX.md) for release/test boundaries.

This is source implementation, not a newly qualified binary/package. Browser
fixture tests pass; Go/live-VM qualification remains pending on these changed bytes.


Protect your websites and APIs, route requests to available application servers,
and review security activity from one management console.

For daily operation, start with the [Console operating guide](OPERATOR_GUIDE.md).
It explains the product labels, saving and activating settings, protection modes,
page scans, and per-field rules. For installation, see [INSTALL.md](INSTALL.md).
The dated development and verification records below are technical reference;
current verification status is maintained in [DOCUMENTATION_INDEX.md](DOCUMENTATION_INDEX.md).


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

### Configure shared TLS session tickets

Use one high-entropy secret on all Go-TLS HA nodes, preferably through a
root-readable secret file:

```bash
export WAF_TLS_SESSION_TICKET_SECRET_FILE=/etc/waf/secrets/tls-session-ticket
```

The file must be a regular file with no group/other permissions (for example
`0600`). A raw `WAF_TLS_SESSION_TICKET_SECRET` of at least 32 bytes is also
supported; a `base64:` prefix requests standard-base64 decoding before the
length check. Do not reuse `WAF_HA_PEER_TOKEN`.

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

## Build-integrity and L7 correction — 2026-09-23

An external Go 1.25 CI audit of the previous API-1→API-3 delivery showed that archive integrity and isolated slice tests had not proved package buildability. The current working source repairs the package-level defects found in that audit and an additional duplicate symbol found during follow-up:

- removed the named-result `err` redeclaration in `ai.go`;
- removed the duplicate `testAIEngineWithoutWorkers` test helper;
- consolidated the duplicate root-package `normalizeHost` helper;
- retained the correct two-argument `writeJSON` / three-argument `writeJSONCode` split and added a dependency-free root source-shape gate to reject wrong-arity `writeJSON`, duplicate top-level declarations, and named-result `var` redeclarations;
- corrected the client-identity proxy test so the normal XFF path and the fail-closed conflicting-XFF/X-Real-IP path are tested separately.

Phase 4 Slice B L7 abuse control is no longer a fixed-window/global-lock implementation. It now uses a continuous token bucket keyed by site + trusted client identity, 64 state shards, per-entry locking, bounded state (1024 entries/shard), amortized idle pruning/idle eviction, and deferred active-request release so downstream panic cannot leak concurrency state. The existing configuration remains global; per-site/per-page limit overrides and TLS-handshake-rate enforcement are still not implemented and must not be claimed.

Current local evidence is deliberately split by scope: the dependency-free root source-shape gate passes; a temporary local external-dependency stub harness makes the whole repository pass `go build ./...` and `go test -run '^$' ./...` type/test-binary compilation; targeted client-identity/L7/AI/API tests pass there; L7 isolated unit + race tests pass; and the local 5-worker limiter microbenchmark is 162.5–179.7 ns/op versus 330.6–337.3 ns/op for the previous global-lock implementation. The benchmark is a control-path microbenchmark, not production proxy throughput evidence.

**Source Buildability remains BLOCKED, not PASS.** The canonical Go 1.25 real-dependency `go mod tidy -diff`, build, vet, full tests, race, and real-Coraza gates have not run on these exact bytes in this environment. The prior external CI also reported committed module metadata drift; no guessed `go.mod` edit is accepted as a substitute for the exact Go 1.25 tidy result.

## API Security checkpoint — 2026-09-23

The uploaded API-3 baseline was audited against source rather than roadmap labels, then repaired/closed through API-3. Current source truth:

| Slice | State | Current evidence |
|---|---|---|
| API-1 Discovery + Operation Normalization | `IMPLEMENTED_TESTING_DEFERRED` | durable operation inventory, metadata, controls/UI; 5/5 exact-source isolated tests PASS |
| API-2 Typed Schema Learning | `IMPLEMENTED_TESTING_DEFERRED` | live typed collector, lifecycle, privacy controls, persistence; 8/8 exact-source isolated tests PASS |
| OpenAI SchemaCandidate review | `IMPLEMENTED_TESTING_DEFERRED` | Responses API Structured Outputs, advisory-only; OpenAI source/isolated gates PASS |
| API-3 OpenAPI Contract Management | `IMPLEMENTED_TESTING_DEFERRED` | persistence, import/export, params/enums/security, scoped drift; 47-check source gate + deterministic isolated/integration tests PASS |
| API-4 Positive Schema Enforcement | `IMPLEMENTED_TESTING_DEFERRED` | immutable reviewed profiles; LEARN/DETECT/ENFORCE, exceptions, rollback, bounded durable violation evidence; API-4 7/7 + race + 46-check source gate PASS |
| API-5 JWT + Identity-aware Policy | `IMPLEMENTED_TESTING_DEFERRED` | verified JWT/JWKS identity context, DETECT/ENFORCE operation policy, bounded durable evidence; API-5 17-test + race + 72-check source gate PASS |
| API-6.1 Sequence Foundation | `IMPLEMENTED_TESTING_DEFERRED` | bounded async sessions/transitions, normalized operation IDs, verified-identity-only correlation, keyed anonymous correlation, TTL/caps, atomic snapshots, persistence/admin visibility; 33-check source gate PASS; Go tests/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-6.2 Workflow Learning | `IMPLEMENTED_TESTING_DEFERRED` | bounded LEARN-only workflow model; 56-check source gate PASS; Go 1.25 tests/race BLOCKED_ENVIRONMENT/NOT_RUN |
| API-6.3 Sequence Anomaly Detection | `IMPLEMENTED_TESTING_DEFERRED` | DETECT-only bounded anomaly evidence; source gate 45 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-6.4 Sequence Operations + Hardening | `IMPLEMENTED_TESTING_DEFERRED` | explicit bounded LEARN/DETECT controls, exception CRUD, reset/relearn, recent sessions and full operations console; source gate 58 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-7.1 Object Locator Discovery | `IMPLEMENTED_TESTING_DEFERRED` | normalized locator discovery + bounded keyed evidence; source gate 83 PASS; Go 1.25 targeted/race BLOCKED_ENVIRONMENT/NOT_RUN |
| API-7.2 Identity/Object Relationship | `IMPLEMENTED_TESTING_DEFERRED` | verified identity pseudonym ↔ keyed object relationship evidence; source gate 100 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-7.3 BOLA Detection | `IMPLEMENTED_TESTING_DEFERRED` | bounded DETECT-only identity/object divergence, tenant divergence and enumeration candidate evidence; source gate 110 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-7.4 BOLA Policy/Evidence/Console | `IMPLEMENTED_TESTING_DEFERRED` | bounded REVIEW/SUPPRESS evidence policy + ACK/DISMISS/RESOLVE/REOPEN workflow + console; source gate 156 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-8 GraphQL Security | `IMPLEMENTED_TESTING_DEFERRED` | bounded GraphQL parsing/normalization, SDL contract binding, depth/complexity/field/mutation/subscription/introspection/APQ controls, verified-variable API-7 bridge, staged deterministic LEARN/DETECT/ENFORCE; source gate 259 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |

API-1 → API-2 → API-3 deterministic end-to-end learning/drift evidence is PASS. The repository-wide Source Buildability Gate remains **BLOCKED**, not PASS: this host has Go 1.23.2 while `go.mod` requires Go 1.25.0, and network/toolchain acquisition is unavailable. Required Go 1.25 `tidy/build/vet/test/race/real-Coraza` qualification remains `NOT_RUN/BLOCKED`. See `API_SECURITY_CLOSURE_RESULT.md`.

This working baseline came from the user-supplied source archive and contains no `.git` metadata; therefore no new branch/commit/push claim is made for this checkpoint.


## Current canonical status — 2026-09-17

The audited GitHub `main@1d52d65a73a802e32f02994e51f0a07beb240177`
was found non-buildable. A root-build-integrity repair is implemented, but the
exact repaired bytes have not executed the mandatory Go 1.25 dependency-drift
and root-build gates in this environment. Current source state is therefore
`IMPLEMENTED_TESTING_DEFERRED` and the Source Buildability Gate is `BLOCKED`.

Artifact integrity, source reconstruction, package fixtures, and component
source checks retain their separately scoped PASS evidence. They do not promote
root buildability or release readiness. Read `DOCUMENTATION_INDEX.md` and
`SOURCE_BASELINE_GATE_RESULT.md` before relying on older historical sections in
this ledger.

Multi-site, **load-balancing** reverse proxy with an embedded [Coraza](https://github.com/corazawaf/coraza) WAF engine (SecLang-compatible, runs OWASP CRS 4.x) and a built-in admin console. The portable build remains pure Go; optional VectorScan acceleration uses CGO/libhs. The console has no CDN dependency and works on an air-gapped management segment.

```
                          ┌ site blog (:443, blog.example.com) ─┐
client ─▶ listener :443 ──┤                                     ├─▶ pool ─▶ member (node:port)
          (SNI + WAF)      └ site shop (:443, shop.example.com) ┘         └▶ member (node:port)
client ─▶ listener :8443 ─ site api  (:8443, api.example.com) ───▶ pool ─▶ ...
```

## Documentation and current release truth

Start with `DOCUMENTATION_INDEX.md`. For continuation use `AI_HANDOFF.md` and
`HANDOVER_STATUS.md`; `HANDOVER_PROMPT.md` is the copy/paste bootstrap prompt.
The current root-build repair is implemented but **source buildability remains
BLOCKED** until the exact repaired bytes pass Go 1.25 `go mod tidy -diff` and
`go build ./...` plus the downstream CI gates. No production DEB/RPM should be
built from an unproven root source commit.

## Sites and application servers

| Object | Meaning |
|---|---|
| **Application server** | A server identified by its IP address or hostname. It can belong to several groups. |
| **Server within a group** | An application server, its connection port, and its share of traffic. |
| **Server group** | A set of application servers with traffic-distribution settings and health checks. |
| **Site** | The IP address, port, domain names, server group, and protection settings for an application. |

Listen addresses now live **on each site** — different sites can bind different addresses, and sites sharing an address are demultiplexed by `Host` (and SNI for TLS). A request matching no site on its listener gets **421**.

## Load balancing & health

- **LB methods**: `round_robin` (weighted by member weight), `least_conn` (tracks real in-flight connections), `ip_hash` (client affinity), `random`.
- **Health monitor** per pool: `tcp` (port open), `http` (GET a path, match a status), or `none`. Rise/fall hysteresis; only healthy members receive traffic. **Fail-open** — if every member is marked down, the pool still tries them rather than blackholing the site.
- Green/red indicators and current connection counts appear for each server on the **Application Servers** tab.

## Build (Debian)

```bash
# go.mod requires Go >= 1.26.0 (Go 1.25 is end-of-life). Install a Go 1.26+ toolchain first.
go version

# Portable Coraza-only build
WAF_VECTORSCAN=off ./build.sh

# Native VectorScan build (Debian/Ubuntu: install libvectorscan-dev + pkg-config)
WAF_VECTORSCAN=required ./build.sh

# Release-host truth preflight/core qualification (never substitutes ABI stubs)
./qualify-release-host.sh --preflight
./qualify-release-host.sh --core
```

## Enterprise Linux distribution packages

The formal enterprise Linux distribution paths are:

- Debian / Ubuntu: `.deb` package
- RHEL / Rocky / AlmaLinux / Oracle Linux: `.rpm` package

`install.sh` remains a generic development/recovery path. For Debian/Ubuntu, build
the qualified binaries first and then create the deterministic package:

```bash
SOURCE_DATE_EPOCH=<approved-epoch> \
  packaging/deb/build-release-deb.sh --output-dir dist/deb

sudo apt install ./dist/deb/waf-proxy_<version>_<arch>.deb
```

The `.deb` never downloads OWASP CRS in `postinst`, preserves dpkg conffiles and
`/var/lib/waf-proxy` across upgrades, preserves an existing break-glass admin
token, and does not auto-start a fresh installation before CRS is explicitly
provisioned. See `packaging/deb/README.md` and `INSTALL.md`.

On a qualified RHEL-family release host, the equivalent RPM path is:

```bash
SOURCE_DATE_EPOCH=<approved-epoch> \
  packaging/rpm/build-release-rpm.sh --output-dir dist/rpm

sudo dnf install ./dist/rpm/waf-proxy-<version>-1.<arch>.rpm
```

The RPM uses `%config(noreplace)` for operator configuration, preserves the
existing break-glass token and `/var/lib/waf-proxy`, never fetches CRS/packages
in scriptlets, leaves a fresh install inactive until CRS is explicitly
provisioned, and does not disable or auto-generate SELinux policy. See
`packaging/rpm/README.md`, `packaging/rpm/SELINUX.md`, and `INSTALL.md`.

## Run

```bash
WAF_ADMIN_TOKEN=$(openssl rand -hex 24) ./waf-proxy -config /etc/waf/config.json
```

First run writes a default `config.json` (one node, one pool, one catch-all site on `:8443`). Console at `http://127.0.0.1:9090`.

Example config with two backends load-balanced behind one site:

```json
{
  "rules": "/etc/waf/coraza.conf",
  "engine_mode": "On",
  "read_timeout_sec": 15, "idle_timeout_sec": 60, "backend_timeout_sec": 30,
  "nodes": [
    { "name": "web1", "host": "192.168.1.20" },
    { "name": "web2", "host": "192.168.1.21" }
  ],
  "pools": [
    {
      "name": "blog-pool",
      "scheme": "http",
      "lb_method": "least_conn",
      "monitor": { "type": "http", "path": "/healthz", "expect_status": 200,
                   "interval_sec": 5, "timeout_sec": 2, "rise": 2, "fall": 3 },
      "members": [
        { "node": "web1", "port": 8080, "weight": 1 },
        { "node": "web2", "port": 8080, "weight": 2 }
      ]
    }
  ],
  "sites": [
    {
      "name": "blog",
      "listen": ":443",
      "hostnames": ["blog.example.com", "*.blog.example.com"],
      "pool": "blog-pool",
      "preserve_host": true,
      "tls_cert": "/etc/waf/tls/blog/fullchain.pem",
      "tls_key": "/etc/waf/tls/blog/privkey.pem"
    }
  ]
}
```

## Console tabs

- **Dashboard** — traffic, site availability, and recent security events.
- **Sites** — domain names, public IP and port, server group, protection, and certificates.
- **Application Servers** — servers, traffic distribution, and health checks.
- **Policies** — security rules, inspection sensitivity, size limits, and exceptions.
- **API Security** — discovered endpoints, field definitions, access checks, request-order findings, and GraphQL protection.
- **Site Map** — visited pages, linked-page scans, and page or field protection settings.
- **Setup / AI** — optional AI analysis, synchronization, notifications, log delivery, and updates.
- **System**, **Logs**, and **Users** — health checks, request diagnostics, security events, and account management.

**Save draft** stores settings without activating them. **Apply** activates the
checked draft, including other saved changes. See the [operating guide](OPERATOR_GUIDE.md)
for editors that save drafts and actions that apply immediately.

## AI-assisted analysis & enforcement (Setup / AI tab)

The WAF has one asynchronous LLM connector with per-site `off`, `advisory`, and
`block` modes. Coraza remains the deterministic/authoritative WAF engine; AI is
an optional second-opinion/enrichment path and is never inserted into the live
request hot path.

### OpenAI Responses API + Structured Outputs

For native OpenAI use, select:

```json
{
  "provider": "openai",
  "api_style": "responses",
  "base_url": "https://api.openai.com/v1",
  "api_key_ref": "env:OPENAI_API_KEY",
  "model": "gpt-4o-mini"
}
```

The connector sends `POST {base_url}/responses`, uses Bearer authentication,
sets `store=false`, maps the configured token cap to `max_output_tokens`, and
requests strict JSON Schema output. Traffic verdicts are constrained to
`verdict`, `score`, `category`, and `reason`; page-profile review uses a separate
strict schema with `agree`, `confidence`, and `reason`.

Refusals, incomplete/non-completed responses, malformed payloads, HTTP failures,
timeouts, and oversized provider responses become connector errors. At the WAF
engine boundary those errors remain **fail-open**: no AI block is created.

For vLLM, Ollama, llama.cpp, or another endpoint implementing the historical
OpenAI Chat Completions contract, select:

```json
"api_style": "chat_completions"
```

That path continues to use `POST {base_url}/chat/completions`. Historical
configs created before `api_style` existed and still carrying a legacy inline
`api_key` retain this Chat Completions wire contract so an upgrade does not
silently change provider protocol. New configuration should not add inline keys.

### Secret references

New AI credentials are references, not secret values in `config.json`:

```text
env:OPENAI_API_KEY
file:/etc/waf/secrets/openai.key
```

The admin API/UI returns neither the secret value nor the stored reference;
blank secret-reference input means “preserve the existing credential”. The
legacy `api_key` field remains read-compatible only for migration and is removed
when an operator supplies `api_key_ref`.

`file:` secrets must be absolute clean paths, regular files with no symlinked
path component, at most 4096 bytes, non-empty, and inaccessible to group/world
(`0600` is the normal mode). See `INSTALL.md` for deployment examples.

### Runtime behavior

- **off** — no AI analysis for that site.
- **advisory** — AI records a verdict but never blocks.
- **block** — only a schema-valid `malicious` verdict meeting `block_threshold`
  adds the source IP to the site-scoped TTL blocklist.
- **Async, never in the hot path.** WAF-flagged requests and an optional sample
  of other requests are queued to workers; inline dataplane cost is the existing
  blocklist lookup.
- **Privacy.** Authorization/cookie/token-like headers are excluded; request body
  is omitted by default; client IP may be HMAC-hashed.
- **Prompt-injection boundary.** Captured request data is untrusted data and only
  validated structured fields can reach enforcement logic.
- **No requested OpenAI response storage.** Native Responses calls explicitly
  send `store=false`.

The console exposes verdicts and the current AI blocklist plus manual unblock.
`POST /api/ai/test` sends a canned SQLi sample through the same configured
provider path before a site is switched to enforcement.

API: `GET /api/ai/verdicts` · `GET /api/ai/blocklist` ·
`POST /api/ai/unblock {ip}` · `POST /api/ai/test`.

Current truth: the Responses/Structured-Outputs/secret-reference implementation
and isolated provider mock suite are implemented, but the repository-root Go
1.25 test/build gate is still `BLOCKED` on this packaging host. See
`OPENAI_INTEGRATION_GATE_RESULT.md` and `SOURCE_BASELINE_GATE_RESULT.md`.

### Backend HTTPS trust

HTTPS pools verify backend certificates using the operating-system public CA
store by default; public roots are not copied into this repository. A pool may
append one or more enterprise PEM CA bundles and may set a certificate
`server_name` when members are addressed by IP. TLS 1.0/1.1 and insecure
skip-verification are not supported. Set `use_system_ca` to `false` only for an
intentionally isolated private trust store containing at least one custom CA.

```json
"backend_tls": {
  "use_system_ca": true,
  "ca_files": ["/etc/waf/pki/company-root.pem"],
  "crl_files": ["/etc/waf/pki/company-root.crl"],
  "server_name": "app.internal.example",
  "revocation_mode": "hard"
}
```

CA files are limited to 8 MiB and strictly parsed as PEM certificate bundles.
Invalid, empty, duplicate, or missing bundles make Apply fail before runtime
swap, so the previous runtime continues serving.

Static CRLs may be PEM (`X509 CRL`) or DER, with at most 32 lists per pool and
the same 8 MiB per-file limit. Apply rejects malformed, not-yet-valid, or expired
lists. During the standard verified TLS handshake, CRL issuer signatures are
checked against the verified chain and both leaf and intermediate serials are
checked. A revoked serial always fails closed. `soft` mode permits an issuer
without a matching CRL; `hard` mode requires valid coverage for every non-root
certificate. CRLs are loaded into an immutable snapshot at Apply—no file I/O is
performed in the handshake path. URL refresh is not implemented yet.

**Binding multiple / unassigned IPs (IP_FREEBIND).** Sites can each bind their own `IP:port`, and listeners are created with `IP_FREEBIND` (Linux), so a site may bind an IP that is **not currently assigned to a local interface** — a floating/VIP address, or one of several service IPs you manage outside the box. Without this the kernel rejects the bind with *"cannot assign requested address."*

**Auto-assigning the IP to the interface (`manage_ip`).** Freebind lets the socket bind, but the host still has to **answer ARP** for the address for traffic to arrive. Tick **"Assign listen IP to interface"** on a site (config: `manage_ip: true`) and, on Apply, the WAF assigns that listen IP with `ip addr add <ip>/<prefix> dev <iface>`. Managed IPs survive routine service restarts and are removed when management is disabled or the site is deleted. This requires **`CAP_NET_ADMIN`** (granted in the shipped unit) and the iproute2 `ip` binary. Leave it **off for a true VIP** that keepalived/VRRP should own. If no explicit interface is selected, legacy same-subnet detection is used; if no match exists, Apply fails with an actionable error.

For multi-NIC systems, set `manage_interface` to the data-plane NIC and
`manage_prefix_len` to the desired CIDR prefix. The console lists live
interfaces and disables the NIC holding the management-console IP. Leaving the
interface empty uses the data NIC selected by `setup-interfaces.sh`
(`WAF_DATA_INTERFACE`), then falls back to legacy same-subnet detection when
no deployment default exists. A managed-IP failure
now fails Apply instead of silently leaving only an IP_FREEBIND listener.

```json
{
  "listen": "192.168.1.80:443",
  "manage_ip": true,
  "manage_interface": "ens37",
  "manage_prefix_len": 21
}
```

## Protection policies

A **policy** groups protection settings that you can assign to one or more sites:

- **Security rules file** — choose the installed rules using Browse.
- **Inspection sensitivity** — 1 (Standard) through 4 (Maximum); higher levels can require more false-positive review.
- **Request and response size limits** — limit how much content is inspected.
- **Rule exceptions** — skip a selected rule, optionally for specific fields or pages.

Sites can share a policy or use separate policies. Editing a shared policy changes
the defaults for all sites using it when you apply the draft. Page-specific
settings remain attached to the individual site.

## Protection suggestions (Site Map → "Review protection suggestions")

The learner watches per-page signals — request volume, response outcomes, and which CRS rules fire from how many **distinct clients** — and recommends tuning for each page:

- **likely false positive**: a rule firing on a meaningful share of a page's traffic from several distinct clients (legit users tripping it) → suggests a **path-scoped exclusion**.
- **Possible attack**: repeated matches from a small number of clients suggest investigating attacks and retaining the rules.
- Each page shows an activity assessment; the site also receives a suggested inspection sensitivity.

Review the requests behind each suggestion before accepting it. **Exclude N
rule(s)** adds a rule exception for that page and applies it immediately. These
suggestions cover pages; configure field-specific exceptions in the page editor.

## Page protection presets: discover, review, and apply

The Site Map drives a content- and structure-aware pipeline that picks a **pre-built profile** for each page based on what the page *is*:

1. **Discover** — visit the site or use **Scan linked pages** to find pages, forms, and fields. Real submissions reveal fields on pages that require sign-in or JavaScript.
2. **Review** — open **Page protection presets** to see the proposed settings, confidence, and reasons. Presets cover forms, URL parameters, uploads, JSON APIs, and static files.
3. **Select** — accept the suggestion or choose another preset. Optional **Review with AI** adds an AI assessment.
4. **Apply** — apply a preset to one page, or use **Apply matching suggestions** for suggestions meeting your selected confidence threshold. Nothing is applied until you choose an apply action.

Presets set inspection sensitivity and rule exceptions for a page. **Live traffic**
and **Page scan** labels show how page details were discovered. Page scans can
add information, but do not sign in, run JavaScript, or submit forms. The upload
preset checks attack patterns in requests; it does not scan files for viruses.

API: `GET /api/profiles` · `GET /api/profiles/suggest?site=` · `POST /api/profiles/apply {site,path,profile}` · `POST /api/profiles/auto {site,threshold,use_llm}`.

## Page protection (Site Map)



The unit of policy is the **URL**. Each page under a site can carry its own **page policy** bound to it by path (⚙ on any node in the **Site Map**). A page policy is one of two things:

- **Customize protection** — choose a protection mode, inspection sensitivity, and rule exceptions for this page.
- **Block page** — reject requests before they reach the application. Choose **This page only** or **Page and subpages**, and a **403 Forbidden** or **404 Not Found** response. An explicit page block remains active when the site's standard rules are in Monitor mode.

- **Page scope.** Settings apply to requests matching the selected page address.
- **Suggested or manual.** Review protection suggestions, or enter page settings yourself.
- **Site scope.** A page setting belongs to its site, including when another site shares the same default policy.

Page sensitivity affects request-content inspection. Set header-inspection
sensitivity in the site's default policy.

**When it takes effect, and how sub-pages inherit.** Applying a policy or page policy is **immediate, not gradual** — there is no propagation delay and sub-pages do not "catch up over time." On **Apply (go live)** the engine is rebuilt and atomically swapped into the live listener (sub-second); the *next request* to any matching path already uses the new policy. Sub-page coverage is **structural, via prefix matching**, evaluated fresh on every request rather than pushed down to each page:

- A page policy with `Match: prefix` (the default) bound to `/api/` covers `/api/users`, `/api/users/123`, and everything beneath it — because they share the prefix. Nothing propagates; the prefix is tested per request.
- A page policy with `Match: exact` applies **only** to that exact path and does **not** cascade to sub-pages.
- The site's **base policy** (Policies tab) applies to every path; page policies are URL-scoped overrides layered on top. A more specific page policy on a sub-path overrides a broader one on its parent.

So if a sub-page isn't behaving as expected after Apply, it's almost always one of: the page policy is `exact` (won't cascade), a more specific page policy on the sub-path is overriding the parent, or you clicked **Save draft** (persists to disk) instead of **Apply (go live)** (pushes to the running engine). Draft changes never affect live traffic until applied.

API: `GET /api/pagepolicy?site=` · `POST /api/pagepolicy/upsert {site,policy}` · `POST /api/pagepolicy/delete {site,path}`.

### Per-field policies for POST forms

A page policy can also validate individual request fields. Field discovery is
hybrid: **Discover** supplies HTML form metadata, while real POST/PUT/PATCH
traffic supplies field names for login-protected pages, SPAs, and APIs the
crawler cannot reach. Passive discovery reads a bounded request-body prefix and
retains names only—never field values or uploaded content. It is controlled by
`passive_discovery_enabled`; set it to `false` to remove request-body discovery
buffering/parsing from the data path while keeping ordinary path/status learning
and the explicit crawler available. Crawler and passive
results are merged as `crawled`, `passive`, or `both`; a human still reviews and
applies every policy. Open the page-policy editor from Site Map to configure:

- request source (`ARGS_POST` or all `ARGS`) and HTTP methods;
- a safe built-in profile: identifier, password, free text, email, or numeric;
- an optional validated per-field `allow_pattern` regular expression (maximum
  512 bytes; literal double quotes and line breaks in the policy expression are
  rejected before SecLang generation). This restriction protects policy syntax;
  whether submitted field values may contain quotes is decided by the pattern;
- required, minimum length, and maximum length;
- CRS rule IDs excluded only for that field via
  `ctl:ruleRemoveTargetById`—other fields remain fully inspected.

```json
{
  "path": "/register",
  "match": "exact",
  "methods": ["POST"],
  "fields": [
    {
      "name": "user_id",
      "source": "ARGS_POST",
      "profile": "identifier",
      "required": true,
      "min_length": 3,
      "max_length": 64
    },
    {
      "name": "password",
      "source": "ARGS_POST",
      "profile": "password",
      "required": true,
      "min_length": 12,
      "max_length": 256,
      "exclude_rule_ids": [942100]
    }
  ]
}
```

Field names, presets, and allowed-format expressions are checked before the
policy is applied. The editor accepts validated expressions, not security-engine directives. Password and free-text
profiles permit punctuation such as apostrophes while their length limits and
all non-excluded CRS targets continue to apply. The application must still use
parameterized database queries and context-appropriate output encoding.

API: `GET /api/forms?site=&path=` returns non-sensitive form shape discovered
from HTML and live write requests (names, types where known, methods, actions,
required flags, and discovery source). The crawler also seeds itself with
previously observed GET paths and follows same-origin form actions using GET;
it never submits a form or authenticates as a user.

## Failure behaviour: fail-open, failover & health

**Software fail-open (process alive but degraded):** built in throughout — a slow/dead SIEM, LLM, or backend never blocks the request path (async queues, drop-on-full, health monitors that fail-open when all members are down).

**Powered-off / crashed box:** software cannot make a dead box pass traffic — there is no process running. That is a *hardware/topology* function. Two supported approaches:

- **Network-level failover (no special hardware).** `/healthz` is a real readiness probe: it returns **503** when the runtime is broken or the process is draining, and 200 with the HA role otherwise. An external keepalived/VRRP or load balancer can use it as one signal; it is not proof of exclusive ownership or peer eligibility. Independent fencing and policy qualification are required before VIP/route moves. On `SIGTERM` the process enters **draining** (health goes 503) and waits `WAF_DRAIN_SECONDS` (default 3) *before* closing listeners, so upstreams fail over first.
- **Inline bypass hardware (true fail-open when dead).** A fail-open/bypass NIC or external bypass switch whose relay shorts the ports on power loss or loss of heartbeat. The software side is an **opt-in watchdog feeder**: set `WAF_WATCHDOG_DEVICE=/dev/watchdog` (and optionally `WAF_WATCHDOG_INTERVAL_SECONDS`, default 10). It feeds the device while healthy and **stops feeding when unhealthy/draining**, so the hardware acts — a kernel watchdog reboots, a bypass NIC flips to bypass. Set the interval well below the hardware timeout. Off by default.

> **Fail-open vs fail-closed is a real security tradeoff.** A bypass NIC preserves availability by letting traffic reach backends **unprotected** when the WAF dies. For paths carrying PHI you may prefer **fail-closed** (dead WAF = no traffic). Decide per deployment; this tool provides the health signal for either.

## High availability (Setup / AI · HA)



HA v2 coordinates shared protection intent only. See the [HA state matrix and migration runbook](E04.1_R1_HA_STATE_AND_FAILURE_HANDLING.md).

- The configured primary publishes to `/api/ha/peer-config` using the separate dedicated token and digest compare-and-swap; the secondary refuses divergent baseline, wrong role or old version. Request primary sync is asynchronous; matching target receipt is required.
- `/api/ha/peer-status` is authenticated management observation; `/api/ha` reports advisory role, uncertainty and digest drift. Peer loss and same-role conflicts never imply automatic promotion. `/healthz` is a data-plane readiness signal, not a fencing lease.
- External VIP/LB and independent fencing own packet failover. No cross-node session, quota, runtime evidence or separate API policy-store synchronization. Both nodes must migrate to v2 and independently stage local network/secret settings and match approved shared baseline. No mixed-version fallback.

## Notifications (bell + webhook)

Noteworthy events — new policy-fit suggestions, AI blocks, pool member down, config-sync results, HA peer up/down — surface in the header **bell** and optionally POST to a webhook (Slack/Teams text or generic JSON). Suggestions arrive with a **one-click Apply** (writing the exclusion into the site's policy); nothing auto-applies. State is in-memory (resets on restart). API: `GET /api/notifications` · `POST /api/notifications/{read,dismiss,apply}`.

> **State persistence:** the AI blocklist, learner aggregates, site-map, and notification queue are all in-memory and reset on restart. A JSON-snapshot backer is the clean next step (there's a seam for it); until then, treat these as ephemeral.

## Logs (traffic + WAF events)

The **Logs** tab (between Policies and Setup) shows two live feeds:

- **WAF events** — every rule match: time, site, client, severity, rule ID, phase, URI, message. Filter by free text (IP / path / rule id) and by severity.
- **Access** — every request through the proxy: time, site, client, method, path, and final status (after WAF/AI decisions), colour-coded by status class.

Both update live (3s) with a **pause** toggle for reading, and a text filter. Rings are in-memory and bounded (250 events / 1000 requests); for long-term retention, ship the process logs (structured slog is already emitted) to your SIEM.

## Syslog forwarding to a SIEM (Setup tab)

Forward events to an external SIEM over syslog. Configure host/port, **protocol (UDP / TCP / TCP+TLS)**, **format (RFC 5424 default, or RFC 3164)**, facility, and app-name, then choose which streams to send: **WAF events**, **access log** (higher volume), **audit** (who changed what), and **notifications** (AI blocks, member-down, HA). A **Send test** button emits one message so you can confirm it lands before trusting it.

- **Async + fail-open.** A single background writer owns the connection with a bounded queue and drop-on-full; a slow or unreachable SIEM never blocks the request path or back-pressures the WAF. Reconnects automatically.
- **TLS.** WAF logs can carry URIs, client IPs, and payload fragments — prefer **TCP+TLS** off-box. `tls_skip_verify` is available for private-CA/self-signed collectors.
- **PHI-conservative.** The matched payload fragment is **omitted by default**; include it (truncated to 200 chars) only via the explicit opt-in.
- Messages are structured key=value (`event=waf_match site=… client=… rule_id=… severity=… uri=… msg=…`) for easy SIEM parsing.

Defaults: WAF + audit + notifications on, access log off, payload omitted, TCP+TLS on :6514. API: `POST /api/syslog/test`.

## Users, roles & audit (Users tab)





Multi-user access with role-based permissions, layered on the break-glass startup token (which always works as admin so you can't lock yourself out).

- **Roles:** `admin` (manage users + everything), `operator` (edit config/pools/policies), `reviewer` (apply page policies, profiles & learned suggestions — but not edit global config or users), `viewer` (read-only).
- **Login** swaps the console's bearer to a session token (12h, in-memory — re-login after a restart). Endpoints are role-gated server-side, not just in the UI.
- **Passwords** are stored as **PBKDF2-HMAC-SHA256** (210k iterations, per-user salt) — the correct form of the salted-hash idea, brute-force resistant, stdlib-only. Hashes are masked on read and managed only via the user endpoints (a general config save never touches them).
- **Audit trail** records who did what (logins, config applies, user changes, policy/profile applies) in an in-memory ring, shown in the tab.

> In-memory: sessions and the audit ring reset on restart. Users themselves persist (they live in `config.json`, `0600`). A JSON-snapshot backer for sessions/audit is the clean next step.

API: `POST /api/login` · `POST /api/logout` · `GET /api/whoami` · `GET /api/users` · `POST /api/users/{create,update,password,delete}` · `GET /api/audit`.

## Signed self-update (Setup tab)

Update the running binary (and shipped assets) from a **cryptographically signed** package, built on the shared `sigupdate` engine (`internal/sigupdate/`, copied unchanged from the Signed Update & Publishing Standard).

**Trust model:** the publisher signs packages with an RSA private key held **offline**; the build embeds only the **public** key and verifies. Verification (RSA PKCS#1 v1.5 / SHA-256 over `manifest.json`) happens **before** the manifest is parsed, with per-file SHA-256 checksums and strict path-safety (no absolute paths, no `..`, allow-listed names/extensions). A stolen admin session cannot forge an update — without the private key, nothing installs. If no key is baked in, the whole subsystem is **disabled and 404s** (fail-safe).

**Flow:** upload a `.wafupdate` package (or pull from a signed online catalog if `CatalogURL` is set) → it's verified and **staged** (nothing written) → review the version/notes/file list → **Install** (atomic per-file writes, previous versions backed up) → **Restart** into the new binary (drains first). One-click **Rollback** restores the backup. Admin-only, localhost-only.

**Enabling:** set `PublisherKeyPEM` in `update.go` before `go build`, or point `WAF_PUBLISHER_KEY_FILE` at the public-key PEM at runtime; optionally set `CatalogURL` / `WAF_UPDATE_CATALOG_URL`. Sign packages with the standard's `make-update.sh` (RSA/SHA-256). Run `go test ./...` — the verifier's test vectors are the proof it interoperates.

Endpoints (all admin+localhost, 404 when disabled): `GET /api/update/status` · `GET /api/update/catalog` · `POST /api/update/{stage,download,install,discard,rollback,restart}`.

## Console: single-file vs component build




The shipping console is embedded in the binary as `static/admin.html` plus `static/theme.css` — no external CDN or runtime build step is required, so it remains suitable for an air-gapped management segment. The theme stylesheet is served same-origin at `/theme.css` under the console CSP. The obsolete non-shipping Preact migration scaffold has been removed; there is now one authoritative Console source tree.

## Admin API

`GET /api/status` · `GET|PUT /api/config` · `POST /api/reload` · `GET /api/matches` · `GET /api/pools` · `GET /api/sitemap` · `POST /api/crawl` · `POST /api/sitemap/clear`. Bearer token, constant-time compare; engine modes allow-listed before SecLang interpolation; config persisted `0600` via atomic rename. Keep the admin listener on loopback (`ssh -L 9090:127.0.0.1:9090 waf-box`).

## systemd

```ini
[Unit]
Description=Coraza WAF reverse proxy
After=network-online.target
Wants=network-online.target

[Service]
User=waf
Group=waf
Environment=WAF_ADMIN_TOKEN=change-me
ExecStart=/usr/local/bin/waf-proxy -config /etc/waf/config.json -admin 127.0.0.1:9090
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/etc/waf /var/log/waf
PrivateTmp=true
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
```

## Smoke tests

```bash
# two backends, one pool — watch requests spread across members on the Pools tab
curl -sk https://waf-box/ -H 'Host: blog.example.com' -o /dev/null -w '%{http_code}\n'
# kill web2, confirm the monitor marks it down and traffic shifts to web1
curl -sk 'https://waf-box/?q=<script>alert(1)</script>' -H 'Host: blog.example.com'  # matches feed
```
## Security scanning & verification

The build gate (`./build.sh`) runs `go mod tidy`, `go vet`, and `go test`. The
checks below go further and are what a release should be held to. Results shown
are from the 2026-08-21 scan of the pre-PKI tree and the 2026-08-24 scan of `76ee868`.

### Static analysis

```bash
go vet ./...                                   # clean
gofmt -l .                                     # style only; see note below
staticcheck ./...                              # honnef.co/go/tools/cmd/staticcheck
golangci-lint run ./...
gosec -severity=low -confidence=low ./...      # github.com/securego/gosec/v2
go mod verify                                  # all modules verified
for f in *.sh benchmark/*.sh; do bash -n "$f"; done  # all release/build scripts syntax-clean
node --check <inline JS from static/admin.html>
```

`go vet` is clean in the external Coraza-stub verification harness. The inherited release-script CRLF/EOF failures have now been repaired: all top-level shell scripts plus `benchmark/build.sh` are LF-normalized, executable, and pass `bash -n`. `release_scripts_test.go` keeps both the line-ending and syntax gates in the repository. The source is now pinned to Coraza v3.7.0 / Go 1.25.0. Real Coraza v3.7.0 and real libvectorscan execution remain release gates on a host with the required toolchain/dependencies; stub/ABI-only gates are not treated as substitutes.

`staticcheck` reports two unused functions
(`ipmanage.go:282`, `profiles.go:410`). `golangci-lint` adds 17 unchecked-error
findings, all `Close()`/`Remove()` in cleanup paths. `gofmt -l` lists ten files
because the codebase uses a deliberately compact single-line style; this is
cosmetic and is not enforced by the build.

**gosec triaged baseline — 27 findings, 8 rated HIGH, none exploitable.** Do not
"fix" these without reading the code first:

| Rule | Location | Why it is not a defect |
|---|---|---|
| G115 ×3 | `pool.go:95`, `pool.go:107`, `users.go:101` | Conversions on a guarded non-empty slice length, a modulo result provably below its divisor, and the PBKDF2 block counter. None can overflow. |
| G404 ×2 | `pool.go:97`, `ai.go:501` | `math/rand` chooses a random pool member and the AI sample rate. Neither is a security decision. |
| G402 | `syslog.go:171` | This is the documented `tls_skip_verify` option for private-CA/self-signed SIEM collectors. Accepted risk, operator-selected. |
| G702 / G703 | `internal/sigupdate` | Taint warnings on the update path-safety logic that the package's own tests already cover. |
| G204 | `ipmanage.go:297` | `exec.Command("ip", …)` runs without a shell; the address passes `net.ParseIP` and the interface is resolved against `net.Interfaces()`. |

**Dependency vulnerability scanning is not covered by the above.** `go mod
verify` proves only that modules match their recorded checksums. Run

```bash
govulncheck ./...
```

on a host that can reach `vuln.go.dev`; it needs that service and fails closed
where egress is restricted. Treat a release as unscanned until this passes.

### Dynamic analysis

Build with the race detector and exercise the running proxy rather than only
its unit tests:

```bash
go test -race -count=1 ./...
go build -race -o /tmp/waf-proxy-race .
GORACE="halt_on_error=0 log_path=/tmp/race" WAF_ADMIN_TOKEN=… \
  /tmp/waf-proxy-race -config /tmp/test-config.json -admin 127.0.0.1:19090
```

Point the site at a throwaway backend on a loopback address **other than** the
admin address — the startup check refuses to run the console and a data-plane
listener on the same IP, and that refusal is itself worth confirming.

Verified behaviours, all passing:

- **No data races or panics** under ~1,440 concurrent requests across 8 workers
  while five live config Applies swapped the runtime mid-traffic.
- **Admin API** returns 401 unauthenticated and with a wrong token on
  `/api/config`, `/api/users`, `/api/audit`, and `/api/ai/blocklist`.
- **Signed update fails safe**: `/api/update/status` returns 404 when no
  publisher key is compiled in.
- **Host routing**: 421 for an undeclared Host and for a missing Host header.
- **WAF enforcement**: SQLi and XSS blocked in both query string and POST body.
- **Draft versus Apply**: a draft save leaves the live runtime untouched, and a
  hostname that exists only in the draft does not serve traffic.
- **Graceful drain**: `SIGTERM` holds `/healthz` at 503 for `WAF_DRAIN_SECONDS`
  before listeners close, then exits cleanly.
- **Request smuggling (CL.TE)**: no desync. The pipelined request appears in the
  WAF's own access log, so it is inspected rather than tunnelled past.
- **Header/URL/method abuse**: oversized headers and URLs, null bytes, CRLF
  injection attempts, and unknown methods are handled without error.
- **X-Forwarded-For spoofing is neutralised**: with no trusted proxies configured,
  client-supplied forwarding headers are ignored and replaced with the immediate
  TCP peer before the request reaches the backend.
- **Trusted upstream proxies are resolved globally**: set
  `trusted_proxy_cidrs` at the config root (or use **Setup / AI → Trusted
  upstream proxy CIDRs**). Only an immediate peer in those networks may supply
  `X-Forwarded-For`; the chain is walked right-to-left and stops at the first
  untrusted hop. A malformed or oversized chain falls back to the TCP peer.
- **One client identity is used everywhere**: Coraza, `ip_hash`, access logs,
  syslog, learner client counts, AI enforcement, `X-Forwarded-For`, and
  `X-Real-IP` all receive the same resolved address.

Trust only CIDRs owned by the CDN or load balancer directly connected to the
WAF. For a single proxy, use a host prefix such as `192.0.2.10/32`; leaving the
list empty preserves edge-deployment behavior and never trusts inbound XFF.

### Fuzzing the certificate parsers

`pki.go` parses operator-supplied CA bundles and CRLs, which is the largest
untrusted-input surface in the tree. Fuzz targets for `parseCRLFile`,
`appendCABundle`, and `validateBackendServerName` were run for the 2026-08-24
scan — roughly 488,000 executions in total, with no crash, panic, or hang. The
targets are not committed; recreate them as `FuzzX` functions in `package main`
and run:

```bash
go test -run=XXX -fuzz=FuzzParseCRLFile -fuzztime=40s .
```

Making these permanent is cheap and worthwhile: they cover the code paths that
consume bytes the proxy did not produce.

When scanning with a reduced ruleset instead of full CRS, remember that CRS
supplies the transformations: a rule written as `@contains ../` will miss
`%2e%2e%2f` without `t:urlDecodeUni`. A miss under a hand-written test ruleset
is usually the ruleset, not the engine.


## Data-plane performance: P0-A response copy path

P0-A removes a steady-state response-copy allocation from the standard-library
reverse proxy. `buildProxy` now supplies a shared fixed 32 KiB
`httputil.BufferPool`, backed by `sync.Pool` of fixed arrays, and leaves
`FlushInterval` at zero for ordinary responses. Go's reverse proxy still selects
immediate flushing for recognized streaming responses (for example SSE); normal
responses no longer opt into a periodic timer/mutex flush writer. The buffer-pool
component benchmark in the offline harness measured about 10.90 ns/op with
0 B/op and 0 allocs/op for Get/Put. This is a component result, not end-to-end
Coraza throughput.

## Data-plane performance: P0-B load-balancer hot path

P0-B removes the remaining per-request load-balancer allocation pair identified
behind the reverse proxy. Pool selection no longer materializes a temporary
`healthyMembers()` slice. Round-robin, least-connections, IP-hash, and random
selection scan the immutable member list directly, preserve health filtering and
all-down fail-open behavior, and allocate zero bytes in the component benchmark.

The selected member is also no longer passed from `Rewrite` to `lbTransport`
through `context.WithValue`. Backend selection now happens inside `lbTransport`,
where the chosen member pointer stays local for active-request accounting until
the response body closes. The transport applies the configured member's
scheme/host immediately before the standard `http.Transport`, while preserving
the original path/query and the site's `preserve_host` behavior. `Rewrite`
continues to own trusted forwarded-header construction.

On the offline AMD EPYC 9V74 harness with an 8-member healthy pool, the previous
selector measured about 42–48 ns/op with 64 B/op and 1 alloc/op depending on the
LB method. P0-B measured roughly 12–28 ns/op with 0 B/op and 0 allocs/op. The
removed request-context handoff independently measured about 32 ns/op, 48 B/op,
and 1 alloc/op in the pre-P0-B tree. These are component benchmarks, not
end-to-end Coraza or network throughput claims.

## Data-plane performance: P0-C bounded observation plane

P0-C removes passive discovery/learning bookkeeping from the synchronous WAF
request path. Host observation, live sitemap updates, learner request/rule
accounting, and request-shape signals now enter one bounded in-memory observation
queue with a non-blocking send. A background worker owns the existing store
updates. Queue saturation is deliberately fail-open for traffic: the observation
is dropped and counted rather than making an HTTP request wait for telemetry.

The queue defaults to 8,192 events. `/api/metrics` now includes an additive
`observations` object with current depth/capacity, processed count, dropped count,
and whether the plane is accepting new events. Drop warnings are aggregated by
the background worker rather than emitted once per dropped event. During graceful
shutdown, listeners are stopped first, accepted observations are drained, and only
then is the final sitemap snapshot persisted. Startup also restores the saved
sitemap before exposing data-plane listeners, avoiding early live observations
being overwritten by a later load.

The live passive-field merge used by `signalStore` was also split from the more
general crawl merge. Repeated request fields are now merged in place instead of
copying the entire field slice, building a temporary map, and constructing string
keys on every request; only genuinely new fields grow the slice.

Offline component benchmarks on the AMD EPYC 9V74 harness:

- original pre-P0-C synchronous request observation (sitemap + learner + signals):
  roughly 2.56–2.63 µs/op, 1,664 B/op, 24 allocs/op;
- the same stores after the live-field merge improvement, if called synchronously:
  roughly 443–445 ns/op, 48 B/op, 3 allocs/op;
- actual P0-C request-path enqueue: roughly 35–36 ns/op, 0 B/op, 0 allocs/op;
- host observation before P0-C: roughly 213–229 ns/op, 48 B/op, 2 allocs/op;
- P0-C host enqueue: roughly 36–38 ns/op, 0 B/op, 0 allocs/op.

Under the harness's parallel benchmark, the optimized stores called directly were
about 0.52–0.66 µs/op with 48 B/op and 3 allocs/op, while the bounded enqueue was
about 0.13–0.15 µs/op with zero allocations. These are component measurements,
not end-to-end Coraza/network throughput claims. The worker intentionally keeps
telemetry eventual: admin discovery/learner views may lag live traffic by the
queue processing interval, and overload may drop observations rather than affect
WAF availability.


## Data-plane performance: P0-D bounded match-log aggregation

P0-D removes the synchronous structured `slog.Warn` call from Coraza's matched-rule
callback. Match enforcement, the in-memory match ring, syslog forwarding, AI match
handling, and learner observation semantics remain unchanged; only the human-oriented
process log moves to a bounded background plane.

The match-log plane uses an 8,192-event non-blocking queue. Events aggregate for five
seconds by `site + rule_id + client`, with at most 1,024 active groups per window. Queue
or group saturation drops logging telemetry rather than delaying a WAF request. The
`/api/metrics` response exposes `match_logging` queue depth/capacity, total/queue/group
drops, processed events, emitted summaries, active/max groups, and accepting state.

Each summary carries one representative URI/message/matched-data sample plus a count and
first/last-seen timestamps. Only the process-log sample is bounded (URI/message 1 KiB,
matched data 2 KiB); the existing match ring and syslog forwarding retain their original
records. Drop telemetry is itself summarized at most once per flush interval.

AMD EPYC 9V74 component benchmark in the external Coraza-stub harness:

- successful P0-D enqueue: roughly 39.7–42.7 ns/op, 0 B/op, 0 allocs/op;
- old per-match JSON `slog.Warn` to `io.Discard`: roughly 1.45–1.51 µs/op,
  232 B/op, 8 allocs/op.

These are component measurements, not end-to-end Coraza throughput claims. Real Coraza v3.7.0 integration/load validation is still required before production release.

## Data-plane performance: P1 response inspection + backend connection pools

P1 makes two previously fixed data-plane choices explicit configuration.

### Response-body inspection policy

Each named WAF policy now accepts:

```json
{
  "response_body_inspection": "inherit",
  "response_body_limit": 0
}
```

`response_body_inspection` is `inherit`, `on`, or `off` (legacy empty string is
also treated as inherit). The override is appended after the policy's SecLang
file, so `on`/`off` can override the shipped `SecResponseBodyAccess` setting
without exposing raw SecLang through the admin API. `response_body_limit` is an
optional byte limit; zero leaves the rules-file value unchanged. Existing
configs therefore retain their prior response-inspection behavior until an
operator explicitly selects a policy override.

Response-body inspection remains a security/performance tradeoff rather than a
global performance switch. Keep it enabled for sites whose outbound content
needs WAF response rules; use a dedicated site/policy with inspection disabled
for static/download/API workloads where those response checks are not required.
The shipping admin console exposes both settings under **Policies**.

### Backend Transport / connection-pool tuning

Each pool now accepts a `transport` object:

```json
{
  "transport": {
    "max_idle_conns": 2048,
    "max_idle_conns_per_host": 256,
    "max_conns_per_host": 0,
    "idle_conn_timeout_sec": 90,
    "dial_timeout_sec": 5,
    "keep_alive_sec": 30
  }
}
```

Zero means the tuned default for every field except `max_conns_per_host`, where
zero deliberately means unlimited (the Go `http.Transport` behavior). Legacy
pool configs that omit `transport` automatically receive the tuned effective
defaults: 2,048 total idle connections, 256 idle connections per backend host,
unlimited total connections per host, a 90-second idle timeout, 5-second dial
timeout, and 30-second TCP keepalive. `backend_timeout_sec` continues to control
the response-header timeout.

The backend `http.Transport` is now **pool-scoped rather than site-scoped**.
Multiple sites that reference the same pool therefore share one backend
connection pool instead of maintaining duplicate keepalive pools. Runtime
replacement and shutdown call `CloseIdleConnections()` on the retired pool
transports; health-monitor transports also close idle connections when their
monitor goroutine exits. Active requests are not interrupted by this cleanup.

`GET /api/pools` now reports the effective transport settings so operators can
confirm which values are actually live. The production console exposes the
connection-pool settings under **Pools & Nodes**. These settings are sizing
controls, not a throughput guarantee: HTTP/2 multiplexing, backend response
latency, upstream connection limits, NAT/conntrack, TLS, and kernel/NIC behavior
still determine real capacity.

## Performance baseline tool: `wafbench`

The repository now includes a repeatable benchmark harness under `cmd/wafbench`.
It is designed for low-production-traffic environments where real traffic is not
large enough to reveal whether the next data-plane optimization should target
Coraza/CRS inspection or the L3/L4 path.

Build it separately from the production WAF binary:

```bash
./benchmark/build.sh
# or: go build -o ./bin/wafbench ./cmd/wafbench
```

The tool provides six commands:

- `backend` — deterministic local HTTP backend with a fixed response size;
- `http` — full running-waf load test with clean GET, 1/16/64/256 KiB JSON,
  SQLi, XSS, and traversal workloads;
- `coraza` — direct Coraza/CRS transactions with no NIC/TCP/TLS/reverse-proxy
  or backend cost, with optional CPU/heap pprof output and response-inspection
  on/off overrides;
- `l4` — legal TCP connect/close or TLS-handshake pressure for connection-rate,
  softirq and PPS baselining (no raw packet spoofing/flooding);
- `compare` — compares JSON HTTP + Coraza results and optional L4 results. The
  sizing heuristic uses clean traffic only for the Coraza-share median and
  surfaces whether regex acceleration, XDP, or more profiling is the stronger
  next experiment.
- `certify` — binds real full-proxy benchmark JSON to an explicit approved
  performance target, records evidence hashes and comparability checks, and
  keeps certification `NOT_RUN` when targets or required runtime evidence are
  absent. VectorScan certification additionally requires the real Phase 1
  zero-false-negative report.

Linux runs can add `--pid <waf-proxy-pid>` to measure WAF process CPU/RSS and
CPU microseconds per operation, plus `--iface <nic>` for RX/TX Mbps and PPS.
The load generator also reports its own CPU so a generator-limited run is not
mistaken for a WAF ceiling. JSON result files include CPU model, kernel, Go
version, architecture, and CPU count for repeatability.

See [`benchmark/README.md`](benchmark/README.md) for the exact baseline flow,
response-inspection comparisons, 1/4/8-core matrix, pprof commands, and the
XDP-vs-regex interpretation rules.


## P2 non-XDP/VectorScan hardening

This slice closes the remaining low-risk performance/release debt that does not depend on
choosing XDP or a regex accelerator.

### AI lazy capture and queue hardening

AI-enabled sites still preserve the rule that a Coraza match can be analyzed even when the
clean-request sample rate is zero. The request path no longer eagerly builds a full
`analysisJob` for every AI-enabled request, though. It now registers a lightweight live
request pointer keyed by `{client, URI}` while the WAF runs. Header filtering/redaction, query
redaction, body-prefix attachment, timestamping, and `analysisJob` construction happen only
when Coraza actually matches or when the request was pre-selected by the clean-traffic sample.
The pending key is a small struct rather than a concatenated string, removing the prior key
allocation.

AI queue saturation is still fail-open, but repeated drops no longer perform one synchronous
warning log per request. Drops are counted and the warning is rate-limited to at most once per
five seconds. `GET /api/metrics` exposes `ai_queue` depth, physical capacity, configured logical
limit, cumulative enqueued count, and cumulative dropped count. AI workers reuse a ticker
instead of allocating `time.After` timers in their polling loop.

For AI `block` mode, the dynamic blocklist is also published as an immutable atomic snapshot.
The request path performs an atomic load plus map lookup and never takes the blocklist write
mutex; add/unblock/expiry cleanup use copy-on-write under the update mutex. Expired entries are
ignored immediately by reads and pruned by the janitor off the request path. In the component
benchmark, an active-block lookup under 8/32-way parallelism measured about 22/21 ns/op versus
about 93/115 ns/op for the former mutex-protected lookup.

On the AMD EPYC 9V74 external stub harness, the unsampled/no-match AI wrapper path measured
about **169–175 ns/op, 0 B/op, 0 allocs/op**, versus the pre-lazy eager-capture model at about
**1.49–1.55 µs/op, 848 B/op, 17 allocs/op**. These are component measurements, not LLM or
end-to-end Coraza throughput claims.

### ResponseWriter correctness

The remaining `statusRecorder` now suppresses duplicate `WriteHeader` calls instead of
forwarding later status codes to the underlying writer. Implicit `Write` records HTTP 200 when
no explicit status was set. `Unwrap()` remains in place so `http.ResponseController` can reach
optional capabilities such as `Hijacker`.

### Release scripts

`build.sh`, `install.sh`, `setup-interfaces.sh`, `uninstall.sh`, `upgrade.sh`,
`waf-doctor.sh`, and `benchmark/build.sh` are LF-normalized and executable. All pass `bash -n`.
A repository test now fails if carriage returns reappear, executable mode is lost, or Bash
syntax regresses. This resolves the inherited installer EOF/CRLF release blocker documented by
P0-B through P1.

### Access-ring sharding decision

A 16-shard prototype was benchmarked before changing production code and was rejected. The
current fixed circular ring is ~9.5–10.2 ns/op serial; under the test host it was ~26–36 ns/op
at 8-way parallelism and ~43–49 ns/op at 32-way parallelism. The sharded prototype regressed to
~14.6–15.1 ns/op serial, ~42 ns/op at 8-way and ~61 ns/op at 32-way because the global sequence
atomic plus shard lock cost more than the existing short critical section. Production therefore
keeps the simpler fixed ring until a real profile proves it is a bottleneck.

## TLS acceleration frontend (C1-C3)

`tls_acceleration` is optional and defaults to `mode: "go"`, preserving the
existing Go `crypto/tls` path. `mode: "frontend"` moves public TLS termination
to the companion `waf-tlsfront`, which renders and supervises NGINX/OpenSSL and
forwards decrypted HTTP over private Unix-domain sockets back to waf-proxy.
Coraza, policy evaluation, backend selection, and logging remain in waf-proxy.

```json
"tls_acceleration": {
  "mode": "frontend",
  "ktls": "auto",
  "qat": "auto",
  "worker_processes": 0,
  "worker_connections": 4096,
  "http2": true
}
```

`ktls` and `qat` accept `off`, `auto`, or `required`. `auto` safely falls back
to ordinary OpenSSL software TLS when the capability is absent; `required`
rejects Apply during preflight instead of silently degrading. QAT uses the
OpenSSL 3 `qatprovider` path and also loads the default provider. Real QAT
hardware/provider validation remains deployment-specific and is not claimed by
this package.

HTTP/2 syntax is selected from the detected NGINX version. NGINX 1.25.1 and
newer receive the modern `listen ... ssl;` plus `http2 on;` form; older NGINX
receives the compatible legacy `listen ... ssl http2;` form. This keeps one
package compatible with both generations while avoiding the deprecation warning
on current NGINX.

The public client cannot supply trusted forwarding metadata: the frontend
clears Internet-provided forwarding headers, writes private client IP/port/proto
headers itself, and waf-proxy accepts those headers only on its private Unix
listener. Before switching modes, waf-proxy performs host capability checks and
an `nginx -t` preflight, then publishes the live control file consumed by the
companion. The Setup tab exposes configuration and live probe/resolution state.



## External HSM / PKCS#11 TLS keys — Phase 5 Slice G

The built-in Go TLS listener can keep a site's private key inside an external
PKCS#11 token/HSM. The certificate chain remains a normal PEM file, while the
private key is represented by a Go `crypto.Signer` backed by an exact PKCS#11
slot/token + key label/ID lookup. The WAF never exports or persists HSM private
key material.

PKCS#11 is an explicit build capability. To build an HSM-capable Coraza-only
binary without requiring VectorScan:

```bash
WAF_VECTORSCAN=off WAF_HSM_PKCS11=required ./build.sh
```

To combine native VectorScan and PKCS#11:

```bash
WAF_VECTORSCAN=required WAF_HSM_PKCS11=required ./build.sh
```

`WAF_HSM_PKCS11=off` is the default so the pre-existing portable Coraza build
remains CGO-free. `auto` enables the provider only when Linux + a CGO compiler
are available. The PKCS#11 module itself is loaded at runtime with `dlopen`; it
must be an absolute, regular, non-symlink, root-owned file under an approved
`hsm.allowed_module_dirs` tree, with no group/world write permission.

Example site configuration:

```json
{
  "hsm": {
    "allowed_module_dirs": ["/usr/lib", "/usr/local/lib", "/opt/vendor"]
  },
  "tls_acceleration": {"mode": "go"},
  "sites": [{
    "name": "payments",
    "listen": ":443",
    "hostnames": ["payments.example.com"],
    "tls_cert": "/etc/waf/certs/payments-chain.pem",
    "tls_key": "",
    "tls_key_provider": {
      "provider": "pkcs11",
      "module_path": "/opt/vendor/lib/libpkcs11.so",
      "slot_id": 7,
      "token_label": "prod-token",
      "key_label": "waf-tls",
      "key_id": "01",
      "pin_secret_ref": "file:/run/secrets/waf-hsm-pin"
    }
  }]
}
```

`pin_secret_ref` accepts only `env:NAME` or `file:/absolute/path`; inline PINs
are rejected. File-backed PINs must be regular, non-symlink files with no
group/world permissions and are preferred over environment secrets for
production. Admin config responses redact the secret reference, HSM audit
records contain only provider / slot / key reference / operation / result, and
qualification reports intentionally omit the PIN, secret reference, module
path, and token label.

HSM-backed sites cannot also configure `tls_key`. There is **no automatic
filesystem-key fallback**. The external NGINX/OpenSSL TLS frontend is also
rejected for HSM-backed sites; use `tls_acceleration.mode=go` so TLS handshakes
call the HSM-backed `crypto.Signer` directly. Apply verifies the certificate
public key by signing and verifying a challenge before runtime swap. HSM
initialization, login, key lookup, certificate association, or signing failure
therefore fails closed.

Runtime health is available at `GET /api/hsm/status`; restricted audit evidence
is available at `GET /api/hsm/audit`. SoftHSM and real-vendor qualification
instructions live in `qualification/hsm/`. A SoftHSM PASS proves the software
PKCS#11 path only and must never be promoted to vendor-HSM qualification.

## VectorScan Learning Accelerator — 2026-09-04

The optional VectorScan path is a **learning accelerator**, not a replacement WAF engine. Coraza (v3.8.1) remains authoritative. Eligible standalone positive `@rx` rules are conservatively grouped only when the request data source and transformation semantics can be reproduced exactly; unsupported rules remain `CORAZA_ONLY`. Initial supported sources are `REQUEST_URI`, `REQUEST_FILENAME`, `REQUEST_METHOD`, `REQUEST_PROTOCOL`, and fixed-name `REQUEST_HEADERS:name`, with explicit `t:none` and optional `t:lowercase`. Chains, negated regex, aggregate/multi-variable selectors, ARGS/body rules, and unsupported transforms are not accelerated.

Each group moves through `LEARNING -> VALIDATED -> ACCELERATED`. Learning compares VectorScan candidates with the transaction-final `tx.MatchedRules()` set after Coraza `ProcessLogging()`. The wrapper uses Coraza v3.7's context-aware transaction creation so concurrent HTTP/2 requests are correlated by request context rather than client/URI heuristics. A false negative or native scan error immediately puts that group into `FAILSAFE`; Coraza-only processing continues. While accelerated, no-hit groups are periodically fully verified according to `verification_sample_rate`. Rule/adapter/Coraza/native-version fingerprints invalidate stale learning state automatically.

Config:

```json
{
  "vector_acceleration": {
    "mode": "off",
    "state_path": "/var/lib/waf-proxy/vector-learning.json",
    "min_samples": 100000,
    "min_coraza_matches": 10,
    "min_learning_sec": 3600,
    "verification_sample_rate": 0.01
  }
}
```

`mode` is `off`, `auto`, or `required`. `auto` falls back to Coraza-only if libhs is unavailable; `required` fails the runtime build if native VectorScan is missing. `/api/vector-acceleration` and `/api/metrics.vector_acceleration` expose group state, samples, Coraza matches, false negatives, skips and scan errors. Reviewer-or-higher can reset a site from FAILSAFE back to Learning through `POST /api/vector-acceleration/reset`.

Build policy is controlled by `WAF_VECTORSCAN=off|auto|required`. Coraza v3.7.0 declares Go 1.25.0, and `build.sh` now checks the installed local toolchain with `GOTOOLCHAIN=local` so an old host is rejected deterministically instead of triggering an implicit toolchain download. `qualify-release-host.sh --preflight` checks the release-host prerequisites and real VectorScan provenance; exit code 3 means **BLOCKED**, not a WAF correctness failure. `--core` then runs the required native build/test/race path, the real-Coraza DetectionOnly+nolog `MatchedRules()` gate, and a native multi-pattern compile/scan semantic gate. Historical earlier-baseline evidence includes portable Coraza-API-stub regression/vet/race and a native libhs ABI compile/vet/race gate. The exact current Phase 3 source baseline has **not** rerun the canonical Go 1.25 suite on this packaging host because only Go 1.23.2 is installed. **Real Go 1.25 + Coraza v3.7.0 execution and real libvectorscan matching remain NOT_RUN until `--core` passes on a qualified release/target host**; historical stub/ABI evidence is not current-baseline or production qualification evidence.

## Operator diagnostics and Phase 1 qualification — 2026-09-13

`wafctl` is the installed operator/support CLI. API-oriented commands use the authenticated admin API; local commands such as `coverage analyze`, local support collection, and release-signature verification operate on local files/tools and do not imply an admin-API call.

```bash
wafctl doctor
wafctl debug capture --tenant SITE --duration 5m
wafctl debug list --tenant SITE
wafctl debug export --tenant SITE --transaction-id ID --output incident.zip
wafctl debug stop --tenant SITE
wafctl support bundle --output waf-support.zip
```

Debug capture is disabled by default. When enabled for one site, the WAF generates a transaction ID and correlates request/response metadata, TLS, selected upstream/LB evidence, Coraza's final `MatchedRules()` and any VectorScan candidate/FN evidence. Request/response bodies are not captured by this path; only an allow-listed request-header subset is recorded, sensitive keys are masked, retention is bounded by `WAF_DEBUG_TTL` (default 24h) and `WAF_DEBUG_MAX_ENTRIES` (default 1000), and expired evidence is cleaned periodically. Debug evidence is support-only and never changes a Coraza verdict.

`wafctl support bundle` collects sanitized config/status/metrics, bounded logs when locally readable, runtime/dependency versions, SPDX-formatted SBOM evidence and optional exact-transaction incident evidence. It writes a manifest and SHA-256 list and rejects obvious secret/private-key material.

The real Phase 1 differential runner is:

```bash
./run-phase1-qualification.sh --rules /etc/waf/coraza.conf \
  --corpus qualification/corpus/default.jsonl \
  --output phase1-qualification.json
```

It must run with Go >=1.25 and real `libvectorscan`/libhs. It executes real Coraza in DetectionOnly and the actual native VectorScan scanner, compares only currently eligible accelerated rules, and requires zero observed false negatives plus sufficient eligible-match evidence. Exit 3 is BLOCKED/NOT_RUN; it is never a PASS substitute.

### CRS VectorScan coverage analysis

The operator CLI can inspect a Coraza/OWASP CRS configuration without enabling acceleration:

```bash
wafctl coverage analyze --rules /etc/waf/coraza.conf \
  --report phase2-coverage-report-v2.json \
  --inventory coverage-inventory.json
```

The report is conservative and mirrors the current VectorScan runtime classifier. `ELIGIBLE` is capability inventory only; it does **not** promote a rule to LEARNING, VALIDATED or ACCELERATED. Real Coraza/VectorScan differential qualification with zero observed false negatives remains mandatory.

## Phase 3 release hardening

Release engineering treats provenance and packaging as security controls. The source ZIP builder now identifies its output only as `SOURCE_ARCHIVE`; portable/native **binary** identity is recorded only for actual binaries produced by `build.sh`. Source releases generate schema-v2 `RELEASE_EVIDENCE.json`, `PROVENANCE.json`, SPDX 2.3 and CycloneDX 1.5 SBOMs, a complete source SHA-256 manifest, and deterministic metadata when `SOURCE_DATE_EPOCH` is supplied. `release-security-scan.sh` records source-bound `govulncheck` PASS/FAIL/BLOCKED/NOT_RUN evidence; missing prerequisites are never converted to PASS. The artifact verifier requires complete source/release manifests, provenance cross-digests, SBOM↔`go.mod` parity, and truthful source-artifact identity. Detached minisign signing remains optional; authenticity exists only after `verify-release-signature.sh` or `wafctl release verify-signature` validates the detached signature with an approved public key. Unsigned provenance is integrity-bound metadata, not authenticated producer evidence.


## Enterprise package upgrade / rollback qualification — Distribution Slice C

The formal `.deb` and `.rpm` paths now share one package-lifecycle qualification
harness under `packaging/qualification/`. The runner is non-mutating by default;
real execution requires root on a dedicated disposable host plus the exact
`I_UNDERSTAND_THIS_MUTATES_A_DEDICATED_HOST` acknowledgement. It does not call
`apt`, `dnf`, `yum`, `curl`, or `wget`, so lifecycle qualification preserves the
offline-safe distribution contract.

Version N, N+1 and an optional intentional-failure package are bound into the
JSON evidence by native package metadata and SHA-256. A real run verifies local
configuration bytes, the generated admin secret, `/var/lib/waf-proxy` state and
service active-state across upgrade, failed upgrade/recovery and rollback. The
secret is compared only in memory and neither its value nor a digest is written
to evidence. Changed packaged defaults can exercise `.dpkg-dist` or `.rpmnew`;
`.dpkg-old` / `.rpmsave` are recorded only when the native package manager emits
them.

`build-lifecycle-fixtures.sh` can create deterministic semantic fixtures using
`/bin/true`. A fixture or preflight PASS proves packaging mechanics only. Real
package-manager execution and the Slice D clean-host distro matrix remain
separate gates.

## Clean-host distribution qualification — Distribution Slice D

The formal DEB/RPM distribution paths now include a dedicated clean-machine
acceptance harness under `packaging/cleanhost/`. It is **not** a container or
source-install smoke test. A PASS requires a real dedicated host matching one of
these exact targets: Debian 12, Ubuntu 22.04/24.04, RHEL 9, Rocky 9, AlmaLinux 9,
or Oracle Linux 9. RHEL-family runs additionally require SELinux `Enforcing`.

The runner uses only local packages and a local approved CRS directory. It never
calls apt/dnf/yum/curl/wget/git. It validates fresh-install no-autostart, explicit
CRS provisioning, `waf-doctor --check`, explicit systemd start, `/healthz`,
break-glass authenticated admin API access, real reverse-proxy traffic, Version
N→N+1 upgrade preservation, and non-purge package removal with persistent state
retained. Preflight/source/container results remain `NOT_RUN` and cannot promote
a distro in the checked-in matrix.

## Project-local DEB/RPM builder — `waf-package`

The repository now has one project-specific packaging entry point:

```bash
./waf-package doctor --format deb
./waf-package deb --version 2026.09.16.1
./waf-package doctor --format rpm
./waf-package rpm --version 2026.09.16.1 --rpm-release 1
```

`./waf-package all` builds the canonical binaries once and packages the exact
same provenance-bound bytes as both DEB and RPM. It reads the Go/Coraza pins
from `go.mod`, forces `GOTOOLCHAIN=local`, runs the existing `build.sh` gates,
and then invokes the existing format-specific builders/verifiers. Missing prerequisites fail closed. Go module access is offline by default and
requires explicit `--allow-module-network`; the utility never bootstraps a Go
toolchain, OS packages, CRS, or native libraries. See `PACKAGING_TOOL.md` for
host requirements and examples.


## API Security Roadmap

API-aware WAF development is documented in `API_SECURITY_ROADMAP.md`,
`API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md`, and the current
`API_SECURITY_CLOSURE_RESULT.md`. API-1 through API-5 are
`IMPLEMENTED_TESTING_DEFERRED`; API-6.1 through API-6.4, API-7.1 through API-7.4, and API-8 GraphQL Security are `IMPLEMENTED_TESTING_DEFERRED`.

The current source includes durable API operation discovery, live typed schema
learning, advisory OpenAI schema review, and durable OpenAPI contract
import/export with parameters, enums, security requirements and expanded live
drift. API-1 → API-2 → API-3 deterministic integration evidence passes, but
repository-root Go 1.25 build/test/race/real-Coraza qualification is still
BLOCKED/NOT_RUN. These API intelligence layers do not block requests or activate
policy; Coraza remains authoritative enforcement.

## API-5 JWT + Identity-aware API Security checkpoint — 2026-09-23

API-5 is implemented in source and remains `IMPLEMENTED_TESTING_DEFERRED`. `identity_api5.go` provides trusted issuer/JWKS verification, verified-claims-only request context, operation-scoped role/scope/tenant/client authorization, DETECT→ENFORCE lifecycle, semantic-change rollback to DETECT, bounded privacy-preserving evidence, and durable `api-identity.json` state. JWKS fetch is HTTPS-only and bounded; unknown-`kid` rotation refresh is serialized and rate-bounded. Raw bearer tokens, unverified claims and JWKS key cache are not persisted. OpenAI has no identity-enforcement authority.

Local evidence: 17 API-5 deterministic test functions PASS; targeted race PASS; `tools/tests/test-api5-source.py` 72 checks PASS; root source-shape PASS for 97 Go files; admin inline JavaScript syntax PASS; and the external-dependency stub harness passes whole-repository `go build ./...`, `go vet ./...`, and all test-binary compilation. These are not substitutes for the canonical Go 1.25 real-dependency gate, which remains `BLOCKED_ENVIRONMENT/NOT_RUN` (`go mod tidy -diff`, build, vet, full tests, full race, real-Coraza). API-6 remains `PLANNED` and has not started.

## API-6.1 Sequence Foundation checkpoint — 2026-09-23

API-6.1 is implemented in source and remains `IMPLEMENTED_TESTING_DEFERRED`. `sequence_api61.go` adds a bounded non-blocking observation queue; `SequenceSession`, `SequenceTransition`, and immutable atomic `SequenceModel` snapshots; API-1 normalized operation nodes; API-5 verified-identity-only correlation; keyed anonymous correlation that never persists raw IP, Cookie, User-Agent, Authorization, JWT, or claim values; TTL/cardinality/history limits; restart persistence in `api-sequence.json` with a separate mode-0600 HMAC key; final shutdown draining; and Reviewer-gated/audited admin visibility. It is visibility-only and cannot block traffic. API-6.2, API-6.3 and API-6.4 are now `IMPLEMENTED_TESTING_DEFERRED`; API-7 remains `PLANNED`.

Executed evidence in this environment: `tools/tests/test-api61-source.py` **PASS (33 checks)**. Deterministic, restart, bounded-state, concurrency and race tests are implemented in `sequence_api61_test.go`, but this host has no Go/gofmt executable, so the API-6.1 Go 1.25 targeted test/race gates are `BLOCKED_ENVIRONMENT/NOT_RUN`, not PASS.


## API-6.2 Workflow Learning checkpoint — 2026-09-24

API-6.2 is implemented in source and remains `IMPLEMENTED_TESTING_DEFERRED`. The slice adds LEARN-only workflow cohorts, transition observation/session counts, frequency-derived confidence, `LEARNING`/`MATURE`/`STALE` cold-start semantics, workflow depth plus entry/terminal operation summaries, idle and absolute session lifetime, bounded workflow/session/transition state, API-5 verified-identity-only cohort input, durable v2 state with API-6.1 v1 migration, and Reviewer-gated/audited read-only workflow visibility. It adds no anomaly verdict, BLOCK/DENY/403 behavior, BOLA verdict, reset/relearn control, or sequence ENFORCE mode.

Executed source evidence: API-6.1 gate **33/33 PASS**, API-6.2 gate **56/56 PASS**, and Admin inline JavaScript syntax **PASS**. Seven targeted API-6.2 Go tests are present, including concurrency/race-relevant, restart/privacy and bounded-resource/adversarial cases. Canonical Go 1.25 targeted/race execution is `BLOCKED_ENVIRONMENT/NOT_RUN`: the local toolchain is Go 1.23.2 while `go.mod` requires Go 1.25.0, and external toolchain/dependency retrieval is unavailable. No stub or downgraded-toolchain evidence is used as qualification. API-6.3 is `IMPLEMENTED_TESTING_DEFERRED`; API-6.4 is `IMPLEMENTED_TESTING_DEFERRED`; API-7.1 through API-7.4 are `IMPLEMENTED_TESTING_DEFERRED`; API-8 remains `PLANNED`.

## API-6.3 Sequence Anomaly Detection checkpoint — 2026-09-24

API-6.3 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It adds DETECT-only bounded evidence for unknown transitions, skipped prerequisites, unexpected entry points, sequence reversals, abnormal repetition and workflow divergence. Mature workflow/sample/session/age/confidence safeguards and persisted exception primitives are applied; `transition probability = 0` alone is never a workflow-divergence verdict. Sequence analytics still cannot block traffic, return 403, or enter ENFORCE. Durable sequence state is v3 with v1/v2 restore compatibility. API-6.4 now implements operator mode controls, exception CRUD, reset/relearn and the full sequence operations console; see the API-6.4 checkpoint below.

Executed evidence: API source gates **69/47/46/72/33/56/45 PASS** for API-1/2 through API-6.3 respectively; OpenAI source contract **16/16 PASS**; package-builder **9/9 PASS**; package-source, root-shape, changed-file gofmt and Admin JavaScript syntax PASS. Go 1.25 targeted/race is `BLOCKED_ENVIRONMENT/NOT_RUN` because only Go 1.23.2 is available and external toolchain/module retrieval is unavailable.


## API-6.4 Sequence Operations + Hardening checkpoint — 2026-09-24

API-6.4 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It adds explicit site-scoped `LEARN` / `DETECT` controls with mature-only DETECT promotion, bounded persisted recent-session summaries, bounded exception create/delete operations, site-scoped reset/relearn that returns to LEARN, Reviewer RBAC + audit, and the full Sequence Operations console. Durable sequence state advances to v4 with v1/v2/v3 restore compatibility. Sequence analytics still cannot BLOCK, DENY, return request-path 403, or enter ENFORCE. API-6 is implementation-complete through API-6.4; API-7.1 Object Locator Discovery is the next `PLANNED` slice.

Executed static/source evidence: API gates **69/47/46/72/33/56/45/58 PASS** from API-1/2 through API-6.4; OpenAI source contract **16/16 PASS** plus isolated OpenAI/secretref tests PASS; package-builder **9/9 PASS**; root Go shape **105 files PASS**; Admin JavaScript syntax, shell syntax and changed-file gofmt PASS. Canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain/module retrieval is unavailable.


## API-7.1 Object Locator Discovery checkpoint — 2026-09-24

API-7.1 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It adds bounded `ObjectLocator` discovery from API-1 normalized path parameters, API-2 typed path/query/body evidence, matched API-3 OpenAPI contracts, and explicit Reviewer-gated operator INCLUDE/SUPPRESS configuration. Locators are keyed by normalized API-1 operation ID plus location/field; raw object values are transient only and durable value evidence is bounded HMAC-SHA256 fingerprint data protected by a separate mode-0600 key. Client-supplied ownership/tenant headers are not authority, and GraphQL `variables.*` discovery is deferred to API-8.

API-7.1 has no identity/object relationship verdict, tenant-boundary verdict, `BOLA_CANDIDATE`, ownership verdict, BLOCK/DENY/403 path, or ENFORCE authority. OpenAI is absent from the locator authority path. State is bounded by global/per-operation/fingerprint/override caps, 30-day learned TTL, versioned restart validation, existing non-blocking observation-plane ingestion, immediate mutation persistence, RBAC and audit.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83 PASS** from API-1/2 through API-7.1; API-7.1 has **9 targeted test functions present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; root Go shape **107 files PASS**; package-builder **9/9 PASS**; changed-file gofmt, Admin JavaScript and primary shell syntax PASS. Canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain retrieval is unavailable. Next slice: **API-7.2 Identity/Object Relationship**. API-7.3/API-7.4 is `IMPLEMENTED_TESTING_DEFERRED`; API-8 remains `PLANNED`.

## API-7.2 Identity/Object Relationship checkpoint — 2026-09-24

API-7.2 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It correlates only API-5 cryptographically verified identity context with ACTIVE API-7.1 locator/object evidence. Identity, tenant and client dimensions are persisted only as API-7.2 HMAC-SHA256 pseudonyms protected by a dedicated mode-0600 key; object values remain API-7.1 keyed fingerprints. Raw JWTs, subjects, tenant/client claim values, cookies, caller-supplied owner/tenant headers and raw object values are not durable relationship state.

The relationship plane is bounded and asynchronous: non-blocking queue capacity 2,048; 8,192 total relationships; 512 relationships per verified identity pseudonym; 256 verified identities per keyed object/locator pair; 30-day TTL; bounded path/query/body capture; restart revalidation; autosave/final flush; shutdown drain; Reviewer-gated read-only evidence/status endpoints with audit. SUPPRESSed API-7.1 locators cannot create relationships. GraphQL `variables.*` remains deferred to API-8.

API-7.2 is evidence only. `OBSERVED`/`REPEATED` means recurrence, not ownership. There is no `BOLA_CANDIDATE`, ownership verdict, tenant-boundary verdict, BLOCK/DENY/403 or ENFORCE authority, and OpenAI is absent from this authority path.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100 PASS** from API-1/2 through API-7.2; API-7.2 has **9 targeted Go test functions present**; OpenAI source contract **16/16 PASS** plus isolated OpenAI/secretref tests PASS; package-source PASS; root Go source shape **109 files PASS**; package-builder **9/9 PASS**; changed Go files `gofmt` PASS. Canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN` because this host has Go 1.23.2 and external toolchain retrieval is unavailable. Next slice: **API-7.3 BOLA Detection**; API-7.4 is `IMPLEMENTED_TESTING_DEFERRED`; API-8 remains `PLANNED`.



## API-7.3 BOLA Detection checkpoint — 2026-09-24

API-7.3 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. The detector consumes only API-5 cryptographically verified identity pseudonyms, ACTIVE/non-suppressed API-7.1 keyed object locators/fingerprints, and API-7.2 relationship history. It emits bounded evidence-only candidates for `IDENTITY_OBJECT_DIVERGENCE`, `TENANT_OBJECT_DIVERGENCE`, and `OBJECT_ENUMERATION`. A novel object alone is not a candidate; cross-identity and cross-tenant evidence requires repeated historical baseline, while enumeration requires 20 recent distinct keyed objects under the same locator within 10 minutes.

Candidate state persists only pseudonymous/keyed evidence, is capped at 4,096 total / 256 per identity / 128 per object-locator, expires after seven days, is versioned/revalidated on restart, and is saved by the API security autosave/final-flush path. Detection runs inside the API-7.2 background processing plane before current relationship merge. Reviewer-only candidate/status reads are audited. There is no ownership verdict, tenant-boundary verdict, policy mutation API, `BLOCK`, `DENY`, request-path `403`, or `ENFORCE` authority; OpenAI is absent from the detector authority path.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100/110 PASS** from API-1/2 through API-7.3; API-7.3 has **9 targeted Go test functions present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; root Go source shape **111 files PASS**; package-builder **9/9 PASS**; changed Go `gofmt`, Admin embedded JavaScript and primary shell/Python syntax PASS. Canonical Go 1.25 `go mod tidy -diff`, root build, API-7.3 targeted tests and API-7.3 race tests remain `BLOCKED_ENVIRONMENT/NOT_RUN` because this host has Go 1.23.2 and external toolchain retrieval is unavailable. Next slice: **API-7.4 BOLA Policy/Evidence/Console**; API-8 remains `PLANNED`.

## API-7.4 BOLA Policy/Evidence/Console checkpoint — 2026-09-24

API-7.4 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It completes the API-7 BOLA implementation track with a bounded evidence-handling policy plane and operator workflow. Policies are scoped only by normalized API-1 operation ID, optional API-7.1 locator ID, optional API-7.3 candidate type, and minimum confidence. The only actions are `REVIEW` and `SUPPRESS`; suppression never deletes the underlying API-7.3 candidate. Operator evidence workflow is `OPEN` / `ACKNOWLEDGED` / `DISMISSED` / `RESOLVED` with enumerated reason codes only. New detector evidence after dismissal/resolution reopens the evidence automatically.

API-7.4 is deliberately absent from the API-7.2 relationship processor and API-7.3 detector authority path. It accepts no raw identity/object/tenant/client selectors, arbitrary headers, cookies, Authorization data, or free-text review notes. There is no ownership verdict, request-path `BLOCK`, `DENY`, `403`, or `ENFORCE` authority, and OpenAI is absent from the API-7.4 authority path. State is versioned/revalidated on restart, mutex-protected, TTL/cardinality bounded (1,024 policies; 4,096 reviews; 30-day default policy/review TTL; 180-day policy maximum), immediately persisted on mutation, and included in API security autosave/final flush. Reviewer-only policy/evidence APIs are audited and the embedded console exposes effective policy, evidence workflow, suppression, and reopen status.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100/110/156 PASS** from API-1/2 through API-7.4; **10 API-7.4 targeted Go test functions are present**; OpenAI source contract **16/16 PASS** plus isolated package tests PASS; package-source PASS; root Go source shape **113 files PASS**; package-builder **9/9 PASS**; `gofmt`, Admin embedded JavaScript and primary shell/Python syntax PASS. Canonical Go 1.25 `go mod tidy -diff`, root build/test, API-7.4 targeted tests and API-7.4 race tests remain `BLOCKED_ENVIRONMENT/NOT_RUN` because this host has Go 1.23.2 and external toolchain retrieval is unavailable. API-8 GraphQL Security is the next `PLANNED` slice.

## API-8 GraphQL Security checkpoint — 2026-09-24

API-8 is implemented across parsing/normalization, SDL contract binding, deterministic complexity/field/mutation/subscription/introspection policy, Apollo persisted-query support, verified GraphQL-variable integration into API-7 evidence, and Reviewer-gated `LEARN` / `DETECT` / `ENFORCE` policy plus Admin Console. Any policy edit or bound contract content change returns the policy to `LEARN`; a referenced schema contract cannot be deleted. Only explicit deterministic GraphQL policy in `ENFORCE` may reject traffic. API-6/API-7 learned or inferred evidence and OpenAI cannot promote, mutate or bypass GraphQL enforcement.

Durable GraphQL state excludes raw query documents, literals, raw variable values, Authorization/Cookie/JWT data and unverified claims. SDL is reduced to a digest plus normalized topology; GraphQL object values use API-7 keyed fingerprints and API-5 verified identity only. State and parser resources are bounded, versioned, restart-revalidated, autosaved/final-flushed, and strict mutation APIs are Reviewer-gated and audited.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100/110/156/259 PASS** through API-8; **22 targeted API-8 Go test functions are present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; package-builder **9/9 PASS**; root Go source shape **115 files PASS**; changed API-8 Go files `gofmt`, Admin embedded JavaScript, relevant shell and Python syntax PASS. Canonical Go 1.25 `go mod tidy -diff`, root build/vet/test, API-8 targeted tests and race tests remain `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain retrieval is unavailable. API-8 remains `IMPLEMENTED_TESTING_DEFERRED`, not `TESTED` or `RELEASED`.

The documented API-security implementation roadmap is now complete through API-8. No API-9 is defined. Next gate: canonical Go 1.25 qualification of the exact source/artifact, followed by release promotion only if all required gates pass.


## API-8 Post-Audit Hardening — 2026-09-24

The current development baseline includes the post-audit hardening documented in `API8_POST_AUDIT_HARDENING.md`: CIDR Enabled/expiry correctness, real bounded TLS-handshake abuse limiting on built-in Go TLS, SYSTEM/Doctor/Debug/HSM/Vector operator surfaces, CIDR/L7 traffic controls, full OpenAPI/Positive-Schema lifecycle controls, inventory-backed API-security selectors, and removal of obsolete dual-frontend/model-only foundation code. Status remains **IMPLEMENTED_TESTING_DEFERRED** pending canonical Go 1.25 and required live qualification.

## 2026-09-25 — Production Correctness & Control-Plane Hardening

Current implementation baseline adds the post-audit production/control-plane hardening described in `PRODUCTION_CONTROL_PLANE_HARDENING.md`. Status remains **IMPLEMENTED_TESTING_DEFERRED**. Exact-source source gates pass through API-8 plus post-audit and production-hardening gates (`190/190` for the new hardening gate), but canonical Go 1.25 build/test/race is still BLOCKED_ENVIRONMENT / NOT_RUN. No API-9 is defined and API-6/API-7 learned/inferred signals retain no direct enforcement authority. The source artifact has no `.git` metadata, so source identity is the parent artifact SHA/manifests rather than Git branch/commit provenance.

## Code Duplication Consolidation — 2026-09-28

A whole-repository functional-overlap review removed only code proven to be
unwired, superseded, or duplicated by a current implementation. The cleanup
consolidates SecLang token/action parsing into `internal/capability`, removes
legacy debug-evidence compatibility layers, unused generic security-state/event
placeholders, stale deployment/reliability models, unused VectorScan
qualification/audit placeholders, the unused API-2 continuation helper, the
isolated legacy PKI hardening helper, and the superseded legacy coverage report.

No API-security authority was merged. API-6 sequence learning/detection, API-7
inferred BOLA evidence, and API-8 deterministic GraphQL enforcement keep their
separate state, persistence and worker boundaries. See
`CODE_DUPLICATION_REVIEW.md` and
`CODE_DUPLICATION_REVIEW_SOURCE_GATE_RESULT.md`.

## 2026-09-30 — Build and Admin Startup Blocker Fix

The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.

`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.

This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
## 2026-09-30 — OWI-1.0 R3 Dashboard Connector

Status remains **IMPLEMENTED_TESTING_DEFERRED**. This is a product integration slice, **not API-9**, and it does not change API-1 through API-8 enforcement authority. The WAF now exposes a separate read-only management reader at `/api/integrations/dashboard/v1` for required ASSET, DETECTION, POLICY and HEALTH lanes using a dedicated digest-only opaque bearer identity. Optional EVENT/ACTION_STATUS remain disabled and `actions=[]`.

R3 controls implemented in source include per-tenant+principal rate/concurrency plus a global ceiling, strict GET-only handling including HEAD rejection, an 8s default request deadline propagated into source sync and context-aware store-lock acquisition, hard snapshot/export/response bounds, durable cursor/snapshot/revision state, non-blocking WAF security export with explicit GAP semantics, fail-closed durability after write errors, opaque-token expiry/rotation/revoke, owner-only non-symlink token/cursor-secret files, TLS >=1.2 on the built-in reader listener, tenant/scope-bound cursors, and allow-listed sanitization. No Dashboard registry/validator/UI code is modified.

Supporting exact connector-source evidence on the available Go 1.23.2 host is **25 PASS / 2 intentional SKIP**, with the same set passing under `-race`; real subprocess SIGKILL→restart/GAP, store contention deadline/retry, injected write failure/recovery, client cancellation, oversize failure, scope reduction, and accelerated retention expiry are covered. The R3 source gate is **38/38 PASS**. The regenerated product return validates **61 files, 18 positive responses, 15 negative cases and 11 transport cases**. Integrated repository Go 1.25 build/vet/test/race remains `BLOCKED_ENVIRONMENT / NOT_RUN`; G2 Dashboard offline acceptance and G3 live TLS/ACL/intended-runtime qualification remain `NOT_RUN`.

<!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->


---

# WAF Enterprise R33 — API key lineage integration (2026-12-12 Asia/Taipei)

Sole exact parent `42ffb388516af7faf81a997a5b6f4d207bc15e980c8662af09346b8014e2432c`. Independent E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged. Approved Option A and all original 37 Slices, 87 Gates, three Owner decisions, single-actor authority, C1–C5 and A–F obligations retained. IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO; 36 PARTIAL / 1 PLANNED / 0 accepted; C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. No new phase or R34.

## Actual C5 source change — preserve the existing runtime key lineage across three managed API stores

Source inspection of the exact parent showed that Sequence, Object Locator and Object Relationship called their ensure-key methods both on startup and on every save. Each method adopted any existing 32-byte regular file into its live in-memory key, even after records had already been produced using a different key. Initial publication also used replacing rename, and lacked required directory sync. The change integrates the existing key lifecycle, not a new key store or a target checker. `api_security_persist.go` provides a shared binding operation using the existing private bounded reader and sync helper. `sequence_api61.go`, `object_locator_api71.go`, `object_relationship_api72.go` retain the in-memory binding under each existing key mutex. First startup may adopt an existing compatible key before loading durable state; a save does not adopt a different key. After binding, even another load will not switch the key. Initial key creation still uses the existing random seed and fixed key path, only if neither prior key nor state exists. It publishes a private synced temporary inode without replacing an existing named key, removes the temporary name, syncs the directory and observes exact 32-byte contents before binding. A missing or changed bound key prevents saving the existing keyed rows under a different key. Existing formats, fingerprint computation, state paths, retained rows and backup authority unchanged. No key bytes or digests are logged or exported.

## Limits and decisions

Use existing cooperative single-service/offline custody assumption and filesystem supporting same-directory hard-link publication; filesystems refusing links or directory sync now return an error. An interrupted first publication can leave the existing temporary namespace or a named key requiring maintenance observation. No automatic repair, deletion of existing key, rotation, migration or replay. Bound state is process-local; this does not independently prove the correct historical key was supplied at a subsequent startup, defend against concurrent privileged external writers, or establish atomic key+state snapshots. Existing snapshot writer and other C5 restore/target paths unchanged. Existing loaders may normalize/expire rows; full semantic migration, state/key historical lineage, native restore and power-loss qualification remain OPEN. A missing or changed key now prevents affected save, but this is not a new runtime isolation/fencing mode. No new C1/C2/C3/C4/E04.1 operations. This is a bounded correction, not all remaining source obligations completed. Part02–06 and original outer checksums still absent; prior cumulative evidence retained.

## Deferred verification — NOT_RUN

First startup/key generation; existing-key startup; repeat save with unchanged key; changed or missing bound key; existing state missing key; malformed/unsafe key; exclusive publication collision; interrupted publication; same/different key after restart; native filesystem/mode/ownership compatibility; concurrent normal save; three-store roundtrip and retained keyed reference integrity. No product tests, CI, compilation, build, product execution, deployment, merge or E04.2. Formatting and artifact integrity only. Existing tests and CI unchanged. No new acceptance credit.


---

# WAF Enterprise R33 — API snapshot custody integration (2026-12-12 Asia/Taipei)

Exact sole parent `574d4595330e512b26495bb2d993466ffdc9d13850b6d85c3fee97506b9b3e6f`. Independent E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged. Original fixed C1–C5, 37 Slices, 87 Gates, A–F obligations, three Owner decisions and approved Option A retained. IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted. All release flags false.

## Actual C5 source correction

Original C5 requires supported state custody and preservation of cross-references. Direct source inspection: `apiOperationStore.save`, `sequenceStore.save`, `objectLocatorStore.save`, `objectRelationshipStore.save`, `bolaDetectionStore.save` capture independently before atomic rename; callers include periodic autosave and existing operator actions. Unique temp files protect the individual publication but do not order concurrent capture and publication. `contractStore.save` holds a shared read lock over publication, so simultaneous saves are not serialized. The change places a per-instance save mutex around capture through return on all six save methods. Existing producer locks, state mutation authorities, constructors, key handling and separate reviewed contract mutation paths remain unchanged. Contract mutation continues to acquire its existing exclusive state mutex; no new authority. This does not guarantee that every in-memory update is immediately persisted.

Object Locator previously called `snapshot()` and `listOverrides()` separately. Saving now captures the same existing derived locator status and override rows under one existing state lock and sorts the private copies outside it. Existing standalone observation functions and pruning semantics retained. No new persistent fields or format changes.

Five formerly unbounded, non-required-directory-sync snapshot writers now use the existing `atomicWriteJSONMode` with the existing 32 MiB loader limit (`packageAPIStateMax`) and required directory sync. Oversize serialized snapshots return an error before replacing the prior file. Post-rename directory sync failure reports existing `errStateDirectorySync` (uncertain, not proof of no write). The existing contract save already used these parameters. This is actual capture/publication integration, not a new checker, key system, migration, audit mechanism or generic persistence engine.

## Scope and limitations

Process-local, same store instance and existing cooperative single-service assumptions only. No cross-store atomic snapshot, ordering across multiple processes or independent store instances, proof of historical key lineage, hostile external writer protection, power-loss qualification, or automatic rollback/replay. Save contention and serialization latency may increase. A snapshot above the existing load bound is not saved; in-memory observations may be newer than the retained file, and existing callers determine reporting. The size bound is applied after JSON serialization, not a memory allocation bound. Existing retention/pruning, loaders, reviewed mutation, and policy evaluation semantics unchanged. C1/C2/C3/C4/E04.1 receive no new operation in this delivery; C5 remains OPEN. Full remaining source scope not established as complete. No new stage or R34. Part02–06 and original outer checksum file remain unavailable; retain cumulative evidence.

## Deferred verification — NOT_RUN

Concurrent explicit and periodic save ordering, consistent locator/override capture, size-limit preservation of previous snapshot, directory sync failure behavior, native load/save round trip, performance and interruption qualification. No tests, compilation, CI, build, product execution, deployment, merge or E04.2. Archive and hash verification only. No acceptance credit.


---

# WAF Enterprise R33 — Quarantine custody evidence integration (2026-12-12 Asia/Taipei)

Exact sole A/F parent `0dc5bfdf25be929f7a2045c7f38fc965617e4742d317a1b502fcca851cc665ac`; independent E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged. Original 37 Slices, 87 Gates, three Owner decisions, Option A, single-actor authority and A–F obligations retained. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted. IMPLEMENTED_UNTESTED / Merge HOLD / Production NO-GO. All release flags false.

## Actual source change — C4 optional quarantine custody producer

The fixed C4 criterion requires truthful necessary producer admission/outcome rather than all hot-path diagnostics being durable. Original E11.3 durable quarantine is optional, already requires a durable Audit intent before retention and retains independent TTL cleanup. Exact parent `upload_failure_policy.go` used `auditUpload` before custody, then attempted ordinary unreserved final Audit and ignored the result. This is distinct from previously integrated explicit administrator deletion. The existing `quarantine` method now reserves two ordinary Audit record budgets before retention, uses distinct generated intent/terminal IDs and original metadata-only action names, verifies exact durable untruncated intent and actual terminal row, and records a linked observed result for persistent-local or memory-only retention, known refusal, or uncertain storage. It rechecks the existing Audit and store identity under the existing custody mutex before retention; no new authorization. Failed reservation or intent refuses optional retention, never changes the scanner decision. The same existing physical put, limits, TTL timers, no raw retrieval, and default configuration remain. No new storage/receipt engine, routes, upload capability, policy, scanner, deletion authority or network operations. The existing terminal attempt occurs after the custody lock is released. Expiry retains its independent deletion authority, even on Audit failure. The expiry and retention paths now expose sticky process-local `custody_evidence_unconfirmed_this_process` via existing metadata-only health and WebGUI; no false historical success or durable flag reset inference. Existing explicit administrator deletion, content formats, and previous C1–C5/E04.1 changes unchanged.

## Limits and remaining scope

This is a bounded C4 source correction, not complete remaining local functionality. Reservation contention or lack of Audit capacity can now refuse optional quarantine earlier than before; reservation and existing synchronous I/O may increase request latency. Retention still does not guarantee cross-restart intent attribution or an atomic transaction with Audit. A process can stop after intent/before publication or after publication/before terminal; do not infer original execution from object absence or replay. The terminal can be written after independent TTL expiry; the event is an observation of prior retention, not a current existence assertion. The process-local warning is not historical or external evidence and resets on restart. No new scanner, bypass, content exposure, automatic reprocessing, deletion, or changes to TTL/explicit delete authority. C1/C2/C3/C5/E04.1 receive no new operations. Other necessary source obligations not established complete, and external/native qualification remains OPEN. Part02–06 and original outer checksum file unavailable; preserve all available cumulative evidence. No tests, compilation, CI, build, product execution, deployment, merge or E04.2. Source formatting and archive/hash checks only. No new phase or R34.

## Deferred verification (NOT_RUN)

Check existing custody with capacity available/exhausted, known refusal/terminal link, persistent versus memory-only observation, failed terminal status, expiry independent of Audit, process interruption and runtime/latency qualification. No execution or acceptance credit in this delivery.

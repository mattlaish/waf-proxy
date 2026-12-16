# R33 C2 — Operation reference and observation custody (2026-12-12 Asia/Taipei)

Sealed parent: `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Immediate cumulative patch: `0d556e4ddbb1f56e1c0b97b743acc56ca064c7ac8d7b0cd319c1e6ef4d3838a9`. Unsealed work only; not C2 source closure, not a new candidate.

## Actual source changes

- `core_observation_transactions.go`, `api_security_handlers.go`: move the effective-path comparison and dependency admission from an unlocked handler read to the actual operation management transaction. Under its existing apply/save/state locks, attempt to acquire the existing fixed sequence save/state, locator save/read, schema, contract, positive-schema, identity, GraphQL, relationship, BOLA candidate and investigation read boundaries. On busy or missing Store, release held locks in reverse order and refuse before Intent. Existing reference checks now inspect simultaneously held views and retain the acquired locks through the existing commit. No new lock type, authority, route, durable marker, Recovery disposition or policy semantics. Classification-only changes do not take this additional path-change boundary.
- `core_observation_transactions.go`: retained BOLA review rows, including opaque or missing-candidate legacy reviews, cannot be treated as negative dependency evidence. Require matching retained candidate key and exact digest; refuse when unresolved or matching the affected operation/locator. Sequence review keys likewise must resolve to exact retained violation content when changing an operation path. Locator preflight observes existing relationship, candidate and investigation read boundaries together under its existing save/state boundary. No automatic history repair, reattribution or TTL change.
- `observations.go`, `main.go`, `api_operations.go`: reuse existing operation save lock across discovery and derived schema/locator observations, for the production background consumer and the existing minimal-server fallback. Keep observed path parameter inference tied to the normalized discovery shape rather than the manually changed effective display path. No historical parameter rewrite or new identifier format.
- `sequence_api61.go`: tag actual queue admissions with the existing immutable per-site learning generation; use the sorted published controls without taking a request-path Store lock. Under the existing worker state lock, refuse mismatching bound generations before modifying a session/workflow and count in the existing dropped-observation counter. The process-local queue has no new persistence format. A stale published model can cause conservative drops across the generation transition (including first explicit mode creation changing zero to one); unbound internal events are unchanged. No wall-clock cutoff or fabricated old observation.
- `object_locator_api71.go`, `object_relationship_api72.go`: passive locator discovery and GraphQL variable locator observation use the existing locator save boundary also used by managed overrides and downstream relationship recording. Direct keyed GraphQL queue entries retain the observed locator FirstSeen, schema type and semantic name, in addition to the existing ID/location/field. Under the existing downstream worker boundary, a changed/missing or nonmatching locator is counted as dropped rather than attributing the already-keyed value to a different selector. No raw identity or object value added to the queue; durable relationship/locator formats unchanged. This comparison is not a durable monotonic locator revision; identical recreation and other passive observation semantics remain unqualified.

## Limits and remaining obligations

The simultaneous lock boundary protects existing in-process reference sets during an effective-path transaction. It is not a global observation-generation barrier for all producers: independently derived queued request/GraphQL/relationship IDs can still be processed after release, with stable discovery IDs; interpretation across historical effective-path changes is not comprehensively established. No cross-file/distributed atomicity, no proof of complete lock ordering, performance or crash recovery. The additional lock holding spans existing disk/Audit work and can delay background workers, synchronous violation record writers and other readers; ordinary autosave now also serializes with selected observation handoffs. Sequence and direct keyed observation changes can conservatively drop telemetry. Unknown historical reviews can prevent otherwise legitimate path/override changes. Normal request verdict logic and existing role/route restrictions unchanged. All four original management mutation families remain fenced. Memory/disk phase mismatch, complete historical reference resolution (including derived GraphQL references and expired evidence), remaining operation catalogue and expired TLS predecessor recovery remain OPEN. No claim of complete C2 closure.

No product tests, syntax tests, compilation, CI, build, deployment, Git operations, merge, R34, new phase or E04.2. Source edits, gofmt and patch/artifact integrity verification only. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted. Original 37 slices, 87 gates, Option A, independent E and sealed ledger/manifest unchanged. Part02–06 and original outer sums remain unavailable. MERGE HOLD / Production NO-GO; release flags false. No new sealed archive; unsealed patch does not regenerate the release manifest.

# R33 C2 — Sequence and Locator reference boundaries (2026-12-12 Asia/Taipei)

Sealed parent: `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Immediate cumulative patch: `7c5bc99e28c2db6613275365205786634e803979e1333bcda0eddb51ed531d18`. Unsealed work only; not a new candidate or C2 source closure.

## Actual source changes

- `core_observation_transactions.go`, `sequence_api64.go`: move existing retained Sequence investigation-reference checking into the existing Sequence management commit, under the same state lock that owns candidate preparation and durable publication. For relearn only, take the existing Investigation Store read lock with TryRLock and keep it until the transaction returns; busy/missing store refuses before Intent. Preserve the existing exact violation-key/digest matching and retained-violation refusal. Non-reset management operations do not acquire this extra reference lock. This closes the selected in-process gap between reference scan and reset for these locked records; no changes to observation queue generation, TTL semantics, evidence format or Recovery authority.
- `object_relationship_api72.go`, `core_observation_transactions.go`, `object_locator_api71.go`: normal and direct keyed observations in the existing Relationship worker now use the existing locator save lock through locator selection and downstream Candidate/Relationship recording. The override transaction runs its retained-reference check only after acquiring the same save lock and locator state lock. Delete checks its live override inside that boundary. Upsert also holds existing API Operation save/read locks in the same source order as the BOLA transaction, requires a retained valid operation identity and no pending operation marker. No new lock type, no request admission lock, no new record format. This prevents the selected worker from inserting a reference between the managed override check and publication. Other passive locator updates, TTL, queued/stale observations and other Store references are not globally serialized.

## Limits and remaining work

All original four management route families remain fenced. API Operation reclassify dependency closure across passive producers, queued pre-reset observations, historical references that no longer have a live matching candidate, broader locator mutation/observation consistency, and memory/disk phase mismatch recovery remain OPEN. BOLA history format/limits and prior recovery dispositions unchanged. No claim that every cross-store reference producer or reverse lock order has been fully qualified. The worker now waits on the locator save lock, including during ordinary autosave; queue delay/drops and shutdown latency may increase. Holding Sequence/Investigation and Operation/Locator locks during disk and Audit work can increase contention. No cross-file or distributed atomicity, no new traffic decisions, no replays. Expired TLS predecessor recovery and remaining original C2 management catalogue remain OPEN.

No product tests, syntax tests, compilation, CI, build, deployment, Git operations, merge, R34, new phase or E04.2. Source edits, formatting and patch/artifact integrity checks only. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted; original 37 slices, 87 gates, Option A, independent E and sealed ledger/manifest unchanged. Part02–06 and original outer sums remain unavailable. MERGE HOLD / Production NO-GO; all release flags false. No new sealed archive; unsealed patch does not regenerate the release manifest.

# R33 C2 — BOLA policy history and direct-reference custody (2026-12-12 Asia/Taipei)

Sealed parent: `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Immediate cumulative patch: `0f9861e10a6da55cd6109393e27910eeba6c730743473601edb259c3674a701d`. Unsealed work only; not a new candidate or C2 source closure.

## Actual source changes

- `bola_policy_api74.go`, `core_investigation_recovery.go`, `core_prepared_store.go`, `package_api_state.go`: keep full predecessor policy content for explicit managed replacement/deletion in the existing investigation snapshot, bound to intent ID, original row digest, mutation type and replacement digest when applicable. Candidate and predecessor-image digests cover retained history; a published marker requires its exact history entry when a predecessor existed; cancellation requires the entry to be absent. The existing write/readback, Audit and Recovery authority is retained. New history-bearing settled version 5; new policy pending version 6; earlier formats remain readable without pretending historical bytes can be recovered. Empty-history canonical digests retain the v3 encoding. Existing evidence-review transactions and offline typed decoder include history; no second database or journal. History records are never active policy. No automatic history eviction, no historical restoration authority; maximum 4096 predecessor records and existing 32 MiB snapshot limit, with candidate size preflight and actual writer bounds. The history is published-state evidence, not independent proof of an original terminal. Ordinary active policy TTL expiry is unchanged; no reconstruction of already expired or historically discarded rows. A full history or excessive serialized size can refuse further replacement/deletion. The legacy unsealed v4 marker remains accepted under its existing narrower contract.
- `bola_policy_api74.go`: BOLA upsert holds the existing operation save/read locks and, for locator-bound policies, existing locator save/read locks from reference validation through the current policy transaction. TryLock/TryRLock refuses busy admission before intent; authorization checks include the held source identities and locator expiry. Detached single-locator copy is used only by the existing request normalizer, not as independent truth. Delete retains the full old policy but does not require a current locator. This closes the selected in-process direct reference mutation window, not all producer-side/cross-store races, not a cross-file or distributed transaction, and not a guarantee that TTL cannot elapse during publication. Holding source locks during storage/Audit can delay observation or request work. No new lock framework or route permission.
- `core_observation_transactions.go`: existing conservative operation/locator dependency preflights include retained BOLA predecessor references. This adds evidence custody, but the checks are still not an atomic multi-store dependency boundary. `static/admin.html`: existing read-only BOLA status shows retained predecessor count/capacity, not historical policy browsing or rollback. All four original management route families remain fenced.

## Remaining source and qualification limits

API Operation reclassification, Sequence Reset and Object Locator dependency races with passive observation/other reference producers remain OPEN; no full producer lock-order or performance qualification. BOLA upsert direct-source lock scope is bounded and untested; no claim full policy reference lifecycle, historical expiry retention, or complete C2. Memory/disk mismatch recovery, expired-predecessor TLS recovery and remaining original catalogue coverage remain OPEN. No safe mutation entry is unlocked in this work. Source integration is not acceptance. No product tests, syntax tests, compilation, CI, build, deployment, Git operations, merge, R34, new phase or E04.2. Source edits, gofmt and patch/artifact integrity checks only. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Original 37 slices, 87 gates, Option A, independent E and sealed ledger/manifest unchanged; unsealed patch does not carry a regenerated release manifest. 36 PARTIAL / 1 PLANNED / 0 accepted; MERGE HOLD / Production NO-GO, all release flags false. Part02–06 and original outer sums remain unavailable.

# R33 C2 — exact Recovery dispositions (2026-12-12 Asia/Taipei)

Sealed parent: `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Immediate cumulative patch: `4975d11f38bcf4da8142110b698ed174653a1b37dd2d27dba35d97025eb414ba`. Unsealed work only; no C2 source closure or new candidate.

## Actual source changes

- `core_observation_transactions.go`: extend the existing fixed three-store Admin Recovery dispatch to the existing explicit reserved-base cancellation, published-state observation without original terminal, and original-terminal reconciliation dispositions. The exact intent and either base or result digest are required; reserved/published phases cannot be interchanged. The original typed disk-image observation, phase match, key checks, same-method identity, role, HOLD/HA restrictions, retained Audit uniqueness, and prior-receipt requirement for already-clean state are unchanged. Reuse `recoverCoreMarker`; do not replay the management operation, replace runtime data with a different phase, or claim an original terminal exists if missing. Observation markers have no distinct Prepared phase. An unresolved memory/disk mismatch remains fenced. The GET view reports phase match, not a complete Audit proof.
- `core_investigation_recovery.go`: extend BOLA_POLICY marker handling through the same existing exact dispositions, including reserved/prepared predecessor and published observation; require the exact appropriate digest and reject conflicting dispositions. Keep historical evidence-review rules unchanged. GET uses validated memory/disk image and reports actual matching phase; only GET/POST accepted by this handler. No new route, permission, policy authoring authority, or recovery engine.
- `static/admin.html`: existing Admin Recovery panel recognizes explicit phase-matching disposition protocol, presents existing three choices for the fixed observation stores and BOLA policy markers, and withholds submission when disk phase does not match or protocol is unknown. Existing account/session fences and manual confirmation retained. Does not unlock the management mutation routes.

## Remaining source and qualification limits

The new dispositions are bounded to exact retained phases and evidence admitted by the existing recovery scanner. Missing/mismatched required evidence, unavailable history, conflicting terminals, unknown memory/disk phases, capacity failures, or refused authorization continue to fence. A matching disk image alone is not original execution evidence; an already-clean image needs an existing exact recovery receipt. The published-state observation is a separate recovery result, not a substitute original committed event. No recovery automatically replays a command. This does not reconstruct predecessor BOLA policy content from its digest after publication, provide historical policy version custody, or solve cross-store dependency races with passive traffic observers. The four management families remain fenced; TLS expired-predecessor recovery and remaining original catalogue coverage are OPEN. No claim of user-requested full C2 closure.

No product tests, syntax tests, compilation, CI, build, deployment, Git operations, merge, R34, new phase, or E04.2. Source editing, gofmt and patch/artifact integrity verification only. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Original 37 slices, 87 gates, Option A, independent E, existing sealed ledger and manifest unchanged. 36 PARTIAL / 1 PLANNED / 0 accepted; MERGE HOLD / Production NO-GO; release flags false. Part02–06 and original outer sums still absent. The former terminal-only restriction for these new marker families is superseded; preceding documentation is retained as history.

# R33 C2 — dependency custody preflight and terminal-only Recovery admission (2026-12-12 Asia/Taipei)

Exact sealed parent remains `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`; immediate cumulative input `d519da835c4f5b9f885d38dfa09da96b681742ce532e5cc1dc83d26e9c00a092`. This is retained unsealed work, not a new sealed candidate, production release, qualification, or added phase. The owner's requested complete C2 source closure has not been achieved.

## Actual source changes in this work session

- API Operation: existing Reclassify Handler observes the exact stable operation identity and current effective path before constructing the candidate. On a path change, inspect retained references in the schema, contract binding, positive schema, identity, GraphQL, sequence, object locator, relationship, BOLA candidate and BOLA policy stores using their original locks. Known references, missing required stores, selected pending/uncertain stores, or malformed nil rows refuse this preparation. No policy retargeting, ID rewriting, new discovery, or change in Ignore/Unignore semantics. These are separate observations under the existing management apply lock, not all-writer exclusion or proof of complete negative references.
- Sequence: existing Reset/Relearn Handler checks retained investigation reviews against exact sequence violation keys and evidence digests before the existing per-store reset transaction. A review has no independent site field. Missing, ambiguous or mismatching evidence refuses reset rather than guessing a site; exact retained same-site review also refuses. The original same-site retained violation guard is preserved. No new reset, detection, or enforcement authority.
- Object Locator: existing Override upsert/delete preparation checks the exact derived locator ID against retained relationship, BOLA candidate and policy references. No TTL-pruning snapshot used for the new reference check. Retained references refuse the affected override mutation; unrelated passive observations are unchanged. BOLA upsert validates exact retained operation identity and absence of its pending marker. Existing locator membership check uses the original locator save/read locks and validates the retained ID, operation, field-derived identity, current row validity and pending state without triggering prune. BOLA policy deletion/history and historical policy interpretation are not fully closed; review rows do not contain exact policy-version lineage. No fabricated association or cascading removal.
- Existing Admin investigation Recovery route now also accepts only three exact fixed observation selectors. GET reads the existing typed disk image under existing locks, withholds raw snapshots and reports matching published image or ambiguous/missing evidence. An observed published image is explicitly NOT evidence of an original terminal. POST for those selectors requires the exact intent and result digest, the observed published phase and existing original durable terminal/Audit uniqueness, same-method authority, HA/HOLD, key and custody rechecks. Reuses `recoverCoreMarker`; never replays a management command or adopts a different runtime image. Already-clean disk still requires prior exact recovery evidence. Reserved/prepared, missing-terminal or mismatching-image cases are not admitted by this new adapter. Newly introduced BOLA_POLICY markers in the existing investigation lane also require exact published result digest and original terminal; historical evidence-review disposition rules remain unchanged. The original admin role, API governance identity and existing audit recovery path are reused. No new HTTP path, RBAC role or mutation allow-list entry. No direct legacy management mutation enabled.
- Existing WebGUI recovery panel adds the three fixed selectors, requires the exact observed marker and terminal-only disposition (including new BOLA_POLICY markers), and preserves current account/session checks. The four management mutation families remain unavailable; existing Draft Recovery correction is retained.

## Remaining local obligations and limits

- This work provides protective reference preflight and a limited terminal-confirmed Recovery entry, not full cross-store dependency closure. Management applyMu does not stop ordinary asynchronous traffic observations; a new reference may arise after separate checks. Not all disk/retained/reference lineage is proven; no cross-store atomicity, no blanket route opening. Conservative refusal can block even harmless override or path edits, or an unrelated Sequence reset if retained review provenance cannot be established. Expired or missing locator rows may refuse BOLA policy authoring; no automatic reconstruction. Actual concurrency, lock ordering, capacity, TTL, old-format compatibility and recovery behavior not qualified.
- Full safe disposition of reserved/prepared and missing-terminal observation and BOLA policy transactions, mismatched memory/disk phases, full historic policy revision custody and safe actual management admission remain OPEN. Prior work's pending snapshot bounds, autosave fence, potential in-memory observation loss and missing original Part02–06/outer sums remain. TLS expired-predecessor recovery and other original management catalogue obligations remain OPEN. No claim C1/C2 source closure or operation usability; do not advance to C3/C4 or E04.2.
- The owner required no tests, compilation, CI, build, deployment, merge, R34 or new stage. No product execution, HTTP calls, syntax tests or native qualification performed. Only source editing, gofmt and artifact/patch integrity verification. Original 37 slices, 87 gates, Option A, three decisions, independent E, original ledger and sealed manifest remain unchanged. C1–C5 OPEN, E04.1 PARTIAL, E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted; all release flags false; MERGE HOLD / Production NO-GO.

The following prior documentation is preserved as history; the limited terminal-only recovery adapter supersedes the earlier statement that no user-facing observation recovery entry exists.

---

# R33 C2 — three observation Store transactions, retained unsealed work (2026-12-12 Asia/Taipei)

Exact sealed parent remains `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Sole immediate unsealed input is the cumulative BOLA transaction patch `67efa5bfb721c2e947aa1c17bcc017b9ac775269065be71f19ff94fd0cc06423`. All earlier Draft, detached candidate and BOLA source work retained. This is not a new candidate or release. The owner requested complete C2 before sealing; C2 remains OPEN.

## Actual source integration, not native acceptance

- API Operation: original Ignore/Unignore and Reclassify handlers now use detached copies of the existing Store and its existing mutation/identity primitives, strict existing review JSON, global Reviewer identity, existing apply lock/HOLD/HA guard and two-record Audit reservation. Exact current full snapshot plus detached candidate are bound to the original stable operation ID. No new discovery or policy engine, and no allow-list change. Cross-store policy/reference impact is not yet closed.
- Sequence: original mode, relearn and exception create/delete handlers delegate to the existing mutation primitives on a detached copy of session, transition, workflow, violation, exception, recent-session and control state, including the existing key and state-lock ordering. Reuses the existing model snapshot, loader validators, limits and ordinary runtime refresh. Copies mutable workflow maps and session slices and carries the existing state eviction counters. Relearn is deliberately refused when retained violation rows for that site exist; their historical custody cannot be discarded just to reset learning. Complete review-reference disposition remains open. No ENFORCE mode added.
- Object Locator: original override upsert/delete handlers delegate to a detached copy of existing locator and override maps; preserve the existing key lineage and bounded derived row rules. Upsert observes operation existence. Complete downstream relationship/BOLA reference closure remains open; no new authorization or detection behavior is intentionally introduced.
- `core_observation_transactions.go` extends existing core marker custody for exactly these three original files. Existing atomic writer, typed package decoder, durable readback, two-slot Audit, exact original/terminal receipts, and `recoverCoreMarker` are reused. Reserved image is persisted before Intent. Published image and the entire bounded predecessor remain in the original file until terminal/recovery disposition. Candidate is adopted in memory only after exact on-disk published observation. Unknown writes retain the fence; there is no automatic replay. Three fixed pending-only versions (Operation v3, Sequence v5, Locator v2) refuse older readers; settled formats remain v2/v4/v1 respectively. Both pending images must fit existing 32 MiB file cap. No separate database, sidecar journal, external state or generic cross-store transaction authority.
- Autosave/last-save refuses while these markers are pending, preserving the exact disk image. Pending startup uses capture time for Sequence/Locator row admission, refuses partial/invalid restoration and preserves original marker. Ordinary nonpending readers and existing TTL behavior retain their prior path. Offline package/restore admission refuses pending replacement. Existing core recovery intent uniqueness and read-only orphan diagnostics include the three extra stores. Private fixed three-store Admin reconciliation dispatch reuses the existing exact retained Audit observation and same-method reviewer rules, and clears only the observed retained image; it does not replay the operation or overwrite newer live observations. **This dispatch is NOT registered as an HTTP route and is NOT user-operable.** No management allow-list or UI entry opened. No independent proof of runtime correctness.

## Remaining obligations and decisions

- Exact cross-store dependency closure (Operation effective-path changes; Sequence investigation evidence and reset; Locator downstream relationship/BOLA references; BOLA policy references) and safe user-facing recovery/management admission still OPEN. Original TLS expired-predecessor recovery and remaining finite operation catalogue also OPEN. The complete C2 source-closure condition is not met. No new sealed source/evidence volume. All four management families remain fenced, except previously prepared Draft Recovery correction in the unsealed patch; no actual invocation.
- The full predecessor is retained only while pending, not an indefinite historical version archive. New version formats are a design decision necessary to prevent old readers ignoring a marker. Existing 32 MiB cap includes both the current image and retained predecessor, potentially refusing a previously saveable large state. Current-format loader restrictions may refuse old or expired retained operator locators; no repair, migration, or downgrade qualification. No-op exact unchanged images refuse instead of claiming a new durable mutation. No claim of cross-store atomicity, external filesystem protection, or power-loss durability.
- Store state locks span serialization, reads, writes and Audit, which may delay traffic/observation workers and increase memory/queue pressure. Pending fences prevent autosave and can make shutdown fail; observations may continue in memory and be lost on process interruption. Pending runtime/disk phase mismatch requires separately reviewed reconciliation/restart, not automatic rollback. Key/TTL rechecks at every publication boundary and actual runtime timing are not fully established. The nine-store marker scan shares the original 128 MiB bound and may refuse on larger inventories. Actual live configuration, concurrency, security, recovery, capacity, memory and latency all unqualified. Private recovery has no user-facing entry yet, and must not be treated as operational support.
- No tests, compilation, syntax tests, CI, build, deployment, actual network operations, Git merge, R34, new phase, or E04.2. Only gofmt and source/patch custody verification. Original 37 Slices, 87 Gates, Option A, three owner decisions, independent E, original ledger and previous evidence retained. Part02–06 and original outer sums missing. C1–C5 OPEN; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED; 36 PARTIAL / 1 PLANNED / 0 accepted; all release flags false, Merge HOLD / Production NO-GO.

The following existing historical entries are preserved. Do not infer formal acceptance, C2 closure, permission to activate routes, or a new sealed baseline from this unsealed work.

---

# R33 C2 — BOLA Policy transaction integration, retained unsealed work (2026-12-12 Asia/Taipei)

Exact sealed baseline remains `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. This work continues the exact prior cumulative patch `1180fd66cc722d662ee7b666ce3756004e9ee76044af27956ad19be6f3ec7408`. This is not a new sealed candidate, release, new stage, or qualification. The owner's whole-C2 completion condition has not been achieved. No source archive or replacement evidence volume is authorized by this partial result.

## Actual new source work

- `bola_policy_api74.go`: reused request normalization and detached policy candidate construction; the existing upsert/delete Handler now delegates to the existing investigation Store's typed transaction. Uses existing global review identity (roleReviewer minimum), applyMu, HA/HOLD/store readiness and live actor rechecks, existing two-record Audit reservation and canonical bounded request decoder. Upsert checks current operation existence and existing locator membership. Existing mutation allow-list and WebGUI are unchanged relative to prior unsealed work; BOLA Policy CRUD remains denied. No new route, role, evidence suppression authority, or enforcement capability.
- `core_investigation_recovery.go`: extends the same investigation marker with a distinct BOLA_POLICY kind, exact complete predecessor/candidate digests, affected-row revision and result identity, existing reserved event ID, exact intent and terminal receipt. Writes a reserved predecessor before intent; validates and observes the typed marker on disk, rechecks authorization, publishes candidate with marker under the same Store mutex, confirms on-disk candidate, writes exact terminal Audit, clears marker and confirms clean snapshot before releasing the existing uncertainty fence. Failure retains existing uncertain disposition; no automatic replay or invented original receipt. The reserved/published transition follows existing investigation semantics; no separate new journal or transaction framework. Existing Recovery and orphan lookup reuse the same Store, family and intent identity. This is source integration, not a proven runtime transaction.
- `package_api_state.go` and BOLA loader: pending-only format v4 prevents older readers ignoring the new marker; settled snapshots stay v3. Existing v2/v3 review marker paths remain supported. Pending load preserves full retained policy and review rows across elapsed TTL instead of silently pruning them; invalid or duplicate pending rows refuse. Existing typed package checker recognizes v4 only with a valid policy marker; unresolved replacement remains refused. No new general migration or downgrade path.

## Remaining obligations and limitations

- BOLA Policy: new typed local transaction and recovery integration are implemented in the working source, but route remains fenced. Cross-store operation/locator reference stability through actual publication is not established by the precheck; user-visible admission and full lifecycle coverage remain OPEN. Policy row predecessor digest is retained, not a permanent reconstructible historical policy version. No proof of power-loss durability, native filesystem behavior, compatibility, or latency. Existing Audit reservation can refuse under pressure; multiple snapshot reads and writes hold the existing Store mutex. A pending v4 snapshot must not be handled by an older binary. Some old pending data previously silently pruned can now cause startup refusal. No repair or automatic replay is supplied.
- API Operation, Sequence, Object Locator: preceding detached preparation retained; durable marker, exact dispatch and publication, reference impact, and restart recovery remain OPEN. No additional source work in these families this turn.
- Draft Recovery: previous unsealed allow-list/GUI correction retained. TLS expired-predecessor recovery and finite original operation-to-handler coverage remain OPEN. No authority expansion for other legacy routes.
- No tests, syntax tests, compilation, CI, build, deployment, actual network operations, merge, R34, new stage or E04.2. Formatting and detached source/patch integrity only. Original 37 Slices, 87 Gates, Option A, three owner decisions, independent E and original ledger unchanged. Part02–06 and original outer checksums remain missing. Production NO-GO, Merge HOLD, 36 PARTIAL/1 PLANNED/0 accepted, C1–C5 OPEN, E04.1 PARTIAL, E04.2 PLANNED_NOT_STARTED. All release flags remain false.

The previous status notes below this entry are historical and superseded only for the BOLA Policy transaction preparation. Do not infer source closure or admission from this entry. The exact sealed baseline and prior cumulative evidence volumes remain required.

---

# R33 C2 — retained unsealed implementation status (2026-12-12 Asia/Taipei)

This is a cumulative working patch against exact sealed parent `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`, not a new candidate, release, new stage, or qualification. The owner approved reuse of existing Handler/Store/Prepared/Published/RBAC/Audit/Recovery and expressly required all safely implementable local obligations before packaging. That target was not achieved. No new source ZIP or cumulative evidence volume was made. All previously sealed artifacts remain unchanged.

## Actual source work in this session

- `api_operations.go`, `api_security_persist.go`, `package_api_state.go`: separate original normalized discovery path and effective advisory path, preserve stable discovery ID and existing references, compute effective path fingerprint, clone replacement row before adoption. The existing `TestAPIOperationPersistenceAndControls` definition (read only) expressly requires path reclassification with stable discovery ID; the former captured-identity check contradicted it. New optional discovery_path is saved only in API Operation snapshot version 2, old version 0/1 snapshots without it remain accepted; prior binaries refuse v2, no silent downgrade or migration of unidentified pre-existing mismatched rows. Exact capture and runtime loader share identity validation. Existing stricter positive schema, identity, GraphQL and contract authoring path/ID guards are intentionally unchanged. No proof of all cross-store reference semantics or required migration compatibility. This is a source-only state-format decision, not a new product contract or authority; route stays fenced.
- `sequence_api64.go`: prepare detached collections for the existing site-specific reset, retaining other sites and exceptions, refuse saturated generation before removal, reject exception-ID collisions and bound TTL seconds before duration conversion. This is in-memory preparation/adoption only. It does NOT preserve the removed predecessor across restart or authorize reset. Earlier preliminary claim that save necessarily used a stale model was corrected after reading `sequence_api61.go:snapshot()`; it calls publishSnapshot before returning. No claim of such a defect.
- `object_locator_api71.go`: reuse current observation-row update semantics for detached candidate locator, validate actual override/locator identity and capacity before adopting either; refuse a missing derived locator when at capacity. Deletion checks exact identity and stages the affected row before deleting declaration. Existing passive observation semantics, key and persisted format retained. Cross-store reference/deletion safety and durable commit still unresolved.
- `bola_policy_api74.go`: construct and validate detached policy replacement row, refuse inconsistent identity, block CRUD during existing pending/uncertain investigation, and bound TTL seconds before conversion. No change to existing REVIEW/SUPPRESS semantics, no new route or evidence suppression authority. Existing expiry pruning still runs before preparation. Current investigation marker handles evidence review, not policy CRUD; durable transaction remains unresolved.
- Prior `policy_review.go` and `static/admin.html` exact Draft Recovery admission patch retained byte-identically. No other route is opened or privilege expanded.

## Remaining required original C2 work (not a new gate)

| Family | Source completion status | Actual remaining dependency |
|---|---|---|
| API Operation | OPEN | Integrate exact predecessor/candidate, durable marker and audit disposition, active dependent policy/reference impact checks, old-format compatibility; advisory stable ID work is not transaction closure. |
| Sequence | OPEN | Preserve required predecessor evidence before reset, full mode/exception/relearn commit and reconciliation, exact scope/dependency and live authority. |
| Object Locator | OPEN | Durable candidate/pending and reference checks covering related stores; recovery, no unsupported reopening. |
| BOLA Policy | OPEN | Extend existing typed recovery with explicit policy CRUD predecessor/result evidence, ensure uncertain state cannot suppress evidence, exact authorization/reference checks. |
| Draft Recovery | Source fix retained, unsealed | Existing handler unchanged, integration not qualified. |
| Other original operations and TLS | OPEN | Complete finite operation-to-handler catalogue; expired predecessor recovery remains unresolved, use existing safe maintenance authority where supported and retain owner decisions where necessary. |

All four legacy mutation families remain denied by the existing finite allow-list. Existing Handler save-after-mutation patterns have not yet been replaced by full durable Prepared/Published transactions. Candidate construction alone is not transactional custody; do not describe these operations as enabled, complete or tested. Existing runtime guards and authorized external restrictions retained. Added detached reset maps may increase transient memory, locks may hold longer, v2 compatibility with old maintenance tooling is not qualified. Actual old-format reclassified rows without a verifiable discovery path remain refused rather than guessed or rewritten. No recovery proof or authority expansion inferred.

## Integrity and governance

Parent exact sealed source 955 entries, internal manifest 954/954, detached list 11/11, independent E original Part01 source `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` manifest 908/908, previous evidence volumes internal 20/20 and 12/12, prior unsealed patch SHA verified. Parent manifest and original roadmap, 37-row ledger, 87 gates and independent E branch preserved; no candidate manifest regenerated. No tests, syntax tests, compile/build, deployment, actual network operations, Git merge, R34, new stage, or E04.2. Part02–06 and original outer checksums still absent. C1–C5 OPEN, E04.1 PARTIAL, E04.2 PLANNED_NOT_STARTED; 36 PARTIAL/1 PLANNED/0 accepted; Production NO-GO, Merge HOLD, release flags false. This is not the requested complete C2 delivery.

---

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

# R33 A/F — Site operator lifecycle, API governance and durable recovery integration (source-only)

Sole exact parent `93bc5cfdb7234966f70b056b57b12a28d03fe5f58741577e88b4684343a50800`. E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` verified unchanged; no merge. Owner Option A remains the authority. No new phase, no R34, no new approval, no E04.2. Original 37 slices, 87 gates, C1–C5, three original Owner decisions, single-actor confirmation and all existing obligations retained.

## Actual implementation and operator contract

1. **Site lifecycle (C2/C5)**: `GET /api/policy-review` adds standalone native-site lifecycle capability and per-site Add/Retire/Rotate choices. The WebGUI stages an isolated site creation on an existing eligible template/listener with an exact new hostname, retirement of one exact identity, or rotation to a separately staged native leaf digest for an existing pinned generation. Existing unsaved candidate edits are not overwritten. UI stages only the existing projection; no direct Apply, new secret, new listener address or new authority. The existing Proposal submit mints generation IDs, checks actual native TLS material, template, host conflicts and exact predecessor, and separate approval applies. Existing site retirement history, generation nonreuse constraints, certificate/rollback material custody, and original admin-only validators remain. This is an operator-facing integration of the existing standalone lifecycle, not a new HA site inventory replication engine. HA v1–v6, site membership, local TLS/listen/managed IP and external Admission restrictions remain unchanged. New address binding, arbitrary topology, expired predecessor emergency TLS replacement, PKI and actual HA site addition/removal remain OPEN; no local TLS material is replicated.
2. **API durable stable actor (C1/C2/C3)**: dedicated `apiGovernanceIdentity` reuses existing policyReviewIdentity checks (global role, method-separated stable identity, native admin TLS and live account/session recheck; no IdP failure fallback). The existing six API stores' reviewed Schema, OpenAPI Contract Import/Match/Compare, Positive Schema authoring/lifecycle, GraphQL authoring, Identity policy/issuer staging and local refresh, and BOLA/Sequence investigation workflow and recovery use `policyReviewActor(who(r))` instead of username for new local actions. Pending records validate the existing OIDC or `local:acct_` actor grammar; legacy v2 pending branches remain OIDC-only. Historical OIDC records are not rewritten. No new generic transaction engine, role, new issuer trust authority or relaxed enforcement validation; standalone/write/HOLD conditions remain. Existing scope-delegated, Fleet, Upload, WebSocket and other OIDC-only paths not expanded. Whoami exposes separate `api_governance_admitted`; known reviewed API mutations in the WebGUI require it plus existing role capability. New stable actor persists where existing store includes actor fields (including pending marker and applicable reviewer/author fields); schema/contract operation provenance with no retained actor field is still in the existing durable Audit, not invented history. Existing source still has non-reviewed legacy APIs; this is not a full operation catalogue audit.
3. **Cross-store recovery (C3)**: shared existing `recoverCoreMarker` validates same authentication method for original and reviewer and retained recovery receipt; under existing Apply lock and current store lock it inspects exact typed on-disk pending marker IDs across the six API stores before recovery and before marker clear. Requires one match in the correct family owner store, or no match for the already-clean path with prior exact receipt. Unknown, invalid, ambiguous or foreign duplicate IDs refuse. Uses current 32 MiB per state and 128 MiB aggregate bound, existing no-follow typed readers, context checks between reads, no acquisition of additional store mutexes, no new persistent format. Existing original intent, result, terminal or explicit observation, fsync and receipt proof remain required. This is a collision guard on observed disk state, not global cross-store atomicity, historical orphan proof, hostile-local-writer defense or a global hard I/O timeout. Existing orphan diagnostics now admit stable local administrator with same evidence constraints. Audit global reviewer search including existing exact event evidence lane also admits named local stable reviewer; scoped routes unchanged. Audit, security History, Outbox and producer lanes remain independent, no inference from matching time/digest, no claim of external delivery.
4. **Outbox durability (C4)**: after existing write/fsync/rename/directory sync, before adoption of the new snapshot or release of an event, the existing outbox writer now reads the named private single-link image with existing bounded reader and verifies exact encoded bytes and semantic checksum/state. Readback failure after rename is `errOutboxCommitUncertain`, retains broken/fenced in-process state, and does not publish success/counters. Existing at-least-once restart/retry, record capacities, TTL, receiver assertion semantics, and no automatic deletion beyond prior policy unchanged. Additional bounded disk read/JSON decode under outbox lock costs I/O and CPU; performance and crash behavior NOT_RUN. This does not establish all producers' durable admission or exactly-once across Audit/Outbox; no new connector, no blind repair/replay.
5. **C5 managed custody**: existing package API compatibility check is retained. Bounded captured JSON state (32 MiB/file, 128 MiB aggregate) with decoded `local:acct_` string namespace requires an additional independently pinned target `-verify-package-api-local-actors-dir` capability/typed semantic check. Target does not activate or rewrite state. Old targets cannot silently accept a local-actor image via the generic format checker. Restore staging with supplied current lineage and current local actor observed in retained API state additionally preserves exact current API-state inventory and Admin Audit inventory or refuses divergent staging. Existing current/target compatibility, stopped-writer custody, backup/HOLD and original historical evidence remain. This is a conservative local-API preservation guard, not general restore authorization or proof of all Audit-only local operations; if no local actor survives in captured API state the new guard does not trigger. Native upgrade/restore/downgrade and compatibility with all historical installation forms remain unqualified.

## Remaining obligations / honest scope

No changes to HA transaction v1–v6 product sources or E branch. HA site lifecycle including local binding coordination, HA-enabled local account/governance writes, External Admission / Fencing, real peer enrollment/rotation, arbitrary or corrupt/isolated recovery remain OPEN. C1 still requires exact promised Positive/GraphQL/issuer lifecycle and live IdP/keys; C2 actual complete operation catalogue/real HTTP/browser; C3 recovery coverage beyond six markers, retained evidence and ambiguity handling; C4 all promised producer coverage, real backpressure and independent receiver evidence; C5 native semantic restore/upgrade and supported-state matrix. No source closure or release qualification claimed. No scope expansion, no new external trust or deletion. 36 PARTIAL / 1 PLANNED / 0 accepted; all C1–C5 OPEN, all release flags false, Merge HOLD / Production NO-GO. No product test definitions added in this change; all previous test files preserved, NOT_RUN. Only gofmt, Python AST, archive and file/document integrity checks; no compile, product execution, tests, CI, Build, installation, migration, deployment or E04.2.

---

# A/F — HA Topology and Retention Governance (source-only)

Owner-approved Option A; sole exact parent `5799b8b41cca8b7cd7014574f2464ff489570b5ad4a462ff6badea796fb810c3`. E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` remains separate and unchanged. This is R33 implementation work only. Original 37 slices, 87 unwaived gates, C1–C5, three original owner decisions, all historical obligations and single-actor authorization remain unchanged. Merge HOLD; Production NO-GO.

## Actual source delta and operator contract

- HA v6 supports the existing isolated reviewed backend inventory lifecycle: one Node creation, unused Node host change/removal, one Pool creation/removal/membership change or existing-site pool binding change subject to the existing standalone topology constraints. The previously implemented v4 traffic-only lane retains priority; v1–v5 fields and recovery mechanisms are retained. The v6 wire includes Node identities/hosts, Pool identities, weights/memberships and existing local Pool Template SHA-256, and existing Site bindings. It does not include backend trust, transport, monitor fields, private keys or listener configuration. Receiver reconstructs pools only from its own exact pinned existing template, checks complete base projection and target under the existing Peer transaction authority, and reuses the same inventory validator. Existing bound nodes/pools cannot be removed. Existing site inventory, local listener, managed IP and certificates remain local. No new TLS/transport/monitor template, site creation/removal, backend trust enrollment, arbitrary multi-resource transition, or separate external peer authority. Existing primary-reviewed Proposal/Intent, durable reservation, terminal-first dispatch, CAS, bounded wire, evidence and Rejoin contracts are reused. Older readers refuse unknown v6 records. 1024 slots, 1 MiB payload/wire, 4 KiB metadata, 512 MiB logical budget unchanged. Matching template digests do not prove actual backend PKI material, DNS or data-plane health.
- Retention governance and Legal Hold, masked Preservation Export, exact preparation and local report registry, external signature recording and exact orphan-report reconciliation now admit the existing named local stable actor in addition to existing OIDC. Uses policyReviewIdentity for live TLS/global role/session checks, including before mutations and before/after disclosure; local login remains unavailable as enterprise fallback. POST remains existing standalone/no-HA restriction. Same store, schema, hashes, custody markers, archive limits, reason/ticket, expected head, exact receipts, authorization and evidence constraints. No old actor rewrite, new delete or restore authority, external trust inference, receipt replay or arbitrary export. Historical actor validity is a format check, not proof of current account existence or fresh authorization. The original non-destructive retention journal remains authoritative; additional Audit projection is not a second commit. Existing exact receipt Audit rules are retained. UI adds a dedicated retention capability so shared OIDC-only upload/WebSocket UI identity is not broadened.
- Managed full-image/source replacement compatibility scans bounded exact captured retention/receipt metadata and requests an independently pinned target `-verify-package-governance-dir` checker when literal canonical `local:acct_` namespace is observed (conservative match elsewhere may also require it). The target opens existing private history lock, checks existing bound marker, canonical committed governance journal/head/custody, canonical receipt index/custody/archive prefix, and retained head references without mutation, recovery or activation. Unknown/oversize state refuses. This is committed metadata compatibility only, not full evidence/Audit/source-prefix verification; the existing evidence-specific verifier remains separate. Legacy OIDC-only known metadata retains the prior target route. For full restore staging with a supplied current lineage root, if local governance evidence exists in current metadata, preserve exact current history and Admin Audit inventory or refuse divergent staging. This conservative additional custody guard is not a general restore authorization; divergent current evidence requires separate adjudication. Source upgrade rechecks full captured predecessor/backup and checker identity before writing. Native downgrade/restore and evidence-only semantics remain unqualified; no automatic migration or deletion.
- The old C1–C5 gates remain OPEN. Remaining A work includes API Store identity and managed lifecycle/recovery, full cross-store Audit/Outbox terminal coverage, application-specific state/issuer/profile and Enterprise Activation obligations; HA-enabled local account management, site inventory/local TLS binding lifecycle, other necessary shared protection intent, arbitrary/orphan/corrupt recovery, real external Admission/Fencing, peer trust rotation, RPO/RTO and full native qualification remain OPEN/PARTIAL. No E04.2, new phase, R34, merge, deployment or test execution.

## Qualification boundary

Three new Go regression definitions authored (one topology projection/template test, two local governance/receipt tests); all NOT_RUN. Existing tests remain byte-identical. Only gofmt on changed Go sources, Python AST syntax parsing, archive/manifest/document integrity and independent extraction/repack checks performed. These are not compilation or behavior evidence. 36 PARTIAL / 1 PLANNED / 0 accepted, C1–C5 OPEN, all release flags false. Installer NOT_BUILT, Production NO-GO.

---

# A/F — HA Rule / Routing and Account Governance (source-only)

Owner-approved Option A; sole parent fbeec5924cbc13f82741b05f8e87877c414b73968d0daf0ca916bf491fa912f1. Existing E sibling unchanged; no merge, no R34, no new phase. Original 37 slices / 87 gates, fixed C1–C5, original owner decisions, source history and single-actor approval are retained. 36 PARTIAL / 1 PLANNED (E04.2) / 0 accepted. Merge HOLD, Production NO-GO.

## Actual changes
- HA projection v4: isolated existing pool LB method/weights and site pool rebind only among identical backend identities. Retains endpoint order, nodes, ports, scheme, monitor, TLS and transport pins. Does not create/remove topology, transfer local credentials or relax backend identity. Prior v1–3 serialization remains unchanged by omitempty fields. Existing journal, reservation, terminal, bounded wire and Rejoin contracts retained.
- HA projection v5: one managed site RuleVersion update or exact rollback, bound to original reviewed version, report, current and previous rule snapshots, loaded rule digests on every site and exact base/target. Receiver reuses original rule transition validation and existing Apply; no independent approval, autonomous update or direct in-process replacement. Retained human projection is reconstructed with original predecessor and reserved pins. Existing 1 MiB wire/payload and all peer capacity limits remain; larger rule bundles may be refused. Rule text and replay evidence are already part of the reviewed rule-version representation, not arbitrary paths or credentials. No complete topology, external admission, arbitrary drift or corrupt/orphan recovery claimed.
- Standalone account lifecycle uses existing review journal and executor. Create, role/disabled change, password reset/change and delete prepare one redacted proposal and require a second exact Version/Target decision from the same authorized named session. Recheck live identity, exact disk predecessor and runtime, expiry and cancellation before dispatch. Bind full candidate digest; only the process-local candidate carries salted password verifiers. Proposal metadata contains operation and public account ID/name/role/disabled only. No raw password or verifier in new proposal/history/audit. Pending candidate cannot be rehydrated after restart. Session invalidation on attempted Apply for changed account; new login rechecks exact account under apply lock. Protect configured recovery account and last active migrated local admin. No HA-enabled account mutation or new role expansion. Existing self-password path is separately scoped; existing account requires migrated stable ID. Generic review outcome recovery still requires original exact evidence; no secret recovery or replay. New IDs check current and retained account-change IDs; no absolute uniqueness claim beyond random ID and retained evidence.
- Node-local SOC journal now admits the existing named stable local actor with live authorization and durable AuditEventID linkage; existing OIDC history remains readable. Reuses original SOC transaction, capacities, event correlation and role rules; no external ticket acknowledgement claim. WebGUI separate capability for SOC and account review. Retention, preservation, other stores keep original admission and remain incomplete.

## Custody and qualification
No existing Rejoin or Break-glass logic rewritten, no additional peer capacities, no silent deletion, no external traffic authority. Existing 1024 transaction / 1 MiB payload / 4 KiB metadata / 512 MiB logical limits unchanged. New proposal and peer representations need compatible target readers; old readers refuse unknown fields in their strict validation. Actual native backup/restore, downgrade, browser, concurrency, account recovery, rule transfer, rejoin and CI behavior NOT_RUN. Three helper regression definitions authored, NOT_RUN; only Go formatting and archive/document integrity checks. This candidate is source-only, not fully integrated or accepted. Other A stores, full topology lifecycle, external fencing/trust/admission, complete account migration/compatibility and C1–C5 remain OPEN/PARTIAL. No tests, CI, build, deployment, E04.2, or merge performed.

---

# R33 A/F — bounded divergent rejoin, named policy tuning and notification identity
2026-12-11 Asia/Taipei. Sole parent HA Policy Recovery Governance e1e305aba63fb3743f5df5840d0ef99d75a3ee3dc7dfed2eebde5fc480e18f43. Owner Decisions A previously approved. E sibling unchanged 36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064. No merge, R34, new phase, test, compile, CI, build, deployment, E04.2 or host mutation.

## Actual source implementation (all runtime behavior NOT_RUN)
- Typed version 3 permits isolated tuning of existing ordered named PolicyConfig entries: paranoia, request body limit, response inspection/limit and existing exclusions. It retains names, bindings, rules paths, exact captured site rule pins and all other Config bytes/fields under the existing review and apply validators. No raw rule distribution, inventory creation/removal, routing/topology, runtime state, credentials or arbitrary Config sync. V1/V2 optional fields omitted unchanged; old unsupported target readers must refuse new proof/record versions. V3 exact GET projection_version=3 and strict ack/version binding added; existing per-role authority stays unchanged.
- Rejoin works only with retained receiver `reconciled_predecessor` and sender `peer_predecessor` for the same original proof, original outcome, source/target binding, cross-bound receipt, exact source committed Target and exact receiver Base. It uses original authenticated pinned HTTPS peer channel, a new read-only exact-ID `GET /api/ha/peer-status?rejoin=1&transaction_id=...` observation in both roles, canonical journal readback and matching original terminal Audit evidence. External traffic admission is separate; the existing typed sync lane excludes RequireExternalAdmission/RequireRejoinBaseline, unchanged. This work does not combine those modes, grant traffic admission or change external permits/VIP.
- Named global Admin on Secondary uses existing `/api/ha/sync?action=prepare_rejoin` then explicitly confirms its exact plan hash in `apply_rejoin`; bounded selectors, original terminal/Reservation SHA, ticket/reason, actor, role, Base/Target and fresh pinned peer observation. Prepare is not a stored proposal or new approval authority; explicit exact-plan confirmation is revalidated under Apply and journal, no hidden automatic retry. New repair ID, immutable rejoin-intent, reserved durable Audit and original existing peer Apply executor. Exact original local target and current runtime readback before durable rejoin terminal. Original terminal preserved. Recovery with the same named actor/input/plan may reconcile a proven exact Target plus retained new intent evidence without reapplying; exact Base after attempted recovery, missing Audit, orphan/corrupt state or unknown drift still holds. No generic rollback, new divergent target, blind replay or automatic conflict deletion.
- Named global Admin on Primary separately previews and confirms exact retained Secondary repair receipt using `confirm_rejoin`; no source Config apply. Durable confirmation contains full plan, proof/terminal/repair hashes, actor/reason/ticket and Audit. Each local transaction fence may be settled only by its own new validated durable terminal; Secondary settles after proven repair, Primary settles after verifying it and local current target. Both keep original conflict history; no cross-node atomic snapshot, automatic ongoing convergence, external fencing or split-brain assurance. Fresh remote observations require the original and relevant new Audit records to remain available; retention can block later recovery. Source confirmation / target audit-only interruptions may produce repeated audit observations, not exactly-once outcome recovery. No automatic recovery of partial orphan files or arbitrary divergent histories.
- Two optional immutable 4 KiB records per repaired original in existing `peer-v1/` namespace, `rejoin-intent` and `rejoin-terminal`; source uses terminal with full confirmation. Shared journal reader validates links, direction, plan hash, timestamps, event IDs, exact original binding and repair IDs; original plus repair count <=1024, existing 1MiB payload/wire and 512MiB logical budget retained; two new metadata slots charged per repair; no eviction. Existing offline checker uses the same reader and blocks unsettled images, prior unsupported binary refuses new suffix/proof. Managed Backup/Restore/upgrade native behavior NOT_RUN. Reader validates retained record structure and trusted local custody; not a cryptographic remote Audit attestation. Existing historical retention rules unchanged.
- WebGUI adds explicit escaped plan review and role-specific recovery/receipt confirmation, shows unresolved conflict/plan hash; status prioritizes held conflict over later settled records, never claims current convergence. Browser NOT_RUN. Existing notification read/handle/dismiss rechecks session AccountID and live local account under Apply lock, records stable local actor for both durable intent/outcome; existing route roles, global scope and nonhuman/legacy audit representations otherwise unchanged. Other A stores, local account management, enterprise activation remain partial.
- Three additional Go helper regression definitions only. Existing test files unchanged. Six Go files gofmt only. No compiler, tests, CI, Build, deployment, network requests, live config or E04.2. This is source-only implementation, not native HA/fencing qualification, not entire Owner A. Rule version, routing/topology, other application/security state, arbitrary divergent/orphan/unknown recovery, combined external admission and peer synchronization, trust enrollment/rotation, actual RPO/RTO, full C1–C5, other A/B/C/D/E work and all formal acceptance remain OPEN. Original 37 slices (36 PARTIAL/1 PLANNED/0 accepted), 87 gates, C1–C5, three original Owner decisions preserved. Merge HOLD; Production NO-GO.

---

# R33 A/F — versioned HA policy, recovery and active delivery governance
2026-12-11 Asia/Taipei. Owner Decisions A remains in force; sole implementation parent HA Peer Transaction Integration b67efaa8ac7156f0b58ebc8b2bf0c28dea0847604a94bc0749366256a9a6cc39. E sibling remains separate, SHA-256 36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064. No R34, new phase, merge, execution, CI, build, deployment or E04.2.

## Source contract (all behavior NOT_RUN)
- Existing peer-v1 directory, 1024 transactions, 1 MiB payload/wire, 4 KiB records, 512 MiB logical budget and one unresolved transaction are unchanged. No additional store or automatic deletion. Original v1 page-only wire/proof and canonical JSON retain their byte representation (new optional fields omitted). New proof version 2 adds complete per-site EngineMode and first-row global EngineMode and custom Profile inventory. It binds the version to immutable original proposal/intent, shared projection, payload and exact local target. Exact GET for absent v2 transaction includes projection_version=2; v1 stays unchanged. Version mismatch rejects, no downgrade/retry with a different proof. Both nodes need a version supporting the selected lane; actual mixed-version qualification is NOT_RUN.
- Typed v2 permits permanent global/site engine modes and the original single custom-profile lifecycle, including originally admitted referenced strengthening with exactly derived page rows. The existing reviewer/Admin distinctions, review checks, original profile restrictions, exact rule pins, site inventory and node-local fields stay in force. Receiver constructs from its own configuration and compares the exact lane, profile validator, existing rule/bot/threat/session/upload checks and target digest; no copying NIC, TLS/key material, accounts, local secrets or entire Config. No external authority grant. Rule-version changes, named base policy/routing/topology/site lifecycle, runtime settings, external trust/application/security-store transitions and general state replication are not added. Original external admission/rejoin boundaries and no temporary exception remain. The v2 schema is within the approved typed Peer Transaction format; existing protected directory and maintenance checker reused.
- Receiver interrupted attempt: existing exact target reconciliation stays unchanged. New explicit named Admin POST /api/ha/sync?action=reconcile_predecessor requires transaction_id, reservation_sha256, base_sha256, ticket, reason, exact current predecessor config/runtime, exact retained durable attempt intent and current peer binding under existing Apply/journal lock. No reapply and no claim that the original action never occurred. Audit records a hash of exact disposition input; immutable receipt retains named actor, ticket and reason. Sender accepts reconciled_predecessor only from the pinned authenticated peer with exact proof/outcome/receipt/current predecessor and unchanged original local committed target. It records peer_predecessor rather than confirmed. Both sides retain divergence fence, including ordinary review journal admission and new peer reservations. No automatic reconciliation, no blind retry, no automatic fence release. A new approved recovery transaction aligning the two peers, arbitrary divergent/orphan/corrupt state recovery, terminal Audit-only interruption reconciliation and source history retention beyond existing authority remain OPEN.
- Existing manual Resume stays available for original pending sender. POST /api/ha/sync?action=verify_readback with exact transaction and reservation ID permits named Operator to sample an already confirmed transaction with exact current local committed target; network outside Apply, pinned HTTPS, exact receipt and fresh remote target then local/journal/identity recheck. Audit records match or mismatch; response is ordered samples with timestamps, not atomic snapshot or future convergence. No traffic ownership assertion or update of retained convergence. New WebGUI controls for explicit predecessor disposition and fresh readback use escaped identifiers and current capability/status; no automatic replay. Runtime/HTTP/browser NOT_RUN.
- Reconnect only existing POST /api/notifications/test and POST /api/syslog/test for named global Operator via policyReviewIdentity (existing OIDC or admitted local stable account, not startup master/service/recovery token). Strict bounded JSON with exact active generation/token, no caller-supplied destination. Reuse existing two-record audit capacity reservation, durable intent, live identity/target recheck and durable outcome. Fixed synthetic message, webhook test EventID equals intent ID. Existing transport implementation and destination allowlist retained; failure is transport_unconfirmed, not proof of nondelivery; audit outcome failure returns uncertain, no auto retry. Apply TryLock held through bounded transport operation to keep management config stable (potential control-plane latency; does not affect HA network lock boundary). Audit exports may generate their normal separate records. Existing UI already passes exact active generation and token; legacy empty-body test clients must supply these fields; retained old assertions are not weakened. No claim external index verification or ticket creation. Full native notification audit failure/revocation/generation race, transport and UI qualification NOT_RUN.
- New Go helper test definitions 3, NOT_RUN. Existing tests unchanged. gofmt only; no compilation, product/source gate tests, CI, build, installation, deployment, external requests or E04.2. No assertion that these changes compile or run.
- Broader original A governance lifecycle, local identity across all stores/management operations, enterprise activation, exact remaining producer coverage, full C1–C5 and HA recovery/rejoin, credential rotation, external fencing/RPO/RTO, real backup/restore/upgrade and all formal qualification remain OPEN. This is substantial but PARTIAL, not entire Owner Decisions A implementation or merge admission. 36 PARTIAL / 1 PLANNED / 0 accepted, fixed C1–C5 OPEN, all 87 original gates and all obligations retained; all release flags false, Merge HOLD, Production NO-GO.

---

# Previous exact roadmap (historical)

# R33 A/F Owner Decisions A — typed HA Peer Transaction integration
Date: 2026-12-11 Asia/Taipei.
Exact sole A/F parent `WAF-Enterprise-R33-A-F-Break-Glass-Recovery-Integration-Worktree-NO-GO.zip` SHA-256 `ef0921836b2b4d566001df9d6805ea9925f9aab195e7cfe9eff4a498b0f680e8`.
E sibling preserved at `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064`; common Checkpoint 90 and all sibling ancestry unchanged. No merge.

## Status
PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED / MERGE_HOLD / Production NO-GO.
This is actual bidirectional transaction-path source for one bounded policy class, not full E04.1 or A/F closeout. No test, compiler, CI, Build, service, migration, installer, deployment or E04.2 invoked. The two new helper-contract test definitions are NOT_RUN; all existing test sources remain byte-identical. Source formatting and artifact integrity only.

## Implemented lane
- Default opt-in `ha.peer_transactions` plus independently configured 32-hex `node_id`/`peer_node_id` and SHA-256 `peer_cert_sha256`; existing configured primary/secondary and `sync_config` required. Native management HTTPS required. Dedicated independently configured inbound `WAF_HA_PEER_TOKEN` and outbound `ha.peer_token` must be distinct from each other and the master credential, bounded printable 32–256 chars, not scope-service credentials. Node IDs and leaf pin must be independently provisioned; no credential provisioning or external trust is fabricated. Outbound normal CA/hostname TLS verification plus exact leaf pin before transmission, direct no-proxy/no-redirect, 5s HTTP timeout and 12s dispatch context (not filesystem hard bound). Existing periodic probe uses the same pin in new mode. Inbound dedicated bearer and exact configured node/role binding, not mTLS/client certificate verification or externally signed human approval. No new normal admin role.
- Supported projection: only existing-site `PagePolicies` lists with exact matching site order/names, no temporary exceptions, no non-page Config changes, exact stable rule snapshots and hashed existing shared context (TLS leaf and other existing local network/credential exclusions). No raw Config transmitted; typed pages only. Canonical empty list normalization across restart. Receiver clones its own full Config and substitutes only page policies. Local NIC/listen/managed IP, TLS paths/key/provider/leaf, users, secrets, routing, credentials and all other local Config fields preserved. Receiver revalidates Config, rule changes, existing bot/threat, upload and session constraints, and reuses existing reviewed staged Apply/rollback with complete rule pinning. Other callers retain original direct and HA mutation fences. Actual application-specific semantic equivalence and rules path differences remain qualification/coverage obligations.
- Sender: existing exact human Proposal, confirmed single/dual authorization as originally permitted, journal begin + durable intent Audit. Before local Apply write typed immutable Peer Reservation and page payload under same journal lock, exact human proposal/intent hashes and original version ID, origin method/actor/reviewer/authorization, local full base/target and shared context/base/target/payload digests, source and target IDs. Fresh role/session/expiry recheck after reservation. Original reviewed durable terminal must be applied before sender prepares immutable attempt. Only then network dispatch is launched; it reopens actual human proposal, intent/outcome, verifies current exact canonical full target and peer record, releases Apply lock before network. No lower-level unconditional HA dispatch. Original cancelled/not-dispatched outcome plus exact predecessor and no attempt permits a distinct durable peer cancellation, never transmission.
- Peer request carries same proof and actual human outcome hash. Receiver independent token/role/node admission, exact CAS of current shared context and base (matching target without record is not authorization), strict typed JSON bounds. Reserve immutable payload+record; write immutable attempt with reserved intent event ID before durable intent Audit. Apply only after durable intent. Actual target runtime/disk/rules readback, terminal Audit and immutable receipt before positive response. Existing exact ID+proof+payload+origin outcome is idempotent; different proof conflicts. Same-ID retry of unresolved attempt never replays Apply; exact target plus retained exact durable intent and disk/readback permits separately audited `reconciled_applied`. Ambiguous predecessor, missing intent, partial/corrupt/orphan record, unsupported topology, unavailable Audit, changed binding or target refuse; unresolved evidence remains fenced. No automatic rollback/replay. Recovery of corrupt/partial or ambiguous base state is NOT_IMPLEMENTED beyond fail-closed retained evidence.
- Sender always first queries exact transaction ID using existing peer-status route, including first dispatch and resume. Same immutable message may be sent after authenticated absence with exact base, or matching reserved/uncertain record; receiver enforces one-time apply. Exact current target, node/role, origin outcome/proof and receipt hash required before durable local confirmation. Local target and journal are rechecked after network. `POST /api/ha/sync` named operator, durable resume-request audit, single-flight dispatch, resumes the only retained pending sender. No automatic restart replay. Legacy push/receipt helpers remain held and cannot dispatch. HTTP or storage failure keeps reservation/attempt unresolved. Status distinguishes retained reserved/uncertain/applied/reconciled/confirmed/not-dispatched and binding conflict; ordinary base/conflict refusal may remain uncertain, not a full durable conflict disposition. No current-convergence assertion from historical ack or legacy digest; external VIP/traffic ownership remains independent.
- WebGUI preserves new startup fields in draft, indicates typed peer configuration and resume; existing status polls project actual retained record. No new trust-edit/automatic activation workflow. Status lookup never creates journal/lock; exact receipt confirmation re-observes existing immutable bytes and syncs files/directories, not a content rewrite. Existing normal role/authorization remains. All actual UI/HTTP behavior NOT_RUN.

## Approved storage and recovery custody
`<configPath>.policy-review/peer-v1/` under existing protected 0700 policy-review directory and same lock. Separate typed canonical 0600 immutable `<ID>.payload.json`, `.reserve.json`, `.attempt.json`, `.terminal.json`; existing bounded reader/writer/fsync/ownership/single-link primitives reused. No new generic journal engine. Max 1024 retained transactions; 1 MiB canonical payload and full wire envelope; each metadata/attempt/terminal max 4 KiB; 512 MiB inclusive logical reserved byte budget (payload + full three-record allowance), not physical filesystem block guarantee. All records validated, max one unresolved transaction, no automatic eviction/deletion, no legacy receipt adoption. Partial/orphan records refuse. Existing human capacity retained separately. Existing original-human recovery can read peer namespace without bypassing peer mutation admission; normal review check refuses unresolved peers.
- Existing offline maintenance `etc/waf` managed inventory captures namespace; new `-verify-package-ha-peer-dir` independently pinned target capability and semantic checker invoked in existing package review state validation for new peer fields or state. Check fixed config directory, typed records, exact source/target identity, committed/settled journal, legacy receipt absence; old target refuses new capability. Existing old `.ha-sync.json` bytes are never read/adopted/deleted; restoration/replacement refuses its presence. Evidence-only backup remains capture, not restore authority. Existing protected prior SOC/Audit custody, E branch and all previous evidence preserved.
- Package checker is read-only; no native backup/restore, downgrade, activation, service owner/mode, power-loss, actual disk-full, fsync, crash or capacity qualification performed. Does not claim privileged rollback resistance, authenticated external signed origin receipt, HA certificate rotation, or recovery of unsupported corrupt/orphan state. No changed persistent authority for B/C/D/E or break-glass/local identity product logic.

## Remaining
E04.1 wider reviewed shared policy types, independent external Peer trust enrollment/rotation and true native TLS, externally approved fencing, RPO/RTO, actual peer/state/key/session replication contracts, complete conflicting/ambiguous predecessor and orphan reconciliation, durable conflict dispositions and continued fresh convergence readback, complete backup/restore qualification, capacity/latency qualification and two-node E04.2 remain OPEN. New lane remains opt-in and is NOT qualified for activation. Other A governance/enterprise activation and all prior C1–C5 obligations remain OPEN. This does not complete all approved HA work or the full Owner A scope. Do not silently widen projection or replace missing external proof with mocks.
Original 37 Slice contracts, 87 Gates, fixed C1–C5, three original Owner decisions, single-actor authorization, all A–F obligations, prior historical evidence, E sibling retained. 36 PARTIAL / 1 PLANNED E04.2 / 0 accepted. All release flags false. Installer/updater NOT_BUILT; Production NO-GO.

---

# Previous exact document (historical)

# R33 A/F Owner Decisions A — restricted named emergency recovery integration
Date: 2026-12-11 Asia/Taipei.
Status: PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED / MERGE_HOLD / Production NO-GO.
Exact sole A/F parent: `abfc4450f968db0e24d7aa7fb75d628d259cf392145c7d5d81e3bd772469c6a0`. E sibling preserved at `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064`.
Owner already approved all three contracts; no new approval requested. This delivery is a partial continuation, NOT the requested full A/F closeout. HA Peer Transaction remains NOT_IMPLEMENTED; all approved HA capacities and obligations remain binding. No new phase, R34, E04.2, merge, tests, CI, compile, Build, deployment or installer.

## Actual emergency source contract
- Default OFF; startup provisioned `WAF_BREAK_GLASS_ACCOUNT_ID` selects an existing enabled stable-ID local admin account. The selected ID is reserved from routine password login. The source requires a pinned existing master token of at least 32 characters, distinct token namespace, explicit literal loopback native TLS management listener, loopback local and remote transport addresses, and no Origin/Referer/Forwarded/Via/X-Forwarded/Sec-Fetch headers. This is cooperative local console custody, not proof of physical console presence or defense against a privileged/malicious local relay. No reverse proxy, remote management listener or browser grant workflow; no automatic enablement on IdP failure. Actual dedicated account provisioning and installation/operator policy remain NOT_RUN. No new persistent credential store; local password hash and existing config authority reused. The selected ID's existing role must be admin; username alone is not authority. Existing account lifecycle and rollback-resistant nonreuse remain OPEN.
- Six separate fixed emergency routes (activate/status/disposition/reconcile/revoke-session/revoke). Activation requires both existing pinned master and selected account password, approved fixed reason code (idp_unavailable/session_incident/transaction_recovery) and bounded non-secret ticket reference. Existing login attempt limiter reused; no ordinary session or OIDC impersonation. New process-only CSPRNG grant has independent ID and bearer hash, stable actor `recovery:acct_...`, monotonic 30-minute maximum, one active grant, no renewal, explicit revoke, timer expiry, recheck of account ID/role/enabled state/password hash and native transport, restart invalidation. A fresh explicitly authenticated activation after old grant ends is not renewal. No automatic fallback; failed or uncertain durable activation audit does not issue a grant. Expiry/revoke invalidates authority before audit; process stop invalidates even if no terminal expiry/revoke audit. No assertion of hard deadline on in-flight filesystem I/O; checks occur before admitted operation.
- Status exposes minimal grant status, not ordinary global admin inventory; exact version disposition reuses existing bounded retained-evidence observer, no historical reconstruction. Both require durable access audit and fresh grant. OIDC local session revoke shares the existing actual protective function, invalidates current pending proposal as existing logic permits, writes new grant-linked intent and terminal/uncertain audit. No automatic restore of revoked sessions on audit failure. Existing legacy master-token protective revoke remains unchanged and separate, not a new authority; no IdP-wide revoke. New grant cannot access general admin routes or create proposals, publish policy, change accounts/roles, disable OIDC/audit, send HA writes, or bypass restore HOLD.
- Exact review outcome reconciliation delegates to existing recovery algorithm, using dedicated authorized callback and recovery actor, no new runtime apply, proposal, exception activation, or dispatch. Existing standalone `coreReviewStoreReady`, exact intent/proposal and terminal IDs/digests, compatible state, full config byte readback, pending set and fsync checks retained. Emergency recovery audit is distinct `policy_review.emergency_outcome_reconciled`, bound to grant ID; retry evidence requires unique retained activation with same actor, valid reason/ticket, expiry/order and no earlier retained revocation/expiry/identity-revocation, original terminal proof and exact recovery audit. Re-read before creating absent outcome; no repair of corrupt records. Diagnostic accepts emergency-specific audit rows without granting them normal approval authority. A retained activation alone is not proof of actual physical custody. Actual fault/restart/expiry race, scan latency, all HTTP behavior and source-gate compatibility NOT_RUN. Recovery limited to existing global review outcome workflow and existing supported scoped evidence when its original proof is valid; not generalized to six API/SOC stores or HA. Existing original human recovery path and OIDC/local approval format retained.
- UI does not advertise a new emergency browser mode; this lane is deliberate local native-console HTTP only. Actual console/operator integration, signed service provisioning, root-owned credential custody, full enterprise activation and legacy compatibility remain open.

## Remaining work — not waived
1. HA sender/receiver persistent transaction including approved max 1024 retained transactions, 1 MiB canonical payload, 4 KiB metadata/receipt, 512 MiB total, no eviction, backup/restore/target validation, post-terminal dispatch outside Apply lock, peer auth/binding, readback and recovery remains NOT_IMPLEMENTED. HA source unchanged; existing prior held paths not a new correction or positive synchronization proof. Actual external peer trust and fencing/RPO/RTO still require evidence; implementation itself is incomplete, not simply a testing blocker.
2. Complete other local governance/API/SOC/retention stores, account lifecycle, issuer/profile/policy and compatibility operations, existing UI/API and enterprise activation, all C1–C5. Break-glass new route source does not constitute fully verified production capability or broad recovery authority.
3. No test or compile executed. Two authored HTTPS fixture test functions NOT_RUN; these are not native service tests or complete recovery fault coverage. Existing tests preserved. Static formatting (gofmt) only. No go test/build/vet, CI, network requests, runtime service, HA or E04.2. This is not a complete plan-A delivery.
4. Original 37 Slice contracts/87 Gates/fixed C1–C5/original three Owner decisions, later single-actor approval and entire A–F obligations unchanged. 36 PARTIAL / 1 PLANNED E04.2 / 0 accepted. All release flags false, Production NO-GO, installer/updater NOT_BUILT. E branch unchanged; no merge. Prior historical evidence preserved.


---

# Previous exact roadmap (historical)

# R33 A/F Owner Decisions A — bounded local identity transaction integration
Status: PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED / MERGE_HOLD / Production NO-GO.
Owner approved all three contracts (local stable identity migration, bounded HA peer transaction, and 30-minute restricted break-glass). This delivery implements the local global policy review lane and its managed offline identity migration, not the complete approved scope. The prior approved HA and break-glass contracts remain OPEN, not unapproved and not waived. No new numbered phase, R34, E04.2, merge, release or deployment. Sole exact A/F parent: 238082e3d3e33f2158ee17feb3b5636fdcf5fe7219070aaa857a0264fa4031e8. E sibling remains unchanged at SHA-256 36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064.

## Actual product paths (source only)
- Config UserConfig.AccountID uses the already present acct_ + 32 lowercase hex format. Reject invalid nonempty IDs and duplicates. Legacy blanks remain readable for legacy login/draft compatibility but cannot authorize new durable global policy review. New stable actor encoding is `local:acct_<32 lower hex>`, independent of the username and OIDC subject namespace. It is an explicit namespace/version discriminator in the existing actor strings, not an OIDC MFA claim or replacement actor database. Historical OIDC strings and old retained bytes are not rewritten. Current account lookup, role, exact session method, token, stable ID, global scope, native TLS, disabled flag, and absence of enterprise/scope-required mode are required. Rechecks occur under existing Apply serialization and before dispatch. Scope policy OIDC lists and all other namedAuditIdentity callers remain unchanged; no general role expansion. Emergency proposal retains its original OIDC MFA gate. Only the existing global policy proposal/decision/history/page-preview lane is extended, not all management routes.
- Existing journal/history validators accept valid same-method local identities, preserving same-actor single-actor Apply and distinct-actor optional approve/reject semantics. Exact existing audit detail and terminal outcome recovery support the same canonical policy actor and same method. No new write authority from mere config match, no re-dispatch, no mixed method recovery, no new generic recovery engine. Existing scoped evidence remains OIDC-only. Other API/SOC/retention/receipt stores are unchanged and must not be described as local-compatible. Local account creation/deletion/role-change lifecycle management routes are still fenced, so complete local account administration and history-wide nonreuse are not delivered.
- Existing whoami response advertises policy_review_admitted and policy_review_actor; WebGUI uses server capability and exact canonical proposal author for the existing graphical Policy Review, page-change and configuration-authoring paths; the original explicit proposal confirmation is retained. Other governance UI capability predicates remain as before. Native TLS is required for the new lane, no enterprise fallback.
- Existing managed offline maintenance gains local-identity-plan/migrate/inspect/recover. A root operator must provide a pinned full backup and exact installed capable checker. Plan is a private O_EXCL file under /var/lib/waf-maintenance with independently reviewed SHA-256, assigned random IDs and exact before/after hashes/sizes. Plan creation does not change live config. Only canonical blank/missing account_id fields are patched at exact JSON token positions; other bytes, existing IDs, password hashes and role/scope values are preserved. Malformed/duplicate/case-alias fields or IDs refuse; existing draft/unresolved review journal refuses. Migration uses existing schema guard, maintenance/state locks, stopped service/writer observations, exact full inventory, private staging, owner/mode/xattr preservation, pinned checker, existing SCHEMA_INTENT/HOLD, atomic replace, directory fsync and exact readback, then completion receipt. Recovery only observes exact predecessor or target and can restore original offline predecessor on explicitly matched review; conflict remains HOLD. No login/GET migration, auto-activation, or arbitrary config target. Existing schema-result/manual-review constraint remains, including ambiguous completion/marker removal boundaries. One bounded migration plan at most 1024 blank accounts; no new runtime account-count cap. This is fixed managed /etc/waf/config.json, not arbitrary custom installation support. All local sessions and in-memory pending authority disappear only by the required actual stopped process/restart, not a new runtime session sweeper.
- Pinned target binary adds read-only -verify-package-local-identity-dir capability. Existing managed package_review_state helper checks stable IDs even without a review journal and refuses an old target lacking the capability. Existing exact journal checker retains and recognizes local actor records. This is compatibility on managed paths calling this helper, not proof of every old installer/rollback route, arbitrary privileged rollback, or whole host restore. External old utilities and older binaries may bypass this helper; remain OPEN. No historical actor backfill. IDs are CSPRNG and current-account uniqueness only, not a durable retired-ID registry, so do not claim absolute historical nonreuse or rollback resistance.
- gofmt of ten changed Go files only; product test/compile/CI/Build/native qualification NOT_RUN. Existing test sources preserved. No actual migration, service activation, live HTTP, browser, external IdP/peer operations or E04.2 performed.

## Remaining approved work and merge blockers
1. Complete all relevant local governance stores and actual account lifecycle/revocation, local/enterprise activation and management operation coverage (including notification tests, other legacy apply/profile paths, all required producers, and historical/downgrade/restore custody). New local policy lane and managed migration do not close C1–C5.
2. HA peer transaction (Owner-approved capacity: max 1024 retained transactions, 1 MiB payload, 4 KiB metadata per record, 512 MiB total) NOT_IMPLEMENTED in this delivery. The previous safe no-send/no-peer-write fence is unchanged, not a new correction or proof of recovery. Typed sender reservation before publication, exact original terminal dispatch outside Apply lock, peer authentication/binding, strict shared field projection, durable receiver reservation/terminal, restart/idempotency/unknown-outcome recovery, backup/restore and actual readback are outstanding. No legacy .ha-sync.json adoption or new peer format created. Real peer trust and external fencing/RPO/RTO remain OPEN.
3. Named, locally activated, nonrenewable 30-minute restricted break-glass grant NOT_IMPLEMENTED. Existing narrowly authorized session revocation/offline recovery unchanged; no master-token expansion or automatic OIDC downgrade. Dedicated recovery identity provisioning, scoped grant activation/revocation/audit/restart semantics and precise recovery authority remain OPEN.
4. All five fixed C1–C5 remain OPEN; original 37 Slice contracts, 87 Gates, original three Owner decisions, later single-actor direction, all A–F residuals and both branch histories retained. 36 PARTIAL / 1 PLANNED E04.2 / 0 accepted. All release flags false; installer/updater NOT_BUILT. No source merge or deployment approval. The present partial implementation is not the one complete A/F closeout requested by the owner.

## Managed operator interface (not executed)
The four added offline commands require a direct child full backup and direct child plan file under the existing private maintenance directory. `local-identity-plan <backup> <plan> --manifest-sha256 <pin> --checker <pinned-runtime> --checker-sha256 <pin>` prepares only. `local-identity-migrate` uses the same inputs plus `--plan-sha256 <reviewed-plan-file-pin> --ack OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED`; writers must already be stopped. `local-identity-inspect` uses the same pinned inputs during an incomplete migration. `local-identity-recover` additionally requires `--observed target|predecessor --review-reference <reference>` and returns the exact predecessor, not a regenerated migration. No command has been invoked in this development environment. The real installer, VM, source/DEB/RPM transitions, login, HTTP/browser, process interruption, disk-full/fsync and downgrade behavior require separate authorized verification.

---

# Previous exact roadmap (historical)

# R33 A/F targeted merge correction — source only, Production NO-GO

Date: 2026-12-11 Asia/Taipei.
Exact sole source parent: `WAF-Enterprise-R33-Gemini-A-F-Candidate-Worktree-NO-GO.zip`, SHA-256 `c30fb48c8c68d474eb9765a0044c1e0c67ce30f874fb94dab0fbf77888fc069c`.
Common frozen branch root: `WAF-Enterprise-R33-CI-Behavioral-Contract-Correction-Worktree-NO-GO.zip`, SHA-256 `eac2579896f1e64754df9d9f7f8825dc8999f855f42f98ba7da6956b91449656`.
ChatGPT E sibling stays unchanged: Fleet Policy Lifecycle Handoff SHA-256 `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064`. No merge or R34.

Disposition: **PARTIAL / IMPLEMENTED_UNTESTED / MERGE_HOLD**. The owner instructed correction of five P0 and three P1 findings. This source correction removes unsafe paths and restores the approved authority boundary, but does not invent approvals for new persistent peer receipts, local-account durable identity migration, break-glass or external trust. It is not a completed A/F implementation.

## Findings and actual source changes

| Finding | Actual change | Residual |
|---|---|---|
| P0-01 compatibility Apply | Remove Gemini's duplicate immediate-submit-and-apply executor; restore existing serialized mutation refusal and narrow route catalogue. Exact legacy PUT without draft returns 409 review_required. Draft PUT/DELETE with exact draft=1 use original draft storage, no runtime publication, recheck existing named local TLS session or original named OIDC operator under applyMu. Existing page workflow now requests confirmation AFTER obtaining version and target digest, before separate decision. | Full legacy API compatibility and active-destination notification tests are not connected; local accounts cannot approve persistent policy transactions. Browser/HTTP behavior NOT_RUN. |
| P0-02 sender ordering | Restore reviewed executor's original HA SyncConfig refusal, remove lower-level pushConfig dispatch, make sync sender explicitly non-dispatching. | No approved post-terminal HA dispatch implemented; actual publication still OPEN. |
| P0-03 receiving/recovery | Restore peer wrapper read-only admission and make peer-config handler refuse even if directly invoked; no peer-driven applyPersistedLocked bypass. | Actual peer reservation/terminal evidence, recovery and safe retry OPEN, not solved by refusal. |
| P0-04 receipt format | Remove HA receipt loading, mutation, eviction, atomic writing and success notification path. Existing config-adjacent path is observed only by Lstat and reports unapproved evidence for offline reconciliation. No creation, parse, overwrite, removal or migration. | Approved durable peer storage/custody and disposition of any real preexisting records remain OPEN. |
| P0-05 stable identity | Restore original OIDC stable actor validation across Policy Review proposal/history/journal, SOC, retention, audit and API Store lanes; remove username-as-governance-actor validation and extra unapproved proposal fields. Existing local AccountID/session binding retained for compatibility, not a durable governance actor. No new account migration; user mutations remain fenced. | Existing blank local IDs and legacy migration, persistent identity method binding, account-management lifecycle and emergency policy need approved decisions. |
| P1-01 HA status | Do not report LocalCommitted, Converged or AckDigest as verified based on live config or digest equality; configured sync reports blocked_unqualified; existing read-only advisory role and external admission/rejoin remain. UI distinguishes requested peer sync and proof not established. | Actual peer readback/provenance and fault recovery remain OPEN. |
| P1-02 enterprise activation | Preflight is read-only local presence/capacity observation; no lockReviewJournal initialization, no claimed ready/activation_verified or audit durability rehearsal. Explicit blockers for external IdP/MFA, journal rehearsal, legacy migration, break-glass. No mode switch or fallback. | Real enterprise activation, emergency contract and notification workflow OPEN. |
| P1-03 custody and ledger | Synchronize in-tree and detached Ledger from Gemini's actual external ledger, preserve all original contract/status fields, append correction observations. Prepend current authority to custody/operation matrices and full roadmap, preserve original and historical records. Normalize authoritative source manifest to common parent's root-relative convention. Restore narrower original Positive Schema ENFORCE lifecycle gate: Gemini's different-profile rollback predicate could allow transition from non-DETECT to ENFORCE, not independently justified. | C1-C5 are all OPEN; broader management producer, semantic backup/restore, migration, recovery, actual external trust and complete formal qualification not closed. |

Existing original single-actor authorization decision is preserved. Named global OIDC Reviewer page-only submission/own apply/withdraw restrictions use existing projection-based diff guard; all other changes retain operator/admin rules. This is not proof of scoped Reviewer or real application acceptance. Original existing OIDC, durable review intent/terminal, upload drain and exception activation behavior remain; no new peer-specific journal authority. Existing local blank AccountID is not treated as stable persistent policy identity. Draft access is an auxiliary operation only, not migration or authorization to publish.

## Evidence and test boundary
Three additional Go test definitions authored for receipt refusal/preservation, exact draft selector and non-mutating preflight; NOT_RUN. All eight original Gemini test methods and previous parent test files retained unchanged, including successful authorized HA/local governance acceptance assertions (not expected to pass while those product lanes are held). Do not weaken them to pass by accepting 403. Original CI/source-gate unresolved HA-success obligation remains; source gate no longer claims reviewed HA dispatch integrated. No tests, compile, Build, CI, deployment, E04.2, real API requests or host modifications. gofmt of changed Go sources only. No independent compile/type-check, browser validation, crash/ENOSPC or native qualification. Archive integrity does not prove product behavior.

## Required owner decisions before full closure
1. Existing non-destructive local account migration and stable actor representation for proposal, journal, history, Audit and all relevant stores; legacy records remain historical without invented identifiers. No same-name account reuse or fake OIDC.
2. Approved peer-specific authorization/provenance and durable operation format/custody/retention/recovery, including unresolved evidence protection; no general Config copy or human impersonation. External trust, fencing and RPO/RTO not assumed.
3. Enterprise activation proof and bounded emergency operations with explicit scope/TTL/audit, no automatic password fallback.
4. Subsequent real HTTP/native/CI and formal qualification approval as needed, not authorized here.

Preserve original 37 Slice contracts (36 PARTIAL, 1 PLANNED E04.2, 0 accepted), 87 unwaived Gates, fixed C1-C5 OPEN, three original owner decisions, all A-F residuals, previous historical source chain, separate E sibling, all release flags false. Installer/updater NOT_BUILT. Production NO-GO. No merge admission.

---

# Previous exact in-tree roadmap (historical)

> Latest Gemini A & F Source Integration (2026-12-11 — Source Only, NOT_RUN, Production NO-GO): Parent `WAF-Enterprise-R33-CI-Behavioral-Contract-Correction-Worktree-NO-GO.zip` (`eac2579896f1e64754df9d9f7f8825dc8999f855f42f98ba7da6956b91449656`). Implemented Core Governance (A.1–A.5, C1–C5 integration: standalone named local accounts with non-reused `AccountID`, `validGovernanceActor`, live user/AccountID recheck, `revokeOther`, enterprise preflight, draft/compatibility routing through `executeReviewedPolicyMutation`, `roleReviewer` page-policy-only boundary, `core_positive_lifecycle.go` ENFORCE profile activate/rollback) and High Availability E04.1 (F.1–F.3: `applyReviewedPersistedLocked` -> `s.ha.pushConfig`, `haPeerAuth` + `handleHAPeerConfig` with `TransactionID` idempotency/conflict via `<configPath>.ha-sync.json`, transport-timeout `uncertain` classification + peer-status query before retry, node-local isolation, external admission/rejoin preservation). All original 37 Slices, 87 Gates, 3 Owner decisions, `NO-GO`, and `NOT_RUN` test status preserved.

---

# R33 merge-preparation — CI & Behavioral Test Contract Correction

2026-12-11 Asia/Taipei. Owner authorized only CI and test-source correction, not product code, test execution, build, deployment or E04.2. Sole parent Event Evidence Correlation SHA-256 `d7ff4d69b32c8fa3bb3a9930c317a10cd14ed3c06a5cfdc838cd678c93e46555`. This is a source checkpoint, not a new phase, Slice, gate, R34, release or qualification. All original 37 Slice contracts, 87 Gates, fixed C1–C5, original three Owner decisions and A–F residual obligations remain binding; 36 PARTIAL / 1 PLANNED / 0 accepted; Production NO-GO.

## Actual correction (NOT_RUN)

- `.github/workflows/ci.yml`: separate existing source/documentation/console-copy/package checks into `source-gates`. Preserve pinned tools, all original commands, existing portable job name, exact-source evidence commands/artifact and browser/vulnerability jobs. Portable job explicitly depends on source-gates but runs despite non-cancelled failures; final mandatory source-result check propagates failure to the original portable job. Individual source/portable steps remain required, with success-or-failure conditions so one failed step does not hide the later checks. No continue-on-error, gate waiver, test skip, deployment or new release acceptance policy. Package shell group retains existing fail-fast shell behavior. Browser fixture step is labeled as such; it is not real HTTP backend qualification. External required-check configuration and actual GitHub semantics remain unverified. Existing release-admission evidence schema and build.sh unchanged.
- `tools/tests/test-production-control-plane-hardening-source.py`: report all reached false requirements with nonzero exit instead of first false requirement; exceptions in older source parsers can still abort. Correct obsolete direct-Apply function-body inspection to existing reviewed executor and its rule-pin rollback call; retain stage-before-live-before-commit source constraint. HA postcommit dispatch remains a required non-pass if missing, now a clear failure instead of a substring lookup exception. Do not treat an old HA helper or current refusal as successful synchronization. Replace the draft-save and newer-draft implementation-spelling assertions with required named HTTP and existing disk/authority behavioral tests. The independent draft-cleanup and console-resume source assertions, existing RBAC/security assertions, and existing behavioral tests remain. Source test existence is not behavior PASS; actual root go test remains required. Full fault-injected reviewed Apply/rollback and authorized HA success behaviors remain unresolved; no claim that the source checks now pass.
- `console_draft_test.go`: preserve every existing test and assertion; append two real loopback TLS HTTP contract tests against the shipping admin mux and actual authorization/config handlers, with temporary durable Audit and config files. `TestR33DraftHTTPContract` demands named local Operator save/resume/delete, 401/403 for unauthenticated/Reviewer save, invalid-draft client refusal, idempotent discard, and unchanged exact active file and runtime Config. It directly re-reads the disk draft and checks the live/draft response distinction. `TestR33UnconfirmedConfigDoesNotPublish` demands no false completion or active mutation without confirmed transaction. These use seeded local sessions, not a real login/migration or live appliance. No production handler, auth, storage, policy or scanner code changed. Current direct mutation fence is expected from source to block the authorized draft test; do not rewrite that assertion to accept 403. Test results NOT_RUN, not reproduced failures.
- Known residual: existing full root/legacy test suite, Markdown review/HA/auth/notification compatibility assertions, old fixture workflows and component build lists have not all been reconciled. Existing HA wrapper test includes obsolete cleartext/write success assumptions; it is retained rather than relaxing the required successful authorized replication contract or granting arbitrary peer writes. Full transaction failure window behavior, actual login, scoped Reviewer page workflow, active notification test, HA and installer tests require the respective product integration and separately authorized execution. No test, compiler, Build, CI dispatch, browser, product import/run or deployment performed.

## Existing product integration work order (owner direction from 2026-12-11)

1. CI and behavioral test contract correction (this bounded source correction; unresolved test contracts remain).
2. Identity and durable transaction/recovery foundation: local account and enterprise OIDC are distinct authentication methods; stable nonreused identity, role/site scope, proposal/journal/history/audit compatibility; explicit enterprise activation preflight and bounded audited emergency authority; no IdP failure fallback. Single-actor versus dual review is independent and existing owner-approved single-actor direction remains until explicitly revised. Required state transitions: not committed, durable committed, uncertain with transaction ID and fence, terminal with evidence before fence release. Preserve existing retention/capacity and three original Owner decisions.
3. Existing UI/API integration: draft save/delete independent of runtime approval; exact version/diff/authorization/confirmation Apply via existing transaction executor; scoped Reviewer page change only; Profiles, legacy PUT compatibility without bypass, active-destination notification tests with generation/token and fixed payload; actual HTTP acceptance and capability-driven UI.
4. HA approved shared-policy synchronization with dedicated peer authority, exact base/target, idempotency/conflict, local network identity/keys/accounts/secrets preserved, send outside Apply lock, local versus peer outcomes distinct, external fencing retained. E04.2 remains PLANNED, not authorized.
5. Upgrade coordinator retaining `sudo ./upgrade.sh` entry, installation-type detection, writer drain, consistent backup, complete artifact validation, migration, original service-state restoration, actual health/traffic checks, reversible-only rollback, managed IP and file custody. Native VM verification and overall qualification require separate approval.

This is execution priority within the original roadmap, not new numbered phases. No source changes to these product areas have been authorized or made in this checkpoint. Stop before identity and durable transaction/recovery implementation pending explicit owner approval.

---

# Current development authority — R33 Event Evidence Correlation

# R33 E06.1/E06.2 — Cross-restart Event Evidence Correlation & Required Producer Coverage

Owner approved exact scope; sole parent Durable Upload Quarantine SHA-256 `1e8f5c594bcac5477221fbd3f6a5923824e118c1b4a0efbaaedda2bad58a6265`. No new phase, R34, persistent format, retention authority, capacity, TTL, E04.2, formal test, build, deployment or installer. Production NO-GO.

## Operator workflow and source contract (NOT_RUN)
- Existing global Reviewer audit search GET `/api/audit/search` accepts a separate exact query mode `evidence=correlation` with exactly one `event_id`, `request_id` or `incident_id`. Same existing reviewIdentity at entry and before response, existing global route RBAC and scoped-route separation; no new privilege or route. Strictly reject mixed, duplicate or malformed filters. Five-second context deadline (not a hard bound on filesystem operations). Existing retained Audit search two-second sub-budget, existing History visibility/custody/clock and lock checks retained. Outbox and current producer observations use nonblocking mutex admission. No raw detail, body, IP, actor, site, free-form action or severity. Correlation-only projection uses existing mask. Each lane is independently observed, max 100 rows with matching count and truncation. No combined atomic snapshot, historical reconstruction or proof of nonoccurrence. Unavailable/busy lanes discard partial results; no inference of missing evidence.
- Event ID queries existing Security History, exact retained Management Audit Event ID, Outbox pending/outcomes and current notification admission. Incident ID queries existing History and exact Outbox Incident ID (where originally retained), current incident window. Request ID queries existing History (access and transaction match) and existing access ring; no inferred Audit/Outbox links. Explicit navigation by IDs present in returned rows, not time/IP joins, no automatic recursive expansion. Legacy records lacking a shared ID are not linked. Existing Audit/History/Outbox evidence authorities remain unchanged. History uses normal default seven-day visibility, not the separate longer policy-window search, which remains available unchanged. Audit retains its own segment scope; Outbox shows retained state including entries awaiting worker sweep; capacity may evict outcomes earlier than TTL. No new retention/delete policy or external index verification. Outbox distinguishes pending, terminal refusal, expiration, transport acceptance and retained receiver assertion; assertions not independent verified indexing, no payload digest or receiver data exposed in new view. Existing SIEM readback remains separate.
- Access and transaction-match existing history batch now has a process-only admission observation attached to the existing access ring entry when a valid request ID exists. Incident threshold producer attaches the same process-only observation to the existing incident window after its checkpoint succeeds. Existing queued History callback records actual append outcome, synchronous offer records immediate outcome; late volatile queue result cannot overwrite completion. Nil History refuses observation. Existing scanner, incident checkpoint, notification admission callbacks and forwarding unchanged. No new persisted field or data store. Current access ring scan capped at 1000; active incident window and notification list are existing bounded state. Per-ID result may disappear on eviction, window retirement or restart, including refusal/uncertainty. Durable successful observations after restart come only from retained original rows; no failure ledger, no backfill, no claim all-producer losslessness. Request and its transaction-match batch share one status; individual rules are not separate commits. Incident checkpoint success remains distinct from History append. Existing management Audit writer not altered; broader coverage remains open.
- Existing Audit WebGUI includes Event Evidence Explorer exact selector, lane summaries, masked rows and clickable returned IDs. Text-only DOM rendering, shared epoch/reset and stale-response rejection. Existing no-store API response and review authorization. No new endpoint, background polling, external request, connector or workflow authority.
- Three authored Go test methods NOT_RUN (exact parser, monotonic admission, no inferred request-to-delivery link). gofmt only; no compiler/test/build/browser/runtime invocation. Actual Go/HTTP/Browser/RBAC/revocation, concurrent callback/queue/eviction, restart, custody and visibility, Audit and Outbox behavior, fault and capacity/throughput, external receiver and all original formal gates remain NOT_RUN. In-process results not guaranteed retained across restart, no cross-store atomicity or immutable external receipt. Existing Audit search read authority unchanged; no new durable search-intent policy.

## Status
A–F PARTIAL / IMPLEMENTED_UNTESTED; C1–C5 OPEN; 36 PARTIAL, 1 PLANNED E04.2, 0 accepted. All 37 original contracts, 87 Gates, three original Owner decisions, prior 88 source chain entries and all residual obligations remain. No waivers. Installer/updater NOT_BUILT; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Production NO-GO.

---

# Previous exact document (historical)

# Current development authority — R33 Durable Upload Quarantine

Exact sole parent Fleet Policy Authoring SHA-256 `90fba9a661828937856ec751f1c0d5db98e7d684df036376f0ed21fdf0bf6335`. Owner approved original E11.3 optional local durable infected-entity custody, default OFF, independently protected storage outside ordinary backups, global 8 items / 16 MiB / 24 hours. Existing scanner/blocked decision, per-site policy/TTL, MFA RBAC and Audit retained. Separate local store, bounded integrity/readback, restart inventory, retained original expiry, durable deletion and metadata-only storage health. No automatic activation, raw download, release, replay, remote storage, new phase or R34. Three synthetic authored Go methods NOT_RUN; gofmt and artifact checks only. All A–F PARTIAL / IMPLEMENTED_UNTESTED; C1–C5 OPEN; 36 PARTIAL / 1 PLANNED / 0 accepted; original 37 contracts, 87 Gates and three original Owner decisions retained. Historical source chain 87 prior physically verified (prior supplement receipt); no historical test promotion. All release flags false, Production NO-GO; installer/updater NOT_BUILT. See `E11_DURABLE_QUARANTINE.md`. Previous text below remains historical.

---

# Current development authority — R33 Fleet Policy Authoring

Exact sole parent WebSocket Graceful Close SHA-256 `63e78b7569f17401edbe65c0c5c403c3780ba623e33638f57ee0acf0c2587c0a`. Owner approved original E05.4 policy authoring and independent target preparation only. Existing local Fleet UI, node-pinned identity, candidate validation, RBAC, durable Audit and Stage/Apply retained. Per-node editable JSON, before/after field diff, independent pre-stage target calculation, exact private Stage-only export, and prepared target mismatch refusal before proposal. No automatic Stage/Apply, package execution, new phase or R34. Three authored test methods NOT_RUN; gofmt and artifact checks only. All A–F PARTIAL / IMPLEMENTED_UNTESTED, C1–C5 OPEN, 36 PARTIAL / 1 PLANNED / 0 accepted, original 37 contracts, 87 gates and three Owner decisions retained. All release flags false; Production NO-GO. See `E_FLEET_POLICY_AUTHORING.md`. Previous content below is historical.

---

# Current development authority — R33 WebSocket Graceful Close

Exact sole parent Fleet Package Maintenance SHA-256 `df92e78467baf99cdbcea7c89e83dc05f03255b7f8aab193c39ea3466c262e7e`. Owner approved original E14.1–E14.3 only. Existing protocol, reviewed long-session limits and bidirectional inspector retained; fixed 5s peer-initiated reciprocal Close, managed duplex relay methods with fenced join before terminal audit and slot release, metadata-only local write/return observations, and bounded handshake flush. Forced stops remain hard stops. See `E_WEBSOCKET_GRACEFUL_CLOSE.md`. Actual target Go 1.26.9 copy dispatch, native behavior, timers, concurrency, browser/backend/Coraza, policy lifecycle, Audit and HA qualification remain OPEN. Three authored regression methods NOT_RUN; gofmt only, artifact integrity only. No build, formal tests, installation, deployment or E04.2. All A–F PARTIAL / IMPLEMENTED_UNTESTED; C1–C5 OPEN; 36 PARTIAL / 1 PLANNED / 0 accepted; 37 original contracts, 87 gates and three Owner decisions preserved. All release flags false; Production NO-GO. No R34 or new phase. Earlier material below is historical.

---

# Current development authority — R33 Fleet Package Maintenance

Exact sole parent Upload Mode Drain source SHA-256 `c3f9bac34f38dc85895c370860c35156afc9bfe9ba6f91ae21db3f7ddc8d6090`. Original E05.4 optional local Fleet WebGUI now supports reviewed native package approval inventory, exact per-batch handoff, retained copied receipt verification and fresh target readback. See `E_FLEET_PACKAGE_MAINTENANCE.md`. No remote package execution, installer/node changes or new authority. Native compatibility, external fencing, true provenance, remote execution, HA, actual package/host/browser qualification remain open. One authored regression method NOT_RUN; gofmt only. No build, formal tests, live operation, installation, deployment or E04.2. A–F PARTIAL / IMPLEMENTED_UNTESTED; C1–C5 OPEN; 36 PARTIAL / 1 PLANNED / 0 accepted; original 37 contracts, 87 gates and three Owner decisions remain. All release flags false; Production NO-GO. No R34 or new phase. Prior material below remains historical.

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

# Current development authority — R33 Convergence D WebSocket Security

Exact sole parent `WAF-Enterprise-R33-Convergence-C-Application-Security-Integration-Worktree-NO-GO.zip` SHA-256 `c18c85e0ae72d1510604d4f3e931e81d205c9bf3b6d0b0df0b02479498fbef5f`. Owner authorized direct D implementation without formal tests or deployment. A, B, C remain PARTIAL, fixed C1–C5 OPEN; D now PARTIAL / IMPLEMENTED_UNTESTED, E–F NOT_STARTED, E04.2 PLANNED. Existing 37 Slice contracts and statuses, all 87 historical gates, all A/B/C residuals and three prior Owner decisions retained. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34, new stage or test campaign.

Actual source: optional reviewed 60–600s lifetime and exact browser compression offer decline-by-omission; legacy defaults preserved, bidirectional contracts required, compression not negotiated, 60s handshake attachment and non-sliding assembly guard for longer sessions, existing bounded protocol/inspection and runtime drain preserved. Existing named global MFA Reviewer endpoint reports runtime-local bounded session metadata; no new mutation authority. No actual browser, backend, HA or transport qualification. No compilation, formal tests, Build, Git or deployment. Three deferred methods NOT_RUN, gofmt only. See `D_WEBSOCKET_SECURITY_INTEGRATION.md`. All historical statements below remain historical.

---

# Current development authority — R33 Convergence C Application Security Integration

Exact sole parent `WAF-Enterprise-R33-Convergence-B-Upload-Malware-Scanning-Worktree-NO-GO.zip` SHA-256 `7a23c2ceab7082939af1ced800a57a439f6cfcd221d389e9ca0778ab752869bc`. Owner authorized direct C implementation without formal tests or deployment. A and B remain PARTIAL, fixed C1–C5 OPEN, C now PARTIAL / IMPLEMENTED_UNTESTED, D–F NOT_STARTED, E04.2 PLANNED. Existing 37 Slice contracts and statuses, all 87 historical gates, all A/B residuals and three prior Owner decisions retained. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34, new stage or test campaign.

Actual source: optional CSRF per-key validity windows at both proof gates, two-key overlap via existing reviewed policy, configured vs time-eligible IDs; legacy unscheduled keys retained. CSRF dedicated key separation across sites, cookie and Bot; optional same-site exact session metadata contract, internal WAF cookie exclusion. Existing Cookie signed sidecar and dual-key verification retained, status distinguishes configured/time-eligible IDs. Existing advisory Bot/device/threat engines, upload, HA and other co-binding prohibitions retained. No live application, signing or external trust activation. No compilation, formal tests, Build, Git or deployment. Two deferred methods NOT_RUN, gofmt only. See `C_APPLICATION_TRUST_INTEGRATION.md`. All historical statements below remain historical.

---

# Current development authority — R33 Convergence B Upload Malware Scanning

Exact sole parent `WAF-Enterprise-Convergence-A-R33-Implementation-First-Core-Governance-State-Recovery-Audit-Capacity-Reservation-Worktree-NO-GO.zip` SHA-256 `a2cde89c87a96c3317458f4131ee940d14653af49a8302c2b4ff594a30343d25`. Owner explicitly authorized B (E11.1–E11.3) direct implementation without formal tests or deployment, A remains PARTIAL, fixed C1–C5 OPEN, C–F NOT_STARTED, E04.2 PLANNED. B now PARTIAL / IMPLEMENTED_UNTESTED, not full source closure. Existing 37 Slice contracts and statuses, all 87 historical gates, all A residuals and the three prior Owner decisions remain. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34, new stage or test campaign.

Actual integration: `upload_clamd.go`, platform peer adapters and `main.go` add optional local operator-approved ClamAV startup contract and bind the existing scanner, capture/forward gate and failure policy; fixed local Unix transport, nonroot peer UID, PID and bounded deadline/reply validation; PING/VERSION and signature date, exact local INSTREAM, fail closed. Site/policy immutable within process, dedicated native port, HA/co-binding and AI disabled on protected site, no unscanned activation. `scanner_adapter.go`, `upload_failure_policy.go`, `static/admin.html` connect existing health and quarantine routes to named global MFA Console, metadata only and deletion audit truth; source debug capture disabled and match content redacted on protected site. `upload_scan_gate.go` comments reflect actual startup binding; existing exact-byte gate retained. No formal tests, Build, Git, deployment, engine execution or installation. Go formatting only. See `E11_UPLOAD_SCANNING_LOCAL_OPERATOR.md` for actual configuration and limits. No external service or raw quarantine export. Actual engine/config trust and coverage are external operator obligations; no assertion of complete scan coverage independently proved. All original dependencies remain unwaived. All historical statements below remain historical.

---

> Current development source: Audit Capacity Reservation (identifier only), exact parent `bf102e52570ec061bafb8961df97838b17d3e63faedef7faff1f67e8d6aa205d`. Existing Audit writer reserves one SOC or two notification ordinary record slots before mutation, protects against competing appenders, retains original recovery reserve and evidence without deletion. See `CORE_GOVERNANCE_STATE_RECOVERY_AUDIT_CAPACITY_RESERVATION.md`. All tests NOT_RUN; no build/deployment. A PARTIAL, C1–C5 OPEN; B–F NOT_STARTED; all historical obligations and three Owner decisions retained; Production NO-GO. Earlier statements below historical.

---

> Current delivery: Convergence A Management Audit Boundary (filename identifier only); sole exact History Worker Completion parent `cce138fe17226ebdda5c9ae766448feceb006235da94317f47b951ef33caf832`. Existing global notification review actions require durable selector intent and actual linked terminal; logout reports local session invalidation separately from Audit confirmation. See `CORE_GOVERNANCE_STATE_RECOVERY_MANAGEMENT_AUDIT_BOUNDARY.md`. All three owner decisions remain effective. A PARTIAL / IMPLEMENTED_UNTESTED; C1–C5 OPEN 0/5; 36 PARTIAL/1 PLANNED/0 accepted; B–F NOT_STARTED; E04.2 PLANNED; 87 unwaived gates; all release flags false, Production NO-GO. Two Go methods NOT_RUN, no build/formal review/native/deployment. Earlier statements below historical.

---

> Current delivery: Convergence A History Worker Completion (filename identifier only); sole exact Captured State Identity Integrity parent `d8110eb079e44f453b0675690c2f70a277992c4b00ef2819f21a4c567aeff187`. C4 existing Security History async worker delivers actual admission result to extant attack-notification identity without regressions, replay or new store. See `CORE_GOVERNANCE_STATE_RECOVERY_HISTORY_WORKER_COMPLETION.md`. All three owner decisions remain effective. A PARTIAL / IMPLEMENTED_UNTESTED; C1–C5 OPEN 0/5; 36 PARTIAL/1 PLANNED/0 accepted; B–F NOT_STARTED; E04.2 PLANNED; 87 unwaived gates; all release flags false, Production NO-GO. Two Go methods NOT_RUN, no build/formal review/native/deployment. Earlier statements below historical.

---

> Current delivery: Convergence A Captured State Identity Integrity (filename identifier only); sole exact SOC Evidence-only Backup parent `95d3653be4f605fad242779f8c3e45f887f12998e8d2719c40ef50225981ebe9`. Existing offline API-state target admission refuses colliding effective loader map identities in Site Map, Sequence (including v1 legacy edge rekey and nested operation maps), Locator, Relationship and BOLA Candidate captures. No runtime/advisory/enforcement, state format, migration, restore authority or SOC changes. See `CORE_GOVERNANCE_STATE_RECOVERY_CAPTURED_STATE_IDENTITY_INTEGRITY.md`. All three owner decisions remain effective. A PARTIAL / IMPLEMENTED_UNTESTED; C1–C5 OPEN 0/5; 36 PARTIAL/1 PLANNED/0 accepted; B–F NOT_STARTED; E04.2 PLANNED; 87 unwaived gates; all release flags false, Production NO-GO. One Go method/19 synthetic cases NOT_RUN, no build/formal review/native/deployment. Earlier statements below historical.

---

> Current delivery: Convergence A SOC Evidence-only Backup (filename identifier only); sole exact SOC Cross-Restart Linkage parent `78611b69c0386c93cc90da67a4d5d434a0146b2f39cc030df320cc25a4f99bb6`. Owner chose historical Journal compatibility (Audit unverified), exact Restore predecessor preservation/refuse differences, and bounded Evidence-only Backup. Existing offline helper captures and verifies fixed SOC/residue/Audit evidence only, distinct non-restorable schema; original locks/HOLD/restore rules retained, no repair/replay. See `CORE_GOVERNANCE_STATE_RECOVERY_SOC_EVIDENCE_ONLY_BACKUP.md`. A PARTIAL / IMPLEMENTED_UNTESTED; C1–C5 OPEN 0/5; 36 PARTIAL/1 PLANNED/0 accepted; all original obligations and 87 gates unwaived; B–F NOT_STARTED, E04.2 PLANNED. Two deferred Python tests NOT_RUN; no build/formal tests/deployment. All release flags false, Production NO-GO. Earlier statements below historical.

---

> Current delivery: Convergence A SOC Cross-Restart Linkage (filename identifier only), sole exact Outbox State Custody parent `7d7f00e58f065b0ab55eefc12168a6b6dde92e224f5c3d32eee718dcc85d1fcc`. New SOC operation reserves original Audit ID in canonical journal, requires exact retained terminal before new admission/success; interrupted stages retained/refused; existing Restore staging preserves exact current SOC/Audit predecessor inventory. Legacy Audit coverage unknown, divergent restore and residue capture/adjudication remain OPEN. See `CORE_GOVERNANCE_STATE_RECOVERY_SOC_CROSS_RESTART_LINKAGE.md` and `CORE_GOVERNANCE_STATE_RECOVERY_SOC_CROSS_RESTART_LINKAGE_STATUS.json`. All original obligations retained; A PARTIAL / IMPLEMENTED_UNTESTED, C1–C5 OPEN 0/5, 36 PARTIAL/1 PLANNED/0 accepted, 87 unwaived gates; B–F NOT_STARTED, E04.2 PLANNED, all release flags false, Production NO-GO. Tests/build NOT_RUN, formal review/native DEFERRED; no product execution. Earlier statements below historical.

---

> Current delivery: Convergence A Outbox State Custody (filename identifier only), sole exact Event Producer Admission parent `0d8b1c5e1eb55b3b18f39d394ebf2128e5d15f169ca4d041a935d9f9f69eaaf8`. Shared existing pinned committed Outbox target admission now covers Standalone restore staging and source upgrade as well as DEB/RPM. Exact scoped inventory, descriptor bytes and pre/post observations required; partial, unknown or incompatible state refuses; no repair, migration, activation or delivery. All original obligations retained. See `CORE_GOVERNANCE_STATE_RECOVERY_OUTBOX_STATE_CUSTODY.md` and `CORE_GOVERNANCE_STATE_RECOVERY_OUTBOX_STATE_CUSTODY_STATUS.json`. A PARTIAL / IMPLEMENTED_UNTESTED; C1–C5 OPEN 0/5; 36 PARTIAL/1 PLANNED/0 accepted; 87 historical gates unwaived; B–F NOT_STARTED; E04.2 PLANNED; tests/build NOT_RUN, formal review/native qualification DEFERRED; Installer NOT_BUILT; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false; Production NO-GO. Three deferred Python test definitions; no product execution. Earlier statements below historical.

---

> Current delivery: Convergence A Event Producer Admission (filename identifier only), sole exact Issuer Local Retirement parent `b1909ccea2c0a8d842aabad89d883e5d4e7afae55a90c639d69d6319e42c0cc2`. Existing notifier producer paths now bind actual local webhook admission and initial attack-notification Security History admission to their existing process-local event rows; async outbox worker reports the real commit/refusal/uncertainty, with monotonic enqueue update. Existing notifications GET and Console correlate bounded retained outbox snapshot by event ID, without claiming receiver confirmation. Existing storage format, Retry/TTL, policy pins, capacity, Syslog and receiver assertions unchanged. See `CORE_GOVERNANCE_STATE_RECOVERY_EVENT_PRODUCER_ADMISSION.md` and `CORE_GOVERNANCE_STATE_RECOVERY_EVENT_PRODUCER_ADMISSION_STATUS.json`. All original 37 contracts and 87 historical gates retained; A PARTIAL / IMPLEMENTED_UNTESTED; fixed C1–C5 OPEN 0/5; 36 PARTIAL, 1 PLANNED, 0 accepted; B–F NOT_STARTED; E04.2 PLANNED; formal tests/build NOT_RUN, formal review/native qualification DEFERRED, Installer NOT_BUILT, scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false, Production NO-GO. One deferred Go test method; no product execution. Earlier statements below historical; current Ledger authoritative.

---

> Current delivery: Convergence A Issuer Local Retirement (filename identifier only), sole exact GraphQL Named Lifecycle parent `74b9f0010ec782b33a3c40285cb3786e7bbce433cc4c7e932cd6d3fcd34ec9a3`. Fixed C1–C5 OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. Existing reviewed issuer endpoint supports exact server-derived local disable of an existing enabled unreferenced issuer without changing trust fields; Console includes all existing issuer parameters and explicit retirement. No new trust activation, external refresh, route, role or TLS change. See `CORE_GOVERNANCE_STATE_RECOVERY_ISSUER_LOCAL_RETIREMENT.md` and `CORE_GOVERNANCE_STATE_RECOVERY_ISSUER_LOCAL_RETIREMENT_STATUS.json`. All original 37 contracts and 87 historical gates retained; B–F NOT_STARTED; E04.2 PLANNED; 36 PARTIAL / 1 PLANNED / 0 accepted. One deferred Go test method; no build/formal tests/review/scan/deployment. Production NO-GO; all release flags false. Earlier statements below historical; current Ledger authoritative.

---

> Current delivery: Convergence A GraphQL Named Lifecycle (filename identifier only), sole exact SOC Durable Audit parent `1209c41f7aee86d18addab75b3b9d1506e0cfc7f5725c616f33a59af1ff00b43`. Fixed C1–C5 OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. Existing named GraphQL advisory policies can transition LEARN→DETECT and be explicitly edited from DETECT back to LEARN under an unchanged enforced endpoint fallback; all other policy rows and contracts unchanged. Existing named mode transitions are exposed by Console only when its advisory snapshot matches existing server isolation checks. No new policy shadow, routes, roles or trust activation. See `CORE_GOVERNANCE_STATE_RECOVERY_GRAPHQL_NAMED_LIFECYCLE.md` and `CORE_GOVERNANCE_STATE_RECOVERY_GRAPHQL_NAMED_LIFECYCLE_STATUS.json`. All original 37 contracts and 87 historical gates retained; B–F NOT_STARTED; E04.2 PLANNED; 36 PARTIAL / 1 PLANNED / 0 accepted. One deferred Go test method; no build/formal tests/review/scan/deployment. Production NO-GO; all release flags false. Earlier statements below historical; current Ledger authoritative.

---

> Current delivery: Convergence A SOC Durable Audit (filename identifier only), sole exact SOC Receipt Recovery parent `4a34c23924a4921b7ed91aae57c0cb2d3a2aefea0d07c0de8b280bc00fe0248b`. Fixed C1–C5 OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. New Local SOC transactions require available Audit storage before dispatch and durable original operation-bound Audit after journal commit before success; failure after commit fences the existing process. Exact receipt-only recovery remains unchanged in authority and does not reverify historical Admin Audit. Notification volatile list and direct mutation restrictions unchanged. See `CORE_GOVERNANCE_STATE_RECOVERY_SOC_DURABLE_AUDIT.md` and `CORE_GOVERNANCE_STATE_RECOVERY_SOC_DURABLE_AUDIT_STATUS.json`. All original 37 contracts and 87 historical gates retained; B–F NOT_STARTED; E04.2 PLANNED; 36 PARTIAL / 1 PLANNED / 0 accepted. One new Go test method and existing journey extension NOT_RUN; no build/formal tests/review/scan/deployment. Production NO-GO; all release flags false. Earlier statements below historical; current Ledger authoritative.

---

> Current delivery: Convergence A SOC Receipt Recovery (filename identifier only), sole exact Multiple Pending Outcome Recovery parent `280dec0acfd75e670f3c204e5579e754f55ab211de815b7b0b39cc9de196b189`. Fixed C1–C5 OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. Existing local SOC exact retained operation receipt can be confirmed under continuing process fence; no new mutation or fence release. See `CORE_GOVERNANCE_STATE_RECOVERY_SOC_RECEIPT.md` and `CORE_GOVERNANCE_STATE_RECOVERY_SOC_RECEIPT_STATUS.json`. All original 37 contracts and 87 historical gates retained; B–F NOT_STARTED; E04.2 PLANNED; 36 PARTIAL / 1 PLANNED / 0 accepted. New Go test method (four subcases) and existing journey extension NOT_RUN; no build/formal tests/review/scan/deployment. Production NO-GO; all release flags false. Earlier statements below historical; current Ledger authoritative.

---

> Current delivery: Convergence A Multiple Pending Outcome Recovery (filename identifier only), sole exact Manual Recovery Custody parent `12184b20da5b1494b5255bb2e6cdb00cd01c464f2aa32c3855904184a687bf2c`. Fixed C1–C5 OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. Existing per-version reconciliation permits only exact retained not_dispatched evidence for multi-pending non-overlapping digest snapshots; other pending fences retained. Partial/corrupt records not repaired. See `CORE_GOVERNANCE_STATE_RECOVERY_MULTIPLE_PENDING_OUTCOME.md` and `CORE_GOVERNANCE_STATE_RECOVERY_MULTIPLE_PENDING_OUTCOME_STATUS.json`. All original 37 contracts and 87 historical gates retained; B–F NOT_STARTED; E04.2 PLANNED; 36 PARTIAL / 1 PLANNED / 0 accepted. One new Go test method (ten cases) NOT_RUN; no build/formal tests/review/scan/deployment. Production NO-GO; all release flags false. Earlier statements below historical; current Ledger authoritative.

---

> Current delivery: Convergence A Manual Recovery Custody (filename identifier only), sole exact Unresolved Intent Disposition parent `630cb910b2194cd5739d9062545be110c09b9365abaafbec2cb8f20803e27f18`. Fixed C1–C5 OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. Existing offline verify optionally persists exact managed-image manual-review custody evidence only; no terminal inference, restore admission, replay, or fence release. See `CORE_GOVERNANCE_STATE_RECOVERY_MANUAL_CUSTODY.md` and `CORE_GOVERNANCE_STATE_RECOVERY_MANUAL_CUSTODY_STATUS.json`. All original 37 contracts and 87 historical gates retained; B–F NOT_STARTED; E04.2 PLANNED; 36 PARTIAL / 1 PLANNED / 0 accepted. Two new Python test methods NOT_RUN; no build/formal tests/review/scan/deployment. Production NO-GO; all release flags false. Earlier statements below historical; current Ledger authoritative.

---

> Current delivery: Convergence A Unresolved Intent Disposition (filename identifier only), sole exact Emergency Outcome Recovery parent `71551f968d8a2391e6cfab7d872d8dd40b521806bf8247713296dac51ab04300`. Fixed C1–C5 OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. Existing Policy Review History now offers a named global MFA Admin-only, exact-version retained-evidence observation for possible historical orphan and missing terminal; no outcome inference, no write, no replay, no fence release. See `CORE_GOVERNANCE_STATE_RECOVERY_UNRESOLVED_INTENT.md` and `CORE_GOVERNANCE_STATE_RECOVERY_UNRESOLVED_INTENT_STATUS.json`. All original 37 contracts and 87 historical gates retained; B–F NOT_STARTED; E04.2 PLANNED; 36 PARTIAL / 1 PLANNED / 0 accepted. One new Go test method (nine cases) NOT_RUN; no build/formal tests/review/scan/deployment. Production NO-GO; all release flags false. Earlier statements below historical; current Ledger authoritative.

---

> Current delivery: Convergence A Emergency Outcome Recovery (filename identifier only), sole exact Scoped Outcome Recovery parent `c9a82bbbb85224a0c9af1e5fac54f1b2a7a544f591687216e77ca9e1471d4976`. Fixed C1–C5 OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. Existing exact missing-outcome reconciliation extends to emergency review with complete retained terminal proof, never dispatches or reactivates an exception. See `CORE_GOVERNANCE_STATE_RECOVERY_EMERGENCY_OUTCOME.md` and `CORE_GOVERNANCE_STATE_RECOVERY_EMERGENCY_OUTCOME_STATUS.json`. All 37 original contracts and 87 historical gates retained; B–F NOT_STARTED; E04.2 PLANNED; 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; all release flags false. Two new Go test definitions (seven table cases plus gate assertions) NOT_RUN; no build/formal tests/review/scan/deployment. Earlier statements below historical; current Ledger authoritative.

---

> Current delivery: Convergence A Scoped Outcome Recovery (filename identifier only), sole exact Journal-Reservation parent `86d7859713c279b204fa33ce01d90868e41933f5be7bd175b932507102aabdea`. Fixed C1–C5 OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. Existing exact missing-outcome reconciliation extends to scoped review with complete retained terminal proof, no new authority or dispatch. See `CORE_GOVERNANCE_STATE_RECOVERY_SCOPED_OUTCOME.md` and `CORE_GOVERNANCE_STATE_RECOVERY_SCOPED_OUTCOME_STATUS.json`. All 37 original contracts and 87 historical gates retained, B–F NOT_STARTED, E04.2 PLANNED, 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; all release flags false. One new Go test definition (nine cases) NOT_RUN; no build/formal tests/review/scan/deployment. Earlier statements below historical; current Ledger authoritative.

---

> Current delivery: Convergence A Journal Reservation (delivery identifier only), exact sole Journal-Retention parent `30557871d924ae6ede528a8682a1efde3b52e90445d53b3e82730c76d79a36e2`. Fixed owner-approved C1–C5 remain OPEN; A PARTIAL / IMPLEMENTED_UNTESTED. Global and scoped Policy Review reserve existing durable journal before apply-intent audit; no dispatch on uncertain reservation/audit. See `CORE_GOVERNANCE_STATE_RECOVERY_JOURNAL_RESERVATION.md` and `CORE_GOVERNANCE_STATE_RECOVERY_JOURNAL_RESERVATION_STATUS.json`. Original 37 contracts and 87 historical gates retained. B–F NOT_STARTED; E04.2 PLANNED. 36 PARTIAL / 1 PLANNED / 0 accepted. Production NO-GO; all release flags false. Two new Go test definitions NOT_RUN; no build/formal tests/review/scan/deployment. Earlier statements below historical.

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

# WAF Enterprise — Full 37-Slice Roadmap (Convergence A authoritative checkpoint)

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

## Current 37-Slice status (authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PARTIAL | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PARTIAL | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PARTIAL | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

## Convergence overlay

- E01.2: Existing captured rule and TLS pair custody reused for deterministic staged rotation; full external dependency custody open.
- E02.1: Reviewed GraphQL unbound schema/LEARN maintenance, new positive profile without replacing deployment, Identity DETECT against existing enabled issuer, two v2 stores with prepared/published recovery; enforcement transitions and external trust open.
- E05.2: Existing scoped API inventory export gains bounded settled per-operation modes/profile metadata; rotation changes site binding; full jobs and other scoped management open.
- E05.3: Single-actor global MFA Admin pinned native leaf rotation and new-generation exact manual deny paths; no arbitrary credential writes or automatic renewal; broader site/TLS authority open.
- E06.1: Positive and identity durable audit/prepare/publish/terminal/clear and exact recovery; pending telemetry gaps, preprepared orphan and receiver evidence open.
- E07.2: Known v1-to-v2 positive/identity state compatibility and existing target/backup/TLS custody; pending refusal, full migration/native recovery open.

A PARTIAL; B/C/D/E/F NOT_STARTED under this campaign; E04.2 PLANNED. Original contracts and all pending M/O/X/Q obligations in the exact copied full convergence roadmap remain unchanged except for the current A continuation evidence above.

---

# WAF Enterprise — Full 37-Slice Roadmap (Convergence A authoritative checkpoint)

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

## Current 37-Slice status (authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PARTIAL | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PARTIAL | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PARTIAL | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

## Convergence overlay

- E01.2: Captured rule closure retained; pinned native TLS credential pair custody on guarded target; external rule dependencies open.
- E02.1: Existing GraphQL schema and LEARN policy authoring with exact preview-confirm and v2 prepared/published recovery; mode/delete and identity/positive schema open.
- E05.2: Named scoped MFA bounded current site API operation inventory export; full proxy/jobs and other exports open.
- E05.3: Native HTTP/TLS generation with server leaf pin and reviewed new concrete listener, protected exact-host retirement and existing single actor authority; full TLS credential lifecycle and external generation custody open.
- E06.1: GraphQL durable audit intent/result and exact recovery; no all-producer lossless or receiver guarantee, pending telemetry omissions and preprepared orphan remain.
- E07.2: Guarded stage compares known live lineage, pinned TLS target receipt and clean GraphQL version migration; full external custody/native recovery remain open.

A PARTIAL; B/C/D/E/F NOT_STARTED under this campaign; E04.2 PLANNED. Original contracts and all pending M/O/X/Q obligations in the exact copied full convergence roadmap remain unchanged except for the current A continuation evidence above.

---

# WAF Enterprise — Full 37-Slice Roadmap (Convergence A authoritative checkpoint)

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

## Current 37-Slice status (authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PARTIAL | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PARTIAL | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PARTIAL | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

## Convergence overlay

- E01.2: Reviewed basic site lifecycle exact rule pins and guarded captured target core-state receipt; external rule closure remains open.
- E02.1: Schema v3 prepared/published cancellation and clean migration; other API authoring still open.
- E02.2: BOLA v3 prepared/published cancellation, retained original audit intent and explicit recovery; pre-marker orphans remain.
- E05.2: Exact digest named site MFA reviewed delegated literal DENY patch, no broader scoped mutation authority.
- E05.3: Existing single actor global MFA Admin basic HTTP site generation/retirement and unbound custom profile inventory; old backup revival and full TLS/listener lifecycle open.
- E06.1: Opt-in synchronous existing security history append and separate process-local uncertainty count; no lossless/receiver guarantee.
- E07.2: Exact target core-state receipt and supported clean v3 migration; full semantic migration/native restore/rollback remains open.

A PARTIAL; B/C/D/E/F NOT_STARTED under this campaign; E04.2 PLANNED. Original contracts and all pending M/O/X/Q obligations in the exact copied full convergence roadmap remain unchanged except for the current A continuation evidence above.

---

# WAF Enterprise — Full 37-Slice Roadmap (Convergence A authoritative checkpoint)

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

## Current 37-Slice status (authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PARTIAL | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PARTIAL | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PARTIAL | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

## Convergence overlay

- E01.2: Existing closed rulebundle/Coraza parser checks captured rule dependency closure with exact target; unsupported external paths remain refused.
- E02.1: Actual exact reviewed site-bound Match and same-contract version Compare, v3 graph and prepared/published state; advisory only.
- E02.2: Contract prepared-base cancel extends existing recovery authority; BOLA/schema prepublication and other orphan obligations retained.
- E05.2: Scoped frozen Coraza request-phase GET/HEAD execution via existing live MFA site binding and audit; not full proxy/job.
- E05.3: Existing single-actor topology review for node/pool inventory/member changes and trust-equivalent site rebind; site creation/deletion still fenced.
- E06.1: Distinct prepared-base cancel/refusal evidence; no original terminal fabrication or all-producer/receiver durability claim.
- E07.2: Existing guarded offline version migration adds clean v2/v3 and captured rule closure exact-target admission; semantic migration/native restore remain open.

A PARTIAL; B/C/D/E/F NOT_STARTED under this campaign; E04.2 PLANNED. Original contracts and all pending M/O/X/Q obligations in the exact copied full convergence roadmap remain unchanged except for the current A continuation evidence above.

---

# WAF Enterprise — Full 37-Slice Roadmap (Convergence A authoritative checkpoint)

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

## Current 37-Slice status (authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PARTIAL | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PARTIAL | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PARTIAL | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

## Convergence overlay

- E01.2: Direct rule entry custody in fixed captured image and existing managed-rule checker on source restore; transitive legacy dependency custody still open.
- E02.1: Exact advisory JSON OpenAPI import and v2 pending state; GET drift no longer writes bindings; other authoring remains fenced.
- E02.2: Missing terminal explicit published-state recovery with exact durable snapshot and retained intent; orphan diagnostics only, unresolved evidence stays fenced.
- E05.2: Scoped named MFA exact binding literal route preview with durable metadata audit; not a live test/job or Coraza verdict.
- E05.3: Isolated existing pool weight/LB and equivalent site rebind through single actor named MFA Admin review with exact rule pins; full topology remains open.
- E06.1: Strict outbox image decoding and distinct uncertain admission; retained published-state recovery evidence distinct from original terminal. All-producer/receiver durability open.
- E07.2: Contract v2 compatibility, unresolved pending refusal and direct rule custody plus managed source restore target gate; full migration/native recovery open.

A PARTIAL; B/C/D/E/F NOT_STARTED under this campaign; E04.2 PLANNED. Original contracts and all pending M/O/X/Q obligations in the exact copied full convergence roadmap remain unchanged except for the current A continuation evidence above.

---

# WAF Enterprise — Full 37-Slice Roadmap (Convergence A authoritative checkpoint)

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

## Current 37-Slice status (authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PARTIAL | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PARTIAL | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PARTIAL | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

## Convergence overlay

- E01.2: Isolated runtime settings rebuild/rollback uses existing exact rule pins; external rule custody/recovery remain open.
- E02.1: Exact advisory schema candidate review with v2 pending snapshot, guarded terminal evidence reconciliation; positive schema/GraphQL and other API authoring remain fenced.
- E02.2: BOLA/sequence v2 pending marker persists uncertainty and exact terminal audit proof permits explicit reconciliation; missing terminal and other stores unresolved.
- E05.2: Named scoped reviewer exact current page-policy export with live binding and durable audit; scoped test/job/mutation remain fenced.
- E05.3: Isolated runtime settings and one-page profile/learning preview use existing exact single actor proposal and apply; full topology/profile authoring remains open.
- E06.1: Opt-in synchronous existing Outbox commit before admission return or counted failure, default volatile queue preserved; no end-to-end or Syslog durability claim; cross-store partial recovery only.
- E07.2: Schema and BOLA v2 state compatibility, legacy read, offline pending refusal and live fenced reconciliation; no full semantic migration or native recovery.

A PARTIAL; B/C/D/E/F NOT_STARTED under this campaign; E04.2 PLANNED. Original contracts and all pending M/O/X/Q obligations in the exact copied full convergence roadmap remain unchanged except for the current A continuation evidence above.

---

# WAF Enterprise — Full 37-Slice Roadmap (Convergence A authoritative checkpoint)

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

## Current 37-Slice status (authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PARTIAL | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PARTIAL | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PARTIAL | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

## Convergence overlay

- E01.2: Reviewed inventory changes pin existing loaded rules across rebuild/rollback; external rule custody and actual lifecycle recovery remain open.
- E02.2: Strict directory sync on investigation writes; exact intent correlation; runtime uncertain fence, no authoritative closure while uncertain; restart reconciliation still open.
- E05.1: Exact expiry and live revoke/session checks under apply serialization; local revocation on audit failure; external IdP and distributed revoke remain open.
- E05.2: Recheck live identity/role/scope after waiting; no blanket role expansion; remaining scoped management routes fenced.
- E05.3: Isolated clone or delete unused policy through existing single actor review; serialize logout; remaining legacy authoring and exact recovery open.
- E06.1: Outbox committed snapshot validation, scratch custody and duplicate receipt fencing; volatile ingress and cross-store durability remain open.
- E07.2: Fixed review journal offline compatibility check using existing approved target, backup and HOLD authority; full semantic migration and native recovery remain open.

A PARTIAL; B/C/D/E/F NOT_STARTED under this campaign; E04.2 PLANNED. Original contracts and all pending M/O/X/Q obligations in the exact copied full convergence roadmap remain unchanged except for the bounded A evidence above.

---

# WAF Enterprise — Full 37-Slice Roadmap (E05.4 authoritative checkpoint)

## 2026-12-10 — Current authority: E05.4 optional Fleet Management (Implementation First)

Exact sole parent E07.3 `3a075a94bb8bbb444284490e4400796aeeaef88ec0107b35b614c77708b76a7e`; R33 sole numbered ancestor, no R34. Owner previously retained original Fleet scope and now explicitly authorized E05.4 source implementation only. Optional Linux `cmd/waffleet` workstation CLI and named global OIDC MFA Reviewer+ read-only `GET /api/fleet/inventory`; no new mutation route, daemon, node agent, Central/Probe or standalone data-plane dependency. Independent HTTPS leaf pins plus CA/name validation, distinct node credentials, exact version/commit/policy/config baselines, per-node already prepared own non-emergency reviewed apply through existing E05.3 authority, 1–4 serial batch size, max 16 selected nodes. Local fsynced intent and outcome, fresh exact target readback, stop on refusal/uncertainty, no retries/resume/automatic rollback or false fleet success. Reported monitor health is not qualified or freshly probed. HA inventory only; remote package mutation not implemented, existing E07.2 local guard unchanged. No central WebUI, automated enrollment/credential provisioning, policy staging/distribution, distributed concurrency or remote package orchestration; qualification and remaining functionality OPEN. Seven authored Go methods NOT_RUN; gofmt and packaging only, no build/formal review/tests/scans/Git/CI/network/install/deployment. E05.4 PARTIAL / IMPLEMENTED_UNTESTED, E05.2/E05.3/E07.2 PARTIAL unwaived. 36 PARTIAL / 1 PLANNED (E04.2) / 0 accepted. Original 37 contracts, 87 inherited gates, all prior obligations and historical gaps retained; exact earlier E05.4 decision remains unchanged as historical evidence. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. E04.2 not started, no other slice authorized. Earlier checkpoint statements below are historical.

See `E05.4_IMPLEMENTATION_FIRST.md`, `E05.4_IMPLEMENTATION_FIRST_STATUS.json`, `cmd/waffleet/plan.UNCONFIGURED.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`.

---

## Current 37-Slice status (authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PARTIAL | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PARTIAL | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PARTIAL | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

---

# WAF Enterprise — Full 37-Slice Roadmap (E07.3 authoritative checkpoint)

## 2026-12-10 — Current authority: E07.3 maintenance policy and EOL (Implementation First)

Exact sole parent E00.2 `bce945493d45b1b52cbaa37699a7c830a98352729c9c1b0bd1ccb6cc6f18d1c7`; R33 sole numbered ancestor, no R34. Owner authorized E07.3 maintenance policy and EOL assets only. `qualification/e07.3/` contains the maintenance contract, 14 proposed platform/architecture rows (7 inherited clean-host platforms), 9 component candidate rows, unapproved roles/support-window/patch-target/disclosure approval, empty vulnerability case, draft release notes, 9 NOT_RUN patch-to-signed-release/recovery procedure rows and source-bound provenance. Existing E07.1/E07.2 release, supply-chain and package tools and E00.2 methodology reused unchanged; no automated gate, new runtime or approved support promise. E07.1/E07.2 PARTIAL unwaived. E07.3 PARTIAL / POLICY_ASSETS_DELIVERED / NOT_RUN; actual maintainer approval, upstream lifecycle evidence, support/SLA/channel values and real rehearsal remain OPEN. No test, build, scan, Git/CI, signing, publication, native operation or deployment. 35 PARTIAL / 2 PLANNED / 0 accepted. E04.2 and E05.4 remain PLANNED. E05.4 original Fleet Management scope explicitly retained by owner; exact decision in `handover/WAF-E05.4-Fleet-Management-Scope-Decision-2026-12-10.md`, NOT_STARTED, no implementation/architecture authorization. Standalone WAF with optional HA independently operable, no Central/Probe introduced. All 37 original contracts, 87 inherited gates and earlier obligations and historical gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Earlier checkpoint statements below are historical.

See `E07.3_IMPLEMENTATION_FIRST.md`, `E07.3_IMPLEMENTATION_FIRST_STATUS.json`, `qualification/e07.3/README.md`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`.

---

## Current 37-Slice status (authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PARTIAL | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PLANNED | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PARTIAL | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

---

# WAF Enterprise — Full 37-Slice Roadmap (E00.2 authoritative checkpoint)

## 2026-12-10 — Current authority: E00.2 qualification methodology (Implementation First)

Exact sole parent E14.3 `da6d90dd96c5d48d42b2ecf5faf77027bd2a1be069e4376abefae9bdf1f95da7`; R33 sole numbered ancestor, no R34. Owner authorized E00.2 method and qualification assets only, reusing existing wafbench, corpus and Performance Target. New `qualification/e00.2/` contains methodology, 31 NOT_RUN scenario/procedure rows mapped to all 37 slices, 17 candidate JSONL samples (7 inherited + 10 synthetic), unapproved labels, empty numerical target and campaign approval templates, NOT_RUN evidence template and pinned prior inventory. Existing benchmark/replay tools, runtime/product code, original corpus, example target and prior evidence unchanged. No approved numbers, execution, test, build, benchmark, CI, Git or deployment. Supplemental approval, p95/full-body latency, peak RSS, accuracy and fault evidence are manual obligations, not a new runtime validation engine. E00.2 PARTIAL (METHOD_ASSETS_DELIVERED / NOT_RUN); E00.1 PARTIAL unwaived. 34 PARTIAL / 3 PLANNED / 0 accepted. E04.2/E05.4/E07.3 remain PLANNED; no other slice started. Original 37 contracts, 87 inherited gates, all earlier obligations and historical gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Prior checkpoint statements below are historical.

See `E00.2_IMPLEMENTATION_FIRST.md`, `E00.2_IMPLEMENTATION_FIRST_STATUS.json`, `qualification/e00.2/README.md`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`.

---

## Current 37-Slice status (E00.2; authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PARTIAL | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PLANNED | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PLANNED | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

---

# WAF Enterprise — Full 37-Slice Roadmap (E14.3 authoritative checkpoint)

## 2026-12-10 — Current authority: E14.3 WebSocket policy governance

Exact sole parent E14.2 `23531189752d775980daf39755a8ecd49aecb1b307c9e284e4195fe78b8dd697`; R33 sole numbered ancestor. Owner authorized E14.3 Implementation First only. Optional endpoint LEARN/DETECT advisory content mismatch or ENFORCE (omitted mode retains ENFORCE); all protocol, DENY and resource limits hard. Durable admission audit required for all configured WebSocket sites including protocol-only; metadata-only correlated session end attempted. Fixed safe reason, peer close text stripped, old runtime fenced and closed before replacement; shutdown drains registered sessions, reconnect required. HA refused, no raw fallback, no actual site enabled. E14.3 PARTIAL; E14.2/E06.1/E04.1 PARTIAL unwaived. 33 PARTIAL / 4 PLANNED / 0 accepted. Original 37 contracts, 87 inherited gates, all earlier obligations and historical gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Prior checkpoint statements below are historical.

See `E14.3_IMPLEMENTATION_FIRST.md`, `E14.3_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. Six authored methods NOT_RUN; no build/formal tests/review/installation/deployment. No other slice authorized or begun.

---

## Current 37-Slice status (E14.3; authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PLANNED | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PLANNED | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PLANNED | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PARTIAL | false |

---

# E14.3 — WebSocket Policy & HA Governance (Implementation First)

## Original contract (unchanged)
- Scope: LEARN／DETECT／ENFORCE、事件／session 關聯、斷線原因與長連線變更／HA 演練
- Dependencies: E14.2、E06.1、E04.1
- Acceptance: 正常即時應用端到端驗收；政策更新對既有連線明確；未知 subprotocol 不默認已檢查；檢查失效不靜默降成 raw tunnel；close 原因不洩露敏感訊息

## Authority and implementation boundary
Owner authorized E14.3 only on 2026-12-10. Exact sole input is E14.2 SHA-256 `23531189752d775980daf39755a8ecd49aecb1b307c9e284e4195fe78b8dd697`. R33 remains the sole numbered ancestor. E14.3 is PARTIAL / IMPLEMENTED_UNTESTED; all dependencies PARTIAL and unwaived. 33 PARTIAL / 4 PLANNED / 0 formally accepted. No other slice started. Production NO-GO.

### Policy modes (existing exact site policy projection)
Optional `mode` on each `websocket_protocol.inspection.endpoints[]`; both direction contracts remain mandatory. Omitted mode retains E14.2 ENFORCE, not LEARN. Explicit LEARN and DETECT both evaluate complete bounded messages; only content-contract mismatch (including message kind mismatch) may continue under those modes. LEARN produces a learning-observation summary; DETECT produces a detection summary; both use aggregate type/match/mismatch counts, not raw values, learned schemas, automated recommendations, or automatic policy promotion. ENFORCE refuses mismatches before any data frames of the rejected message are emitted. All admitted messages including advisory mismatches consume the configured fixed-window budget. DENY is an explicit hard no-data direction in every mode, including empty messages; protocol/UTF-8, size, frame, fragment, wire, time and rate budgets remain hard in every mode. Invalid mode or contract refuses configuration, and invalid inspector state is not an advisory pass. No compression or unknown subprotocol accepted. No HTTP Coraza equivalence. Existing E14.1-only configuration remains explicitly PROTOCOL_ONLY (no payload protection); omitted websocket_protocol refuses upgrade. No actual site configured. Ordinary non-upgrade HTTP unchanged by design.

Example (inside existing inspection endpoint, not live): `"mode":"ENFORCE"`; alternatives `LEARN` / `DETECT` require explicit reviewed configuration. Existing policy review, projection, activation and rollback mechanisms reused; no new mutation endpoint or auto-policy writer. Startup configuration retains existing authority; actual review/rollback acceptance not run.

### Session and event correlation
Production final proxy binding always supplies a runtime lifecycle registry and an atomic reference to the existing E06.1 audit log. 128-bit random opaque session ID and runtime epoch, configured endpoint identity SHA-256 of length-delimited site/path (not traffic digest), and fixed mode are correlated in `websocket.admission` and `websocket.session_end`. Admission event MUST be durable before proxy dispatch, even for protocol-only sites; uninitialized or failed audit refuses with 503, no fallback. Admission is an attempt, not evidence of successful 101. End event references the original admission event ID and includes fixed reason, whether frontend hijack occurred (not evidence of completed 101 or message delivery), mode disposition, per-direction complete-message type/match/mismatch/hard refusal counts, and observed close-frame count. No per-message events; protocol-only counters are not payload inspection evidence. Parser-level rejection before complete message inspection is represented by terminal reason, not counted as a full message. Counters are independent atomic snapshots, not exact delivery totals or joined final copy snapshots. End persistence is attempted after initiating closure and before releasing admission slot; failed end audit increments runtime-local counter; existing audit persistence statistics are separate. No claim of guaranteed durable end evidence. A crash can leave orphan admission. Existing audit sink may forward bounded metadata to configured Syslog. No new raw payload, free-form peer reason, credential, headers, IP, request URL/query, arbitrary error text or payload digest in these events; existing unrelated logs/telemetry and configured policy content privacy remain unqualified. Synchronous existing audit I/O may stall admission/end beyond tunnel deadline and retain slot; no hard persistence latency or exact ordering guarantee.

### Safe closure and runtime drain
All governed sessions have fixed first-winner local stop reason (runtime/shutdown drain, deadline/cancel, protocol/resource refusal, message contract/budget refusal, I/O end, audit unavailable or handler/upgrade termination). No arbitrary peer error or payload included in reason. Valid peer close frames retain code and masking but free-form reason is stripped before relay; this intentional control-frame compatibility change does not alter admitted data frames. Invalid close frames remain refused. No WAF-generated close injection or graceful close handshake guarantee; peer code itself is not stored in new events. Ping/Pong payload remains protocol traffic and is not persisted by this module. Fixed 60-second lifetime, 8 process slots, 64 KiB frame, 256 KiB message, 64 fragments, 1024 frames and 4 MiB wire per direction, 295808-byte ready logical cap and zero decompression budget inherited; no new queues or independent worker. No transactional network delivery.

Runtime replacement fences old registry before publication and requests closure/cancellation of every registered old session (including pre-101 admission). Existing runtime close also fences; process shutdown sets global draining and closes the current registry before listener drain delay. New admissions refuse while draining; new runtime gets a new epoch and immutable policy. No grandfathering, no hot-swapping policy inside an established connection, no migration of buffered messages. Client must reconnect and perform fresh handshake and admission. Socket close is synchronous and can race I/O; no strict wall-time or copy goroutine join, in-flight network retraction, cross-runtime drain completion or lossless delivery guarantee. Old session registry remains until handlers return; global slot retained through end audit. Drain may block on underlying I/O; normal HA and reload behavior not formally qualified. HA-enabled WS site configuration remains rejected, no replication, shared session or failover to raw tunnel. Reconnect-only future HA contract requires separately qualified same policy/identity/audit and new admission on peer; no HA activation or failover rehearsal. External TLS frontend, HTTP/2/3, subprotocol, extension offer, long-lived browser connection and E11/E12.2/E13.2 enforcement co-binding limits inherited.

### Read-only diagnostics
`GET /api/security/websocket-governance` requires named global OIDC MFA Reviewer or above using existing reviewIdentity, no-store. Reports configured site/path and endpoint ID/mode, runtime epoch, draining/active admissions, audit refusal/end failure counters, explicit HA unsupported, no raw fallback, copy-join unverified and full protection false. No payload, live session IDs or keys exposed. Counters reset with runtime replacement, old runtime end failure counter may not be visible from new diagnostics; existing audit persistence stats remain separate. Console guidance updated, no separate policy editor or active-session termination endpoint. No actual browser UI exercised.

## Authored tests — NOT_RUN
Six Go methods cover exact mode/projection and HA fence; fragmented advisory/enforce both directions and budget consumption; hard DENY/size/UTF-8; peer close reason stripping; net.Pipe drain/cancel/fence; durable admission and correlated end metadata/privacy via existing audit fixture. E14.1/E14.2 tests unchanged. No formal test, compile/build, formal review, Git/CI, native qualification, installation or deployment. gofmt and packaging only.

## Remaining obligations
E14.3 PARTIAL: actual normal real-time application and full-stack browser/Coraza/backend qualification, long-session behavior and reconnect UX, runtime policy change/rollback/drain/teardown/copy joins and socket deadline races, end audit durability/recovery/admission latency/capacity/storage failure/load, actual HA peer consistency/failover rehearsal, privacy/telemetry, actual policy activation, safe closure and protocol compatibility. All E14.2/E06.1/E04.1 dependencies PARTIAL, not waived; E00.2/E03.2 and all earlier residuals unchanged. Existing E14.1/E14.2 limitations (general content/schema/semantic policy, compression, aggregate rate, support matrix, alternate routes and co-binding) remain. Original 37 contracts and all 87 inherited gates preserved; no other slice started, remaining E00.2/E04.2/E05.4/E07.3 PLANNED. Original E08.3 six split archives and exact historical evidence retained separately, no replacement history archive; five absent detached lists/15 items not independently rechecked, old outer ZIP absent and deep historical recursive qualification not redone. Historical statements below in other documents remain historical. No release or installation approval.

scope_complete=false; full_regression_green=false; release_eligible=false; installation_approved=false. No R34. Production NO-GO.

---

## Retained historical roadmap (original parent bytes)

# WAF Enterprise — Full 37-Slice Roadmap (R33-based Implementation First)

## 2026-12-10 — Current authority: E14.2 WebSocket message inspection

Exact sole parent E14.1 `3f9b1db455d33c300a0441eaf8fad507ce3d7cd709b742e72774f51a75145349`; R33 sole numbered ancestor. Owner authorized E14.2 Implementation First only. Optional exact endpoint/direction TEXT allowlist, BINARY prefix/size, flat scalar JSON contract or DENY before complete message frame emission; per-connection/direction fixed-window size/rate, inherited backpressure/lifetime plus bounded ready buffer. Compression REFUSE, zero decompression budget. Omitted inspection remains E14.1 protocol-only, not payload-inspected. No actual site enabled, no universal attack detection or HTTP Coraza payload equivalence. E14.2 PARTIAL; E14.1/E02.1 PARTIAL unwaived. 32 PARTIAL / 5 PLANNED / 0 accepted. Original 37 contracts, 87 inherited gates, earlier obligations and historical gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Prior checkpoint statements below are historical.

See `E14.2_IMPLEMENTATION_FIRST.md`, `E14.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E14.3 PLANNED untouched; separate authorization required. Six authored test methods NOT_RUN; no build/formal tests/review/installation/deployment.

---

## Current 37-Slice status (E14.2; authoritative CSV)

| Slice | Status | Formal accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PLANNED | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PLANNED | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PLANNED | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PARTIAL | false |
| E14.3 | PLANNED | false |

---

# E14.2 — WebSocket Message Inspection (Implementation First)

## Original contract (unchanged)
- Scope: 逐 endpoint／direction 的 text／binary／JSON schema、大小／速率與壓縮預算
- Dependencies: E14.1、E02.1
- Acceptance: 實際訊息在轉送前檢查；阻擋的 message 不部分流入後端；跨 frame 攻擊、解壓炸彈、正常大訊息與 backpressure 有測試；Coraza HTTP 檢查不自動等於 WS payload 檢查

## Authority
Sole exact parent `WAF-Enterprise-E14.1-R33-Implementation-First-WebSocket-Protocol-Foundation-Worktree-NO-GO.zip`, SHA-256 `3f9b1db455d33c300a0441eaf8fad507ce3d7cd709b742e72774f51a75145349`; parent CRC, 677/677 authoritative manifest and detached 5/5 verified. Owner authorized E14.2 source implementation, reuse E14.1 parser and reassembly, per-endpoint/direction complete-message checks, resource budgets and backpressure; no E14.3, formal tests or deployment. R33 sole numbered ancestor; no R34. E14.2 PARTIAL / IMPLEMENTED_UNTESTED. 32 PARTIAL / 5 PLANNED / 0 accepted. Both E14.1 and E02.1 remain PARTIAL, not waived. Production NO-GO.

## Actual integrated implementation
- `websocket_inspection.go`: optional `websocket_protocol.inspection`, exact coverage of every configured path and both directions; existing config draft/full/runtime validation and policy projection reuse the same nested config type. Absent inspection retains E14.1-only protocol validation (not a payload inspection claim); absent websocket_protocol still refuses upgrades. Explicit inspection requires `compression: REFUSE` and all declared paths; no wildcard, missing direction or per-message fallback. No real site configured. No E14.3 mode selector, event/session lifecycle or new admin authority.
- One contract kind per path/direction: `TEXT` requires an exact finite allowlist (1–16 entries, each <=1024 UTF-8 bytes, also subject to configured max). `BINARY` requires a canonical Base64 prefix of 1–32 bytes and size/rate limits; remaining binary data is opaque, not malware detection. `JSON` accepts a single flat object of at most 32 declared fields, exact names (1–64 ASCII letters/digits/underscore/hyphen), required/optional, STRING/NUMBER/BOOLEAN/NULL; decoded string byte max, no replacement rune (conservatively refuses even valid U+FFFD), number representation <=64 bytes. Unknown/duplicate decoded keys, nested objects/arrays, wrong types, missing required fields and trailing JSON refused. Go JSON token semantics are not full JSON Schema or canonical JSON, no numeric ranges, regex, nested schemas, action/authorization, SQLi/XSS/semantic detector. `DENY` rejects all data messages, not protocol control frames. Exact direction contracts do not authorize business operations.
- `websocket_protocol.go`: resolve endpoint contract at final admission, attach independent per-direction inspectors to the existing 101 duplex. Parser retains original data frames, decodes and reassembles under inherited limits, validates UTF-8 then checks complete message BEFORE emit. Configured message byte max also checked during accumulation. Invalid data produces no data frames of that message; terminates transport through existing stop path. Prior admitted messages and legal independent control frames may already have flowed; no transactional delivery or graceful close claim. A valid message can partially transmit on later I/O failure; no claim of atomic network delivery. Control ordering caveat inherited. Backend-to-client buffer may discard prior valid messages in same read batch on error, not release blocked message.
- Rate budgets per connection per direction: 1–64 complete messages per second, configured payload bytes/second >= max_bytes and <=4 MiB, fixed one-second windows beginning at first attempted admission, monotonic clock, rollback refused, boundary bursts possible. Over budget refuses immediately, no sleeping or new queues. This is not aggregate/per-user/rolling rate enforcement or a pre-reassembly message rate bound. Frame/wire budgets remain the ingress bound including controls.
- Backpressure: client writes synchronously to existing backend only after message acceptance; backend reads only when existing ready buffer drained; explicit logical ready cap 256 KiB + 64*14 bytes + 32 KiB (295808 bytes), no new queue or goroutine. Inherited fixed 60s deadline and teardown. Allocator, pending frames, decoded payload, socket and HTTP buffers are additional, no aggregate RAM guarantee. Actual cancellation, blocked write, partial network delivery and teardown not qualified.
- Compression budget zero: reject extension offers, backend extensions and RSV flags; no negotiation or decompressor, no compressed inspection claim. Browser offers often fail; no compression bomb can reach decompressor in this narrow branch because none exists, but actual bypass/qualification NOT_RUN. All E14.1 transport/HA/subprotocol/co-binding limitations remain (including E11/E12.2/E13.2 ENFORCE). Ordinary HTTP path unchanged by design. No new raw message logs/storage/network/LLM; existing telemetry privacy not qualified.
- `static/admin.html`: explicit configuration guidance and example via existing Policy Review; no separate policy editor or new API. Example not deployed. No HTTP Coraza inspection equivalence. No global full protection claim.

## Authored tests — NOT_RUN
Six Go test methods: configuration/coverage/projection and compression refusal; flat JSON invalid cases including duplicate escaped keys and invalid surrogate; fragmented accepted/rejected data both directions with exact raw bytes/no data leak; text/binary type/prefix and message/byte window rate; maximum-sized binary message/RSV refusal; actual constructed duplex with net.Pipe backpressure, direction validation and blocked bytes refusal. Inherited eight E14.1 methods unchanged. No formal test, compile/build, formal review, native qualification, Git/CI, installation or deployment; gofmt and packaging only. No actual engine, browser, TLS/HTTP stack or production traffic exercised.

## Remaining obligations
E14.2 PARTIAL: general/nested JSON Schema and application semantic policy, arbitrary text and full binary security analysis, compression negotiation/decompression/expansion budget beyond zero and real compressed bypass/bomb tests, global rate, long connections and actual pressure/teardown/resource qualification, real backend/browser/Coraza/proxy/alternate path integration, privacy, E14.1 and E02.1 acceptance and inherited E00.2/E03.2 obligations. E14.3 PLANNED untouched: LEARN/DETECT/ENFORCE, session/event correlation, close reasons, policy changes/drain/HA; do not advance without authorization. All 37 original contracts, 87 historical gates, earlier E11–E14.1 residuals and historical gaps retained. Original six E08.3 split packages and exact reconstructed historical archives retained separately, no replacement history archive. Five absent detached lists/15 items not independently rechecked, old outer archive absent as declared, deep historical recursive qualification not redone. Previous checkpoints are historical, not superseding this authority.

scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Production NO-GO.

---


## 2026-12-10 — Current authority: E14.1 WebSocket protocol foundation

Exact sole parent E13.2 `0013e134c04d98d2ad05948b1305142c76e93f07131afe598d38fdf3d656a4d7`; R33 sole numbered ancestor. Owner authorized E14.1 Implementation First only. Opt-in exact direct TLS HTTP/1.1 RFC 6455 handshake; absent config and unsupported Upgrade/CONNECT refused, no raw tunnel; existing WAF then final intent/transport/101 validation, bounded masked client and unmasked server parser, text/binary reassembly and UTF-8/close/control checks. Compression/subprotocol/HTTP2 extended CONNECT/HTTP3/frontend/HA and E11/E12.2/E13.2 ENFORCE co-binding unsupported. Fixed process-wide 8 slots, 64 KiB frame/256 KiB message, 64 fragments/1,024 frames/4 MiB per direction, 60s lifetime. No actual site activated, full-stack qualification, payload policy, graceful close/session audit or full-protection claim. E14.1 PARTIAL; E00.2 PLANNED and E03.2 PARTIAL unwaived. 31 PARTIAL / 6 PLANNED / 0 accepted. Original 37 contracts, 87 inherited gates, prior obligations and historical gaps preserved. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Previous checkpoints are historical, including next-slice/status statements.

See `E14.1_IMPLEMENTATION_FIRST.md`, `E14.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E14.2/E14.3 PLANNED untouched; separate authorization required. Eight authored test methods NOT_RUN; no build/formal tests/review/installation/deployment.

---

# E14.1 — WebSocket Protocol Foundation (Implementation First)

## Original contract (unchanged)
- Scope: 宣告支援的握手與傳輸矩陣，安全的雙向 frame parser／message reassembly
- Dependencies: E00.2、E03.2
- Acceptance: 測 masking、fragment/control frame、UTF-8、close code、慢速碎片、壓縮與資源限制；HTTP/1.1 Upgrade 與 HTTP/2 extended CONNECT 分別列支援／不支援，不能靜默繞過

## Authority
Exact sole parent `WAF-Enterprise-E13.2-R33-Implementation-First-Cooperative-Cookie-Integrity-Worktree-NO-GO.zip`, SHA-256 `0013e134c04d98d2ad05948b1305142c76e93f07131afe598d38fdf3d656a4d7`; parent CRC, 673/673 current manifest and 5/5 detached checks verified. Owner authorized E14.1 source implementation only; declare handshake and transport support, bounded bidirectional parser/reassembly, no silent unchecked transport fallback, preserve all obligations, no E14.2, formal tests or deployment. R33 sole numbered ancestor; no R34. 31 PARTIAL / 6 PLANNED / 0 formally accepted. E14.1 PARTIAL / IMPLEMENTED_UNTESTED, Production NO-GO.

## Explicit transport matrix (source contract, not qualification)
| Transport | Disposition |
|---|---|
| Direct Go TLS HTTP/1.1 GET RFC 6455 version 13, exact host/path and same Origin, no extensions/subprotocol | Bounded opt-in protocol gate; IMPLEMENTED_UNTESTED |
| Backend HTTP/1.1 101 with correct Sec-WebSocket-Accept and duplex body | Required for tunnel; IMPLEMENTED_UNTESTED |
| HTTP/1.1 non-TLS, h2c or other Upgrade | Refused |
| HTTP/2 extended CONNECT / ordinary CONNECT / HTTP/3 | Unsupported; CONNECT reaching site ingress refused, no unchecked tunnel |
| External TLS frontend / other intermediary | Not supported for opt-in config; no topology qualification |
| Compression including permessage-deflate, extension offers or subprotocol offers | Refused, including offers that could have been declined; no decompression/negotiation |
| HA and E11 bound upload/E12.2/E13.2 ENFORCE co-binding | Refused |
| Ordinary non-upgrade HTTP | Existing processing, not claimed WebSocket-protected |

Default `websocket_protocol` omitted: explicit upgrade/CONNECT attempts are refused on data-plane sites, including previously unconfigured sites. This is an intentional compatibility change to avoid a raw-tunnel fallback. Ordinary HTTP is not deliberately rewritten. A real site/backend/browser is not configured or activated. All transports that do not enter this process (alternate backend paths, external intermediaries, unsupported representations) remain owner/native qualification obligations. Browser clients commonly offer compression and/or a subprotocol; these will be refused by this narrow subset. Do not claim general browser WebSocket compatibility.

## Config and runtime boundary
Optional site `websocket_protocol`: `{"target_origin":"https://app.example.test","paths":["/socket"]}`. Up to eight configured standalone sites, max 16 unique literal paths per site; exact unique HTTPS DNS site, direct Go TLS, preserve_host, AI off, no HA. Existing draft/full/runtime config checks and exact Policy Review projection reused; no new admin authentication, mutation endpoint or approval authority. Console includes source-contract guidance only. Policy review/apply/rollback remains unqualified. Refuse E12.2/E13.2 ENFORCE or compiled E11 upload gate co-binding rather than silently dropping existing protections.

Early ingress rejects unsupported Upgrade/CONNECT and malformed WebSocket handshake markers. Exact HTTP/1.1 GET, no body, transfer encoding, trailer, query, absolute/encoded path, extensions, subprotocol, Expect or conflicting headers; Origin must match exact target; single Connection: Upgrade, Upgrade: websocket, version 13 and canonical 16-byte base64 key. Context intent records exact host/path/origin/key. After existing WAF/Coraza/identity/policy processing, final proxy boundary revalidates same intent; outbound LB transport rechecks after Rewrite and hop-header processing, then checks any 101 is associated with an admitted intent. Existing counting response-body wrapper previously lost duplex I/O; preserve Write only for actual approved 101 candidate and real ReadWriteCloser. Existing pool selection/accounting retained. The ModifyResponse gate checks HTTP/1.1, Upgrade/Connection, absence of extensions/subprotocol/body framing, RFC 6455 SHA-1 accept value (not authentication) and real duplex body before attaching validated transport. Unsolicited or mismatched 101 refused/closed; no raw fallback. Frontend Hijack uses the existing ResponseController and consumes already buffered client input through the same reader, with absolute socket deadline. Actual target Go/Coraza/writer compatibility remains NOT_RUN; unsupported Hijacker must not be bypassed.

## Bidirectional parser and reassembly
Client-to-backend requires masked frames; server-to-client requires unmasked frames. Incremental parsing of canonical short/16/64-bit lengths, RSV zero, opcode and fragmentation state; length checked before payload allocation. Accept text/binary and continuation plus FIN-only Ping/Pong/Close with at most 125-byte control payload; reject reserved opcode/RSV, noncanonical length, impossible 64-bit length, wrong mask, stray continuation or nested data start. Reassemble decoded text AND binary in memory while retaining original raw frame bytes. Text UTF-8 validated across fragment boundaries; binary is opaque. Close payload length/code/reason UTF-8 validated; server 1010 refused. Data frames of a message not emitted before complete protocol-valid message; interleaved valid control frames can pass before buffered data (control/data ordering changes). Close abandons incomplete data. No schema/content verdict, JSON parser, decompression, application semantics or E14.2 endpoint/direction inspection. Prior completed messages/controls can already have been delivered before a later failure; no delivery transaction guarantee. On protocol/limit/I/O failure terminate transport, not an injected diagnostic payload; full graceful close handshake/reasons/session audit remain E14.3/native obligations. No new payload logs, storage, AI or outbound service; original HTTP telemetry privacy remains open.

## Fixed bounded defaults (engineering choices, not accepted performance)
- Process-wide 8 admitted final-proxy sessions shared across sites and runtimes, no queue; capacity returns 503 no-store. Earlier HTTP/WAF processing uses inherited limits; not a global pre-handshake resource fence.
- 64 KiB frame payload, 256 KiB complete message payload, max 64 data fragments, 1,024 frames per direction and 4 MiB cumulative wire bytes per direction/session (including headers/control bytes).
- 32 KiB parser input chunks; buffers for pending raw frame, retained raw message, decoded message and validated output; allocator overhead and aggregate RAM not formally bounded by payload numbers alone.
- Fixed 60-second final-proxy admission lifetime includes backend handshake, idle/incomplete/slow fragmented traffic and writes. Not a renewable idle timeout or long-connection service-level target. Context cancellation closes both attached sockets and frontend deadline set; runtime cancellation also requests termination. Actual scheduler, noncooperative I/O, socket teardown, copy goroutine completion, reload/drain and HTTP server shutdown behavior unqualified. Slot is returned at handler exit, not independently proven copy-goroutine termination. No new persistent database or independent worker.
- Unsupported ingress returns generic 400 no-store; backend handshake refusal uses existing generic proxy error; malformed frames after 101 close sockets without detailed error/close reason. Existing WAF can still deny an otherwise protocol-valid request. Valid frame ≠ safe content, valid handshake ≠ authenticated session.

## Authored tests NOT_RUN
Eight Go methods: handshake and unsupported transports, config/projection, both masking directions and fragmented UTF-8/control frames, malformed/close cases, resource limits, duplex response/pipe fixture, unsolicited upgrade and runtime cancellation, actual loopback TLS ReverseProxy upgrade including buffered client input and invalid server mask. These fixtures were only written; no execution, compilation, formal review, native qualification, Git/CI, installation or deployment. Source formatted with gofmt; packaging validation is not product testing.

## Remaining obligations
Actual direct TLS/browser/backend/Coraza/HTTP1.1 upgrade and buffered hijack qualification, slow fragment/lifetime/backpressure and resource proof, compression and subprotocol/HTTP2 extended CONNECT/HTTP3/frontend compatibility, close handshake and runtime drain/HA, alternative routes/privacy, E00.2 and E03.2 remain OPEN. E14.2 payload policy and E14.3 lifecycle/audit not implemented; no full-protection claim. Original acceptance NOT_RUN; all earlier obligations retained.
No actual route, backend or deployment is enabled. All E13.2/E13.1/E12/E11 and earlier obligations, original 37 contracts, 87 inherited gates and exact prior historical status JSONs retained. Preserve original six E08.3 split archives and reconstructed R31/R33 evidence separately; five missing detached lists/15 entries, old outer ZIP absence, deep historical verification gaps, historic OWI-R3 manifest differences remain unclosed. No replacement history archive.

scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. E14.2 PLANNED untouched (dependencies E14.1/E02.1); E14.3 untouched; no next implementation without separate owner authorization.

---


## 2026-12-10 — Current authority: E13.2 cooperative application cookie integrity

Exact sole parent E13.1 `4a83ad5dcdbca814c06bb05003d59cf2f5debae2dd11fb5c8cfec4cfc5fcc28b`; R33 sole numbered ancestor. Owner authorized E13.2 Implementation First only; default OFF, reviewed server-issued bootstrap and exact cookie scope, application Ed25519 sidecar (public keys only), no theft/stateless replay claim. Optional bounded standalone ENFORCE, DETECT unchanged; one host-only server session pair, explicit absent-pair bootstrap, dedicated keys, time/expiry/scope/signature validation before shared proxy. No actual signer/activation, rewrite, session authentication, replay prevention, HA or cross-runtime revocation guarantee. E13.2 PARTIAL; E13.1/E04.1 PARTIAL unwaived. 30 PARTIAL / 7 PLANNED / 0 accepted. Original 37 contracts, 87 inherited gates and earlier obligations/historical gaps preserved. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Previous checkpoints are historical, including next-slice/status statements.

See `E13.2_IMPLEMENTATION_FIRST.md`, `E13.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E14.1 PLANNED untouched, separate authorization required. Five authored test methods NOT_RUN; no build/formal tests/review/installation/deployment.

---


## 2026-12-10 — Current authority: E13.1 application cookie contract

Exact sole parent E12.2 `df65c57e526fd4cf9fe1eb96cef64c6f44347338bad25a7d833aa7ffb75826b7`; R33 sole numbered ancestor. Owner authorized E13.1 Implementation First only; default OFF, separate application/Admin cookies, no blanket rewrite, no E13.2 or formal tests/deployment. Optional standalone DETECT, exact per-site cookie scope/ownership/value and attribute/lifetime expectations, bounded request/upstream response metadata observation, existing named MFA read-only diagnostics/Console. No mutation, enforcement, JWT validation, MAC/signature or verified browser scope. E13.1 PARTIAL; E01.1/E12.1 PARTIAL unwaived. 29 PARTIAL / 8 PLANNED / 0 accepted; all 37 original contracts, 87 inherited gates, earlier obligations and historical gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Previous checkpoints are historical, including their next-slice/status statements.

See `E13.1_IMPLEMENTATION_FIRST.md`, `E13.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E13.2 remains PLANNED and requires separate owner authorization. No build, formal tests, review, installation or deployment.

---

## Current 37-Slice status (authoritative CSV; original scope/dependencies/acceptance below remain historical contracts)

| Slice | Status | Formally accepted |
|---|---|---|
| E00.1 | PARTIAL | false |
| E00.2 | PLANNED | false |
| E01.1 | PARTIAL | false |
| E01.2 | PARTIAL | false |
| E02.1 | PARTIAL | false |
| E02.2 | PARTIAL | false |
| E03.1 | PARTIAL | false |
| E03.2 | PARTIAL | false |
| E04.1 | PARTIAL | false |
| E04.2 | PLANNED | false |
| E05.1 | PARTIAL | false |
| E05.2 | PARTIAL | false |
| E05.3 | PARTIAL | false |
| E05.4 | PLANNED | false |
| E06.1 | PARTIAL | false |
| E06.2 | PARTIAL | false |
| E06.3 | PARTIAL | false |
| E07.1 | PARTIAL | false |
| E07.2 | PARTIAL | false |
| E07.3 | PLANNED | false |
| E08.1 | PARTIAL | false |
| E08.2 | PARTIAL | false |
| E08.3 | PARTIAL | false |
| E09.1 | PARTIAL | false |
| E09.2 | PARTIAL | false |
| E10.1 | PARTIAL | false |
| E10.2 | PARTIAL | false |
| E11.1 | PARTIAL | false |
| E11.2 | PARTIAL | false |
| E11.3 | PARTIAL | false |
| E12.1 | PARTIAL | false |
| E12.2 | PARTIAL | false |
| E13.1 | PARTIAL | false |
| E13.2 | PARTIAL | false |
| E14.1 | PARTIAL | false |
| E14.2 | PLANNED | false |
| E14.3 | PLANNED | false |

# E13.2 — Cooperative Application Cookie Integrity (Implementation First)

## Original contract (unchanged)
- Scope: opt-in sidecar MAC／應用協作簽章、purpose-separated keys、雙 key 輪替／HA 與撤回
- Dependencies: E13.1、E04.1
- Acceptance: 竄改、刪除簽章、舊值重播、跨 site／path 搬移與 key 失效有測試；使用前先定義 server-issued bootstrap；MAC 不能承諾防 cookie 竊取，防重放須有 session／server state 契約

## Authority
Exact sole parent `WAF-Enterprise-E13.1-R33-Implementation-First-Application-Cookie-Contract-Worktree-NO-GO.zip`, SHA-256 `4a83ad5dcdbca814c06bb05003d59cf2f5debae2dd11fb5c8cfec4cfc5fcc28b`; parent CRC, 669/669 current manifest and 5/5 detached checks verified. Owner authorized E13.2 source implementation only, default OFF, application cooperative signature or MAC, trusted bootstrap and scope, no theft/stateless replay claim; no E14.1, formal tests or deployment. R33 sole numbered ancestor; no R34. 30 PARTIAL / 7 PLANNED / 0 formally accepted. E13.2 PARTIAL / IMPLEMENTED_UNTESTED, Production NO-GO.

## Trusted server-issued bootstrap (required BEFORE activation)
Selected application-issued Ed25519 sidecar (not a WAF-generated MAC). Application owner must explicitly review issuer and scope, dedicate a key pair to this purpose/site, retain private key only at issuer, and configure only trusted public keys through existing policy governance. Application MUST validate actual credentials/session/current server state before signing, including login CSRF, session fixation, renewal/revocation and authorization. Never sign attacker-supplied arbitrary values, reflect incoming unsigned cookie values, or treat proof verification as an authenticated session. Issue fresh server-chosen opaque cookie plus signed sidecar together with exact host-only, explicit identical Path, Secure, HttpOnly, SameSite LAX or STRICT and session lifetime attributes; on logout invalidate server session and delete both exact-scope cookies. Use no-store on sensitive issuer responses; app owns caching and TLS to browser. WAF never signs incoming Cookie or Set-Cookie, issues neither cookie, changes no response or attributes, stores no issuer secret. No actual issuer/backend/site is selected or configured; response issuance and browser receipt are not verified. Reviewed booleans are declared premises, not proof of ownership or trust. Bootstrap exact GET/POST literal paths within scope, max 8; absent BOTH only, no query. A missing one, malformed/invalid pair or duplicate cannot fall back to bootstrap. Public bootstrap routes must not perform protected actions based on absent credentials; application must handle stale/expired pairs and logout/recovery. There is no automatic refresh/repair, and blocked expiry can require browser clearing or a separately reviewed recovery design.

## Narrow wire and scope contract
`cookie_contract` omitted OFF; DETECT unchanged, optional ENFORCE requires `integrity` object with `cookie`, `sidecar`, `issuer_reviewed:true`, `scope_reviewed:true`, `bootstrap:[{method,path}]`, `keys:[{id,public_key,not_before_unix,expires_at_unix}]`. One primary+sidecar pair per site; both must be declared under existing `cookies` with SERVER, OPAQUE, SESSION lifetime, Secure and HttpOnly, same host-only scope/Path and SameSite LAX/STRICT. Primary purpose SESSION, sidecar purpose INTEGRATION with `__Secure-` prefix. Existing E13.1 name, site, count and domain/path validation remains. Exact unique HTTPS DNS site, preserve_host and AI off; no HA; E12.2 ENFORCE or bound E11 upload Gate co-binding refused, not a claim of interoperability. Other cookies remain untouched.

Primary opaque value 16–512 ASCII letters/digits/hyphen/underscore. Sidecar max 512 bytes, `kid.iat.exp.signature`, canonical decimal positive Unix seconds, canonical unpadded base64url 64-byte Ed25519 signature. Signed message is LF-joined ASCII, no trailing LF, exact order: `WAF-COOKIE-E13.2-V1`, site name, target origin, declared cookie Path, primary name, sidecar name, lowercase hex SHA-256 of primary value, kid, iat, exp. Host-only is fixed by contract; this is signed cookie scope, not exact request action/body/Method/query binding. Signature valid max 3600s, no future iat, exclusive expiry, contained within approved key validity. Up to 2 distinct key IDs/public keys, <=365-day configured key intervals, no configured reuse across sites or known E12.2 CSRF/E08.3 bot keys. Dedicated external key custody/reuse remains an application/owner obligation. Rotation by reviewed overlapping two-key set then removal, new Runtime only; no automatic sync, immediate global revoke, prior Runtime drain or HA. Successful-proof local clock high-water check is not a durable rollback defense.

Shared final proxy wrapper for both existing baseline/exception dispatches. Only WAF-facing direct TLS HTTP/1.1, exact Host and literal canonical path, origin-form RequestURI. Reject encoded/ambiguous paths, CONNECT/Upgrade, transfer encodings/trailers and Connection nomination of Cookie/Host/Upgrade in opt-in site. Max 16 Cookie headers / 8192 cumulative bytes; selected pair exact case, unquoted strict primary/proof, no duplicates or case variants, malformed input rejected. Standard path matching (equal or slash-bound prefix). In scope valid pair required except explicit absent-pair bootstrap; outside scope only absent pair allowed. The application must guarantee that protected resources and alternate routes/normalization/ports/backend paths do not bypass scope. Verification permits same signed pair across requests within declared scope, not per-action authorization. Invalid/missing/mutated/cross-scope/expired/removed-key pair -> generic 403 no-store before proxy; no rewriting, no bypass of earlier WAF policy. Transport/body/parser/intermediary behavior not qualified. E13.1 metadata observations still occur at proxy attempt, not proof of backend receipt. No new response adapter, no signing endpoint, no DB or worker.

## Replay and theft boundary
Same authentic old pair (including a stolen pair) may verify repeatedly while valid. New issuance does not invalidate previous proof; no per-session state or nonce ledger and no new session authenticity. Actual replay rejection, renewal, logout, theft response, revocation and server state must be provided by application and independently qualified. A signature only proves that a configured key signed the specified value/scope/expiry, not that current user is legitimate. No E13.2 acceptance claim.

## Diagnostics/privacy
Existing named Global OIDC MFA Reviewer GET `/api/security/cookie-contract` adds optional ENFORCE mode and bounded categorical verification outcomes, key count, declared names/scope and TTL. Reports full_protection_enabled=false, integrity_verified=false (aggregate qualification claim), application_session_verified=false, server_issuer_integration_verified=false, replay_prevention=false, theft_prevention=false. Admin cookie and Bearer auth remain separate. No raw cookie values/proofs/digests retained in new module or reported; prior telemetry privacy remains unverified. Existing DETECT output remains when no ENFORCE configured. Console explains signature vs session/replay boundary; no new setter or blanket rewrite.

## Authored tests NOT_RUN
Five Go test methods for config/purpose separation, explicit bootstrap/missing pair, tamper/cross-site/path/within-TTL replay boundary, dual key expiry/removal, loopback ReverseProxy refusal and unchanged Cookie/Set-Cookie. Go formatting only; no build, formal tests, code review, native qualification, Git/CI, installation or deployment. Packaging verification is not product testing.

## Remaining obligations
E13.1 and E04.1 remain PARTIAL, original acceptance NOT_RUN. Actual signer and server-side session/replay/revocation contract, cookie issuance/deletion/recovery/renewal, browser scope, login/logout/SSO/CSRF/cache/expiry compatibility, multiple pairs/scopes/parent domains, HTTP2/HTTP3/chunked/trailers/proxy/HA, alternate backend routes and parser differences, E11/E12 co-binding, cross-runtime revocation/clock/reload, native performance/abuse/privacy, policy review/rollback and actual key custody remain open. No symmetric MAC implementation chosen; application Ed25519 is selected alternative. All E13.1/E12/E11 and earlier obligations, original 37 contracts, 87 inherited gates and exact prior historical status JSONs retained. Preserve original six E08.3 split archives and reconstructed R31/R33 evidence separately; missing five detached lists/15 entries and old outer ZIP, deep historic verification gaps, historic OWI-R3 manifest differences remain unclosed. No replacement history archive.

scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. E14.1 PLANNED untouched (dependencies E00.2/E03.2); no next implementation without separate owner authorization.



# E13.1 — Application Cookie Protection Contract (Implementation First)

## Original contract (unchanged)
- Scope: Set-Cookie／Cookie 語意與逐站保護清單；Domain／Path／name 範圍、重複 cookie、server／client ownership
- Dependencies: E01.1、E12.1
- Acceptance: 不自行接管應用 JWT／簽章驗證；可變動、JS 可寫及第三方 cookie 明確相容策略；正常登入、登出與 cookie 屬性不被破壞

## Current authority
- Exact sole parent: `WAF-Enterprise-E12.2-R33-Implementation-First-Cooperative-CSRF-Token-Validation-Worktree-NO-GO.zip`; SHA-256 `df65c57e526fd4cf9fe1eb96cef64c6f44347338bad25a7d833aa7ffb75826b7`. Authoritative manifest 665/665, detached delivery 5/5, parent CRC PASS.
- Owner authorized E13.1 only, default OFF, separate application and Admin cookies, no blanket Set-Cookie rewriting; no E13.2, formal tests or deployment. R33 sole numbered ancestor; no R34.
- E13.1 PARTIAL / IMPLEMENTED_UNTESTED; 29 PARTIAL / 8 PLANNED / 0 formally accepted. Production NO-GO. All 37 original contracts and 87 inherited gates retained.

## Implemented source scope
- Optional `cookie_contract` in site config and existing exact Policy Review projection; omitted means OFF, only DETECT admitted. Validation at draft/full/runtime; no actual site configuration or activation. Eight standalone sites, 32 distinct declared names/site, one exact HTTPS DNS origin and unique single configured hostname. No HA. One declared scope per name, case-folded duplicate declarations refused; names limited to ASCII alphanumeric/hyphen/underscore (64 chars), reserved Admin OIDC and WAF observation names refused case-insensitively. Host-only or exact configured hostname Domain, explicit literal Path; no wildcard, parent-domain, multiple scopes, arbitrary encoding. Domain attribute present with exact hostname is distinct from host-only. These are declaration/observation constraints, not restrictions on unrelated existing traffic.
- Reviewed ownership SERVER/CLIENT/THIRD_PARTY, purpose SESSION/PREFERENCE/CSRF/INTEGRATION/OTHER, value policy OPAQUE/APPLICATION_MUTABLE; client-writable requires mutable and non-HttpOnly. Expected Secure/HttpOnly (boolean, omitted defaults false), SameSite LAX/STRICT/NONE/OMITTED; NONE requires Secure; __Host-/__Secure- constraints. Lifetime SESSION or BOUNDED_PERSISTENT with positive max <=34,560,000 seconds (400 days), not a browser lifetime promise. No value comparison, JWT or signature verification, token generation, application session authentication or enforcement. Ownership is a reviewed declaration, not proven ownership. Third-party integration is only an application-set cookie at the declared host, not observation of another domain's cookies.
- Shared final ReverseProxy handler on baseline and exception paths observes request Cookie after preceding WAF controls; checks WAF-facing TLS and exact Host; context marker binds upstream response observation to same observer. It observes forwarded attempts, not every incoming request, backend success or browser receipt. If transport/context unverified, reports uncertainty. No request/response cookie mutation; only request context is annotated. Existing proxy ModifyResponse runs first and its errors/behavior retained. Does not inspect WAF-generated cookies, intermediate responses, trailers, other backend paths or browser storage. No change to E12.2 proof or E11 gates.
- Request header observation: <=16 Cookie field values / 8192 cumulative bytes; uses http.ParseCookie; presence/absence/exact duplicate/case variant counted, malformed/over-budget classified unassessed. Cookie request headers do not expose Domain, Path, Secure, HttpOnly, SameSite, expiry or owner; absent is not an attack or proof of logout. Counts include declared cookies regardless of request path; no browser path-match claim. No raw values or per-user identifiers retained by new module.
- Upstream response Set-Cookie: <=32 field values / 32768 cumulative bytes. Parse separately, do not combine on comma; exact declared name, strict attribute syntax/duplicate detection, unsupported extensions (including Partitioned) marked unassessed for declared names. Missing/other Path or Domain mismatch is metadata mismatch, not browser acceptance. Observes attribute/lifetime match, mismatch, repeated names and deletion intent (Max-Age precedence, or past Expires without Max-Age); delete intent only after exact scope, no forced session deletion. Expires evaluated against WAF time, not browser-adjusted clock. Unknown or unsupported formats, unusual values and multiple scopes require application/browser review. Attribute match is per header, not an aggregate proof when repeated names exist. No rewrite even for malformed/over-budget cookies; no block/allow decisions.
- Fixed categorical saturating counters per configured name and site, runtime-local, reset on replacement; no persistent cookie values, raw headers, user IDs, new worker, network or database. Limits are inspection limits, not total process memory/CPU/network bounds. Existing telemetry privacy remains unqualified.
- Named Global OIDC MFA Reviewer+ GET `/api/security/cookie-contract`, no-store. Reports separate application and Admin API contracts, integrity_verified/full_protection_enabled/browser_scope_verified=false as applicable; Admin existing `__Host-waf-oidc` state cookie and Bearer/RBAC/OIDC controls untouched. No universal Admin cookie security claim. `static/admin.html` adds exact Policy Review example and read-only diagnostics using textContent, clears on logout with epoch guard. No new policy setter or authentication stack.

## Authored source checks — NOT_RUN
Seven Go test methods: contract/default/invalid scopes; policy projection; duplicate requests/transport/budget/privacy; response attributes/deletion; ambiguous/unsupported metadata and limits; actual loopback ReverseProxy fixture for login/logout response and unchanged cookies; admin authentication boundary. Go formatting only, no build, test execution, formal review, browser, native, Git/CI, installation or deployment. No claim of compile or test PASS.

## Remaining obligations
Original acceptance NOT_RUN: application owner cookie inventory, real login/logout/session renewal, JS-writable/mutable/third-party integration and browser cookie scope/attributes (including default Path, Domain aliases, SameSite defaults, Partitioned and expiry) compatibility; actual browser acceptance, proxy topology, WAF-generated cookies, interim/trailer responses, multiple scopes, full telemetry privacy, configuration review/rollback and resource qualification remain open. DETECT only; no rewrite, block, integrity/MAC/signature, replay or JWT validation; E01.1/E12.1 PARTIAL unwaived. All previous obligations retained.
- No E13.2 server-issued bootstrap, MAC/signature, keys, rotation/revocation, replay state or HA. E13.2 PLANNED untouched, E13.1/E04.1 dependencies remain PARTIAL. Original E13.1 dependencies E01.1/E12.1 PARTIAL unwaived.
- Preserve all earlier E11/E12 obligations, all 87 inherited gates, original six E08.3 handover ZIPs and reconstructed R31/R33 evidence separately; five absent historical detached lists/15 not independently rechecked, original outer ZIP absent and deep historic checks not rerun. Older OWI-R3 manifest not current authority; historic 110 mismatches/61 missing relative to earlier tree recorded in E12.2 and unchanged. No replacement history archive.
- scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No formal qualification credit. Stop before E13.2 until explicit owner authorization.

---


## 2026-12-10 — Current authority: E12.2 cooperative CSRF token validation

Exact sole parent E12.1 `4215b205e051ba056662d5451dbf4fb6b0c5a326be59217651487ff1fcd4b4a0`; R33 sole numbered ancestor. Owner authorized E12.2 Implementation First only; default OFF, application-cooperative session/token binding, no blind response rewriting, no E13.1, formal tests or deployment. Bounded opt-in standalone ENFORCE for exact cookie-bound unsafe routes: application-issued Ed25519 proof, header or strict URL-encoded form, runtime epoch, local nonce reservation and final pre-proxy receipt, existing named MFA read-only diagnostics. No WAF session authentication, actual application signer/activation, HA, broad exception or full-protection claim. E12.2 PARTIAL; E12.1/E04.1 PARTIAL unwaived. 28 PARTIAL / 9 PLANNED / 0 accepted. All 37 original contracts, 87 inherited gates, earlier obligations and historical intake gaps preserved. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Earlier checkpoints are historical, including prior next-slice statements.

See `E12.2_IMPLEMENTATION_FIRST.md`, `E12.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E13.1 remains PLANNED and requires separate owner authorization. No build, formal tests, review, installation or deployment.

---

# E12.2 — Cooperative application CSRF token validation (Implementation First)

## Original contract (unchanged)
- Scope: 與應用合作的 token 驗證，必要時 opt-in response adapter、key rotation／HA 與安全例外
- Dependencies: E12.1、E04.1
- Acceptance: token 綁定 session 與適用動作；缺失／偽造／重播依契約處理；form／header、快取／壓縮／CSP、跨分頁與 session 更新相容；不盲目重寫所有 HTML／JSON；排除 webhook endpoint 需窄範圍審閱

## Actual implementation (source only)
- `csrf_token_validation.go`: optional explicit site `csrf_contract.mode=ENFORCE` with nested `validation.safe_methods_reviewed=true`, one or two distinct named Ed25519 public keys (`validation.keys[].id`, `public_key`, canonical unpadded base64url of 32 bytes). Default omitted OFF; E12.1 DETECT preserved and rejects validation keys. Existing policy projection/review/apply/audit reused (also startup configuration), no new mutation API or new authority. This source does not set a site, select a key, issue a credential or activate enforcement. Private keys stay exclusively at the application; never configure them in WAF. App owner must establish actual session validity and issue proof only for an authorized session and intended action. WAF compares an exact cookie value to a signed binding, not independent current session authentication or logout/revocation. Never expose a signing oracle to untrusted clients.
- Narrow source scope: up to 8 standalone sites, 32 exact routes/site, 8 listed HTTPS origins/route inherited. Single exact hostname, site name limited to ASCII identifier, preserve_host=true, AI off on protected site, distinct exact configured hostname across sites. WAF-facing TLS and exact Host required, no forwarded-header trust; TLS topology/alternative backend paths remain unverified. HA refused. Upload Gate co-binding refused during runtime build. All unsafe requests on an enforced site require a listed POST/PUT/PATCH/DELETE exact path, no query, no escaped/ambiguous path, explicit APPLICATION_COOKIE and SESSION_ACTION/SPA/API flow. GET/HEAD/OPTIONS with no body are passed only under explicit reviewed safe-method premise; application must establish they are actually read-only, including query semantics. No login/SSO/pre-session/Bearer/app-managed/cross-site-integration flow enforcement, no CONNECT/upgrade, no webhook bypass. Do not enable a site containing mutating GET or unsupported required workflows. Other application sites and Admin API stay separate. Alternative pools/hosts, upstream direct access, method override and backend routing must be independently qualified; common override/rewriting and idempotency headers refused, not universal application routing proof.
- Source check: exact listed Origin or listed Referer fallback, reject missing, opaque, conflicting, unlisted or invalid source. Invalid Sec-Fetch-Site rejected; other Fetch Metadata remains observational. These are supplementary, not authentication. Cookie header <=8192 bytes/16 values; strict `http.ParseCookie`, reject duplicate case-folded names, configured session value 16–512 ASCII URL-safe characters. Application must confirm exact cookie representation/entropy, cookie attributes, parsing and actual session lifecycle. Signed message binds digest of cookie value but does not expose digest in the token itself.
- Token wire contract: `kid.iat.exp.nonce.signature` (<=512 chars), canonical decimal Unix seconds, nonce canonical unpadded base64url of 16 random bytes, Ed25519 signature canonical unpadded base64url of 64 bytes. TTL positive <=300 seconds, issued no later than current second, expiry strictly in future, no clock-skew allowance. Signed bytes are ASCII lines joined by LF, **no trailing LF**, in exact order:

```text
WAF-CSRF-E12.2-V1
<site name>
<canonical target origin>
<runtime epoch>
<uppercase method>
<literal path>
<lowercase hex SHA256 of actual application session cookie value>
<kid>
<iat>
<exp>
<nonce>
```

App produces fresh cryptographically random nonce for every intended submission, constructs this exact message and signs with its own private key. The signature authenticates this particular proof, not the entire request body or arbitrary action parameters. Application retains responsibility for authorization, session validity and route semantics. No token generation endpoint, shared symmetric secret or remote signer is added.
- Runtime epoch: random 32 bytes (canonical base64url) per verifier build; entropy failure refuses runtime build. Named global MFA Reviewer read-only diagnostics expose epoch and active public key IDs for reviewed app-side synchronization, no private key. Every new runtime invalidates old epoch proofs **on the new runtime**, including ordinary unrelated reload or restart. App issuer must use current epoch delivered by a trusted operator channel; no automatic synchronization protocol. Old in-flight/draining runtime cutover and revocation of already admitted requests are not proven; no immediate global revocation claim. Rotation permits up to two public keys then reviewed removal; new runtime accepts only its configured keys and epoch. No HA coordination/durable replay store; restart safety depends on unique epoch and app binding. Clock rollback below observed admission high-water refuses reservations; trustworthy clock and clock-change qualification required.
- Pre-middleware `capture` verifies proof, atomically reserves nonce across keys/routes in runtime-local table <=4096 entries/site, evicts only expired entries and refuses capacity exhaustion; no queue or eviction of unexpired proof. Nonce reservation remains consumed even if existing WAF later blocks. Final `forward` on shared ReverseProxy path (baseline and temporary-exception) revalidates signature, current route/cookie/transport/expiry and single-use context receipt, compares form digest, then dispatches only through existing proxy. Missing/invalid/expired/replayed/capacity failure yields generic 403 no-store, not a token oracle. Valid proof does not bypass Coraza, other auth or security policies; counters describe attempts and admitted-at-final-gate, not backend completion or exactly-once processing. Existing HTTP transport semantics/retry qualification remain open.
- HEADER uses existing dedicated canonical X-...csrf... contract. FORM adds `token_form_field` and supports only `application/x-www-form-urlencoded` without parameters/content encoding/trailers/transfer encoding, known positive Content-Length <=64 KiB, <=128 exact ASCII field names, no case-folded duplicate/ambiguous fields, reject recognized method override. Read bounded bytes, restore same bytes, verify again before proxy; no form reserialization. Multipart, compressed form, streaming/chunked form, query actions and unusual encodings not supported. Header mode binds exact method/path/session but does not sign or digest arbitrary entity bytes. No blanket body/content rewrite. Limits do not constitute total RAM/CPU guarantee; replay pruning is bounded linear work, body reads rely on existing listener deadlines. No dedicated throughput/DoS qualification.
- `csrf_contract.go` adds optional nested validation and form field to existing policy JSON without changing omitted legacy projection; retains observation counters and reports mode, nested verifier counters, epoch, active key IDs, max TTL/replay capacity. `full_protection_enabled=false`, `session_binding_verified=false` remain explicit because no actual application owner/session proof is established. No raw cookie/token/signature/body in new persistent logs or diagnostics; runtime stores only nonce/expiry and categorical counters, receipt holds digests in request context. Existing Coraza/debug/audit/passive discovery/syslog/notification privacy remains unqualified; do not enable before validating existing logging and application token exposure. No new network, background worker, credential store, or per-user persistent record.
- `static/admin.html`: updated guidance and existing diagnostics rendering; no new editor or admin authentication changes. No response adapter or rewriting of HTML/JSON, Cache-Control, compression or CSP by this new gate. Application must issue fresh session-bound token in suitable uncached responses; application cache/compression/CSP/multi-tab/refresh behavior must be tested. No automatic exception; reviewed webhook scope remains open until independent nonambient authentication proof and exact contract exist. Policy review, rollback and operator cutover remain to qualify.

## Authored source checks — NOT_RUN
Seven Go methods: opt-in/invalid contract and exact projection; header proof/concurrent replay; missing/forged/cookie/action/source/expiry/transport refusal; form exact bytes/mutation; epoch/capacity/clock; missing receipt and safe-method contract/diagnostic boundary; two-key rotation and unchanged synthetic response. Existing E12.1 test file remains byte-identical. No product tests, build, formal review, browser, real issuer, native/HA, Git/CI, install or deployment. Gofmt and packaging integrity only; no claim tests compile or pass.

## Remaining obligations
Original acceptance NOT_RUN: application owner signer/session lifecycle, cookie renewal/revocation, exact route and safe method semantics, form/header parser compatibility, SSO/login, cross-tab/session refresh, cache/compression/CSP, reviewed webhook exceptions, real key rotation/epoch distribution, reload/in-flight cutover, proxy/HA and performance/privacy qualification. No automatic response adapter or bypass; E12.1/E04.1 PARTIAL unwaived. All earlier obligations retained.
- E12.2 PARTIAL, E12.1/E04.1 PARTIAL unwaived; E13.1 PLANNED untouched. All inherited 87 gates, prior source-only/qualification gaps, earlier E11 obligations and E00.2 PLANNED retained. Original 37 slice contracts preserved. Historical E08.3 split handover and exact R31/R33 evidence retained separately; five missing detached lists (15 entries not rechecked), old outer ZIP absent, deep historical checks not rerun. No replacement historical archive.
- Parent authoritative candidate manifest `E011_CANDIDATE_SOURCE_SHA256SUMS.txt` exact 661/661 verified, SHA-256 `5e8f0e1e254aa7403e92a71596f080b754f15a745839ec0931de118d8f7cfff7`; parent detached 5/5 verified. An initial check of the retained older OWI-R3 `release-evidence/SOURCE_MANIFEST.sha256` (440 entries, 110 mismatches/61 missing relative to current tree) was not a current-candidate manifest check. That historical manifest and all its original bytes remain unchanged; historical result is not promoted or reinterpreted as current evidence. No claim of closure of that historic manifest against its original source.
- Production NO-GO, scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. R33 sole numbered ancestor; no R34. Stop after E12.2; no E13.1 without separate authorization.

---

## 2026-12-10 — Current authority: E12.1 application CSRF contract

Exact sole parent E11.3 `647dc3db1e8d77892fbe7b3957e023ed5fcf521410eba6f50bd1efd9d7efe0aa`; R33 sole numbered ancestor. Owner authorized E12.1 Implementation First only; no E12.2, formal tests or deployment. Optional per-site DETECT-only application contract, validated origin/route/session/token metadata, bounded runtime observation and separate named MFA read-only diagnostics/Console IMPLEMENTED_UNTESTED; default OFF, no verified session binding, token validation or enforcement. E12.1 PARTIAL; E01.1/E02.1 PARTIAL unwaived. 27 PARTIAL / 10 PLANNED / 0 accepted. All 37 original contracts, 87 inherited gates, earlier obligations and historical intake gaps preserved. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Previous checkpoints are historical, including their earlier next-slice statements.

See `E12.1_IMPLEMENTATION_FIRST.md`, `E12.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E12.2 remains PLANNED and requires separate owner authorization. No build, formal tests, review, installation or deployment.

---


## Original contract (unchanged)
- Scope: 明確區分應用與 Admin API；逐站 session／Origin／Referer／Fetch Metadata／token 契約
- Dependencies: E01.1、E02.1
- Acceptance: 正常 SSO callback、SPA、API、跨站整合與登入 CSRF 有測試；SameSite／CORS／JWT 不單獨當作完整防護；無可靠 session binding 時拒絕顯示完整防護已啟用

## Actual implementation (source only)
- `csrf_contract.go`: optional `SiteConfig.csrf_contract` (omitted default OFF), strict DETECT only. Draft/full/runtime validation, up to 8 unique standalone sites (HA refused), 32 exact method/literal path routes per site, 8 exact initiator HTTPS DNS origins per route. One canonical target HTTPS origin tied to an exact configured hostname. DNS lowercase ASCII only, nondefault explicit port supported, no IP/wildcard/alias/default-port normalization. GET limited to declared LOGIN/SSO_CALLBACK; POST/PUT/PATCH/DELETE supported, other methods/escaped paths unmatched. No claim of complete route inventory or application URL interpretation; query values and actions not inspected. Unsupported transport or Host mismatch counted separately; no reliance on forwarded headers. TLS presence means WAF-facing TLS only, not proof of browser end-to-end TLS, and an intermediary TLS connection can still be observed; topology requires acceptance.
- Per-route flows SESSION_ACTION, SPA, API, LOGIN, SSO_CALLBACK, CROSS_SITE_INTEGRATION; session declaration APPLICATION_COOKIE (one named cookie hint), APPLICATION_MANAGED, PRE_SESSION (required for LOGIN), EXPLICIT_BEARER_UNVERIFIED. Token carrier HEADER (dedicated canonical X-...csrf... header), FORM, APPLICATION_MANAGED, NOT_APPLICABLE_REVIEW_REQUIRED. Only bounded header presence observed. Cookie name presence is not a trusted session; duplicate or empty cookie ambiguous; malformed cookie segments may be ignored by Go parser, never establish binding. Other session schemes always unverified; form/application-managed token uninspected. Explicit Bearer declaration is not proof of nonambient auth, CORS, JWT or SameSite not sufficient. No actual authentication, token issuing, validation, secret/key or session linkage. No token/body read for form, no response adapter or exceptions, no E12.2.
- Source classification: exact Origin, Referer origin fallback only if Origin absent, conflict, opaque null, missing, malformed/duplicate and listed/unlisted. Sec-Fetch-Site plus Mode/Dest/User as fixed enums; independent untrusted signals, not allow/block verdicts. No raw URL, header, credential, token, cookie, Referer path/query, IP, body or per-user data retained or exported by this module. Each of 32 routes has finite categorical counters and saturating uint64, no per-request persistent record, timers or worker. Up to 8192 bytes per observed single header, cookie header aggregate 8192 bytes and 16 header values; no independent total HTTP header or RAM/CPU guarantee. Counters are runtime-local, reset on runtime replacement; snapshot may be stale under reload. No new network or notification/LLM path. Existing logs and middleware privacy remain separately unqualified.
- `main.go`: app-only wrapper in site runtime before existing middleware; observations are attempts at this wrapper, not backend outcomes. No request/response mutation, auth, exception, enforcement, new cookies, skip of existing WAF or upload policy. Both baseline and exception paths continue existing behavior. `admin_policy_review.go`: optional field in existing exact policy projection, preserving omitted legacy JSON; existing review/approval/apply/removal path and audit reused, no separate mutation endpoint or new role. Startup configuration can also specify DETECT; boot/HA/review persistence, rollback, migration compatibility and scope binding remain to qualify. Existing policy review may impose lower aggregate JSON limits than per-module caps.
- `admin.go`: GET `/api/security/csrf-contract` uses existing global role and named OIDC MFA Reviewer recheck, no-store; app section always full_protection_enabled=false, session_binding_verified=false per configured site, token_validation=NOT_IMPLEMENTED_E12_2; absent contracts configured=false. Admin API section explicitly separate existing bearer/RBAC/OIDC/mutation policy, no complete protection claim. Existing Admin API is not controlled by application contract. `correctOrigin` checks TLS/Host, not general browser Origin; existing OIDC start explicitly checks Origin and callback state handling remains unchanged. No assertion that all admin mutations validate Origin or that application headers validate admin tokens.
- `static/admin.html`: existing Policy Review JSON guidance/example, read-only diagnostics in API Security with explicit NOT enabled, refresh uses textContent, stale async result suppressed on logout, no new mutation or token entry. UI and server not executed. Operator: confirm app-owner flow/session/action contract, prepare exact DETECT projection, inspect existing review digest/diff, apply through existing authorized process, view counts, withdraw object through new review. No production activation authorized or performed, no timed exception in this slice. Dedicated impact preview and validated operator/rollback flows remain open.

## Authored source checks — NOT_RUN
Six Go methods: validation/default/invalid scope and mode; projection omission; Origin/Referer/Fetch classifications; synthetic login/SSO/SPA/API/integration nonmutation/privacy; unknown transport and ambiguous cookie/token; named MFA/anonymous/break-glass admin separation. No browser or actual SSO integration, tests, compile, formal review, native, Git/CI, deployment. Gofmt and packaging only. An incidental `go version` query inside parent attempted auto toolchain resolution (DNS unavailable); no build/test executed, no dependency installed. No claim that tests compile/pass.

## Remaining obligations
Original acceptance remains NOT_RUN: real SSO GET/POST callback/state/nonce/PKCE, SPA, form, API, cross-site integration and login CSRF; application owner session binding/action contract, trusted proxy/HA and browser/HTTP/backend qualification, policy review/rollback/UI privacy/performance, dependency E01.1/E02.1 PARTIAL unwaived. Exact direct TLS DNS/literal route DETECT only; no session authentication, token validation, enforce, response rewriting, key rotation, or exceptions; E12.2 remains PLANNED. All historical obligations retained.
- E12.1 remains PARTIAL, E12.2 PLANNED and untouched. Earlier E11.1–E11.3 and E00.2 and all other historical obligations remain in their prior scope. 87 inherited gates retained. Exact E08.3 historical split handover and R31/R33 original evidence retained separately; five missing historical detached lists (15 entries not rechecked), missing old outer ZIP, deep historical checks not rerun; no replacement archive.
- Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. R33 sole numbered ancestor; no R34. No next slice without owner authorization.

---

## 2026-12-10 — Current authority: E11.3 quarantine and failure policy

Exact sole parent E11.2 `853f7d89684d371ff566fa434e24ae9676346352b9418176011e2056bc813f02`; R33 sole numbered ancestor. Owner authorized E11.3 Implementation First only, quarantine default OFF, no E12.1, formal tests or deployment. Bounded immutable compiled one-site BLOCK / explicit availability-only ALLOW_UNSCANNED policy, distinct admission receipt/feedback, metadata audit, volatile infected-entity quarantine/TTL/delete and named global MFA diagnostics IMPLEMENTED_UNTESTED. No concrete engine or shipped activation; both gate and scanner remain nil. E11.3 PARTIAL; E11.2/E11.1/E05.2/E06.1 PARTIAL, E00.2 PLANNED unwaived. 26 PARTIAL / 11 PLANNED / 0 accepted. Original 37 contracts, 87 inherited gates, all earlier obligations and historical intake gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Prior sections and per-slice evidence (including earlier next-slice and E11.3 PLANNED statements) are historical checkpoints, not superseding current authority.

See `E11.3_IMPLEMENTATION_FIRST.md`, `E11.3_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv` and `handover/FULL-37-SLICE-ROADMAP.md`. E12.1 remains PLANNED and requires separate owner authorization. No formal tests, build, review, installation or deployment.

---

### Original contract (unchanged)
- Scope: 逐站故障策略、隔離／刪除／權限／稽核與上傳回饋
- Dependencies: E11.2、E05.2、E06.1
- Acceptance: 測試 EICAR 安全測試檔與正常樣本、zip bomb fixture／大檔／引擎斷線；明確區分阻擋、放行但未掃描與掃描正常；隔離預設受限且有 TTL，不把檔案內容帶入通知／LLM

### Actual source implementation (not qualification)
- `upload_failure_policy.go` and `upload_scan_gate.go`: future explicit immutable compiled single-site policy constructor `newUploadPolicyGate`; zero mode is BLOCK and quarantine false, no implicit enablement, startup binding, site config schema, mutation API or actual engine. `main.go` now requires a non-nil E11.3 policy for any future compiled runtime binding, same scanner and exactly one bound site, AI off as previously required. E11.2's bare constructor remains for strict source fixtures, not a runtime activation path. Shipped server scanner and gate remain nil. Unbound sites unchanged. Site/host/pool/reload identity governance and actual operator activation remain open.
- BLOCK refuses all non-CLEAN. `ALLOW_UNSCANNED_ON_UNAVAILABLE` is only an explicit hypothetical compiled policy, not approved for production. It may continue on exact adapter availability reasons ENGINE_NOT_READY, SIGNATURES_STALE, BUSY (UNKNOWN) or HEALTH_UNAVAILABLE (ERROR from generic Health call error; scanner_adapter.go differentiates it from Scan error). It never downgrades timeout/cancellation, refusal, invalid metadata/coverage, partial/unknown scan, scan errors/panic, invalid framing, size/count/archive limits, known encryption, unsupported formats, mutation, missing/reused receipt or known infection. No downgrade if shared deadline expired. Internal skipped sentinel is not a CLEAN verdict; all remaining structural checks and scans continue; a later detected infection or other non-admissible result refuses. Any skip means final UNKNOWN / ADMITTED_UNSCANNED even if later scans clean. Engine-not-configured remains refusal, not a bypass. No broad claim that an engine reports every hidden threat.
- Final gate still requires original SHA-256/byte equality, header/method/URI/host/length/deadline-bound atomic single-use receipt; admission outcome is immutable in the receipt. Both scanned-clean and unscanned body admission require successful durable E06.1 audit and a still-live budget before original spool dispatch; no durable audit means refusal. Bodyless requests do not gain new no-store or feedback semantics. Configured gate strips reserved incoming response-outcome header before middleware/proxy and writes `X-WAF-Upload-Outcome` (BLOCKED, ADMITTED_SCANNED_CLEAN, ADMITTED_UNSCANNED) with no-store for uploads; final response writer overrides upstream header attempts and filters reserved trailers. The header and audit describe WAF admission, not backend receipt or HTTP success; downstream WAF rejection before final gate remains not admitted. Real HTTP/proxy/trailer/stream/Coraza validation not run. Earlier E11.2's format and resource limits are unchanged; fail-open is limited to this explicit policy and never a CLEAN assertion.
- Quarantine OFF by default, enable only in explicit future compiled policy with positive explicit TTL <=24 hours. Memory-only private copy of a bounded complete original HTTP entity with scanner INFECTED (not solely decoded member); potentially includes non-malicious multipart fields, so sensitive. No unknown/error quarantine, no path/file creation, disk spill, queue, raw download, restore/release, execution, replication or external transmission. At most 8 retained entities, 16 MiB aggregate owned bytes, inherited <=8 MiB per captured entity, one capture slot. Capacity or unavailable durable audit intent refuses custody but never relaxes block. Opaque 128-bit random ID, byte count, expiry metadata only. Per-item monotonic deadline/timer, expired items hidden, cleanup clears owned copy and removes entry, independently of audit availability. Manual deletion requires durable intent then revalidates the exact live entry; completion event is attempted afterward. TTL cleanup always removes expired owned data even if completion audit fails. Memory zeroing is best-effort only; no guarantee for GC copies, swap, crash dumps, physical media or immediate OS scheduling. Data lost on process exit/restart; not a durable forensic archive. No hard total RAM or HA capacity claim. Per-item timers and existing synchronous audit I/O can be delayed by scheduling/storage; full audit throughput and custody lifecycle qualification outstanding.
- `admin.go`, `policy_review.go`: new GET `/api/security/upload-quarantine` metadata-only diagnostics (named Global OIDC MFA Reviewer+), POST `/api/security/upload-quarantine/delete` (named Global OIDC MFA Admin, bounded canonical JSON `id`, existing default-deny route allowlist). Recheck existing session/origin under applyMu before operation, no service token, break glass or site-scoped access. No raw content access for any role. Disabled/unconfigured state explicit. No policy setter, no approval TTL or extra two-person workflow. Existing admin audit connected to future compiled gate only; data-plane startup before audit binding or unavailable audit cannot admit body requests on that configured gate. Actual named MFA routes not tested. No Web Console page added.
- Audit uses existing E06.1 auditLog and configured Syslog projection; only site token, bounded fixed outcome/status/verdict, opaque custody ID, actor and standard audit time/event identity, not filenames, URL/query, raw payload, file digest, engine detail or matched content. Durable intents required for retention/deletion and body admission; rejection and completion audit attempts are not guaranteed durable if storage unavailable. No new notification/LLM payload path; explicit skip of bound site's Coraza AI match enqueue, inherited AI-off binding. Existing Coraza match/debug/access and telemetry remain subject to their own privacy settings; end-to-end content isolation, all logging/export paths and audit availability/capacity still require qualification. No new external delivery, webhook or notification integration.
- No E12.1 implementation; no dependency/schema/package version changes, Git/CI, install, deployment or product execution. Source-only gofmt/packaging checks, no Go build or formal test/review.

### Authored checks (all NOT_RUN)
Six Go test methods in `upload_failure_policy_test.go`: default BLOCK/OFF and durable-audit gate; explicit health outage / UNKNOWN and malformed/oversize/zip-ratio refusal; skipped raw multipart followed by infected member, malformed epilogue and exact-byte mutation; metadata-only quarantine, owned copy zeroing, manual delete and item capacity; timer expiry with audit unavailable; named MFA reviewer/admin routes, anonymous/break-glass/invalid ID refusal. Mock engine only; no real EICAR execution, native engine, actual network or runtime acceptance. E11.1/E11.2 authored tests remain NOT_RUN. Formal tests and review DEFERRED.

### Open obligations
Concrete engine, approved site/endpoint activation and production policy/retention governance not implemented. E11.2, E05.2 and E06.1 PARTIAL; E11.1 PARTIAL, E00.2 PLANNED unwaived. Bounded compiled one-site policy and volatile infected-entity custody only; durable quarantine, restart/HA/physical erasure, complete privacy and audit availability/load qualification remain open. Original EICAR/normal, zip bomb/large file/engine-disconnect, outcome distinction, RBAC/TTL/deletion and notification/LLM isolation acceptance all NOT_RUN; E12.1 untouched; no release credit.
- Preserve E11.2 original limits and acceptance, including real Coraza/HTTP1/HTTP2/chunked/slow-client/backend receipt, format/parser differential, encrypted/opaque/polyglot and engine coverage, signature changes, blocked I/O, native cancellation, resource cleanup, memory/load/false-positive/HA/privacy qualification. Site governance, selected engine and durable forensic custody are not implemented. Fail-open requires explicit future owner approval and acceptance; no production activation.
- All original 37 contracts, 87 inherited gates, prior statuses and full historical source/evidence archives remain. Six E08.3 split packages and exact reconstructed R31/R33 evidence retained separately, including five absent detached lists / 15 not independently rechecked, missing old outer ZIP and deep historical manifests not rerun. No replacement history archive or release credit; R33 sole numbered ancestor. E12.1 PLANNED, no automatic continuation.

---

## 2026-12-10 — Current authority: E11.2 upload scan and forwarding gate

Exact sole parent E11.1 `53c42cc3ba969112fd32f5065efc227449c16542b58e3feee08c204e16a1b3f0`; R33 sole numbered ancestor. Owner authorized E11.2 Implementation First only. Bounded memory spool, strict multipart and ZIP subset, original file/entity digest and single-use pre-proxy receipt IMPLEMENTED_UNTESTED. Explicit compiled site binding only; shipped gate and engine nil, no runtime config or activation, no concrete engine, no E11.3 failure policy/quarantine. E11.2 PARTIAL, E11.1 PARTIAL and E00.2 PLANNED unwaived. 25 PARTIAL / 12 PLANNED / 0 accepted. All original 37 contracts, 87 inherited gates, prior obligations and historical intake gaps retained. Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Earlier checkpoints historical, including historical E11.1 statements that E11.2 had not yet been implemented.

See `E11.2_IMPLEMENTATION_FIRST.md` and `E11.2_IMPLEMENTATION_FIRST_STATUS.json` for current scope, limits, residuals and deferred tests. No automatic next slice. No formal tests, build, review, installation or deployment.

---

### Original contract (unchanged)
- Scope: 有界 spool／stream、multipart 解碼、原檔 digest 與掃描後轉送 gate
- Dependencies: E11.1
- Acceptance: ENFORCE 下判定前後端收不到受保護檔案；驗證掃描與轉送的相同 bytes，避免 TOCTOU；大小／數量／archive depth／解壓比例／時間預算與清理有測試；加密壓縮檔明列 UNKNOWN

### Actual source implementation (not qualification)
- `upload_scan_gate.go`: a trusted, immutable compiled-in binding to exactly one site and the E11.1 scanner. No site JSON/config/policy/UI/API registration or startup activation, no concrete engine. `server.uploadGate` and `server.scanner` remain nil in shipped startup. Gate selection is whole bound site, no URL/method bypass for bodies. On a hypothetical future binding, runtime construction refuses absent/ambiguous site, inconsistent scanner or AI mode other than off; the shared gate instance spans runtime rebuilds. Site identity/host/pool change governance and real activation remain unimplemented. Existing unbound sites are unchanged. Existing scanner-status API remains E11.1 diagnostic, not a gate activation/attestation authority.
- `main.go`: capture before identity/body-prefix/AI/Coraza, inside existing CIDR/L7 wrappers; final receipt check immediately before existing StripEgress/ReverseProxy handler, shared by baseline and temporary-exception WAF paths. Existing WAF/identity/GraphQL controls still execute. No alternate backend or scan bypass introduced. Native actual runtime route/Coraza/body replay behavior NOT_RUN, not proven.
- Memory-only bounded spool: scanner configured input ceiling (at most 8 MiB) for entire HTTP entity, not just individual file; no disk spill, temporary path, quarantine, background worker or queue. One body-bearing request in flight per gate, held through synchronous downstream return; busy refusal. 30-second aggregate admission budget (read, scan, decode, middleware and final admission) with cooperative context checks per read; socket blocking is bounded by existing listener read timeout, not a guaranteed independent hard 30-second cutoff. E11.1 engine may ignore cancellation and remain unavailable. Backend response duration is not covered by admission deadline and can retain the slot. Allocations include original body, scanner copy, canonical multipart, decoded entries, downstream re-read and existing middleware; 8 MiB is input ceiling, not total RAM ceiling. No measured capacity/throughput or global/HA cap. Raw body references are released with request lifetime/GC, no secure erase claim; no persistent digest/file storage or raw error logging added.
- Exact entity SHA-256 before inspection, revalidated afterward and again at final proxy boundary, with direct bytes.Equal of downstream body to original; per-file/member SHA-256 checked around each scan. Single-use atomic receipt in private request context binds gate, method, URI, host, Content-Type, exact length, digest and deadline. No forwarded file before all supported scans return CLEAN and existing middleware admits; missing, expired, reused or changed receipt refuses. ReverseProxy receives the original memory spool, never re-encoded multipart or reopened path. Chunked HTTP entity may be captured then normalized to exact Content-Length, no trailers/ambiguous transfer framing or nonidentity content encoding. Reject CONNECT/Upgrade and disallowed Connection tokens, duplicate Content-Type, encoded bodies and unsupported media. Bodyless requests without Content-Type may pass existing controls; no empty-file CLEAN. Scope is HTTP request entity bytes, not original TCP framing or backend parser equivalence. No actual network traffic executed here.
- Strict `application/octet-stream` or canonical `multipart/form-data` only; raw entity and every nonempty decoded part including ordinary fields scanned. At most 16 parts, simple ASCII field/file names, exact canonical disposition/headers/framing, no nested multipart, transfer encoding, preamble/epilogue or extended params; canonical reconstruction comparison for admission only, never forwarded. Empty file refused; empty ordinary field covered by raw scan. Legitimate browser/client variations, JSON and other upload types may be rejected; no compatibility or false-positive claims.
- ZIP subset: strict single disk, contiguous local/central metadata and signed descriptor binding, EOCD count and length preflight before archive/zip parse, no ZIP64, extras/comments, overlay, path components, case-insensitive duplicate names, nonregular/empty members, encryption or unsupported methods. Store/Deflate only; archive/zip CRC and exact expanded sizes verified. Maximum two archive levels, 32 total members, 8 MiB aggregate expanded bytes, 20:1 per-entry declared ratio (actual output must equal declared size), per-member input ceiling, shared admission time. Original archive and every recursively extracted member scanned. Known encrypted ZIP, known unsupported archive magic/suffix/type, malformed/over-budget ZIP => UNKNOWN. This is not a universal type/encryption detector; opaque/renamed/embedded/polyglot data and alternate parser semantics still require selected engine's honest coverage and later qualification. No guarantee for all Office/other container/encryption formats. No extraction to filesystem.
- Non-CLEAN always prevents proxy dispatch in the bound path, with generic no-store refusal (INFECTED 403; UNKNOWN/ERROR/busy 503; invalid framing/size use 4xx). This is a fixed local gate invariant, not E11.3 per-site failure policy, operator approval, fail-open, quarantine/deletion, audit/UI feedback, notification or LLM feature. Does not change prior E08/E09/E10 advisory policies. Future owner-approved activation must settle per-site contract, exact site binding, scanner status diagnostics, existing telemetry/privacy interactions, and E11.3 before deployment.

### Deferred qualification and unresolved obligations
- Seven authored Go methods NOT_RUN: actual loopback ReverseProxy exact entity + per-part scan count; non-CLEAN/malformed refusals and cleanup; missing receipt and body/header/path/length/trailer mutation; multipart part verdict/count/canonical/epilogue; ZIP member verdict/encryption/depth/ratio/overlay/unsupported; busy/size/cancellation/single-use/slot cleanup; ZIP member count/aggregate/CRC. These are authored expectations only; no test/build execution, compiler check, formal review, native qualification, external calls, Git, CI, install or deployment. Gofmt and packaging only. Existing E11.1 five methods remain NOT_RUN.
- Required but not run: full runtime site binding/reload and exception routing; actual Coraza replay/HTTP1/HTTP2/chunked/slow client/backend receipts and refusal cases; malformed multipart and archive corpus/parser differential, ZIP bombs and nested/opaque/encrypted coverage, engine-specific exclusions, signature health changes between files, trusted engine/actual local-only custody/licensing, cancellation/timeout including stuck engine, resource cleanup/soak, full memory/CPU/RPS/latency/false positives/HA and external privacy audit. E11.1 and E00.2 acceptance remain open. E11.3 full original contract untouched. Concrete approved local engine and governed site/endpoint activation not implemented; E11.1 PARTIAL and E00.2 PLANNED unwaived. Full runtime/Coraza/HTTP/HA and actual backend byte-receipt qualification, format/parser differential and archive coverage, encrypted/opaque formats, engine exclusions, signature changes, read/decode/cleanup limits, memory/throughput/privacy and failure-policy qualification remain open. E11.3 stays PLANNED; no release credit.
- Preserve historical six E08.3 handover ZIPs and R31/R33 exact reconstructed containers separately, including five absent historical detached lists / 15 not independently rechecked, missing old outer ZIP and deep historical manifests not rerun. No replacement full historical archive created. All prior status JSONs and other ledger rows retained as historical evidence. No automatic E11.3; next work only if owner separately authorizes.

Current authority: `E11.2_IMPLEMENTATION_FIRST.md`, `E11.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`.

---

## 2026-12-10 — Current authority: E11.1 local scanner adapter

Exact sole parent E08.3 `f99ed0231ab2a9a1f222975f5dac3c20396ee77f678978a5e433e215f56417d2`; R33 sole numbered ancestor. Owner authorized E11.1 implementation only. Bounded engine-neutral local adapter and read-only MFA diagnostics IMPLEMENTED_UNTESTED; no concrete engine selected, registered, installed or invoked; no upload gate or quarantine. E00.2 PLANNED, not waived. E11.1 IMPLEMENTATION_PARTIAL / formal PARTIAL / qualification DEFERRED. Ledger 24 PARTIAL / 13 PLANNED / 0 accepted. All original obligations, 87 inherited gates and historical evidence retained. Production NO-GO, scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No R34. Earlier checkpoints historical.

### Original contract (unchanged)
- Scope: 掃描服務 adapter、health／版本／簽章庫狀態，CLEAN／INFECTED／UNKNOWN／ERROR 結果契約
- Dependencies: E00.2
- Acceptance: 可用 mock 及實際所選引擎測試；引擎安裝／授權由使用者決定；掃描逾時、拒絕／部分掃描不能當 CLEAN；不因本 slice 對外傳送檔案

### Implemented source (not qualification)
- `scanner_adapter.go`: explicit trusted compiled-in `localScannerEngine` Health/Scan contract. No engine registration at startup or configuration endpoint. Constructor requires exact engine ID, input budget (1 byte–8 MiB, nonempty input), overall timeout (positive, max 30 seconds), and signature freshness limit (positive, max 30 days); these are implementation ceilings, not measured throughput or approved engine settings. No network/process execution/installation/file reads, background refresh, persistent data, third-party dependency or configuration/schema changes. No provider is shipped. Caller must not mutate input during entry; private byte copy given to backend. In-process backend is trusted code, not a sandbox; it must honor cancellation, local-only handling, no retention and report actual scan coverage. These properties cannot be proved by wrapper.
- Health explicitly checks exact engine ID, bounded ASCII engine and signature versions, timestamp not future/zero/stale, and ready flag. Scan rechecks actual reported metadata against preflight health. No CLEAN without complete coverage, exact scanned byte count and unchanged fresh metadata, with no error or expired context. Refusal, timeout, cancellation, unconfigured, busy, partial, stale/missing/changed metadata produce UNKNOWN; invalid counts/verdicts, unexpected error/panic produce ERROR; positive INFECTED requires nonzero valid coverage, even partial. No verdict is an enforcement instruction or safety guarantee. No raw provider error, input, file name, digest or detection signature is exposed by result/status. Engine version fields are trusted bounded metadata, not arbitrary diagnostics.
- One in-flight health/scan operation per adapter; no queue; one shared deadline includes health and scan. Private copy bounded by input ceiling. Noncooperative backend keeps the slot until it returns; caller times out, late result is not committed. Hung backend can remain unavailable indefinitely; process isolation/recovery and global budgets are not implemented. No automatic retry. Status is a cached diagnostic, readiness invalidated while busy or after 30 seconds or signature freshness expiry, not an admission authority. Every scan independently checks fresh health.
- `main.go` server-owned nil scanner pointer, `admin.go` existing `authRole(roleReviewer, ...)` and `reviewIdentity` global named OIDC MFA checks for `GET /api/security/scanner-status`. `oidcHeaders` no-store; endpoint reads snapshot only, no engine call, no scan/upload, no write, activation or policy bypass. Shipped state ENGINE_NOT_CONFIGURED / ready=false / enforcement=false. No new Console UI in this increment. Future selected backend must be integrated by explicit owner-approved code; no runtime registration or configuration claimed.

### Deferred / genuine remaining scope
- Five Go test methods authored, NOT_RUN: disabled/limits/cancellation; verdict and coverage table; health and metadata; timeout/retained slot; panic and anonymous read denial. No build, syntax scan, product test, Code Review, native qualification, Git, external network, installation or deployment. Gofmt on new Go files and source packaging/hash verification only. Actual selected engine, licensing, native signatures and exclusion semantics, integration/selection/custody, live isolation and cancellation, memory/throughput/HA/privacy and authorized endpoint tests remain open. E00.2 dependency remains PLANNED and unwaived. E11.2 spool/stream, multipart/digest/TOCTOU forwarding gate and E11.3 quarantine/site failure policy remain PLANNED and untouched; no enforcement. No automatic next Slice. Preserve intake historical document gaps (five absent detached lists, 15 entries not independently rechecked; original old outer ZIP absent; deep historical manifests not freshly rerun). Original six handover ZIPs, reconstructed exact R31/R33 evidence, prior source chain and all statuses remain separately preserved unchanged; this source delivery is not a replacement full historical evidence archive.

Current authority: `E11.1_IMPLEMENTATION_FIRST.md`, `E11.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`.

---


## 2026-12-09 — Current authority: E08.3 Bot identity and crawler governance

Sole exact immediate parent E10.2 Threat Policy SHA-256 `d46d922f20dd8795ee023c979e69a500194d700d427a77d70b55229dc5c6b003`; R33 sole numbered ancestor. Owner explicitly authorized E08.3 implementation with no User-Agent allowlist, invented provider trust, control bypass or unapproved enforcement. E08.2/E09.2/E10.2 PARTIAL, all upstream dependencies and E00.2 PLANNED remain unaccepted. E08.3 IMPLEMENTATION_PARTIAL / formal PARTIAL / qualification DEFERRED. Bounded cooperative bot proof and advisory crawler review IMPLEMENTED_UNTESTED. Ledger 23 PARTIAL / 14 PLANNED / 0 accepted. All original obligations, prior evidence and statuses retained. Production NO-GO; scope_complete, full_regression_green, release_eligible, installation_approved=false. No real bot provider/public key/contract/configuration or live operation authorized. No R34.

### Original contract (unchanged)
- Scope: 合法機器人身分驗證、爬蟲政策、風險調校與繞過回歸
- Dependencies: E08.2、E09.2、E10.2
- Acceptance: 不憑 User-Agent 白名單；驗證機器身分／可撤銷例外；模擬住宅代理、低速與分散式自動化，報告誤傷與殘餘繞過，不宣稱消除所有 Bot

### Actual implementation
- New `bot_observation.go` integrates optional `signal_observation.bot` into existing per-site signal and risk configuration, policy projection, exact approved Submit/Apply and actual Runtime build/close. No second policy system or new mutation route. Default absent/OFF. Explicit `proof_header_reserved:true`, existing first-party and risk opt-in, standalone direct Go TLS unique hostname, site AI off, maximum eight sites. LEARN or DETECT only, ENFORCE rejected. Existing MFA/RBAC/revision/intent/audit/HA policy boundaries remain. Approved removal/revocation is allowed, changed active credentials must be live at Submit/Apply; expired credentials/exception removals do not create renewed authority. Existing package/rollback/privileged config custody gaps not closed.
- One to sixteen explicit Ed25519 public keys per site, unique key ID and public key within site, independently reviewed provider/trust/review references, `authorized_use=LOCAL_BOT_OBSERVATION`, explicit UTC epoch not-before/expiry, max 30 days lifetime, `revoked` boolean, one to 32 exact canonical crawler paths/key, `review_peak_10s` integer 1–512. Review-only rate exception is optional, exact subset of paths, distinct review ref and expiry no later than key, independently revocable. These are local reviewer assertions, not supplier-authenticated trust, not an application authorization contract. No built-in trusted providers, UA parsing, IP/ASN-based identity, DNS lookup or new external IO. Same key can be independently reviewed across sites; proof includes site/host.
- Actual request wrapper after existing signal begin and before log/debug/CIDR/L7/body/Coraza and proxy. Preserves existing threat wrapper. Reserves and removes the specified proof header from normal forwarded request headers only on opted-in sites; owner must reserve namespace, as this intentionally changes that header's forwarding. No new response, challenge redirect, rate exemption, block, sleep, auth grant or bypass; every request passes to the same existing downstream handler, including failed proof or exhaustion. Existing signal/challenge/traffic controls remain in force. No global proof trailer/interim/log/host-wide confidentiality guarantee.
- Cooperative proof protocol: `X-WAF-Bot-Proof: <id>.<unix-seconds>.<nonce-base64url>.<signature-base64url>`; max 200 bytes, exactly one header, strict unpadded Base64URL; nonce 16 random bytes, Ed25519 signature 64 bytes, key ID ASCII alnum/_/- 1–48 bytes, canonical decimal timestamp. Eligible request requires accepted direct peer TLS 1.3, exact lowercase configured Host without port, matching normalized SNI, exact GET or HEAD, no body/transfer encoding, no query (including empty query marker), no escaped RawPath, exact RequestURI=URL.Path, canonical ASCII path max256 bytes, reserved E08.2 challenge endpoint excluded. No proxy/front-end/CDN or uncooperative public crawler supported. User-Agent is not examined. A valid key signature proves possession under the local contract only, not safety, humanity, ownership, business legitimacy, or an application login.
- Signed message is UTF-8, no trailing newline, fields joined by ASCII LF in this exact order: `waf-bot-observation-v1`, site name, configured normalized host, uppercase request method, exact request path, credential ID, canonical decimal timestamp, canonical nonce Base64URL, canonical Base64URL of 32-byte TLS exporter. Exporter from same connection using label `EXPORTER-WAF-BOT-OBSERVATION-v1`, nil context, length 32. Client must compute exporter on the exact TLS connection before sending; ordinary generic HTTP clients that do not expose exporter cannot use this adapter. Local key provisioning and client support are not included. No private key stored by WAF. No synthetic provider trust in shipped defaults.
- Proof validity is current timestamp or past <30 seconds, future refused; key time and path scope independently checked. Node/runtime-local mutex serializes proof verification/consumption. Key-ID + nonce SHA-256 replay record retained until original proof expiry, max4096 live records/site; expired entries swept at capacity/report, no live eviction. Fixed aligned 10-second verification budget 512/site (known live scoped proofs reaching signature verification; invalid signatures consume budget), no queue or retry; counts saturate. Clock reversal observed in seconds latches unavailable; no privileged/cross-restart antirollback. TLS exporter prevents reuse on another connection; same still-open connection across runtime replacement can replay a fresh proof because replay table is generation-local. Revocation effective for new generation and expiry per request, no immediate cancellation of in-flight old observer, no global revocation, no claim of universal replay prevention. Closed runtime clears key/replay references; no physical memory erasure guarantee.
- Crawler rate observation reuses existing `riskCounter` fixed 10-second buckets and 15-minute lazy window for verified key only. Counts represent one approved key, potentially multiple clients, not a device. `review_peak_10s` is tunable per key and not a traffic rate limit or calibrated attack threshold. Fixed e083-bot-observation-v1 advisory combines existing linked E09.2 risk and E08.2 challenge suggestion, plus current E10.2 decision from existing observer lock (no new fetch or extra threat counter). Signals are sequential observations, not atomic cross-store truth. No identity created from missing proof; unverified traffic counted anonymously by fixed status. Missing link/risk/ASN/unavailable intelligence remains visible. In DETECT existing risk/challenge or intelligence match takes precedence; when own peak reaches threshold, a live path-scoped exception may mark only own crawler-rate review as excepted if threat status exactly NO_MATCH_OBSERVED. If threat is not configured/unavailable/mapping missing/excepted, exception is not applied. Missing risk link can coexist with this narrowly scoped exception; not proof of low risk. Other signal output remains unchanged. LEARN produces LEARN_ONLY. No threshold observed does not mean safe; no automatic approval or permanent account block.
- E09.1 privacy suppresses proof observation except anonymous opt-out count; reserved request proof header still removed on enabled site. Replay and key metrics are provider-credential scoped, not browser identity records, and not individually erased via cookie privacy delete. No raw proof, exporter, visitor IP, UA or individual timeline exported. Existing debug/traffic/log obligations unchanged. Named global OIDC MFA Reviewer+ `GET /api/security/bot-observation`, no-store, fixed status/aggregate counts, key ID/provider/scope count/expiry/peak/exception status and expiry; never raw proof or key material. Console manual refresh/clear on logout, textContent rendering. No new external dependencies or background services.

### Qualification and remaining scope
Four authored Go methods (reviewed scope/signature mutation/expiry/replay/revocation/clock, advisory precedence and synthetic unverified distributed sources/UA/privacy, actual TLS connection-bound handler fixture, budget and review expiry) NOT_RUN. No actual residential proxy or low-speed/distributed bot campaign, measured false positives or bypass report; synthetic expectations are not qualification. Low-rate and distributed unverified traffic may evade these fixed observations, compromised/legitimate keys can automate abuse, generic public bots without the cooperative signing adapter remain unverified. Actual key trust/rotation/contract, client interoperability, replay/concurrency/load/browser/privacy, proxy/NAT/HA coverage, same-connection runtime replay and privileged state, durable cross-node revocation, actual false-positive and residual bypass acceptance OPEN. Existing controls and all prior statuses/gates unchanged. No full bot mitigation claim. No build, product tests, formal Code Review, Native Qualification, environment probing, Git, actual traffic, policy apply, installation or deployment. Gofmt and packaging only. Future E11.1 scanner adapter is a possible original next slice, only on owner authorization; no selected engine or automatic progression.

Current authority: `E08.3_IMPLEMENTATION_FIRST.md`, `E08.3_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E10.2 threat intelligence policy

Sole exact immediate parent E10.1 Threat Feed Lifecycle SHA-256 `667e212688a264454c0f7c1ca468f57174314a213f6518739612d7afa14f449a`; R33 sole numbered ancestor. Owner explicitly authorized E10.2 implementation, DETECT first and no unapproved ENFORCE. E10.1 and E03.1 formal dependencies PARTIAL, E07.1/E00.1 PARTIAL and E00.2 PLANNED; none waived. E10.2 bounded DETECT implementation IMPLEMENTED_UNTESTED; overall IMPLEMENTATION_PARTIAL / formal PARTIAL / qualification DEFERRED. Ledger 22 PARTIAL / 15 PLANNED / 0 accepted. All original obligations and historical evidence retained. Production NO-GO; scope_complete, full_regression_green, release_eligible, installation_approved=false. No real supplier, license, ASN mapping, policy, corpus or application approved, no runtime operation executed.

### Original contract (unchanged)
- Scope: IP／CIDR／ASN 等逐類適用性、例外優先序、影響預覽與 DETECT→ENFORCE
- Dependencies: E10.1、E03.1
- Acceptance: 情報有來源與到期；過期不無限延續；NAT／CDN／proxy 誤傷測試；營運者可撤回特定 feed／條目；不能將情報命中當成攻擊事實

### Actual implementation
- `threat_policy.go` integrates optional `SiteConfig.threat_policy` through existing exact policy projection, configuration validation, Submit/Apply review and runtime build/close. One private E10.1 store per enabled site, up to eight uniquely named standalone sites; omitted disables, only `mode=DETECT` accepted. Existing named MFA authorization, precise revision and audit/intent path unchanged. Both Submit and Apply recheck a changed non-nil policy against live current snapshot; removal remains permitted through review even if expired/unavailable. Local administrator configuration remains existing trust boundary; no new write API. Existing package/downgrade/backup coverage for this external store and new policy fields not extended. No WAF block, exception to existing enforcement, rate-limit exemption, LLM decision, traffic redirect or request delay added.
- Exact identity SHA, approval SHA and payload SHA required. E10.1 `LOCAL_STAGING_AND_REVIEW` alone insufficient: separate site policy explicitly requires `authorized_use=LOCAL_TRAFFIC_DETECT`, actual license and review references, independent policy expiry. These are reviewer assertions, not provider-authenticated license evidence. Effective source lifetime is minimum of policy, original feed expiry, license expiry. No fabricated contract. Store remains same euid-owned 0700 directory with secure ancestors, 0600 single-link lock and canonical state. Same service identity must own store/read it; no ACL or root-to-service custody migration supplied. Existing E10.1 HTTPS/import/SSRF/redirect/DNS policy unchanged; E10.2 makes no new network retrieval.
- Existing runtime context owns one bounded read-only local poller per enabled site. Immediate initial check then 5-second ticker. Reuse nonblocking existing exclusive lock, exact members, canonical store and validated current/previous content. Full parse on polls; bounded eight sites, existing 8 MiB state/2 MiB raw snapshot/20,000 indicators; not benchmarked, concurrent same-directory checks may transiently refuse. No disk or network IO in request-path matching. In-memory immutable index replaced under observer mutex. Every request independently checks freshness (<15 seconds from check start) and effective expiry. Failed read, corruption, lock conflict, withdrawn or expired source, or changed approval/payload/identity clears eligibility at next observed check; no last-known-good fallback on runtime policy error. Poll can be delayed by local IO; stale data cannot be used beyond freshness or expiry, but immediate global withdrawal not claimed. Backward observed wall-clock seconds latch this runtime's observation unavailable; no privileged/cross-restart rollback protection. On rebuild/close index and counters cleared, poller cancelled by existing runtime lifecycle. An explicit E10.1 rollback to the same still-pinned, live previously approved snapshot can make that policy applicable again; new version not automatically adopted.
- Direct resolved peer only, existing client identity and signal classifier; reject untrusted forwarding, configured trusted proxy, ambiguous, local TLS frontend, missing and invalid IP. Does not infer device or account identity; unconfigured proxy and shared NAT can still appear as direct peer. Exact IPv4/IPv6 IP and canonical CIDR prefix matching; mapped IPv4 addresses normalized by netip. ASN only if independently reviewed, licensed, time-bounded local CIDR-to-ASN mapping (max512 unique prefixes); longest prefix selects mapping. No external ASN lookup, no client-provided ASN, no real-world ASN corpus assumed. Missing/expired mapping explicitly counted, not equivalent to negative evidence. Multiple matching kinds counted separately, one request match total. Fixed bounded prefix probes, no full per-request feed scan. Supports GPC/DNT/custom privacy opt-out via existing helper; no raw request IP, token, per-user row or matched value exported by this observer. Existing log/privacy obligations independent.
- Optional `entries` (max512): exact kind/value of actual admitted snapshot, canonical unique key, explicit earlier/equal policy expiry and reason; `withdrawn=true` excludes that exact record throughout policy, not just until its timestamp. Entry lifetime min of source/policy/entry. Missing entry override target refuses index. Other independently overlapping IP/CIDR/ASN rules may still match; whole-address suppression requires a live explicit CIDR exception. Optional `exceptions` (max512): canonical unique CIDR, reason and expiry, priority over all intelligence match types; cannot override existing WAF/CIDR/rate limit/auth or other controls. Expired exceptions no longer suppress. Entry withdrawal/removal or exception changes require existing exact review; full feed withdrawal is E10.1 `withdraw`, then no eligible runtime index on next check; site can be disabled by removing policy. No global persistent tombstones beyond approved per-site policy; no deletion of raw evidence, no retroactive erasure of historical aggregate counts.
- Actual `waf-proxy threat-policy-preview` compares two independently SHA-pinned private JSON policy objects (JSON null means disabled) with same independently pinned private synthetic corpus of up to 2,000 exact `('ip', 'source')` samples; each input <=1 MiB. Source enum DIRECT or PROXY_OR_UNKNOWN (operator-supplied sample classification, not live verification). Uses same index and decision function, exact currently live candidate; baseline alone may use exact still-live retained Previous if current is available and source not withdrawn. This enables refresh comparison without letting runtime fall back. Read-only snapshot observations sequentially collected, not atomic across stores; 15-second preview freshness budget, same captured evaluation instant. JSON output PREVIEW_NOT_APPROVED, sample indices, per-kind match/exception/missing status and changed/new/removed match counts, no sample IPs. No blocking impact, real traffic accuracy or signed execution attestation inferred. Preview report not required/bound into existing review; actual source and exact policy digests rechecked at review independently. If baseline no longer live/unavailable, preview refuses rather than fabricate historical data.
- New named global OIDC MFA Reviewer+ GET `/api/security/threat-policy` (existing role wrapper and reviewIdentity, no-store headers); per-site source/pins/status/expiry/check time and fixed aggregate counters only; no raw indicator, client IP, review/license refs or new mutation endpoint. Status stale/expired derived at report time. Counts are historical for current generation, not live eligible matches or incident count. Console shows status and counters, safe text nodes, manual refresh and logout clear. Policy Review help describes opt-in and preview CLI. No new database or external packages. Existing risk/login observations unchanged and no automatic coupling to E08.2 or E09.2 actions.

### Policy schema and operator workflow (not executed)
`threat_policy`: `mode` DETECT, `directory` absolute private store, `identity_sha256`, `approval_sha256`, `payload_sha256`, `authorized_use` LOCAL_TRAFFIC_DETECT, `license_ref`, `review_ref`, `expires_at_unix`; optional `entries` objects (`kind`, `value`, `expires_at_unix`, `withdrawn`, `reason`), `exceptions` objects (`cidr`, `expires_at_unix`, `reason`), `asn_mapping` object (`source_ref`, `license_ref`, `review_ref`, `expires_at_unix`, `prefixes`: objects `cidr`,`asn`). No actual values supplied or approved. Source approval pins must come from an independently reviewed E10.1 store, not self-approved shell substitution. Review the DETECT license and mapping separately. Same private service ownership required; never relax permissions to make it work. Submit/Apply exact policy using existing governance. To withdraw entry, add exact canonical entry restriction with `withdrawn=true`; re-review. To suppress all intelligence matching for a network use independently reviewed expiring CIDR exception. For unavailable/expired source remove policy through existing review; whole-source withdrawal via existing E10.1 command with independently reviewed state SHA. Historical counts reset on runtime replacement, not erased retrospectively.

```text
waf-proxy threat-policy-preview --baseline <private-policy.json> --baseline-sha256 <reviewed-pin> --candidate <private-policy.json> --candidate-sha256 <reviewed-pin> --corpus <private-synthetic-corpus.json> --corpus-sha256 <reviewed-pin>
```

### Deferred qualification and remaining scope
Four authored Go test methods: applicability/expiry/exceptions, contract/request isolation/privacy, ASN longest-prefix/clock retirement, exact current/previous and withdrawal. NOT_RUN. Go formatting and artifact integrity only. No build, product tests, formal Code Review, Native Qualification, environment probes, Git, CLI state operations, preview execution, actual Feed retrieval, live policy/traffic/installation/deployment. Bounded DETECT only; ENFORCE explicitly rejected/not authorized. True supplier/license/authenticated data, actual ASN mapping/coverage, direct-peer vs NAT/CDN/proxy misattribution and real traffic accuracy/load/expiry/withdrawal/concurrency, cross-host/multi-source/custody/backup/downgrade and immediate/global revocation remain open. No direct proxy-origin applicability, provider-specific feed, global per-entry revocation, or approved enforcement. Existing E10.1 and all other status files and obligations unchanged. Next original E08.3 only on separate owner authorization; no R34, no automatic progression.

Current authority: `E10.2_IMPLEMENTATION_FIRST.md`, `E10.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E10.1 threat feed lifecycle

Sole exact immediate parent E08.2 Challenge & Backoff SHA-256 `b76f12d96d4ce6b78f793e863c51bc3e44cee97df79a831b483de3137396d79b`; R33 sole numbered ancestor. Owner explicitly authorized E10.1 source implementation. E07.1 original dependency remains PARTIAL (bounded release tooling implemented but incomplete coverage and no formal acceptance); E00.1 remains PARTIAL and E00.2 PLANNED, not waived. E10.1 bounded local data-only lifecycle IMPLEMENTED_UNTESTED; original scope IMPLEMENTATION_PARTIAL / formal PARTIAL / qualification DEFERRED. Ledger 21 PARTIAL / 16 PLANNED / 0 accepted. All historical requirements, other Slice status, unresolved source scope and release restrictions retained. Production NO-GO; scope_complete, full_regression_green, release_eligible, installation_approved=false. No provider chosen, contract approved, feed downloaded/imported, live policy changed, or new enforcement authorized.

### Original contract (unchanged)
- Scope: feed adapter、授權／格式／來源／完整性、更新預算、TTL、last-known-good 與回滾
- Dependencies: E07.1
- Acceptance: 防 SSRF／redirect／DNS 風險；大小與解析有界；損毀／過期／中斷可測；未選供應商前不假定免費或有商業授權；feed 不作可執行指令

### Actual implementation and scope
- New `threat_feed.go`, existing `main.go` CLI dispatch: `waf-proxy threat-feed init|refresh|import|inspect|rollback|withdraw`. Explicit operator-invoked local Linux staging; no new service, external dependency, scheduled retrieval, live runtime feed consumer, admin mutation API or parallel policy engine. `main` exits after the subcommand and never starts the proxy. E10.2 must independently review and admit data to any live policy; no automatic local deny/allow list changes. CLI access uses filesystem ownership/OS authority, not web RBAC; staging is not a web management endpoint. Use trusted nonroot dedicated operator and local filesystem; no privileged sandbox claim.
- Approval schema 1 exact keys: `schema`, `feed_id`, `provider`, `source_url`, `format`, `license_ref`, `authorized_use`, `review_ref`, `payload_sha256`, `issued_at_unix`, `expires_at_unix`, `license_until_unix`. Explicit `authorized_use=LOCAL_STAGING_AND_REVIEW` attests operator-reviewed permission to retrieve/import, retain and locally inspect this payload (including local reproduction/output); license and review references must be real externally approved references, not secrets. SHA-256 of exact approval bytes supplied independently and exact SHA-256 of payload from approved evidence; no self-generated trust root, no provider public key or signature claimed, no guarantee of external license authenticity or revocation detection. Approval cannot authorize policy enforcement. Stable identity hashes feed ID, provider, exact URL, format, license reference and authorized use; changing source/license identity requires new independently reviewed store, not silent substitution. UTC Unix timestamps: issued > 0, issue <= acquisition < expiry, expiry <= issue+24h and <= license_until. Future/expired approval refused. Highwater issue time survives rollback; equal/older issued updates refused, no automatic extension from fetch time. A newer independent approval may approve the same bytes with a new valid issue/expiry; a rollback never changes original validity. Trusted wall clock and trusted local storage required.
- Data-only adapters: `ioc-json-v1` exact JSON envelope schema 1 and `indicators` array of exact `kind`,`value` records; IP (canonical netip/unmap), canonical network CIDR (no host bits, mapped prefix refused), ASN canonical `AS` plus positive uint32. `ip-lines-v1`: one IP or network CIDR per nonempty line; CRLF permitted; no comments, hostname lookup, URLs, executable instructions, rule text or scripts. Duplicate canonical indicators, unknown fields, invalid UTF-8, duplicate JSON keys, excessive nesting, empty payload/feed and invalid records refuse whole candidate. JSON canonicalized typed output sorted kind/value; original raw bytes retained, not executable. No ASN database lookup, CIDR policy meaning, per-entry TTL or exception semantics; later E10.2. Limits: 2 MiB raw payload, 16 KiB approval, 20,000 records, 128 bytes per indicator, 256-byte scanner buffer, 8 MiB state; one logical source per directory.
- HTTPS refresh uses existing `validateWebhookURL`, `webhookIPAllowed`, `webhookClientWithNetwork` with stricter exact lowercase DNS host, HTTPS default port only, no credentials/query/fragment/IP literal, no insecure/private exceptions, no environment/configured proxy, no redirect. Absolute DNS query (no search suffix), max16 answers, all answers validated before any numeric dial (reuse existing numeric-dial transport); mapped/private/loopback/linklocal/metadata/CGNAT and other existing forbidden ranges refused, additional 192.88.99/24 and conservative IPv6 2000::/3 plus special-range refusal. TLS default hostname/certificate verification retained, no downgrade. One explicit retrieval operation (numeric address fallback within budget), 4s dial/TLS/header timeout, 10s total, 32 KiB header limit, no decompression, HTTP 200 and exact expected media type (`application/json` or `text/plain`), single Content-Type, at most one identity Content-Encoding, size bounded for known length or streaming. No forwarding customer data/credentials; no provider-specific tokens or authentication. Public routing/DNS/TLS infrastructure trusted; cannot guarantee public-numbered internal networks, private routed public IPs, custom DNS/CA trust, or privileged egress manipulation are excluded; external egress policy remains necessary. `import` reads a private regular independently pinned payload without any network, marks `local_import`, does not assert origin from TLS. Actual provider feeds, provider signatures, authenticated feeds, additional formats, and native retrieval/redirect/SSRF qualification not done.
- Persistent budget: 1 attempted acquisition per 900 seconds and 24 attempted acquisitions per UTC day per directory, failures count. `ATTEMPT_RESERVED` atomically committed and file+directory fsynced **before** retrieval/import; no automatic replay on crash. New attempts need exact current state pin; reject clock earlier than last mutation. Budget scoped to store, not globally enforcing provider license quotas across directories/hosts; no durable scheduling, no automatic refresh or retries. Current/previous exact payload and original approval bytes retained; independently approved payload digest rechecked, full parse and acquisition expiry checked before atomic replacement. Retains current LKG on acquisition/parse failure, and never serves expired LKG, falls back to expired previous or extends TTL. `inspect` validates canonical state and both retained snapshots, provides source metadata, payload/approval hashes, acquisition method/time, original expiry, budget, current state SHA and eligible normalized indicators only as of observed timestamp. Expired/withdrawn/clock-rollback yields no indicators. E10.2 must recheck current time and fresh pinned state at admission/use; copied export not revocable. No raw payload or private license/review references printed. Terminal `ATTEMPT_RESERVED` means attempt was reserved without a committed new version; no detailed failure journal beyond operation error. A forward/rollback of OS wall clock after a read-only inspect, whole-store restoration or privileged modification can evade mutation-clock highwater; trusted clock/independent current pin required.
- Local store: pre-existing empty euid-owned 0700 directory, canonical path with no symlinks, ancestor owner root/euid and no group/world write. Separate 0600 euid-owned single-link `feed.lock` and canonical 0600 `feed-state.json`. `init` reserves lock using exclusive creation, does not reset existing or interrupted store. Reuses existing `lockExistingEvidence`, `packageReadState`, `packageJSONValue`, `stagedConfigWrite` (atomic rename and directory sync), SHA helper and local ownership checks. Exact private approval/input files 0600, no symlink/hardlink, bounded reads. Store refuses unexpected members (including crash-stage files) or malformed retained snapshots; do not automatically clean/reset/restore. Each mutating operation requires `--state-sha256` matching exact canonical prestate (except new init); rollback also requires `--previous-sha256`, previous still live, current not withdrawn. Exact previous snapshot becomes current, previous cleared; no toggle to discarded version, highwater/budget not reset. `withdraw` makes current ineligible without deleting retained bytes, blocks rollback while withdrawn; later newer independent approval can refresh but withdrawn version not retained as rollback candidate. Directory sync failure is uncertain: inspect/independently review exact resulting state, no automatic retry. State/lock deletion, corrupt media, abandoned temp or lost state require operator recovery; no generic repair or privileged immutability claim. No automatic data erasure at expiry; licensing must cover retained bytes/backup/copies and reviewed disposal. Staging outside managed WAF runtime paths is deliberately not part of existing package backup/schema migration; custody, backup/restore, ACL/mount semantics and privileged rollback not proven. E10.2 must not treat typed indicators or licensed data as authorization/attack facts.

### CLI reference (not executed)
Use an explicitly chosen private local directory with trusted ancestors, and independently approved private files outside the store. No real approval is supplied by this worktree. Placeholder values below are not provider endorsements or runnable approved contracts. Initialization only binds identity and creates empty state. `inspect` is a read-only observation, not approval to use the displayed pin. Obtain independent approval of exact state/approval/payload hashes out of band; do not self-approve via shell command substitution. Every successful/failed reserved mutation changes state pin; inspect and review before subsequent attempts.

```text
waf-proxy threat-feed init --dir <private-dir> --approval <approval.json> --approval-sha256 <independent-approval-pin>
waf-proxy threat-feed inspect --dir <private-dir>
waf-proxy threat-feed refresh --dir <private-dir> --approval <approval.json> --approval-sha256 <independent-approval-pin> --state-sha256 <reviewed-state-pin>
waf-proxy threat-feed import --dir <private-dir> --approval <approval.json> --approval-sha256 <independent-approval-pin> --state-sha256 <reviewed-state-pin> --input <private-raw-payload>
waf-proxy threat-feed rollback --dir <private-dir> --state-sha256 <reviewed-state-pin> --previous-sha256 <reviewed-previous-payload-pin>
waf-proxy threat-feed withdraw --dir <private-dir> --state-sha256 <reviewed-state-pin>
```

### Deferred verification and actual remaining scope
Four Go test methods authored (approval/pins/formats and bounds; public DNS/mixed-forbidden and URL constraints; budget/TTL/corrupt state; exact rollback/withdrawal and private atomic persistence). NOT_RUN. Go formatting and archive integrity only; no compilation, product tests, formal Code Review, native/environment probes, real HTTPS requests, CLI state operations, provider license/signature check, installation/deployment, Git or live mutations. This implements bounded local feed lifecycle, not automatic production feed service. Real supplier selection/contract/signatures/credentials and formats, actual interrupted writes/SSRF redirect/DNS/TLS/size tests, load/capacity/clock/privileged recovery, independent data custody/license expiry disposal, multi-feed scheduling, and E10.2 policy applicability/preview/entry withdrawal remain open as applicable. Original E10.1 formal PARTIAL, dependency E07.1 unaccepted. No scope waiver, no R34 or automatic advancement. Next original E10.2 may be considered only on explicit owner direction; retain data-only until distinct policy admission, DETECT first, no enforcement without review.

Current authority: `E10.1_IMPLEMENTATION_FIRST.md`, `E10.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E08.2 voluntary challenge and bounded backoff

Sole exact immediate parent E09.2 Risk Investigation SHA-256 `0ae1b9c63ecf0db0419509f62913e51506b5e6eb3e695e3c5f9f783483fc67c1`; R33 sole numbered ancestor. Owner authorized E08.2 implementation using E08.1, E09.1 and E09.2; no unapproved enforcement, permanent account blocks or invasive fingerprinting. All formal tests, Code Review, Native Qualification and deployment deferred. E08.1/E09.1 original dependencies remain PARTIAL; E09.2 PARTIAL and E00.2 PLANNED not waived. E02.2 optional application authorization remains NOT_APPROVED. E08.2 bounded voluntary challenge implementation IMPLEMENTED_UNTESTED; original scope IMPLEMENTATION_PARTIAL / formal PARTIAL / qualification DEFERRED. Ledger 20 PARTIAL / 17 PLANNED / 0 accepted. Production NO-GO; scope_complete, full_regression_green, release_eligible, installation_approved=false. All historical gates and earlier unresolved scope remain.

### Original contract (unchanged)
- Scope: 有期限且防重放的挑戰／退避、逐站風險動作與非瀏覽器替代流程
- Dependencies: E08.1、E09.1
- Acceptance: LEARN／DETECT 先行；ENFORCE 需審閱；真實登入、NAT／IPv6、無 JS、無障礙、API／mobile 客戶端與重播均測試；風險信號不直接視為使用者惡意

### Actual implementation
- Optional `challenge: {"mode":"LEARN","endpoint_reserved":true}` inside existing per-site `signal_observation` (default absent). Only LEARN and DETECT accepted; ENFORCE rejected. Requires existing risk aggregation and cookie mode, one exact unique DNS hostname/direct Go TLS, Standalone max32 sites and site AI mode off (no challenge token sent to AI provider through the configured site AI path). Existing exact named global MFA policy review, draft and full validation remain. Explicit operator acknowledgement reserves `/.well-known/waf-observation-challenge`; exact collision with configured login observation endpoint rejected. Operator must ensure actual application does not use this path; no auto discovery of backend routes. No site configured or activated.
- Actual `main.go` integration wraps the inner proxy handler only on explicitly opted-in sites. Dedicated endpoint goes through existing resolver, signal, CIDR, L7, API, body, Coraza and VectorScan paths before local response, never a bypass of existing policy. All other paths delegate unchanged, no new login redirect, automatic challenge, sleep, block, rate exemption, session clearance or authorization. Risk aggregation excludes reserved endpoint requests to prevent self-inflation; ordinary signal provenance totals still count nonprivacy requests. Existing app controls can reject the optional endpoint; interoperability must be qualified. No new external dependencies, services or datastore.
- GET displays a static native HTML form with headings/buttons; POST `application/x-www-form-urlencoded` with exact `action=issue` or `action=redeem&token=...`; exact `Accept: application/json` selects JSON, including for cookie-free API/mobile clients. Query, noncanonical RawPath, wrong method, oversized body (>1024 bytes), duplicate and unknown fields, non-direct TLS/Host/SNI, privacy, and conflicting Origin/Sec-Fetch-Site refuse the optional endpoint. No cross-origin CORS permission or arbitrary redirect; browser origin hints restrict only, not authentication. Fixed no-store, referrer policy, CSP and nosniff. HTML has no JS, CAPTCHA, accessibility puzzle or third-party scripts. Normal existing controls may still block challenge requests; browser and accessibility acceptance NOT_RUN.
- `challenge_observation.go`: existing per-site signal mutex/key/15-minute epoch own pending challenge state. Random 32-byte nonce, canonical 43-character base64url, stored only as purpose-separated keyed 32-byte digest; record binds to current site/runtime epoch and optional existing verified hint. Cookie-free issue/redeem supported with no account or IP identity, bearer token possession only. One lock checks expiry and consumes by delete; concurrent replay can have only one successful consume within same runtime. 90s maximum TTL, clipped to current epoch, no renewal or persistent grant. Unknown, expired, wrong hint or consumed token refused. Restart/disable/epoch reset destroys pending map/key. No success receipt persisted or reused to authorize a later request. A stolen unbound token can be redeemed by its bearer before expiry; this is not identity, proof of humanity, bot deterrence or strong authentication.
- Per-site bounds: 128 pending, 512 total successful issues/15-minute epoch, no active eviction. Lazy sweep of expired records under existing lock; saturating diagnostics, no disk. If capacity unavailable, 503 on voluntary endpoint only; normal application traffic unchanged. Base ready deadline 2s; DETECT with linked nonsaturated evidence of >=5 login failures AND (peak >=30/10s OR both source changes >=2 and session changes >=2) suggests REVIEW_CHALLENGE_AND_BACKOFF and starts voluntary challenge at 5s. LEARN reports LEARN_ONLY; unlinked site totals/one weak signal do not suggest an individual action. Early submission returns 429 and Retry-After, doubles delay up to 8s and cannot extend original expiry; no server worker sleep. This is actual bounded backoff on the voluntary challenge only, not enforced login throttling. Thresholds uncalibrated. No automatic permanent blocking or account lockout. No LLM decision branch. New report fields on existing risk rows and optional aggregate challenge counters on signal report; named global MFA Reviewer+ read-only admin route preserved, Console shows modes, capacity, issues, outcomes, early/expired/refused and privacy deletion. No raw nonce/hint/IP export in new report.
- Privacy inherits existing GPC/DNT/custom header. No challenge issuance/redemption on opted-out request; valid existing cookie privacy request removes linked pending challenges and retained risk row, and the locally handled privacy response reuses existing deletion header. Unbound pending tokens cannot be correlated for deletion; they expire. A copied valid observation cookie or an in-flight concurrent issuance may recreate state; no immediate universal revocation or physical erasure claim. Existing WAF match/debug/log/policy behavior is retained; raw matched data could contain a voluntary token in existing logging, not a new secret persistence store or authorization credential. Existing E08.1 and generic logging privacy obligations remain. No cross-site, HA or persistent identity tracking.

### Deferred verification and actual remaining scope
Three deferred Go test methods authored for deadline/early/concurrent replay/expiry; hint binding/privacy/capacity/mode rejection; native no-JS HTML and nonbrowser JSON route with ordinary request delegation, malformed request and cross-origin refusal. NOT_RUN. Go formatting and packaging integrity only; no build, product tests, formal review, native probes, Git, actual proxy traffic, challenge issuance/consumption or configuration activation, install/deployment. Challenge is explicit voluntary proof-of-possession/return, not CAPTCHA, proof-of-work, identity, application-authenticated step-up, bot verification or mandatory login challenge; no approved ENFORCE mechanism or clearance integration. Complete actual login, NAT/IPv6, API/mobile, no-JS and accessibility, adversarial replay, load/expiry/clock/concurrency/privacy and end-to-end Coraza/VectorScan policy compatibility qualification remains outstanding. Direct TLS only; CDN/LB/local frontend/HA challenge support not implemented. No universal anti-replay across privileged key rollback or stolen bearer. Existing generic log redaction, external app contract, fairness/calibration and prior scope remain open. No actual app or external provider chosen. E08.3 requires E10.2 as well as E08.2/E09.2; next independent candidate E10.1 subject to owner authorization. No automatic advancement or R34.

Current authority: `E08.2_IMPLEMENTATION_FIRST.md`, `E08.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E09.2 bounded explainable risk investigation

Sole exact immediate parent E09.1 Signal Provenance SHA-256 `6748e8f071043ec42659b7fc2da5f4053d77b54d0d603a32280928920f85349e`; R33 sole numbered ancestor. Owner authorized E09.2 implementation using existing E08.1/E09.1 observation mechanisms, no invasive fingerprinting, LLM enforcement or other unapproved enforcement. All formal tests, Code Review, Native Qualification and deployment deferred. E09.1 original dependency remains PARTIAL; E00.2 PLANNED and E08.1 PARTIAL not waived. E02.2 optional application authorization remains NOT_APPROVED. E09.2 bounded observation implementation IMPLEMENTED_UNTESTED; original scope IMPLEMENTATION_PARTIAL / formal PARTIAL / qualification DEFERRED. Ledger 19 PARTIAL / 18 PLANNED / 0 accepted. Production NO-GO; scope_complete, full_regression_green, release_eligible, installation_approved=false. All historical gates and earlier unresolved scope remain.

### Original contract (unchanged)
- Scope: 時序／速率／session 變化、可解釋風險聚合及調查 UI
- Dependencies: E09.1
- Acceptance: 有界狀態、飽和與重啟語意；顯示原因與信號缺失；相同匿名輸入可重現決策；LLM 不持有即時阻擋權限；單一弱信號不能自動永久封鎖

### Actual implementation
- Optional `risk_aggregation: true` inside existing per-site `signal_observation` (default false with omitempty; no changed existing defaults). Reuses existing exact named OIDC MFA policy review and E09.1 Standalone / max32 sites / direct Go TLS cookie constraints. No new mutation route, database, service, dependency, global identifier or enforcement branch. No actual site configured.
- Existing signal observer's mutex, key and lazy 15-minute epoch own all E09.2 state; new `risk_observation.go` holds site totals plus max1024 retained signed-hint rows per enabled site, 90 fixed 10-second uint32 buckets per row/site, first/last second offsets and peak bucket count. Approx 11.25 MiB maximum bucket arrays for 32*1024 rows alone; actual total heap overhead not measured. No active capacity eviction except verified privacy deletion; saturation/drop counters and no counter wrap in new risk state. Missing/invalid cookie or signal-only mode contributes anonymous site totals only; no grouping by IP as identity. Ingress counts at existing signal middleware (includes WAF-rejected requests after accepted resolver path, not necessarily backend traffic). Rate bins are fixed epoch-aligned, not rolling windows; thresholds are illustrative engineering defaults, not validated workload limits. Concurrent source transitions reflect observer lock arrival order, not a causal history.
- Valid E09.1 signed hint only: derive separate epoch/site keyed 128-bit display pseudonym; compare HMAC of canonical existing resolved client IP transiently (never expose raw IP or source hash). Missing source breaks adjacency. Retains only last source pseudonym and counts, not lists of source/session/account IDs. Signed hint remains replayable and unverified as a person/device.
- Reuse actual E08.1 once-only login completion recording after existing login mutex is released. Only observed SUCCESS/FAILURE/UNKNOWN from existing verified backend contract; no HTTP status inference. Signal generation checked before joining; E08.1 expired callbacks already dropped by existing observer, E09.2 separately counts signal-generation expiry for delivered callbacks. For linked observations, session comparison uses existing session pseudonym only within same E08.1 generation and consecutive observed login completions; missing hint breaks adjacency, generation rotation is not a session transition. Not full session lifecycle, authenticated identity, or chronological proof. No new raw body/cookie parsing. No join between unrelated site aggregates or different cookie rows.
- Pure deterministic `riskExplain` version `e092-observation-v1`: fixed ordered reasons PEAK_REQUESTS_10S >=30, LOGIN_FAILURE_COUNT >=5, and for linked rows SOURCE_HINT_CHANGES >=2 and SESSION_HINT_CHANGES >=2. Returns REVIEW_SUGGESTED or NO_THRESHOLD_OBSERVED; latter is not SAFE/ALLOW. Separate missing signal list (unlinked, absent contract, absent known outcome, unknown outcomes, session unavailable, missing source, saturated). Site volume uses same threshold only as aggregate observation; legitimate high traffic may exceed it. Numeric input and reason/threshold output are in report for independent reproduction; no ML/LLM/scoring probability or risk policy enforcement. All reasons observational, no single or combined reason blocks any request.
- Privacy inherits E09.1 GPC/DNT/custom privacy header: no new risk observation or login callback for opted-out request. A qualifying privacy request with valid reserved signed token removes its retained risk row, zeroes its counters, and increments deletion count; per-row serial prevents late completion from attaching to newly allocated row for same copied token. Anonymous site totals not individually reversible; copied token may recreate row before expiry; display ID repeats within same epoch; cannot claim immediate token revocation or physical erasure. Existing E08.1 and generic logs remain independently governed. Runtime close/disable/rebuild and lazy epoch change discard risk state; no disk or HA sharing. No durable case store, no cross-window identity or permanent tracking.
- Existing authenticated no-store GET `/api/security/signal-observation` adds optional risk summary to enabled site rows; `?site=<name>` returns one selected site with detail rows (max1024, sorted suggested first then ID), same named global MFA Reviewer+ gate. Existing no-query array shape preserved. Console adds manual site selection, 10s timeline, observed counts, reason thresholds, missing evidence, saturation/drop/deletion/expiry counters. No raw tokens, source IP, session values or account data exported by new risk API. Existing signal/login APIs otherwise retained. Logout invalidates outstanding fetch and clears risk view.

### Deferred verification and real remaining scope
Three deferred Go test methods authored: pure deterministic reasons/missing; existing signal resolver and login record integration with once-only counts, transitions, privacy deletion and old callback fencing, expiry and no raw values; bounded capacity/saturation/signal-only/default OFF. NOT_RUN. Only Go formatting and package integrity checks; no build, product tests, formal review, native probes, Git, actual proxy traffic, config activation, install/deployment. Full real application/session contract, request ordering/concurrency, privacy across existing logs and E08.1, rate thresholds/calibration on approved corpus/NAT/IPv6, complete browser and topology coverage, actual memory/CPU, UI/browser/access control and restart/load qualification remain open. No general session tracking beyond observed login completions and no individual correlation on unsigned/proxy-only traffic; no cross-node or persistent history by design. E08.2 and E10.1 remain PLANNED. No automatic next slice, no E09.1/E08.1 residual waiver. Preserve all previous status JSON and evidence.

Current authority: `E09.2_IMPLEMENTATION_FIRST.md`, `E09.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E09.1 signal provenance and short-lived first-party signed hint

Sole exact immediate parent E08.1 Login Observation SHA-256 `e097535b2e9a364ef6e056991041b6fb3151cea86a6ac45170522622d5bc02ef`; R33 sole numbered ancestor. Owner authorized E09.1 implementation, no invasive fingerprint, unapproved enforcement, formal testing, Code Review, Native Qualification or deployment. E00.2 original prerequisite PLANNED (E00.1 PARTIAL), not waived; E08.1 remains PARTIAL and its application contract unconfigured. E02.2 application object authorization remains NOT_APPROVED. E09.1 bounded observation and first-party lifecycle IMPLEMENTED_UNTESTED; original scope IMPLEMENTATION_PARTIAL / formal PARTIAL / qualification DEFERRED. Ledger 18 PARTIAL / 19 PLANNED / 0 accepted. Production NO-GO; scope_complete, full_regression_green, release_eligible, installation_approved=false. All historical gates and earlier unresolved scope remain.

### Original contract (unchanged)
- Scope: 信號 schema、來源／可信度、短期第一方簽署識別與隱私設定
- Dependencies: E00.2
- Acceptance: 不把 IP 當裝置；區分直接 TLS 與 CDN／LB 信號；偽造 client header 無法提升信任；輪替、TTL、關閉與刪除可測；預設不做跨站追蹤或持久侵入式 fingerprint

### Actual source implementation
- Optional per-site `signal_observation` (default absent), `first_party_cookie` false for signal-only mode or true for additional cookie issuance. At most 32 unique named sites, Standalone only, existing draft/full validation and exact existing MFA Policy Review projection/approval. No new mutation endpoint or approval bypass. Cookie mode additionally requires one exact, unique DNS hostname on direct Go TLS with TLS certificate/key (or existing supported provider); no wildcard, IP hostname, local frontend TLS acceleration, or other configured listener matching the host. Operator must reserve the hostname and cookie name across services; cookies are host scoped, not port scoped. No actual site enabled or configured. Existing authorized startup config remains an authority; older runtime may ignore optional non-enforcing field.
- `signal_observation.go` fixed schema 1 uses existing clientIPResolver context, direct request `TLS.HandshakeComplete`, and existing private Unix TLS frontend original-scheme context. Source values DIRECT_PEER_TLS / LOCAL_TLS_FRONTEND / TRUSTED_PROXY_HOP / AMBIGUOUS_PROXY_HOP / PLAIN_PEER / UNKNOWN and separate trust values OBSERVED_SOCKET_TLS / LOCAL_FRONTEND_REPORTED_HOP / CONFIGURED_PROXY_CHAIN / OBSERVED_SOCKET_PEER / REJECTED_FORWARDING / UNAVAILABLE. No client header can set a TLS provenance enum. A configured CDN/LB chain is conditional on existing trusted CIDR and forwarding behavior; actual origin/browser TLS and device identity are not inferred. Ambiguous or rejected forwarded evidence is not elevated. Direct TLS observes the immediate peer, not necessarily a browser, and cannot discover an unconfigured intermediary. No TLS fingerprint, canvas, fonts, UA fingerprint, IP-based device ID, stable tracking, or risk scoring.
- Actual site middleware after authoritative client resolver and before logging/debug and request policy. Opted-in sites reserve `__Host-WAF-Observation` and `X-WAF-Observation-Privacy`, remove reserved request cookie/header from forwarded path, preserve other application cookies; no raw observation token in new reports. Fixed identity enum MISSING/INVALID/FIRST_PARTY_SIGNED_HINT/UNAVAILABLE/KEY_UNAVAILABLE/OPT_OUT; request-scoped private domain-separated correlation hint, no raw ID exported. Existing WAF rules, identity and rate policies unchanged; reserved observation cookie intentionally not inspected/forwarded to application. Generic logs/privacy outside this opted-in path not newly guaranteed. Context accessor checks current generation; hint not auth, ownership, device, user, or permission to block. Cookie disabled or non-direct TLS => no valid hint or issuance. Browser Host and SNI must match approved hostname; no signed ID issuance through external CDN/LB or private local TLS frontend. Direct peer classification relies on actual configured topology.
- Cookie value: random 16-byte nonce, fixed epoch expiry (8 bytes), full HMAC-SHA256 signature (32 bytes), strict base64url (75 characters). Fresh random 32-byte key per site/runtime/15-minute epoch; domain-separated cookie/correlation purposes bound to site and host. Constant-time signature check, exact epoch expiry, duplicate/tampered/missing handling. No database/per-user table, no refresh/extension of a valid hint, no cross-epoch/site continuity. On qualifying actual upstream GET 200 text/html response, issue only for missing/invalid hint, secure host-only `__Host-` cookie, Path=/, HttpOnly, SameSite=Lax, Max-Age <=900 and expiry at current window end. Final upstream reserved Set-Cookie stripped, other app Set-Cookie preserved. Issuance/deletion response private,no-store. No new network calls or browser JavaScript; not a challenge or proof of client behavior. Counts represent headers prepared, not guaranteed browser delivery (downstream filtering, connection or cache behavior may affect delivery). No issue on API POST/error/redirect/upgrade/interim; reserved namespace enforcement limited to final proxy response and parsed request Cookie segments. No global header/trailer sanitization guarantee.
- Privacy: any non-zero/ambiguous GPC/DNT or presence of reserved privacy header suppresses hint and transport observation; anonymous OPT_OUT counter only. For qualifying direct request carrying reserved cookie, final proxy response emits Max-Age=0/expired host cookie, no reissue on same request; client can clear cookies. Opt-out must persist in client/browser headers to prevent reissue on later eligible requests. Stateless copied token remains valid until original epoch expiry unless key retired; no individual server-side revocation list or authenticated client deletion receipt. Policy disable/removal, runtime rebuild/close/restart discards keys/counters; fixed lazy rotation on next access/report, old epoch issuance refused, no disk state. Old cookie may remain in browser until expiry or explicit deletion after feature disable; disable invalidates server hint, not guaranteed remote browser erasure. In-flight/idle memory and old browser snapshots not securely wiped; no exact physical erasure guarantee. Prior E08.1 and generic logging are separate functions not disabled by GPC in this feature.
- Admin GET `/api/security/signal-observation` named global OIDC MFA Reviewer+ with no-store; sorted enabled site aggregate window/source/trust/identity and issue/delete-header counts, fixed bounded enum maps, no raw IP, token, identifier, device or account list. Console manual refresh with text-only rows, logout/auth gate clears and rejects stale pending fetch; Policy Review explains opt-in and privacy contract. No external export or notification, no automatic risk action, no E08.2 challenge or E09.2 scoring, no persistent identity tracking. Fixed 32 site bound not a measured throughput/RAM guarantee; actual topology, header handling, response/cookie semantics, concurrency and privacy qualification remain untested.

### Example approved site projection (illustrative, not configured)
```json
{"signal_observation":{"first_party_cookie":true}}
```
Signal-only: `"signal_observation":{"first_party_cookie":false}`. Disable by removing the object via existing exact policy review. Browser privacy: `Sec-GPC: 1`, `DNT: 1`, or `X-WAF-Observation-Privacy: delete`; the latter applies to that request, not persistent consent. No per-token server data exists to erase; key retirement is site-wide and epoch-based.

### Deferred verification and remaining scope
Three deferred Go test methods authored: direct/forwarded/local frontend source classification and forged headers; actual reverse proxy fixture for signed cookie, no-store, no-renewal, upstream stripping, app cookie preservation and GPC delete; fixed expiry, tamper, site isolation, duplicate, disable and config validation. NOT_RUN. Only Go formatting and packaging integrity checks; no build, product tests, formal Code Review, Native Qualification, Git, actual network/proxy traffic, install/deploy/config apply. Real browser direct TLS/SNI, local frontend/CDN/LB topology, old cookie disable behavior, token replay, opt-out persistence, privacy across existing logs, performance and concurrency remain qualification or coverage gaps. No claim of global irreversible erasure, individual token revocation, HA identity continuity, or origin assertion from proxy headers. E00.2 remains PLANNED, E09.2 and E08.2 remain PLANNED; no automatic advancement. All original conditions and older unresolved scope preserved.

Current authority: `E09.1_IMPLEMENTATION_FIRST.md`, `E09.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Earlier checkpoints historical.

---

## 2026-12-09 — Current authority: E08.1 account/source/session login observation

Sole exact immediate parent E02.2 Investigation Workflow SHA-256 `e325c6a5eb2fb93fdcebf0e0b6cf817989b1b5d9d5f9da6083b79527feb8c1ab`; R33 sole numbered ancestor. Owner authorized next necessary original product implementation only, not qualification or deployment. Select E08.1 (M3) with E01.1 and E03.1 existing source; both formally PARTIAL and E00.2 PLANNED, not waived. E04.2 actual HA fault exercises remain PLANNED, E07.3 maintainer policy/approval and actual exercise remain PLANNED; no invented policy. E02.2 optional application authorization is NOT_APPROVED, no enforcement added. E08.1 bounded explicit application-marker observation IMPLEMENTED_UNTESTED; original scope IMPLEMENTATION_PARTIAL / formal PARTIAL / qualification DEFERRED. Ledger 17 PARTIAL / 20 PLANNED / 0 accepted. Production NO-GO; scope_complete, full_regression_green, release_eligible, installation_approved=false.

### Original contract (unchanged)
- Scope: 逐站登入 endpoint／帳號欄位／成功失敗信號契約；觀察帳號、來源與 session 關聯
- Dependencies: E01.1、E03.1
- Acceptance: 可辨識分散式撞同帳號與單來源多帳號；303／200 不直接當登入成功；帳號用 purpose-separated keyed pseudonym，不記錄密碼／完整 token；不以封鎖受害帳號造成永久 lockout

### Implemented source contract
- `SiteConfig.login_observation` optional, default absent. Explicit per-site exact POST path, top-level account field, optional existing session cookie name, affirmative backend_contract_confirmed. One endpoint per site; max 32 uniquely named configured sites, HTTPS backend, standalone only. No auto discovery or invented application authority. Standard config validation and existing named global OIDC MFA policy projection / submit / apply include the field; remove it via a new authorized policy review. No new mutation route or bypass. Existing exact policy version approval and intent unchanged. Source configuration at authorized startup remains existing authority. Old runtimes can ignore optional field or old projection clients may remove it; this is non-enforcement telemetry, not a new downgrade fence.
- `login_observation.go` reuses the existing 64 KiB requestBodyPrefixWrap capture and authoritative client IP resolver, inside actual reverse proxy path after existing request-policy middleware. Exact POST path and canonical escaped path; complete UTF-8 application/json top-level string or application/x-www-form-urlencoded; reject missing/ambiguous account, duplicate top-level JSON keys or duplicate target form field, malformed form, unsupported encoding/media, incomplete prefix, control/replacement characters, values over 512 bytes. No normalization of account case or Unicode; app must define matching account identity. Config rejects common credential field names, but cannot infer arbitrary app-specific secret names; owner must declare an account field, not a password/token. No new reads from the request body or change to forwarded body. Account is an observed login claim, not authenticated identity. Source uses existing resolved accepted IP, refuses rejected and ambiguous trusted-peer fallback, normalizes mapped IPv4, exact IP not device or person. Shared NAT and changing IPv6 sources affect grouping. Optional existing request session cookie (exact single name) is an unverified client-presented correlation hint, not ownership, auth, or a new session token. No use of raw credentials or tokens in new evidence output or store. Existing generic debug/AI/logging controls and privacy obligations unchanged; new feature is not global payload redaction.
- `buildProxy` actual Rewrite/ModifyResponse/ErrorHandler integration. For opted-in sites remove reserved `X-WAF-Login-Outcome` from outbound request header and current trailer map; consume final response header before ordinary proxy forwarding. Only exactly one `success` or `failure` value from final status 200..599 on actual HTTPS upstream with verified TLS chains counts; missing/ambiguous/invalid header, nonverified response or backend transport error => UNKNOWN. Never infer from 200/303, JWT, cookie, status, or client header alone. Backend owner must implement authoritative non-reflected marker; TLS authenticates peer, not correctness of its login semantics. Interim/trailer responses not used as verdict; no claim of filtering every interim/trailer header. Backend header observation does not prove browser delivery, actual session issuance, end-to-end auth correctness, or prevent malicious app assertions. Only requests reaching proxy observed, no claim of counting WAF-rejected requests. No new network call, no credential validation, response rewriting beyond reserved final header, WAF block/lockout/risk action, or object authorization enforcement.
- Per runtime/site ephemeral 32-byte random HMAC-SHA256 key, domain separated account/source/session + site, 128-bit displayed pseudonym. Fixed 15-minute window from first request/report; lazy expiry rotates key and clears logical map/counters on next observation/read; no disk state, no cross-site or cross-window correlation, no stable device fingerprint. Runtime close clears key/map and rejects further recording; rebuild/restart discards state. Logical expiry not exact RAM erasure; idle retention until next access or close, no memory-forensic guarantee. Key failure exposes not ready and uncorrelated counts, no deterministic fallback. Once-only context completion, old-window in-flight result counted as expired instead of correlated into new window. 1024 account/source/session tuples per site; tracked entries update, new tuples at cap dropped with visible counters, no active eviction or unbounded source/account maps. Global max 32 opted-in sites per runtime; transient generations and in-flight allocations not a measured RAM ceiling. Counters count proxy outcomes, uncorrelated and capacity dropped separately; not a complete auth log. Multiple sessions may exhaust tuple cap. No durable history, cross-node sharing, rate/response changes, permanent account lockout, adaptive threshold or classifier.
- Named global OIDC MFA Reviewer+ GET `/api/security/login-observation` (summary) or `?site=...` (one site's bounded tuple details and deterministic observed failure groups); scope and identity checks before access, no-store. Reports account pseudonym with >1 distinct failed source and source pseudonym with >1 distinct failed account, counts and optional session hint; patterns are evidence only, not attack verdict. Console API Security panel with explicit refresh, site selection, window/count/unknown/drop/ready display, text-only rendering, clears on logout/auth gate, no automatic cache/collector. Policy Review panel documents contract JSON and approval. Browser snapshots are not live, must refresh. No export or notification integration, no new storage. Existing E03.1 quota isolation and E02.2 investigation unchanged. E08.2 challenge/enforcement, E09.x device/session risk remain separate and not started.

### Example contract (illustrative, not configured or approved)
```json
{"path":"/login","account_field":"username","session_cookie":"app_session","backend_contract_confirmed":true}
```
Set as `login_observation` on the approved site projection only after the application owner verifies the exact endpoint, canonical account field, UTF-8 POST semantics and HTTPS backend marker contract. Final header `X-WAF-Login-Outcome: success` or `failure` is reserved for the opt-in integration. Missing marker is UNKNOWN. No real backend was selected or modified.

### Remaining and deferred
Three deferred Go test methods authored: actual TLS loopback proxy receipt/body/outcome/header and multi-source/account/privacy fixture, duplicate/malformed account and bounded correlation/rotation/old-window/once semantics, contract validation. All NOT_RUN. No build, product tests, formal Code Review, Native Qualification, environment probes, Git, install, deployment, actual configuration mutation or backend communication. Go formatting and archive integrity only. Actual application contract approval and endpoint integration, real login/browser/NAT/IPv6, target RPS/CPU/RAM/fairness and false positive characterization, privacy across existing logging, repeated/normalized/nested or multipart and multiple login endpoints, session issuance/verified binding, multi-node/long-window correlation and full acceptance remain open. No E08.2/E09.1 enforcement or new application authorization. All other slices and historical qualification gates retained. E07.2 unresolved recovery/compatibility retained byte-identically; no next slice automatically.

Current authority: `E08.1_IMPLEMENTATION_FIRST.md`, `E08.1_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Earlier checkpoints are historical.

---

## 2026-12-09 — Current authority: E02.2 sequence/BOLA investigation

Sole exact immediate parent E07.2 State Schema & Recovery Worktree SHA-256 `fe62c3a093f0a78fbfbef39b7ea71f13eec76d5c39d3d1c36fd5b0ae7b9bab8e`. R33 remains sole numbered ancestor. Owner authorized the next necessary original product slice under Implementation First, not deployment. Selected E02.2 (M2), depending on existing E02.1 API protection source; original E02.1 formal PARTIAL, E00.2 PLANNED, neither waived. E07.2 is still PARTIAL, with all unresolved recovery and compatibility obligations retained. E02.2 investigation implementation is IMPLEMENTED_UNTESTED within the existing retained-evidence scope; optional application authorization is a design-only contract, not approved enforcement. Original acceptance PARTIAL / qualification DEFERRED. Ledger 16 PARTIAL / 21 PLANNED / 0 formally accepted. Production NO-GO; scope_complete, full_regression_green, release_eligible, installation_approved=false.

### Original contract (unchanged)

- Scope: 釐清 sequence／BOLA 候選的調查流程，設計可選應用授權契約
- Dependency: E02.1
- Acceptance: 不能只用學習到的存取關係宣告 ownership；先交付候選解釋／確認／關閉流程。任何新物件授權 enforcement 都需另外批准契約與設計，不能默默提升 DETECT 權限

### Actual source changes

- Existing BOLA workflow POST was behind the management mutation default deny. Existing sequence violation list was read-only. Admit only the existing BOLA evidence workflow POST and new sequence violation workflow POST explicitly in the existing `policyReviewMutationAllowed`, both under the existing global Reviewer route scope and `reviewIdentity` named global OIDC MFA revalidation under `applyMu`. No policy, suppression, exception, role, learning or configuration write is admitted. Scoped identities, service tokens and break-glass cannot write investigations; HA writes denied; read remains existing global RBAC. Existing config-local restore HOLD and guarded outbox retention/restore HOLD checked before writes. No new enforcement route, server, background worker or database.
- `investigation_e022.go`: canonical SHA-256 of the complete observed candidate or violation (existing normalized evidence types), exact current review digest compare-and-swap, strict bounded four-field JSON request, enumerated states/reasons. Existing OPEN, ACKNOWLEDGED, DISMISSED, RESOLVED with explicit reopen and new CONFIRMED_OBSERVATION reason. Confirming an observation never establishes object ownership, actual attack, or request authorization. `authorization_established=false` and node-local scope in response. Current or old unbound review is projected OPEN if complete evidence digest differs or is absent; changed count with equal timestamp is not silently closed. Concurrent new evidence after snapshot can make the recorded exact observation stale; projection then reopens, not a cross-store atomic snapshot. Duplicate sequence ID refuses ambiguous mutation. Requiring current review revision prevents stale UI overwrites; not an operation-id replay ledger. Review of expired/evicted evidence not supported. A new independent event is a new observation, not globally suppressed by closure.
- Reuse `api-bola-policy.json` existing reviews, optional EvidenceKind/EvidenceSHA256/Reviewer fields; sequence key domain-separated SHA-256 truncated to existing 40 hex format, BOLA key unchanged. No separate file or migration engine. Shared existing 4096-review cap, 30-day review TTL; existing candidate/violation retention remains. BOLA and sequence counts separated in status. Existing policy autosave and review replacement now serialize under the existing store mutex through atomic JSON write. Failed pre-rename persistence restores prior in-memory review; existing writer's ignored directory-sync error is retained, no stronger power-loss guarantee. Require durable audit intent before review mutation, then committed audit; post-commit audit failure returns uncertain 503 requiring refresh, not automatic replay. No full immutable evidence archive or atomic audit/state commit. Existing legacy review helper retained for historical unit fixtures; shipping handlers use new exact review method. Prior BOLA suppression policy data and semantics retained; no new suppression authority.
- Existing sequence GET array retains original violation fields and adds nested investigation metadata; BOLA evidence GET preserves existing fields and adds nested metadata. English Console adds explanation by actual candidate/anomaly type, visible observation-only semantics, Investigate, Confirm observation, Dismiss as false positive, Resolve after fix and Reopen. Requests carry evidence and review pins from the displayed row; refresh after every result. Existing global read authorization, operation labels and pseudonyms retained. UI is not independently browser tested. API POST now requires two extra exact fields; old clients sending only state/reason are refused. New review fields can cause strict older target API-state checker to refuse; do not manually downgrade; existing E07.2 governance and limitations unchanged.
- Two new deferred Go test methods cover exact evidence/review CAS, same timestamp changed count, reload, namespace separation, no durable audit and failed file publication. Existing E05.2 denial fixture adds new sequence route. NOT_RUN; no test or product execution. Existing other historical route/Console validators may require reconciliation during later formal review; no green claim.

### Optional application authorization contract — design only, NOT APPROVED

No application authority is configured or inferred. Sequence and BOLA remain observational. An eventual opt-in per-site contract would require an application owner to declare exact operation/method, authenticated issuer/audience and principal/tenant mapping, canonical object locator and object/action scope, authoritative application permission decision, decision provenance and freshness, and explicitly bound session/request/nonce or equivalent replay-safe context. The application remains the authority; a learned relationship, confidence score, HTTP 2xx, candidate dismissal or confirmed observation cannot grant ownership. Any proposed adapter must distinguish ALLOW / DENY / UNKNOWN / ERROR, bind a decision to the exact principal/site/operation/object/action, use authenticated transport and bounded time/resource budgets, avoid raw credentials and sensitive object identifiers in logs, and have owner-approved missing/expired/error semantics. No default allow or default block policy is selected here, no external API is invented, no enforcement implementation, no network calls, no privilege elevation, no change to existing DETECT semantics. Approval of actual application-specific design and separate enforcement scope is required before implementing request-path authorization. Review/close does not alter exceptions or policy.

### Remaining and deferred

This is bounded retained-candidate review, not full durable investigation case management: no immutable/cross-node investigation history, evidence closure once candidate expires or is evicted, external ticket integration, or transaction spanning detector, review and audit. No approved application authorization contract or enforcement (separate owner approval required by original acceptance). Existing E02.1 end-to-end application qualification, E05.2 actual browser/IdP, E06.1 custody, E07.2 all remaining migration/recovery/native package gaps and all historical acceptance obligations remain. Existing strict format checker compatibility, race, restart, persistence, actual audit capacity, browser/RBAC and native product behavior await unified testing. No build, formal tests, Code Review, Native Qualification, environment probes, Git, install, deployment, actual runtime mutation, or service activation. Go formatting and archive integrity only. No next slice automatically.

Current authority: `E02.2_IMPLEMENTATION_FIRST.md`, `E02.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Earlier entries remain historical.

---

## 2026-12-09 — Current authority: E07.2 API state compatibility and controlled schema recovery

Exact sole immediate parent Managed Package Lifecycle Worktree SHA-256 `71b13bb89aac00a22ce4d27463e1f054904e6aafe7e0093acf86db424843123a`; R33 remains sole numbered ancestor. Owner authorized the remaining necessary E07.2 source implementation, not a deployment or a new numbered release. **E07.2 IMPLEMENTATION_PARTIAL / qualification DEFERRED / formal PARTIAL.** Prior managed package lifecycle preserved. Selected API state format compatibility, legacy envelope migration and interrupted migration recovery are IMPLEMENTED_UNTESTED. Original E07.1 dependency not waived; E01.2 transferred package governance and all other unresolved obligations retained. Formal ledger 15 PARTIAL / 22 PLANNED / 0 accepted. Production NO-GO; scope_complete, full_regression_green, release_eligible, installation_approved remain false.

### Actual source changes

- New `package_api_state.go` uses the existing 12 persisted Go data types: sitemap, operations, schema, contracts, positive schema, identity, sequence, object locators/relationships, BOLA candidates/policy, GraphQL. It performs bounded read-only regular single-link file checks, refuses group/world writable files, invalid UTF-8, duplicate JSON keys, trailing JSON, unsupported versions, unknown/noncanonical envelope fields and missing non-optional payload members. JSON size 32 MiB per file and 128 MiB aggregate, nesting 128; existing three correlation/fingerprint keys require exactly 32 bytes and mode 0600; state without the original key refuses instead of fabricating a key. Pending API/sitemap temporary files and local restore HOLD refuse. This is a stricter format contract, not full semantic, cross-store, authenticity or capacity proof. Existing legacy snapshots lacking required payload fields may now refuse and require review. Sequence 0–4 format accepted using existing version semantics; sitemap remains unversioned. No generic converter. New `-verify-package-api-state-dir <directory>` exact sentinel `PACKAGE_API_STATE_VERIFIED_NO_ACTIVATION`, no loader or key generation, rejects mixed/empty flags. Runtime checks before notifier/config initialization, actual known-state loads also validate, and API/sitemap load errors now terminate rather than permit autosave overwrite. Load block is before initial runtime apply. Existing three key initializers refuse missing original key if corresponding state exists. Existing loaders' record expiry/normalization/capacity semantics remain, including sequence v1 migration; not proof that all accepted records survive semantic load. Other runtime subsystems may still perform initialization prior to a later load failure; no claim of atomic whole-runtime startup. Strict startup checks are a deliberate availability/data preservation tradeoff.
- Existing package compatibility checks now require the approved target to verify all 12 API state formats in the exact fixed backup config directory, via inherited directory/executable FDs under nonroot waf. This additional sentinel deliberately rejects older targets without the API checker. Managed source replacement also requires it when API state/keys/pending writes exist. Direct standalone in-process install/rollback refuses existing known API state or keys; signed staging remains available. Root/manual/old helper bypass and races outside the cooperative fence remain outside this guarantee. Existing CRS/SOC/Outbox checks and package approval/intent contracts preserved.
- Existing `waf_offline_maintenance.py` adds `api-schema-plan`, `api-schema-migrate`, `api-schema-inspect`, `api-schema-recover`. Only the 10 existing schema-1 API state kinds whose loaders accept legacy 0 are eligible (operations/schema/contracts/positive-schema/identity/object locators/object relationships/BOLA candidates/BOLA policy/GraphQL). Exact version 0 or missing version may become 1. Only the top-level version token is replaced/inserted, preserving every other byte including large numeric lexemes, nested version fields and sensitive contents. Unknown versions, sequence, sitemap, key files and arbitrary paths refuse. No regeneration of keys or semantic conversion of unknown data. A plan is bound to full backup manifest, approved checker SHA, fixed path, predecessor/successor SHA and size; not itself approval. Application requires the independent plan pin, matching installed runtime hash, fresh full backup identical to live fixed inventory, external offline fence, existing maintenance lock, quiescence checks, no prior unresolved intent and available headroom. Candidate is checked in a private configuration-state copy before publication. Exact durable intent precedes the single-file atomic replacement; file owner/group/mode/xattrs/mtime retained. Postcondition compares the entire recorded fixed inventory except directory mtime, rechecks actual state with approved checker, preserves backup, then writes terminal receipt before clearing intent. No automatic activation or replay. One file per explicit transaction; terminal receipts must be reviewed and privately archived before another migration. Scratch staging retained; no automatic cleanup.
- `api-schema-inspect` observes predecessor/target/conflict against the exact approved full-image inventory without modifying it. `api-schema-recover` requires original independently pinned backup/checker/plan, exact observed side and review reference, then restores original bytes if the exact successor is present, or confirms unchanged predecessor; never reruns migration. Unknown extra files, temporary files left by interruption, drift, partial receipts, competing operations or neither exact side remain HOLD for manual adjudication. The managed activation preflight and existing maintenance locks refuse incomplete schema transactions. This does not repair arbitrary OS/native package DB state, perform arbitrary live full-image restoration, or detect a privileged coherent rollback of all records.
- Existing full-image restore staging additionally requires independently pinned target checker for API state, including source installations; packaged staging uses the existing target flag. A separate config-directory `.waf-restore-hold` is added for new full restore images with API state/keys, checked by runtime and managed maintenance. Original data bytes preserved. Older staged images may lack this new overlay and require separate review/restaging. Restore is still stage-only; copying individual files while bypassing the guard is not an approved activation path. No live full-image restore or service activation authority added.

### Operator contracts (source only; NOT_RUN)

All operations below require separately approved inputs on a future fenced offline host. Do not execute now. Exact full backup and checker must be independently pinned. The plan output is for independent review, never automatic self-approval.

```text
waf-offline-maintenance api-schema-plan BACKUP api-operations.json --manifest-sha256 BACKUP_PIN --checker CHECKER --checker-sha256 CHECKER_PIN
waf-offline-maintenance api-schema-migrate BACKUP api-operations.json --manifest-sha256 BACKUP_PIN --checker CHECKER --checker-sha256 CHECKER_PIN --plan-sha256 APPROVED_PLAN_PIN --ack OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED
waf-offline-maintenance api-schema-inspect BACKUP api-operations.json --manifest-sha256 BACKUP_PIN --checker CHECKER --checker-sha256 CHECKER_PIN --plan-sha256 APPROVED_PLAN_PIN --ack OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED
waf-offline-maintenance api-schema-recover BACKUP api-operations.json --manifest-sha256 BACKUP_PIN --checker CHECKER --checker-sha256 CHECKER_PIN --plan-sha256 APPROVED_PLAN_PIN --ack OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED --observed EXACT_OBSERVED_SIDE --review-reference REVIEW
```

### Deferred and genuine remaining scope

Two Go methods and four Python methods authored NOT_RUN, including exact byte preservation, strict format/key/HOLD refusal, unsupported target, conflict observation and interrupted transaction recovery in a scratch fixture. No build, product tests, Python syntax/import validation, formal Code Review, Native Qualification, host probes, Git, actual checker, migration, recovery, package manager, installation, deployment or activation; Go formatting and packaging integrity only. Existing 37 original scope/dependency/acceptance contracts and all prior evidence remain, including E01.2/E06.2/E06.3/E07.1 status JSON. Remaining actual scope: full semantic compatibility across stores, unsupported/legacy API layouts, sequence and other application semantic conversions beyond the existing loader, full live recovery/custom paths, privileged rollback/old RPM or manual bypass, arbitrary native package database repair, all other historical coverage gaps and E07.1 coverage. Deferred qualification includes exact built checker/descriptor behavior, format/size compatibility, startup availability and old regression, power loss, native package matrix and actual service/listen IP/permissions/backend flow. Do not mark original scope complete. Continue the original roadmap on owner direction; avoid repeating bounded migration or environment-probe increments.

Current authority: `E07.2_IMPLEMENTATION_FIRST.md`, `E07.2_IMPLEMENTATION_FIRST_STATUS.json`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. Prior checkpoints below are historical.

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

Previous checkpoint (historical; current status above and table below supersede its counts).


Current acceptance ledger: 12 PARTIAL, 25 PLANNED, 0 formally accepted. Separate implementation dimension: E06.2 IMPLEMENTATION_COMPLETE within owner-approved bounded scope (untested); other slices unchanged, not recounted as complete. IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. Original scope, dependencies and acceptance retained from exact R33 ledger (36 rows unchanged from R33). Implementation and qualification tracked separately; all formal tests and Code Review deferred until full implementation. This worktree is not a new release. E05.3 original distinct-actor requirement is historical; active owner-approved single-actor contract takes precedence without acceptance waiver.

## 2026-12-09 — Current authority: owner-approved Syslog implementation closure

Exact input Terminal Reference worktree SHA-256 `1052f18cc2da0380640f3aef3b3ddf7f940fc3b110d393e09f33bd64d7f2194a`. Sole numbered parent remains R33. Owner explicitly confirmed standard Syslog is sufficient. No new SIEM-specific connector, direct authenticated search, additional HTTPS or Central/Probe product architecture. Existing HTTPS/Webhook/readback source, schema v3 and historical evidence retained. No acceptance criterion or inherited gate waived.

**E06.2 implementation: IMPLEMENTATION_COMPLETE (owner-approved bounded scope, source only, untested). Qualification: DEFERRED; formal 0/9.** This is not overall formal `scope_complete`, release eligibility, executable verification or permission to deploy. Other 36 ledger rows unchanged. Ledger retains PARTIAL as its historical acceptance-state value; separate implementation status records E06.2 completion. E06.3 PLANNED, not started. Production NO-GO; all four release flags false. All previous checkpoints below are historical and superseded for current workflow/owner scope, not erased.

- C01/C09: existing Syslog formatter now escapes control/line separators and quotes unsafe field values, validates bounded printable ASCII header tokens with NILVALUE fallback, uses same formatter for test sends and background output; all wire writes escape raw embedded line separators. Existing opt-in legacy and metadata-only projections stay; no claim all raw evidence anonymized. Syslog test API now emits fixed delivery error categories, not arbitrary dial errors.
- C05/C06: transport diagnostics expose process-lifetime counter scope and explicit external_index_verified=false; TCP/TLS write success is not SIEM receipt, UDP remains sent_unconfirmed. UI labels that distinction. Stale dial failures cannot install retry backoff for changed configuration; failed old connection only closes itself; test send checks generation/token/config again after dial and serializes its write with config change. No new network protocol, service, durable spool or query adapter. Existing newline-framed TCP/TLS and UDP compatibility remains for later actual receiver qualification; no claim RFC5425 octet-counted framing.
- C02–C04/C08: retained exact filters, bounded long-term search, local/external distinction, correlation projections, named Global/Scoped OIDC MFA RBAC and prior readback; C07: existing bounded offline active-unsealed TTL, capture/independent CAS publish, recurring limits, legal hold, capacity, receipt and recovery. No new deletion permission or automatic approval. The original nine criteria and 87 historical gate records remain exact and all formal passes false.
- Scope boundary: no durable Syslog spool or cross-restart end-to-end ingress loss ledger; broader E06.1/HA obligations, external immutable custody, privileged coherent rollback and raw/sealed/backup lifecycle remain unresolved as historical obligations, not silently reclassified as passed or merely tested. No online deletion. Actual external receipt/index, all Q1–Q5, full test/review and native/upgrade/rollback remain deferred. This completion label only applies to the approved bounded E06.2 product scope. Formal review may identify more implementation defects; do not automatically promote acceptance or enter E06.3.
- New deferred `TestE062SyslogSingleFrame` written, NOT_RUN. Go formatting only; no compile/build/product test, Code Review, native/environment probe, Git, installer, deployment, activation or deletion. One editable continuation archive, no numbered release or new historical Evidence ZIP.

Current authority: `E06.2_IMPLEMENTATION_FIRST_STATUS.json`, `E06.2_IMPLEMENTATION_FIRST.md`, `handover/37-Slice-Status-Ledger.csv`, `handover/FULL-37-SLICE-ROADMAP.md`. R33 evidence remains unchanged.

| Milestone | Slice | Scope | Dependencies | Acceptance | Current status | Remaining | Formal accepted |
|---|---|---|---|---|---|---|---|
| M0 | E00.1 | 建立來源、binary、Go/module、CRS digest、設定 schema 與執行環境的驗收清單；核對最新 CI 與 govulncheck | 使用者提供／批准可驗證環境及必要唯讀存取 | 同版本 tidy／build／vet／完整 test／race／real-Coraza 及弱點掃描有原始紀錄；阻塞明列，未全通過不得提升發布狀態 | PARTIAL | Pinned full Go/Coraza, effective CRS, live binary/config, current vulnerabilities | false |
| M0 | E00.2 | 建立可重複的正常／惡意流量與工作負載、效能／誤判／故障測試方法 | E00.1 | 測前約定 RPS、並發、p95／p99、CPU／RAM、body／upload 大小與誤擋／漏擋門檻；結果附環境與 corpus digest，不用虛構企業級數字 | PLANNED | 測前約定 RPS、並發、p95／p99、CPU／RAM、body／upload 大小與誤擋／漏擋門檻；結果附環境與 corpus digest，不用虛構企業級數字 | false |
| M1 | E01.1 | 真實登入、註冊、留言、搜尋與上傳流量的 per-field／CRS 相容性驗收 | E00.2 | password 標點允許與 user_id 限制各自生效；例外不擴散到兄弟欄位；涵蓋 JSON、form、重複參數、編碼與邊界長度；輸出誤擋／漏擋與調校工時 | PARTIAL | 115 inherited Coraza transaction cases unexecuted; real CRS/corpus/accuracy/tuning | false |
| M2 | E01.2 | 規則更新的預覽、回放、差異、分批生效與撤回 | E01.1、E07.1 | 新舊規則在同 corpus 有比較；staging 不誤當 enforcement；撤回恢復舊有效版本；VectorScan 語意變更重學習，不能沿用未驗證狀態 | PARTIAL | Native CRS bundle, effective request/response replay, bounded backend health and managed-source compatibility implemented NOT_RUN; unsupported custom dependency roots/formats, universal downgrade and end-to-end health/custody remain; E01.1/E07.1 formally unaccepted; all qualification deferred | false |
| M1 | E02.1 | 在代表性 REST／GraphQL 應用驗證 OpenAPI、schema、JWT/JWKS 與 GraphQL 政策 | E00.2 | 正常、無效 token、issuer 失效、key rotation、schema drift、GraphQL 解析／深度／複雜度等有端到端結果；檢查實際後端是否收到請求 | PARTIAL | Complete runtime/backend and application policy, 21 authored proxy cases, external issuer | false |
| M2 | E02.2 | 釐清 sequence／BOLA 候選的調查流程，設計可選應用授權契約 | E02.1 | 不能只用學習到的存取關係宣告 ownership；先交付候選解釋／確認／關閉流程。任何新物件授權 enforcement 都需另外批准契約與設計，不能默默提升 DETECT 權限 | PARTIAL | Bounded candidate investigation implemented untested; full durable/cross-node evidence and atomic audit not claimed; actual application-specific authorization requires separate approval; E02.1 formally unaccepted; all qualification deferred | false |
| M1 | E03.1 | 多站、多來源、NAT／IPv6 共用、滿表與新訪客的限速公平性；設計必要的配額隔離 | E00.2 | 壓測已知／新訪客及其他站；量化 overflow 誤傷、記憶體上限與恢復；不得以 evict 活躍身分重發額度；清楚揭示同 /64 共用的取捨 | PARTIAL | Approved distributed workload, overflow collateral refusal, actual memory/throughput/recovery | false |
| M1 | E03.2 | 慢連線、TLS handshake、queue／CPU／RAM 飽和的降級與上游協作手冊 | E03.1 | Go TLS 與外部 TLS frontend 分別驗證實際控制位置；依容量門檻呈現拒絕與恢復；線路型 DDoS 明列由上游服務／網路承擔，不宣稱本機 WAF 能吸收 | PARTIAL | Production caps, multi-worker/reload, CPU/RAM/latency, client impact; upstream review | false |
| M1 | E04.1 | 設定／政策／secret／session／限速／告警／佇列的跨節點狀態矩陣及故障設計 | E00.1 | 明確區分共享與 node-local、同步衝突與舊版本處理；定義外部 VIP／LB 責任、split-brain 處置與可接受資料損失；兩端 NIC 名稱不強制一致 | PARTIAL | Approved RPO/RTO/loss/fencing, full Apply/persistence, policy drift/replay; actual native HA/E04.2 separately planned | false |
| M2 | E04.2 | 網路分割、雙主、程序／主機重啟、憑證輪替、滾動更新及備份還原演練 | E04.1、E07.2 | 記錄切換時間、請求／session／事件損失與重複；驗證 VIP 與實際流量；離線復原設定、政策、keys 及資料，不只確認 /healthz 回應 | PLANNED | 記錄切換時間、請求／session／事件損失與重複；驗證 VIP 與實際流量；離線復原設定、政策、keys 及資料，不只確認 /healthz 回應 | false |
| M2 | E05.1 | 管理者 OIDC SSO／MFA 契約與安全登入、登出、緊急帳號；SAML 另以 adapter 契約評估 | E00.1 | MFA 由可信 IdP 驗證並對應 session；state／nonce／PKCE、issuer／audience、群組角色、撤銷與 IdP 故障可測；本地 MFA／SAML 未實作不得顯示支援。API JWT 不等於管理 SSO | PARTIAL | Real IdP/browser/full product, revocation and HA; local emergency token not MFA | false |
| M2 | E05.2 | 按網站／資源授權、共享 pool／policy 影響分析、最小權限 service account | E05.1 | 所有讀／寫／匯出／測試／背景工作 server-side 檢查；跨站 ID 猜測與共享資源變更不能越權；既有全域 token 例外需明列與稽核 | PARTIAL | Real Apply/Persist, cross-site operational effects, browser/IdP/HA; scoped exports/jobs not delegated; ABA and restart-only revocation | false |
| M2 | E05.3 | 政策版本、強制雙人覆核、差異、到期例外、拒絕／撤回 | E05.2、E06.1 | 作者不能批准自己；批准綁定精確版本，修改後作廢；並發與 API／HA 路徑不能繞過；緊急處置權限與追查明確 | PARTIAL | Active revised acceptance OPEN (see ENTERPRISE_WAF_ROADMAP.md and R5 contract); original acceptance retained for history. Same-actor authorization implemented, graphical page helper migrated; remaining legacy config/API/HA write integration, retention/recovery, expiry telemetry and all native/full product gates OPEN | false |
| M5 | E05.4 | 集中機群 inventory、版本／健康漂移、分批套用、失敗暫停 | E05.2、E05.3、E07.2 | 控制面失效時資料面行為確定；節點身分與權限獨立；套用結果逐節點可追查，不把單節點成功顯示全機群成功 | PLANNED | 控制面失效時資料面行為確定；節點身分與權限獨立；套用結果逐節點可追查，不把單節點成功顯示全機群成功 | false |
| M1 | E06.1 | 持久 audit／通知 outbox、事件 ID、bounded disk、重試／背壓／保留期限 | E00.1、E04.1 | 異常斷電／重啟後可恢復；磁碟滿可觀察；保持請求路徑資源有界；以 at-least-once + idempotency 處理重複，不宣稱 exactly-once；終端接收確認須與 send 分開 | PARTIAL | True ENOSPC/power cut, production load, downstream dedup/terminal receipt; ingress and syslog durability, nontransactional audit | false |
| M2 | E06.2 | 事件匯出與長期搜尋契約、健康診斷、SIEM 接收驗證、資料脫敏 | E06.1、E05.2 | site／時間／request／incident ID 可查；區分本機樣本與外部完整紀錄；TTL、刪除、權限及遺失／重複可測；失敗原因不洩露 webhook token | PARTIAL | Formal PARTIAL; Q1-Q5 deferred; standard Syslog sufficient, no new connector/query/HTTPS; broader historical obligations remain open; no online deletion. | false |
| M2 | E06.3 | 盤點缺失 SOC reader／開關功能，再實作 ticket adapter、事件生命週期與確認回寫 | E06.1、E06.2 | 先認證再檢查開關；清楚揭示 HA 範圍；工單去重、重送、解決／重開有實際 adapter 測試；Webhook 200 不等於已建工單。修補 proxy DNS 再解析殘餘風險或明確限制為受信任 egress proxy | PARTIAL | Bounded implementation complete; external adapter not required by owner. Fixed-path offline and node-local limits; actual backup/restore/adapter/HA/security/native qualification and dependency acceptance deferred; broader custody/rollback and live activation not waived. | false |
| M0 | E07.1 | 同版本 CI／vuln／CRS 更新證據、SBOM、provenance、簽署與驗證信任根 | E00.1 | 漏洞按可達性與風險處置；無法掃描不能算通過；組織批准 key／rotation／revocation；保護 main 所需 checks 列為獨立 GitHub 管理操作，不自行變更 | PARTIAL | Full native/CRS SCA, unsupported artifact variants, independent build/CI attestation, organization trust and real review/CI, formal tests; E00.1 unaccepted | false |
| M1 | E07.2 | 乾淨目標 OS 安裝／升級／schema migration／降版限制／回滾／還原矩陣 | E07.1 | 有狀態與資料相容性測試；更新任一階段中斷可恢復；舊 schema 不被靜默破壞；測試實際服務、listen IP、權限及後端流量 | PARTIAL | Managed package and selected API state format/migration/recovery implemented untested; full semantic compatibility, other migrations, native DB repair, full live restore, old RPM/root bypass, E07.1 coverage and native matrix remain OPEN; all E01.2 obligations retained | false |
| M2 | E07.3 | 支援 OS／架構／元件版本矩陣、修補時限、EOL、release notes、漏洞通報流程 | E07.1、E07.2 | 由維護者批准時限與責任；至少演練一次漏洞修補至簽署發布／回復流程；不虛構 SLA、合規認證或外部審查結果 | PLANNED | 由維護者批准時限與責任；至少演練一次漏洞修補至簽署發布／回復流程；不虛構 SLA、合規認證或外部審查結果 | false |
| M3 | E08.1 | 逐站登入 endpoint／帳號欄位／成功失敗信號契約；觀察帳號、來源與 session 關聯 | E01.1、E03.1 | 可辨識分散式撞同帳號與單來源多帳號；303／200 不直接當登入成功；帳號用 purpose-separated keyed pseudonym，不記錄密碼／完整 token；不以封鎖受害帳號造成永久 lockout | PARTIAL | Bounded explicit login observation implemented untested; real application contract and actual traffic, unsupported input/identity/session/HA coverage, capacity/privacy and formal qualification remain; E01.1/E03.1 unaccepted; no enforcement | false |
| M3 | E08.2 | 有期限且防重放的挑戰／退避、逐站風險動作與非瀏覽器替代流程 | E08.1、E09.1 | LEARN／DETECT 先行；ENFORCE 需審閱；真實登入、NAT／IPv6、無 JS、無障礙、API／mobile 客戶端與重播均測試；風險信號不直接視為使用者惡意 | PARTIAL | Bounded voluntary challenge/backoff implemented untested; no mandatory login challenge, clearance or enforcement; real login/NAT/IPv6/no-JS/accessibility/API/mobile/replay and existing policy qualification open; direct TLS only, privacy/logging/bearer/HA gaps retained; dependencies unaccepted | false |
| M3 | E08.3 | 合法機器人身分驗證、爬蟲政策、風險調校與繞過回歸 | E08.2、E09.2、E10.2 | 不憑 User-Agent 白名單；驗證機器身分／可撤銷例外；模擬住宅代理、低速與分散式自動化，報告誤傷與殘餘繞過，不宣稱消除所有 Bot | PARTIAL | Bounded cooperative identity/advisory implementation untested; actual provider/client trust, direct TLS and proxy/NAT, low-rate/residential/distributed automation false positive and residual bypass, load/privacy/native, same-connection reload replay and global revocation OPEN; no ENFORCE; dependencies unaccepted | false |
| M3 | E09.1 | 信號 schema、來源／可信度、短期第一方簽署識別與隱私設定 | E00.2 | 不把 IP 當裝置；區分直接 TLS 與 CDN／LB 信號；偽造 client header 無法提升信任；輪替、TTL、關閉與刪除可測；預設不做跨站追蹤或持久侵入式 fingerprint | PARTIAL | Bounded implementation untested; actual browser/topology/privacy/performance qualification and copied-token revocation, proxy cookie coverage and erasure limitations remain; E00.2 unaccepted; no enforcement | false |
| M3 | E09.2 | 時序／速率／session 變化、可解釋風險聚合及調查 UI | E09.1 | 有界狀態、飽和與重啟語意；顯示原因與信號缺失；相同匿名輸入可重現決策；LLM 不持有即時阻擋權限；單一弱信號不能自動永久封鎖 | PARTIAL | Bounded risk investigation implemented untested; real session/application, corpus calibration, browser/concurrency/performance/privacy and restart qualification open; individual unsigned/proxy-only correlation and cross-window/HA persistence unsupported; E09.1 unaccepted; no enforcement | false |
| M3 | E10.1 | feed adapter、授權／格式／來源／完整性、更新預算、TTL、last-known-good 與回滾 | E07.1 | 防 SSRF／redirect／DNS 風險；大小與解析有界；損毀／過期／中斷可測；未選供應商前不假定免費或有商業授權；feed 不作可執行指令 | PARTIAL | Bounded staging implementation untested; no selected supplier/signature/credentials, actual DNS/redirect/SSRF/expiry/interruption qualification, durable custody/backup/disposal or automatic retrieval; E10.2 policy use absent, dependencies unaccepted | false |
| M3 | E10.2 | IP／CIDR／ASN 等逐類適用性、例外優先序、影響預覽與 DETECT→ENFORCE | E10.1、E03.1 | 情報有來源與到期；過期不無限延續；NAT／CDN／proxy 誤傷測試；營運者可撤回特定 feed／條目；不能將情報命中當成攻擊事實 | PARTIAL | Bounded DETECT untested; actual supplier/ASN/NAT/CDN/proxy accuracy, load, expiry/withdrawal and review qualification; external custody/backup/downgrade, global revocation and multi-source/HA open; ENFORCE not authorized; dependencies unaccepted | false |
| M4 | E11.1 | 掃描服務 adapter、health／版本／簽章庫狀態，CLEAN／INFECTED／UNKNOWN／ERROR 結果契約 | E00.2 | 可用 mock 及實際所選引擎測試；引擎安裝／授權由使用者決定；掃描逾時、拒絕／部分掃描不能當 CLEAN；不因本 slice 對外傳送檔案 | PARTIAL | Actual owner-selected engine and license/local custody contract, concrete backend, native health/signature semantics, full mock and engine tests, bounded workload qualification E00.2, privacy/isolation and HA operation remain open; no enforcement or E11.2/E11.3 implementation. | false |
| M4 | E11.2 | 有界 spool／stream、multipart 解碼、原檔 digest 與掃描後轉送 gate | E11.1 | ENFORCE 下判定前後端收不到受保護檔案；驗證掃描與轉送的相同 bytes，避免 TOCTOU；大小／數量／archive depth／解壓比例／時間預算與清理有測試；加密壓縮檔明列 UNKNOWN | PARTIAL | Concrete approved local engine and governed site/endpoint activation not implemented; E11.1 PARTIAL and E00.2 PLANNED unwaived. Full runtime/Coraza/HTTP/HA and actual backend byte-receipt qualification, format/parser differential and archive coverage, encrypted/opaque formats, engine exclusions, signature changes, read/decode/cleanup limits, memory/throughput/privacy and failure-policy qualification remain open. E11.3 stays PLANNED; no release credit. | false |
| M4 | E11.3 | 逐站故障策略、隔離／刪除／權限／稽核與上傳回饋 | E11.2、E05.2、E06.1 | 測試 EICAR 安全測試檔與正常樣本、zip bomb fixture／大檔／引擎斷線；明確區分阻擋、放行但未掃描與掃描正常；隔離預設受限且有 TTL，不把檔案內容帶入通知／LLM | PARTIAL | Concrete engine, approved site/endpoint activation and production policy/retention governance not implemented. E11.2, E05.2 and E06.1 PARTIAL; E11.1 PARTIAL, E00.2 PLANNED unwaived. Bounded compiled one-site policy and volatile infected-entity custody only; durable quarantine, restart/HA/physical erasure, complete privacy and audit availability/load qualification remain open. Original EICAR/normal, zip bomb/large file/engine-disconnect, outcome distinction, RBAC/TTL/deletion and notification/LLM isolation acceptance all NOT_RUN; E12.1 untouched; no release credit. | false |
| M4 | E12.1 | 明確區分應用與 Admin API；逐站 session／Origin／Referer／Fetch Metadata／token 契約 | E01.1、E02.1 | 正常 SSO callback、SPA、API、跨站整合與登入 CSRF 有測試；SameSite／CORS／JWT 不單獨當作完整防護；無可靠 session binding 時拒絕顯示完整防護已啟用 | PARTIAL | Original acceptance remains NOT_RUN: real SSO GET/POST callback/state/nonce/PKCE, SPA, form, API, cross-site integration and login CSRF; application owner session binding/action contract, trusted proxy/HA and browser/HTTP/backend qualification, policy review/rollback/UI privacy/performance, dependency E01.1/E02.1 PARTIAL unwaived. Exact direct TLS DNS/literal route DETECT only; no session authentication, token validation, enforce, response rewriting, key rotation, or exceptions; E12.2 remains PLANNED. All historical obligations retained. | false |
| M4 | E12.2 | 與應用合作的 token 驗證，必要時 opt-in response adapter、key rotation／HA 與安全例外 | E12.1、E04.1 | token 綁定 session 與適用動作；缺失／偽造／重播依契約處理；form／header、快取／壓縮／CSP、跨分頁與 session 更新相容；不盲目重寫所有 HTML／JSON；排除 webhook endpoint 需窄範圍審閱 | PARTIAL | Original acceptance NOT_RUN: application owner signer/session lifecycle, cookie renewal/revocation, exact route and safe method semantics, form/header parser compatibility, SSO/login, cross-tab/session refresh, cache/compression/CSP, reviewed webhook exceptions, real key rotation/epoch distribution, reload/in-flight cutover, proxy/HA and performance/privacy qualification. No automatic response adapter or bypass; E12.1/E04.1 PARTIAL unwaived. All earlier obligations retained. | false |
| M4 | E13.1 | Set-Cookie／Cookie 語意與逐站保護清單；Domain／Path／name 範圍、重複 cookie、server／client ownership | E01.1、E12.1 | 不自行接管應用 JWT／簽章驗證；可變動、JS 可寫及第三方 cookie 明確相容策略；正常登入、登出與 cookie 屬性不被破壞 | PLANNED | 不自行接管應用 JWT／簽章驗證；可變動、JS 可寫及第三方 cookie 明確相容策略；正常登入、登出與 cookie 屬性不被破壞 | false |
| M4 | E13.2 | opt-in sidecar MAC／應用協作簽章、purpose-separated keys、雙 key 輪替／HA 與撤回 | E13.1、E04.1 | 竄改、刪除簽章、舊值重播、跨 site／path 搬移與 key 失效有測試；使用前先定義 server-issued bootstrap；MAC 不能承諾防 cookie 竊取，防重放須有 session／server state 契約 | PLANNED | 竄改、刪除簽章、舊值重播、跨 site／path 搬移與 key 失效有測試；使用前先定義 server-issued bootstrap；MAC 不能承諾防 cookie 竊取，防重放須有 session／server state 契約 | false |
| M5 | E14.1 | 宣告支援的握手與傳輸矩陣，安全的雙向 frame parser／message reassembly | E00.2、E03.2 | 測 masking、fragment/control frame、UTF-8、close code、慢速碎片、壓縮與資源限制；HTTP/1.1 Upgrade 與 HTTP/2 extended CONNECT 分別列支援／不支援，不能靜默繞過 | PLANNED | 測 masking、fragment/control frame、UTF-8、close code、慢速碎片、壓縮與資源限制；HTTP/1.1 Upgrade 與 HTTP/2 extended CONNECT 分別列支援／不支援，不能靜默繞過 | false |
| M5 | E14.2 | 逐 endpoint／direction 的 text／binary／JSON schema、大小／速率與壓縮預算 | E14.1、E02.1 | 實際訊息在轉送前檢查；阻擋的 message 不部分流入後端；跨 frame 攻擊、解壓炸彈、正常大訊息與 backpressure 有測試；Coraza HTTP 檢查不自動等於 WS payload 檢查 | PLANNED | 實際訊息在轉送前檢查；阻擋的 message 不部分流入後端；跨 frame 攻擊、解壓炸彈、正常大訊息與 backpressure 有測試；Coraza HTTP 檢查不自動等於 WS payload 檢查 | false |
| M5 | E14.3 | LEARN／DETECT／ENFORCE、事件／session 關聯、斷線原因與長連線變更／HA 演練 | E14.2、E06.1、E04.1 | 正常即時應用端到端驗收；政策更新對既有連線明確；未知 subprotocol 不默認已檢查；檢查失效不靜默降成 raw tunnel；close 原因不洩露敏感訊息 | PLANNED | 正常即時應用端到端驗收；政策更新對既有連線明確；未知 subprotocol 不默認已檢查；檢查失效不靜默降成 raw tunnel；close 原因不洩露敏感訊息 | false |

R33 current F2: BOUNDED_SCHEDULED_OFFLINE_ACTIVE_RECLAIM_HARDENED_PARTIAL_OVERALL. See `E06.2_R33_SCOPE_STATUS.json`. The original and prior current roadmap texts below are preserved verbatim.

## 2026-12-09 — Implementation First continuation: SIEM comparison, local health and stricter privacy

Exact input worktree SHA-256 `05f573a3c13fe51f6d3bfc85141fc5aa5f5f9e4b7c46066d1321171d15c046a5`; sole numbered development parent R33 remains `cff04d5e3b49bf083b36111b4bb5544d1e62355b75ed654a0962132af91603e1`. This is a continuation of the same editable source worktree, not R34 or a release. The prior capture and independent input-publish implementation remains intact. No product tests/build, formal Code Review, Native Qualification, environment probing, installation, deployment, activation, Git, deletion or E06.3. All 87 inherited historical gates and original 37 roadmap scope/dependency/acceptance contracts retained.

### Implemented source

- C06/C04: `siem_readback.go`, existing global `GET /api/audit/search?event_id=<32 lowercase hex>&siem_readback=lookup|missing|<comma-separated SHA256s>` and existing Console. Exactly two unique keys, max 16 rows and 4096 query bytes. `lookup` gets local reference; `missing` is operator assertion of a complete successful external exact-ID query returning zero rows. Digests must be original payload SHA-256 values per returned row, not hashes of a reserialized document. Do not use for query errors, incomplete/truncated results or more than 16 rows. Full bounded outbox snapshot under existing mutex (not 20-row UI sample). Pending immutable SIEM projection computes same JSON digest used for sending; accepted local receipt supplies retained digest. Multiple local identities are ambiguous; legacy/no receipt, evicted or broken state cannot prove a match or missing event. Results distinguish no local evidence, reference-only, reported missing/single match/duplicate matches/digest conflict; never set external_index_verified true. No arbitrary URL, raw external row, receiver response body, credential, network request, persistent comparison store, retry, replay or data mutation. Existing Global named OIDC MFA Reviewer+ check and recheck, no scope expansion; scoped parser rejects readback. No provider-specific readback integration or authenticated external query provenance; operator must query chosen SIEM independently. Comparison is advisory only, not signed evidence, no new trust enrollment or acknowledgement authority.
- C05: full bounded local state diagnostics report capacity, due (current policy and unexpired), expired pending, retrying, receipt-failure count, oldest pending, repeated identity rows across retained pending/outcomes. Counts overlap, reset/retention limits remain; not a comprehensive loss ledger. Broken outbox status no longer returns stale snapshot counters or last outcome. Transport failure count/time/reason update under one existing health mutex. No delivery state schema or policy changes.
- C01/C09: optional `mask=correlation` search projection for recent/retained/security/policy-window and already-authorized scoped search; exact filtering precedes masking. Allow-listed source kind, correlation basis, durability, HTTP method/status and valid IDs, times/rule IDs/booleans only; omit IP/actor/site/action/severity free-text. Existing `mask=metadata`, default search, raw evidence, held ZIP schema, receipt payload bytes and retention policy stay unchanged. Global Console allows stricter mask including policy-window, conceals filter values in its display for correlation-only, uses fixed audit/health/readback errors, clears comparison when inputs/session change; no raw receiver data echo. Correlation IDs and times may still be identifying; not anonymization. No blanket privacy claim for unrelated Admin APIs, legacy webhook content, raw backups, or historical records.
- Authored 3 deferred Go test methods for parsing/comparison/ambiguity/receipt/pending/health/mask; NOT_RUN. Formatting is source editing only. No new product validation or compilation credit.

### Remaining implementation versus qualification

C06 now has a usable vendor-neutral, operator-assisted readback comparison, not a receiver API client. Direct authenticated external query/readback requires the selected SIEM query/auth contract and is not silently replaced by an asserted digest. C05 cannot establish an end-to-end loss ledger with process-local ingress or expired evidence; bounded diagnostic scope is implemented, external completeness and crash evidence remain open. C01/C09 bounded correlation-only and existing metadata export surfaces advanced; raw/legacy/other surfaces remain excluded from guaranteed masking. C07 prior capture/publish and bounded offline TTL remain, no automatic self-approval, unattended independent approval service or online deletion. Do not create new deletion authority or require deployment during implementation. E06.2 remains IMPLEMENTATION_PARTIAL, qualification DEFERRED, formal 0/9, Production NO-GO. Q1–Q5 unchanged/deferred; E06.3 PLANNED. No formal acceptance, release eligibility or installation approval. Next resolve exact selected receiver contract if direct authenticated integration is required and genuinely remaining original-scope function; no qualification-only iteration or repeated unchanged environment probes.


## 2026-12-09 — Implementation First: terminal delivery references and correlation-only Console

Exact input worktree SHA-256 `9f37537c6cf37e8e4bf42d6510e72f36c469b791ecda8ba67c0546aab278dae3`; sole numbered development parent remains R33. Current source is an unqualified editable continuation, not a release. All previous source functions, original 37-slice contracts and 87 historical gate records remain in force. Current authority: `E06.2_IMPLEMENTATION_FIRST.md` and `E06.2_IMPLEMENTATION_FIRST_STATUS.json`.

### Source changes

- C04/C05/C06: the existing outbox terminal transition now retains only the original intended SIEM projection SHA-256 for newly expired or terminal-refused SIEM rows. No extra raw body or credential storage, new delivery, retry, replay, store or external network call. The existing durable snapshot commit and bounded 256-outcome / seven-day worker sweep remain. A locally computed digest is NOT a receiver assertion or proof of transmission. Readback distinguishes `expired_intended_payload_delivery_unconfirmed` and `refused_intended_payload_delivery_unconfirmed`; an operator-reported match is still not authenticated external evidence. Older outcomes without a reference, evicted outcomes, ambiguous identity and broken state remain indeterminate. Health shows retained refused/expired rows with and without a reference; counts are not end-to-end loss totals.
- Compatibility: existing outbox v1/v2 readable; first new terminal reference promotes the snapshot to v3 in the same transaction. Subsequent SIEM admission cannot lower the version. Validator restricts new digests to v3 refused/expired outcomes without receiver assertions and canonical lowercase SHA-256. No historical backfill or migration-on-open. Earlier runtimes/checkers reject v3; do not downgrade or edit the marker. Native backup/admission/rollback and schema-transition qualification deferred; no upgrade performed. The existing backup semantic checker uses the shared decoder; no evidence-backup format change.
- C01/C03/C09: existing Console policy-window response validation accepts the selected correlation-only masking marker instead of requiring metadata-only marker. All correlation-only Console search modes reject a mismatched marker or any returned IP/actor/site/action/severity values before rendering. No changes to raw records, existing projections, RBAC, export payload, query visibility, policy or deletion authority. Correlation identifiers and timestamps remain potentially identifying.
- One additional Go test method authored for terminal-reference lifecycle/projection/validation and legacy absence; NOT_RUN. Go formatting performed only; no build or product tests, Code Review, Native Qualification, environment probes, installation, deployment, service activation, production deletion or Git. No E06.3. Archive/hash/roadmap consistency checks are file-integrity checks only.

### Scope disposition and decision boundary

The original bounded local event/export/search, metadata retention (owner-approved offline active-only), receiver assertion, operator-assisted SIEM readback and scoped access contracts have implemented source paths. This checkpoint addresses specific remaining local defects; it does not claim overall implementation closure. A directly authenticated external SIEM query adapter still requires a selected receiver/API/authentication contract if that capability is required. No invented provider, implicit external trust, automatic retry or privilege expansion. Actual external receiver/index integration is a deferred qualification item once its contract is fixed. A cross-restart end-to-end ingress loss ledger, sealed/raw/backup lifecycle, immutable external custody and privileged rollback protection are not established; do not equate bounded evidence with those broader guarantees. Online deletion and automatic independent approval authority remain outside approved mutation scope. No further generic connector or alternate deletion subsystem should be added merely to advance a checkpoint. E06.2 remains IMPLEMENTATION_PARTIAL / qualification DEFERRED / formal 0/9; 12 PARTIAL, 25 PLANNED, 0 formal accepted; all 87 historical gates open or historically recorded, no waiver. Q1–Q5 deferred. Production NO-GO; scope_complete/full_regression_green/release_eligible/installation_approved false. E06.3 remains PLANNED. Next resolve whether the existing operator-assisted readback contract is sufficient for original E06.2 or select the actual direct receiver contract; preserve genuinely open functional gaps and do not repeat qualification-only work.

## Original roadmap (verbatim)

# Enterprise WAF Roadmap and Implementation Slices

## 2026-12-08 — 企業化規劃基線

本文件是新的企業化工作規劃，涵蓋既有能力的正式驗收，以及尚缺的專用防護模組。
使用者本次批准的是 **roadmap／slice 文件**，不是功能實作、啟用防護、購買服務、部署或 Git 操作。
唯一開發位置仍為 `C:\Users\mattlai\Projects\waf-proxy`。

本文件統一後續企業化項目的優先順序與 slice 編號；不取代
`API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md` 的 API-1～API-8 細節，
也不把歷史 Phase 0～4 重新宣告完成。衝突時依
`DOCUMENTATION_INDEX.md` 的最新狀態、實際來源與同版本驗證證據判定。

### 來源與證據邊界

- 本機 `go.mod` 已為 Coraza v3.8.1、Go directive 1.26.0、toolchain 1.26.9。
  CI workflow 已固定 Ubuntu 24.04，瀏覽器流程已拆成獨立 job。
- `AI_HANDOFF.md` 的 2026-11-26 記錄包含 Linux build／vet／test／race／real-Coraza
  通過；這是先前執行紀錄，本次沒有重新執行，也沒有查驗遠端 CI。
- 最新交接記錄中 govulncheck 因外部存取受阻未完成；不能宣稱已清除所有漏洞。
  原生 VectorScan、硬體及完整目標環境驗收仍不可由 portable 測試替代。
- 文件記錄的 `e371979` 是先前 slice 的基底，不是本次查證的 HEAD。
  本次不執行 Git，也不推斷目前 branch、commit、已發布版本或 VM binary 身分。
- 既有總體狀態仍為 `IMPLEMENTED_TESTING_DEFERRED`。下列 **37 個新規劃 slice 全為 PLANNED**；
  即使某個 slice 延用已有程式，也仍需完成該 slice 的範圍核對與驗收。

## 能力與企業使用差距

| 面向 | 現在已有／規劃基線 | 距離企業使用仍缺什麼 | 對應 slices |
|---|---|---|---|
| 基本防護與欄位政策 | Coraza／CRS、網站／頁面／欄位政策、欄位例外、被動表單發現 | 正常與攻擊樣本驗收；量化誤擋、漏擋、調校成本；規則更新回歸 | E01.1～E01.2 |
| API 防護 | OpenAPI、schema、JWT、GraphQL、流程與 BOLA 候選分析 | 真實應用驗證；BOLA 候選不是物件授權結論；流程偵測不是全面阻擋 | E02.1～E02.2 |
| 抗濫用 | 限速、並發限制、TLS handshake 控制、IPv6 聚合 | 分散來源公平性、容量、降級；滿表新訪客保護；上游容量攻擊協作 | E03.1～E03.2 |
| HA 與可用性 | 雙節點設定同步、角色判斷、外部 VIP 整合方式 | 網路分割、雙主、重啟、更新中故障演練；切換時間與狀態損失 | E04.1～E04.2 |
| 管理與治理 | RBAC、操作稽核、草稿／審閱／套用 | 管理者 SSO／MFA、按網站授權、強制雙人覆核、集中機群治理 | E05.1～E05.4 |
| SOC 與追查 | Syslog、webhook、傳送健康、相關紀錄導覽 | 持久佇列、故障補送、長期搜尋、接收確認、工單閉環；缺失 slice 盤點 | E06.1～E06.3 |
| 發布與供應鏈 | 簽署更新、回滾、SBOM、來源／封包驗證工具 | 最新掃描／CI 證據、正式簽署、支援週期、修補時限、還原驗收 | E07.1～E07.3 |
| Bot／撞庫防護 | 既有限速可重用；管理主控台登入節流不等於受保護網站的撞庫防護 | 帳號與分散來源關聯、登入結果契約、挑戰／例外、已驗證合法機器人、誤傷控制 | E08.1～E08.3 |
| 裝置與行為信號 | 已有可信 client IP、部分 API session／sequence 基礎；不是完整裝置識別 | 有來源與可信度的信號、短期關聯、隱私／保存期、行為風險解釋與抗偽造 | E09.1～E09.2 |
| 威脅情報 | CRS 是規則來源；本地 allow／deny 不等於持續更新的情報服務 | 可信 feed、完整性／更新時間、TTL、例外、回滾、誤判處理與來源授權 | E10.1～E10.2 |
| 上傳檔案掃毒 | HTTP／body 檢查與上傳規則不等於惡意檔案掃描 | 掃描服務介接、轉送前判定、大小／解壓縮預算、故障處置、隔離與敏感檔案保護 | E11.1～E11.3 |
| CSRF | 不能由一般 CRS 或 JWT 檢查宣稱完整 CSRF 防護 | 網站 session 綁定、Origin／token 契約、瀏覽器流程相容、逐站導入 | E12.1～E12.2 |
| Cookie 完整性 | 解析／攻擊規則不等於應用 Cookie 防竄改 | 精確 Cookie 範圍、簽章與重放邊界、輪替／HA、應用相容與例外 | E13.1～E13.2 |
| WebSocket 訊息檢查 | 代理 upgrade 不等於持續檢查 frames／messages | 協定終結與重組、訊息 schema／大小／速率、壓縮預算、雙向檢查及安全關閉 | E14.1～E14.3 |

## 每個 slice 的交付與升級規則

每個 slice 的實作需另外獲得使用者批准。不可因文件列為 PLANNED 就自動開發。
實作必須同步修改底層邏輯、設定驗證／migration、API 權限、操作流程與相關文件；
不得只放開關、統計或候選分析後宣稱已有阻擋能力。

每個 slice 都要產出：

1. 範圍與威脅模型：保護／不保護什麼、可信資料、繞過方式、部署限制。
2. 設定與運作契約：預設模式、LEARN／DETECT／ENFORCE 適用性、失敗策略、容量／TTL、
   資料最小化、HA 語意、權限及稽核；不適用的欄位要明確標示。
3. 使用者流程：設定 → 檢查影響 → 審閱 → 套用 → 查看原因／健康 → 限時例外／撤回。
   例外必須有範圍與到期時間；不能默默放寬其他欄位、網站或模組。
4. 證據：正常、攻擊、取消、失敗、資源飽和、並發、重啟／設定變更、權限越界與回歸測試；
   發布必須使用同一份來源／binary／規則身分的驗證。
5. 精簡交接：記錄 changed scope、結果與下一步，連回本文件，避免把同一份長記錄複製到所有文件。

狀態使用 `PLANNED` → `IMPLEMENTED_TESTING_DEFERRED` → `TESTED` → `RELEASED`；
`PASS`／`FAIL`／`BLOCKED`／`NOT_RUN` 僅描述具體執行證據。
沒有執行的測試不得以靜態檢查、stub 或別份來源的結果補足。

## E00 — 同版本驗收基線（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E00.1 | 建立來源、binary、Go/module、CRS digest、設定 schema 與執行環境的驗收清單；核對最新 CI 與 govulncheck | 使用者提供／批准可驗證環境及必要唯讀存取 | 同版本 tidy／build／vet／完整 test／race／real-Coraza 及弱點掃描有原始紀錄；阻塞明列，未全通過不得提升發布狀態 |
| E00.2 | 建立可重複的正常／惡意流量與工作負載、效能／誤判／故障測試方法 | E00.1 | 測前約定 RPS、並發、p95／p99、CPU／RAM、body／upload 大小與誤擋／漏擋門檻；結果附環境與 corpus digest，不用虛構企業級數字 |

E00.1 是建議下一個 slice。這是驗收規劃，不要求為取得證據直接推送 main 或更改 GitHub 設定。

## E01 — 防護準確性與欄位政策（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E01.1 | 真實登入、註冊、留言、搜尋與上傳流量的 per-field／CRS 相容性驗收 | E00.2 | password 標點允許與 user_id 限制各自生效；例外不擴散到兄弟欄位；涵蓋 JSON、form、重複參數、編碼與邊界長度；輸出誤擋／漏擋與調校工時 |
| E01.2 | 規則更新的預覽、回放、差異、分批生效與撤回 | E01.1、E07.1 | 新舊規則在同 corpus 有比較；staging 不誤當 enforcement；撤回恢復舊有效版本；VectorScan 語意變更重學習，不能沿用未驗證狀態 |

## E02 — API 實際應用與授權邊界（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E02.1 | 在代表性 REST／GraphQL 應用驗證 OpenAPI、schema、JWT/JWKS 與 GraphQL 政策 | E00.2 | 正常、無效 token、issuer 失效、key rotation、schema drift、GraphQL 解析／深度／複雜度等有端到端結果；檢查實際後端是否收到請求 |
| E02.2 | 釐清 sequence／BOLA 候選的調查流程，設計可選應用授權契約 | E02.1 | 不能只用學習到的存取關係宣告 ownership；先交付候選解釋／確認／關閉流程。任何新物件授權 enforcement 都需另外批准契約與設計，不能默默提升 DETECT 權限 |

## E03 — 抗濫用、公平性與容量（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E03.1 | 多站、多來源、NAT／IPv6 共用、滿表與新訪客的限速公平性；設計必要的配額隔離 | E00.2 | 壓測已知／新訪客及其他站；量化 overflow 誤傷、記憶體上限與恢復；不得以 evict 活躍身分重發額度；清楚揭示同 /64 共用的取捨 |
| E03.2 | 慢連線、TLS handshake、queue／CPU／RAM 飽和的降級與上游協作手冊 | E03.1 | Go TLS 與外部 TLS frontend 分別驗證實際控制位置；依容量門檻呈現拒絕與恢復；線路型 DDoS 明列由上游服務／網路承擔，不宣稱本機 WAF 能吸收 |

## E04 — HA、故障與還原（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E04.1 | 設定／政策／secret／session／限速／告警／佇列的跨節點狀態矩陣及故障設計 | E00.1 | 明確區分共享與 node-local、同步衝突與舊版本處理；定義外部 VIP／LB 責任、split-brain 處置與可接受資料損失；兩端 NIC 名稱不強制一致 |
| E04.2 | 網路分割、雙主、程序／主機重啟、憑證輪替、滾動更新及備份還原演練 | E04.1、E07.2 | 記錄切換時間、請求／session／事件損失與重複；驗證 VIP 與實際流量；離線復原設定、政策、keys 及資料，不只確認 /healthz 回應 |

## E05 — 管理者身分與治理（4 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E05.1 | 管理者 OIDC SSO／MFA 契約與安全登入、登出、緊急帳號；SAML 另以 adapter 契約評估 | E00.1 | MFA 由可信 IdP 驗證並對應 session；state／nonce／PKCE、issuer／audience、群組角色、撤銷與 IdP 故障可測；本地 MFA／SAML 未實作不得顯示支援。API JWT 不等於管理 SSO |
| E05.2 | 按網站／資源授權、共享 pool／policy 影響分析、最小權限 service account | E05.1 | 所有讀／寫／匯出／測試／背景工作 server-side 檢查；跨站 ID 猜測與共享資源變更不能越權；既有全域 token 例外需明列與稽核 |
| E05.3 | 政策版本、強制雙人覆核、差異、到期例外、拒絕／撤回 | E05.2、E06.1 | 作者不能批准自己；批准綁定精確版本，修改後作廢；並發與 API／HA 路徑不能繞過；緊急處置權限與追查明確 |
| E05.4 | 集中機群 inventory、版本／健康漂移、分批套用、失敗暫停 | E05.2、E05.3、E07.2 | 控制面失效時資料面行為確定；節點身分與權限獨立；套用結果逐節點可追查，不把單節點成功顯示全機群成功 |

## E06 — SOC、追查與工單（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E06.1 | 持久 audit／通知 outbox、事件 ID、bounded disk、重試／背壓／保留期限 | E00.1、E04.1 | 異常斷電／重啟後可恢復；磁碟滿可觀察；保持請求路徑資源有界；以 at-least-once + idempotency 處理重複，不宣稱 exactly-once；終端接收確認須與 send 分開 |
| E06.2 | 事件匯出與長期搜尋契約、健康診斷、SIEM 接收驗證、資料脫敏 | E06.1、E05.2 | site／時間／request／incident ID 可查；區分本機樣本與外部完整紀錄；TTL、刪除、權限及遺失／重複可測；失敗原因不洩露 webhook token |
| E06.3 | 盤點缺失 SOC reader／開關功能，再實作 ticket adapter、事件生命週期與確認回寫 | E06.1、E06.2 | 先認證再檢查開關；清楚揭示 HA 範圍；工單去重、重送、解決／重開有實際 adapter 測試；Webhook 200 不等於已建工單。修補 proxy DNS 再解析殘餘風險或明確限制為受信任 egress proxy |

## E07 — 發布、修補與供應鏈（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E07.1 | 同版本 CI／vuln／CRS 更新證據、SBOM、provenance、簽署與驗證信任根 | E00.1 | 漏洞按可達性與風險處置；無法掃描不能算通過；組織批准 key／rotation／revocation；保護 main 所需 checks 列為獨立 GitHub 管理操作，不自行變更 |
| E07.2 | 乾淨目標 OS 安裝／升級／schema migration／降版限制／回滾／還原矩陣 | E07.1 | 有狀態與資料相容性測試；更新任一階段中斷可恢復；舊 schema 不被靜默破壞；測試實際服務、listen IP、權限及後端流量 |
| E07.3 | 支援 OS／架構／元件版本矩陣、修補時限、EOL、release notes、漏洞通報流程 | E07.1、E07.2 | 由維護者批准時限與責任；至少演練一次漏洞修補至簽署發布／回復流程；不虛構 SLA、合規認證或外部審查結果 |

## E08 — Bot 與撞庫防護（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E08.1 | 逐站登入 endpoint／帳號欄位／成功失敗信號契約；觀察帳號、來源與 session 關聯 | E01.1、E03.1 | 可辨識分散式撞同帳號與單來源多帳號；303／200 不直接當登入成功；帳號用 purpose-separated keyed pseudonym，不記錄密碼／完整 token；不以封鎖受害帳號造成永久 lockout |
| E08.2 | 有期限且防重放的挑戰／退避、逐站風險動作與非瀏覽器替代流程 | E08.1、E09.1 | LEARN／DETECT 先行；ENFORCE 需審閱；真實登入、NAT／IPv6、無 JS、無障礙、API／mobile 客戶端與重播均測試；風險信號不直接視為使用者惡意 |
| E08.3 | 合法機器人身分驗證、爬蟲政策、風險調校與繞過回歸 | E08.2、E09.2、E10.2 | 不憑 User-Agent 白名單；驗證機器身分／可撤銷例外；模擬住宅代理、低速與分散式自動化，報告誤傷與殘餘繞過，不宣稱消除所有 Bot |

## E09 — 裝置與行為信號（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E09.1 | 信號 schema、來源／可信度、短期第一方簽署識別與隱私設定 | E00.2 | 不把 IP 當裝置；區分直接 TLS 與 CDN／LB 信號；偽造 client header 無法提升信任；輪替、TTL、關閉與刪除可測；預設不做跨站追蹤或持久侵入式 fingerprint |
| E09.2 | 時序／速率／session 變化、可解釋風險聚合及調查 UI | E09.1 | 有界狀態、飽和與重啟語意；顯示原因與信號缺失；相同匿名輸入可重現決策；LLM 不持有即時阻擋權限；單一弱信號不能自動永久封鎖 |

## E10 — 威脅情報（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E10.1 | feed adapter、授權／格式／來源／完整性、更新預算、TTL、last-known-good 與回滾 | E07.1 | 防 SSRF／redirect／DNS 風險；大小與解析有界；損毀／過期／中斷可測；未選供應商前不假定免費或有商業授權；feed 不作可執行指令 |
| E10.2 | IP／CIDR／ASN 等逐類適用性、例外優先序、影響預覽與 DETECT→ENFORCE | E10.1、E03.1 | 情報有來源與到期；過期不無限延續；NAT／CDN／proxy 誤傷測試；營運者可撤回特定 feed／條目；不能將情報命中當成攻擊事實 |

## E11 — 上傳檔案掃毒（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E11.1 | 掃描服務 adapter、health／版本／簽章庫狀態，CLEAN／INFECTED／UNKNOWN／ERROR 結果契約 | E00.2 | 可用 mock 及實際所選引擎測試；引擎安裝／授權由使用者決定；掃描逾時、拒絕／部分掃描不能當 CLEAN；不因本 slice 對外傳送檔案 |
| E11.2 | 有界 spool／stream、multipart 解碼、原檔 digest 與掃描後轉送 gate | E11.1 | ENFORCE 下判定前後端收不到受保護檔案；驗證掃描與轉送的相同 bytes，避免 TOCTOU；大小／數量／archive depth／解壓比例／時間預算與清理有測試；加密壓縮檔明列 UNKNOWN |
| E11.3 | 逐站故障策略、隔離／刪除／權限／稽核與上傳回饋 | E11.2、E05.2、E06.1 | 測試 EICAR 安全測試檔與正常樣本、zip bomb fixture／大檔／引擎斷線；明確區分阻擋、放行但未掃描與掃描正常；隔離預設受限且有 TTL，不把檔案內容帶入通知／LLM |

## E12 — 應用 CSRF 防護（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E12.1 | 明確區分應用與 Admin API；逐站 session／Origin／Referer／Fetch Metadata／token 契約 | E01.1、E02.1 | 正常 SSO callback、SPA、API、跨站整合與登入 CSRF 有測試；SameSite／CORS／JWT 不單獨當作完整防護；無可靠 session binding 時拒絕顯示完整防護已啟用 |
| E12.2 | 與應用合作的 token 驗證，必要時 opt-in response adapter、key rotation／HA 與安全例外 | E12.1、E04.1 | token 綁定 session 與適用動作；缺失／偽造／重播依契約處理；form／header、快取／壓縮／CSP、跨分頁與 session 更新相容；不盲目重寫所有 HTML／JSON；排除 webhook endpoint 需窄範圍審閱 |

## E13 — Cookie 完整性（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E13.1 | Set-Cookie／Cookie 語意與逐站保護清單；Domain／Path／name 範圍、重複 cookie、server／client ownership | E01.1、E12.1 | 不自行接管應用 JWT／簽章驗證；可變動、JS 可寫及第三方 cookie 明確相容策略；正常登入、登出與 cookie 屬性不被破壞 |
| E13.2 | opt-in sidecar MAC／應用協作簽章、purpose-separated keys、雙 key 輪替／HA 與撤回 | E13.1、E04.1 | 竄改、刪除簽章、舊值重播、跨 site／path 搬移與 key 失效有測試；使用前先定義 server-issued bootstrap；MAC 不能承諾防 cookie 竊取，防重放須有 session／server state 契約 |

## E14 — WebSocket 訊息檢查（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E14.1 | 宣告支援的握手與傳輸矩陣，安全的雙向 frame parser／message reassembly | E00.2、E03.2 | 測 masking、fragment/control frame、UTF-8、close code、慢速碎片、壓縮與資源限制；HTTP/1.1 Upgrade 與 HTTP/2 extended CONNECT 分別列支援／不支援，不能靜默繞過 |
| E14.2 | 逐 endpoint／direction 的 text／binary／JSON schema、大小／速率與壓縮預算 | E14.1、E02.1 | 實際訊息在轉送前檢查；阻擋的 message 不部分流入後端；跨 frame 攻擊、解壓炸彈、正常大訊息與 backpressure 有測試；Coraza HTTP 檢查不自動等於 WS payload 檢查 |
| E14.3 | LEARN／DETECT／ENFORCE、事件／session 關聯、斷線原因與長連線變更／HA 演練 | E14.2、E06.1、E04.1 | 正常即時應用端到端驗收；政策更新對既有連線明確；未知 subprotocol 不默認已檢查；檢查失效不靜默降成 raw tunnel；close 原因不洩露敏感訊息 |

## 建議執行順序與產品里程碑

這是依賴與優先序，不是工期承諾；同組內仍依每列前置條件排序。

| 里程碑 | 範圍 | 完成後可宣稱的能力／限制 |
|---|---|---|
| M0：同版本證據 | E00.1 → E00.2、E07.1 | 知道哪些版本／情境已驗證；不等於整體企業發布資格 |
| M1：可信內部試點 | E01.1、E02.1、E03.1～E03.2、E04.1、E06.1、E07.2 | 在核准的工作負載與故障策略內試點；先完成持久稽核／還原 |
| M2：治理與營運 | E05.1～E05.3、E06.2～E06.3、E04.2、E07.3、E01.2、E02.2 | 身分、覆核、追查、故障及修補流程可驗證；不擴張 API detector 權限 |
| M3：登入與自動化濫用 | E09.1～E09.2、E10.1～E10.2、E08.1～E08.3 | 在代表性登入／Bot 測試下有誤傷與繞過報告；不能僅以幾個風險分數稱為成熟 Bot 防護 |
| M4：瀏覽器與上傳 | E12.1～E12.2、E13.1～E13.2、E11.1～E11.3 | 已整合網站契約內的 CSRF／Cookie 完整性與掃毒；未知／不相容情境顯示限制 |
| M5：即時應用與機群 | E14.1～E14.3、E05.4 | 支援矩陣內的 WS 訊息檢查與受控多節點治理 |

若目前業務已有重要上傳或 WebSocket，對應設計／驗收可提早，
但不可跳過前置依賴，也不可在驗收前顯示「已受保護」。
M0～M5 不能取代獨立安全審查、營運支援與組織的正式風險接受。

## 下次接手

建議先請使用者批准 **E00.1：同版本驗收基線**，取得或確認可用的 Linux／VM、
精確來源／binary、CRS 與設定版本，以及最新 CI／govulncheck 證據。
若已存在相同範圍的有效結果，先核對並重用，避免重做；缺少存取就明列 BLOCKED。
本次沒有新增防護實作、重跑 runtime suites、產生 release、改 GitHub 設定或執行 Git。

<!-- documentation-review: 2026-12-08; classification: enterprise roadmap and slice plan; current-authority: DOCUMENTATION_INDEX.md -->


## Active roadmap (verbatim)

# Enterprise WAF Roadmap and Implementation Slices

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

## 2026-12-08 — M1 / E03.1 R1 rate limiter capacity isolation candidate

[E03.1 R1 implementation](E03.1_R1_RATE_LIMIT_ISOLATION.md) supersedes E02.1 R1
for development only. HTTP sites and TLS public listeners reserve equal shares
of separate 65,536-entry plane budgets; no borrowing or unknown scope allocation.
Preserves live identity quotas, bounds prune frequency, exposes scope-level
runtime telemetry through the existing authenticated status and Console.
Selected limiter component, race and parent negative-control evidence retained;
full root Go 1.26.9 and target qualification not run or blocked. E03.1 PARTIAL;
E01.1/E02.1 PARTIAL retained. M0 deferred, not waived. M1 3/7 entered
implementation, 0/7 accepted. IMPLEMENTED_TESTING_DEFERRED / Production NO-GO.
Next proposed E03.2 with owner direction. No Git or deployment.

## 2026-12-08 — M1 / E02.1 R1 API application protection corrective candidate

[E02.1 R1 implementation](E02.1_R1_API_APPLICATION_IMPLEMENTATION.md) extends
E01.1 R2 for development only: bounded complete JSON checks, capture read/close
integrity, GraphQL configured-endpoint envelope fallback, positive schema
coverage budgets, operator guidance and production-runtime integration fixture.
E02.1 PARTIAL; E01.1 PARTIAL retained; M0 deferred, not passed or waived.
33 selected stdlib component cases PASS, full root build and integration NOT_RUN
or BLOCKED_ENVIRONMENT (local Go 1.23.2; pinned 1.26.9).
IMPLEMENTED_TESTING_DEFERRED / Production NO-GO; M1 2/7 entered implementation,
0/7 accepted. Next proposed E03.1 requires direction. No Git or deployment.

## 2026-12-08 — M1 / E01.1 R2 length and parsing corrective candidate

[E01.1 R2 implementation](E01.1_R2_FIELD_LENGTH_IMPLEMENTATION.md) supersedes R1
for development only: numeric Unicode code-point length rules, bounded config
validation, method/path-scoped parser error and argument truncation guard, and
aligned Console validation. R1 isolation retained. E01.1 PARTIAL;
IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. M0 deferred, not passed.
Exact Go 1.26.9 and Coraza qualification not executed in this environment.
Other M1 slices remain PLANNED; next implementation E02.1 requires direction.
No Git or deployment; see detached evidence for executed tests.

## 2026-12-08 — M1 / E01.1 R1 field-policy corrective candidate

User directed M1 implementation, deferring outstanding M0 qualification without
passing or waiving it. [E01.1 implementation](E01.1_FIELD_POLICY_IMPLEMENTATION.md)
changes method-scoped field exceptions and effective-field duplicate validation;
adds 23 synthetic cases × 2 engine modes plus compiler/config regressions.
Extracted exact compiler test 3/3 PASS (parent 3/3 FAIL). Root Go 1.26.9 /
Coraza, real CRS and application acceptance remain blocked or NOT_RUN.
E01.1 is PARTIAL / IMPLEMENTED_TESTING_DEFERRED; other M1 slices remain PLANNED.
Production NO-GO; no Git, deployment or configuration enablement. Continue E01.1
correctives and acceptance; no claim of internal-pilot eligibility. Prior
planning and qualification records below retain their historical meaning.

## 2026-12-08 — 企業化規劃基線

本文件是新的企業化工作規劃，涵蓋既有能力的正式驗收，以及尚缺的專用防護模組。
使用者本次批准的是 **roadmap／slice 文件**，不是功能實作、啟用防護、購買服務、部署或 Git 操作。
唯一開發位置仍為 `C:\Users\mattlai\Projects\waf-proxy`。

本文件統一後續企業化項目的優先順序與 slice 編號；不取代
`API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md` 的 API-1～API-8 細節，
也不把歷史 Phase 0～4 重新宣告完成。衝突時依
`DOCUMENTATION_INDEX.md` 的最新狀態、實際來源與同版本驗證證據判定。

### 來源與證據邊界

- 本機 `go.mod` 已為 Coraza v3.8.1、Go directive 1.26.0、toolchain 1.26.9。
  CI workflow 已固定 Ubuntu 24.04，瀏覽器流程已拆成獨立 job。
- `AI_HANDOFF.md` 的 2026-11-26 記錄包含 Linux build／vet／test／race／real-Coraza
  通過；這是先前執行紀錄，本次沒有重新執行，也沒有查驗遠端 CI。
- 最新交接記錄中 govulncheck 因外部存取受阻未完成；不能宣稱已清除所有漏洞。
  原生 VectorScan、硬體及完整目標環境驗收仍不可由 portable 測試替代。
- 文件記錄的 `e371979` 是先前 slice 的基底，不是本次查證的 HEAD。
  本次不執行 Git，也不推斷目前 branch、commit、已發布版本或 VM binary 身分。
- 既有總體狀態仍為 `IMPLEMENTED_TESTING_DEFERRED`。下列 **37 個新規劃 slice 全為 PLANNED**；
  即使某個 slice 延用已有程式，也仍需完成該 slice 的範圍核對與驗收。

## 能力與企業使用差距

| 面向 | 現在已有／規劃基線 | 距離企業使用仍缺什麼 | 對應 slices |
|---|---|---|---|
| 基本防護與欄位政策 | Coraza／CRS、網站／頁面／欄位政策、欄位例外、被動表單發現 | 正常與攻擊樣本驗收；量化誤擋、漏擋、調校成本；規則更新回歸 | E01.1～E01.2 |
| API 防護 | OpenAPI、schema、JWT、GraphQL、流程與 BOLA 候選分析 | 真實應用驗證；BOLA 候選不是物件授權結論；流程偵測不是全面阻擋 | E02.1～E02.2 |
| 抗濫用 | 限速、並發限制、TLS handshake 控制、IPv6 聚合 | 分散來源公平性、容量、降級；滿表新訪客保護；上游容量攻擊協作 | E03.1～E03.2 |
| HA 與可用性 | 雙節點設定同步、角色判斷、外部 VIP 整合方式 | 網路分割、雙主、重啟、更新中故障演練；切換時間與狀態損失 | E04.1～E04.2 |
| 管理與治理 | RBAC、操作稽核、草稿／審閱／套用 | 管理者 SSO／MFA、按網站授權、強制雙人覆核、集中機群治理 | E05.1～E05.4 |
| SOC 與追查 | Syslog、webhook、傳送健康、相關紀錄導覽 | 持久佇列、故障補送、長期搜尋、接收確認、工單閉環；缺失 slice 盤點 | E06.1～E06.3 |
| 發布與供應鏈 | 簽署更新、回滾、SBOM、來源／封包驗證工具 | 最新掃描／CI 證據、正式簽署、支援週期、修補時限、還原驗收 | E07.1～E07.3 |
| Bot／撞庫防護 | 既有限速可重用；管理主控台登入節流不等於受保護網站的撞庫防護 | 帳號與分散來源關聯、登入結果契約、挑戰／例外、已驗證合法機器人、誤傷控制 | E08.1～E08.3 |
| 裝置與行為信號 | 已有可信 client IP、部分 API session／sequence 基礎；不是完整裝置識別 | 有來源與可信度的信號、短期關聯、隱私／保存期、行為風險解釋與抗偽造 | E09.1～E09.2 |
| 威脅情報 | CRS 是規則來源；本地 allow／deny 不等於持續更新的情報服務 | 可信 feed、完整性／更新時間、TTL、例外、回滾、誤判處理與來源授權 | E10.1～E10.2 |
| 上傳檔案掃毒 | HTTP／body 檢查與上傳規則不等於惡意檔案掃描 | 掃描服務介接、轉送前判定、大小／解壓縮預算、故障處置、隔離與敏感檔案保護 | E11.1～E11.3 |
| CSRF | 不能由一般 CRS 或 JWT 檢查宣稱完整 CSRF 防護 | 網站 session 綁定、Origin／token 契約、瀏覽器流程相容、逐站導入 | E12.1～E12.2 |
| Cookie 完整性 | 解析／攻擊規則不等於應用 Cookie 防竄改 | 精確 Cookie 範圍、簽章與重放邊界、輪替／HA、應用相容與例外 | E13.1～E13.2 |
| WebSocket 訊息檢查 | 代理 upgrade 不等於持續檢查 frames／messages | 協定終結與重組、訊息 schema／大小／速率、壓縮預算、雙向檢查及安全關閉 | E14.1～E14.3 |

## 每個 slice 的交付與升級規則

每個 slice 的實作需另外獲得使用者批准。不可因文件列為 PLANNED 就自動開發。
實作必須同步修改底層邏輯、設定驗證／migration、API 權限、操作流程與相關文件；
不得只放開關、統計或候選分析後宣稱已有阻擋能力。

每個 slice 都要產出：

1. 範圍與威脅模型：保護／不保護什麼、可信資料、繞過方式、部署限制。
2. 設定與運作契約：預設模式、LEARN／DETECT／ENFORCE 適用性、失敗策略、容量／TTL、
   資料最小化、HA 語意、權限及稽核；不適用的欄位要明確標示。
3. 使用者流程：設定 → 檢查影響 → 審閱 → 套用 → 查看原因／健康 → 限時例外／撤回。
   例外必須有範圍與到期時間；不能默默放寬其他欄位、網站或模組。
4. 證據：正常、攻擊、取消、失敗、資源飽和、並發、重啟／設定變更、權限越界與回歸測試；
   發布必須使用同一份來源／binary／規則身分的驗證。
5. 精簡交接：記錄 changed scope、結果與下一步，連回本文件，避免把同一份長記錄複製到所有文件。

狀態使用 `PLANNED` → `IMPLEMENTED_TESTING_DEFERRED` → `TESTED` → `RELEASED`；
`PASS`／`FAIL`／`BLOCKED`／`NOT_RUN` 僅描述具體執行證據。
沒有執行的測試不得以靜態檢查、stub 或別份來源的結果補足。

## E00 — 同版本驗收基線（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E00.1 | 建立來源、binary、Go/module、CRS digest、設定 schema 與執行環境的驗收清單；核對最新 CI 與 govulncheck | 使用者提供／批准可驗證環境及必要唯讀存取 | 同版本 tidy／build／vet／完整 test／race／real-Coraza 及弱點掃描有原始紀錄；阻塞明列，未全通過不得提升發布狀態 |
| E00.2 | 建立可重複的正常／惡意流量與工作負載、效能／誤判／故障測試方法 | E00.1 | 測前約定 RPS、並發、p95／p99、CPU／RAM、body／upload 大小與誤擋／漏擋門檻；結果附環境與 corpus digest，不用虛構企業級數字 |

E00.1 是建議下一個 slice。這是驗收規劃，不要求為取得證據直接推送 main 或更改 GitHub 設定。

## E01 — 防護準確性與欄位政策（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E01.1 | 真實登入、註冊、留言、搜尋與上傳流量的 per-field／CRS 相容性驗收 | E00.2 | password 標點允許與 user_id 限制各自生效；例外不擴散到兄弟欄位；涵蓋 JSON、form、重複參數、編碼與邊界長度；輸出誤擋／漏擋與調校工時 |
| E01.2 | 規則更新的預覽、回放、差異、分批生效與撤回 | E01.1、E07.1 | 新舊規則在同 corpus 有比較；staging 不誤當 enforcement；撤回恢復舊有效版本；VectorScan 語意變更重學習，不能沿用未驗證狀態 |

## E02 — API 實際應用與授權邊界（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E02.1 | 在代表性 REST／GraphQL 應用驗證 OpenAPI、schema、JWT/JWKS 與 GraphQL 政策 | E00.2 | 正常、無效 token、issuer 失效、key rotation、schema drift、GraphQL 解析／深度／複雜度等有端到端結果；檢查實際後端是否收到請求 |
| E02.2 | 釐清 sequence／BOLA 候選的調查流程，設計可選應用授權契約 | E02.1 | 不能只用學習到的存取關係宣告 ownership；先交付候選解釋／確認／關閉流程。任何新物件授權 enforcement 都需另外批准契約與設計，不能默默提升 DETECT 權限 |

## E03 — 抗濫用、公平性與容量（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E03.1 | 多站、多來源、NAT／IPv6 共用、滿表與新訪客的限速公平性；設計必要的配額隔離 | E00.2 | 壓測已知／新訪客及其他站；量化 overflow 誤傷、記憶體上限與恢復；不得以 evict 活躍身分重發額度；清楚揭示同 /64 共用的取捨 |
| E03.2 | 慢連線、TLS handshake、queue／CPU／RAM 飽和的降級與上游協作手冊 | E03.1 | Go TLS 與外部 TLS frontend 分別驗證實際控制位置；依容量門檻呈現拒絕與恢復；線路型 DDoS 明列由上游服務／網路承擔，不宣稱本機 WAF 能吸收 |

## E04 — HA、故障與還原（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E04.1 | 設定／政策／secret／session／限速／告警／佇列的跨節點狀態矩陣及故障設計 | E00.1 | 明確區分共享與 node-local、同步衝突與舊版本處理；定義外部 VIP／LB 責任、split-brain 處置與可接受資料損失；兩端 NIC 名稱不強制一致 |
| E04.2 | 網路分割、雙主、程序／主機重啟、憑證輪替、滾動更新及備份還原演練 | E04.1、E07.2 | 記錄切換時間、請求／session／事件損失與重複；驗證 VIP 與實際流量；離線復原設定、政策、keys 及資料，不只確認 /healthz 回應 |

## E05 — 管理者身分與治理（4 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E05.1 | 管理者 OIDC SSO／MFA 契約與安全登入、登出、緊急帳號；SAML 另以 adapter 契約評估 | E00.1 | MFA 由可信 IdP 驗證並對應 session；state／nonce／PKCE、issuer／audience、群組角色、撤銷與 IdP 故障可測；本地 MFA／SAML 未實作不得顯示支援。API JWT 不等於管理 SSO |
| E05.2 | 按網站／資源授權、共享 pool／policy 影響分析、最小權限 service account | E05.1 | 所有讀／寫／匯出／測試／背景工作 server-side 檢查；跨站 ID 猜測與共享資源變更不能越權；既有全域 token 例外需明列與稽核 |
| E05.3 | 政策版本、單人授權管理、差異、到期例外、拒絕／撤回（獨立覆核選用，非必要） | E05.2、E06.1 | 同一名具適當權限的操作者可建立並套用精確版本；版本修改後舊授權作廢；並發與 API／HA 路徑不能繞過身分、RBAC、版本及持久稽核；緊急處置權限、期限及追查明確 |
| E05.4 | 集中機群 inventory、版本／健康漂移、分批套用、失敗暫停 | E05.2、E05.3、E07.2 | 控制面失效時資料面行為確定；節點身分與權限獨立；套用結果逐節點可追查，不把單節點成功顯示全機群成功 |

## E06 — SOC、追查與工單（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E06.1 | 持久 audit／通知 outbox、事件 ID、bounded disk、重試／背壓／保留期限 | E00.1、E04.1 | 異常斷電／重啟後可恢復；磁碟滿可觀察；保持請求路徑資源有界；以 at-least-once + idempotency 處理重複，不宣稱 exactly-once；終端接收確認須與 send 分開 |
| E06.2 | 事件匯出與長期搜尋契約、健康診斷、SIEM 接收驗證、資料脫敏 | E06.1、E05.2 | site／時間／request／incident ID 可查；區分本機樣本與外部完整紀錄；TTL、刪除、權限及遺失／重複可測；失敗原因不洩露 webhook token |
| E06.3 | 盤點缺失 SOC reader／開關功能，再實作 ticket adapter、事件生命週期與確認回寫 | E06.1、E06.2 | 先認證再檢查開關；清楚揭示 HA 範圍；工單去重、重送、解決／重開有實際 adapter 測試；Webhook 200 不等於已建工單。修補 proxy DNS 再解析殘餘風險或明確限制為受信任 egress proxy |

## E07 — 發布、修補與供應鏈（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E07.1 | 同版本 CI／vuln／CRS 更新證據、SBOM、provenance、簽署與驗證信任根 | E00.1 | 漏洞按可達性與風險處置；無法掃描不能算通過；組織批准 key／rotation／revocation；保護 main 所需 checks 列為獨立 GitHub 管理操作，不自行變更 |
| E07.2 | 乾淨目標 OS 安裝／升級／schema migration／降版限制／回滾／還原矩陣 | E07.1 | 有狀態與資料相容性測試；更新任一階段中斷可恢復；舊 schema 不被靜默破壞；測試實際服務、listen IP、權限及後端流量 |
| E07.3 | 支援 OS／架構／元件版本矩陣、修補時限、EOL、release notes、漏洞通報流程 | E07.1、E07.2 | 由維護者批准時限與責任；至少演練一次漏洞修補至簽署發布／回復流程；不虛構 SLA、合規認證或外部審查結果 |

## E08 — Bot 與撞庫防護（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E08.1 | 逐站登入 endpoint／帳號欄位／成功失敗信號契約；觀察帳號、來源與 session 關聯 | E01.1、E03.1 | 可辨識分散式撞同帳號與單來源多帳號；303／200 不直接當登入成功；帳號用 purpose-separated keyed pseudonym，不記錄密碼／完整 token；不以封鎖受害帳號造成永久 lockout |
| E08.2 | 有期限且防重放的挑戰／退避、逐站風險動作與非瀏覽器替代流程 | E08.1、E09.1 | LEARN／DETECT 先行；ENFORCE 需審閱；真實登入、NAT／IPv6、無 JS、無障礙、API／mobile 客戶端與重播均測試；風險信號不直接視為使用者惡意 |
| E08.3 | 合法機器人身分驗證、爬蟲政策、風險調校與繞過回歸 | E08.2、E09.2、E10.2 | 不憑 User-Agent 白名單；驗證機器身分／可撤銷例外；模擬住宅代理、低速與分散式自動化，報告誤傷與殘餘繞過，不宣稱消除所有 Bot |

## E09 — 裝置與行為信號（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E09.1 | 信號 schema、來源／可信度、短期第一方簽署識別與隱私設定 | E00.2 | 不把 IP 當裝置；區分直接 TLS 與 CDN／LB 信號；偽造 client header 無法提升信任；輪替、TTL、關閉與刪除可測；預設不做跨站追蹤或持久侵入式 fingerprint |
| E09.2 | 時序／速率／session 變化、可解釋風險聚合及調查 UI | E09.1 | 有界狀態、飽和與重啟語意；顯示原因與信號缺失；相同匿名輸入可重現決策；LLM 不持有即時阻擋權限；單一弱信號不能自動永久封鎖 |

## E10 — 威脅情報（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E10.1 | feed adapter、授權／格式／來源／完整性、更新預算、TTL、last-known-good 與回滾 | E07.1 | 防 SSRF／redirect／DNS 風險；大小與解析有界；損毀／過期／中斷可測；未選供應商前不假定免費或有商業授權；feed 不作可執行指令 |
| E10.2 | IP／CIDR／ASN 等逐類適用性、例外優先序、影響預覽與 DETECT→ENFORCE | E10.1、E03.1 | 情報有來源與到期；過期不無限延續；NAT／CDN／proxy 誤傷測試；營運者可撤回特定 feed／條目；不能將情報命中當成攻擊事實 |

## E11 — 上傳檔案掃毒（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E11.1 | 掃描服務 adapter、health／版本／簽章庫狀態，CLEAN／INFECTED／UNKNOWN／ERROR 結果契約 | E00.2 | 可用 mock 及實際所選引擎測試；引擎安裝／授權由使用者決定；掃描逾時、拒絕／部分掃描不能當 CLEAN；不因本 slice 對外傳送檔案 |
| E11.2 | 有界 spool／stream、multipart 解碼、原檔 digest 與掃描後轉送 gate | E11.1 | ENFORCE 下判定前後端收不到受保護檔案；驗證掃描與轉送的相同 bytes，避免 TOCTOU；大小／數量／archive depth／解壓比例／時間預算與清理有測試；加密壓縮檔明列 UNKNOWN |
| E11.3 | 逐站故障策略、隔離／刪除／權限／稽核與上傳回饋 | E11.2、E05.2、E06.1 | 測試 EICAR 安全測試檔與正常樣本、zip bomb fixture／大檔／引擎斷線；明確區分阻擋、放行但未掃描與掃描正常；隔離預設受限且有 TTL，不把檔案內容帶入通知／LLM |

## E12 — 應用 CSRF 防護（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E12.1 | 明確區分應用與 Admin API；逐站 session／Origin／Referer／Fetch Metadata／token 契約 | E01.1、E02.1 | 正常 SSO callback、SPA、API、跨站整合與登入 CSRF 有測試；SameSite／CORS／JWT 不單獨當作完整防護；無可靠 session binding 時拒絕顯示完整防護已啟用 |
| E12.2 | 與應用合作的 token 驗證，必要時 opt-in response adapter、key rotation／HA 與安全例外 | E12.1、E04.1 | token 綁定 session 與適用動作；缺失／偽造／重播依契約處理；form／header、快取／壓縮／CSP、跨分頁與 session 更新相容；不盲目重寫所有 HTML／JSON；排除 webhook endpoint 需窄範圍審閱 |

## E13 — Cookie 完整性（2 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E13.1 | Set-Cookie／Cookie 語意與逐站保護清單；Domain／Path／name 範圍、重複 cookie、server／client ownership | E01.1、E12.1 | 不自行接管應用 JWT／簽章驗證；可變動、JS 可寫及第三方 cookie 明確相容策略；正常登入、登出與 cookie 屬性不被破壞 |
| E13.2 | opt-in sidecar MAC／應用協作簽章、purpose-separated keys、雙 key 輪替／HA 與撤回 | E13.1、E04.1 | 竄改、刪除簽章、舊值重播、跨 site／path 搬移與 key 失效有測試；使用前先定義 server-issued bootstrap；MAC 不能承諾防 cookie 竊取，防重放須有 session／server state 契約 |

## E14 — WebSocket 訊息檢查（3 slices）

| Slice | 交付範圍 | 前置依賴 | 驗收條件 |
|---|---|---|---|
| E14.1 | 宣告支援的握手與傳輸矩陣，安全的雙向 frame parser／message reassembly | E00.2、E03.2 | 測 masking、fragment/control frame、UTF-8、close code、慢速碎片、壓縮與資源限制；HTTP/1.1 Upgrade 與 HTTP/2 extended CONNECT 分別列支援／不支援，不能靜默繞過 |
| E14.2 | 逐 endpoint／direction 的 text／binary／JSON schema、大小／速率與壓縮預算 | E14.1、E02.1 | 實際訊息在轉送前檢查；阻擋的 message 不部分流入後端；跨 frame 攻擊、解壓炸彈、正常大訊息與 backpressure 有測試；Coraza HTTP 檢查不自動等於 WS payload 檢查 |
| E14.3 | LEARN／DETECT／ENFORCE、事件／session 關聯、斷線原因與長連線變更／HA 演練 | E14.2、E06.1、E04.1 | 正常即時應用端到端驗收；政策更新對既有連線明確；未知 subprotocol 不默認已檢查；檢查失效不靜默降成 raw tunnel；close 原因不洩露敏感訊息 |

## 建議執行順序與產品里程碑

這是依賴與優先序，不是工期承諾；同組內仍依每列前置條件排序。

| 里程碑 | 範圍 | 完成後可宣稱的能力／限制 |
|---|---|---|
| M0：同版本證據 | E00.1 → E00.2、E07.1 | 知道哪些版本／情境已驗證；不等於整體企業發布資格 |
| M1：可信內部試點 | E01.1、E02.1、E03.1～E03.2、E04.1、E06.1、E07.2 | 在核准的工作負載與故障策略內試點；先完成持久稽核／還原 |
| M2：治理與營運 | E05.1～E05.3、E06.2～E06.3、E04.2、E07.3、E01.2、E02.2 | 身分、覆核、追查、故障及修補流程可驗證；不擴張 API detector 權限 |
| M3：登入與自動化濫用 | E09.1～E09.2、E10.1～E10.2、E08.1～E08.3 | 在代表性登入／Bot 測試下有誤傷與繞過報告；不能僅以幾個風險分數稱為成熟 Bot 防護 |
| M4：瀏覽器與上傳 | E12.1～E12.2、E13.1～E13.2、E11.1～E11.3 | 已整合網站契約內的 CSRF／Cookie 完整性與掃毒；未知／不相容情境顯示限制 |
| M5：即時應用與機群 | E14.1～E14.3、E05.4 | 支援矩陣內的 WS 訊息檢查與受控多節點治理 |

若目前業務已有重要上傳或 WebSocket，對應設計／驗收可提早，
但不可跳過前置依賴，也不可在驗收前顯示「已受保護」。
M0～M5 不能取代獨立安全審查、營運支援與組織的正式風險接受。

## 下次接手

建議先請使用者批准 **E00.1：同版本驗收基線**，取得或確認可用的 Linux／VM、
精確來源／binary、CRS 與設定版本，以及最新 CI／govulncheck 證據。
若已存在相同範圍的有效結果，先核對並重用，避免重做；缺少存取就明列 BLOCKED。
本次沒有新增防護實作、重跑 runtime suites、產生 release、改 GitHub 設定或執行 Git。

<!-- documentation-review: 2026-12-08; classification: enterprise roadmap and slice plan; current-authority: DOCUMENTATION_INDEX.md -->


<!-- documentation-review: 2026-12-09; classification: complete 37-slice current ledger and preserved historical roadmap -->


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

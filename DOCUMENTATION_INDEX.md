> Current status (2026-12-25): Go toolchain `go1.26.12`, `golang.org/x/net v0.64.0`; HA active/standby replication (steps 1–3 + node ID on audit/alerts) implemented. A-track follow-up (2026-12-25): bounded final-snapshot shutdown wait (`awaitFinalSnapshot` in `server_shutdown.go`, `shutdown_bound_test.go`), deterministic `mtime` advance in `TestE062R17LiveAnchorMutationRefused`, and `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`. E04.2 is `PARTIAL` (37 PARTIAL / 0 PLANNED / 0 accepted); C1–C5 OPEN; Merge HOLD / Production NO-GO.

> Current status (2026-12-22): see `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md` for executed evidence and what remains. A–F PARTIAL, C1–C5 OPEN, 37 PARTIAL / 0 PLANNED (E04.2 now PARTIAL), `go test ./...` green on Go 1.26.9; Merge HOLD / Production NO-GO. Imported documents reviewed in `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`; recovery targets approved in `qualification/e04.2/RECOVERY_TARGETS.md`. The entries below are historical.

> Current R33 A/F source continuation: see `handover/R33_AF_DURABLE_ADMISSION_EVIDENCE_INTEGRATION.md`. C4 actual auxiliary draft Audit intent/terminal admission and exact private state readback; C5 captured preservation receipt to Admin Audit linkage in existing maintenance target admission. Exact sole parent d6fb0a5d45b695025995c073f2e1a69cae542f731df0ff8ba4dbec2129854946. C1–C5 OPEN, 36 PARTIAL / 1 PLANNED / 0 accepted, 87 gates retained; Merge HOLD / Production NO-GO. Product execution NOT_RUN. Earlier records below remain historical.

---

> Current R33 A/F source continuation: see `handover/R33_AF_STATE_CUSTODY_CONTINUATION.md`. C5 committed History/Incident target checks and config-only custody; C4 exact committed incident checkpoint observation; C1 reviewed named advisory retirement under unchanged actual enforced catch-all. Sole exact parent 56c4b0e42cf703bc6635dd4f6ae467909618fd98d2e7b4c3ed3e52636168021a. All C1–C5 OPEN, 36 PARTIAL / 1 PLANNED, 0 accepted, 87 gates retained; Merge HOLD / Production NO-GO; product execution NOT_RUN. Earlier records below remain historical.

---

> Current R33 A/F source continuation: see `handover/R33_AF_RECOVERY_OPERATIONS_CONTINUATION.md`. C2/C3 six existing recovery operations now have WebGUI access; E04.1 on-demand local peer journal inventory. Sole exact parent e8ac1906fa6f331645b9c0cc5cbc53b013f3e408b0a3f79295c97ce674b2ba63. No acceptance; C1–C5 OPEN, 36 PARTIAL / 1 PLANNED, 87 gates retained, Merge HOLD / Production NO-GO. All product execution NOT_RUN. Earlier records below retained as historical.

---

# Current R33 A/F source authority — 2026-12-11

Exact parent `be2802884302482a4f7539627329afb6aaea5e5d76abd79a1547286081f71caa`; E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged; see `handover/R33_AF_PRODUCT_SOURCE_CONTINUATION.md`. Actual local issuer replacement, exact advisory GraphQL edit and retained outbox read inventory added. C1–C5 OPEN; 36 PARTIAL / 1 PLANNED / 0 accepted; original 87 gates unchanged; Merge HOLD / Production NO-GO; all release flags false. Source-only, product verification NOT_RUN; no E04.2, R34 or new phase. All previous content below is historical.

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

# Documentation Index and Current Project Truth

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

## 2026-12-08 — Enterprise roadmap and slices (planning only)

New planning authority: [ENTERPRISE_WAF_ROADMAP.md](ENTERPRISE_WAF_ROADMAP.md).
It maps seven existing capability/qualification areas and seven specialist
modules to **37 PLANNED slices**, E00.1 through E14.3 (with per-track numbering).
Each has dependencies and acceptance criteria. Next proposed work is E00.1,
exact-version qualification; implementation requires separate user approval.
This documentation-only pass adds no functionality or runtime PASS evidence.
The 2026-11-26 source baseline below remains the latest recorded implementation;
older handover/patch sections are historical when they conflict with that entry.

## 2026-11-26 — Review fixes: CI, Coraza v3.8.1, attack alerts, delivery health

CI restored (runner pinned to ubuntu-24.04, browser tests in their own job);
Coraza upgraded to v3.8.1 for 12 reachable advisories; attack alerts count
requests and real security blocks with one alert per incident; delivery
health, syslog backoff, webhook egress proxy and rate-limiter saturation
visibility. Full detail: `AI_HANDOFF.md` (2026-11-26) and `patch.md`.
Validation: go1.26.9 build/vet/test/race/real-Coraza, 18/18 gates, 26/26 copy
and 40/40 browser tests PASS.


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

## Current maintenance — 2026-10-29 — Console change bar, API section navigation and dashboard call to action

Console-only usability slice (`static/admin.html`); no backend, API or
protection-behavior change.

- **Change bar.** "Review changes" is disabled when nothing differs from the
  active settings. Disabled buttons now look disabled (`.btn:disabled`); before,
  disabled "Save draft" / "Discard edits" looked identical to active buttons.
  On screens up to 600px, a clean bar (no unsaved edits, no pending changes) is
  no longer pinned and hides its Review / Save / Discard buttons, so content
  starts much higher; it pins and shows them again as soon as there are edits.
- **API Security navigation.** The "Go to API security section" menu stays
  pinned just below the change bar (`--sticky-top`, kept current by a
  ResizeObserver), sections get a matching `scroll-margin-top`, and the menu
  follows the section being read. A section chosen from the menu stays
  selected until the operator scrolls by hand.
- **Pre-existing jump bug fixed.** Choosing a section scrolled past it (e.g.
  "Record ID fields" landed 639px above the viewport) because `focus()` ran an
  instant scroll on top of the smooth `scrollIntoView`. The section is now
  focused with `preventScroll` before scrolling.
- **Dashboard call to action.** "Set up a site" (primary) becomes a secondary
  "Add another site" once an active site exists; the guided setup it opens is
  unchanged.

Validation (go1.26.9, linux/amd64): tidy clean; build, vet, `go test ./...`,
`go test -race ./...` PASS; root shape PASS (112 files); 18/18 CI source gates
PASS; 21/21 console-copy tests and 30/30 Playwright workflow tests PASS (two new
tests, verified to fail on the previous console and stable over 5 repeat runs).
Project state remains `IMPLEMENTED_TESTING_DEFERRED`.


## Current maintenance — 2026-10-24 — Saved-draft console qualification + draft-control visibility

Qualifies the saved-draft console slice (`9c77181`: `DELETE /api/config?draft=1`
discard, Continue saved draft, explicit discovered-field suggestions, wizard
Back retention, scope-aware page undo) on go1.26.9, linux/amd64: `go mod tidy
-diff` clean; build, vet, `go test ./...` and `go test -race ./...` PASS; root
shape PASS (112 files); all 18 CI source gates PASS; 21/21 console-copy Node
tests and 27/27 Playwright workflow tests PASS. Earlier fixes (L7 fail-closed
eviction, GraphQL clone/fingerprint, API-7.2 path locators, Go 1.26.9 pin,
browser rate-limit page, `td.nw` table cells, phone tab row, CI Playwright
step) are intact. The discard endpoint is operator-only, `draft=1`-only,
audited, durable, and serialized with draft saves under `applyMu`. Every
operator Admin API route (137 of 138; `PUT /api/ha/peer-config` is node-to-node
HA sync) has a console control.

Review fix: **Continue saved draft** and the red **Discard saved draft** were
always shown, even when no saved draft existed. The console now reads the
server's existing `X-WAF-Config-Source` header and tracks successful draft
save (draft exists), apply (draft becomes stale) and discard (removed). Both
controls are hidden only when the server has reported that no saved draft
exists; an unknown state keeps them visible. On a 390px phone the controls bar
is one row shorter. New Playwright test: "saved-draft controls hide when the
server reports no saved draft and return after saving" (28/28 PASS; verified
to fail without the fix). Project state remains `IMPLEMENTED_TESTING_DEFERRED`:
native VectorScan, real-Coraza and hardware qualification have not run.


## Current maintenance — 2026-10-24 — Workflow review fixes

All five 10/23 review findings are implemented: explicit form-action navigation,
opt-in discovered-field rules, wizard Back retention, scope-correct page undo,
and a distinct durable shared-draft discard. Read AI_HANDOFF.md and patch.md for
scope, safety boundaries and exact continuation.

Executed on this host: **21/21** dependency-free Node checks and **27/27** isolated
headless Edge/Playwright browser tests PASS; **18/18** Python source/document
gates PASS. Source route inventory is now **140** Admin/update patterns.
Browser tests use intercepted fixtures, never a live WAF. The 12 new browser
cases cover all five fixes plus candidate approval/permissions, existing-field
preservation, dual-scope undo, concurrent edits, cancellation, reload and failure.

Added four Go tests in `console_draft_test.go` for durable/idempotent deletion,
active-file/runtime preservation, selector/role checks, failure and missing storage.
They and root Go tidy/build/vet/full tests/race/gofmt and the Go-executing route
gate are **NOT_RUN/BLOCKED on these changed bytes**: Go/gofmt are not installed on
this Windows host. Earlier 2026-10-18 Go PASS is historical, not proof of this slice.
Run pinned Go 1.26.9+ qualification and real VM acceptance before release.
State remains `IMPLEMENTED_TESTING_DEFERRED`. No Git operation, project relocation,
live mutation, deployment, binary build or archive regeneration was performed.


## Current maintenance — 2026-10-18 — Console workflow UX qualification + review fixes

This closes the "Next" step of the console workflow UX slice (`070ebb5`): the
Go 1.26.9 qualification gates have now run on that source, and the console
layout was reviewed in headless Chromium against mocked API fixtures.

On the unmodified `070ebb5` bytes (go1.26.9, linux/amd64): `go mod tidy -diff`
clean; `go build ./...`, `go vet ./...`, `go test ./...` (including
`TestBlockPageProductLanguagePreservesAPIReason`) and `go test -race ./...`
PASS; root shape PASS (111 files); all 18 CI source gates PASS; 19/19
console-copy Node tests and 15/15 Playwright console workflow tests PASS.
The 2026-10-15 fixes (L7 fail-closed eviction, GraphQL contract clone and
fingerprint, API-7.2 path locators, Go 1.26.9 pin) were confirmed intact; no
removed dead file was reintroduced; the slice's gate edits track the new
console wording and do not weaken any check. Every operator Admin API route
(136 of 137; the remaining `PUT /api/ha/peer-config` is node-to-node HA sync)
has a console control.

Review fixes:
- **Rate-limit visitor page was unreachable.** The L7 limiter forced a JSON
  429, so the new "Too many requests… please wait" page never rendered.
  Browsers (`Accept` contains `text/html`) now get that page; API clients with
  no `Accept` or JSON-only `Accept` keep the JSON body
  (`TestRateLimitPageForBrowsersJSONForAPIClients`).
- **Table cells broke mid-token.** The global `td{word-break:break-all}` let
  narrow tables split times, client IPs and rule IDs (e.g. `942100` rendered
  as `94210`/`0`). Dashboard activity and Logs tables now keep time, site,
  client, severity, rule and method cells on one line (`td.nw`).
- **Phone layout:** the 10 tabs wrapped into four rows. Under 600px they are
  now a single horizontally scrollable row, and the selected tab is scrolled
  into view without moving the page.
- **CI gap:** `test-console-workflows.mjs` was not run in CI. CI now installs
  pinned Playwright 1.56.1 + Chromium and runs it.

After the fixes, the same Go, race, gate, Node and Playwright suites PASS.
Project state remains `IMPLEMENTED_TESTING_DEFERRED`: native VectorScan,
real-Coraza and hardware qualification have not run.


## Current maintenance — 2026-10-18 — Console workflows

Active root: `C:\Users\mattlai\Projects\waf-proxy`. No Git operations,
source relocation, deployment, binary rebuild or ZIP regeneration. This is a
console workflow slice, not a new protection engine/API-security capability.
Verified locally: **19/19** dependency-free Node tests, **15/15** isolated
headless Edge/Playwright workflow tests, and **18/18** Python source/document
gates PASS. Browser requests are intercepted fixtures, not a live WAF/VM.

Go/gofmt and WSL remain unavailable. The added active-certificate status helper
and its Go tests, root tidy/build/vet/full tests/race, and the Go-executing route
gate are **NOT_RUN/BLOCKED** on these bytes. Historical Go PASS does not qualify
this slice. State remains **IMPLEMENTED_TESTING_DEFERRED**.

The approved ten-area UX pass is implemented: draft guards/state/apply review,
progressive API loading, guided site setup, event-to-field policy and undo,
scan completion, searchable endpoints/validated dialogs, persistent load errors,
attention summary and keyboard/mobile handling. Read AI_HANDOFF.md for scope,
safety boundaries and the exact remaining qualification work. OPERATOR_GUIDE.md
contains current operating instructions; older current/canonical blocks below
are dated historical evidence when they conflict with this entry.


## Current maintenance — 2026-10-17 — Product-facing console wording

Daily operating instructions: [OPERATOR_GUIDE.md](OPERATOR_GUIDE.md). The console
now uses product labels for servers, sensitivity, API review, request diagnostics,
and protection modes. API/config values and protection behavior remain compatible.
An existing console startup initialization error is fixed. Executed: 9 Node console
tests and 18 Python source/document gates PASS. Current Windows host has no Go;
root Go build/vet/test/race and the new block-page copy test remain NOT_RUN for
these changed bytes. Earlier Go PASS records apply to their dated source.
Implementation/release state is unchanged. See AI_HANDOFF.md for exact scope.


## Current canonical addendum — 2026-10-15 — Root test-suite fixes + Go 1.26 toolchain

Current truth: the repository root builds and passes `go mod tidy -diff`,
`go build ./...`, `go vet ./...`, `go test ./...` and `go test -race ./...`
under **Go 1.26.9**, and all CI source gates pass. `go.mod` now declares
`go 1.26.0` (with `toolchain go1.26.9`) because Go 1.25 is end-of-life and its final release (go1.25.14)
carries 11 reachable standard-library vulnerabilities fixed only in go1.26.9+.
This slice also fixes an L7 abuse-limiter fail-open, a GraphQL schema-contract
clone that dropped all types, GraphQL fingerprint cardinality, and API-7.2
named path locators; and it removes re-introduced dead files that the
2026-09-28 consolidation had deleted. Full detail is in `AI_HANDOFF.md`.
Project state remains **IMPLEMENTED_TESTING_DEFERRED**: native VectorScan,
real-Coraza and hardware qualification gates have not run. Dated sections
below that cite "Go 1.25" are historical evidence.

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

### TLS session-resumption documents

- `TLS_SESSION_RESUMPTION_HANDSHAKE_OBSERVABILITY.md` — design, operational
  configuration, metrics semantics, scope and qualification boundary.
- `TLS_SESSION_RESUMPTION_HANDSHAKE_OBSERVABILITY_SOURCE_GATE_RESULT.md` —
  dependency-free 33-check source gate result.
- `TLS_SESSION_RESUMPTION_HANDSHAKE_OBSERVABILITY_TEST_SUMMARY.txt` — exact
  executed-versus-blocked test truth for this slice.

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
| API-4 Positive Schema Enforcement | `IMPLEMENTED_TESTING_DEFERRED` | reviewed immutable profiles; LEARN/DETECT/ENFORCE, exceptions, rollback, bounded violation evidence; local API-4 gates PASS |
| API-5 JWT + Identity-aware Policy | `IMPLEMENTED_TESTING_DEFERRED` | verified JWT/JWKS identity context, DETECT/ENFORCE operation policy, bounded durable evidence; API-5 17-test + race + 72-check source gate PASS |
| API-6.1 Sequence Foundation | `IMPLEMENTED_TESTING_DEFERRED` | bounded async session/transition state, verified/keyed-private correlation, TTL/caps, atomic snapshots, persistence/admin visibility; 33-check source gate PASS; Go tests/race blocked by missing Go toolchain |
| API-6.2 Workflow Learning | `IMPLEMENTED_TESTING_DEFERRED` | LEARN-only workflow model; source gate 58 PASS; Go 1.25 targeted/race BLOCKED_ENVIRONMENT/NOT_RUN |
| API-6.3 Sequence Anomaly Detection | `IMPLEMENTED_TESTING_DEFERRED` | DETECT-only bounded anomaly evidence; source gate 45 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-6.4 Sequence Operations + Hardening | `IMPLEMENTED_TESTING_DEFERRED` | explicit bounded LEARN/DETECT controls, exception CRUD, reset/relearn, recent sessions and full operations console; source gate 58 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-7.1 Object Locator Discovery | `IMPLEMENTED_TESTING_DEFERRED` | normalized locator discovery + bounded keyed evidence; source gate 83 PASS; Go 1.25 targeted/race BLOCKED_ENVIRONMENT/NOT_RUN |
| API-7.2 Identity/Object Relationship | `IMPLEMENTED_TESTING_DEFERRED` | verified identity pseudonym ↔ keyed object relationship evidence; source gate 100 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-7.3 BOLA Detection | `IMPLEMENTED_TESTING_DEFERRED` | bounded DETECT-only identity/object divergence, tenant divergence and enumeration candidate evidence; source gate 110 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-7.4 BOLA Policy/Evidence/Console | `IMPLEMENTED_TESTING_DEFERRED` | bounded REVIEW/SUPPRESS evidence policy, structured evidence workflow, recurrence reopen and complete console; source gate 156 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-8 GraphQL Security | `IMPLEMENTED_TESTING_DEFERRED` | bounded GraphQL parsing/normalization, SDL contract binding, depth/complexity/field/mutation/subscription/introspection/APQ controls, verified-variable API-7 bridge, staged deterministic LEARN/DETECT/ENFORCE; source gate 259 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |

API-1 → API-2 → API-3 deterministic end-to-end learning/drift evidence is PASS. The repository-wide Source Buildability Gate remains **BLOCKED**, not PASS: this host has Go 1.23.2 while `go.mod` requires Go 1.25.0, and network/toolchain acquisition is unavailable. Required Go 1.25 `tidy/build/vet/test/race/real-Coraza` qualification remains `NOT_RUN/BLOCKED`. See `API_SECURITY_CLOSURE_RESULT.md`.

This working baseline came from the user-supplied source archive and contains no `.git` metadata; therefore no new branch/commit/push claim is made for this checkpoint.


> **Canonical documentation baseline: 2026-09-23 (Asia/Taipei).**
>
> This file is the starting point for operators, developers, release engineers,
> and future AI sessions. Historical ledgers remain valuable evidence, but when
> older text conflicts with this page and the current gate files, this page plus
> the current gate files are authoritative.

## Current canonical state

- Audited GitHub baseline: `main@1d52d65a73a802e32f02994e51f0a07beb240177`.
- A root-build-integrity repair has been prepared for the broken main baseline.
- Repair status: `IMPLEMENTED_TESTING_DEFERRED`.
- **Source Buildability Gate: BLOCKED.** The exact repaired bytes still require a
  Go 1.25.x execution of `GOTOOLCHAIN=local go mod tidy -diff` and
  `GOTOOLCHAIN=local CGO_ENABLED=0 go build ./...`, followed by vet/tests/race
  and the real-Coraza gate.
- Current documentation/packaging host: Go 1.23.2; Go 1.25/module acquisition is
  unavailable here. A missing prerequisite is BLOCKED, never PASS.
- Artifact integrity/reproducibility and package-fixture tests have independent
  PASS evidence, but they are not evidence that the WAF root binary builds or
  that a production DEB/RPM is qualified.
- GitHub `main` was observed unprotected with required status checks disabled.
  Branch protection/rulesets requiring CI before merge are REQUIRED but were
  not applied by the connected integration because GitHub write/ref operations
  returned HTTP 403.

## API Security closure evidence

- `API8_GRAPHQL_SECURITY.md` — API-8 implementation/authority/privacy/resource-boundary truth.
- `API8_SOURCE_GATE_RESULT.md` — API-8 259-check exact-source gate and deferred Go 1.25 qualification truth.

- `API_SECURITY_CLOSURE_RESULT.md` — authoritative API-1 → API-3 source-closure scope and boundary.
- `TESTING_RESULTS.md` — current executable scoped PASS evidence.
- `SOURCE_BASELINE_GATE_RESULT.md` — exact root Go 1.25 blocker evidence.

## Status vocabulary

Implementation state uses only:

- `PLANNED` — approved but not implemented.
- `IMPLEMENTED_TESTING_DEFERRED` — implementation exists, but one or more
  required validation gates are not executed or are blocked.
- `TESTED` — the defined mandatory tests for that scope have executed and passed.
- `RELEASED` — explicitly approved and released after all release-blocking gates.

Evidence state uses `PASS`, `FAIL`, `BLOCKED`, `NOT_RUN`, and where applicable
`NOT_CONFIGURED`. Never translate `BLOCKED` or `NOT_RUN` into PASS.

## Release blockers and required order

1. Apply the exact root-build-integrity repair to a branch based on the audited
   `main` baseline; do not patch directly to `main`.
2. On Go 1.25.x CI, run dependency-drift, root build, vet, full tests, race, and
   real-Coraza truth gates against the exact proposed commit.
3. Require the CI build/test check through branch protection/rulesets before
   merging to `main`.
4. Only from a green buildable commit, produce real WAF `.deb` and `.rpm`
   packages with `./waf-package` on qualified build hosts.
5. Run package lifecycle qualification (Slice C) on dedicated hosts.
6. Run clean-host distribution qualification (Slice D) on the exact supported
   distro matrix; RHEL-family acceptance requires SELinux `Enforcing`.
7. Complete remaining real Coraza/VectorScan, HSM, reliability, and performance
   gates before any production release decision.

## Distribution state

| Area | State | Current truth |
|---|---|---|
| Debian/Ubuntu DEB builder | `IMPLEMENTED_TESTING_DEFERRED` | fixture mechanics/reproducibility PASS; no production WAF DEB from the repaired source yet |
| RHEL-family RPM builder | `IMPLEMENTED_TESTING_DEFERRED` | source/security validation PASS; actual RPM build is BLOCKED on this host by missing RPM toolchain and root Go build |
| Package upgrade/rollback | `IMPLEMENTED_TESTING_DEFERRED` | harness and DEB fixtures PASS; real package-manager transactions remain NOT_RUN |
| Clean-host qualification | `IMPLEMENTED_TESTING_DEFERRED` | harness/source tests PASS; Debian 12, Ubuntu 22.04/24.04, RHEL/Rocky/Alma/Oracle 9 rows remain NOT_RUN |
| Project package utility | `IMPLEMENTED_TESTING_DEFERRED` | `./waf-package` source/unit gates PASS; real package production remains blocked by build-host prerequisites |

## Runtime and persistence truth

- Coraza v3.7.0 is authoritative for WAF decisions.
- VectorScan/libhs is optional acceleration and must fail safe to Coraza.
- PKCS#11/HSM support is optional and fail-closed; SoftHSM and real-vendor
  qualification remain separate evidence classes.
- Current WAF persistence is filesystem-based under `/etc/waf`,
  `/var/lib/waf-proxy`, and `/var/log/waf`.
- **PostgreSQL is not a current runtime dependency or supported persistence
  backend.** Do not invent `DATABASE_URL`, PostgreSQL migrations, or a database
  provisioning requirement in deployment instructions.
- The shipping admin console is the single authoritative UI: embedded `static/admin.html` plus `static/theme.css`. The obsolete experimental `web/` migration tree was removed during API-8 post-audit hardening.

## Canonical documents

| Document | Purpose |
|---|---|
| `README.md` | product overview and current release truth |
| `INSTALL.md` | production/package installation and operations |
| `DEVELOPMENT.md` | chronological engineering ledger |
| `DEVELOPMENT_ROADMAP.md` | implementation states, blockers, and next order |
| `AI_HANDOFF.md` | current architecture/state for another AI/session |
| `HANDOVER_STATUS.md` | concise human-readable checkpoint |
| `HANDOVER_PROMPT.md` | copy/paste prompt for a new development chat |
| `TESTING.md` | required test/gate policy |
| `TESTING_RESULTS.md` | executed evidence and deferred/blocked truth |
| `SOURCE_BASELINE_GATE_RESULT.md` | root source-buildability gate |
| `RELEASE_PROCESS.md` | release sequencing and artifact rules |
| `MANIFEST.md` | source/delivery file map |
| `patch.md` | implementation patch ledger |

## Package and distribution gate documents

- `DEB_PACKAGE_GATE_RESULT.md`
- `RPM_PACKAGE_GATE_RESULT.md`
- `PACKAGE_LIFECYCLE_GATE_RESULT.md`
- `CLEAN_HOST_DISTRIBUTION_GATE_RESULT.md`
- `PACKAGE_TOOL_GATE_RESULT.md`
- `PACKAGING_TOOL.md`

These documents are scoped evidence. Their PASS entries do not automatically
promote the Source Buildability Gate or overall release status.

## Component documentation

- `benchmark/README.md` — benchmark and performance-certification harness.
- `packaging/deb/README.md` and `packaging/deb/CRS-PROVISIONING.md` — DEB build
  and offline CRS provisioning.
- `packaging/rpm/README.md`, `packaging/rpm/CRS-PROVISIONING.md`, and
  `packaging/rpm/SELINUX.md` — RPM build, offline CRS, and SELinux boundary.
- `packaging/qualification/README.md` — upgrade/rollback qualification.
- `packaging/cleanhost/README.md` — clean-host distro acceptance.
- `qualification/README.md` and subdirectory READMEs — runtime, corpus, HSM,
  and performance qualification.

## Documentation maintenance rule

Every meaningful source/package/release change must update the relevant current
state in `AI_HANDOFF.md`, `DEVELOPMENT.md`, `DEVELOPMENT_ROADMAP.md`,
`TESTING.md`, `TESTING_RESULTS.md`, `MANIFEST.md`, and `patch.md`. Update
`README.md`, `INSTALL.md`, package gate files, and component READMEs whenever
operator behavior or that component's truth changes. Historical evidence may be
retained, but stale "next step" text must be marked historical or removed from
current handover files.

## OpenAI connector hardening — current state

- Status: `IMPLEMENTED_TESTING_DEFERRED`.
- Native OpenAI uses Responses API + strict Structured Outputs; OpenAI-compatible Chat Completions remains available.
- New credentials use `api_key_ref=env:NAME|file:/absolute/path`; legacy inline `api_key` is migration-only.
- Isolated provider/secret tests, race, vet, and 16/16 source contract checks PASS.
- Root Go 1.25 build/test remains BLOCKED; see `OPENAI_INTEGRATION_GATE_RESULT.md`.


## API Security Roadmap

See `API_SECURITY_ROADMAP.md` for the planned API-aware WAF evolution slices.

## API Security implementation documents — current

- `API_SECURITY_ROADMAP.md` — API-1 through API-8 product sequence and current statuses.
- `API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md` — canonical detailed slice blueprint.
- `API3_OPENAPI_CONTRACT_IMPLEMENTATION.md` — current API-3 source architecture and security boundary.
- `API3_TEST_MATRIX.md` / `API3_ACCEPTANCE_CRITERIA.md` — API-3 final qualification plan.
- `API3_SOURCE_GATE_RESULT.md` — current executed API-3 source/static evidence.

- `API62_WORKFLOW_LEARNING.md` — API-6.2 Workflow Learning scope, architecture, privacy/cardinality and authority boundary.
- `API62_SOURCE_GATE_RESULT.md` — API-6.2 source-gate and blocked-environment evidence.

### API-6.3 Sequence Anomaly Detection

- `API63_SEQUENCE_ANOMALY_DETECTION.md` — anomaly semantics, maturity safeguards, privacy/resource/authority boundaries and next-slice truth.
- `API63_SOURCE_GATE_RESULT.md` — 45-check API-6.3 source gate plus retained prerequisite/static and blocked-environment evidence.


### API-6.4 Sequence Operations + Hardening

- `API64_SEQUENCE_OPERATIONS_HARDENING.md` — implementation boundary, controls, evidence privacy and console.
- `API64_SOURCE_GATE_RESULT.md` — 58-check source-gate result and qualification boundary.


## API-7.1 Object Locator Discovery checkpoint — 2026-09-24

API-7.1 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It adds bounded `ObjectLocator` discovery from API-1 normalized path parameters, API-2 typed path/query/body evidence, matched API-3 OpenAPI contracts, and explicit Reviewer-gated operator INCLUDE/SUPPRESS configuration. Locators are keyed by normalized API-1 operation ID plus location/field; raw object values are transient only and durable value evidence is bounded HMAC-SHA256 fingerprint data protected by a separate mode-0600 key. Client-supplied ownership/tenant headers are not authority, and GraphQL `variables.*` discovery is deferred to API-8.

API-7.1 has no identity/object relationship verdict, tenant-boundary verdict, `BOLA_CANDIDATE`, ownership verdict, BLOCK/DENY/403 path, or ENFORCE authority. OpenAI is absent from the locator authority path. State is bounded by global/per-operation/fingerprint/override caps, 30-day learned TTL, versioned restart validation, existing non-blocking observation-plane ingestion, immediate mutation persistence, RBAC and audit.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83 PASS** from API-1/2 through API-7.1; API-7.1 has **9 targeted test functions present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; root Go shape **107 files PASS**; package-builder **9/9 PASS**; changed-file gofmt, Admin JavaScript and primary shell syntax PASS. Canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain retrieval is unavailable. Next slice: **API-7.2 Identity/Object Relationship**. API-7.3/API-7.4 and API-8 remain `PLANNED`.

### API-7.1 current slice documents

- `API71_OBJECT_LOCATOR_DISCOVERY.md` — API-7.1 architecture, privacy/resource boundaries, admin surface and authority limits.
- `API71_SOURCE_GATE_RESULT.md` — exact-source/static evidence and blocked Go 1.25 qualification truth.

## API-7.2 Identity/Object Relationship

- `API72_IDENTITY_OBJECT_RELATIONSHIP.md` — implementation boundary, privacy model, async architecture, resource limits, persistence, operator visibility and non-authority semantics.
- `API72_SOURCE_GATE_RESULT.md` — API-7.2 100-check source gate, retained compatibility gates and deferred Go 1.25 runtime/race truth.
- `API72_TEST_SUMMARY.txt` — concise API-7.2 executed/deferred qualification summary used by source-artifact packaging.


## API-7.3 BOLA Detection checkpoint — 2026-09-24

API-7.3 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. The detector consumes only API-5 cryptographically verified identity pseudonyms, ACTIVE/non-suppressed API-7.1 keyed object locators/fingerprints, and API-7.2 relationship history. It emits bounded evidence-only candidates for `IDENTITY_OBJECT_DIVERGENCE`, `TENANT_OBJECT_DIVERGENCE`, and `OBJECT_ENUMERATION`. A novel object alone is not a candidate; cross-identity and cross-tenant evidence requires repeated historical baseline, while enumeration requires 20 recent distinct keyed objects under the same locator within 10 minutes.

Candidate state persists only pseudonymous/keyed evidence, is capped at 4,096 total / 256 per identity / 128 per object-locator, expires after seven days, is versioned/revalidated on restart, and is saved by the API security autosave/final-flush path. Detection runs inside the API-7.2 background processing plane before current relationship merge. Reviewer-only candidate/status reads are audited. There is no ownership verdict, tenant-boundary verdict, policy mutation API, `BLOCK`, `DENY`, request-path `403`, or `ENFORCE` authority; OpenAI is absent from the detector authority path.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100/110 PASS** from API-1/2 through API-7.3; API-7.3 has **9 targeted Go test functions present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; root Go source shape **111 files PASS**; package-builder **9/9 PASS**; changed Go `gofmt`, Admin embedded JavaScript and primary shell/Python syntax PASS. Canonical Go 1.25 `go mod tidy -diff`, root build, API-7.3 targeted tests and API-7.3 race tests remain `BLOCKED_ENVIRONMENT/NOT_RUN` because this host has Go 1.23.2 and external toolchain retrieval is unavailable. Next slice: **API-7.4 BOLA Policy/Evidence/Console**; API-8 remains `PLANNED`.


## API-7.4 BOLA Policy/Evidence/Console checkpoint — 2026-09-24

API-7.4 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It adds bounded evidence-routing policy with only `REVIEW` and `SUPPRESS`, structured `OPEN` / `ACKNOWLEDGED` / `DISMISSED` / `RESOLVED` review workflow, recurrence-driven reopen behavior, Reviewer RBAC/audit, restart-safe bounded persistence, and the complete BOLA evidence/policy console. Inferred API-7.3 BOLA candidates remain non-enforcing and are never deleted or converted into ownership truth by policy handling.

Primary API-7.4 files are `bola_policy_api74.go`, `bola_policy_api74_test.go`, `tools/tests/test-api74-source.py`, `API74_BOLA_POLICY_EVIDENCE_CONSOLE.md`, `API74_SOURCE_GATE_RESULT.md`, and `API74_TEST_SUMMARY.txt`, plus lifecycle/admin/persistence/console/build/CI integration. Exact-source evidence is API gates **69/47/46/72/33/56/45/58/83/100/110/156 PASS**, **10 API-7.4 targeted Go test functions present**, OpenAI source contract **16/16 PASS** plus isolated package tests, package-source PASS, root Go source shape **113 files PASS**, package-builder **9/9 PASS**, and gofmt/Admin-JS/shell/Python syntax PASS. Canonical Go 1.25 tidy/build/targeted/race qualification remains `BLOCKED_ENVIRONMENT/NOT_RUN`. API-8 GraphQL Security is the next `PLANNED` slice.

## API-8 GraphQL Security checkpoint — 2026-09-24

API-8 is implemented across parsing/normalization, SDL contract binding, deterministic complexity/field/mutation/subscription/introspection policy, Apollo persisted-query support, verified GraphQL-variable integration into API-7 evidence, and Reviewer-gated `LEARN` / `DETECT` / `ENFORCE` policy plus Admin Console. Any policy edit or bound contract content change returns the policy to `LEARN`; a referenced schema contract cannot be deleted. Only explicit deterministic GraphQL policy in `ENFORCE` may reject traffic. API-6/API-7 learned or inferred evidence and OpenAI cannot promote, mutate or bypass GraphQL enforcement.

Durable GraphQL state excludes raw query documents, literals, raw variable values, Authorization/Cookie/JWT data and unverified claims. SDL is reduced to a digest plus normalized topology; GraphQL object values use API-7 keyed fingerprints and API-5 verified identity only. State and parser resources are bounded, versioned, restart-revalidated, autosaved/final-flushed, and strict mutation APIs are Reviewer-gated and audited.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100/110/156/259 PASS** through API-8; **22 targeted API-8 Go test functions are present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; package-builder **9/9 PASS**; root Go source shape **115 files PASS**; changed API-8 Go files `gofmt`, Admin embedded JavaScript, relevant shell and Python syntax PASS. Canonical Go 1.25 `go mod tidy -diff`, root build/vet/test, API-8 targeted tests and race tests remain `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain retrieval is unavailable. API-8 remains `IMPLEMENTED_TESTING_DEFERRED`, not `TESTED` or `RELEASED`.

The documented API-security implementation roadmap is now complete through API-8. No API-9 is defined. Next gate: canonical Go 1.25 qualification of the exact source/artifact, followed by release promotion only if all required gates pass.


## API-8 post-audit hardening

- `API8_POST_AUDIT_HARDENING.md` — runtime correctness, Console exposure closure, debt cleanup and authority boundaries.
- `API8_POST_AUDIT_HARDENING_SOURCE_GATE_RESULT.md` — dependency-free 134-check hardening source gate.
- `API8_POST_AUDIT_HARDENING_TEST_SUMMARY.txt` — exact-source qualification summary and canonical Go blocker truth.

## 2026-09-25 — Production Correctness & Control-Plane Hardening

Current implementation baseline adds the post-audit production/control-plane hardening described in `PRODUCTION_CONTROL_PLANE_HARDENING.md`. Status remains **IMPLEMENTED_TESTING_DEFERRED**. Exact-source source gates pass through API-8 plus post-audit and production-hardening gates (`190/190` for the new hardening gate), but canonical Go 1.25 build/test/race is still BLOCKED_ENVIRONMENT / NOT_RUN. No API-9 is defined and API-6/API-7 learned/inferred signals retain no direct enforcement authority. The source artifact has no `.git` metadata, so source identity is the parent artifact SHA/manifests rather than Git branch/commit provenance.

## Documentation review — 2026-09-28

Every Markdown file in the source tree was reviewed for the duplication
consolidation. Current/canonical documents were synchronized to the 2026-09-28
source truth. Historical qualification/result documents intentionally retain
their original dated results; they carry repository review metadata and are not
current-state authority when they conflict with this index or the top current
canonical sections. `MARKDOWN_REVIEW_2026-09-28.md` records the complete file
classification.

New current documents: `CODE_DUPLICATION_REVIEW.md` and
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

- `DASHBOARD_CONNECTOR_R3.md` — current OWI-1.0 R3 connector architecture, controls and qualification truth.
- `DASHBOARD_CONNECTOR_R3_SOURCE_GATE_RESULT.md` — dependency-free R3 source-gate evidence.

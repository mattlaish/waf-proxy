> 2027-01-02: Deleted `tls_fingerprint.go` and `tls_fingerprint_test.go` (owner decision). The JA3/JA4-style helper was never called, and Go's `tls.ClientHelloInfo` lacks the extension list, so its IDs could not match public JA3/JA4 lists. Earlier entries mentioning these files are history. Browser-impersonation detection, if wanted later, needs complete ClientHello data.
> 2027-01-02 roadmap: `tls_fingerprint.go` deleted; no code items remain on the A-F list. Still NOT_RUN: lab drills (E04.2) and a real Signature Platform run; C1-C5 qualification remains.
> 2027-01-02: Owner decision: break-glass keeps marking notifications read or dismissed (route matrix finding 3, audited intent and outcome). Recorded in `CORE_A_C2_ROUTE_AUTHORIZATION_EVIDENCE.md` and `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`; no code change.
> 2027-01-02 roadmap: C2 owner confirmation received. Remaining code item: `tls_fingerprint.go` wire or delete. Lab drills (E04.2) and a real Signature Platform run NOT_RUN.
> 2027-01-02: A C2 side-effect review of global console actions (`CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`). Every action that takes effect immediately was read in source for what it changes beyond its target. One defect fixed: `POST /api/ai/unblock` with an empty site lifted the IP's block on every site, reported success when nothing was removed, and audited neither IP nor count; now a site and a valid IP are required, 404 when nothing was removed, audit `site=… ip=… removed=n` (the console always sent the site). Checked and recorded: the crawler only re-sends paths that already passed the WAF and reached the backend, is same-origin and GET only, and skips destructive-looking links by name; delivery tests only reach the active configured destination; notification actions are shared by design; ignore only restores observation; BOLA and locator controls never block. Test: `TestCoreOperationalActionsAdmitted` extended (two-site block, refusals, audit detail); mutation (unblock ignores site) caught. Left open: owner confirmation of break-glass notification read/dismiss; no rate limit on the AI connector test.
> 2027-01-02 roadmap: C2 side-effect review done (one defect fixed; break-glass notification admission awaits owner confirmation). Remaining code item: `tls_fingerprint.go` wire or delete. Lab drills (E04.2) and a real Signature Platform run NOT_RUN.
> 2027-01-02: Signature Platform step 3 (`platform_readback.go`; owner decision: both checks). New `waf-proxy platform-readback -dir <step 2 directory> -phase approved|rolled-back -admin <console> -target <test site>` with a console session in `WAF_ADMIN_SESSION`. Two independent checks: (1) the running snapshot read from Policy Review is exactly the approved candidate with the `update` rule version, or after the console rollback exactly the previous rules with the `rollback` rule version; (2) the package's test requests are sent to the test site with a unique query marker, and the console's recent matches show the rule firing for MATCH cases only, or never after rollback. If the recent-match list no longer reaches back to a request, or a MATCH case gets 403, the result is INCONCLUSIVE. The rolled-back run gives `rollback_verification` PASS only with a passing approved readback of the same handoff; `platform-content -rollback-evidence <dir>` reports it as ROLLBACK_VERIFICATION for the same site, package version and rule. The step 2 handoff now records each sample's expected result. Policy Review's rule-snapshot block is now `policyReviewRuleBases`, shared with the test console. Tests: `platform_readback_test.go` with the real engine; 4 mutations caught. Real-binary run: approved and rolled-back states (built with the real `wafqualify compare`) on a TLS console with a local reviewer session, both readbacks PASS, rollback_verification PASS, a bad session refused with 401, no token in output. Not run: the console approve and rollback clicks themselves (the states were loaded by restart), and a run with a real Signature Platform package.
> 2027-01-02 roadmap: Signature Platform steps 1-3 done in code; a run with a real platform package on a real test site is NOT_RUN. Remaining code items: C2 side-effect review of global console actions; `tls_fingerprint.go` wire or delete. Lab drills (E04.2) NOT_RUN.
> 2027-01-02: Signature Platform step 2 (`platform_review.go`, `platform_content.go`). `waf-proxy platform-content ... -review-out <new directory>` prepares a verified, replayed rule for the existing policy review: active rules, a candidate bundle (the site's bundle plus one marked log-only block for the signature at the end of the entry file, replacing an earlier version, refused if the rule id is used elsewhere), effective site directives, a `wafqualify` corpus from the package's test requests, and `handoff.json` with every SHA-256, the exact `wafqualify compare` command and the console steps. Files are written only when the replay fully passed and the site uses a rule bundle. The comparison report comes from the existing `wafqualify compare`, and the change goes through the existing console rule-version panel and second-person approval; the command submits and approves nothing. Tests: `platform_review_test.go`, including an end-to-end test that builds `wafqualify`, runs the printed command and passes the result through `validRuleVersion` and `reviewRuleChanges`. Mutations caught: replay gate removed; earlier block not replaced. The uploaded `platform_rollout.go` was not ported (it trusts caller-supplied canary, readback and rollback values). Remaining: step 3 (readback and proven rollback on one test site).
> 2027-01-02 roadmap: Signature Platform step 2 done. Remaining code items: Signature Platform step 3; C2 side-effect review of global console actions; `tls_fingerprint.go` wire or delete. Lab drills (E04.2) NOT_RUN.
> 2027-01-02: Hard I/O bounds on shutdown (`server_shutdown.go`, `main.go`). The whole stop now works to one deadline, 26 s after the signal, inside the unit's `TimeoutStopSec=30`. Before, the 20 s limit started only after the drain delay, and `WAF_DRAIN_SECONDS` had no cap, so a long drain could run into SIGKILL. The drain delay is now shortened (with a warning) when it would leave the later steps less than 15 s. The steps that waited without any limit (dashboard final persistence, runtime close, and the observation, sequence, GraphQL, object relationship and match log drains) now run under the deadline; a step that times out is recorded and the process exits with status 1 ("retained state requires review"), as the existing bounded waits already did. A watchdog forces exit status 1 at deadline + 2 s, so no blocked step keeps the process alive until SIGKILL. Tests: `server_shutdown_bounds_test.go` (plan and unit timeout agree, bounded step returns or times out, watchdog exits and can be disarmed, source check that every blocking stop in the sequence is bounded; adding an unbounded drain back fails it). Not tested: a real stuck disk or power loss (qualification).
> 2027-01-02 roadmap: shutdown I/O bounds done; A C3/C5 code items closed (qualification remains). Remaining code items: Signature Platform step 2; C2 side-effect review of global console actions; `tls_fingerprint.go` wire or delete. Lab drills (E04.2) NOT_RUN.
> 2027-01-02: Cross-store consistency of the API stores, by evidence (owner decision: prove mixed sets are safe rather than make the periodic save atomic). A crash during the periodic save leaves the 11 API store files from different saves. New `TestAPIStateMixedSetsLoadAndRecover` restarts from old/new mixes of two real generations (the newer adds operations and decisions, an issuer, a sequence mode, an imported contract and a GraphQL policy that refer to the newer operation): every mix loads, keeps every decision (held until its operation is seen), saves again without fencing a store and settles the manifest. All 2,048 mixes passed once (`WAF_API_STATE_EXHAUSTIVE=1`); CI runs the crash-order mixes, single swaps and a fixed sample (240). Startup now shows a mixed set in the admin status (`api_state_startup`) and audit (`api_state.mixed_set_detected`, file names only) instead of only a log line. The periodic save's store list is now one function (`apiStateSaveItems`) shared with the test. Limits: positive schema, object relationships and BOLA candidates are unchanged between the two generations. Remaining A C3/C5 code item: hard I/O bounds on shutdown. See `CORE_A_C5_STATE_PRESERVATION_MATRIX.md`.
> 2027-01-02 roadmap: "atomic cross-store snapshot and restore" closed by evidence (owner decision). Remaining code items: hard I/O bounds on shutdown; Signature Platform step 2; C2 side-effect review of global console actions; `tls_fingerprint.go` wire or delete. Lab drills (E04.2) NOT_RUN.
> 2027-01-01: Signature Platform integration, step 1 of 3, ported from the uploaded `waf-proxy-main-es4a.zip` (built on 81fe9b6) onto this branch. `waf-proxy platform-content` (`platform_content.go`, hook in `main.go`) verifies one signed package with a pinned signer, compiles it to a log-only rule, replays its test set in memory with one site's current rules and, only with `-submit`, sends the results. On demand only; no configuration, rule, listener or live-traffic change. Rule ids 870000000-880000000 are reserved. `internal/rulebundle` also accepts `SecCollectionTimeout` (Coraza ignores it), so a CRS 4 site that kept an old setup file is capturable. Review fixes: `platformCompile` now re-checks the signature id, version, method and path itself and returns an error (it relied on the caller before); the unused `platform_rollout.go` (self-asserted rollout flags with an unkeyed hash called a seal) was not ported. Not changed, owner decision open: a signed `expires_at: null` means no expiry, and the platform's real package sends `null`, so requiring an expiry would refuse every real package. Not done: step 2 (hand the change to policy review) and step 3 (readback and rollback); no evidence from a real installed WAF yet. Step 2 note: ids are a hash of the signature id reduced to 10 million values, so several live platform rules can collide. See `PLATFORM_INTEGRATION.md`.
> 2027-01-01 roadmap: Signature Platform step 1 of 3 done (validation only). Next: step 2, hand the rule to Policy Review (needs owner approval; resolve rule-id collisions and the expiry policy first); step 3, readback and proven rollback on one test site.
> 2027-01-01: HA shared TLS session-ticket keys and two-phase policy commit (owner decisions). On an HA pair with typed peer transactions and no `WAF_TLS_SESSION_TICKET_SECRET`, the active node generates a random ticket key per 24-hour epoch (7 kept, persisted 0600 in `config.json.tls-ticket-ring.json`) and the standby copies the ring over the pinned peer lane on each heartbeat, so TLS sessions resume across failover and restart; certificate private keys stay per node, and the standby reports sites whose loaded certificate differs (`ha_ticket_sync.go`). Before committing a replicating reviewed change, the active node asks the standby to prepare the exact transaction (`PUT /api/ha/peer-config?prepare=1`, `ha_peer_prepare.go`); if the standby is down, out of date or refuses, nothing is applied on either node and the operator resubmits (409). A failure after a successful prepare still goes through the existing retry and rejoin. Audit and alert outbox stay per node (owner decision kept). See `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`.
> 2027-01-01 roadmap: F items "coordinated cross-node policy commit" and "session-ticket secret provisioning and rotation" done. Remaining F code: atomic cross-store snapshot/restore and shutdown I/O bounds (A C3/C5); node-local API governance store replication beyond the settings/decision sync already done. Audit/outbox replication stays out of scope by owner decision. Lab drills (E04.2) still NOT_RUN.
> 2026-12-31: Console settings coverage. The console's general Apply no longer sends a direct `PUT /api/config` (the server always refused it); it saves the draft and prepares one exact Policy Review proposal per changed scope, in order site inventory, topology, profiles, routing, runtime settings, service settings, policy, then opens Policy Review. New reviewed scope `service_settings` (`core_review_service.go`) covers every setting that had no reviewed path: global `rules` and `request_body_limit`, trusted proxies, L7 abuse, CIDR policy, AI, notifications (except `durable_ingress`, still under runtime settings), syslog, HSM, TLS and vector acceleration, HA, and per-site AI mode, management address, HSM key provider and login CAPTCHA. It is administrator-only, isolated from other scopes, and refused while any temporary exception exists. Secrets appear only as fingerprints in `secret_fingerprints`: an active fingerprint keeps the value, a saved draft's fingerprint takes the new value from the draft, empty clears it; the candidate digest binds the exact bytes and secrets never reach the review journal. HA limits: HA values change only while HA is off; while it is on, the only change is turning it off; on a node with config sync no service change is accepted (the server refuses every local apply under sync); turning HA on with config sync, startup admission flags and the upload scanner binding stay startup-configuration steps (upload binding is an owner decision). `GET /api/policy-review` adds `draft_projection`; a draft whose edits produced an applied change stays current for its remaining groups. Console forms added: global rules file and default body limit, AI workers and queue size, HA node identity, peer pin and peer transactions, backend CRL URLs and refresh, a login CAPTCHA form that saves to a chosen site, and a read-only upload scanner binding panel. Notification saves now carry `durable_ingress` instead of dropping it. HA TOTP sync now matches accounts by username when IDs differ (snapshots carry an account-name map that is never persisted).
> 2026-12-28: final-v15 merged onto the branch with fixes. HA TOTP sync now has a direction rule: the active node accepts from the standby only a higher replay step and recovery codes spent in the same generation; enrollment, rotation, reset and disable flow active to standby only, so a standby cannot switch off a factor on the node serving logins. A synced secret sealed with a different `WAF_TOTP_ENCRYPTION_KEY` is still adopted (TOTP stays required; login on that node fails closed with decrypt_failed) and the mismatch is logged and audited (`ha.totp.key_mismatch`); a plaintext peer secret is sealed with the local key. The API state manifest is no longer refreshed by single-file writes while an autosave cycle is unsettled (started or failed), so a half-written save is detected again; a clean cycle rewrites it. Console TOTP buttons now ask for the password and, where TOTP is on, a current or recovery code, and enrollment confirms a 6-digit code before activation. Tracked `tools/__pycache__` files removed and ignored. `tls_fingerprint.go` from v15 is included but not wired. TOTP account IDs differ between nodes unless both were set up from the same `config.json`; sync only matches identical account IDs.
> 2026-12-27: CAPTCHA lockout fixes (`captcha_limits.go`). Limits now count an IPv6 client by its /64 (not each address) and an IPv4 client by its address, with an extra shared IPv4 /24 budget (60 verifies/min, 256 active solutions, and a request trigger at 8x the per-client value). Full tables (verify limiter, trigger counter, used-challenge cache) now drop their oldest entries instead of refusing every new visitor, so many addresses can no longer lock real visitors out; an evicted, unexpired challenge could be accepted once more, which only yields a pass cookie (cost: one proof-of-work). Pass cookies are bound to the client key, so IPv6 privacy-address rotation inside a /64 keeps them; existing cookies (v1 binding) are re-challenged once. The global 50/s Google verify cap is unchanged.
> 2026-12-27: TOTP account endpoints hardened after the final-v12 review (`admin_totp.go`). Enroll, disable and recovery-code reset now require the account password plus, when TOTP is on, a current code or an unused recovery code; a session token alone can no longer change the second factor (it could disable TOTP in v12). Failed proofs count against the login limiter. Enrollment is two-step: `POST /api/users/totp/enroll` returns a pending secret (10 min, memory only) and `POST /api/users/totp/confirm` with a valid code activates it and issues recovery codes. TOTP required by `config.json` (`totp_enabled`) cannot be disabled through the API except with the break-glass bearer. A final-v11 `totp-recovery-state.json` is re-keyed by account ID so consumed codes stay consumed. Scope: TOTP state is node-local, like local accounts (HA keeps each node's users); it lives in `/etc/waf/totp-recovery-state.json`, which the offline backup image includes. No console UI yet (API only).
> 2026-12-25: golang.org/x/net v0.60.0 → v0.64.0 (with the minimum x/sync v0.25.0 and x/text v0.44.0 it requires) clears GO-2026-6860, -6866, -7051, -7052. govulncheck on go1.26.12 now reports no findings at all. `release-evidence/` SBOMs record an earlier release build and are not regenerated here.
> 2026-12-25: Go toolchain pin moved from 1.26.9 to 1.26.12 (go.mod, CI, scan script, scanner parser, release evidence). govulncheck found 7 called Go standard-library vulnerabilities in 1.26.9 (crypto/x509, net/http, mime/multipart; GO-2026-6809, -6859, -7037, -7039, -7049, -7051, -7052), all fixed in 1.26.12. The CI scan had hidden them: `tools/govuln_result.py` rejected govulncheck v1.9.0's `SBOM` message. Scan now PASS with no symbol findings; golang.org/x/net v0.60.0 still has 4 module-level advisories (fixed in v0.64.0, not called). The committed `waf-proxy` binary is untracked and ignored. Console browser fixtures updated to the current console (40/40). Earlier entries that say Go 1.26.9 record what ran then.
> 2026-12-25: HA audit and alerts: on an HA node, audit records and alerts (outbox, webhook, Slack, SIEM export, syslog) now carry the node ID so a merged SIEM view shows the source node. Standalone records are unchanged. Drain the alert outbox before rolling an HA node back to an older build.
> 2026-12-25: HA step 3 (part 2, step 3 complete): endpoint ignore/reclassify, imported API contracts (the standby rematches against its own traffic) and schema review approvals (applied only to a candidate of the same reviewed shape, else held) now sync from the active node. Decisions about endpoints the standby has not seen are held until its traffic shows them.
> 2026-12-25: HA step 3 (part 1): object locator overrides, sequence modes and exceptions, and BOLA rules and reviews now sync from the active node; decisions about things the standby has not seen wait until they appear. Operation decisions, contracts and schema reviews remain.
> 2026-12-25: HA step 2: identity, GraphQL and positive schema settings are now edited on the active node and pulled by the standby on each heartbeat (settings only; observations stay per node). See `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`.
> 2026-12-23: HA handover step 1: the failover tool runs `waf-proxy -ha-claim-active /etc/waf/config.json` on the node taking over; epoch fencing makes the former active node step down and refuses stale senders. Config now changes on whichever node is active and syncs to the standby (all existing lanes). See `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`.
> 2026-12-23: HA replication design agreed in principle (`HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`): active role set by the failover tool and fenced by epoch, API authoring stores over a store lane, decisions on learned data later; audit and alerts stay per node. Not yet implemented.
> 2026-12-23: Backup now lists certificate, key and secret files stored outside the backup roots with their fingerprints, and restore staging refuses until that exact list is acknowledged (`--external-files-provided`, owner decision). See `CORE_A_C5_STATE_PRESERVATION_MATRIX.md`.
> 2026-12-23: A C5 state preservation matrix (`CORE_A_C5_STATE_PRESERVATION_MATRIX.md`) with two tests that keep the backup in step with the code (service write paths inside backup roots; backup tool tracks every API state file). Owner decision open on certificates and keys stored outside `/etc/waf`.
> 2026-12-23: A C3 crash recovery is now tested end to end for all 9 managed API stores (identity, GraphQL, positive schema, schema review, contract import, operations, object locators, sequence, BOLA investigation) at every crash point plus orphan intents.
> 2026-12-23: A C3 crash-recovery harness now covers five store families end to end (identity, GraphQL, positive schema, schema review, contract import); BOLA investigation and the three observation stores remain.
> 2026-12-23: A C3: crash-and-restart recovery tested end to end for the identity and GraphQL stores at every crash point, plus orphan intents (`CORE_A_C3_CRASH_RECOVERY_EVIDENCE.md`).
> 2026-12-23: A C4 event durability: producer → admission → persistence → outcome inventory and failure-path tests (`CORE_A_C4_EVENT_DURABILITY_EVIDENCE.md`). No silent loss or false durability claim found; remaining items are external.
> 2026-12-23: Upload scanning OFF now means no scanning at any time (owner decision). The startup hold that took a hand-configured OFF site down (503 for every request) is removed; reviewed OFF/ENFORCE switches keep their brief drain.
> 2026-12-23: Six console buttons work again (owner decision). Scan linked pages, clear discovered pages, clear learning state, AI connection test and AI unblock are admitted by the review fence with their role checks and audit; applying an alert suggestion now goes through Policy Review.
> 2026-12-22: HA dispatch now retries automatically (owner decision): bounded, about one minute (2/5/10/20/30 s), status-check before every resend, then manual resume as before (`core_ha_peer_retry.go`, tested two-node).
> 2026-12-22: A C2: a site-scoped reviewer is proven refused on every global route and site-bound on every scoped route (real TLS, real runtime), and a generated operation catalogue (`CORE_A_C2_OPERATION_CATALOGUE.md`) guards console/fence consistency. Open owner decision: six console actions the server refuses for everyone (crawl, sitemap clear, learn clear, AI test, AI unblock, notification apply).
> 2026-12-22: All eight HA peer lanes now run over the wire between two real nodes (`core_ha_two_node_lanes_test.go`). Finding: a node that starts with a locally configured upload OFF policy refuses uploads to that site, and no reviewed change can release it (owner decision). See `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`.
> 2026-12-22: Owner approved the E04.2 recovery targets and drill thresholds unchanged (`qualification/e04.2/RECOVERY_TARGETS.md`, `thresholds.APPROVED.json`): RTO ≤ 30 s node/host loss, ≤ 10 s process restart, ≤ 1 s certificate rotation; RPO 0 for confirmed policy; ≤ 60 s single-node events; no attack leaks. The drill campaign is still unapproved and the drills are NOT_RUN.
> 2026-12-22: Imported-document review complete. All 149 previously unreviewed documents were read in full, classified and marked; non-current ones carry a banner, and stale points are recorded in `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`. The markdown review gate now passes. Owner decisions: break-glass notification actions kept; recovery targets in `qualification/e04.2/RECOVERY_TARGETS.md`.
> 2026-12-22: In-process two-node HA publication test added (`core_ha_two_node_test.go`): two real nodes over real TLS publish a reviewed change end to end. Finding: each change is dispatched once with no automatic retry. See `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`.
> 2026-12-22: HA lane 8. Upload scanning is allowed on HA with typed peer transactions. Each node scans with its own ClamAV; only the reviewed per-site upload policy replicates, and in-flight uploads on a failed node must be retried. See `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`.
> 2026-12-22: HA lane 7. Reviewed timeout and passive-discovery changes now replicate to the HA peer (durable ingress stays standalone-only). See `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`.

---

> 2026-12-22: A–F pass. Package tests now executed and passing (A 139, B 26, C 38, D 28, E 2 plus waffleet, F 24); reviewed routes check named identity before parsing; HA gate checks the real reviewed publication order; 26/27 gates. A–F still PARTIAL. See `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`.

---

> 2026-12-22: E07.2 offline-maintenance tests 41/41 (real target binary, root + `waf` user, CI updated). Package A: 139/139 core tests pass, plus a new 198-route authorization matrix test with 3 findings (`CORE_A_C2_ROUTE_AUTHORIZATION_EVIDENCE.md`). C1–C5 still OPEN.

---

> 2026-12-22: E04.2 HA failure drills started (owner instruction). Drill tooling `cmd/wafdrill` and `tools/e042_restore_verify.py`, plus method and templates in `qualification/e04.2/`. Tooling tests pass; no drill has run on a real lab. Ledger 37 PARTIAL / 0 PLANNED / 0 accepted. See `E04.2_IMPLEMENTATION_FIRST.md`.

---

# R33 — Reviewed equivalent referenced custom-profile retirement (2026-12-16 Asia/Taipei)

Exact immediate parent `6ae4684430f5167eb34ca0a23dc3acf69e7a41ddc0a6187caf9bfd3d2a931219`. Same unfinished R33 worktree; no new version, phase, Slice, Gate or engine. Gemini paused; independent E and Option A unchanged.

## Actual C1/C2 / E01.2/E05.2/E05.3 server implementation

- `core_profile_inventory.go`: existing reviewed custom profile inventory admits retirement of one referenced custom profile only when every existing exact derived page row explicitly selects the same already retained, unchanged equivalent custom profile. Only profile name/label/description may differ between the two catalog entries; mode, PL (including inherited PL), relaxed families and all other fields must match exactly. Both profiles must satisfy existing reviewed profile validation. All affected rows must be exact prior/next derived rows at the same literal path and index, with a maximum of 128; the original full sites projection comparison preserves all unrelated rows. No creation or tuning in the same operation, no implicit migration, no active rule/mode/exception change, no new role, route, schema or engine. Built-ins, HA-enabled configurations, temporary exceptions, drifted rows, incomplete or mixed replacements and incompatible settings remain refused. Existing Admin-only classification, review, config validation, version, audit and transaction flow retained. This is API reviewed-projection functionality, not a new WebGUI workflow. Existing stored profile name/source/note change for the selected rows; runtime equivalence and historical rollback compatibility are not qualified. No independent C3 recovery behavior added.
- `core_convergence_policy_lifecycle_test.go`: one appended deferred test method covers equivalent retirement, detached predecessor preservation, missing reference, changed tuning/path, HA and drifted row; NOT_RUN. All prior tests retained.

All C1–C5 remain OPEN; 0/5 source closure, 7/10 limited original API Security mutation patterns unchanged, PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED. Full C1 policy and issuer lifecycle, C2 operation catalogue, C3 recovery, C4 producer durability, C5 custody/semantic migration remain OPEN. Original 37 Slices, 87 Gates, three Owner Decisions, Option A, independent E retained; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Original Part02–06 and outer checksums missing; expired predecessor TLS decision OPEN. No tests, syntax checks, compilation, build, CI, installation, migration, deployment, merge or E04.2 performed. Merge HOLD / Production NO-GO; all release flags false. Current authority remains HANDOVER_STATUS.md, DEVELOPMENT_ROADMAP.md and handover/37-Slice-Status-Ledger.csv. Earlier entries retained as history.

---

# R33 — Existing named GraphQL LEARN lifecycle (2026-12-16 Asia/Taipei)

Exact immediate parent `1dd61a53ab90d58dd3217250732ec3898532ea1f008ba8d6c4cc120024820945`. Same unfinished R33 worktree; no new version, phase, Slice, Gate or engine. Gemini paused; independent E and Option A unchanged.

## Actual C1 / E02.1 server implementation

- `core_graphql_authoring.go`: continue the original named advisory policy edit lifecycle after a DETECT edit has returned the existing named policy to LEARN. The existing reviewed GraphQL policy handler admits an explicit `edit_learn` maintenance operation only for a currently existing named LEARN policy under an unchanged ENFORCE fallback. The exact target and endpoint, current site binding, existing named global MFA Admin, required policy reason, exact preview base/input, Apply and Store locks, existing authorization rechecks, detached candidate and existing audit/Reserved/Published/Recovery are retained. No create, rename, fallback edit, ENFORCE edit, direct promotion or new route, role or network authority. The existing named isolation comparison retains all sibling policy rows, contracts and the complete enforced fallback row; the selected policy remains LEARN. Existing `edit_detect` and ordinary authoring constraints retained. No WebGUI change; this is an existing API maintenance operation, not a browser workflow. No change to runtime enforcement selection. Existing marker schema/version retained, with a distinct `policy_edit_learn` kind recognized by the existing pending validator used by offline package decoding; older readers may refuse an unresolved marker of this kind. No downgrade or migration qualification.
- `core_graphql_named_advisory_test.go`: one additional deferred test definition for the detached LEARN edit, exact sibling/fallback isolation, source nonmutation, changed identity and wrong predecessor mode. NOT_RUN. Historical tests retained. No tests, syntax checks, compilation, build, CI, installation, migration, deployment, merge or E04.2 executed.

This is a bounded C1 lifecycle capability, not C1 closure, not complete C2 management equivalence, and not new C3 recovery behavior. No new C2/C3 transaction authority; C4/C5 untouched. Full original policy and issuer lifecycle, C2 management operation catalogue, C3 transaction/recovery evidence, C4 producer durability and C5 custody/migration remain OPEN. Actual browser, HTTP, runtime, external trust and native recovery unqualified. Existing 7/10 limited API Security mutation patterns unchanged. C1–C5 OPEN; 0/5 source closure; PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED. Original 37 Slices / 87 Gates / three Owner Decisions / Option A retained; 36 PARTIAL / 1 PLANNED / 0 accepted; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Original Part02–06 and outer checksums missing; expired predecessor TLS decision OPEN. Merge HOLD / Production NO-GO; all release flags false. Current authority remains HANDOVER_STATUS.md, DEVELOPMENT_ROADMAP.md and handover/37-Slice-Status-Ledger.csv. Historical entries unchanged.

---

# R33 — Existing policy and custom profile inventory authoring (2026-12-16 Asia/Taipei)

Exact immediate parent `c17c861c23467ba5cc0225767a28bd500c30b585f65a31d9d2dccbb05e8747a1`. Same unfinished R33 worktree; no new version, phase, Slice, Gate or engine. Gemini paused; independent E and Option A unchanged.

## C1/C2 / E01.2/E05.2/E05.3 actual source change

- `static/admin.html`: existing Policy Review now has graphical candidate preparation for an isolated exact named-policy clone (name only), retirement of an observed unbound policy, creation of a new strict custom profile (On, explicit PL 1–4, no relaxed families), and retirement of an observed unreferenced non-built-in profile. Uses the complete loaded active projection, preserves unrelated rows and ordering, refuses pending proposals, dirty local candidates and emergency mode; does not send a request or publish on preparation. Existing separate Prepare policy version and explicit Apply remain authoritative. Local checks are only advisory; the original server `validateReviewedPolicyInventory`, `applyReviewedProfiles`, policy candidate, authority, journal, dependency and HA restrictions remain unmodified. No new direct management route or authority, no changes to enforcement, site bindings, existing profile rules, issuer trust or stored formats. The view binds loaded projection to the existing named actor and bearer session; mismatched refresh response is refused, authentication gate clears local selection, and new controls require current view, global admin and healthy observed journal. Existing policy mutation button also refuses a different observed session. Existing API authentication/authorization is unchanged.
- This is usable authoring for already-admitted finite lifecycle variants, not new server lifecycle authority. Server can still refuse based on current dependencies, HA, state or unsupported configuration. No proof of runtime availability, actual protection effectiveness or browser compatibility. Existing raw projection authoring remains. No referenced profile update, site rebind, issuer rotation/refresh, or external authority implemented this round. C3 uses existing transaction path but no new transaction/recovery logic. C4/C5 untouched. No tests added or executed; no syntax check, compile, build, CI, deployment, migration, installation, merge or E04.2.

C1–C5 remain OPEN, C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED, 0/5 source closure, 7/10 limited original API Security mutation patterns unchanged. All original 37 Slices / 87 Gates / three Owner Decisions retained; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Original Part02–06 and outer checksums missing; expired predecessor TLS decision OPEN. Full C1 lifecycle, C2 management equivalence, C3 transaction/journal/recovery, C4 durability and C5 custody/migration remain OPEN. Merge HOLD; Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Current authority remains HANDOVER_STATUS.md, DEVELOPMENT_ROADMAP.md and handover/37-Slice-Status-Ledger.csv. Historical entries unchanged.

---

# R33 — Existing account proposal inspection and withdrawal (2026-12-16 Asia/Taipei)

Exact immediate parent `217b9caca1d90e7221de0697027218cb12891f7e1e576469df82c4f205009bc2`. Same cumulative R33 unfinished worktree; no new version, phase, Slice, Gate or management engine. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`; Gemini paused; independent E unchanged.

## Actual C2/C3 / E05.1/E05.3 product implementation

- `admin.go`, `core_local_account_review.go`: GET on the existing `/api/users/decision` path exposes only the existing redacted account proposal response to the original currently authorized named global actor and exact original session, under the existing Apply mutex and existing `accountReviewAuthority` and `policyReview.check` expiry checks. It refuses query selectors, other methods, invalid proposal identity or target, expired/nonpending proposals and changed session/authority. Nonmatching or unavailable proposals are indistinguishable in the response. No new path, role, candidate, store, journal format or mutation authority. No password/verifier, full config, token or other actor proposal is returned. This is an in-memory observation, not retained-journal proof. Existing POST withdraw still requires exact version/target, author/session, live authority, original persisted proposal and Audit/journal disposition. No new apply, uncertain-outcome reconciliation, automatic retry or replay.
- `static/admin.html`: Accounts panel can explicitly inspect the current session's pending proposal after a lost response and withdraw that exact proposal using the original POST decision. Redacted metadata is rendered as text. Selection is cleared on inspection, account operation, session/identity change, logout and view navigation; responses and confirmation are bound to the selected session/view/epoch. No automatic withdrawal or retry. Existing interactive account prepare/decision flow does not adopt a stale session/view response and requires exact withdrawal response before reporting withdrawal. Unavailable/uncertain outcomes direct operator to inspect, never infer applied/not applied from absence. This addresses an actual missing management operation workflow, not cross-restart recovery. Existing server mutation logic unchanged.

## Limits and original remaining work

C2/C3 PARTIAL: this resolves one same-session account-proposal operator workflow, not all account management or transaction/recovery. A lost session, restart, expired/nonpending proposal, unavailable journal, uncertain apply or missing evidence still requires existing disposition/independent review; this feature cannot reconstruct or clear those states. No C1, C4 or C5 product changes this turn. Original 7/10 limited API Security mutation patterns unchanged. C1 policy/issuer lifecycle, C2 full management equivalence, C3 complete transaction/journal/recovery, C4 producer durability and C5 full custody/semantic migration remain OPEN. Prior C5 semantic migration and C4 delivery observations unchanged. No new test definitions or product tests, syntax checks, compilation, build, CI, execution, deployment, migration, installation, merge or E04.2. Artifact integrity only.

Original 37 Slices / 87 Gates / Option A / three Owner Decisions unchanged; 36 PARTIAL / 1 PLANNED / 0 ACCEPTED; C1–C5 OPEN; C2–C5 source closure 0/4; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Original Part02–06 and outer checksums missing; expired predecessor TLS decision OPEN. Merge HOLD / Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. Current status authority remains HANDOVER_STATUS.md, DEVELOPMENT_ROADMAP.md and handover/37-Slice-Status-Ledger.csv. Earlier records retained as history, not acceptance.

---

# R33 — Existing C4 / E06.2 independent delivery observations (2026-12-16 Asia/Taipei)

Exact immediate parent `2d5cfcdbc82b9adb5e5e6c13fb4e998fe6216544f85227ce80525a747fcf2ac5`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Same R33 cumulative development worktree; no new version, phase, Slice, Gate or engine. Gemini paused; independent E unchanged.

## Actual implementation

- `siem_receipt.go`: existing read-only Syslog diagnostic projection now includes the already-maintained shutdown-discarded volatile line count and ingress-closed observation. No new counter, transport, queue, persisted format, sender, receipt or authorization. Existing API response is additive (two JSON fields); absent engine remains unavailable; these are non-atomic process-local observations, not durable loss accounting.
- `static/admin.html`: existing Audit Search and Notification/Syslog setup health now present separate initial offers, asynchronous worker outcomes, local committed Outbox, retained receiver assertions and independent Syslog transport observations. An unavailable webhook Outbox no longer suppresses the independent Syslog view, nor displays durable totals from an unobserved snapshot. Missing or non-safely-representable counts display unknown; no inferred receipt, no sum of overlapping loss counts. Pending/terminal rows remain limited to existing Event/Incident filters and ready snapshots. History admission has its own panel. Existing setup polling skips overlapping same-session requests; account/token/tab changes and failed observations clear or refuse stale rendering. Uses textContent and existing endpoints; no extra requests, management permissions, new export or mutation. Existing correlation-only and scope checks unchanged. No browser/runtime validation performed.
- `enterprise_e062_privacy_test.go`: one deferred source test definition covers the existing Syslog shutdown observation projection with synthetic process-local values and unavailable engine. NOT_RUN. No test process or transport invoked.

## Remaining original obligations

C1–C5 remain OPEN. C4/E06.2 operational diagnostic presentation advanced, not complete producer coverage, durable cross-restart event-loss ledger, external receiver proof or native performance/RPO. No C1, C2, C3 or C5 product changes this turn. Prior C5/E07.2 explicit legacy operation identity migration retained unchanged. C2 limited admission 7/10; full management equivalence and transaction recovery remain OPEN. C5 full custody and semantic migration remain OPEN. Original E06.2 bounded Standard Syslog scope and E06.3 local ticket scope retained. Current status authority remains HANDOVER_STATUS.md, DEVELOPMENT_ROADMAP.md and handover/37-Slice-Status-Ledger.csv; previous snapshots are history, not acceptance.

Original 37 Slices / 87 Gates / Option A / three Owner Decisions unchanged; 36 PARTIAL / 1 PLANNED / 0 ACCEPTED; C2–C5 source closure 0/4; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Original Part02–06 and outer checksums missing; expired predecessor TLS decision OPEN. Merge HOLD / Production NO-GO; all release flags false. No product tests, syntax checks, compilation, build, CI, execution, deployment, migration, installation, merge or E04.2. Artifact integrity only. Historical text below preserved.

---

# R33 — Original C5 / E07.2 legacy API operation semantic migration (2026-12-16 Asia/Taipei)

Exact immediate parent `31d7feeb2d60ee2aa49869db828e15e42a05c6941a65bfe24cd40de5cd4e20b5`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Development continues in ChatGPT under the owner's existing 37-slice implementation-first scope. Gemini remains paused; independent E unchanged. This is an unsealed cumulative worktree, not a new numbered version, stage, promoted candidate or release.

## Actual product implementation

- C5 / E07.2: existing `tools/waf_offline_maintenance.py` now supports explicit `--materialize-operation-identity` on its existing `api-schema-plan`, `api-schema-migrate`, `api-schema-inspect` and `api-schema-recover` commands. The bounded converter `migrate_legacy_operation_identity_bytes` supports only clean legacy version 0 `api-operations.json` images with an actual empty ID or fingerprint field. It materializes only the deterministic identity fields that the existing Go loader already derives from site/method/path, and retains all other JSON tokens, including historical counts, timestamps, nested data and escaped strings, apart from the existing version 0-to-1 transition. Existing explicit IDs/fingerprints must agree, canonical selected field names are required, collision/unsupported identity domains are refused, and inventory size is bounded to the existing 10,000-row and 32 MiB limits. The new option is not automatic and does not accept arbitrary schema conversion, missing historical fields, pending transactions or reclassified identities. ASCII printable site/method values are required for the exact Go/Python normalization overlap; Unicode outside that domain is refused rather than guessed. Empty/no-change inventories remain on the previous version-only workflow.
- Existing approved backup manifest pin, exact checker pin, independently reviewed plan digest, private successor staging, installed runtime identity, stopped-service guard, restore HOLD, intent, exact state observations and predecessor recovery remain. The explicit operation name and exact successor digest bind the selected option to the existing plan; the same option is needed for inspect/recover. With the option absent, existing version-only plan bytes/operation and recovery contract remain unchanged. No new runtime API, management role, storage version, policy change, external connector, auto-migration or activation. No target checker, live maintenance, migration or recovery was executed in this development environment.
- Three deferred Python test methods added to existing `tools/tests/test-e072-api-state-migration.py` for exact token preservation, invalid/colliding/ambiguous identities and explicit plan/recovery mode binding. All are NOT_RUN; existing tests and results retained.

## Remaining product development and qualification

C1 policy/issuer lifecycle, C2 full management equivalence (seven of ten original mutation route patterns remain limited), C3 complete transaction/journal/recovery and C4 producer durability/receipt coverage remain OPEN with no source changes this turn. C5 remains PARTIAL: this implements a bounded actual legacy identity conversion, not general semantic migration, complete cross-store reference/key lineage, supported upgrade/downgrade matrix, full state custody or native restore. Other 37-slice product obligations remain unchanged; this delivery does not finish the full development roadmap. No unsupported automatic conversion or weakening of a fence is authorized. All external dependencies and expired predecessor TLS owner decision remain OPEN. The current `HANDOVER_STATUS.md`, `DEVELOPMENT_ROADMAP.md`, and `handover/37-Slice-Status-Ledger.csv` are the active status/roadmap/ledger; earlier handover roadmap snapshots are historical references.

37 original Slices / 87 original Gates / original Option A / three Owner Decisions retained. Formal Ledger 36 PARTIAL / 1 PLANNED / 0 ACCEPTED. C1–C5 OPEN; C2–C5 source closure 0/4. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO; all release flags false. Original Part02–06 and outer checksums missing; historical evidence not waived. Product tests, syntax checks, lint, compile, build, CI, native qualification, service execution, deployment, installation, merge and E04.2 NOT_RUN. Archive integrity verification only. Existing historical records below remain unchanged.

---

# R33 — Existing event admission and retained delivery observation (2026-12-14 Asia/Taipei)

Exact immediate parent `18f8cb99a4b8688c9254a801d6381f790daa9d893055cca586005ead8c34fe95`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused. No new stage or promoted candidate.

- C4: the existing process-local queue accounting now also distinguishes completed initial webhook/history offers, pre-admission refusal, synchronous commit/refusal/uncertainty, and unclassified offers. Existing asynchronous accepted and worker outcomes remain separate, with no change to the old drain result. Instrument the existing production webhook ingress and nonnil history offer paths, not all possible producers; disabled/deduplicated events, missing history store and other events that never reach those paths are excluded. Synchronous attempts count the return from the existing commit path, not necessarily a disk write. No added disk or network work on the producer path, no change to queue/drop policy, retry, transport or destination. The existing global read-only notification and audit-search views expose the breakdown; independent atomic counters are not an atomic snapshot, are reset on restart, and do not constitute a durable loss ledger or external receipt. The completed offer counter is updated on exit and can briefly lag the accepted queue counter, even around shutdown; the original queue drain semantics remain unchanged.
- C4/C5: existing local delivery evidence in Audit Search now uses the same committed-image observation as other retained Outbox views. If the observed state cannot be confirmed, it returns unobserved rather than a stale ready inventory; no state mutation, new scope, network action or recovery authority. Additional bounded disk reads under the existing lock may increase search latency. This is a cooperative point-in-time observation, not a globally atomic audit timeline.
- C5: existing offline delivery-evidence verifier retains the original Incident canonical bytes and Outbox raw bytes, reobserves exact contents and managed directory identity/ownership/modes at the final check, retaining the previous lock/name/metadata checks. No new state format, migration, write, activation or replay. A second bounded read of the existing Outbox may use additional memory/IO; the two files are not a cross-store atomic snapshot, and no guarantee is made against a privileged external writer.
- C2/C3: no new management route or variant admitted; existing seven limited route patterns retained, three remaining patterns and unsupported variants OPEN. Complete management equivalence, journal recovery, producer durability, state custody and semantic migration remain OPEN. No new engine, database, roles, external connector, enforcement policy or gate. This is a limited functional correction, not full C2-C5 closure.

C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing; expired predecessor TLS decision remains OPEN. No product tests, syntax tests, compilation, build, CI, deployment, installation, merge, R34 or E04.2. Existing tests/results unchanged. History preserved by exact parent reference, not repeated nesting. Archive integrity only, not product acceptance.

---

# R33 — Existing event shutdown custody (2026-12-14 Asia/Taipei)

Exact immediate parent `7403b976450c149e93124154797f28ed8727248b63a75f54c5826fd4de57290e`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused. No new stage or promoted candidate.

- C4/C5: production shutdown now observes the original Active Incident checkpoint and lock before closure, and reports an unavailable/fenced checkpoint or close error to the existing incomplete-shutdown decision. Existing cleanup entry point remains available. This does not replay, regenerate or repair state. The existing Outbox worker confirms the committed snapshot while ownership is still held after both workers finish, reports final custody/close failure, and joins that result with the existing accepted-queue drain result. Production durable mode with unavailable Outbox is not reported as a successful drain. The existing security-history worker checks the final active file identity, size, lock, archive/visibility observations and HOLD before closing; it reports custody/descriptor-close errors together with accepted-queue accounting. No new write or recovery authority. Checks are point-in-time and cooperative, not full immutable history or cross-process atomicity.
- C4: existing Syslog uses a shared short ingress gate and closes admission on shutdown, joins its single writer with the existing shutdown context, and counts discarded volatile queue lines instead of sending them at shutdown. Closed admission refuses new queued lines and prevents a new writer from starting. Existing network send/receipt semantics unchanged: UDP/TCP/TLS are UNCONFIRMED, no durable retry, no receiver ACK. Already in-flight I/O may complete/fail, and the discard count is not the total of all transport losses or pre-enqueue refusals. A timeout or close error reports incomplete tracked shutdown, not proof that every worker has stopped. Ordinary deliberately discarded volatile lines are explicitly logged, not counted as successful delivery or durable persistence; do not make volatile losses a new release gate. Existing producer hot path keeps non-blocking shared admission, no network work in the new gate. Shared context wait helper accepts both existing mutex kinds; no new framework.
- C2/C3: no additional management route or variant admitted. Existing seven limited route patterns retained, three remaining patterns and unsupported variants OPEN. Full management equivalence, journal recovery, original producer durability, full state custody and semantic migration remain OPEN. Final checks and descriptor close can lengthen shutdown; the context bounds lock acquisition and worker waiting, not individual filesystem calls. No guarantee of loss-free delivery, full final file digest for security history, or native behavior. No new storage format, external connector, privilege, engine or policy changes.

C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing; expired predecessor TLS decision remains OPEN. No product tests, syntax tests, compilation, build, CI, deployment, installation, merge, R34 or E04.2. Existing tests/results unchanged. History preserved by exact parent reference, not repeated nesting. Archive integrity only, not product acceptance.

---

# R33 — Existing incident checkpoint and committed delivery admission (2026-12-14 Asia/Taipei)

Exact sole immediate parent `034b6b795b8e573ee0674568f1267fd21540acdc969d665bda9833595e8e0431`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused; no new stage or promoted candidate.

- C4/C5: existing Active Incident Store checks original restore and retention HOLD at startup, predecessor observation, immediately before rename, and committed readback. Existing canonical checkpoint encoding binds complete predecessor, staged and committed contents rather than metadata alone. Ownership and identity checked on descriptor and named file. Existing failure/fresh process-local fallback remains, no automatic replay, no changes to WAF enforcement, notification destination or incident threshold. Existing health status distinguishes an unconfirmed checkpoint from actual process-local fallback; read-only status does not mutate/fence/adopt checkpoint.
- C4/C5: existing live Outbox startup, candidate commit and two offline evidence/package paths share committed-state validation (canonical policy digest, next attempt not before creation, retained terminal/receipt/duplicate counts cannot exceed cumulative counters). Existing pure format decoder remains unchanged; no format bump or migration. No new retry/receipt behavior, no external confirmation. Contradictory prior images can now refuse admission and need separate explicit recovery; ordinary clock rollback may refuse schedule commit, rather than inventing times. Existing bounded outcome retention remains, not an immutable ledger.
- C2/C3: no new route or transaction variant admitted this round. Existing transaction and Recovery scope unchanged. Remaining three route patterns and all other unsupported variants remain OPEN. Full producer durability, cross-store consistency and semantic migration remain OPEN. Incident state is not atomic with notification delivery; prepublication crash can still lose alerts. Extra canonical encoding, bounded reads under notifier mutex and checks may increase request/health latency; throughput, compatibility, crash and native behavior NOT_RUN. Cooperative single-writer only, not cross-process CAS.

Seven of ten original management mutation route patterns remain limited admissions, not full CRUD or functional acceptance. Reclassify, reset/relearn, exception creation, Ignore, return-to-LEARN, suppression creation and arbitrary changes remain OPEN. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing; expired predecessor TLS decision remains OPEN. No product tests, syntax tests, compilation, build, CI, deployment, installation, merge, R34 or E04.2. Existing tests/results unchanged. History preserved by exact parent reference, not repeated nesting. Archive integrity only, not product acceptance.

---

# R33 — Existing investigation settled-state custody (2026-12-13 Asia/Taipei)

Exact immediate parent `f7d5dbfda9dd8ca758078fea2bdb3c36ca32cba6b9de584eb3040fa228f67e13`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused; no new stage or promoted candidate.

- C2: existing admitted BOLA REVIEW creation and SUPPRESS removal can checkpoint the current pre-mutation snapshot only under the existing mutex and after confirming the last decoded/committed exact disk bytes. No additional management route or variant admitted; existing actor/authorization/reference checks retained. No forced replay or new policy authority. Existing BOLA/Sequence evidence review also uses this checkpoint. It may write a settled snapshot before a subsequent management action fails; ordinary expiry remains separate.
- C3: existing Investigation Store now tracks the exact loaded or durably confirmed disk SHA-256, checks that predecessor before ordinary or pending writes, validates the candidate through the existing typed decoder, and confirms the exact encoded successor after atomic write. Existing review publication confirms reserved and published disk images before audit dispatch/settling. Existing policy and evidence-review recovery bind the full matching disk image across proof and confirm the exact settled result before updating lineage; no new recovery disposition or authority. Pending or runtime-mismatch status is treated as uncertain in evidence projections. Unknown bytes keep uncertainty; a marker-free mismatch may require controlled restart or offline recovery. Cooperative single-writer custody only; no cross-process CAS, no complete runtime/disk mismatch adoption. Legacy compatibility, crash/restore, busy-site behavior and performance unverified. Additional bounded reads/fsync may increase latency. Historical TTL retirement behavior remains; no reconstruction of previously expired history.
- C5: typed Investigation backup/readback validation now checks the same retained policy ID derivation, row validity, duplicates and capacities as runtime load. More restrictive validation can reject historical inputs previously tolerated by offline checks. No new migration, storage format or automatic repair.
- C4: no new producer or delivery changes this round; existing state retained. Full producer obligations remain OPEN.

Seven of ten existing mutation route patterns retain limited admission, not full operation equivalence. Reclassify, reset/relearn, exception creation, Ignore, return-to-LEARN, suppression creation and arbitrary policy/override mutations remain OPEN. Full management equivalence, cross-store atomicity, complete journal recovery, producer durability and state custody/migration unresolved. No tests, syntax tests, compile, build, CI, deployment, installation, merge, R34 or E04.2; existing tests/results unchanged. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing; expired predecessor TLS decision remains OPEN. Historical evidence retained by exact references, not embedded repeatedly. Archive integrity only, not product acceptance.

---

# R33 — Consolidated existing settled-state and notification custody (2026-12-13 Asia/Taipei)

Exact sole immediate parent `f98886c9164577334836e1a7463307dc71a9fd4bd62aee22e918e813517322fc`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused; immutable intake and independent E unchanged. One complete unfinished worktree, no promoted candidate or new phase.

- C2/C3: Object Locator now reuses the same settled observation lineage as API Operation and Sequence. Its startup load records the exact decoded file digest, ordinary saves confirm the last known predecessor and read back the new image, and the two previously admitted limited INCLUDE creation and SUPPRESS removal operations can checkpoint the existing current observation image under the existing save and state locks before reserving an intent. No candidate is included in this checkpoint. Unknown disk state remains fenced. Exact matching recovery updates the settled digest. No additional route/action variants are admitted, no change to authorization or enforcement, no automatic replay. A successful ordinary observation checkpoint can remain if subsequent management admission fails. No cross-process CAS or full native qualification.
- C4: the existing notification worker pick path checks retained committed state even when no event is locally eligible, so an unknown snapshot or Restore HOLD is not reported as normal idle. Existing per-send check, durable retry and completion semantics remain; no new sender, delivery proof, receiver assertion or network behavior is added. The added bounded disk read can increase idle polling cost; actual worker and site behavior unverified.
- C5: the existing typed Locator package decoder and runtime loader use the same retained-row checks for duplicate/invalid derived identities, row bounds and per-operation capacity. Malformed persisted locator/override rows are refused instead of silently dropped at startup. Normal valid expired rows still follow existing TTL behavior; existing INCLUDE reconstruction is unchanged. This strengthens validation rather than providing a new semantic migration. Strict checks can reject legacy data previously tolerated, including excessive counts of expired rows; legacy compatibility has not been qualified. No new format or automatic repair. Historical fingerprints and existing policy semantics retained.

Seven of ten existing management mutation route patterns retain limited admissions, with no new route or variant in this round. Reclassify, reset/relearn, exception creation, Ignore, return-to-LEARN, suppression creation and arbitrary policy/override changes remain OPEN. BOLA normal observation lag, full historical reconstruction, cross-store atomicity, full runtime/disk recovery, complete producer durability, state custody and semantic migration remain unresolved. No tests, syntax tests, compilation, build, CI, deployment, installation, merge, R34 or E04.2. Historical tests and results unchanged. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing. Original expired predecessor TLS decision remains open. Archive integrity only, not product acceptance.

---

# R33 — Consolidated original management operations and retained delivery (2026-12-13 Asia/Taipei)

Exact sole immediate parent `aecd14a0999aae524a8ae473c0cdbd0fc45a292f5d74f9b3e56ca4b7ee8d567a`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused; immutable intake and independent E unchanged. One consolidated unfinished worktree, no new stage or promoted candidate.

- C2: restore the two existing creation route patterns only for (1) a new enabled BOLA REVIEW rule with an unused current policy identity, and (2) a new Object Locator INCLUDE field of an existing eligible identifier type and non-sensitive field/semantic name, with neither an existing override nor locator at that identity. Refuse suppression creation, updates and overwrites. Original global Reviewer, apply lock, existing source locks, readiness, Audit reservation and Recovery remain. BOLA source mismatch fences are checked. Locator candidate must add exactly one operator-sourced locator without fingerprints and one override; stripping them must reproduce the entire prior canonical snapshot, with no pruning or change to existing rows. Unresolved retained references refuse. Existing form controls expose only these limited creation variants, with fresh inventory, authorization, confirmation, epoch/session checks, and refresh after an attempted mutation. No new API path, role, engine, storage format, request enforcement or external connector. INCLUDE is a manually declared observation source, not proof of real application object identity; REVIEW remains evidence review only. Existing matching SUPPRESS rules may still apply.
- C3: both BOLA mutation types now require the exact settled persisted predecessor and re-confirm reserved and published images. No policy/observation pruning during new policy creation. Pending investigation state independently blocks ordinary pruning and saves even if the in-memory uncertainty boolean is false. Locator upsert joins the existing exact settled predecessor and retained transaction. No forced checkpoint for these Stores, no cross-process CAS, no new recovery authority or automatic replay.
- C4: existing retained webhook pending view distinguishes local eligibility, waiting for next scheduled attempt, held policy mismatch/disabled, and expiry due but terminal retirement not yet committed, using one observation time. Existing durable worker and retry, receipt, retention and delivery state remain unchanged. No receipt or network attempt inferred from the local schedule; no new producer or durable history schema.
- C5: existing offline Outbox inherited-descriptor verifier checks descriptor identity, ownership, file mode and observation after decoding; existing parent inventory/manifest, exact checker, HOLD and target validation remain. No new semantic converter or migration authority.

Seven of ten existing mutation route patterns now admit limited operations, not full operation equivalence: Unignore, enable-DETECT, removal of BOLA suppression, Sequence exception and Locator suppression, new REVIEW policy and new INCLUDE locator. Reclassify, reset/relearn, exception creation and other variants including Ignore, return-to-LEARN, suppression creation and arbitrary policy/override updates/deletes remain OPEN. New INCLUDE and REVIEW require matching settled disk/current snapshots and can refuse under normal observation lag, capacity or unknown references. No full historical reconstruction, cross-store atomicity, complete runtime/disk recovery, producer completeness, state custody or semantic migration established. Actual UI, old-format compatibility, concurrency, performance, crash and native behavior unverified. No tests, syntax tests, compile, build, CI, deployment, installation, merge, R34 or E04.2. Historical tests and results unchanged. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing. Original expired predecessor TLS decision remains open. Archive integrity only, not product acceptance.

---

# R33 — Existing Object Locator suppression removal (2026-12-13 Asia/Taipei)

Exact immediate parent `529dd1ac7b501cfddaa4344afde779955086f097811a2d5fc61575574932fcf2`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused; immutable intake and independent E unchanged. Complete unfinished worktree, not a promoted candidate or new stage.

- Restore the existing Object Locator override DELETE route only for removal of a valid current SUPPRESS setting. Existing named global reviewer, apply lock, store readiness, reference checks, Audit reservation, pending marker and Recovery remain required. INCLUDE deletion and override upsert stay fenced. Removing suppression restores passive discovery behavior, not request authorization or enforcement. No new endpoint, engine, role, dependency or persistence format.
- Require exact current settled disk payload and independently confirm its raw bytes before reserving intent. No forced checkpoint and no new autosave lineage for Locator. Detached candidate must preserve every existing locator, fingerprint, identity and unrelated override; only the selected SUPPRESS row and corresponding projected locator status may differ. Refuse pruning and unresolved references. Existing passive observation and expiry behavior remain separate. The pending predecessor retains the original override during transaction; settled audit preserves digests, not permanent reconstructable override versions. Existing single-writer assumption retained, not cross-process CAS.
- Existing WebGUI button is available only for SUPPRESS with fresh inventory and current global reviewer authorization; confirmation, session/epoch guard, no automatic retry and post-attempt refresh. Current stable ID is checked server-side; no exact rendered revision token. Other override operations remain unavailable.

Five of ten original mutation route patterns now admit limited restorative operations: Unignore, enable-DETECT, BOLA suppression removal, temporary Sequence exception removal and Locator suppression removal. Five patterns remain fenced and other variants of partially admitted patterns remain OPEN. C2 remains incomplete; this is not full original management equivalence. Normal observation lag, unknown references or expiry may refuse the action; extra disk reads and sync may increase lock duration. Actual UI, busy-site behavior, restart, upgrade and performance unverified. No tests, syntax tests, compile, build, CI, deployment, installation, merge, R34 or E04.2. Historical tests and results unchanged. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing. Full management equivalence, runtime/disk reconciliation, journal and producer completeness, state custody, native qualification and expired predecessor TLS decision remain open. Archive integrity only, not product acceptance.

---

# R33 — Existing Sequence temporary exception removal (2026-12-13 Asia/Taipei)

Exact immediate parent `fb1c167bd713fabb031c306fb481d740acf8c345aa14cdf4ebe2e416599fcbf4`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused; immutable intake and independent E unchanged. Complete unfinished worktree, not a promoted candidate or new stage.

- Restore the existing Sequence exception DELETE path only for removal of a current enabled, finite-expiry, valid site/anomaly/scoped temporary exception. Existing exact ID, named global reviewer, apply lock, store readiness, original two-slot Audit reservation, Pending marker, publication and Recovery remain required. Exception creation and all other previously fenced actions remain fenced; this cannot add an exception or weaken existing monitoring. Other matching exceptions can still apply; no new traffic enforcement authority.
- Reuse the settled observation checkpoint used by enable-DETECT. Refuse a detached snapshot that prunes existing observation or exception records, and require the complete normalized candidate to equal the predecessor with exactly the specified exception removed. Retain all other normalized state, including violation evidence; no new cleanup or reset. Existing snapshot normalization/derived learning refresh and ordinary expiry remain separate. The pending marker retains full predecessor during the transaction; settled audit retains the target and snapshot digests, not an independently reconstructable permanent exception version history. The existing DELETE semantics remove the selected configuration row; no new history format or automatic replay. Full history and original C2 equivalence remain open.
- Existing WebGUI button admits only enabled, currently unexpired exceptions with a fresh list and current global reviewer. Exact stable ID, confirmation, session/load epoch checks, no auto retry and post-attempt refresh. Server checks current row and original authorization; UI is not authority. No exact rendered revision token added. No new API path, engine, role, database or persistence version.

Four of ten original mutation route patterns now admit limited restorative operations: Unignore, enable-DETECT, removal of an active BOLA SUPPRESS rule and removal of a current temporary Sequence exception. Six route patterns remain fenced; Ignore, Reclassify, return-to-LEARN, Reset/Relearn, exception creation, override management, BOLA upsert and other deletion variants remain OPEN. This is not full C2 source closure. The strict snapshot comparison or ordinary expiry/normalization can refuse the operation; extra checkpoint reads and writes may delay observation. Single-writer assumption and existing uncertain-state fences retained; not a cross-process CAS. Actual UI, busy-site, upgrade and recovery behavior unverified. No tests, syntax tests, compile, build, CI, deployment, installation, merge, R34 or E04.2. No historical test or result modified. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing. Full management equivalence, runtime/disk reconciliation, journal and producer completeness, state custody, native qualification and expired predecessor TLS decision remain open. Archive integrity only, not product acceptance.

---

# R33 — Existing BOLA suppression removal (2026-12-13 Asia/Taipei)

Exact immediate parent `457f3cde6d71e3bdd8e4e3d09fa61824beb71cdd762c7ae323a4674f13002e0a`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused; immutable intake and independent E unchanged. Complete unfinished worktree, not a promoted candidate or new stage.

- Restore the original BOLA policy deletion route only for removing a currently enabled, nonexpired, valid SUPPRESS evidence-review policy. The existing transaction checks the exact current policy under the original store mutex, refuses other policy types, preserves the full predecessor in existing policy history, retains all other policies and investigation rows in the transaction, and retains existing original named global reviewer, apply lock, HA/HOLD readiness, two Audit reservations, pending Marker and Recovery. The existing upsert route remains fenced. No new path, role, engine, or persistence version. Removing one SUPPRESS rule does not guarantee every associated finding becomes actionable: other matching policies may still apply. This is not request authorization or a change to traffic enforcement.
- Require matching settled typed disk state and confirm exact bytes before reservation, after writing the reserved and published images, and again before publication or marker clearance. If the initial write fails, release pending only when the predecessor is independently confirmed and no directory-sync uncertainty occurred. Otherwise retain the existing persistence fence. Do not prune unrelated records as part of the admitted deletion. A missing, legacy-envelope, changed or unsaved image can refuse the action. No new cross-process CAS or disk lineage mechanism for BOLA, no forced save, no replay, no new recovery authority. Existing autosave/expiry behavior remains separate.
- Existing WebGUI Delete button becomes Remove suppression for the admitted policy only, with current global reviewer and fresh inventory, confirmation, session/epoch binding and a post-attempt refresh. Other policy writes remain unavailable. The original stable policy ID remains the selector: no new client revision contract. A policy changed under the same ID is checked for current eligibility but not bound to the exact rendered revision. Capacity limits and existing history semantics preserved. All prior code and test definitions retained except intended changes in four product files; no tests or product execution.

Three of ten original mutation route patterns now admit limited restorative operations: Unignore, enable-DETECT, and removal of an active SUPPRESS rule. Seven other route patterns remain fenced. Ignore, Reclassify, return-to-LEARN, Reset/Relearn, exception, override, BOLA upsert and other BOLA deletion variants remain OPEN. This does not close C2. Extra reads and sync can increase lock duration; ordinary TTL/prune differences can cause refusal until normal persistence settles. Exact byte checks are not a cross-process atomic transaction. Native behavior, UI and performance are unverified. No test, syntax test, compile, build, CI, deployment, installation, merge, R34 or E04.2. No historical test or result modified. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing. Full management equivalence, runtime/disk reconciliation, journal and producer completeness, state custody, native qualification and expired predecessor TLS decision remain open. Archive integrity only, not product acceptance.

---

# R33 — Existing monitoring operations: settled observation checkpoint (2026-12-13 Asia/Taipei)

Exact immediate parent `92b70fba345cdd17315073709e3984d264e9f5b5af4bdccb296be4c817614b6e`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused; immutable intake and independent E unchanged. Complete unfinished worktree, not a promoted candidate or new stage.

- API Operation and Sequence stores remember the exact digest of the bytes loaded or confirmed by an existing settled write, under the existing save lock (startup load remains before worker start). Normal autosave checks that exact predecessor, refuses unknown or changed state, uses the existing atomic writer, confirms the bytes and updates its process-local digest. A new store with no digest admits only a genuinely absent file for normal save. Pending state remains fenced.
- Existing limited Unignore and enable-DETECT management operations may checkpoint the current detached observation predecessor before reserving a management intent, only when the on-disk predecessor is independently confirmed as the last known settled file and existing authorization remains valid. The management candidate itself is not adopted or written by the checkpoint; the original marker, intent, publication, terminal audit and recovery remain required. A successful ordinary checkpoint may remain even when subsequent management admission refuses. No forced overwrite of an unknown file, no replay, no new route or authority. Existing canonical API-operation transaction V2 representation may be used for the checkpoint; no new state version is defined.
- Confirmed final management writes and exact recovery with matching runtime phase update the known settled digest. Uncertain writes or unknown predecessor changes retain the existing fence; no online acceptance of divergent runtime state or relaxed evidence rules. Existing Locator dispatch retains its prior behavior. The original two route patterns only admit the previous limited restorative actions. No additional management operation admitted.

This replaces the earlier blanket refusal on known, ordinary observation lag for those two actions, not every mismatch. It is source implementation, not a proven live-site solution. Exact local lineage is not cross-process CAS, does not prove external custody, does not change normal observation pruning/TTL semantics, and relies on the existing single-writer environment. Extra bounded reads, decoding, fsync and lock hold times may affect autosave and busy-site performance; a checkpoint can fail, including on capacity or unavailable ownership, and unknown states can require restart or existing recovery. Legacy compatibility and behavior under real load are unverified. No test, syntax test, compile, build, CI, deployment, installation, merge, R34 or E04.2. No historical test or result modified. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing. Full management equivalence, runtime/disk reconciliation, journal and producer completeness, state custody, native qualification and expired predecessor TLS decision remain open. Archive integrity only, not product acceptance.

---

# R33 — Existing monitoring operations: outcome custody (2026-12-13 Asia/Taipei)

Exact immediate parent `af3fb873ebe8bb2f0463ce0e5b9cc7f0d0652a1ba49f1dd17fadc8fd4fb1440d`. Sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Gemini paused; immutable intake and independent E unchanged. Unfinished worktree, not a promoted candidate or new stage.

- Existing Unignore and enable-DETECT actions: verify the settled on-disk observation image and service ownership even before reporting a differing predecessor. A verified differing predecessor returns a distinct pre-intent conflict (HTTP 409), without reserving an intent or modifying the state. This does not establish that the difference is harmless autosave lag. No forced save or retry. Invalid or changing images retain the existing uncertainty fence.
- On initial reservation write failure, release the in-memory pending marker only when the error is not post-rename directory-sync uncertainty and the exact prior disk image is independently confirmed. Otherwise retain mismatch fence and pending evidence. This is conservative even for currently fenced action kinds with no verified predecessor. No new recovery authority, policy, persistence format or route. Does not establish cross-process atomic compare-and-swap or full autosave lineage.
- Existing WebGUI shows the explicit pre-intent conflict rather than mislabeling it as an uncertain completed mutation; preserves existing refresh, permission and session/epoch checks. Other failures remain uncertain. No new control or automatic replay.

Two of ten route patterns remain limited restorative admissions. No additional management operation enabled. Frequent busy-site mismatch remains unresolved. Extra confirmation reads and sync may add latency. No product execution or qualification, tests or syntax tests, compile, build, CI, deployment, installation, merge, R34 or E04.2. Existing tests and historical results unchanged. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED; 0/4 source closure. 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted. E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD / Production NO-GO / all release flags false. Original Part02–06 and outer checksums missing. Prior unresolved obligations retained below, including full management equivalence, runtime/disk reconciliation, journal and producer completeness, state custody, native qualification and expired predecessor TLS decision. Archive integrity only, not product acceptance.

---

# R33 — Original monitoring restoration operations (2026-12-13 Asia/Taipei)

Exact immediate parent `cbf2c2d12c68301bd75c952bc80734a52968d81894bd09977c51cb2e087265c8` (957 files). Original sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`; immutable Gemini intake `a721c81375c9901ade4d945e95c1542974f50b38b185bb0286a1c5722e8a03bb`; independent E `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064`. Gemini paused. Complete unfinished worktree, not a promoted candidate or new phase.

## Actual original management operation implementation

- API Operation: admit the existing operation-management route only for explicit restoration of learning on an existing, currently ignored operation. Missing or true ignored values are refused, as are already-restored targets. Preserve stable discovery identity, other rows and original global Reviewer route, named governance identity, existing apply lock, HA/HOLD/readiness, two-record Audit reservation and retained transaction. Existing Ignore remains unavailable; no reclassification or enforcement policy change.
- Sequence: admit the existing mode route only for explicit transition from LEARN to DETECT on a valid existing site with at least one currently MATURE workflow (the original Store maturity check remains authoritative). No transition back to LEARN, reset, exception or model clearing admitted. Existing monitor is evidence-only, not request blocking. The detached Store rechecks current mode before adopting candidate. This is not arbitrary mode management.
- Existing transaction: the two admitted action kinds require a valid settled persisted snapshot whose typed canonical payload matches the current detached predecessor (ignore only the saved timestamp for this comparison). Read and confirm the exact original disk bytes and service ownership using the existing confirmation helper; retain the complete canonical predecessor including its original saved timestamp. Existing clean version normalization applies, including original Operation V2/V3 transaction representation, not a new version. A missing predecessor or ordinary unsaved observation difference refuses the action. Invalid/uncertain disk and discovered pending state retain the existing mismatch fence. Before reserving, reconfirm original disk bytes, and recheck the reserved image before publishing and published image before clearing. No automatic replay, new journal, store or authorization role. Existing recovery and autosave fencing remain.
- WebGUI: existing Unignore and Enable monitoring controls require refreshed inventories and current admitted global Reviewer; explicit confirmation, fixed restorative request, response session/load-epoch binding and refresh after uncertain outcomes. UI does not override server admission. Original other controls remain unavailable; original LEARN choice shown disabled. Do not claim browser operation or live service qualification.

## Remaining original obligations and limitations

Two of the ten existing mutation route patterns now have a limited restorative-action source admission; eight remain fenced. Ignore, Reclassify, return-to-LEARN, Reset/Relearn, exception, override and BOLA policy writes remain OPEN. This is not complete C2, and does not remove the need to address original supported operations or explicit owner decisions. No new C4 product function. The complete persisted/current equality gate can frequently refuse on active sites, at TTL/maturity changes or legacy normalization; no guarantee that an operation will succeed under traffic. Invalid or mismatched persistent evidence requires existing supported offline/recovery disposition. A valid but different settled image may reflect ordinary unsaved observations; this admission refuses but does not establish full autosave lineage for these Stores. The existing cooperative single-process locks and exact reads do not establish a cross-process atomic compare-and-swap. Sequence queue observations around a mode change and native latency are not qualified. Earlier tests expecting all ten routes to be fenced or unrestricted legacy Ignore/LEARN behavior are preserved unchanged and not re-executed; current expectations need review before authorized qualification. No new tests or test-oriented runs. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED / CORRECTION REQUIRED; 0/4 source closure. Full dependency/queue custody, runtime/disk mismatch recovery, distinct journal evidence, producer completeness, receiver ACK/dedup, native performance/RPO, full state custody and semantic migrations remain OPEN. Expired predecessor TLS recovery remains owner decision. Original Part02–06 and outer checksums remain missing. Original 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD, Production NO-GO, all release flags false. No product execution, browser execution, tests, syntax tests, compile, build, CI, deployment, installation, Git merge, R34 or E04.2. Archive/file integrity checks only. Earlier entries retained as historical evidence, not closure authority.

---

# R33 — Existing endpoint-related inventory navigation (2026-12-13 Asia/Taipei)

Exact immediate parent `9d616a1553127d91a154aba0497335840ddce9e8827dc071128a99f4416de5b3` (957 files). Original sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`; immutable Gemini intake `a721c81375c9901ade4d945e95c1542974f50b38b185bb0286a1c5722e8a03bb`; independent E `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064`. Gemini paused. Complete unfinished worktree, not a promoted candidate or new phase.

## Actual product change

- C2 (`static/admin.html`): replace the prior unfiltered section navigation with exact operation-ID filtering of seven existing rendered inventories: learned schema candidates, Sequence violations (from/to/related IDs), Object Locators, locator overrides, object relationships, BOLA evidence and BOLA policies. Existing endpoint detail buttons select one shared endpoint filter, navigate to the selected list's filter status, and offer Show all endpoints from each list. Existing table row contents and original authorization and write controls remain unchanged. Filter status counts only rendered rows; existing row limits (100/150 where present) and server response limits remain, no complete history claim. A list must have successfully refreshed and rendered in the current load before filtered rows are shown; otherwise show unavailable status, not a confirmed zero. Clear selection and rendered freshness on reload and logout; no new requests or routes. No new exposure beyond existing authorized list data. Filters are browser display only, never authorization or server-side policy conditions. The UI may still show unfiltered cached lists under existing section-status semantics; no general stale DOM guarantee. Browser and runtime behavior NOT_RUN.

## Remaining original obligations

All ten existing API Security mutation routes remain fenced, handlers retained. The change improves original read-side inspection only, NOT Ignore/Unignore, Reclassify, LEARN/DETECT, Reset/Relearn, exception, override or BOLA policy writes. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED / CORRECTION REQUIRED; 0/4 source closure. No new C3/C4/C5 product change. Full operation equivalence, dependency/queue custody, mismatched runtime/disk recovery, distinct journal evidence, producer completeness, receiver ACK/dedup, native performance/RPO, full state custody and semantic migrations remain OPEN. Expired predecessor TLS recovery remains owner decision. Original Part02–06 and outer checksums remain missing. Original 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD, Production NO-GO, all release flags false. No product execution, browser execution, tests, syntax tests, compile, build, CI, deployment, installation, Git merge, R34 or E04.2. Archive/file integrity checks only. Earlier entries are retained as historical evidence, not closure authority.

---

# R33 — Original API Security management UI (2026-12-13 Asia/Taipei)

Exact immediate parent `1c6de6e43a062aa69516a737bb3a7292845d73670fc23a83bdd5434c7903345a` (957 files). Original sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`; immutable Gemini intake `a721c81375c9901ade4d945e95c1542974f50b38b185bb0286a1c5722e8a03bb`; independent E `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064`. Gemini paused. Complete unfinished worktree, not a promoted candidate or new phase.

## Actual product changes

- C2 (`static/admin.html`): existing authorized operation detail GET now has an inventory Details button and inline inspector. Read displays stable operation identity, original Discovery Path versus Effective Path, classification, learning state, timestamps, sample counts, observed authentication, content type, response status and path parameter definitions. Existing inventory supports local filter by site/method/path/operation ID, shown/loaded count, clear filter, and explicit not-current indicator. Detail requests bind to current token, global scope and detail epoch, reject mismatched returned ID, clear on new refresh/logout/close, and insert data using textContent. No new server route, data exposure beyond existing authorized read, mutation authority, or engine. Related navigation reuses current page sections (schema, sequence violations, locator, BOLA evidence); counts apply to currently loaded lists, not all retained history or a consistent cross-store snapshot. Links open existing unfiltered sections, not new query endpoints. Browser implementation untested.
- Existing Sequence and BOLA evidence review UI requires an already authorized global reviewer and a successfully refreshed relevant list in the current load; cached results remain visible but do not offer review controls while awaiting the relevant successful refresh. Existing confirmation, exact evidence digest/revision and server enforcement retained; response feedback/refresh checks session and load epoch. No new investigation action, suppression, policy changes, or broadened admission. No claim of eliminating all stale browser DOM/requests; server remains final authority.

## Remaining original obligations

All ten existing API Security mutation routes remain fenced and their handlers retained. This work improves read/inspection and existing admitted evidence review usability; it does NOT restore Ignore/Unignore, Reclassify, LEARN/DETECT, Reset/Relearn, exceptions, override or BOLA policy writes. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED / CORRECTION REQUIRED. No new C3/C4/C5 product source this turn. Original operation equivalence, dependency/queue custody, BOLA mismatched runtime/disk recovery, distinct journal evidence, producer completeness, receiver ACK/dedup/native performance/RPO, full state custody and semantic migrations remain OPEN. Expired predecessor TLS recovery remains owner decision. Original Part02–06 and outer checksums remain missing. Original 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD, Production NO-GO; all release flags false. No product execution, browser execution, tests, syntax tests, compile, build, CI, deployment, installation, Git merge, R34 or E04.2. Archive and file integrity checks only. Earlier history is retained, not current closure authority.

---

# R33 — C2–C5 delivery observation and history HOLD integration (2026-12-13 Asia/Taipei)

Exact immediate parent `5b8ae80bd06d80682baa4304d4bd07e8983a6a21dea087a4cdf745dfd3834668` (957 files). Original sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`; immutable Gemini intake `a721c81375c9901ade4d945e95c1542974f50b38b185bb0286a1c5722e8a03bb`; independent E `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064`. Gemini paused. Unfinished worktree, not a promoted candidate or new phase.

## Actual product changes

- C4 / IR-06 (`notification_outbox.go`, `notify.go`): existing notification list local outcomes, retained delivery inventory and stats require a currently observable exact committed outbox image, using the prior bounded digest/read/custody and restore guard. A broken or unobservable image does not expose cached pending/terminal rows as trusted retained evidence. The new read-only observation does not change worker fences, create receipts, retry or publish data; the existing writer reuses the same observation for an existing predecessor and retains refusal/fence behavior. No new routes, connector, destination or format. Stats retain the existing mutex; extra bounded reads and hashing (up to 5 MiB per observation) can increase polling and admission contention. This is a point-in-time local observation, not continuous verification or receiver ACK.
- C4/C5 (`security_history.go`, `security_history_archive.go`, `security_history_transition.go`, `retention_governance.go`): existing restore and retention HOLD names are checked on startup, ordinary history append, search publication, archive transition and retention readiness. The existing restore guard checks the history directory and its parent. Known HOLD before append returns refusal; after write/Sync a failed final observation returns uncertainty and retains the existing writer fence. Archive rotation refuses before new intent and during existing seal/next-file/marker steps; an interrupted transition remains subject to the original recovery rules. Active append now also reobserves the existing visibility checkpoint, and lock/search final observations check named-file service ownership. No extra archive format, deletion, restore release, evidence replay, new policy or new engine. Additional metadata reads may add latency and refused work; no filesystem atomicity, continuous HOLD detection, native performance or cross-process tamper guarantee. Governance readiness check is not an independent transaction or complete protection of every retention publication phase.

## Remaining original obligations

C1–C5 OPEN. C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED / CORRECTION REQUIRED. Ten existing API Security mutation routes remain fenced; original safe management functionality, dependency/queue custody, operation catalogue, BOLA mismatched runtime/disk recovery and distinct journal transaction evidence remain OPEN. C4 all necessary producer paths, retention, receiver ACK/dedup and native performance/RPO remain OPEN. C5 full state/rule/cert/key/review/receipt matrix and semantic compatibility OPEN. No C2 or C3 closure or new C2 management implementation this turn. Expired predecessor TLS recovery remains owner decision. Original Part02–06 and outer checksums remain missing. Original 37 slices / 87 gates / Option A / three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted; E04.1 PARTIAL; E04.2 PLANNED_NOT_STARTED. Merge HOLD, Production NO-GO; all release flags false. No product execution, tests, syntax tests, compile, build, CI, deployment, installation, Git merge, R34 or E04.2. Archive and file integrity verification only. Historical entries below are not current closure authority.

---

# R33 — C2–C5 cumulative audit and receipt custody correction (2026-12-13 Asia/Taipei)

Exact immediate parent `08e28eb234912c9c27c116cdddf38aa03c2c3df37493c07a19227318fb5959c0` (957 files). Original sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`, Gemini intake `a721c81375c9901ade4d945e95c1542974f50b38b185bb0286a1c5722e8a03bb`, unchanged independent E `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` retained as historical identities. Gemini remains paused. Unfinished cumulative work, not a promoted candidate or new phase.

## Actual product changes

- C3/IR-05, `audit_archive.go`: existing retained scanner and catalog read now confirm current service ownership at end of observation, after descriptor read, at final named lock observation, and after segment sync. Existing file identity, mode, link count, size, mtime and sealed digest checks remain. No change to audit capacity or authority.
- C3/C5, `audit_reconciliation.go`: retain the existing read-only preview and authorized receipt publication. Before registry publication, a second bounded scan requires the unique original preparation, original local report and exact independent reconciliation-prepared audit record together, then syncs the matched segments and directory, checks catalog/sealed observations and all observed segment metadata, checks the original report still equals the preview, and rechecks existing authorization. No new route, receipt authority, replay, external proof or synthetic terminal. Existing idempotent already-linked behavior unchanged. This does not establish cross-process filesystem atomicity or protection against privileged modification after observation. A failed second observation can leave a preparation record without a registry update; it is not a success receipt. Additional scan and fsync can increase latency or refuse within the existing bounded scan timeout.
- C3/C5, `retention_pending_recovery.go`: existing pending predecessor disposition now checks the complete canonical receipt validity (including actor and timestamp), rejects a competing receipt for the same pending digest during the second scan, requires exact canonical bytes for the matching event and rechecks catalog and sealed observations after sync. Original pending transaction authority and clear path unchanged. No new retention operations or evidence deletion. All execution and native compatibility untested.

## Remaining original obligations

C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED / CORRECTION REQUIRED. Ten existing API Security management mutation routes remain fenced; safe usable management lifecycle and full operation catalogue and dependency/queue custody OPEN. Full BOLA runtime/disk recovery, distinct journal evidence/reclaim boundaries OPEN. C4 producer completeness/receiver ACK/dedup/native latency/RPO OPEN (no new C4 product change this iteration). C5 full semantic compatibility and state/rule/cert/key/review/receipt matrix OPEN. Expired predecessor TLS recovery remains owner decision. Original Part02–06 and outer checksums remain missing. No new scope or waiver.

Original 37 slices/87 gates/Option A/three decisions; 36 PARTIAL / 1 PLANNED / 0 accepted; E04.1 PARTIAL and E04.2 PLANNED_NOT_STARTED retained. Merge HOLD, Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No product execution, tests, syntax tests, compilation, build, CI, Git merge, deployment, installation or external service operations. Archive and source integrity checks only. Earlier entries remain historical, not current closure authority.

---

# R33 — C2–C5 unified takeover, cumulative corrective source (2026-12-13 Asia/Taipei)

Exact immediate parent `f7544d08c5b60ca49dd946baee0864a37edffe7701876834b2d8e851fa4f6862` (957 files). Original sealed rollback baseline `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`, Gemini intake `a721c81375c9901ade4d945e95c1542974f50b38b185bb0286a1c5722e8a03bb`, unchanged independent E `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064`. Gemini remains paused. This is cumulative unfinished source, not a promoted candidate, new phase or numbered release.

## Actual corrective implementation

- C2/C3 / IR-02: `core_observation_transactions.go` binds the exact original disk bytes to both retained-Audit observations and a final observation immediately before clearing the marker. Unreadable/noncanonical evidence (except genuinely absent file with no runtime pending), changed image and failed final write/readback retain the existing mismatch fence. No new recovery disposition, replay, authority or automatic runtime adoption. Existing lock/authorization and recoverCoreMarker retained. No filesystem CAS or protection from privileged local writers claimed.
- C4 / IR-06: `notification_outbox.go` retains the exact SHA-256 of the committed image observed at open or exact readback. Reuses private directory/lock ownership checks, bounded nofollow state read, existing restore HOLD checks and existing outbox mutex. Refuses a changed predecessor before commit, immediately before rename, and before returning a due record for delivery. Confirms exact successor plus directory/lock custody and HOLD before adopting it. Storage refusal fences the current worker; no new destination, send authority, receipt meaning, replay, queue format or policy. Existing startup scratch retirement and bounded at-least-once/TTL semantics unchanged. No continuous tamper guarantee or new persisted lineage. A send already in flight cannot be recalled; later completion refuses if storage is fenced. Extra bounded reads (up to 5 MiB each) and hashing under existing lock may increase admission latency/drop rate. Idle stats are not continuous disk re-observation.
- C5 / IR-03/07: `tools/waf_offline_maintenance.py:schema_apply` now supplies the approved staged successor's SHA/size row to the existing target checker. Previously the staged successor was validated against predecessor rows by package_local_api_observed, refusing changed bytes/size before the live step. Exact backup pin, installed checker, independent approval and HOLD remain required. No new supported versions, converters, state migration execution or relaxation.

## Remaining original obligations

C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED / CORRECTION REQUIRED. Ten observation management routes remain fenced; safe usable management lifecycle, full operation catalogue and dependency/queue custody OPEN. BOLA mismatched online recovery, all distinct journal transaction evidence/reclaim boundaries OPEN. Producer completeness, receiver ACK/dedup, native latency/RPO and complete state/rule/cert/key/review/receipt matrix/semantic compatibility OPEN. Expired predecessor TLS recovery remains owner decision; no relaxation. Original Part02–06 and outer checksums remain missing. No new scope or waiver.

Original 37 slices/87 gates/Option A/three decisions, 36 PARTIAL / 1 PLANNED / 0 accepted, E04.1 PARTIAL and E04.2 PLANNED_NOT_STARTED retained. Merge HOLD, Production NO-GO; scope_complete=false, full_regression_green=false, release_eligible=false, installation_approved=false. No product execution, tests, syntax tests, compilation, build, CI, Git, deployment, installation or external service operations. Source and archive integrity checks only. Earlier text remains historical and is not current closure authority.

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

# Development Roadmap — WAF Proxy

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

## 2026-12-08 — Enterprise development plan

Use [ENTERPRISE_WAF_ROADMAP.md](ENTERPRISE_WAF_ROADMAP.md) for the new enterprise
priority order: **37 PLANNED slices**, with dependencies, rollout boundaries
and acceptance criteria. Covers the seven existing capability gaps plus Bot /
credential stuffing, device/behavior signals, threat intelligence, upload AV,
application CSRF, Cookie integrity and WebSocket message inspection.
Next proposal: E00.1 exact-version qualification, then E00.2 workload/corpus.
This is planning only, not approval to implement. Historical Phase/API plans
below remain background; no qualification or release state is promoted.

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


## Maintenance checkpoint — 2026-10-24

The five issues from the 10/23 operation review are fixed: cross-URL forms,
field-only change scope, wizard Back data, deleted-prefix undo, durable draft
discard. New Admin method: `DELETE /api/config?draft=1` (Operator/Admin only).
No new detection capability or API-9 scope. Next remains pinned Go and real VM
qualification before rebuilding/releasing.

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


## Maintenance checkpoint — 2026-10-18 — Approved UX pass implemented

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

Implemented: (1) edit guards, (2) draft/active state and apply review, (3) progressive
independent API reads, (4) site wizard, (5) event/page/field workflow and undo,
(6) scan progress/new fields, (7) searchable endpoints and validated dialogs,
(8) persistent load/error/retry state, (9) attention summary, (10) inline validation,
modal keyboard/focus handling and responsive layout. No AV/CSRF/full enterprise-WAF
feature parity or new API-9 functionality is claimed. Next is qualification, not
further feature expansion; follow AI_HANDOFF.md.


## Maintenance checkpoint — 2026-10-17

Operator language and console-startup repair implemented. This adds no detection
capability or new API-security slice. Nine Node console tests and eighteen Python
gates pass locally. Exact changed bytes still require the Go 1.26.9+ build/vet/test/
race gates on a host with Go installed; previous qualification records do not
qualify these edits. See OPERATOR_GUIDE.md and AI_HANDOFF.md.


## Current canonical addendum — 2026-10-15 — Root test-suite correctness fixes (L7, API-3/6/7/8)

This slice restores a fully green root test suite on top of the 2026-09-30 TLS
Session Resumption baseline. Project state remains
**IMPLEMENTED_TESTING_DEFERRED**; no new features or API-9 scope. API-6/7/8
scope is retained. Engine (production code) fixes:

- **L7 abuse limiter fail-open (security).** `evictOldestIdleLocked` evicted the
  oldest idle entry regardless of age, so at shard saturation every new identity
  could reclaim a slot and receive a fresh full-capacity bucket. Eviction now
  only reclaims entries idle *and* past the idle TTL; recent identities fall to
  the bounded shared overflow bucket (fail-closed), matching the documented
  intent in `l7_abuse.go`.
- **API-8 GraphQL schema contracts lost all types.** `cloneGraphQLContract`
  replaced `Types`/`FieldTypes` with empty maps before ranging over them, so
  every clone (runtime enforcement snapshot, Admin responses, persistence and
  load) dropped all declared types and field types. Fixed to copy from the
  source maps.
- **API-8 operation fingerprint cardinality.** The document fingerprint folded
  in declared variable names/types, so unused `$var` declarations minted new
  operation identities (escaping learned per-operation baselines) and an
  inlined literal and its parameterized form diverged. The fingerprint is now
  structural only; variable types remain in `VariableTypes`.
- **API-7.2 named path locators never linked relationships.** Runtime path
  samples are positional (`param_N`) while contract- and operator-declared path
  locators carry declared names (`orderId`, `id`). New
  `objectLocatorStore.activePathLocator` binds a named path locator only when
  the operation has exactly one dynamic segment (ambiguous multi-segment names
  are not guessed); the object fingerprint is keyed by the resolved locator.

Test-harness corrections (engine behavior unchanged):

- API-6.2/6.3/6.4 sequence tests now couple the store clock (`s.now`) to the
  simulated clock **before** training loops; previously periodic
  `publishSnapshot()` prune passes ran against wall-clock and evicted the
  historical simulated edges mid-training.
- `TestL7AbuseStateIsBoundedPerShard` asserted the pre-hardening fail-open
  behavior (every one of cap+64 same-instant identities admitted); it now
  asserts the real invariant (bounded state, shard fills to cap) consistent
  with `TestProductionL7SaturationUsesBoundedOverflowBucket`.
- `TestDriftAgainstLiveLearnedSchemaTaxonomy` fixture now sets `Site` so the
  intentional site/host scoping of `UNDECLARED_ENDPOINT` applies.
- Removed the accidental nested `return/` repository copy whose test file broke
  `go vet ./...` and `go test ./...` module-wide.

CI source-gate restoration (same slice): four source gates also failed on
`origin/main` because later snapshot commits re-introduced files that the
2026-09-28 code-duplication consolidation and API-8 post-audit cleanup had
removed. None were reachable (no references, routes or `init` hooks from the
remaining tree), so they were removed again: `investigation.go`,
`security_timeline.go`, `change_audit.go`, `security_export.go`,
`debug_lifecycle_v2.go`, `debug_retention_worker_v2.go`, `debug_evidence.go`,
`debug_evidence_ops_v2.go`, `support_bundle_v2.go`, `security_state.go`,
`security_event.go`, `deployment_readiness.go`, `reliability.go`,
`vectorscan_qualification.go`, `vectorscan_audit_store.go`,
`vectorscan_transition_audit.go`, `schema_api2_continuation.go`,
`pki_hardening.go`, `internal/coverage/report.go`, their obsolete tests, and
the non-shipping `web/` tree. `debug_sanitize.go` is restored as the single
debug sanitization path used by `debug_bundle.go`. Two gates were corrected
without weakening them: the API-12 `writeJSON` arity check now ignores method
calls such as `dashboardReader.writeJSON(w, status, v)` (bare package calls
are still rejected), and the Markdown review gate accepts any dated review
marker and any `MARKDOWN_REVIEW_*.md` ledger so the 2026-09-29 review pass is
recognized. All 18 CI source gates PASS; `go test -race ./...` PASS.

Go toolchain migration (same slice): Go 1.25 is end-of-life (go1.27.2 is
released; go1.25.14 is the final 1.25 patch). govulncheck reported 11 reachable
standard-library vulnerabilities in go1.25.14 — including HTTP/2 server crash
and memory exhaustion (GO-2026-6617, GO-2026-6603), HTTP/1 and HTTP/2
connection desynchronization, a MIME header memory-limit bypass, a crypto/tls
ECH parsing flaw and two html/template escaping flaws — all fixed only in
go1.26.9+. The project therefore moves to **Go 1.26**: `go.mod` declares
`go 1.26.0` with `toolchain go1.26.9` (so `GOTOOLCHAIN=auto` hosts select the
patched release, not go1.26.0); `golang.org/x/net` v0.60.0, `golang.org/x/sync` v0.23.0 and
`golang.org/x/text` v0.42.0; CI `go-version: '1.26'`; `build.sh`,
`qualify-release-host.sh`, `run-phase1-qualification.sh`,
`release-security-scan.sh` and the package builder require Go >= 1.26.0; and
the CLAUDE.md root gate is now the Go 1.26 tidy and root-build gate. CI pins
govulncheck to v1.9.0 (the newest release, which itself requires Go >= 1.26)
rather than `@latest`, so a future tool release cannot silently break CI. Dated evidence that records "Go 1.25" results is
historical and is intentionally not rewritten.

Validation (Go 1.26.9, linux/amd64): `go mod tidy -diff` clean,
`CGO_ENABLED=0 go build ./...` PASS, `go vet ./...` PASS,
`tools/tests/test-go-root-shape.sh` PASS (131 files), `CGO_ENABLED=0 go test ./...`
PASS (all packages), `CGO_ENABLED=1 go test -race ./` PASS. Native VectorScan,
realcoraza and hardware qualification gates were not run in this environment
and are not claimed.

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
| API-1 Discovery + Operation Normalization | `IMPLEMENTED_TESTING_DEFERRED` | durable operation inventory, metadata, controls/UI; 4/4 exact-source isolated tests PASS |
| API-2 Typed Schema Learning | `IMPLEMENTED_TESTING_DEFERRED` | live typed collector, lifecycle, privacy controls, persistence; 4/4 core isolated tests + 1/1 lifecycle-handler test PASS |
| OpenAI SchemaCandidate review | `IMPLEMENTED_TESTING_DEFERRED` | Responses API Structured Outputs, advisory-only; OpenAI source/isolated gates PASS |
| API-3 OpenAPI Contract Management | `IMPLEMENTED_TESTING_DEFERRED` | persistence, import/export, params/enums/security, expanded drift; API-3 source gate + isolated harness PASS |
| API-4 Positive Schema Enforcement | `IMPLEMENTED_TESTING_DEFERRED` | reviewed immutable profiles; LEARN/DETECT/ENFORCE, exceptions, rollback, bounded violation evidence; local API-4 gates PASS |
| API-5 JWT + Identity-aware Policy | `IMPLEMENTED_TESTING_DEFERRED` | verified JWT/JWKS identity context, DETECT/ENFORCE operation policy, bounded durable evidence; API-5 17-test + race + 72-check source gate PASS |
| API-6.1 Sequence Foundation | `IMPLEMENTED_TESTING_DEFERRED` | bounded/private sessions and transitions, TTL/caps, atomic snapshots and persistence; 33-check source gate PASS; Go tests/race blocked by missing toolchain |
| API-6.2 Workflow Learning | `IMPLEMENTED_TESTING_DEFERRED` | LEARN-only workflow model; source gate 56 PASS; Go 1.25 targeted/race BLOCKED_ENVIRONMENT/NOT_RUN |
| API-6.3 Sequence Anomaly Detection | `IMPLEMENTED_TESTING_DEFERRED` | DETECT-only bounded anomaly evidence; source gate 45 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-6.4 Sequence Operations + Hardening | `IMPLEMENTED_TESTING_DEFERRED` | site-scoped LEARN/DETECT, exception CRUD, reset/relearn, recent-session evidence and full operations console |
| API-7.1 Object Locator Discovery | `IMPLEMENTED_TESTING_DEFERRED` | normalized locator discovery + bounded keyed evidence; source gate 83 PASS; Go 1.25 targeted/race BLOCKED_ENVIRONMENT/NOT_RUN |
| API-7.2 Identity/Object Relationship | `IMPLEMENTED_TESTING_DEFERRED` | API-5 verified identity pseudonyms correlated with API-7.1 keyed object evidence; bounded async persistence; no ownership/BOLA/enforcement verdict |
| API-7.3 BOLA Detection | `IMPLEMENTED_TESTING_DEFERRED` | bounded non-enforcing BOLA candidate evidence; source gate 110 PASS |
| API-7.4 BOLA Policy/Evidence/Console | `IMPLEMENTED_TESTING_DEFERRED` | REVIEW/SUPPRESS evidence policy, structured workflow/reopen semantics and complete console; source gate 156 PASS |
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

Handover checkpoint: 2026-09-17 (Asia/Taipei)

Historical roadmap lineage starts from `waf-proxy-vectorscan-learning-coraza37-2026-09-04.zip`; the current continuation point is the 2026-09-17 root-build-integrity repair described above. VectorScan remains the selected regex-acceleration direction. Do **not** reopen XDP-vs-VectorScan selection unless the owner explicitly asks to revisit it.

## Status vocabulary

Implementation states used for current roadmap decisions:

- **PLANNED** — approved but not implemented.
- **IMPLEMENTED_TESTING_DEFERRED** — implementation exists, but required validation is blocked or not yet run.
- **TESTED** — mandatory tests for that scope have executed successfully.
- **RELEASED** — explicitly approved after all release-blocking gates.

Evidence within a state uses `PASS`, `FAIL`, `BLOCKED`, `NOT_RUN`, and
`NOT_CONFIGURED`. Historical sections may contain the legacy labels `DONE` and
`QUALIFICATION_REQUIRED`; interpret `DONE` as implementation presence only and
`QUALIFICATION_REQUIRED` as `IMPLEMENTED_TESTING_DEFERRED` unless a later gate
explicitly promotes the scope.

## Current implementation baseline

| Area | Status | Current truth |
|---|---|---|
| P0 hot-path cleanup | IMPLEMENTED_TESTING_DEFERRED | circular rings, atomic disabled gates, shared request-body prefix, reduced allocations |
| P0-A proxy buffering | IMPLEMENTED_TESTING_DEFERRED | ReverseProxy BufferPool and streaming-safe FlushInterval behavior |
| P0-B load balancing | IMPLEMENTED_TESTING_DEFERRED | zero-allocation member selection and removal of per-request member context handoff |
| P0-C observations | IMPLEMENTED_TESTING_DEFERRED | bounded async observation plane with non-blocking enqueue |
| P0-D match logging | IMPLEMENTED_TESTING_DEFERRED | independent bounded async aggregation/logging plane |
| P1 response inspection | IMPLEMENTED_TESTING_DEFERRED | inherit/on/off response-body inspection plus configurable response-body limit |
| P1 backend transport | IMPLEMENTED_TESTING_DEFERRED | configurable connection pool, shared pool transport, retired idle-connection cleanup |
| P2 non-XDP hardening | IMPLEMENTED_TESTING_DEFERRED | release scripts fixed, AI lazy sampling, AI queue hardening, atomic blocklist, statusRecorder correctness |
| Benchmark harness | IMPLEMENTED_TESTING_DEFERRED | backend/http/coraza/l4/compare modes and JSON/profile output |
| TLS acceleration C1-C3 | IMPLEMENTED_TESTING_DEFERRED | optional NGINX/OpenSSL frontend, modern HTTP/2 syntax, kTLS/QAT detection/fallback; real QAT hardware remains unqualified |
| Coraza dependency | IMPLEMENTED_TESTING_DEFERRED | source pinned to Coraza v3.7.0 and Go 1.25.0; real release-host execution still required |
| VectorScan Learning Accelerator | IMPLEMENTED_TESTING_DEFERRED | conservative grouped acceleration, transaction-final Coraza truth, Learning/FAILSAFE state machine, optional native libhs |
| XDP prefilter | PLANNED | separate future L3/L4 feature; no longer part of the current selection decision |

## Phase 0 — Mandatory release-host qualification

**Status: IMPLEMENTED_TESTING_DEFERRED — release-host qualification is not yet complete.**

Run on a Linux release/target host with:

- Go >= 1.25.0
- real Coraza v3.7.0 module/dependencies
- `pkg-config`
- real `libvectorscan-dev` / libhs
- the production or representative OWASP CRS ruleset

Qualification automation added 2026-09-07:

- `./qualify-release-host.sh --preflight` validates Linux, the **installed local** Go toolchain without auto-download, exact Go/Coraza pins, CGO compiler, `pkg-config libhs`, and real VectorScan provenance. Exit code 3 means the host is **BLOCKED**, not that a WAF correctness gate failed.
- `./qualify-release-host.sh --core` runs the required native build/test/race path, the explicit real-Coraza truth gate, the native multi-pattern compile/scan semantic gate, and a `go.mod`/`go.sum` drift check.
- `internal/vectoraccel/scanner_native_gate_test.go` is built only with `vectorscan && cgo` and semantically exercises the native `hs_compile_multi` + `hs_scan` path. It only counts as real VectorScan evidence when release provenance is established; ABI-only shims remain non-production evidence.

Required gates:

1. `WAF_VECTORSCAN=required ./build.sh` succeeds without stubs or ABI shims.
2. `go test -tags realcoraza -run 'TestRealCoraza' ./...` passes against real Coraza v3.7.0.
3. DetectionOnly + `nolog` truth gate proves `tx.MatchedRules()` contains the match while ErrorCallback remains silent.
4. Real libhs `hs_compile_multi` and `hs_scan` execute and return the expected pattern IDs in `TestNativeVectorScanCompileAndScanGate`.
5. Native CGO race/regression passes on the release architecture.
6. Install/upgrade/uninstall/doctor smoke passes on a clean Debian/Ubuntu VM.
7. NGINX/OpenSSL frontend `nginx -t` and HTTPS/HTTP2 end-to-end smoke passes.
8. If the target advertises kTLS/QAT, verify ACTIVE behavior separately; do not infer activation from capability detection.

Current 2026-09-07 packaging-host execution: the new preflight ran and correctly returned **BLOCKED** because the installed local toolchain is Go 1.23.2 and no `pkg-config libhs` / verified real VectorScan installation is present. Therefore gates 1-5 remain `NOT_RUN`; no PASS has been promoted from stub/ABI evidence.

**Exit criterion:** all mandatory real Coraza + real VectorScan correctness gates PASS. Performance is useful evidence but is not a prerequisite for choosing VectorScan; the choice is already made.

## Phase 1 — VectorScan Learning production qualification

**Status: IMPLEMENTED_TESTING_DEFERRED — production runner exists; real release-host/corpus execution remains mandatory.**

Start in DetectionOnly with representative CRS and traffic/corpus. Keep Coraza authoritative.

Required validation:

- confirm every eligible group starts/re-enters Learning when its semantic fingerprint changes;
- verify `VectorScan candidates ⊇ Coraza actual matches` for all observed eligible groups;
- hard requirement: observed false negatives = 0;
- verify native scan error -> affected group `FAILSAFE` -> Coraza-only;
- verify persisted learning state survives normal restart but invalidates on rule/Coraza/VectorScan/adapter fingerprint change;
- verify HTTP/2 concurrent identical requests remain transaction-correlated through request context;
- verify verification-sampled no-hit requests still run full Coraza and can force FAILSAFE;
- verify private internal control headers cannot be supplied by clients and never reach backends;
- exercise config reload while requests are in flight to validate native DB/scratch retirement;
- collect `wafbench` RPS/latency/CPU/profile data only as optimization evidence, not as a technology-selection gate.

**Promotion rule:** a group may enter ACCELERATED only after configured Learning thresholds and zero observed false negatives. Any mismatch returns the group to FAILSAFE/Coraza-only.

## Phase 2 — Expand VectorScan coverage conservatively

**Status: IMPLEMENTED_TESTING_DEFERRED — Slices A-C source implementation exists, but production promotion remains blocked until Phase 0/1 qualification passes.**

Current eligible scope is intentionally narrow: standalone positive `@rx` over reproducible request sources and supported transforms. Expand only when exact Coraza input semantics can be reproduced and regression-tested.

Candidate increments, in order:

1. additional exact transforms with byte-for-byte parity tests against Coraza;
2. more fixed-name request-header cases;
3. selected additional single-value request variables;
4. only then investigate ARGS or body-oriented groups, with explicit normalization/parser parity tests;
5. chains, negated operators, multi-variable selectors, dynamic macro semantics and unsupported transforms remain Coraza-only until a formal semantic design exists.

Do not increase coverage by weakening the zero-false-negative rule.

Implementation progress (2026-09-14):

- Slice A: conservative capability matrix/report foundation.
- Slice B: CRS single-rule metadata parser/analyzer foundation.
- Slice C: deterministic CRS ruleset ingestion, Include/IncludeOptional expansion, duplicate-ID inventory, Coverage Report v2, and `wafctl coverage analyze`.
- Slice C also narrows analyzer eligibility to the exact **current runtime** VectorScan classifier semantics; the analyzer does not claim broader coverage than the dataplane actually supports.
- No Slice A-C analyzer result is a promotion signal by itself. Real Phase 1 differential evidence and zero observed false negatives are still mandatory before ACCELERATED.

## Phase 3 — Release engineering and supply-chain hardening

**Status: IMPLEMENTED_TESTING_DEFERRED.**

Implemented in source on 2026-09-14:

- `release-security-scan.sh` records `govulncheck` as PASS/FAIL/BLOCKED/NOT_RUN without fabricating evidence; `required` mode can make scan availability a release gate.
- `tools/release_evidence.py` generates deterministic SPDX 2.3 and CycloneDX 1.5 SBOMs from the pinned Go module graph plus release provenance.
- release evidence records Go directive/runtime, Coraza pin, CRS tree digest when supplied, VectorScan/libhs provenance, NGINX and OpenSSL versions.
- `build-release-artifact.sh` supports `SOURCE_DATE_EPOCH` / `--source-date-epoch`, truthful `SOURCE_ARCHIVE` identity, generated source manifests/SBOM/provenance evidence, and optional detached minisign signing. Binary portable/native identity is reserved for actual outputs of `build.sh`.
- `build.sh` records the realized binary build variant plus binary SHA-256 provenance in `BUILD_PROVENANCE.json` / `BUILD_SHA256SUMS.txt`.
- `verify-release-artifact.sh` rejects duplicate/encrypted/unsafe/symlink/special/oversized/group-writable/world-writable entries and secret/private-key-like filenames; verifies source bytes/modes, complete source/release manifests, source-bound evidence, provenance cross-digests, and SBOM dependency parity with `go.mod`.
- `release-artifact-negative-tests.sh` automates malicious/corrupt archive rejection for traversal, secret files, symlinks, duplicate entries, executable-mode loss and installer replacement.
- `verify-reproducible-source-release.sh` rebuilds the same source release twice with a fixed epoch and requires byte-identical ZIP SHA-256.
- organizational release signing remains **NOT_CONFIGURED** unless an approved minisign key/process is explicitly supplied; no signing key is bundled or generated by the project.
- Phase 3 Truth-Boundary Repair consolidates coverage/runtime eligibility in `internal/capability`, aligns `IncludeOptional` handling, binds govulncheck evidence to the source manifest, removes source-as-binary identity, adds manifest-completeness checks, and adds detached signature verification commands.
- Unsigned release evidence is explicitly integrity-bound but **not authenticated**; authenticity requires detached signature verification with an approved public key.

Qualification boundary: implementation of release tooling does not turn an unavailable `govulncheck`, real Coraza, real VectorScan, production CRS, kTLS, QAT, install/upgrade or target-host gate into PASS evidence.

## Phase 4 — Existing security/product backlog

**Status: IMPLEMENTED_TESTING_DEFERRED.**

The bullets below are the original backlog description. Their source foundations were subsequently implemented in the Phase 4 Slice A-F entries later in this roadmap; production/live qualification remains deferred.

The older backlog remains valid unless the owner reprioritizes it:

- L7 abuse controls using the already normalized trusted client IP: per-IP rate limits, connection caps, TLS-handshake caps;
- manual CIDR allow/deny lists with allow-over-deny precedence and optional TTL;
- custom block page + request correlation ID carried through match/access/syslog evidence;
- persistent security state for AI blocklist, learner/security aggregates, notification/session/audit state;
- PKI Slice 3: SSRF-safe CRL URL retrieval, refresh scheduling/deduplication, last-known-good retention, PKI status/manual refresh and related audit/RBAC;
- dependency vulnerability scanning and deployed Linux validation for remaining PKI paths.

## Deferred architecture work

- XDP prefilter: DEFERRED. It is complementary to VectorScan, not an alternative currently under selection.
- AF_XDP / DPDK / SmartNIC/DPU / GPU: DEFERRED unless a future throughput target justifies the architectural cost.
- Deep Coraza fork: do not do this. Keep Coraza authoritative and VectorScan optional/fallback-safe.
- QAT hardware-specific optimization: only qualify on actual supported hardware; software/kTLS/QAT frontend modes must remain optional.

## Immediate next development instruction

**Priority 0 is root build integrity, not another feature slice.** Apply the
prepared repair to a branch based on current/audited `main`, run the exact Go
1.25 CI tidy/build/vet/test/race/real-Coraza sequence, and merge only through a
PR with required CI. After root buildability is proven, build real DEB/RPM
artifacts with `./waf-package`, then execute package lifecycle and clean-host
qualification. Do not start a new feature phase while the root build gate is
BLOCKED.

## Cross-cutting mandatory gate — Artifact Packaging Integrity

**Implementation state: TESTED; gate is REQUIRED FOR EVERY FUTURE RELEASE.**

The release artifact itself is a production surface. Source tests do not prove that a ZIP, installer, or deployment bundle contains the validated files.

Every future release must therefore run the post-packaging gate documented in `RELEASE_PROCESS.md` and `TESTING.md`. For WAF source ZIPs:

1. create the ZIP with `build-release-artifact.sh` or an equivalent controlled process;
2. generate `RELEASE_MANIFEST.txt` inside the artifact;
3. extract into a clean temporary directory;
4. reject CRC errors, unsafe paths and symlinks;
5. validate required files, critical script sizes, shebangs, executable modes and shell syntax;
6. compare the complete packaged source set against the validated source tree by SHA-256 and Unix mode;
7. independently verify every manifest hash;
8. run feasible artifact-level smoke checks;
9. keep any unavailable real Coraza/VectorScan/CRS/QAT/kTLS gates explicitly `NOT_RUN`.

No artifact is releasable solely because source-tree tests passed. This gate is mandatory and is independent of Phase 0 real release-host qualification.

## Debug & Evidence Capture / Supportability Slice

**Status: IMPLEMENTED_TESTING_DEFERRED.**

Implemented in source:
- bounded, opt-in per-site/tenant debug capture with an atomic disabled fast path;
- server-generated transaction/request IDs and exact request-context correlation;
- request/response/TLS/proxy-LB metadata plus transaction-final Coraza `MatchedRules()` evidence;
- VectorScan candidate/eligible-match/false-negative evidence when an observation exists; absence of a VectorScan observation is recorded as `observed:false`, never as zero-FN evidence;
- TTL cleanup, entry limits, exact-tenant lookup/export, sensitive-field masking and body-free default metadata capture;
- admin debug APIs and `wafctl debug capture|stop|list|export`;
- `wafctl doctor` backed by runtime/dependency/TLS/VectorScan status;
- `wafctl support bundle` with sanitized config, logs, metrics, debug status, dependency evidence, SPDX-formatted SBOM evidence, manifest and SHA-256 list;
- install/upgrade/uninstall/doctor integration for `/usr/local/bin/wafctl`.

Still qualification-required:
- full repository Go regression on Go 1.25;
- live production debug-capture/privacy validation;
- real release-host Phase 1 differential corpus run;
- operational smoke of `wafctl` against a running installed appliance.

## Phase 1 runner implementation

`run-phase1-qualification.sh` and `cmd/wafqualify` now execute the mandatory real differential gate on a qualified host. They use real Coraza DetectionOnly transactions and transaction-final `MatchedRules()`, the same native VectorScan plan/scanner path, and compare only the deliberately eligible rule set. PASS requires zero observed false negatives and a configurable minimum of eligible Coraza match evidence. Missing Go/libhs/rules/eligible evidence returns BLOCKED/NOT_RUN; any native scan error or false negative returns FAIL.


## Phase 2 implementation update (2026-09-13)

Implemented qualification corpus schema foundation and differential false-negative gate helpers. Full runtime qualification remains deferred until real Go 1.25, Coraza v3.7.0 execution and libvectorscan are available.


## Phase 2 Slice B continuation

Implemented evidence operations, retention policy foundation, support provenance/SBOM evidence models, and VectorScan audit store. Full regression and real qualification remain deferred.


## Phase 2 Coverage Expansion Slice A

Implemented source slice:
- conservative VectorScan coverage capability matrix
- rule eligibility evaluation
- transform capability registry
- coverage report model
- unsupported scopes remain Coraza-only

Status: IMPLEMENTED_TESTING_DEFERRED


## Phase 4 Slice A Trusted Client Identity Foundation
Status: IMPLEMENTED_TESTING_DEFERRED



Phase 4 Slice A follow-up: added client identity audit event model constants CLIENT_IDENTITY_RESOLVED and CLIENT_IDENTITY_HEADER_REJECTED.

---

# Phase 4 Slice B — L7 Abuse Controls

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented:
- L7 abuse control boundary
- trusted client identity reuse
- continuous token bucket keyed by site + trusted identity
- 64 sharded state maps and per-entry locking; no global limiter mutex
- hard per-shard state bound with amortized idle pruning/eviction
- panic-safe deferred active-request release
- concurrent request tracking and 429 response boundary

Deferred:
- per-site/per-PagePolicy configured limit overrides
- TLS handshake-rate enforcement
- production tuning and traffic/load qualification

---

# Phase 4 Slice C — Manual CIDR Policy

Status: PLANNED

Scope:
- CIDR allow list
- CIDR deny list
- priority evaluation
- policy evidence
- optional TTL lifecycle

Boundary:
- consumes trusted client identity from Slice A
- does not replace Coraza authority
- does not introduce distributed policy storage


## Slice C Update
Manual CIDR Policy Engine implementation completed. Status: IMPLEMENTED_TESTING_DEFERRED.

## Phase 4 Slice D — Custom Block Page / Correlation
Status: IMPLEMENTED_TESTING_DEFERRED
Completed implementation foundation:
- request correlation ID
- HTML/JSON block response abstraction
- security event model foundation


## Phase 4 Slice E — Persistent Security State

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented foundation: security state models and in-memory persistence abstraction. Production database durability, HA replication, retention tuning, and external integrations remain deferred.


## Phase 4 Slice F — PKI Slice 3 Hardening
Status: IMPLEMENTED_TESTING_DEFERRED

Implemented foundation: CRL retrieval validation, refresh state model, and last-known-good retention boundary.


## Phase 5 Slice A — Runtime Qualification Closure

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented: runtime qualification evidence schema foundation. Real Go 1.25, Coraza v3.7.0 transaction, and libvectorscan runtime gates remain NOT_RUN until executed on a qualified release host.


## Phase 5 Slice B — VectorScan Production Qualification

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented: qualification evidence model, Coraza vs VectorScan differential gate foundation, and zero false-negative failsafe boundary. Real CRS corpus replay, real libvectorscan runtime execution, and production qualification remain NOT_RUN.


## Phase 5 Slice C — Enterprise Deployment Readiness (IMPLEMENTED_TESTING_DEFERRED)

Added deployment readiness evidence foundation:
- preflight report model
- health/readiness evidence boundary
- deployment diagnostics foundation

Runtime deployment qualification remains NOT_RUN until executed on target environments.


## Phase 5 Slice D — Security Operations Experience

Status: PLANNED / NOT IMPLEMENTED

The earlier repository contained model-only placeholder files for Security Event Timeline, Investigation Search, Change Audit, Security Evidence Export, and a second debug lifecycle/retention design. They had no runtime store/API/Console wiring and were removed during API-8 post-audit hardening rather than being misrepresented as implemented functionality. Existing real debug capture/evidence/export remains implemented through `debug_bundle.go`, `support_api.go`, `wafctl`, and the SYSTEM Console.


## Phase 5 Slice E — Reliability Qualification

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented reliability qualification foundation:
- failure scenario evidence model
- recovery qualification boundary
- dependency/resource failure scenario ledger

Real failure injection and production reliability qualification remain NOT_RUN.

## Phase 5 Slice F — Performance Certification

**Status: IMPLEMENTED_TESTING_DEFERRED.**

Implemented in source on 2026-09-16:

- extended the existing `cmd/wafbench` harness instead of creating a second benchmark stack;
- added `wafbench certify` with hash-bound evidence inputs for `reverse_proxy_baseline`, `coraza_crs`, and optional `vectorscan_assisted` full-proxy runs;
- added system/run-shape comparability checks covering OS/arch/CPU/Go identity, host identity when recorded, worker/concurrency count, GOMAXPROCS, and average request/response workload size;
- added target-aware certification using explicit `waf-proxy-performance-target-v1` SLO files. Missing target keeps certification `NOT_RUN` even if benchmark inputs are complete;
- added RPS, application throughput (Mbps/Gbps), p50/p95/p99, process CPU, CPU-us/request, RSS, softirq and optional network Gbps evidence snapshots;
- added load-generator saturation warnings so generator-limited results are not treated as WAF ceilings;
- added optional prior-report regression deltas for RPS and p99 without inventing an implicit pass/fail threshold;
- VectorScan-assisted certification is blocked unless a real Phase 1 `wafqualify` report is supplied with `result=PASS`, `zero_false_negatives=true`, and `false_negative_count=0`;
- added `qualification/performance/` operator documentation, target example, and explicit `NOT_RUN` placeholder evidence.

Truth boundary:

- no end-to-end performance benchmark was executed on this packaging host;
- no production sizing target was approved or evaluated;
- no Gbps/RPS number from this slice is a production sizing claim;
- real Performance Certification remains `NOT_RUN` until the same artifact is measured on a qualified host and an approved target is supplied;
- VectorScan remains optional acceleration and Coraza remains authoritative.

Source-baseline hygiene repair performed while entering Slice F: the supplied Slice E ZIP contained a stale nested `waf-work/` source mirror. Five Phase 5 Slice B `qualification/vectorscan` files existed only in that mirror, and `replay.go` had a mismatched package declaration. Those files were restored to the canonical source path, the package mismatch was repaired, and the stale duplicate source tree was removed. This repair changes no dataplane decision semantics.

## Phase 5 Slice G — External HSM / PKCS#11 Support

**Status: IMPLEMENTED_TESTING_DEFERRED.**

Implemented in source on 2026-09-16:

- `internal/hsm` provider abstraction with an explicit native `pkcs11` build tag and a fail-closed non-native stub;
- independent `WAF_HSM_PKCS11=off|auto|required` build policy so HSM support does not depend on enabling VectorScan;
- configurable approved module directories plus exact module path, slot/token, key label and/or CKA_ID selectors;
- Linux module hardening: absolute clean path, regular non-symlink file, root-owned approved path, and no group/world write permission;
- PKCS#11 module/session/login/private-key lifecycle with exact one-key lookup and bounded session/module reference management;
- Go TLS `crypto.Signer` integration for RSA PKCS#1 v1.5, RSA-PSS and ECDSA signing paths;
- certificate/public-key association proof by challenge signature before runtime swap;
- PIN secret references limited to `env:NAME` or protected `file:/absolute/path`; inline PINs are rejected and resolved byte copies are zeroed after login;
- admin/API secret-reference redaction, including both GET and config PUT responses;
- provider/slot/token/key health model and `/api/hsm/status` runtime endpoint;
- fail-closed TLS signing behavior and explicit rejection of filesystem-key fallback or external TLS frontend fallback;
- HSM audit events restricted to `provider`, `slot`, `key_reference`, `operation`, and `result`, with matching syslog export;
- mock/native-fixture tests for signer/TLS association, session/login/key lookup, secret handling, audit fields, and signing failure;
- `cmd/hsmqualify` plus separate SoftHSM and real-vendor qualification runners/evidence classes;
- checked-in SoftHSM and real-vendor evidence placeholders remain `NOT_RUN` until those environments are actually exercised.

Truth boundary:

- isolated HSM package tests on the packaging host are source-level/mock-native evidence only;
- SoftHSM tooling/module is not installed on this packaging host, so SoftHSM qualification remains `NOT_RUN`;
- real vendor HSM qualification remains `NOT_RUN` until the exact vendor module/token/key/login/failover/TLS path is executed on real production-class infrastructure;
- no mock or SoftHSM result may upgrade the real-vendor gate;
- canonical repository-wide Go 1.25 validation remains separate from the isolated local Go 1.23 HSM harness.

## Enterprise Linux Distribution Packaging

This stage follows Phase 5 and formalizes Linux package delivery. It is a deployment/distribution stage, not a new WAF detection phase.

### Slice A — Debian / Ubuntu DEB Packaging

**Status: IMPLEMENTED_TESTING_DEFERRED.**

Implemented on 2026-09-16:

- deterministic binary `.deb` builder under `packaging/deb/`;
- formal `/usr/bin` and systemd package layout;
- dpkg conffile preservation for WAF configuration;
- one-time admin-token creation with upgrade preservation and no secret value in package-manager output;
- persistent `/var/lib/waf-proxy` systemd `StateDirectory`;
- network-free maintainer scripts and explicit CRS provisioning boundary;
- package verifier and reproducible fixture-package test;
- native VectorScan packages fail closed unless the target distribution runtime dependency is explicitly supplied.

Truth boundary: the local host cannot build the canonical Go 1.25 binaries, so a production `.deb` from the real WAF binaries is BLOCKED here. Fixture `.deb` PASS validates package mechanics only. Clean Debian/Ubuntu install qualification remains NOT_RUN.

### Slice B — RHEL-family RPM Packaging

**Status: IMPLEMENTED_TESTING_DEFERRED.**

Implemented on 2026-09-16 for RHEL, Rocky Linux, AlmaLinux, and Oracle Linux:

- provenance/checksum-bound binary RPM builder under `packaging/rpm/`;
- real `waf-proxy.spec` with standard `/usr`/`/etc`/`/var`/systemd paths;
- `%config(noreplace)` for operator configuration and explicit `.rpmnew` preservation semantics;
- one-time break-glass admin secret creation with no upgrade regeneration or package-manager secret output;
- persistent `/var/lib/waf-proxy` and `/var/log/waf` ownership/state model;
- fresh-install no-autostart plus controlled `try-restart` only for services already active on upgrade;
- offline-safe scriptlets with no CRS/package/network fetch;
- SELinux-aware policy boundary: no `setenforce`, `audit2allow`, `semanage`, or ad-hoc policy module injection from RPM scriptlets;
- exact x86_64/aarch64 ELF-to-RPM architecture binding;
- deterministic payload ordering/build-time controls and source-level package verifier;
- native VectorScan package builds fail closed unless the exact target-distribution runtime dependency is supplied explicitly.

Truth boundary: this Debian packaging host lacks `rpmbuild`, `rpm`, and `rpm2cpio`, so an actual fixture RPM and RPM-byte reproducibility gate are BLOCKED here. The production Go 1.25 RPM is also BLOCKED by the unavailable toolchain. Clean RHEL-family and SELinux-enforcing qualification remain NOT_RUN.

### Slice C — Package Upgrade / Rollback Qualification

**Status: IMPLEMENTED_TESTING_DEFERRED.**

Implemented on 2026-09-16:

- one offline-safe lifecycle qualification runner for both DEB and RPM package managers;
- destructive execution is opt-in, root-only and guarded by an exact dedicated-host acknowledgement;
- SHA-256/native-metadata binding of Version N, Version N+1 and an intentional post-install-failure package;
- operator-modified config, generated admin secret and `/var/lib/waf-proxy` state preservation checks across upgrade, failed upgrade, recovery and rollback;
- service active/inactive-state preservation checks;
- Debian `--force-confold` / `.dpkg-dist` and RPM `%config(noreplace)` / `.rpmnew` conflict evidence when packaged defaults actually change; `.dpkg-old` / `.rpmsave` are captured when emitted but never fabricated;
- deterministic lifecycle fixture builder using `/bin/true` payloads strictly for package semantics, not WAF runtime evidence;
- qualification-only RPM `%post` failure macro compiled only into explicit `qualification` fixture versions; normal RPM builds do not contain the failure branch;
- separate DEB/RPM `NOT_RUN` evidence placeholders and an operator guide.

Executed here: lifecycle unit/source tests PASS; deterministic three-package DEB fixture build and preflight PASS; real DEB lifecycle transaction NOT_RUN. RPM source path PASS, while RPM fixture/lifecycle execution is BLOCKED/NOT_RUN because this Debian host lacks the RPM toolchain. Clean-host distribution acceptance remains Slice D.

### Slice D — Clean-host Distribution Qualification

**Status: IMPLEMENTED_TESTING_DEFERRED.**

Implemented on 2026-09-16:

- dedicated-host, root-only, explicit-ack qualification runner under `packaging/cleanhost/`;
- exact distro/version matrix for Debian 12, Ubuntu 22.04/24.04, RHEL 9, Rocky 9, AlmaLinux 9 and Oracle Linux 9;
- RHEL-family acceptance requires SELinux `Enforcing`;
- strict clean-host preconditions reject a pre-existing package, `/etc/waf`, or `/var/lib/waf-proxy`;
- local package SHA/native metadata and local CRS tree digest binding;
- offline native package install/upgrade/remove only (`dpkg` / `rpm`), with no apt/dnf/yum/curl/wget/git dependency or CRS fetch;
- fresh-install no-autostart verification, explicit local CRS provisioning, `waf-doctor --check`, explicit systemd enable/start, `/healthz`, break-glass first-login API and real loopback reverse-proxy traffic smoke;
- upgrade preservation checks for admin secret, operator config and `/var/lib/waf-proxy` state plus repeated health/auth/traffic;
- non-purge removal verification for package/service removal while secret, CRS, operator config (or RPM `.rpmsave`) and persistent state remain preserved;
- checked-in per-platform `NOT_RUN` evidence and a matrix file.

Executed here: clean-host unit/source policy tests PASS; the current Debian 13 shared packaging host is correctly BLOCKED for the Debian 12 matrix and no real clean-host transaction is claimed. All seven supported platform acceptance runs remain `NOT_RUN` until executed on dedicated clean VMs/hosts with real qualified packages and local approved CRS content.

## Project-local package builder utility

Status: `IMPLEMENTED_TESTING_DEFERRED`.

`./waf-package` is the supported developer/release entry point for rebuilding the
project's DEB and RPM after source changes. It must continue to compose the
canonical build and format-specific package verifiers rather than creating an
independent build path. Remaining qualification is execution on a Go 1.25+
release host for a real DEB and on an RPM-capable Go 1.25+ host for a real RPM,
followed by the existing Slice C/D lifecycle and clean-host gates.

## Root Build Integrity Repair

Status: **IMPLEMENTED_TESTING_DEFERRED**

This is a release-integrity repair, not a new feature Slice. Promotion requires
a green Go 1.25 CI run for `go mod tidy -diff`, root build, vet, tests, race, and
real-Coraza gate on the exact repaired commit. Branch protection requiring CI
before `main` merge remains an operational prerequisite.

## OpenAI Connector Hardening

**Status: IMPLEMENTED_TESTING_DEFERRED.**

Implemented Responses API, strict Structured Outputs, secret references, and mock integration tests. Promotion requires the exact source bytes to pass the repository Go 1.25 root gates; live external-provider acceptance remains `NOT_RUN`.


## Future API Security Product Line

The API-aware WAF roadmap is documented in `API_SECURITY_ROADMAP.md` and `API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md`. Current source status: API-1 through API-8 are `IMPLEMENTED_TESTING_DEFERRED`; no API-9 is defined. Go 1.25 qualification remains deferred to the applicable gate.


## API-1 Hardening
Status: IMPLEMENTED_TESTING_DEFERRED
- Operation fingerprinting
- Normalization confidence metadata
- ULID/date normalization hardening
- Regression coverage added

## API Security Current State — 2026-09-24

- API-1 — API Discovery + Operation Normalization: `IMPLEMENTED_TESTING_DEFERRED`.
- API-2 — Typed Schema Learning: `IMPLEMENTED_TESTING_DEFERRED`.
- API-3 — OpenAPI Contract Management: `IMPLEMENTED_TESTING_DEFERRED`.
- API-4 — Positive Schema Enforcement: `IMPLEMENTED_TESTING_DEFERRED`.
- API-5 — JWT + Identity-aware API Security: `IMPLEMENTED_TESTING_DEFERRED`.
- API-6.1 — Sequence Foundation: `IMPLEMENTED_TESTING_DEFERRED`.
- API-6.2 Workflow Learning: `IMPLEMENTED_TESTING_DEFERRED`.
- API-6.3 Sequence Anomaly Detection: `IMPLEMENTED_TESTING_DEFERRED`.
- API-6.4 and API-7.1 through API-7.4: `IMPLEMENTED_TESTING_DEFERRED`.
- API-8: `IMPLEMENTED_TESTING_DEFERRED`; implementation roadmap complete through API-8, with Go 1.25 production qualification still required.

API-3 source includes OpenAPI 3.0/3.1 parsing, local references, contract import/versioning, API-1 operation binding, version/schema comparison, and API-2 drift evidence. No enforcement is introduced. Go 1.25 build/test qualification is deferred to the final qualification gate.


## API-7.1 Object Locator Discovery checkpoint — 2026-09-24

API-7.1 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It adds bounded `ObjectLocator` discovery from API-1 normalized path parameters, API-2 typed path/query/body evidence, matched API-3 OpenAPI contracts, and explicit Reviewer-gated operator INCLUDE/SUPPRESS configuration. Locators are keyed by normalized API-1 operation ID plus location/field; raw object values are transient only and durable value evidence is bounded HMAC-SHA256 fingerprint data protected by a separate mode-0600 key. Client-supplied ownership/tenant headers are not authority, and GraphQL `variables.*` discovery is deferred to API-8.

API-7.1 has no identity/object relationship verdict, tenant-boundary verdict, `BOLA_CANDIDATE`, ownership verdict, BLOCK/DENY/403 path, or ENFORCE authority. OpenAI is absent from the locator authority path. State is bounded by global/per-operation/fingerprint/override caps, 30-day learned TTL, versioned restart validation, existing non-blocking observation-plane ingestion, immediate mutation persistence, RBAC and audit.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83 PASS** from API-1/2 through API-7.1; API-7.1 has **9 targeted test functions present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; root Go shape **107 files PASS**; package-builder **9/9 PASS**; changed-file gofmt, Admin JavaScript and primary shell syntax PASS. Canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain retrieval is unavailable. Next slice: **API-7.2 Identity/Object Relationship**. API-7.3/API-7.4 is `IMPLEMENTED_TESTING_DEFERRED`; API-8 remains `PLANNED`.


## API-7.3 BOLA Detection checkpoint — 2026-09-24

API-7.3 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It adds bounded detection-only candidate evidence for identity/object divergence, verified-tenant/object divergence and recent per-locator object enumeration. It consumes only API-5 verified identity pseudonyms, API-7.1 keyed object evidence and API-7.2 relationship history. Candidate state is capped, TTL-bounded, restart-validated and read-only to Reviewer-or-higher operators. No ownership verdict or request blocking authority is introduced. Source gate 110 PASS; nine targeted Go tests are present; canonical Go 1.25 targeted/race is `BLOCKED_ENVIRONMENT/NOT_RUN`. Next: API-7.4 BOLA Policy/Evidence/Console.

## API-7.4 BOLA Policy/Evidence/Console checkpoint — 2026-09-24

API-7.4 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It completes the API-7 BOLA implementation track with a bounded evidence-handling policy plane and operator workflow. Policies are scoped only by normalized API-1 operation ID, optional API-7.1 locator ID, optional API-7.3 candidate type, and minimum confidence. The only actions are `REVIEW` and `SUPPRESS`; suppression never deletes the underlying API-7.3 candidate. Operator evidence workflow is `OPEN` / `ACKNOWLEDGED` / `DISMISSED` / `RESOLVED` with enumerated reason codes only. New detector evidence after dismissal/resolution reopens the evidence automatically.

API-7.4 is deliberately absent from the API-7.2 relationship processor and API-7.3 detector authority path. It accepts no raw identity/object/tenant/client selectors, arbitrary headers, cookies, Authorization data, or free-text review notes. There is no ownership verdict, request-path `BLOCK`, `DENY`, `403`, or `ENFORCE` authority, and OpenAI is absent from the API-7.4 authority path. State is versioned/revalidated on restart, mutex-protected, TTL/cardinality bounded (1,024 policies; 4,096 reviews; 30-day default policy/review TTL; 180-day policy maximum), immediately persisted on mutation, and included in API security autosave/final flush. Reviewer-only policy/evidence APIs are audited and the embedded console exposes effective policy, evidence workflow, suppression, and reopen status.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100/110/156 PASS** from API-1/2 through API-7.4; **10 API-7.4 targeted Go test functions are present**; OpenAI source contract **16/16 PASS** plus isolated package tests PASS; package-source PASS; root Go source shape **113 files PASS**; package-builder **9/9 PASS**; `gofmt`, Admin embedded JavaScript and primary shell/Python syntax PASS. Canonical Go 1.25 `go mod tidy -diff`, root build/test, API-7.4 targeted tests and API-7.4 race tests remain `BLOCKED_ENVIRONMENT/NOT_RUN` because this host has Go 1.23.2 and external toolchain retrieval is unavailable. API-8 GraphQL Security is the next `PLANNED` slice.

## API-8 GraphQL Security checkpoint — 2026-09-24

API-8 is implemented across parsing/normalization, SDL contract binding, deterministic complexity/field/mutation/subscription/introspection policy, Apollo persisted-query support, verified GraphQL-variable integration into API-7 evidence, and Reviewer-gated `LEARN` / `DETECT` / `ENFORCE` policy plus Admin Console. Any policy edit or bound contract content change returns the policy to `LEARN`; a referenced schema contract cannot be deleted. Only explicit deterministic GraphQL policy in `ENFORCE` may reject traffic. API-6/API-7 learned or inferred evidence and OpenAI cannot promote, mutate or bypass GraphQL enforcement.

Durable GraphQL state excludes raw query documents, literals, raw variable values, Authorization/Cookie/JWT data and unverified claims. SDL is reduced to a digest plus normalized topology; GraphQL object values use API-7 keyed fingerprints and API-5 verified identity only. State and parser resources are bounded, versioned, restart-revalidated, autosaved/final-flushed, and strict mutation APIs are Reviewer-gated and audited.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100/110/156/259 PASS** through API-8; **22 targeted API-8 Go test functions are present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; package-builder **9/9 PASS**; root Go source shape **115 files PASS**; changed API-8 Go files `gofmt`, Admin embedded JavaScript, relevant shell and Python syntax PASS. Canonical Go 1.25 `go mod tidy -diff`, root build/vet/test, API-8 targeted tests and race tests remain `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain retrieval is unavailable. API-8 remains `IMPLEMENTED_TESTING_DEFERRED`, not `TESTED` or `RELEASED`.

The documented API-security implementation roadmap is now complete through API-8. No API-9 is defined. Next gate: canonical Go 1.25 qualification of the exact source/artifact, followed by release promotion only if all required gates pass.

## 2026-09-25 — Production Correctness & Control-Plane Hardening

Current implementation baseline adds the post-audit production/control-plane hardening described in `PRODUCTION_CONTROL_PLANE_HARDENING.md`. Status remains **IMPLEMENTED_TESTING_DEFERRED**. Exact-source source gates pass through API-8 plus post-audit and production-hardening gates (`190/190` for the new hardening gate), but canonical Go 1.25 build/test/race is still BLOCKED_ENVIRONMENT / NOT_RUN. No API-9 is defined and API-6/API-7 learned/inferred signals retain no direct enforcement authority. The source artifact has no `.git` metadata, so source identity is the parent artifact SHA/manifests rather than Git branch/commit provenance.

## 2026-09-28 — Maintenance consolidation checkpoint

Production Correctness & Control-Plane Hardening remains the functional
baseline; Code Duplication Review and Consolidation is a source-maintenance
checkpoint on top of it. It removes superseded/unwired implementations and
centralizes shared parsing without adding a product slice. API-1 through API-8
remain `IMPLEMENTED_TESTING_DEFERRED`; no API-9 is defined.

## 2026-09-30 — Build and Admin Startup Blocker Fix

The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.

`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.

This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
## 2026-09-30 — OWI-1.0 R3 Dashboard Connector

Status remains **IMPLEMENTED_TESTING_DEFERRED**. This is a product integration slice, **not API-9**, and it does not change API-1 through API-8 enforcement authority. The WAF now exposes a separate read-only management reader at `/api/integrations/dashboard/v1` for required ASSET, DETECTION, POLICY and HEALTH lanes using a dedicated digest-only opaque bearer identity. Optional EVENT/ACTION_STATUS remain disabled and `actions=[]`.

R3 controls implemented in source include per-tenant+principal rate/concurrency plus a global ceiling, strict GET-only handling including HEAD rejection, an 8s default request deadline propagated into source sync and context-aware store-lock acquisition, hard snapshot/export/response bounds, durable cursor/snapshot/revision state, non-blocking WAF security export with explicit GAP semantics, fail-closed durability after write errors, opaque-token expiry/rotation/revoke, owner-only non-symlink token/cursor-secret files, TLS >=1.2 on the built-in reader listener, tenant/scope-bound cursors, and allow-listed sanitization. No Dashboard registry/validator/UI code is modified.

Supporting exact connector-source evidence on the available Go 1.23.2 host is **25 PASS / 2 intentional SKIP**, with the same set passing under `-race`; real subprocess SIGKILL→restart/GAP, store contention deadline/retry, injected write failure/recovery, client cancellation, oversize failure, scope reduction, and accelerated retention expiry are covered. The R3 source gate is **38/38 PASS**. The regenerated product return validates **61 files, 18 positive responses, 15 negative cases and 11 transport cases**. Integrated repository Go 1.25 build/vet/test/race remains `BLOCKED_ENVIRONMENT / NOT_RUN`; G2 Dashboard offline acceptance and G3 live TLS/ACL/intended-runtime qualification remain `NOT_RUN`.

<!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->

## 2026-12-27 Addendum (`final-v12` Code-Review Remediation)

- **New enforcement capability note**: Opt-in threat-intel `ENFORCE` (`threat_policy.go`, requires `authorized_use: "LOCAL_TRAFFIC_ENFORCE"`) is a **new enforcement capability** (no longer bypassed by `DNT: 1` or `Sec-GPC: 1`). Governance gates remain `C1–C5 OPEN`, `37 PARTIAL / 0 PLANNED / 0 accepted`, `Merge HOLD / Production NO-GO`.
- **High-severity fixes**:
  1. `preserveCaptchaSecrets` in `admin.go` restores redacted `SiteConfig.LoginCaptcha.SecretKey` on save.
  2. `threat_policy.go` runs opt-in `ENFORCE` even when `DNT: 1` or `Sec-GPC: 1` is sent (privacy headers still suppress passive telemetry counters).
  3. `captcha_challenge.go` coalesces admin audit writes (`captchaAuditCooldown = 60s` per action) and tracks atomic counters (`challenged`/`verified`/`failed`) so internet floods cannot exhaust the admin audit log.
  4. `captcha_challenge.go` raises `captchaMaxNonces = 65536` and enforces per-IP active nonce limit (`captchaMaxNoncesPerIP = 64`) so one attacker IP cannot lock out other users.
  5. `websocket_protocol.go` wires shared `newWSAggregateRateLimiter` per path/direction into `wsBindProxy` / `wsResponse`; `websocket_inspection.go` rejects `OBJECT`/`ARRAY` at `depth >= maxDepth`.
- **Medium/Low fixes**:
  - Self-service TOTP enroll/disable APIs (`POST /api/users/totp/enroll`, `POST /api/users/totp/disable`) using `encryptTOTPSecret` when `WAF_TOTP_ENCRYPTION_KEY` is set.
  - Recovery-code reset/state and `lastTOTPStep` replay guard keyed by `account_id` (not `username`), persisted in `totp-recovery-state.json` v2 (`0600`). Reset/enroll/disable restricted to account owner or `break_glass` token (not routine admins). Single-node state is NOT yet replicated across HA peers.
  - Google reCAPTCHA outbound `siteverify` rate-limited per IP (`10/min`) and globally (`50/s`).
  - `ha_active_claim.go` performs `os.Chown` on a temp file before atomic `os.Rename`.
  - `api_state_manifest.go` check remains warn-only (contract/GraphQL/identity/BOLA editors still write directly outside the autosave manifest loop).
- **23 files added vs unmodified `waf-proxy-main.zip`**:
  `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`, `MARKDOWN_REVIEW_2026-12-25_ATRACK.md`, `admin_login_totp_test.go`, `api_state_manifest.go`, `api_state_manifest_test.go`, `bot_observation_edge_test.go`, `captcha_challenge.go`, `captcha_challenge_test.go`, `cookie_integrity_edge_test.go`, `csrf_token_validation_edge_test.go`, `fleet_policy_prepare_edge_test.go`, `ha_review_fixes_test.go`, `internal/totp/totp.go`, `internal/totp/totp_test.go`, `investigation_e022_edge_test.go`, `packaging/ha/keepalived.conf.example`, `server_shutdown.go`, `shutdown_bound_test.go`, `threat_feed_edge_test.go`, `threat_policy_enforce_test.go`, `tools/ha_node_parity_check.py`, `upload_clamd_test.go`, `websocket_inspection_nested_test.go`.

## 2026-12-28 `final-v13` Addendum (Offline Enterprise-WAF Gap Closure)

- **Governance status unchanged**: `C1–C5 OPEN`, `37 PARTIAL / 0 PLANNED / 0 accepted`, `Merge HOLD / Production NO-GO`. (Opt-in threat-intel `ENFORCE` remains a new enforcement capability noted since `final-v12`.)
- **Changes included in `final-v13`**:
  - `api_state_manifest.go` / `api_security_persist.go`: serialized with `apiManifestMu`; `atomicWriteJSONMode` auto-refreshes an existing `api-state-manifest.json` after direct editor/HA sync writes to tracked `api-*.json` files (skipping `api-state-manifest.json` and `sitemap.json`), eliminating spurious manifest mismatch warnings.
  - `static/admin.html`: added self-service `Enable / Rotate TOTP`, `Reset my recovery codes`, and `Disable TOTP` buttons next to `#selfpw`, wired to `/api/users/totp/enroll`, `/api/users/totp/reset-recovery`, and `/api/users/totp/disable` using the `chooseAction` modal with `esc()` escaping (one-time display of secret, `otpauth_url`, and 8 recovery codes).
  - `admin.go`: introduced pluggable `totpStateStore` interface with `fileTOTPStateStore` default (`totp-recovery-state.json` v2 / legacy migration) plus `exportTOTPStateSnapshot()` and monotonic `mergeTOTPStateSnapshot(peer)` (`LastStep` max, `RecoveryHashes` intersection when both nodes hold hashes, `Enrolled` adopts missing entries).
  - `tls_fingerprint.go` / `tls_fingerprint_test.go`: pure-Go stdlib JA3 MD5 & JA4-style TLS `ClientHelloInfo` fingerprint helper filtering RFC 8701 GREASE (`0x?a?a`) without altering the handshake.
- **Verification**: `gofmt`, `CGO_ENABLED=0 go build ./...`, `go vet ./...`, `node tools/tests/test-console-copy.mjs` (35/35 pass), `CGO_ENABLED=0 go test -count=1 ./...` (21/21 Go packages PASS, `waf-proxy` `43.615s`).
- **25 files added vs unmodified `waf-proxy-main.zip`**:
  `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`, `MARKDOWN_REVIEW_2026-12-25_ATRACK.md`, `admin_login_totp_test.go`, `api_state_manifest.go`, `api_state_manifest_test.go`, `bot_observation_edge_test.go`, `captcha_challenge.go`, `captcha_challenge_test.go`, `cookie_integrity_edge_test.go`, `csrf_token_validation_edge_test.go`, `fleet_policy_prepare_edge_test.go`, `ha_review_fixes_test.go`, `internal/totp/totp.go`, `internal/totp/totp_test.go`, `investigation_e022_edge_test.go`, `packaging/ha/keepalived.conf.example`, `server_shutdown.go`, `shutdown_bound_test.go`, `threat_feed_edge_test.go`, `threat_policy_enforce_test.go`, `tls_fingerprint.go`, `tls_fingerprint_test.go`, `tools/ha_node_parity_check.py`, `upload_clamd_test.go`, `websocket_inspection_nested_test.go`.

## 2026-12-28 `final-v14` Addendum (Active-Standby HA TOTP State Sync Wiring)

- **Governance status unchanged**: `C1–C5 OPEN`, `37 PARTIAL / 0 PLANNED / 0 accepted`, `Merge HOLD / Production NO-GO`.
- **Changes included in `final-v14`** (on top of `final-v13`):
  - `admin.go`: registered `POST /api/ha/peer-totp-state` guarded by `a.haPeerAuth`, and explicitly admitted `POST /api/ha/peer-totp-state` on `primary` inside `haPeerAuth` alongside the existing `PUT /api/ha/peer-config` on `secondary`.
  - `ha_store_sync.go`: implemented `handleHAPeerTOTPState` (1 MiB bound, epoch header exchange, monotonic merge via `mergeTOTPStateSnapshot`) and `haSyncTOTPState` (called from `haSyncStores`, returning `"totp_state"` in `changed` when updated, treating HTTP `404` as a rolling-upgrade no-op).
  - `admin_login_totp_test.go`: added end-to-end TLS peer sync convergence test `TestHAPeerTOTPStateSyncConvergence` verifying monotonic `LastStep` max, `RecoveryHashes` intersection, enrollment adoption, and idempotent second sync.
- **Verification**: `gofmt`, `CGO_ENABLED=0 go build ./...`, `go vet ./...`, `CGO_ENABLED=0 go test -count=1 ./...` (21/21 Go packages PASS, `waf-proxy` `42.695s`).
- **25 files added vs unmodified `waf-proxy-main.zip`**: unchanged from `final-v13`.

## 2026-12-28 `final-v15` Consolidated Status & Audit Fix Ledger (做過的 / 做完的 / 還差)

- **Governance status unchanged**: `C1–C5 OPEN`, `37 PARTIAL / 0 PLANNED / 0 accepted`, `Merge HOLD / Production NO-GO`.
- **Target deployment baseline**: Active-Standby + keepalived (aligned with common enterprise F5/Imperva customer deployments); Active-Active is not required.
- **2026-12-28 Code Audit Fixes Applied in `final-v15`**:
  1. **Critical UI bug (`static/admin.html`)**: fixed self-service TOTP handlers (`#selftotp_enroll`, `#selftotp_reset`, `#selftotp_disable`) calling `api("POST", path, obj)` instead of the actual `api(path, {method:"POST", body:JSON.stringify(obj)})` signature.
  2. **Medium UI guard bug (`static/admin.html`)**: switched self-service TOTP buttons from `curUser.self_password_review_admitted === true` to `curUser.auth_method === "password"` so password users are not blocked when `account_review` is unavailable.
  3. **Medium UI permission bug (`static/admin.html`)**: restricted the per-row `.urecovery` button to the account owner (`curUser.account_id === account_id`) or break-glass token (`curUser.auth_method === "token"`), matching backend `canManageAccountTOTP` and avoiding guaranteed 403 clicks for routine admins on other users' rows.
  4. **High HA merge bug (`admin.go`)**: added monotonic per-account `UpdatedAt` on `totpEnrollRecord` and `RecoveryGen map[string]int64` on `totpPersistedState` (updated via `nextTOTPGen` on enroll/reset/disable). `mergeTOTPStateSnapshot` now propagates secret rotation and disable instead of ignoring existing keys, replaces stale recovery hashes on newer generation instead of intersecting old ∩ new into `[]`, propagates explicit recovery clears on disable, and still intersects hashes within the same generation so spent codes stay spent. Added regression test `TestTOTPStateMergeRotationAndDisable`.
- **已完成（Done across `final` → `final-v15`, verified in sandbox）**:
  - `final-v12` 高/中/低風險審查修補：`preserveCaptchaSecrets`、威脅情報 opt-in `ENFORCE` 不受 `DNT`/`Sec-GPC` 繞過、CAPTCHA 稽核節流與 per-IP nonce 上限、Google reCAPTCHA `siteverify` 速率限制、WebSocket aggregate limiter 實接與 `max_depth` 修正、`ha_active_claim.go` 寫暫存檔 `os.Chown` 後原子 `os.Rename`。
  - `final-v13`：消除 `api_state_manifest.go` 誤報（`apiManifestMu` + `atomicWriteJSONMode` 自動刷新既有 `api-state-manifest.json`）、`admin.html` 自助 TOTP UI、`totpStateStore` 介面與 `fileTOTPStateStore`、純 Go 標準庫 `tls_fingerprint.go`（JA3/JA4-style，過濾 RFC 8701 GREASE）。
  - `final-v14`：將 `exportTOTPStateSnapshot` / `mergeTOTPStateSnapshot` 接上 `POST /api/ha/peer-totp-state`（受 `haPeerAuth` 保護並明確放行 `primary`），整合進 `haSyncStores` 雙向單調同步（404 視為舊版 no-op），補齊 TLS 整合測試 `TestHAPeerTOTPStateSyncConvergence`。
  - `final-v15`：完成上述 4 項前端/後端/HA 合併邏輯審查修補與回歸測試。
  - 既有模組維持原狀：`internal/sigupdate`、`internal/rulebundle`、`cmd/waffleet`。
- **還差 / 未完成與沙盒限制（Remaining Gaps & `NOT_RUN`）**:
  - **產品/架構面還差**：
    - `tls_fingerprint.go` 已備妥純 Go helper，但尚未掛入 `tls.Config.GetConfigForClient` 或 `bot_observation` 觀測紀錄；且 Go 標準庫 `tls.ClientHelloInfo` 未暴露原始 TLS extension ID 清單（JA3 extensions 欄留空）。
    - Active-Active 無黏性多節點共享後端（共用 Session、per-IP Rate Limit、CAPTCHA nonce、WS aggregate limiter 之 Redis/DB/etcd 實作）尚未實作；現行設計以 Active-Standby 為準。
    - 沒有內建商業 Threat Feed 訂閱與自動誤報回歸分析（使用者已註明由另一產品負責簽章/規則）。
    - 治理閘門仍為 `C1–C5 OPEN`、`37 PARTIAL / 0 PLANNED / 0 accepted`、`Merge HOLD / Production NO-GO`。
  - **驗證/環境面 `NOT_RUN`**：
    - `-race`（需要 `CGO_ENABLED=1`）
    - 4 支 `.sh` 閘門腳本（`tools/tests/test-go-root-shape.sh`、`packaging/qualification/tests/test-qualification-source.sh`、`packaging/deb/tests/test-deb-packaging.sh`、`packaging/rpm/tests/test-rpm-source.sh`）
    - `tools/tests/test-console-workflows.mjs`（缺少 `playwright`）
    - `tools/tests/test-e042-restore-verify.py`、root/`waf` 身分 `tools/tests/test-e072-offline-maintenance.py`
    - 實體雙節點 failover / E04.2 / 外部 IdP / ClamAV / SIEM 演練
- **Verification**: `gofmt`, `CGO_ENABLED=0 go build ./...`, `go vet ./...`, `node tools/tests/test-console-copy.mjs` (35/35 PASS), `CGO_ENABLED=0 go test -count=1 ./...` (21/21 Go packages PASS, `waf-proxy` `42.685s`).
- **25 files added vs unmodified `waf-proxy-main.zip`**: unchanged from `final-v13`/`final-v14`.

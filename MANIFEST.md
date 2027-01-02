> 2027-01-02: Deleted `tls_fingerprint.go` and `tls_fingerprint_test.go` (owner decision). The JA3/JA4-style helper was never called, and Go's `tls.ClientHelloInfo` lacks the extension list, so its IDs could not match public JA3/JA4 lists. Earlier entries mentioning these files are history. Browser-impersonation detection, if wanted later, needs complete ClientHello data.
> 2027-01-02 files: removed `tls_fingerprint.go`, `tls_fingerprint_test.go`.
> 2027-01-02: Owner decision: break-glass keeps marking notifications read or dismissed (route matrix finding 3, audited intent and outcome). Recorded in `CORE_A_C2_ROUTE_AUTHORIZATION_EVIDENCE.md` and `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`; no code change.
> 2027-01-02 files: docs only (`CORE_A_C2_ROUTE_AUTHORIZATION_EVIDENCE.md`, `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`, `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`).
> 2027-01-02: A C2 side-effect review of global console actions (`CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`). Every action that takes effect immediately was read in source for what it changes beyond its target. One defect fixed: `POST /api/ai/unblock` with an empty site lifted the IP's block on every site, reported success when nothing was removed, and audited neither IP nor count; now a site and a valid IP are required, 404 when nothing was removed, audit `site=… ip=… removed=n` (the console always sent the site). Checked and recorded: the crawler only re-sends paths that already passed the WAF and reached the backend, is same-origin and GET only, and skips destructive-looking links by name; delivery tests only reach the active configured destination; notification actions are shared by design; ignore only restores observation; BOLA and locator controls never block. Test: `TestCoreOperationalActionsAdmitted` extended (two-site block, refusals, audit detail); mutation (unblock ignores site) caught. Left open: owner confirmation of break-glass notification read/dismiss; no rate limit on the AI connector test.
> 2027-01-02 files: changed `ai.go` (`unblock` per site, returns count), `admin.go` (`handleAIUnblock`), `core_operational_actions_test.go`, `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`, `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`.
> 2027-01-02: Signature Platform step 3 (`platform_readback.go`; owner decision: both checks). New `waf-proxy platform-readback -dir <step 2 directory> -phase approved|rolled-back -admin <console> -target <test site>` with a console session in `WAF_ADMIN_SESSION`. Two independent checks: (1) the running snapshot read from Policy Review is exactly the approved candidate with the `update` rule version, or after the console rollback exactly the previous rules with the `rollback` rule version; (2) the package's test requests are sent to the test site with a unique query marker, and the console's recent matches show the rule firing for MATCH cases only, or never after rollback. If the recent-match list no longer reaches back to a request, or a MATCH case gets 403, the result is INCONCLUSIVE. The rolled-back run gives `rollback_verification` PASS only with a passing approved readback of the same handoff; `platform-content -rollback-evidence <dir>` reports it as ROLLBACK_VERIFICATION for the same site, package version and rule. The step 2 handoff now records each sample's expected result. Policy Review's rule-snapshot block is now `policyReviewRuleBases`, shared with the test console. Tests: `platform_readback_test.go` with the real engine; 4 mutations caught. Real-binary run: approved and rolled-back states (built with the real `wafqualify compare`) on a TLS console with a local reviewer session, both readbacks PASS, rollback_verification PASS, a bad session refused with 401, no token in output. Not run: the console approve and rollback clicks themselves (the states were loaded by restart), and a run with a real Signature Platform package.
> 2027-01-02 files: new `platform_readback.go`, `platform_readback_test.go`; changed `platform_review.go` (expected results), `platform_content.go` (`-rollback-evidence`), `admin_policy_review.go` (`policyReviewRuleBases`), `main.go` (`platform-readback`), `PLATFORM_INTEGRATION.md`.
> 2027-01-02: Signature Platform step 2 (`platform_review.go`, `platform_content.go`). `waf-proxy platform-content ... -review-out <new directory>` prepares a verified, replayed rule for the existing policy review: active rules, a candidate bundle (the site's bundle plus one marked log-only block for the signature at the end of the entry file, replacing an earlier version, refused if the rule id is used elsewhere), effective site directives, a `wafqualify` corpus from the package's test requests, and `handoff.json` with every SHA-256, the exact `wafqualify compare` command and the console steps. Files are written only when the replay fully passed and the site uses a rule bundle. The comparison report comes from the existing `wafqualify compare`, and the change goes through the existing console rule-version panel and second-person approval; the command submits and approves nothing. Tests: `platform_review_test.go`, including an end-to-end test that builds `wafqualify`, runs the printed command and passes the result through `validRuleVersion` and `reviewRuleChanges`. Mutations caught: replay gate removed; earlier block not replaced. The uploaded `platform_rollout.go` was not ported (it trusts caller-supplied canary, readback and rollback values). Remaining: step 3 (readback and proven rollback on one test site).
> 2027-01-02 files: new `platform_review.go`, `platform_review_test.go`; changed `platform_content.go` (`-review-out`, `platformRequestLine`, site context), `PLATFORM_INTEGRATION.md`.
> 2027-01-02: Hard I/O bounds on shutdown (`server_shutdown.go`, `main.go`). The whole stop now works to one deadline, 26 s after the signal, inside the unit's `TimeoutStopSec=30`. Before, the 20 s limit started only after the drain delay, and `WAF_DRAIN_SECONDS` had no cap, so a long drain could run into SIGKILL. The drain delay is now shortened (with a warning) when it would leave the later steps less than 15 s. The steps that waited without any limit (dashboard final persistence, runtime close, and the observation, sequence, GraphQL, object relationship and match log drains) now run under the deadline; a step that times out is recorded and the process exits with status 1 ("retained state requires review"), as the existing bounded waits already did. A watchdog forces exit status 1 at deadline + 2 s, so no blocked step keeps the process alive until SIGKILL. Tests: `server_shutdown_bounds_test.go` (plan and unit timeout agree, bounded step returns or times out, watchdog exits and can be disarmed, source check that every blocking stop in the sequence is bounded; adding an unbounded drain back fails it). Not tested: a real stuck disk or power loss (qualification).
> 2027-01-02 files: new `server_shutdown_bounds_test.go`; changed `server_shutdown.go`, `main.go`, `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`.
> 2027-01-02: Cross-store consistency of the API stores, by evidence (owner decision: prove mixed sets are safe rather than make the periodic save atomic). A crash during the periodic save leaves the 11 API store files from different saves. New `TestAPIStateMixedSetsLoadAndRecover` restarts from old/new mixes of two real generations (the newer adds operations and decisions, an issuer, a sequence mode, an imported contract and a GraphQL policy that refer to the newer operation): every mix loads, keeps every decision (held until its operation is seen), saves again without fencing a store and settles the manifest. All 2,048 mixes passed once (`WAF_API_STATE_EXHAUSTIVE=1`); CI runs the crash-order mixes, single swaps and a fixed sample (240). Startup now shows a mixed set in the admin status (`api_state_startup`) and audit (`api_state.mixed_set_detected`, file names only) instead of only a log line. The periodic save's store list is now one function (`apiStateSaveItems`) shared with the test. Limits: positive schema, object relationships and BOLA candidates are unchanged between the two generations. Remaining A C3/C5 code item: hard I/O bounds on shutdown. See `CORE_A_C5_STATE_PRESERVATION_MATRIX.md`.
> 2027-01-02 files: new `core_api_state_mixed_set_test.go`; changed `api_security_persist.go` (`apiStateSaveItems`), `api_state_manifest.go` (`checkAPIStateAtStartup`), `main.go`, `admin.go`, `CORE_A_C5_STATE_PRESERVATION_MATRIX.md`, `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`.
> 2027-01-01: Signature Platform integration, step 1 of 3, ported from the uploaded `waf-proxy-main-es4a.zip` (built on 81fe9b6) onto this branch. `waf-proxy platform-content` (`platform_content.go`, hook in `main.go`) verifies one signed package with a pinned signer, compiles it to a log-only rule, replays its test set in memory with one site's current rules and, only with `-submit`, sends the results. On demand only; no configuration, rule, listener or live-traffic change. Rule ids 870000000-880000000 are reserved. `internal/rulebundle` also accepts `SecCollectionTimeout` (Coraza ignores it), so a CRS 4 site that kept an old setup file is capturable. Review fixes: `platformCompile` now re-checks the signature id, version, method and path itself and returns an error (it relied on the caller before); the unused `platform_rollout.go` (self-asserted rollout flags with an unkeyed hash called a seal) was not ported. Not changed, owner decision open: a signed `expires_at: null` means no expiry, and the platform's real package sends `null`, so requiring an expiry would refuse every real package. Not done: step 2 (hand the change to policy review) and step 3 (readback and rollback); no evidence from a real installed WAF yet. Step 2 note: ids are a hash of the signature id reduced to 10 million values, so several live platform rules can collide. See `PLATFORM_INTEGRATION.md`.
> 2027-01-01 platform files: new `platform_content.go`, `platform_content_test.go`, `PLATFORM_INTEGRATION.md`; changed `main.go`, `internal/rulebundle/bundle.go`, `internal/rulebundle/bundle_test.go`, `MARKDOWN_REVIEW_2026-09-28.md`. Not ported: `platform_rollout.go`, `platform_rollout_test.go`.
> 2027-01-01: HA shared TLS session-ticket keys and two-phase policy commit (owner decisions). On an HA pair with typed peer transactions and no `WAF_TLS_SESSION_TICKET_SECRET`, the active node generates a random ticket key per 24-hour epoch (7 kept, persisted 0600 in `config.json.tls-ticket-ring.json`) and the standby copies the ring over the pinned peer lane on each heartbeat, so TLS sessions resume across failover and restart; certificate private keys stay per node, and the standby reports sites whose loaded certificate differs (`ha_ticket_sync.go`). Before committing a replicating reviewed change, the active node asks the standby to prepare the exact transaction (`PUT /api/ha/peer-config?prepare=1`, `ha_peer_prepare.go`); if the standby is down, out of date or refuses, nothing is applied on either node and the operator resubmits (409). A failure after a successful prepare still goes through the existing retry and rejoin. Audit and alert outbox stay per node (owner decision kept). See `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`.
> 2027-01-01 files: new `ha_ticket_sync.go`, `ha_ticket_sync_test.go`, `ha_peer_prepare.go`; changed `tls_session.go`, `main.go`, `admin.go`, `admin_policy_review.go`, `core_ha_peer_transaction.go`, `ha_store_sync.go`, `core_ha_two_node_test.go`, `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`, `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`. New node file `config.json.tls-ticket-ring.json` (secret, 0600, inside the `/etc/waf` backup).
> 2026-12-31: Console settings coverage. The console's general Apply no longer sends a direct `PUT /api/config` (the server always refused it); it saves the draft and prepares one exact Policy Review proposal per changed scope, in order site inventory, topology, profiles, routing, runtime settings, service settings, policy, then opens Policy Review. New reviewed scope `service_settings` (`core_review_service.go`) covers every setting that had no reviewed path: global `rules` and `request_body_limit`, trusted proxies, L7 abuse, CIDR policy, AI, notifications (except `durable_ingress`, still under runtime settings), syslog, HSM, TLS and vector acceleration, HA, and per-site AI mode, management address, HSM key provider and login CAPTCHA. It is administrator-only, isolated from other scopes, and refused while any temporary exception exists. Secrets appear only as fingerprints in `secret_fingerprints`: an active fingerprint keeps the value, a saved draft's fingerprint takes the new value from the draft, empty clears it; the candidate digest binds the exact bytes and secrets never reach the review journal. HA limits: HA values change only while HA is off; while it is on, the only change is turning it off; on a node with config sync no service change is accepted (the server refuses every local apply under sync); turning HA on with config sync, startup admission flags and the upload scanner binding stay startup-configuration steps (upload binding is an owner decision). `GET /api/policy-review` adds `draft_projection`; a draft whose edits produced an applied change stays current for its remaining groups. Console forms added: global rules file and default body limit, AI workers and queue size, HA node identity, peer pin and peer transactions, backend CRL URLs and refresh, a login CAPTCHA form that saves to a chosen site, and a read-only upload scanner binding panel. Notification saves now carry `durable_ingress` instead of dropping it. HA TOTP sync now matches accounts by username when IDs differ (snapshots carry an account-name map that is never persisted). Files: new `core_review_service.go`, `core_review_service_test.go`; changed `admin_policy_review.go`, `core_profile_inventory.go`, `admin_totp.go`, `admin_totp_test.go`, `static/admin.html`, `tools/tests/test-console-workflows.mjs`.
> 2026-12-28: final-v15 merged onto the branch with fixes. HA TOTP sync now has a direction rule: the active node accepts from the standby only a higher replay step and recovery codes spent in the same generation; enrollment, rotation, reset and disable flow active to standby only, so a standby cannot switch off a factor on the node serving logins. A synced secret sealed with a different `WAF_TOTP_ENCRYPTION_KEY` is still adopted (TOTP stays required; login on that node fails closed with decrypt_failed) and the mismatch is logged and audited (`ha.totp.key_mismatch`); a plaintext peer secret is sealed with the local key. The API state manifest is no longer refreshed by single-file writes while an autosave cycle is unsettled (started or failed), so a half-written save is detected again; a clean cycle rewrites it. Console TOTP buttons now ask for the password and, where TOTP is on, a current or recovery code, and enrollment confirms a 6-digit code before activation. Tracked `tools/__pycache__` files removed and ignored. `tls_fingerprint.go` from v15 is included but not wired. TOTP account IDs differ between nodes unless both were set up from the same `config.json`; sync only matches identical account IDs. Files: changed `admin_totp.go`, `admin_totp_test.go`, `api_state_manifest.go`, `api_state_manifest_test.go`, `api_security_persist.go`, `static/admin.html`, `tools/tests/test-console-workflows.mjs`, `.gitignore`; removed `tools/__pycache__/*.pyc`.
> 2026-12-27: CAPTCHA lockout fixes (`captcha_limits.go`). Limits now count an IPv6 client by its /64 (not each address) and an IPv4 client by its address, with an extra shared IPv4 /24 budget (60 verifies/min, 256 active solutions, and a request trigger at 8x the per-client value). Full tables (verify limiter, trigger counter, used-challenge cache) now drop their oldest entries instead of refusing every new visitor, so many addresses can no longer lock real visitors out; an evicted, unexpired challenge could be accepted once more, which only yields a pass cookie (cost: one proof-of-work). Pass cookies are bound to the client key, so IPv6 privacy-address rotation inside a /64 keeps them; existing cookies (v1 binding) are re-challenged once. The global 50/s Google verify cap is unchanged. Files: new `captcha_limits.go`, `captcha_limits_test.go`; changed `captcha_challenge.go`, `captcha_challenge_test.go`.
> 2026-12-27: TOTP account endpoints hardened after the final-v12 review (`admin_totp.go`). Enroll, disable and recovery-code reset now require the account password plus, when TOTP is on, a current code or an unused recovery code; a session token alone can no longer change the second factor (it could disable TOTP in v12). Failed proofs count against the login limiter. Enrollment is two-step: `POST /api/users/totp/enroll` returns a pending secret (10 min, memory only) and `POST /api/users/totp/confirm` with a valid code activates it and issues recovery codes. TOTP required by `config.json` (`totp_enabled`) cannot be disabled through the API except with the break-glass bearer. A final-v11 `totp-recovery-state.json` is re-keyed by account ID so consumed codes stay consumed. Scope: TOTP state is node-local, like local accounts (HA keeps each node's users); it lives in `/etc/waf/totp-recovery-state.json`, which the offline backup image includes. No console UI yet (API only). Files: new `admin_totp.go`, `admin_totp_test.go`; changed `admin.go`, `admin_login_totp_test.go`, `core_route_authorization_matrix_test.go`, `policy_review.go`, `internal/totp/totp.go`.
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

> Current R33 A/F source continuation: see `handover/R33_AF_DURABLE_ADMISSION_EVIDENCE_INTEGRATION.md`. C4 actual auxiliary draft Audit intent/terminal admission and exact private state readback; C5 captured preservation receipt to Admin Audit linkage in existing maintenance target admission. Exact sole parent d6fb0a5d45b695025995c073f2e1a69cae542f731df0ff8ba4dbec2129854946. C1–C5 OPEN, 36 PARTIAL / 1 PLANNED / 0 accepted, 87 gates retained; Merge HOLD / Production NO-GO. Product execution NOT_RUN. Earlier records below remain historical.

---

> Current R33 A/F source continuation: see `handover/R33_AF_STATE_CUSTODY_CONTINUATION.md`. C5 committed History/Incident target checks and config-only custody; C4 exact committed incident checkpoint observation; C1 reviewed named advisory retirement under unchanged actual enforced catch-all. Sole exact parent 56c4b0e42cf703bc6635dd4f6ae467909618fd98d2e7b4c3ed3e52636168021a. All C1–C5 OPEN, 36 PARTIAL / 1 PLANNED, 0 accepted, 87 gates retained; Merge HOLD / Production NO-GO; product execution NOT_RUN. Earlier records below remain historical.

---

> Current R33 A/F source continuation: see `handover/R33_AF_RECOVERY_OPERATIONS_CONTINUATION.md`. C2/C3 six existing recovery operations now have WebGUI access; E04.1 on-demand local peer journal inventory. Sole exact parent e8ac1906fa6f331645b9c0cc5cbc53b013f3e408b0a3f79295c97ce674b2ba63. No acceptance; C1–C5 OPEN, 36 PARTIAL / 1 PLANNED, 87 gates retained, Merge HOLD / Production NO-GO. All product execution NOT_RUN. Earlier records below retained as historical.

---

# Current R33 A/F source authority — 2026-12-11

Exact parent `be2802884302482a4f7539627329afb6aaea5e5d76abd79a1547286081f71caa`; E sibling `36942ae4390ef7778f6b0cfbde940a7f4684365a70101bbdb06c06cb6e11e064` unchanged; see `handover/R33_AF_PRODUCT_SOURCE_CONTINUATION.md`. Actual local issuer replacement, exact advisory GraphQL edit and retained outbox read inventory added. C1–C5 OPEN; 36 PARTIAL / 1 PLANNED / 0 accepted; original 87 gates unchanged; Merge HOLD / Production NO-GO; all release flags false. Source-only, product verification NOT_RUN; no E04.2, R34 or new phase. All previous content below is historical.

---

# waf-proxy — package manifest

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


**Current unqualified implementation-first checkpoint:** Outbox v3 is written only on new terminal intended-payload references. Older readers reject v3; no downgrade, migration, restore, install, product test or release approved. Include v1/v2-to-v3 transitions, backup admission and no-loss rollback in eventual qualification. See `E06.2_IMPLEMENTATION_FIRST.md`.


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

New source/test files: `attack_alerts.go`, `webhook_policy.go`,
`delivery_health.go`, `security_report_test.go`. Existing runtime wiring:
`l7_abuse.go`, `notify.go`, `syslog.go`, `main.go`, `admin.go`,
`coraza_observer.go`, `block_response.go`, `static/admin.html`.
Regressions also update `l7_abuse_test.go`, both Console test suites and
`tools/tests/test-production-control-plane-hardening-source.py`.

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


## Workflow-fix source additions — 2026-10-24

- `static/admin.html`: explicit form target navigation, opt-in field candidates,
  wizard Back retention, scope-correct undo and separate saved-draft controls.
- `admin.go`: Operator-only `DELETE /api/config?draft=1`, durable auxiliary-draft
  deletion under the configuration lock; live/runtime config unchanged.
- `console_draft_test.go`: four handler/storage/RBAC/selector/failure regressions.
- Existing console-copy/workflow tests expanded to 21/27 cases; current operating,
  handover, testing and roadmap documents synchronized.

This is not a regenerated release manifest. Old binaries/ZIPs/checksums do not
include this slice; regenerate only after the pending Go/live-VM release gates.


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


## Console workflow source additions — 2026-10-18

- `static/admin.html`: draft/apply guardrails, guided setup, independent API
  loading, field/page workflows, scan review and accessible console controls.
- `console_status.go`, `console_status_test.go`, `admin.go`: read-only active
  certificate expiry metadata and tests (Go execution pending locally).
- `tools/tests/test-console-workflows.mjs`: isolated real-browser UX regressions;
  requires separately available Playwright and browser.
- `tools/tests/test-console-copy.mjs`: expanded dependency-free console checks.
- Operating, handover, roadmap and verification documents synchronized.

These are source-tree changes, not regenerated release deliverables. Old ZIPs,
manifest hashes and binaries do not include or qualify this slice. A fresh
release must follow RELEASE_PROCESS.md after the pending Go/live-VM gates.


## Console language maintenance — 2026-10-17

- `OPERATOR_GUIDE.md` — product-facing daily console instructions.
- `tools/tests/test-console-copy.mjs` — dependency-free Node console execution,
  display mapping, draft-label, and request-value compatibility regression checks.
- `block_response_copy_test.go` — visitor wording and unchanged JSON reason tests.
- Existing console, profile/learner descriptions, block-page wording, CI, source
  assertions, and handover documents updated. No release artifact was regenerated.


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

### New source/evidence files in this slice

- `tls_session.go`
- `tls_observability.go`
- `tls_session_test.go`
- `tools/tests/test-tls-session-resumption-observability-source.py`
- `TLS_SESSION_RESUMPTION_HANDSHAKE_OBSERVABILITY.md`
- `TLS_SESSION_RESUMPTION_HANDSHAKE_OBSERVABILITY_SOURCE_GATE_RESULT.md`
- `TLS_SESSION_RESUMPTION_HANDSHAKE_OBSERVABILITY_TEST_SUMMARY.txt`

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

## API Security checkpoint — 2026-09-23

The uploaded API-3 baseline was audited against source rather than roadmap labels, then repaired/closed through API-3. Current source truth:

| Slice | State | Current evidence |
|---|---|---|
| API-1 Discovery + Operation Normalization | `IMPLEMENTED_TESTING_DEFERRED` | durable operation inventory, metadata, controls/UI; 5/5 exact-source isolated tests PASS |
| API-2 Typed Schema Learning | `IMPLEMENTED_TESTING_DEFERRED` | live typed collector, lifecycle, privacy controls, persistence; 8/8 exact-source isolated tests PASS |
| OpenAI SchemaCandidate review | `IMPLEMENTED_TESTING_DEFERRED` | Responses API Structured Outputs, advisory-only; OpenAI source/isolated gates PASS |
| API-3 OpenAPI Contract Management | `IMPLEMENTED_TESTING_DEFERRED` | persistence, import/export, params/enums/security, expanded drift; API-3 47-check source gate + deterministic harness PASS |
| API-4 Positive Schema Enforcement | `IMPLEMENTED_TESTING_DEFERRED` | reviewed immutable profiles; LEARN/DETECT/ENFORCE, exceptions, rollback, bounded violation evidence; local API-4 gates PASS |
| API-5 JWT + Identity-aware Policy | `IMPLEMENTED_TESTING_DEFERRED` | verified JWT/JWKS identity context, DETECT/ENFORCE operation policy, bounded durable evidence; API-5 17-test + race + 72-check source gate PASS |
| API-6.1 Sequence Foundation | `IMPLEMENTED_TESTING_DEFERRED` | `sequence_api61.go`, targeted tests and source gate; Go execution blocked by missing toolchain |
| API-6.2 Workflow Learning | `IMPLEMENTED_TESTING_DEFERRED` | LEARN-only workflow model; source gate 56 PASS; Go 1.25 targeted/race BLOCKED_ENVIRONMENT/NOT_RUN |
| API-6.3 Sequence Anomaly Detection | `IMPLEMENTED_TESTING_DEFERRED` | DETECT-only bounded anomaly evidence; source gate 45 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-6.4 Sequence Operations + Hardening | `IMPLEMENTED_TESTING_DEFERRED` | explicit LEARN/DETECT controls, exception CRUD, reset/relearn, recent sessions and operations Console; source gate 58 PASS |
| API-7.1 Object Locator Discovery | `IMPLEMENTED_TESTING_DEFERRED` | normalized locator discovery + bounded keyed evidence; source gate 83 PASS; Go 1.25 targeted/race BLOCKED_ENVIRONMENT/NOT_RUN |
| API-7.2–7.4 BOLA Relationship/Detection/Policy | `IMPLEMENTED_TESTING_DEFERRED` | verified identity/object relationship, bounded BOLA detection, REVIEW/SUPPRESS evidence policy/workflow/console; source gates 100/110/156 PASS |
| API-8 GraphQL Security | `IMPLEMENTED_TESTING_DEFERRED` | bounded GraphQL parsing/normalization, SDL contract binding, depth/complexity/field/mutation/subscription/introspection/APQ controls, verified-variable API-7 bridge, staged deterministic LEARN/DETECT/ENFORCE; source gate 259 PASS; Go 1.25 targeted/race `BLOCKED_ENVIRONMENT/NOT_RUN` |

API-1 → API-2 → API-3 deterministic end-to-end learning/drift evidence is PASS. API-4 adds reviewed positive-schema runtime profiles with local 7/7 deterministic tests, targeted race PASS, and a 46-check source gate. The repository-wide Source Buildability Gate remains **BLOCKED**, not PASS: this host has Go 1.23.2 while `go.mod` requires Go 1.25.0, and network/toolchain acquisition is unavailable. Required Go 1.25 `tidy/build/vet/test/race/real-Coraza` qualification remains `NOT_RUN/BLOCKED`. See `API_SECURITY_CLOSURE_RESULT.md`.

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

A Coraza-based reverse-proxy WAF with an embedded admin console, delivered as
source you build into `waf-proxy` plus the optional `waf-tlsfront` companion. **Start with `INSTALL.md`.**

## Status

Current source baseline: Coraza v3.7.0 / Go 1.25.0 with optional VectorScan Learning Accelerator. Earlier baselines recorded portable Coraza API-stub regression/vet/race and native libhs ABI compile/vet/race PASS evidence; those are historical and are not re-labeled as exact-current-baseline PASS. Real Go 1.25 + Coraza v3.7.0 execution and real libvectorscan matching are **NOT_RUN** in the isolated packaging environment and remain release-host gates. Coraza is always authoritative; VectorScan false negatives/scan errors fail the affected group to Coraza-only `FAILSAFE`.

## Read in this order

1. `INSTALL.md` — prerequisites, build, install, CRS, first login, verification, rollout.
2. `README.md` — feature reference (all tabs and subsystems).
3. `config.sample.json` — annotated starting config.

## Contents

Docs
- `INSTALL.md`      — install & operations guide
- `README.md`       — full feature reference
- `MANIFEST.md`     — this file
- `RELEASE_PROCESS.md` — mandatory release artifact packaging-integrity gate
- `DEVELOPMENT.md`    — cross-cutting engineering ledger and release rules
- `TESTING.md`        — test-policy requirements; executed evidence remains in TESTING_RESULTS.md

Build & deploy
- `build.sh`            — go mod tidy -diff → vet → test/race → binary build; deterministic local-Go minimum check; native VectorScan requires runtime libhs
- `qualify-release-host.sh` — Phase 0 preflight/core real-host qualification; BLOCKED vs FAIL truth boundary
- `build-release-artifact.sh` — deterministic SOURCE_ARCHIVE ZIP builder with source-bound evidence, generated manifest and mandatory verification
- `verify-release-artifact.sh` — post-packaging integrity gate including manifest completeness, provenance binding and SBOM↔go.mod parity
- `install.sh`         — idempotent installer (user, dirs, unit, admin token)
- `uninstall.sh`       — removal (`--purge` for config/user)
- `setup-interfaces.sh`— interactive mgmt/data NIC separation (self-signed admin cert, drop-in)
- `waf-doctor.sh`      — one-shot repair+verify of ownership/perms/unit/capability (run if anything misbehaves)
- `upgrade.sh`         — routine upgrade: rebuild + swap binary, auto-detects if unit/rules changed
- `waf-proxy.service`  — hardened systemd unit
- `waf-tls-frontend.service` — hardened optional NGINX/OpenSSL TLS-frontend systemd unit
- `cmd/waf-tlsfront/`  — TLS frontend supervisor/preflight/render CLI
- `internal/tlsfront/` — TLS frontend config, capability probe, kTLS/QAT resolution, NGINX renderer
- `tls_frontend_control.go` — waf-proxy live-control publisher and frontend runtime status reader
- `tls_acceleration_test.go` — TLS listener remap/metadata/proxy/control regression tests
- `config.sample.json` — sample production config
- `coraza.conf`        — engine config (includes OWASP CRS from /etc/waf/crs)
- `go.mod`             — Go 1.25 module + pinned Coraza v3.7.0

Go source (module `waf-proxy`; Coraza plus optional native VectorScan/libhs)
- `main.go`       — config schema, runtime build, listeners, health, drain, shutdown
- `coraza_observer.go` — transaction wrapper that observes final `MatchedRules()` after `ProcessLogging()` for Learning truth
- `coraza_real_gate_test.go` — real-Coraza DetectionOnly+nolog `MatchedRules()` release gate (`realcoraza` tag)
- `internal/vectoraccel/scanner_native_gate_test.go` — native vectorscan+cgo multi-pattern compile/scan semantic release gate
- `internal/capability/` — single source of truth for VectorScan eligibility shared by coverage analysis and runtime parsing
- `internal/vectoraccel/` — grouped VectorScan scanner, Learning/VALIDATED/ACCELERATED/FAILSAFE state machine, persistence and native/stub adapters; eligibility delegates to `internal/capability`
- `proxy_buffer.go` — fixed 32 KiB ReverseProxy response-copy buffer pool (P0-A)
- `observations.go` — bounded drop-on-full async host/sitemap/learner/signal observation plane (P0-C)
- `observations_test.go` — P0-C queue/drain/allocation/regression tests + benchmarks
- `matchlog.go`     — bounded/rate-limited asynchronous Coraza match-log aggregation plane (P0-D)
- `matchlog_test.go` — P0-D aggregation/saturation/no-sync-log tests + benchmarks
- `pool_hotpath_test.go` — P0-B LB allocation/accounting/target regression tests + benchmarks
- `p1_tuning_test.go` — P1 response-body policy + backend Transport/config/UI regression tests
- `release_scripts_test.go` — LF/executable/Bash syntax release-script regression gate
- `admin.go`      — admin API, auth middleware, match/access rings, console serving
- `ai.go`         — async AI traffic analysis (fail-open, lazy match/sample capture, atomic blocklist reads, redaction, queue-drop telemetry, per-site modes)
- `pool.go`       — zero-allocation load balancing + active accounting + shared pool-scoped backend Transport + health monitors (P0-B/P1)
- `sitemap.go`    — passive path discovery + polite crawler
- `learn.go`      — policy-fit learner (false-positive vs attack, exclusion suggestions)
- `profiles.go`   — content-driven page-profile catalog + classifier
- `notify.go`     — notifications (bell + webhook) with syslog sink
- `ha.go`         — config sync + active/standby role (no VIP movement)
- `syslog.go`     — async fail-open syslog forwarding to a SIEM (UDP/TCP/TLS)
- `users.go`      — users, RBAC, PBKDF2 auth, sessions, audit ring
- `watchdog.go`   — opt-in hardware watchdog / bypass-NIC heartbeat feeder
- `update.go`     — signed self-update wiring (admin + localhost)
- `discovery.go`  — passive observed-hostnames flag (undeclared-host visibility)
- `internal/sigupdate/` — shared signed-update engine (copied unchanged; RSA/SHA-256)
- `static/admin.html`   — embedded shipping admin console shell
- `static/theme.css`    — embedded canonical console theme, served at `/theme.css`



### API Security source closure files — 2026-09-23

- `api_operations.go` / `api_operations_test.go` — API-1 operation normalization, metadata, controls and deterministic tests.
- `api_security_persist.go` — durable API Security JSON state persistence/autosave through API-6.1.
- `api_security_handlers.go` — API-1 control and API-2 review endpoints.
- `schema_api2.go` / `schema_api2_test.go` — live typed schema learning, lifecycle, privacy and tests. The unused `schema_api2_continuation.go` helper layer was removed during the 2026-09-28 duplication consolidation.
- `ai_schema_review.go` — advisory-only OpenAI SchemaCandidate review.
- `api3_contract.go` / `api3_export.go` / `api3_contract_test.go` — OpenAPI contract intelligence, export, diff/drift and tests.
- `api_security_integration_test.go` — deterministic API-1 → API-2 → API-3 live-learning/drift test.
- `tools/tests/test-api12-source.py` / `tools/tests/test-api3-source.py` — executable source/integration gates.
- `sequence_api61.go` / `sequence_api61_test.go` — bounded/private sequence session and transition foundation plus targeted deterministic/restart/bounded/concurrency tests.
- `tools/tests/test-api61-source.py` — API-6.1 source contract gate retained by `build.sh` and CI.
- `API61_SEQUENCE_FOUNDATION.md` / `API61_SOURCE_GATE_RESULT.md` — API-6.1 implementation and evidence boundary.
- `API_SECURITY_CLOSURE_RESULT.md` — current implementation and qualification truth boundary.
- `DELIVERY_MANIFEST.json` — generated per-file SHA-256/size/mode manifest plus local qualification summary for the delivered source baseline.

Runtime API Security state files are created adjacent to `config.json`, including `api-operations.json`, `api-schema.json`, `api-contracts.json`, `api-positive-schema.json`, `api-identity.json`, `api-sequence.json`, and `api-sequence.key`. They are runtime state and are not pre-populated source-package files.

## Quick start

```bash
unzip waf-proxy-<release>.zip -d waf-proxy
cd waf-proxy
./build.sh          # needs Go >= 1.25.0; WAF_VECTORSCAN=auto|off|required
sudo ./install.sh   # prints the admin token — save it
sudo ./setup-interfaces.sh   # two-NIC appliance: pin mgmt/data planes (optional)
# then fetch OWASP CRS and start — see INSTALL.md §4–§5
```

## Performance benchmark tooling

- `cmd/wafbench/`       — repeatable full-WAF, direct-Coraza, L4, backend and comparison CLI
- `benchmark/README.md` — benchmark matrix, pprof workflow and interpretation guide
- `benchmark/build.sh`  — builds `bin/wafbench` without changing the production WAF binary

Handover / continuation documentation:

- `DEVELOPMENT_ROADMAP.md` — selected VectorScan direction, release-host qualification and future development phases
- `TESTING_RESULTS.md` — evidence ledger separating real/stub/ABI-only/NOT_RUN gates
- `HANDOVER_STATUS.md` — concise current-state checkpoint for a new chat
- `HANDOVER_PROMPT.md` — copy/paste bootstrap prompt for a new development chat

## 2026-09-13 supportability / qualification additions

- `debug_bundle.go` / `debug_bundle_test.go` — bounded tenant/site-scoped transaction evidence, TTL cleanup, incident ZIP export and tests.
- `support_api.go` — authenticated doctor and debug-control/export admin endpoints.
- `cmd/wafctl/` — operator CLI for doctor, bounded debug capture/export and sanitized support bundles.
- `cmd/wafqualify/` — real Coraza vs native VectorScan differential corpus runner.
- `qualification/corpus/default.jsonl` / `qualification/README.md` — representative starter corpus and qualification semantics.
- `run-phase1-qualification.sh` — release-host wrapper enforcing Go/libhs prerequisites and PASS/FAIL/BLOCKED semantics.
- `coraza_observer.go` — final Coraza evidence is captured even without a VectorScan observation; VectorScan absence remains explicit.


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

## Phase 2 Coverage Expansion Slice C additions

Source additions/changes:

- `internal/coverage/capability.go` — runtime-parity conservative eligibility rules.
- `internal/coverage/crs/model.go` — normalized ruleset/rule/warning/duplicate metadata.
- `internal/coverage/crs/parser.go` — SecRule metadata parser.
- `internal/coverage/crs/loader.go` — bounded directory/config ingestion with Include/IncludeOptional handling.
- `internal/coverage/crs/inventory.go` — versioned capability inventory generation.
- `internal/coverage/crs/report.go` — Coverage Report v2.
- `internal/coverage/crs/analyzer.go` — current-runtime capability mapping.
- `cmd/wafctl/coverage.go` — offline `wafctl coverage analyze` operator command.
- focused parser/loader/capability tests are included for the final validation stage.

These files do not enable acceleration by themselves; Coraza remains authoritative and Phase 1 zero-FN qualification remains mandatory.

## Phase 3 release-hardening files

- `tools/source_manifest.py` — canonical source-file enumeration and source-manifest digest helper.
- `tools/release_evidence.py` — schema-v2 release evidence, SOURCE_ARCHIVE identity, source-bound provenance, SPDX 2.3 and CycloneDX 1.5 SBOM generator.
- `release-security-scan.sh` — source-manifest-bound govulncheck PASS/FAIL/BLOCKED/NOT_RUN evidence runner.
- `release-artifact-negative-tests.sh` — automated corrupt/malicious ZIP plus truth-boundary mutation rejection tests.
- `verify-reproducible-source-release.sh` — fixed-epoch two-build byte-reproducibility gate.
- `build-release-artifact.sh` — hardened deterministic SOURCE_ARCHIVE packager; binary identities are refused; optional detached minisign signing is external to the archive identity.
- `verify-release-artifact.sh` — hardened post-package archive/source/evidence verifier with exact source/release manifest coverage, provenance cross-digests and SBOM dependency checks.
- `verify-release-signature.sh` — detached minisign verification with an independently supplied approved public key; returns NOT_CONFIGURED when minisign is unavailable.
- `BUILD_PROVENANCE.json` / `BUILD_SHA256SUMS.txt` — generated only after a successful binary build and intentionally excluded from complete-source ZIP staging.


Phase 4 Slice A follow-up: added client identity audit event model constants CLIENT_IDENTITY_RESOLVED and CLIENT_IDENTITY_HEADER_REJECTED.

## Phase 4 Slice B Added Files

- l7_abuse.go
- l7_abuse_test.go

Modified:
- main.go

## Phase 4 Slice C Roadmap Documentation Update

Added roadmap references:
- Manual CIDR Policy boundary
- Slice C scope definition

No Slice C source files added.


Phase 4 Slice C source additions:
- cidr_policy.go

Phase 4 Slice D artifacts:
- block_response.go
- correlation.go
- `security_event.go` — removed 2026-09-28; the unused generic event placeholder duplicated the wired security-specific evidence paths.


## Phase 4 Slice E — Persistent Security State

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented foundation: security state models and in-memory persistence abstraction. Production database durability, HA replication, retention tuning, and external integrations remain deferred.


Phase 4 Slice F historical additions (superseded):
- `pki_hardening.go` / `pki_hardening_test.go` were isolated helper/test files and were removed 2026-09-28. The current CRL URL hardening authority is `pki.go` + `pki_url.go`.


## Phase 5 Slice A — Runtime Qualification Closure

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented: runtime qualification evidence schema foundation. Real Go 1.25, Coraza v3.7.0 transaction, and libvectorscan runtime gates remain NOT_RUN until executed on a qualified release host.


Phase 5 Slice B — VectorScan Production Qualification
Status: IMPLEMENTED_TESTING_DEFERRED
Documentation update: qualification boundary recorded.


## Phase 5 Slice C — Enterprise Deployment Readiness (IMPLEMENTED_TESTING_DEFERRED)

Added deployment readiness evidence foundation:
- preflight report model
- health/readiness evidence boundary
- deployment diagnostics foundation

Runtime deployment qualification remains NOT_RUN until executed on target environments.


## Phase 5 Slice D Update

Added security operations foundation source artifacts and roadmap documentation.


## Phase 5 Slice E Update

Added reliability qualification source and evidence boundary documentation.

## Phase 5 Slice F — Performance Certification

Added:

- `cmd/wafbench/certify.go` — hash-bound performance evidence, target evaluation, comparability and regression model.
- `cmd/wafbench/certify_test.go` — certification truth-boundary tests.
- `qualification/performance/README.md` — certification evidence contract.
- `qualification/performance/target.example.json` — explicitly non-approved target schema example.
- `qualification/performance/performance-certification-NOT_RUN.json` — no-measurement placeholder.

Modified:

- `cmd/wafbench/main.go` — `certify` command wiring.
- `cmd/wafbench/model.go` — wafbench tool evidence version 1.1.0.
- `benchmark/README.md`, `README.md` — certification workflow documentation.
- canonical handoff/roadmap/testing/release Markdown for Slice F status and truth boundary.

Source baseline repair:

- restored `qualification/vectorscan/{differential.go,lifecycle.go,replay.go,report.go,vectorscan_test.go}` from the stale nested baseline copy;
- corrected `replay.go` to the canonical `vectorscan` package;
- removed obsolete nested `waf-work/` source mirror from the deliverable source tree.

No XDP, DPDK, kernel-bypass, hardware-offload, Coraza-verdict, VectorScan-promotion, or TLS dataplane behavior was added by Slice F.

Slice F mode repair:

- restored executable mode `0755` for `build.sh`, `build-release-artifact.sh`, `verify-release-artifact.sh`, `verify-release-signature.sh`, `release-security-scan.sh`, `release-artifact-negative-tests.sh`, `verify-reproducible-source-release.sh`, `qualify-release-host.sh`, `run-phase1-qualification.sh`, `install.sh`, `upgrade.sh`, `uninstall.sh`, `waf-doctor.sh`, `setup-interfaces.sh`, `benchmark/build.sh`, `tools/release_evidence.py`, and `tools/source_manifest.py`.

## Phase 5 Slice G — External HSM / PKCS#11 additions

Source/runtime:

- `internal/hsm/config.go` — PKCS#11 runtime/key configuration and module-path policy.
- `internal/hsm/provider.go` — provider/signer interfaces, TLS certificate binding, health and restricted audit model.
- `internal/hsm/pkcs11.go` — session/login/key lookup/sign lifecycle and RSA/ECDSA signing plans.
- `internal/hsm/pkcs11_linux_cgo.go` — Linux native PKCS#11 loader (`pkcs11` build tag).
- `internal/hsm/pkcs11_stub.go` — non-native/disabled fail-closed provider stub.
- `internal/hsm/module_security_linux.go` — Linux root-ownership/module-path checks.
- `internal/hsm/secret.go` — env/file secret-reference validation and bounded secret loading.
- `hsm_integration.go` / `hsm_integration_test.go` — WAF config/runtime/audit integration and no-fallback/redaction tests.
- `cmd/hsmqualify/main.go` — real PKCS#11 provider/TLS qualification runner.
- `qualification/hsm/` — SoftHSM and real-vendor qualification scripts, documentation and explicit `NOT_RUN` evidence placeholders.

Build/runtime truth:

- native HSM capability requires Linux + CGO + the `pkcs11` build tag; `build.sh` exposes this as `WAF_HSM_PKCS11=off|auto|required`;
- the vendor PKCS#11 module is runtime-loaded and is not vendored into the source artifact;
- no private key, PIN, vendor library, token database, generated certificate, or production secret is included in the source package;
- SoftHSM and real vendor qualification are not claimed unless their corresponding runners are actually executed.

Slice G build/release integration:

- `build.sh` — independent `WAF_HSM_PKCS11=off|auto|required` build capability and PKCS#11 provenance fields.
- `verify-release-artifact.sh` — mandatory HSM source/qualification file presence and executable-mode checks.
- `release_scripts_test.go` — both HSM qualification runners included in shipped-script regression checks.
- `admin.go` / `syslog.go` — HSM status/audit operator surfaces and restricted audit forwarding.
- `config.sample.json` — global HSM module allow-list and per-site key-provider schema example.

## Enterprise Linux Distribution Packaging — Slice A additions

- `packaging/deb/build-release-deb.sh` — qualified-host binary build + deterministic DEB wrapper.
- `packaging/deb/build-deb.sh` — provenance/checksum-bound deterministic binary `.deb` builder.
- `packaging/deb/verify-deb.sh` — extracted-content, conffile, service-path, state-directory, secret and network-fetch verifier.
- `packaging/deb/tests/test-deb-packaging.sh` — reproducible fixture package and negative native-dependency test.
- `packaging/deb/maintainer/postinst` — offline-safe service user/directory/secret lifecycle; no fresh autostart.
- `packaging/deb/maintainer/prerm`, `postrm` — safe remove/upgrade lifecycle preserving persistent state.
- `packaging/deb/config/waf-tls-frontend.env` — packaged non-secret frontend environment template.
- `packaging/deb/CRS-PROVISIONING.md`, `packaging/deb/README.md` — operator/package build guidance.
- `DEB_PACKAGE_GATE_RESULT.md` — package-slice executed/deferred gate ledger.
- `waf-proxy.service` — persistent `StateDirectory=waf-proxy`.
- `install.sh`, `waf-doctor.sh` — persistent state/source-vs-package path compatibility updates.

No production secret, generated token, CRS runtime tree, `.deb` fixture, or compiled WAF binary is included in the complete source baseline.


## Enterprise Linux Distribution Packaging — Slice B additions

- `packaging/rpm/waf-proxy.spec` — binary RPM spec, `%config(noreplace)`, service-user lifecycle, controlled service restart, persistent state and offline scriptlets.
- `packaging/rpm/build-release-rpm.sh` — qualified-host Go build + RPM wrapper.
- `packaging/rpm/build-rpm.sh` — provenance/checksum/ELF-architecture-bound deterministic RPM builder.
- `packaging/rpm/verify-rpm.sh` — extracted content, scriptlets, config flags, service paths, state path, secret and CRS verifier.
- `packaging/rpm/validate-rpm-source.py` — RPM source-contract verifier usable even without an installed RPM toolchain.
- `packaging/rpm/tests/test-rpm-source.sh` — shell/source/security policy test.
- `packaging/rpm/tests/test-rpm-packaging.sh` — real rpmbuild fixture reproducibility and negative native-dependency test; reports BLOCKED when RPM tools are unavailable.
- `packaging/rpm/config/waf-tls-frontend.env` — non-secret packaged frontend template.
- `packaging/rpm/CRS-PROVISIONING.md` — network-free CRS provisioning boundary.
- `packaging/rpm/SELINUX.md` — enforcing-SELinux qualification and no-scriptlet-policy-mutation boundary.
- `packaging/rpm/README.md` — RHEL-family package build/install guidance.
- `RPM_PACKAGE_GATE_RESULT.md` — executed/BLOCKED/NOT_RUN gate ledger.
- `verify-release-artifact.sh` / `release_scripts_test.go` — DEB/RPM package builders/verifiers/tests are now critical shipped release files.

No RPM binary, generated token, vendor HSM library, CRS runtime tree, or compiled WAF binary is included in the complete source baseline.


## Enterprise Linux Distribution Packaging — Slice C additions

- `packaging/qualification/package_lifecycle_qualify.py` — guarded DEB/RPM upgrade, failed-upgrade, recovery and rollback evidence runner.
- `packaging/qualification/run-package-lifecycle-qualification.sh` — operator wrapper.
- `packaging/qualification/build-lifecycle-fixtures.sh` — deterministic N/N+1/failure semantic fixture builder.
- `packaging/qualification/tests/test_package_lifecycle.py` — lifecycle helper tests.
- `packaging/qualification/tests/test-qualification-source.sh` — source/security/truth-boundary gate.
- `packaging/qualification/README.md` — dedicated-host operating guide and truth boundaries.
- `qualification/package-lifecycle/*-NOT_RUN.json` — separate DEB/RPM real-execution placeholders.
- `PACKAGE_LIFECYCLE_GATE_RESULT.md` — current executed/BLOCKED/NOT_RUN Slice C gate ledger.
- `packaging/rpm/waf-proxy.spec` / `build-rpm.sh` — qualification-only `%post` failpoint compiled only into explicitly guarded fixture builds.
- `verify-release-artifact.sh` / `release_scripts_test.go` — new lifecycle qualification sources are now required/mode/syntax-checked release files.

No lifecycle `.deb`/`.rpm` fixture, package-manager database, generated admin
token, persistent-state marker, or qualification-host local artifact is included
in the complete source baseline.

## Enterprise Linux Distribution Slice D — Clean-host qualification

- `packaging/cleanhost/README.md` — operator/truth-boundary guide.
- `packaging/cleanhost/clean_host_qualify.py` — exact-distro clean-host install/start/auth/traffic/upgrade/remove runner.
- `packaging/cleanhost/run-clean-host-qualification.sh` — operator entrypoint.
- `packaging/cleanhost/tests/test_clean_host_qualify.py` — unit tests.
- `packaging/cleanhost/tests/test-clean-host-source.sh` — source/security contract gate.
- `qualification/clean-host/matrix.json` — seven-platform NOT_RUN matrix.
- `qualification/clean-host/*-NOT_RUN.json` — per-platform truth-boundary placeholders.
- `CLEAN_HOST_DISTRIBUTION_GATE_RESULT.md` — executed/deferred clean-host gate ledger.

## Project-local package builder additions

- `waf-package` — executable project-root entry point for `doctor`, `deb`, `rpm`, and `all`.
- `tools/waf_package_builder.py` — fail-closed package build orchestrator.
- `tools/tests/test_waf_package_builder.py` — Python unit tests for source/version/package orchestration logic.
- `tools/tests/test-waf-package-source.sh` — shell/source/CLI contract gate.
- `PACKAGING_TOOL.md` — operator/developer guide for rebuilding DEB/RPM after source changes.

## Root Build Integrity Repair (2026-09-17)

Repair-relevant source:
- `.github/workflows/ci.yml` — mandatory module-tidy drift + root build/test CI;
- `go.mod` / `go.sum` — canonical Coraza v3.7.0 dependency graph;
- `pki.go` / `pki_url.go` — matched CRL URL refresh/store implementation;
- `pki_url_phase4_test.go` — URL/SSRF/LKG/concurrency/cache regression coverage;
- `debug_bundle.go` — current evidence model plus TLS version naming helper;
- `debug_bundle.go` / `debug_sanitize.go` — current bounded debug evidence store, export model and sanitization authority.
- The superseded `debug_evidence_ops_v2.go` compatibility wrapper and its test were removed 2026-09-28.

## OpenAI connector hardening files

Added: `internal/openaiapi/responses.go`, `internal/openaiapi/responses_test.go`, `internal/secretref/secretref.go`, `internal/secretref/secretref_test.go`, `ai_openai_integration_test.go`, `tools/tests/test-openai-integration-source.sh`, `OPENAI_INTEGRATION_GATE_RESULT.md`. Modified: `ai.go`, `admin.go`, `config.sample.json`, `static/admin.html`, release verifier/tests, and canonical documentation.

## API-3 OpenAPI Contract Management files

- `api3_contract.go` — OpenAPI parser/import/version store, API-1 binding, version/schema diff, API-2 drift reporting, and authenticated admin handlers.
- `api3_contract_test.go` — prepared parser/import/matching/diff/drift Go tests.
- `tools/tests/test-api3-source.py` — executable source/wiring/security contract gate.
- `API3_OPENAPI_CONTRACT_IMPLEMENTATION.md` — implementation/security boundary.
- `API3_TEST_MATRIX.md` — final Go qualification test matrix.
- `API3_ACCEPTANCE_CRITERIA.md` — promotion requirements.
- `API3_SOURCE_GATE_RESULT.md` — executed source/static evidence.

`github.com/goccy/go-yaml v1.18.0` is now a direct module dependency because API-3 imports YAML OpenAPI documents.


Local executable evidence for this checkpoint is captured in `TESTING_RESULTS.md`; root Go 1.25 blocker evidence is captured in `SOURCE_BASELINE_GATE_RESULT.md`.


## API Security API-1 → API-3 closure files (2026-09-23)

- `api_operations.go` / `api_operations_test.go` — durable API operation discovery, normalization, metadata, controls, and atomic-persistence coverage.
- `schema_api2.go` / `schema_api2_test.go` — live typed schema learning, bounded aggregates, privacy/lifecycle logic, persistence evidence, and deterministic tests; the unused continuation helper was removed 2026-09-28.
- `api_security_persist.go` — versioned API-1/API-2/API-3 state persistence with unique same-directory temp files, fsync, and atomic rename.
- `api_security_handlers.go` / `api_security_handlers_test.go` — API-1/API-2 control-plane handlers and lifecycle checks.
- `ai_schema_review.go` — advisory-only OpenAI SchemaCandidate review using existing Responses API Structured Outputs.
- `api3_contract.go` / `api3_export.go` / `api3_contract_test.go` — durable OpenAPI contract intelligence, export, binding, diff, drift, security/content-type semantics, and hardening tests.
- `api_security_integration_test.go` — API-1 → API-2 → API-3 live-learning/drift deterministic integration coverage.
- `tools/tests/test-api12-source.py` — 69-check API-1/API-2 source/wiring/security gate.
- `tools/tests/test-api3-source.py` — 47-check API-3 source/wiring/security gate.
- `API_SECURITY_CLOSURE_RESULT.md`, `TESTING_RESULTS.md`, `SOURCE_BASELINE_GATE_RESULT.md` — current source closure truth and qualification evidence.

API-1 through API-8 are implemented in source and remain `IMPLEMENTED_TESTING_DEFERRED`. API-6 learned sequence and API-7 inferred BOLA evidence remain non-enforcing; API-8 blocks only under explicit deterministic ENFORCE policy. Repository-root Go 1.25 qualification remains BLOCKED/NOT_RUN as documented; no release-readiness claim is made.

## API-4 Positive Schema Enforcement files

- `positive_schema_api4.go` / `positive_schema_api4_test.go` — reviewed immutable positive-schema profiles, LEARN/DETECT/ENFORCE runtime validation, exceptions, rollback and bounded violation evidence.
- `tools/tests/test-api4-source.py` — 46-check API-4 source/wiring/security gate.
- `static/admin.html` / `admin.go` — API-4 operator workflow and authenticated control-plane routes.

## API-5 JWT + Identity-aware API Security files

- `identity_api5.go` — trusted issuer/JWKS registry, JWT cryptographic verification, verified identity context, operation authorization policy, bounded evidence and durable state.
- `identity_api5_test.go` — 17 deterministic API-5 test functions including EdDSA/RSA/PS256/ES256 verification, issuer/audience/time claims, rotation, unknown-`kid` refresh bounding, policy lifecycle, persistence/privacy and fail-closed semantics.
- `sequence_api61.go` / `sequence_api61_test.go` — API-6.1 bounded async sequence sessions/transitions, private correlation, TTL/caps, atomic snapshots, persistence and targeted tests.
- `tools/tests/test-api61-source.py` — 33-check API-6.1 source gate wired into local build and CI.
- `tools/tests/test-api5-source.py` — 71-check API-5 source/wiring/security/CI gate.
- `admin.go` / `static/admin.html` — trusted issuer, JWKS refresh, operation policy, DETECT/ENFORCE and violation workflow.
- `main.go` / `api_security_persist.go` — data-plane middleware, startup restore and autosave integration.

API-1 through API-8 are `IMPLEMENTED_TESTING_DEFERRED`; no API-9 is defined. Canonical Go 1.25 real-dependency qualification remains `BLOCKED_ENVIRONMENT/NOT_RUN`.

- `sequence_api62.go` / `sequence_api62_test.go` — API-6.2 LEARN-only workflow cohorts, confidence/maturity, cold-start, absolute session lifetime, bounded entry/terminal/depth learning, v1->v2 durable migration and seven targeted tests.
- `tools/tests/test-api62-source.py` — 56-check API-6.2 source/authority/privacy/bounded-state gate retained by build and CI.
- `API62_WORKFLOW_LEARNING.md` / `API62_SOURCE_GATE_RESULT.md` — API-6.2 implementation boundary and current evidence truth.

## API-6.3 Sequence Anomaly Detection files

- `sequence_api63.go` / `sequence_api63_test.go` — DETECT-only six-class sequence anomaly evidence, maturity/sample safeguards, exception matching, bounded persistence and seven targeted tests.
- `tools/tests/test-api63-source.py` — 45-check API-6.3 source/authority/privacy/resource/persistence gate retained by local build and CI.
- `API63_SEQUENCE_ANOMALY_DETECTION.md` / `API63_SOURCE_GATE_RESULT.md` — implementation and qualification truth.
- `admin.go` — Reviewer-gated `GET /api/security/sequence/violations` route.
- `sequence_api61.go` / `sequence_api62.go` — additive v3 state/model integration while preserving API-6.1/API-6.2 behavior and v1/v2 restore compatibility.

- `API64_SEQUENCE_OPERATIONS_HARDENING.md` — API-6.4 implementation and hardening truth.
- `API64_SOURCE_GATE_RESULT.md` — API-6.4 source gate evidence.


## API-7.1 Object Locator Discovery checkpoint — 2026-09-24

API-7.1 is implemented and remains `IMPLEMENTED_TESTING_DEFERRED`. It adds bounded `ObjectLocator` discovery from API-1 normalized path parameters, API-2 typed path/query/body evidence, matched API-3 OpenAPI contracts, and explicit Reviewer-gated operator INCLUDE/SUPPRESS configuration. Locators are keyed by normalized API-1 operation ID plus location/field; raw object values are transient only and durable value evidence is bounded HMAC-SHA256 fingerprint data protected by a separate mode-0600 key. Client-supplied ownership/tenant headers are not authority, and GraphQL `variables.*` discovery is deferred to API-8.

API-7.1 has no identity/object relationship verdict, tenant-boundary verdict, `BOLA_CANDIDATE`, ownership verdict, BLOCK/DENY/403 path, or ENFORCE authority. OpenAI is absent from the locator authority path. State is bounded by global/per-operation/fingerprint/override caps, 30-day learned TTL, versioned restart validation, existing non-blocking observation-plane ingestion, immediate mutation persistence, RBAC and audit.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83 PASS** from API-1/2 through API-7.1; API-7.1 has **9 targeted test functions present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; root Go shape **107 files PASS**; package-builder **9/9 PASS**; changed-file gofmt, Admin JavaScript and primary shell syntax PASS. Canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain retrieval is unavailable. Next slice: **API-7.2 Identity/Object Relationship**. API-7.3/API-7.4 and API-8 remain `PLANNED`.

### API-7.2 Identity/Object Relationship — 2026-09-24

Added/changed implementation truth includes `object_relationship_api72.go`, `object_relationship_api72_test.go`, `tools/tests/test-api72-source.py`, `API72_IDENTITY_OBJECT_RELATIONSHIP.md`, and `API72_SOURCE_GATE_RESULT.md`, plus integration changes in `main.go`, `admin.go`, `api_security_persist.go`, `object_locator_api71.go`, `static/admin.html`, build/CI and canonical handover/testing/roadmap documentation. API-7.2 is `IMPLEMENTED_TESTING_DEFERRED`; API-7.3 is next.
- `API72_TEST_SUMMARY.txt` — concise API-7.2 executed/deferred qualification summary used by source-artifact packaging.


## API-7.3 additions — 2026-09-24

- `bola_detection_api73.go` — bounded DETECT-only BOLA candidate engine and Reviewer read APIs.
- `bola_detection_api73_test.go` — nine targeted API-7.3 tests.
- `tools/tests/test-api73-source.py` — dependency-free API-7.3 authority/privacy/bounds source gate.
- `API73_BOLA_DETECTION.md` — implementation/security boundary.
- `API73_SOURCE_GATE_RESULT.md` — source gate evidence.
- `API73_TEST_SUMMARY.txt` — scoped verification summary.
- API security persistence, server wiring, admin routes, build and CI retain all prior slices and include API-7.3.


## API-7.4 additions — 2026-09-24

- `bola_policy_api74.go` — bounded BOLA evidence policy store, workflow/reopen model, persistence, Reviewer APIs and non-blocking policy-status declaration.
- `bola_policy_api74_test.go` — ten targeted API-7.4 policy/workflow/persistence/privacy/concurrency tests.
- `tools/tests/test-api74-source.py` — dependency-free API-7.4 authority/privacy/bounds/console/build-CI source gate (156 checks).
- `API74_BOLA_POLICY_EVIDENCE_CONSOLE.md` — implementation, policy semantics, evidence lifecycle and authority boundary.
- `API74_SOURCE_GATE_RESULT.md` — exact-source gate result.
- `API74_TEST_SUMMARY.txt` — scoped executed/deferred qualification summary used by source-artifact packaging.
- Integration changes include `main.go`, `admin.go`, `api_security_persist.go`, `static/admin.html`, `build.sh`, CI, the additive API-7.3 historical gate, and canonical roadmap/handover/testing documentation.
- API-7.4 remains `IMPLEMENTED_TESTING_DEFERRED`; API-8 GraphQL Security is next.

## API-8 GraphQL Security checkpoint — 2026-09-24

API-8 is implemented across parsing/normalization, SDL contract binding, deterministic complexity/field/mutation/subscription/introspection policy, Apollo persisted-query support, verified GraphQL-variable integration into API-7 evidence, and Reviewer-gated `LEARN` / `DETECT` / `ENFORCE` policy plus Admin Console. Any policy edit or bound contract content change returns the policy to `LEARN`; a referenced schema contract cannot be deleted. Only explicit deterministic GraphQL policy in `ENFORCE` may reject traffic. API-6/API-7 learned or inferred evidence and OpenAI cannot promote, mutate or bypass GraphQL enforcement.

Durable GraphQL state excludes raw query documents, literals, raw variable values, Authorization/Cookie/JWT data and unverified claims. SDL is reduced to a digest plus normalized topology; GraphQL object values use API-7 keyed fingerprints and API-5 verified identity only. State and parser resources are bounded, versioned, restart-revalidated, autosaved/final-flushed, and strict mutation APIs are Reviewer-gated and audited.

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100/110/156/259 PASS** through API-8; **22 targeted API-8 Go test functions are present**; OpenAI source contract **16/16 PASS** plus isolated tests PASS; package-source PASS; package-builder **9/9 PASS**; root Go source shape **115 files PASS**; changed API-8 Go files `gofmt`, Admin embedded JavaScript, relevant shell and Python syntax PASS. Canonical Go 1.25 `go mod tidy -diff`, root build/vet/test, API-8 targeted tests and race tests remain `BLOCKED_ENVIRONMENT/NOT_RUN` because the host has Go 1.23.2 and external toolchain retrieval is unavailable. API-8 remains `IMPLEMENTED_TESTING_DEFERRED`, not `TESTED` or `RELEASED`.

The documented API-security implementation roadmap is now complete through API-8. No API-9 is defined. Next gate: canonical Go 1.25 qualification of the exact source/artifact, followed by release promotion only if all required gates pass.


## API-8 Post-Audit Hardening additions — 2026-09-24

- `API8_POST_AUDIT_HARDENING.md`
- `API8_POST_AUDIT_HARDENING_SOURCE_GATE_RESULT.md`
- `API8_POST_AUDIT_HARDENING_TEST_SUMMARY.txt`
- `cidr_policy_test.go` — CIDR Enabled/expiry regression coverage.
- `tools/tests/test-api8-post-audit-hardening-source.py` — runtime/UI/debt-cleanup source gate.
- `static/admin.html` — single shipping Console source with System/Diagnostics, HSM/Vector, traffic controls, lifecycle and opaque-ID selector closure.

Removed as non-runtime/misleading debt: `web/`, `investigation.go`, `security_timeline.go`, `change_audit.go`, `security_export.go`, `debug_lifecycle_v2.go`, and `debug_retention_worker_v2.go`.

## 2026-09-25 — Production Correctness & Control-Plane Hardening

Current implementation baseline adds the post-audit production/control-plane hardening described in `PRODUCTION_CONTROL_PLANE_HARDENING.md`. Status remains **IMPLEMENTED_TESTING_DEFERRED**. Exact-source source gates pass through API-8 plus post-audit and production-hardening gates (`190/190` for the new hardening gate), but canonical Go 1.25 build/test/race is still BLOCKED_ENVIRONMENT / NOT_RUN. No API-9 is defined and API-6/API-7 learned/inferred signals retain no direct enforcement authority. The source artifact has no `.git` metadata, so source identity is the parent artifact SHA/manifests rather than Git branch/commit provenance.

## 2026-09-28 — Duplication consolidation inventory delta

Removed confirmed superseded/unwired source: legacy debug-evidence compatibility
files, generic `security_state.go`/`security_event.go`, standalone
`deployment_readiness.go`/`reliability.go`, root VectorScan placeholder
qualification/audit files, `schema_api2_continuation.go`, the isolated
`pki_hardening.go` helper pair, and legacy `internal/coverage/report.go`.

Added `debug_sanitize.go`, `internal/capability/seclang.go` plus its test,
`tools/tests/test-code-duplication-review-source.py`,
`CODE_DUPLICATION_REVIEW.md`, and
`CODE_DUPLICATION_REVIEW_SOURCE_GATE_RESULT.md`. Root Go source-shape is now
**95 files** after intentional cleanup.

## 2026-09-30 — Build and Admin Startup Blocker Fix

The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.

`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.

This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.

New/changed source surfaces include `admin_route_registration_test.go`, `tools/tests/test-build-startup-blocker-fix-source.py`, `admin.go`, `static/admin.html`, `build.sh`, and `.github/workflows/ci.yml`. The final delivery manifest and release artifact must be regenerated after these changes; historical manifest hashes remain historical evidence only.
## 2026-09-30 — OWI-1.0 R3 Dashboard Connector

Status remains **IMPLEMENTED_TESTING_DEFERRED**. This is a product integration slice, **not API-9**, and it does not change API-1 through API-8 enforcement authority. The WAF now exposes a separate read-only management reader at `/api/integrations/dashboard/v1` for required ASSET, DETECTION, POLICY and HEALTH lanes using a dedicated digest-only opaque bearer identity. Optional EVENT/ACTION_STATUS remain disabled and `actions=[]`.

R3 controls implemented in source include per-tenant+principal rate/concurrency plus a global ceiling, strict GET-only handling including HEAD rejection, an 8s default request deadline propagated into source sync and context-aware store-lock acquisition, hard snapshot/export/response bounds, durable cursor/snapshot/revision state, non-blocking WAF security export with explicit GAP semantics, fail-closed durability after write errors, opaque-token expiry/rotation/revoke, owner-only non-symlink token/cursor-secret files, TLS >=1.2 on the built-in reader listener, tenant/scope-bound cursors, and allow-listed sanitization. No Dashboard registry/validator/UI code is modified.

Supporting exact connector-source evidence on the available Go 1.23.2 host is **25 PASS / 2 intentional SKIP**, with the same set passing under `-race`; real subprocess SIGKILL→restart/GAP, store contention deadline/retry, injected write failure/recovery, client cancellation, oversize failure, scope reduction, and accelerated retention expiry are covered. The R3 source gate is **38/38 PASS**. The regenerated product return validates **61 files, 18 positive responses, 15 negative cases and 11 transport cases**. Integrated repository Go 1.25 build/vet/test/race remains `BLOCKED_ENVIRONMENT / NOT_RUN`; G2 Dashboard offline acceptance and G3 live TLS/ACL/intended-runtime qualification remain `NOT_RUN`.

<!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->

### OWI-1.0 R3 connector surfaces

- `dashboard_connector_types.go`, `dashboard_connector_store.go`, `dashboard_connector_http.go`, `dashboard_connector_export.go`
- `dashboard_connector_test.go`, `dashboard_connector_fixture_test.go`
- `tools/waf_dashboard_token.py`, `tools/dashboard_connector_r3_source_gate.py`, `tools/assemble_waf_dashboard_return.py`, `tools/validate_waf_dashboard_return.py`
- `return/waf-proxy/` product-owned Dashboard handoff package
- `DASHBOARD_CONNECTOR_R3.md`, `DASHBOARD_CONNECTOR_R3_SOURCE_GATE_RESULT.md`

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

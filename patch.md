> 2027-01-02: Deleted `tls_fingerprint.go` and `tls_fingerprint_test.go` (owner decision). The JA3/JA4-style helper was never called, and Go's `tls.ClientHelloInfo` lacks the extension list, so its IDs could not match public JA3/JA4 lists. Earlier entries mentioning these files are history. Browser-impersonation detection, if wanted later, needs complete ClientHello data.
> 2027-01-02: Owner decision: break-glass keeps marking notifications read or dismissed (route matrix finding 3, audited intent and outcome). Recorded in `CORE_A_C2_ROUTE_AUTHORIZATION_EVIDENCE.md` and `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`; no code change.
> 2027-01-02: A C2 side-effect review of global console actions (`CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`). Every action that takes effect immediately was read in source for what it changes beyond its target. One defect fixed: `POST /api/ai/unblock` with an empty site lifted the IP's block on every site, reported success when nothing was removed, and audited neither IP nor count; now a site and a valid IP are required, 404 when nothing was removed, audit `site=… ip=… removed=n` (the console always sent the site). Checked and recorded: the crawler only re-sends paths that already passed the WAF and reached the backend, is same-origin and GET only, and skips destructive-looking links by name; delivery tests only reach the active configured destination; notification actions are shared by design; ignore only restores observation; BOLA and locator controls never block. Test: `TestCoreOperationalActionsAdmitted` extended (two-site block, refusals, audit detail); mutation (unblock ignores site) caught. Left open: owner confirmation of break-glass notification read/dismiss; no rate limit on the AI connector test.
> 2027-01-02: Signature Platform step 3 (`platform_readback.go`; owner decision: both checks). New `waf-proxy platform-readback -dir <step 2 directory> -phase approved|rolled-back -admin <console> -target <test site>` with a console session in `WAF_ADMIN_SESSION`. Two independent checks: (1) the running snapshot read from Policy Review is exactly the approved candidate with the `update` rule version, or after the console rollback exactly the previous rules with the `rollback` rule version; (2) the package's test requests are sent to the test site with a unique query marker, and the console's recent matches show the rule firing for MATCH cases only, or never after rollback. If the recent-match list no longer reaches back to a request, or a MATCH case gets 403, the result is INCONCLUSIVE. The rolled-back run gives `rollback_verification` PASS only with a passing approved readback of the same handoff; `platform-content -rollback-evidence <dir>` reports it as ROLLBACK_VERIFICATION for the same site, package version and rule. The step 2 handoff now records each sample's expected result. Policy Review's rule-snapshot block is now `policyReviewRuleBases`, shared with the test console. Tests: `platform_readback_test.go` with the real engine; 4 mutations caught. Real-binary run: approved and rolled-back states (built with the real `wafqualify compare`) on a TLS console with a local reviewer session, both readbacks PASS, rollback_verification PASS, a bad session refused with 401, no token in output. Not run: the console approve and rollback clicks themselves (the states were loaded by restart), and a run with a real Signature Platform package.
> 2027-01-02: Signature Platform step 2 (`platform_review.go`, `platform_content.go`). `waf-proxy platform-content ... -review-out <new directory>` prepares a verified, replayed rule for the existing policy review: active rules, a candidate bundle (the site's bundle plus one marked log-only block for the signature at the end of the entry file, replacing an earlier version, refused if the rule id is used elsewhere), effective site directives, a `wafqualify` corpus from the package's test requests, and `handoff.json` with every SHA-256, the exact `wafqualify compare` command and the console steps. Files are written only when the replay fully passed and the site uses a rule bundle. The comparison report comes from the existing `wafqualify compare`, and the change goes through the existing console rule-version panel and second-person approval; the command submits and approves nothing. Tests: `platform_review_test.go`, including an end-to-end test that builds `wafqualify`, runs the printed command and passes the result through `validRuleVersion` and `reviewRuleChanges`. Mutations caught: replay gate removed; earlier block not replaced. The uploaded `platform_rollout.go` was not ported (it trusts caller-supplied canary, readback and rollback values). Remaining: step 3 (readback and proven rollback on one test site).
> 2027-01-02: Hard I/O bounds on shutdown (`server_shutdown.go`, `main.go`). The whole stop now works to one deadline, 26 s after the signal, inside the unit's `TimeoutStopSec=30`. Before, the 20 s limit started only after the drain delay, and `WAF_DRAIN_SECONDS` had no cap, so a long drain could run into SIGKILL. The drain delay is now shortened (with a warning) when it would leave the later steps less than 15 s. The steps that waited without any limit (dashboard final persistence, runtime close, and the observation, sequence, GraphQL, object relationship and match log drains) now run under the deadline; a step that times out is recorded and the process exits with status 1 ("retained state requires review"), as the existing bounded waits already did. A watchdog forces exit status 1 at deadline + 2 s, so no blocked step keeps the process alive until SIGKILL. Tests: `server_shutdown_bounds_test.go` (plan and unit timeout agree, bounded step returns or times out, watchdog exits and can be disarmed, source check that every blocking stop in the sequence is bounded; adding an unbounded drain back fails it). Not tested: a real stuck disk or power loss (qualification).
> 2027-01-02: Cross-store consistency of the API stores, by evidence (owner decision: prove mixed sets are safe rather than make the periodic save atomic). A crash during the periodic save leaves the 11 API store files from different saves. New `TestAPIStateMixedSetsLoadAndRecover` restarts from old/new mixes of two real generations (the newer adds operations and decisions, an issuer, a sequence mode, an imported contract and a GraphQL policy that refer to the newer operation): every mix loads, keeps every decision (held until its operation is seen), saves again without fencing a store and settles the manifest. All 2,048 mixes passed once (`WAF_API_STATE_EXHAUSTIVE=1`); CI runs the crash-order mixes, single swaps and a fixed sample (240). Startup now shows a mixed set in the admin status (`api_state_startup`) and audit (`api_state.mixed_set_detected`, file names only) instead of only a log line. The periodic save's store list is now one function (`apiStateSaveItems`) shared with the test. Limits: positive schema, object relationships and BOLA candidates are unchanged between the two generations. Remaining A C3/C5 code item: hard I/O bounds on shutdown. See `CORE_A_C5_STATE_PRESERVATION_MATRIX.md`.
> 2027-01-01: Signature Platform integration, step 1 of 3, ported from the uploaded `waf-proxy-main-es4a.zip` (built on 81fe9b6) onto this branch. `waf-proxy platform-content` (`platform_content.go`, hook in `main.go`) verifies one signed package with a pinned signer, compiles it to a log-only rule, replays its test set in memory with one site's current rules and, only with `-submit`, sends the results. On demand only; no configuration, rule, listener or live-traffic change. Rule ids 870000000-880000000 are reserved. `internal/rulebundle` also accepts `SecCollectionTimeout` (Coraza ignores it), so a CRS 4 site that kept an old setup file is capturable. Review fixes: `platformCompile` now re-checks the signature id, version, method and path itself and returns an error (it relied on the caller before); the unused `platform_rollout.go` (self-asserted rollout flags with an unkeyed hash called a seal) was not ported. Not changed, owner decision open: a signed `expires_at: null` means no expiry, and the platform's real package sends `null`, so requiring an expiry would refuse every real package. Not done: step 2 (hand the change to policy review) and step 3 (readback and rollback); no evidence from a real installed WAF yet. Step 2 note: ids are a hash of the signature id reduced to 10 million values, so several live platform rules can collide. See `PLATFORM_INTEGRATION.md`.
> 2027-01-01: HA shared TLS session-ticket keys and two-phase policy commit (owner decisions). On an HA pair with typed peer transactions and no `WAF_TLS_SESSION_TICKET_SECRET`, the active node generates a random ticket key per 24-hour epoch (7 kept, persisted 0600 in `config.json.tls-ticket-ring.json`) and the standby copies the ring over the pinned peer lane on each heartbeat, so TLS sessions resume across failover and restart; certificate private keys stay per node, and the standby reports sites whose loaded certificate differs (`ha_ticket_sync.go`). Before committing a replicating reviewed change, the active node asks the standby to prepare the exact transaction (`PUT /api/ha/peer-config?prepare=1`, `ha_peer_prepare.go`); if the standby is down, out of date or refuses, nothing is applied on either node and the operator resubmits (409). A failure after a successful prepare still goes through the existing retry and rejoin. Rolling upgrade: upgrade the standby first, or replicating changes are refused until it runs this build. Audit and alert outbox stay per node (owner decision kept). See `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`.
> 2026-12-31: Console settings coverage. The console's general Apply no longer sends a direct `PUT /api/config` (the server always refused it); it saves the draft and prepares one exact Policy Review proposal per changed scope, in order site inventory, topology, profiles, routing, runtime settings, service settings, policy, then opens Policy Review. New reviewed scope `service_settings` (`core_review_service.go`) covers every setting that had no reviewed path: global `rules` and `request_body_limit`, trusted proxies, L7 abuse, CIDR policy, AI, notifications (except `durable_ingress`, still under runtime settings), syslog, HSM, TLS and vector acceleration, HA, and per-site AI mode, management address, HSM key provider and login CAPTCHA. It is administrator-only, isolated from other scopes, and refused while any temporary exception exists. Secrets appear only as fingerprints in `secret_fingerprints`: an active fingerprint keeps the value, a saved draft's fingerprint takes the new value from the draft, empty clears it; the candidate digest binds the exact bytes and secrets never reach the review journal. HA limits: HA values change only while HA is off; while it is on, the only change is turning it off; on a node with config sync no service change is accepted (the server refuses every local apply under sync); turning HA on with config sync, startup admission flags and the upload scanner binding stay startup-configuration steps (upload binding is an owner decision). `GET /api/policy-review` adds `draft_projection`; a draft whose edits produced an applied change stays current for its remaining groups. Console forms added: global rules file and default body limit, AI workers and queue size, HA node identity, peer pin and peer transactions, backend CRL URLs and refresh, a login CAPTCHA form that saves to a chosen site, and a read-only upload scanner binding panel. Notification saves now carry `durable_ingress` instead of dropping it. HA TOTP sync now matches accounts by username when IDs differ (snapshots carry an account-name map that is never persisted). Files: new `core_review_service.go`, `core_review_service_test.go`; changed `admin_policy_review.go`, `core_profile_inventory.go`, `admin_totp.go`, `admin_totp_test.go`, `static/admin.html`, `tools/tests/test-console-workflows.mjs`.
> 2027-01-01: Signature Platform integration, step 1 of 3 (`platform_content.go`, hook in `main.go`, branch `claude/platform-content-step1` from base `8bdcee2`). `waf-proxy platform-content` verifies one signed package with a pinned signer, compiles it to a log-only rule, replays its test set in memory with one site's current rules and, only with `-submit`, sends the results. On demand only; no configuration, rule, listener or live-traffic change. Lab runs send only the labelled complete run; product evidence is accepted only from an installed release build. Rule ids 870000000-880000000 are reserved. `internal/rulebundle` now also accepts `SecCollectionTimeout` (no effect in Coraza), set by the setup file of CRS 3.3.x and 4.0 release candidates: a CRS 4 site that kept such a file was not capturable before and now starts from the captured copy, like other CRS 4 sites. A full CRS 3.3.x rule set stays refused because it contains external lookup rules. Checked: build, vet, full and race tests, real-Coraza gate, all CI source and documentation gates, and a live run against a local platform server. Not done: step 2 (hand the change to the policy review screen) and step 3 (readback and rollback on one test site); no evidence from a real installed WAF exists yet. Next: step 2, after owner approval. See `PLATFORM_INTEGRATION.md`.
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

> 2026-12-18: test and gate repair on `claude/ai-handoff-review-l8lj16`. Go build, vet, all tests, race and real-Coraza pass. Fixed per-field CRS exclusions (`ARGS_POST:` removal was a no-op; added a guarded `ARGS:` removal) and native console prompts. 23/26 source gates pass. Still red: one deliberate HA-publication NON_PASS, the markdown review ledger (147 unreviewed imported docs), E07.2 offline-maintenance (15/41, needs root/`waf` user/real checker binary), and 10 pre-existing Playwright failures. See `AI_HANDOFF.md`.

---

> 2026-12-16: R33 worktree imported on branch `claude/ai-handoff-review-l8lj16` from `main` `360d028`, with three compile fixes (`observedLoginAttempt` rename; CSRF key window methods via `key.config`; R33 positive-schema test fields). Build, tidy and vet pass; root `go test` has 45 failures (9 regress tests that pass on `main`) and 14/19 CI source gates fail. Not merged to `main`. See the top entry of `AI_HANDOFF.md`.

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

# Build and Admin Startup Blocker Fix Patch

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

## 2026-12-08 — Enterprise roadmap / slice plan

Documentation-only change approved by the user. Added
[ENTERPRISE_WAF_ROADMAP.md](ENTERPRISE_WAF_ROADMAP.md): seven existing capability
gaps plus seven specialist modules, E00 qualification, **37 PLANNED slices**,
dependencies/acceptance and milestones M0-M5. Next proposed slice: E00.1;
no implementation authorization is inferred from this plan.
Linked from DOCUMENTATION_INDEX.md, DEVELOPMENT_ROADMAP.md, AI_HANDOFF.md and
HANDOVER_STATUS.md; recorded the new document in the Markdown review ledger.
The 2026-11-26 implementation record in AI_HANDOFF.md remains authoritative
over older patch/handover claims. Current HEAD not checked; no Git operations.
Validation is documentation-only; no fresh runtime/CI/vulnerability-scan PASS,
release, archive, API/config/enforcement or deployment change is claimed.
Executed Markdown review source gate: PASS (94 Markdown files, 20 required
current documents). Slice integrity: 37 unique IDs, no missing slice references;
local documentation links and dependency graph checked. Prior handover bodies
are preserved; no Git diff/status or source/runtime tests were executed.

## 2026-11-25 — Complete operator-workflow pass

Approved implementation of the 2026-11-24 workflow backlog and all six
additional operator-experience proposals. Active source remains
`C:\Users\mattlai\Projects\waf-proxy`; no Git operations or relocation.
This entry supersedes the earlier NOT IMPLEMENTED UI backlog, not historical
security qualification or the still-missing SOC reader.

- Webhook clear is a cancellable/undoable draft intent
  `notify.clear_webhook`, saved with the draft and resolved on reviewed Apply.
  Blank URL without that intent still preserves the stored secret. Live config
  is not touched by the UI clear button; unrelated edits survive. The intent is
  consumed before live persistence and stripped/ignored across HA. The legacy
  DELETE endpoint remains immediate for compatibility; UI no longer calls it.
- Syslog Facility 0 is serialized as 0, not 16. Opening a group no longer
  materializes optional monitor defaults and invents unsaved edits.
- Delivery tests confirm the active destination, explicitly distinguish pending
  edits/drafts and send only a fixed synthetic message. Test results update
  transport observations, including failures/short writes. New operator-only
  `POST /api/notifications/test`; existing `POST /api/syslog/test` retained.
  Status exposes configuration generation plus an opaque per-process/config
  token; new UI sends `expected_generation` and `expected_token`, with 409 on
  mismatches. This prevents stale/different-node confirmations. Older API
  clients may omit these fields for compatibility. Tokens are not credentials
  or endpoint hashes. A successful send is not receipt/indexing/ticket proof.
- New Reviewer-gated/audited `POST /api/notifications/handle` separates handled
  from read. Opening the bell is read-only; explicit mark-read/all-read remains.
  Attack notifications carry structured site/kind/start/end context, with a
  read-only related-logs shortcut. Match/access JSON includes `occurred_at`.
  Logs apply site/period scope and label sampling/legacy timestamp limitations;
  access status alone does not prove a WAF block. Alerts never auto-edit policy.
- Dashboard Needs attention includes enabled webhook/SIEM delivery failure,
  drop and stale observations, linking to Setup. Intentional disable is not an
  outage. Counts remain process-lifetime observations.
- Site workspace links to existing site/group/policy/map/log editors; no second
  config authority or duplicate editors. Site context and shared-resource impact
  are shown. Unsaved/page edits guard context changes. Bounded memory-only task
  history (20 entries) retains selections, log mode/filter/severity and scroll;
  page close also restores the originating log position. No persisted secrets.
- Field workflow identifies site/submission URL/configured fields and supports
  observed/manual paths. Discovery remains opt-in: searchable multi-selection,
  explicit selected-rule preview, then existing page review/Apply; no default
  selection, no sibling-field activation or enforcement/method semantics change.
- Guided setup leads to draft review, Apply, readiness and actual-request
  verification. Readiness re-reads active config, health and recent access data
  without sending an application request. Operator manual verification is a
  session-local note bound to the active-config signature, invalidated by
  changes; it is never presented as an automated test or full application proof.
- Setup task navigation opens existing TLS/AI/HA/update advanced groups without
  losing inputs. Notifications/SIEM stay directly available. On phones the site
  action panel defaults collapsed and honors explicit user expansion.

Source scope: `static/admin.html`, `notify.go`, `attack_alerts.go`,
`admin.go`, `syslog.go`, `delivery_health.go`, `ha.go`, `main.go`;
new `console_workflow.go` and `console_workflow_test.go`; both Console suites
expanded. No dependency, package, deployment or WAF enforcement-engine change.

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

## 2026-11-24 — UI workflow audit backlog (recorded, NOT implemented)

User approved recording these findings only. No source/API/UI implementation or
Git operation is authorized by this entry; obtain explicit approval before fixes.
The 2026-11-19 implementation/qualification status below is unchanged.

1. High: Clear stored webhook immediately mutates live configuration, clears a
   newly entered draft URL, and does not refresh the editor baselines. Prefer a
   staged clear through review/Apply; if retaining immediate deletion, guard
   unsaved work and reconcile active/draft state without losing unrelated edits.
2. High: collectSyslog serializes legal Facility 0 as 16 via a truthy fallback.
   Preserve numeric zero and add request-payload round-trip regression coverage.
3. Medium: Send test uses active settings, not the current form; its result does
   not update delivery observations. Make test target/config source explicit,
   handle pending drafts, and join test results to transport health without
   claiming SIEM receipt/indexing. Setup's existing active-settings hint is not
   a replacement for an explicit test workflow.
4. Medium: Attack notifications expose only Dismiss, with no investigation
   shortcut; opening the bell marks all notifications read. Add structured
   site/time/event context for safe log navigation and distinguish read from
   handled; never auto-create exceptions or change enforcement from an alert.
5. Medium: Dashboard Needs attention ignores failed webhook/SIEM delivery.
   Include failed/dropped/stale observations with links to the relevant settings;
   intentionally disabled integrations must not be labelled broken.
6. Navigation proposal: group the long Setup / AI page by task (TLS, AI, HA,
   notifications, SIEM, updates) with section navigation. Proposal, not a verified
   functional bug or approved implementation.

Evidence from the read-only audit: two isolated in-memory browser cases confirmed
draft URL loss/direct DELETE and Dismiss-only attack actions; two executions of
the actual console JavaScript reproduced Facility 0 -> 16 and an empty attention
list when delivery alone is degraded. Other findings were confirmed by source
inspection. No full suite or live WAF/VM acceptance was performed for this audit.
This documentation update does not fix or qualify these pending findings.


## 2026-11-19 — Rate limiter, alert delivery and webhook security

Approved report-driven security changes in the fixed source root
`C:\Users\mattlai\Projects\waf-proxy`; no Git operations, relocation,
production changes, dependency edits, or archive regeneration.

- L7 HTTP/TLS identities default to IPv6 /64 aggregation, canonicalize mapped
  IPv4, and ignore host ports/zones for limiter keys only. Config
  `l7_abuse.ipv6_prefix_length` accepts 0 (default /64) or 64..128. /128 is an
  explicit rotation-vs-shared-network trade-off, not a recommended bypass fix.
  Overflow is now one HTTP bucket per configured site / TLS bucket per listener
  across all shards. Retained overflow states are capped at 8192; never evicted
  to mint fresh tokens. Capacity exhaustion refuses new scopes. Known client
  entries remain bounded and cannot be evicted while recently active.
  Normal table capacity remains globally bounded: one site's saturation may
  force another's new visitors into that site's aggregate overflow bucket.
  Overflow allowance/concurrency isolation does not promise fair per-client
  admission or eliminate this indirect shared-capacity pressure.
- Notifications add `on_attack`, `attack_threshold` (0 defaults to 10),
  `attack_window_seconds` (0 defaults to 60), and `attack_min_severity`
  (default CRITICAL). Matching severity or higher is counted; WAF block events
  have their own counter. Either threshold triggers one notification per site/period,
  bounded 4096 aggregation states. Rules are event counts, not unique requests.
  Coraza blocks use authoritative final transaction interruptions (including
  response phases), not HTTP status; explicit WAF rejection helpers also mark
  blocks. Application 403s are not blocks. TLS-handshake rejections have no
  HTTP transaction and are not counted here. No request bodies, query strings,
  client addresses or credentials enter the aggregate alert payload.
- Webhooks require HTTPS and public destinations by default.
  `notify.webhook_allow_http` and `notify.webhook_allow_private` are explicit,
  separate insecure/internal exceptions. URL syntax, credentials/fragments and
  literal addresses are checked at configuration validation and send time.
  Every resolved DNS address is checked inside DialContext, then a validated
  numeric address is dialled directly; environment proxies are disabled and
  redirects are refused. Link-local/metadata, multicast, unspecified and
  reserved/transition destinations remain forbidden even with private opt-in.
  TLS certificate verification is unchanged. Invalid legacy HTTP/internal
  webhook configs must be adjusted before startup/Apply; do not silently grant
  exceptions during migration.
- `GET /api/status` now exposes `syslog_delivery` and `webhook_delivery`;
  notification API also retains webhook telemetry. Console Setup displays
  last send/failure, failure count, queue depth/capacity and drops, with
  disabled/unverified/degraded/stale/last-send-success states, never an
  unqualified green "working" claim. Syslog drops include queue-full,
  disabled queued entries and failed/short writes. Webhook failure counts are
  per attempt; webhook dropped counts queue-full and obsolete queued jobs.
  Endpoint/config changes invalidate observations and old in-flight completion
  cannot verify a new endpoint. Counters are process-lifetime, not durable.
  UDP/TCP send success does not prove SIEM receipt/indexing.
- Current Notify/Syslog settings are HA-shared; webhook URL remains node-local.
  Console explains this. No SOC/ticketing reader implementation was present in
  this workspace: report-specific off-switch/auth ordering and SOC switch
  isolation cannot be changed or claimed fixed. No replacement reader was
  invented. Supply that work before closing report items 6–8.

### Required residual-risk statements

- **`/64`＋每站 overflow 不能完全消除 lockout**：能限制同 `/64` 輪換及跨站誤傷，但同站大量來源仍可能耗盡配額；也需處理同 `/64` 合法用戶共用額度的取捨。
- **HTTPS 不等於防 SSRF**：目的地址、重新導向與 DNS 解析後的地址也要檢查；允許內部 webhook 應採明確例外。

The underlying controls above implement the second statement; neither statement
is a claim of zero exposure or complete distributed-DoS protection.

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

## 2026-11-11 — Keep underlying logic aligned with changes

Added the user's implementation rule to `AGENTS.md`:

> 修改不能只修表面, 底層邏輯要跟著修改一併同步改

Documentation only; the existing approval requirement remains unchanged.

## 2026-11-09 — Explicit approval before AI file changes

The user requested an approval gate in `AGENTS.md`: project files are read-only
unless the user explicitly authorizes the specific changes. This applies to
source, tests, settings, Markdown, and generated artifacts; additional work
outside the approved scope requires new approval. Git operations still require
separate, task-specific authorization. This is a documentation-only change;
no source, build, deployment, or Git operation is part of this update.

## 2026-10-24 — Five operation-workflow fixes

Base: the existing local tree with the 2026-10-18 qualification/review notes;
no Git identity was newly inspected or changed. This dated record supersedes
older workflow descriptions, without rewriting historical evidence.

The five issues reproduced in the 2026-10-23 user-operation review are fixed in
the shipping source at `C:\Users\mattlai\Projects\waf-proxy`:

1. `Configure this form` explicitly opens a submission path even when the
   only option was already selected. Candidates observed on the source page are
   carried to the target editor, merged with target observations, and deduplicated.
2. Discovered fields are read-only candidates until `Add suggested rule` is
   pressed. Preparing a password exception changes only the selected target;
   existing field rules are retained and discovered siblings are not activated.
   Candidate buttons preserve permission/already-configured disabled state.
3. Wizard Back captures the current step's raw inputs without validating them,
   then restores them on return. Forward still validates before advancing.
4. Page undo is found by recorded site/path/scope, including deleted prefix rules,
   rather than the new editor's default exact scope. With two histories, the
   operator chooses which scope to undo. Other policies and concurrency checks
   are retained.
5. Full-config actions distinguish `Load active settings` (read-only),
   `Continue saved draft` (read-only), and `Discard saved draft` (confirmed
   shared-draft deletion). Cancel does not write; failure does not claim success.
   Reload after a successful discard cannot resume that old draft.

`DELETE /api/config?draft=1` is the only new Admin operation. It requires
Operator/Admin, rejects other/missing draft selectors, rejects unavailable storage,
serializes with config writes via `applyMu`, and durably removes only
`configPath + ".draft"` using the existing remove/fsync helper. Missing drafts
are idempotently converged. Live config bytes/runtime, listeners, managed IPs,
page policies and credentials are not rewritten. Success is audited. The browser
warns that this removes the one shared server draft, including others' saved work,
and local unsaved config edits; this is not a per-user draft or draft undo feature.
There is no atomic draft revision/CAS token; the operation intentionally discards
the shared draft present when the serialized request runs.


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

Changed implementation/tests: `static/admin.html`, `admin.go`,
`console_draft_test.go`, `tools/tests/test-console-copy.mjs`,
`tools/tests/test-console-workflows.mjs`. Operating/handover/testing documentation
is synchronized. No Go dependency or protection-engine setting was changed.


## 2026-10-18 — Console workflow UX maintenance

Base: the existing local tree containing the 2026-10-17 wording and 2026-10-15
root fixes; no commit hash was newly inspected because no Git operation was used.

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

Implemented the approved UX improvements in the shipping `static/admin.html`:

- Unsaved full-config and page-edit guards; save/discard/cancel navigation,
  before-unload warnings, draft/active state, and explicit sign-out confirmation.
- All full-config Apply controls now share an escaped, nested-secret-redacted
  change preview, affected-site list, and active-config preflight. Cancellation
  sends no write; named-list order changes are shown; previews cap at 200
  differences and conservatively list all sites when capped. No browser draft
  or entered secret is stored in local/session storage (only the existing login
  session token). Repeated mutations are guarded and never blindly auto-retried.
- API Security loads all 31 reads independently/progressively, including when one
  stalls. Successful results survive other failures; stale data, last success,
  permission denial, persistent errors and read Retry are visible. Searchable
  endpoint selectors replace seven raw-ID inputs; existing workflow, field and
  schema choices remain. Native prompt chains/password prompts become validated
  dialogs with reason/field/expiry controls.
- Four-step site wizard: address, application servers, HTTPS/network, protection,
  then explicit review/save as draft. Management NICs are excluded. Existing
  groups and a new single-server group are supported without disabling upstream
  TLS verification. Readiness validation is not a backend connectivity test.
- Event detail opens the page or prepares a named field-only rule exception.
  Old events lack authoritative method/field metadata, so both are chosen by the
  operator, never inferred from match text or data. Page editor reloads current
  rules, displays inheritance and overlapping rules in execution order, preserves
  hidden target exceptions, validates inputs, previews changes, and supports
  session-local undo with preflight. Exact/prefix policies sharing one path are
  selected/deleted separately. Existing policy scope/path is not silently renamed.
- Direct page actions/presets/learner shortcuts require a clean full-config draft
  and explicit review, refresh the active baseline and record session undo.
  This prevents a known stale full draft from later overwriting a page change.
- Scan progress is polled per site without rebuilding open page editors.
  Completion shows pages/forms/field observations and reviewable new field names.
  Field listing uses at most four parallel requests over 200 known page paths;
  partial results/baselines are labelled. Resumed scans with no baseline do not
  claim that every discovered field is new. Scan counts are observations, not
  guaranteed distinct fields. Clear discovery now confirms and uses the existing
  registered POST method (the old console incorrectly sent GET).
- Dashboard attention list: unavailable servers, recent response-error samples,
  recent matches, pending field suggestions, restart/config activation needs,
  and certificate expiry/unknown status. 403/429 samples are explicitly not
  labelled WAF-block rates, nor are match counts labelled blocked attacks.
- Inline numeric/form/page errors, linked error summaries, modal Escape/Tab/focus
  return, labelled dialogs and responsive narrow-screen layout.

Backend scope: `admin.go`, `console_status.go`, `console_status_test.go` add
only read-only `tls_certificate_expires_at` per site to GET /api/status, using
the earliest active Go-listener certificate for that site. No private key/file
reads; unavailable/external TLS expiry remains unknown. Route count remains 139.

Important boundaries: preflight detects already-visible concurrent edits but is
not an atomic revision/CAS API, and redacted secrets cannot be compared for
revision identity. Undo exists only in the current browser session and refuses
known intervening page changes. Page rule exceptions apply to all HTTP methods
matching the URL; the method selector gates field validation, not these existing
phase-1 exceptions. The UI states this explicitly; enforcement semantics were not
changed. The effective-policy display is explanatory, not a full CRS simulation.

Next: on a Go 1.26.9+ host, format/review the three touched Go files and run
`GOTOOLCHAIN=local go mod tidy -diff`, `CGO_ENABLED=0 go build ./...`,
`go vet ./...`, `go test ./...`, `go test -race ./...`, and the existing
Go-backed route gate. Include `TestConsoleRuntimeCertificateExpiry` and the
previous slice's `TestBlockPageProductLanguagePreservesAPIReason`.
Then qualify real VM save/apply/restart, managed-IP, certificate modes, crawler
and page-rule behavior before rebuilding/reissuing a package. Do not use
unchanged binaries/archives as evidence for these source changes. Continue in
the same source root; no Git operations unless the user explicitly authorizes them.


## 2026-10-17 — Product language maintenance record

Working root: `C:\Users\mattlai\Projects\waf-proxy`. Base is the existing local
source with the 2026-10-15 root/toolchain fixes documented in AI_HANDOFF.md;
no Git command was used to resolve or alter a commit.

- `static/admin.html`: replace exposed engineering stage names and terms with
  operator wording; add display-only mode/finding labels; preserve all 132 option
  values, API route literals, and element IDs; allow navigation labels to wrap.
- Correct draft-only save labels and explain activation. Hoist `liveApply` to
  repair the existing console startup initialization failure.
- `profiles.go`, `learn.go`: update displayed descriptions/suggestions only;
  `observations_test.go` expects the new wording for the same observed fields.
- `block_response.go`, `block_response_copy_test.go`: human-readable known HTML
  rejection reasons, unchanged JSON reason codes, and a focused regression test.
- `tools/tests/test-console-copy.mjs` and `.github/workflows/ci.yml`: execute the
  actual console script and verify display/request compatibility under Node.
- Update wording assertions in the API/source gates without removing authority
  checks; normalize Markdown ledger paths for Windows/Linux parity.
- Add OPERATOR_GUIDE.md and synchronize README/INSTALL, current handover,
  documentation index, verification policy, manifest, and ledgers.

Executed: console tests 9/9 PASS; Python source/document gates 18/18 PASS;
embedded JavaScript syntax PASS; before/after route/ID/option parity PASS.
Go/gofmt and WSL are unavailable here. Root Go build/vet/test/race, block-page
test, and the Go-executing route gate are NOT_RUN/BLOCKED on these bytes.
No package ZIP, binary, checksums, Git state, or live deployment was changed.
Historical patch content below describes its original dated source, not a complete
diff for this maintenance pass. Current next step is exact-source Go qualification.

This slice-local patch records source/document differences from the canonical parent `waf-proxy-code-duplication-consolidation-2026-09-28.zip` (SHA-256 `0756e864dd6ef8cc474477665666b2e3000a75cff18c49e627b0553dfd7400c5`) to the 2026-09-30 Build and Admin Startup Blocker Fix baseline. Generated release evidence, delivery manifests, release manifests, checksum lists, runtime/cache outputs, and this patch file itself are intentionally excluded from the diff to avoid self-reference.

diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
index 3db9788..63fe0b4 100644
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -60,6 +60,8 @@ jobs:
         run: python3 ./tools/tests/test-production-control-plane-hardening-source.py
       - name: Code duplication review source gate
         run: python3 ./tools/tests/test-code-duplication-review-source.py
+      - name: Build/startup blocker fix source gate
+        run: python3 ./tools/tests/test-build-startup-blocker-fix-source.py
       - name: Markdown review source gate
         run: python3 ./tools/tests/test-markdown-review-source.py
 
diff --git a/AI_HANDOFF.md b/AI_HANDOFF.md
index f3d8d6f..e095f0c 100644
--- a/AI_HANDOFF.md
+++ b/AI_HANDOFF.md
@@ -2118,4 +2118,14 @@ VectorScan SecLang parsing use `internal/capability`.
 Older `web/` migration guidance in dated historical sections is superseded: the
 `web/` tree does not exist and must not be treated as a current frontend.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+Continuation point: use this blocker-fixed tree as the current source, not the 2026-09-28 consolidation ZIP. Do not restore the ambiguous exception-toggle route. The next qualification step is to run the exact final bytes under pinned Go 1.25 with `go mod tidy -diff`, `CGO_ENABLED=0 go build ./...`, `go vet ./...`, the targeted Admin route/API64 tests, full tests, and race tests before any buildable/PASS or release claim.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/API8_GRAPHQL_SECURITY.md b/API8_GRAPHQL_SECURITY.md
index b58dc47..37a1328 100644
--- a/API8_GRAPHQL_SECURITY.md
+++ b/API8_GRAPHQL_SECURITY.md
@@ -114,4 +114,14 @@ The repository-wide duplicate-functionality cleanup does not change GraphQL
 policy semantics, persistence, variable privacy, API-7 evidence integration, or
 LEARN/DETECT/ENFORCE authority. API-8 remains `IMPLEMENTED_TESTING_DEFERRED`.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+API contract note: this maintenance fix changes only the versionless Admin Console Positive-Schema exception toggle endpoint from `/api/security/schema/enforcement/exceptions/{exception_id}` to `/api/security/schema/enforcement/exceptions/{exception_id}/toggle`. Positive-Schema authority, RBAC, persistence, audit semantics, API-4 enforcement, and API-8 GraphQL authority are unchanged. No API-9 is defined.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/API8_POST_AUDIT_HARDENING.md b/API8_POST_AUDIT_HARDENING.md
index 3943d04..c2d62dd 100644
--- a/API8_POST_AUDIT_HARDENING.md
+++ b/API8_POST_AUDIT_HARDENING.md
@@ -90,4 +90,14 @@ post-audit functional behavior remains in force. Current debug sanitization is
 centralized in `debug_sanitize.go`; the old `debug_evidence.go` compatibility
 layer is no longer present.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+API contract note: this maintenance fix changes only the versionless Admin Console Positive-Schema exception toggle endpoint from `/api/security/schema/enforcement/exceptions/{exception_id}` to `/api/security/schema/enforcement/exceptions/{exception_id}/toggle`. Positive-Schema authority, RBAC, persistence, audit semantics, API-4 enforcement, and API-8 GraphQL authority are unchanged. No API-9 is defined.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/API_SECURITY_CLOSURE_RESULT.md b/API_SECURITY_CLOSURE_RESULT.md
index ff4559e..37eac1a 100644
--- a/API_SECURITY_CLOSURE_RESULT.md
+++ b/API_SECURITY_CLOSURE_RESULT.md
@@ -249,4 +249,14 @@ blocking remains limited to explicit deterministic ENFORCE policy; OpenAI has no
 request-path authority. The cleanup removes only superseded/unwired source and
 centralizes shared SecLang parsing. Source gate: **80/80 PASS**.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+API contract note: this maintenance fix changes only the versionless Admin Console Positive-Schema exception toggle endpoint from `/api/security/schema/enforcement/exceptions/{exception_id}` to `/api/security/schema/enforcement/exceptions/{exception_id}/toggle`. Positive-Schema authority, RBAC, persistence, audit semantics, API-4 enforcement, and API-8 GraphQL authority are unchanged. No API-9 is defined.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/API_SECURITY_ROADMAP.md b/API_SECURITY_ROADMAP.md
index 047527c..7da6e3a 100644
--- a/API_SECURITY_ROADMAP.md
+++ b/API_SECURITY_ROADMAP.md
@@ -495,4 +495,14 @@ The code-duplication consolidation is a maintenance wave, not API-9 and not a
 change to the API-security roadmap. API-1 through API-8 remain
 `IMPLEMENTED_TESTING_DEFERRED`; no API-9 is defined.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+API contract note: this maintenance fix changes only the versionless Admin Console Positive-Schema exception toggle endpoint from `/api/security/schema/enforcement/exceptions/{exception_id}` to `/api/security/schema/enforcement/exceptions/{exception_id}/toggle`. Positive-Schema authority, RBAC, persistence, audit semantics, API-4 enforcement, and API-8 GraphQL authority are unchanged. No API-9 is defined.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md b/API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md
index 8e9ba21..e028c37 100644
--- a/API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md
+++ b/API_SECURITY_SLICE_IMPLEMENTATION_ROADMAP.md
@@ -274,4 +274,14 @@ The repository-wide duplicate-functionality cleanup does not add, remove or
 reorder API-security slices. API-1 through API-8 remain implemented with testing
 deferred. No API-9 has been defined.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+API contract note: this maintenance fix changes only the versionless Admin Console Positive-Schema exception toggle endpoint from `/api/security/schema/enforcement/exceptions/{exception_id}` to `/api/security/schema/enforcement/exceptions/{exception_id}/toggle`. Positive-Schema authority, RBAC, persistence, audit semantics, API-4 enforcement, and API-8 GraphQL authority are unchanged. No API-9 is defined.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/waf_patch_cur/BUILD_STARTUP_BLOCKER_FIX_TEST_SUMMARY.txt b/BUILD_STARTUP_BLOCKER_FIX_TEST_SUMMARY.txt
new file mode 100644
index 0000000..e6f5d1e
--- /dev/null
+++ b/BUILD_STARTUP_BLOCKER_FIX_TEST_SUMMARY.txt
@@ -0,0 +1,36 @@
+Build and Admin Startup Blocker Fix — 2026-09-30
+Status: IMPLEMENTED_TESTING_DEFERRED
+
+Parent source:
+  waf-proxy-code-duplication-consolidation-2026-09-28.zip
+  SHA-256 0756e864dd6ef8cc474477665666b2e3000a75cff18c49e627b0553dfd7400c5
+
+Implemented fixes:
+  - admin.go imports standard-library errors for existing errors.New paths.
+  - Positive-Schema exception toggle route is now:
+      POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle
+  - Shipping Console calls the same explicit toggle route.
+  - admin_route_registration_test.go fails on any Admin handler registration panic.
+  - dependency-free blocker source gate is wired into build.sh and CI and
+    registers the complete route inventory with stdlib http.ServeMux.
+
+Executed exact-source evidence:
+  BUILD_STARTUP_BLOCKER_FIX_SOURCE_GATE_PASS checks=13 routes=139
+  Standalone stdlib ServeMux registration: PASS, routes=139
+  API/source gates: 69/47/46/72/33/56/45/58/83/100/110/156/259/134/190/80 PASS
+  Markdown review gate: 86 files PASS
+  Root Go source shape: 96 files PASS
+  OpenAI source contract: 16/16 PASS; isolated tests PASS
+  WAF package-source: PASS
+  Package-builder tests: 9/9 PASS
+  Admin embedded JavaScript syntax: PASS
+  Changed Go gofmt: PASS
+
+Canonical Go qualification on this host:
+  GOTOOLCHAIN=local go mod tidy -diff: BLOCKED_ENVIRONMENT / NOT_RUN
+  GOTOOLCHAIN=local CGO_ENABLED=0 go build ./...: BLOCKED_ENVIRONMENT / NOT_RUN
+  GOTOOLCHAIN=local CGO_ENABLED=0 go vet ./...: BLOCKED_ENVIRONMENT / NOT_RUN
+  Targeted route/API64 Go tests: BLOCKED_ENVIRONMENT / NOT_RUN
+  Reason: host Go 1.23.2; go.mod requires Go 1.25.0; external toolchain/module retrieval unavailable.
+
+No TESTED/RELEASED/buildable claim is made from source or packaging gates.
diff --git a/CODE_DUPLICATION_REVIEW.md b/CODE_DUPLICATION_REVIEW.md
index 1dd74e1..0872d7f 100644
--- a/CODE_DUPLICATION_REVIEW.md
+++ b/CODE_DUPLICATION_REVIEW.md
@@ -182,4 +182,12 @@ the dedicated `test-code-duplication-review-source.py` gate. Canonical Go 1.25
 require the pinned Go 1.25 environment. This review must not be promoted to
 `TESTED` or `RELEASED` based only on source/static evidence.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/CODE_DUPLICATION_REVIEW_SOURCE_GATE_RESULT.md b/CODE_DUPLICATION_REVIEW_SOURCE_GATE_RESULT.md
index 3e2ef7a..62ca9fc 100644
--- a/CODE_DUPLICATION_REVIEW_SOURCE_GATE_RESULT.md
+++ b/CODE_DUPLICATION_REVIEW_SOURCE_GATE_RESULT.md
@@ -32,4 +32,12 @@ An isolated dependency-free test of `internal/capability` using the host Go
 1.23 toolchain passed after consolidation. That isolated test is advisory and
 is not a substitute for the repository's pinned Go 1.25 qualification.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/DEVELOPMENT.md b/DEVELOPMENT.md
index 4729cea..8ced0d1 100644
--- a/DEVELOPMENT.md
+++ b/DEVELOPMENT.md
@@ -523,4 +523,12 @@ reduces the root Go source-shape count to **95**; that reduction is intentional
 and results from removing dead/superseded root files. Canonical Go 1.25
 qualification remains blocked/not run.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/DEVELOPMENT_ROADMAP.md b/DEVELOPMENT_ROADMAP.md
index c1281d7..2eb8688 100644
--- a/DEVELOPMENT_ROADMAP.md
+++ b/DEVELOPMENT_ROADMAP.md
@@ -665,4 +665,12 @@ checkpoint on top of it. It removes superseded/unwired implementations and
 centralizes shared parsing without adding a product slice. API-1 through API-8
 remain `IMPLEMENTED_TESTING_DEFERRED`; no API-9 is defined.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/DOCUMENTATION_INDEX.md b/DOCUMENTATION_INDEX.md
index 7922473..e48d5a2 100644
--- a/DOCUMENTATION_INDEX.md
+++ b/DOCUMENTATION_INDEX.md
@@ -316,4 +316,12 @@ classification.
 New current documents: `CODE_DUPLICATION_REVIEW.md` and
 `CODE_DUPLICATION_REVIEW_SOURCE_GATE_RESULT.md`.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/HANDOVER_PROMPT.md b/HANDOVER_PROMPT.md
index d4b9bd9..550a8d1 100644
--- a/HANDOVER_PROMPT.md
+++ b/HANDOVER_PROMPT.md
@@ -161,4 +161,14 @@ API-6/API-7/API-8 authority boundaries and the single shipping Console. Do not
 reintroduce removed compatibility/place-holder files solely to satisfy stale
 historical references.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+Continuation point: use this blocker-fixed tree as the current source, not the 2026-09-28 consolidation ZIP. Do not restore the ambiguous exception-toggle route. The next qualification step is to run the exact final bytes under pinned Go 1.25 with `go mod tidy -diff`, `CGO_ENABLED=0 go build ./...`, `go vet ./...`, the targeted Admin route/API64 tests, full tests, and race tests before any buildable/PASS or release claim.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/HANDOVER_STATUS.md b/HANDOVER_STATUS.md
index 8251506..39f1797 100644
--- a/HANDOVER_STATUS.md
+++ b/HANDOVER_STATUS.md
@@ -199,4 +199,14 @@ Admin/update routes are unique, root Go source shape is **95 files PASS**, and
 all prior API/source/package gates listed in the current canonical section remain
 PASS. Canonical Go 1.25 qualification remains blocked/not run.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+Continuation point: use this blocker-fixed tree as the current source, not the 2026-09-28 consolidation ZIP. Do not restore the ambiguous exception-toggle route. The next qualification step is to run the exact final bytes under pinned Go 1.25 with `go mod tidy -diff`, `CGO_ENABLED=0 go build ./...`, `go vet ./...`, the targeted Admin route/API64 tests, full tests, and race tests before any buildable/PASS or release claim.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/INSTALL.md b/INSTALL.md
index 822142d..46fc0bf 100644
--- a/INSTALL.md
+++ b/INSTALL.md
@@ -953,4 +953,12 @@ The 2026-09-28 duplication consolidation does not change installation paths,
 persistent `/etc/waf`/state preservation requirements, or package lifecycle
 semantics.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/MANIFEST.md b/MANIFEST.md
index ec0abe5..3b23563 100644
--- a/MANIFEST.md
+++ b/MANIFEST.md
@@ -605,4 +605,14 @@ Added `debug_sanitize.go`, `internal/capability/seclang.go` plus its test,
 `CODE_DUPLICATION_REVIEW_SOURCE_GATE_RESULT.md`. Root Go source-shape is now
 **95 files** after intentional cleanup.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+New/changed source surfaces include `admin_route_registration_test.go`, `tools/tests/test-build-startup-blocker-fix-source.py`, `admin.go`, `static/admin.html`, `build.sh`, and `.github/workflows/ci.yml`. The final delivery manifest and release artifact must be regenerated after these changes; historical manifest hashes remain historical evidence only.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/NEXT_CHAT_HANDOVER.md b/NEXT_CHAT_HANDOVER.md
index 37cc79f..611e1b8 100644
--- a/NEXT_CHAT_HANDOVER.md
+++ b/NEXT_CHAT_HANDOVER.md
@@ -161,4 +161,14 @@ SecLang tokenizer/action helper authority shared by coverage and VectorScan.
 No API-9 is defined; next product promotion work remains pinned Go 1.25 and live
 production qualification.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+Continuation point: use this blocker-fixed tree as the current source, not the 2026-09-28 consolidation ZIP. Do not restore the ambiguous exception-toggle route. The next qualification step is to run the exact final bytes under pinned Go 1.25 with `go mod tidy -diff`, `CGO_ENABLED=0 go build ./...`, `go vet ./...`, the targeted Admin route/API64 tests, full tests, and race tests before any buildable/PASS or release claim.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/PACKAGING_TOOL.md b/PACKAGING_TOOL.md
index 5f5790c..4dcb51d 100644
--- a/PACKAGING_TOOL.md
+++ b/PACKAGING_TOOL.md
@@ -233,4 +233,14 @@ builds must preserve and execute it alongside the existing API, production
 hardening, OpenAI, package-source and artifact-integrity gates. The cleanup does
 not create a second packaging path.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+Release gate clarification: `SOURCE_BASELINE_GATE_RESULT` and archive integrity prove source/package completeness only. Release/buildability requires the exact artifact bytes to pass the pinned Go 1.25 root tidy/build/vet/test gates. The new Admin route-registration regression and blocker source gate are mandatory pre-compilation gates but are not substitutes for compilation.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/PRODUCTION_CONTROL_PLANE_HARDENING.md b/PRODUCTION_CONTROL_PLANE_HARDENING.md
index b3c2216..36f949a 100644
--- a/PRODUCTION_CONTROL_PLANE_HARDENING.md
+++ b/PRODUCTION_CONTROL_PLANE_HARDENING.md
@@ -70,4 +70,12 @@ the authority for the 2026-09-25 control-plane hardening behavior;
 `CODE_DUPLICATION_REVIEW.md` is the authority for the later source-topology
 cleanup.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/README.md b/README.md
index 85c10cc..8b81bb9 100644
--- a/README.md
+++ b/README.md
@@ -1370,4 +1370,12 @@ separate state, persistence and worker boundaries. See
 `CODE_DUPLICATION_REVIEW.md` and
 `CODE_DUPLICATION_REVIEW_SOURCE_GATE_RESULT.md`.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/RELEASE_PROCESS.md b/RELEASE_PROCESS.md
index f4b7d2e..aa028c9 100644
--- a/RELEASE_PROCESS.md
+++ b/RELEASE_PROCESS.md
@@ -401,4 +401,14 @@ authorities remain wired, Admin routes remain unique, and API authority
 boundaries are unchanged. It is additive to, not a replacement for, pinned Go
 1.25 and target-host qualification.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+Release gate clarification: `SOURCE_BASELINE_GATE_RESULT` and archive integrity prove source/package completeness only. Release/buildability requires the exact artifact bytes to pass the pinned Go 1.25 root tidy/build/vet/test gates. The new Admin route-registration regression and blocker source gate are mandatory pre-compilation gates but are not substitutes for compilation.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/TESTING.md b/TESTING.md
index ea24dcb..e660e21 100644
--- a/TESTING.md
+++ b/TESTING.md
@@ -453,4 +453,14 @@ boundaries. The gate must run in both source and clean-extract validation.
 Canonical Go 1.25 `tidy`, build, vet, full tests and race remain mandatory for
 release promotion and are not replaced by the duplication source gate.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+Release gate clarification: `SOURCE_BASELINE_GATE_RESULT` and archive integrity prove source/package completeness only. Release/buildability requires the exact artifact bytes to pass the pinned Go 1.25 root tidy/build/vet/test gates. The new Admin route-registration regression and blocker source gate are mandatory pre-compilation gates but are not substitutes for compilation.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/TESTING_RESULTS.md b/TESTING_RESULTS.md
index a9cbb85..6bff8ef 100644
--- a/TESTING_RESULTS.md
+++ b/TESTING_RESULTS.md
@@ -1148,4 +1148,14 @@ new shared `internal/capability` package also passes an isolated dependency-free
 unit test under the host Go 1.23 toolchain; this is advisory only. Canonical Go
 1.25 repository qualification remains `BLOCKED_ENVIRONMENT / NOT_RUN`.
 
+## 2026-09-30 — Build and Admin Startup Blocker Fix
+
+The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.
+
+`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.
+
+This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.
+
+Release gate clarification: `SOURCE_BASELINE_GATE_RESULT` and archive integrity prove source/package completeness only. Release/buildability requires the exact artifact bytes to pass the pinned Go 1.25 root tidy/build/vet/test gates. The new Admin route-registration regression and blocker source gate are mandatory pre-compilation gates but are not substitutes for compilation.
+
 <!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->
diff --git a/admin.go b/admin.go
index c7c9360..c6c2822 100644
--- a/admin.go
+++ b/admin.go
@@ -6,6 +6,7 @@ import (
 	"crypto/subtle"
 	"encoding/hex"
 	"encoding/json"
+	"errors"
 	"fmt"
 	"log/slog"
 	"net"
@@ -357,7 +358,7 @@ func (a *adminServer) handler() http.Handler {
 	mux.HandleFunc("POST /api/security/schema/enforcement/{operation_id}/activate", a.authRole(roleReviewer, a.handlePositiveSchemaActivate))
 	mux.HandleFunc("POST /api/security/schema/enforcement/{operation_id}/rollback", a.authRole(roleReviewer, a.handlePositiveSchemaRollback))
 	mux.HandleFunc("POST /api/security/schema/enforcement/{operation_id}/exceptions", a.authRole(roleReviewer, a.handlePositiveSchemaExceptionCreate))
-	mux.HandleFunc("POST /api/security/schema/enforcement/exceptions/{exception_id}", a.authRole(roleReviewer, a.handlePositiveSchemaExceptionToggle))
+	mux.HandleFunc("POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle", a.authRole(roleReviewer, a.handlePositiveSchemaExceptionToggle))
 	mux.HandleFunc("GET /api/security/schema/{id}", a.auth(a.handleSchemaDetail))
 	mux.HandleFunc("POST /api/security/schema/{id}/review", a.authRole(roleReviewer, a.handleSchemaReview))
 	mux.HandleFunc("POST /api/security/schema/{id}/ai-review", a.authRole(roleReviewer, a.handleSchemaAIReview))
diff --git a/waf_patch_cur/admin_route_registration_test.go b/admin_route_registration_test.go
new file mode 100644
index 0000000..6101dd0
--- /dev/null
+++ b/admin_route_registration_test.go
@@ -0,0 +1,15 @@
+package main
+
+import "testing"
+
+// TestAdminHandlerRouteRegistrationNoPanic protects startup against ambiguous
+// net/http ServeMux patterns. A route conflict panics during handler wiring,
+// before the admin server can start serving requests.
+func TestAdminHandlerRouteRegistrationNoPanic(t *testing.T) {
+	defer func() {
+		if r := recover(); r != nil {
+			t.Fatalf("admin handler route registration panicked: %v", r)
+		}
+	}()
+	_ = (&adminServer{}).handler()
+}
diff --git a/build.sh b/build.sh
index c3ac156..5aea528 100755
--- a/build.sh
+++ b/build.sh
@@ -32,6 +32,7 @@ python3 ./tools/tests/test-api8-source.py
 python3 ./tools/tests/test-api8-post-audit-hardening-source.py
 python3 ./tools/tests/test-production-control-plane-hardening-source.py
 python3 ./tools/tests/test-code-duplication-review-source.py
+python3 ./tools/tests/test-build-startup-blocker-fix-source.py
 python3 ./tools/tests/test-markdown-review-source.py
 
 VERSION="${VERSION:-$(date -u +%Y.%m.%d)}"
diff --git a/static/admin.html b/static/admin.html
index 020f3ba..987c32c 100644
--- a/static/admin.html
+++ b/static/admin.html
@@ -1652,7 +1652,7 @@
       <div class="eyebrow" style="margin-top:14px">Exceptions</div><div style="overflow-x:auto"><table><thead><tr><th>State</th><th>Type</th><th>Field</th><th>Reason</th><th>Expires</th><th></th></tr></thead><tbody>${exceptions.map(x=>`<tr><td>${x.enabled?'<span class="tag src-seen">enabled</span>':'<span class="tag">disabled</span>'}</td><td>${esc(x.violation_type||'all')}</td><td class="mono">${esc(x.field||'all')}</td><td>${esc(x.reason||'—')}</td><td>${esc(x.expires_at||'—')}</td><td><button class="btn sm api-exception-toggle" data-id="${esc(x.id)}" data-enabled="${x.enabled?'1':'0'}">${x.enabled?'Disable':'Enable'}</button></td></tr>`).join('')||'<tr><td colspan="6">No exceptions.</td></tr>'}</tbody></table></div>`;
     $("api_enforce_detail_close").onclick=()=>box.style.display="none";
     box.querySelectorAll(".api-profile-activate").forEach(b=>b.onclick=async()=>{const reason=(prompt("Reason for activating this schema profile version","operator-selected profile version")||"").trim();if(!reason)return;try{await api(`/api/security/schema/enforcement/${encodeURIComponent(operationID)}/activate`,{method:"POST",body:JSON.stringify({profile_version_id:b.dataset.id,reason})});toast("positive schema version activated in LEARN");await loadPositiveSchemaDetail(operationID);loadAPISecurity();}catch(e){toast(e.message,"err");}});
-    box.querySelectorAll(".api-exception-toggle").forEach(b=>b.onclick=async()=>{try{await api(`/api/security/schema/enforcement/exceptions/${encodeURIComponent(b.dataset.id)}`,{method:"POST",body:JSON.stringify({enabled:b.dataset.enabled!=="1"})});toast("exception state updated");await loadPositiveSchemaDetail(operationID);loadAPISecurity();}catch(e){toast(e.message,"err");}});
+    box.querySelectorAll(".api-exception-toggle").forEach(b=>b.onclick=async()=>{try{await api(`/api/security/schema/enforcement/exceptions/${encodeURIComponent(b.dataset.id)}/toggle`,{method:"POST",body:JSON.stringify({enabled:b.dataset.enabled!=="1"})});toast("exception state updated");await loadPositiveSchemaDetail(operationID);loadAPISecurity();}catch(e){toast(e.message,"err");}});
   }
   async function loadOpenAPIContract(contractID){
     const box=$("api_contract_detail"); const [c,versions,bindings,diffs]=await Promise.all([api(`/api/security/contracts/${encodeURIComponent(contractID)}`),api(`/api/security/contracts/${encodeURIComponent(contractID)}/versions`),api(`/api/security/contracts/${encodeURIComponent(contractID)}/bindings`),api(`/api/security/contracts/${encodeURIComponent(contractID)}/diffs`)]);
diff --git a/waf_patch_cur/tools/tests/test-build-startup-blocker-fix-source.py b/tools/tests/test-build-startup-blocker-fix-source.py
new file mode 100755
index 0000000..4d03989
--- /dev/null
+++ b/tools/tests/test-build-startup-blocker-fix-source.py
@@ -0,0 +1,73 @@
+#!/usr/bin/env python3
+from pathlib import Path
+import os
+import re
+import subprocess
+import tempfile
+
+ROOT = Path(__file__).resolve().parents[2]
+read = lambda p: (ROOT / p).read_text(encoding="utf-8")
+checks = []
+
+def req(cond, msg):
+    if not cond:
+        raise SystemExit("BUILD_STARTUP_BLOCKER_FIX_SOURCE_GATE_FAIL: " + msg)
+    checks.append(msg)
+
+admin = read("admin.go")
+ui = read("static/admin.html")
+reg = read("admin_route_registration_test.go")
+build = read("build.sh")
+ci = read(".github/workflows/ci.yml")
+
+# Build blocker: errors.New users must have the standard-library import.
+req(re.search(r'(?m)^\s*"errors"\s*$', admin) is not None, 'admin.go imports standard-library errors')
+req(admin.count('errors.New(') >= 2, 'admin.go errors.New validation paths retained')
+
+# Startup blocker: exception toggle must not overlap operation_id/mode.
+new_route = 'POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle'
+old_route = 'POST /api/security/schema/enforcement/exceptions/{exception_id}'
+req(new_route in admin, 'explicit positive-schema exception toggle route registered')
+req(old_route + '"' not in admin, 'ambiguous legacy exception toggle route absent')
+req('/api/security/schema/enforcement/exceptions/${encodeURIComponent(b.dataset.id)}/toggle' in ui,
+    'shipping Console uses explicit exception toggle route')
+
+# Startup regression: handler construction itself must be tested for panic.
+req('TestAdminHandlerRouteRegistrationNoPanic' in reg, 'admin route registration panic regression test exists')
+req('(&adminServer{}).handler()' in reg, 'route regression constructs full Admin handler')
+req('recover()' in reg, 'route regression fails on ServeMux registration panic')
+
+# Route inventory must be unique at the literal METHOD+path level.
+route_text = admin + "\n" + read("update.go")
+routes = re.findall(r'mux\.HandleFunc\("([A-Z]+) ([^"\\]+)"', route_text)
+req(len(routes) >= 120, 'Admin/update route inventory remains complete')
+req(len(routes) == len(set(routes)), 'Admin/update METHOD+path registrations remain unique')
+
+# Literal uniqueness is not enough for Go 1.22+ ServeMux: two distinct wildcard
+# patterns can still conflict. Register the exact source inventory with the
+# standard library in a standalone temporary program so module dependencies
+# and the repository go.mod cannot mask a startup-fatal ambiguity.
+patterns = [f"{method} {path}" for method, path in routes]
+with tempfile.TemporaryDirectory(prefix="waf-route-gate-") as td:
+    gofile = Path(td) / "main.go"
+    lines = [
+        'package main',
+        'import "net/http"',
+        'func main() {',
+        'm := http.NewServeMux()',
+    ]
+    for pattern in patterns:
+        lines.append(f'm.HandleFunc(`{pattern}`, func(http.ResponseWriter, *http.Request) {{}})')
+    lines.append('}')
+    gofile.write_text("\n".join(lines) + "\n", encoding="utf-8")
+    env = os.environ.copy()
+    env["GOTOOLCHAIN"] = "local"
+    proc = subprocess.run(["go", "run", str(gofile)], cwd=td, env=env,
+                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
+    req(proc.returncode == 0, 'Go stdlib ServeMux accepts all Admin/update route patterns without ambiguity')
+
+# Gate is part of both local and hosted build paths.
+req('test-build-startup-blocker-fix-source.py' in build, 'build.sh runs blocker-fix source gate')
+req('test-build-startup-blocker-fix-source.py' in ci, 'CI runs blocker-fix source gate')
+
+print(f"BUILD_STARTUP_BLOCKER_FIX_SOURCE_GATE_PASS checks={len(checks)} routes={len(routes)}")

<!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->


# Root Test-Suite Correctness Fix Patch — 2026-10-15

Slice-local diff against `origin/main` (8fbe951) for the L7 fail-open, API-8 GraphQL clone/fingerprint, API-7.2 named path locator, and test-harness fixes. The removed accidental `return/` tree and this patch file itself are excluded from the diff.

diff --git a/api3_contract_test.go b/api3_contract_test.go
index 12d7156..2c0cb51 100644
--- a/api3_contract_test.go
+++ b/api3_contract_test.go
@@ -293,8 +293,11 @@ func TestDriftAgainstLiveLearnedSchemaTaxonomy(t *testing.T) {
 	op.VersionID = "v1"
 	bindings := []OperationBinding{{ID: "binding", ContractVersionID: "v1", ContractOperationID: "cop", APIOperationID: "op-payments", Status: "MATCHED", Confidence: 1}}
 	observed := []apiOperation{
-		{ID: "op-payments", Method: "POST", Path: "/api/payments/{id}", Samples: 100, ContentTypes: map[string]int64{"application/xml": 100}, AuthObserved: map[string]int64{"none": 100}},
-		{ID: "op-shadow", Method: "GET", Path: "/api/internal/debug", Samples: 5},
+		{ID: "op-payments", Site: "payments", Method: "POST", Path: "/api/payments/{id}", Samples: 100, ContentTypes: map[string]int64{"application/xml": 100}, AuthObserved: map[string]int64{"none": 100}},
+		// Shadow endpoints are only reported within the site/host scope of a bound
+		// operation (TestDriftUndeclaredEndpointIsScopedToMatchedApplicationTraffic),
+		// so the fixture places both operations on one site.
+		{ID: "op-shadow", Site: "payments", Method: "GET", Path: "/api/internal/debug", Samples: 5},
 	}
 	events := driftAgainstLearnedSchema("contract", version, []ContractOperation{op}, bindings, learned, observed)
 	seen := map[string]bool{}
diff --git a/graphql_api8.go b/graphql_api8.go
index 6645c24..95c8238 100644
--- a/graphql_api8.go
+++ b/graphql_api8.go
@@ -357,18 +357,20 @@ func cloneGraphQLPersisted(v GraphQLPersistedProfile) GraphQLPersistedProfile {
 	return v
 }
 func cloneGraphQLContract(v GraphQLSchemaContract) GraphQLSchemaContract {
-	v.Types = make(map[string][]string, len(v.Types))
+	types := make(map[string][]string, len(v.Types))
 	for name, fields := range v.Types {
-		v.Types[name] = append([]string(nil), fields...)
+		types[name] = append([]string(nil), fields...)
 	}
-	v.FieldTypes = make(map[string]map[string]string, len(v.FieldTypes))
+	v.Types = types
+	fieldTypes := make(map[string]map[string]string, len(v.FieldTypes))
 	for typ, fields := range v.FieldTypes {
 		cp := make(map[string]string, len(fields))
 		for name, target := range fields {
 			cp[name] = target
 		}
-		v.FieldTypes[typ] = cp
+		fieldTypes[typ] = cp
 	}
+	v.FieldTypes = fieldTypes
 	return v
 }
 
@@ -1723,17 +1725,14 @@ func analyzeGraphQLDocument(src, operationName string) (graphqlAnalysis, error)
 	for k, v := range op.variables {
 		vars[k] = v
 	}
-	// The fingerprint is derived from normalized structural metadata only; raw
-	// literals and the original query text are not durable evidence.
-	varNames := make([]string, 0, len(vars))
-	for k := range vars {
-		varNames = append(varNames, k)
-	}
-	sort.Strings(varNames)
+	// The fingerprint is derived from the normalized selection structure only;
+	// raw literals and the original query text are not durable evidence.
+	// Variable declarations are excluded so an inlined literal and its
+	// parameterized form share one operation identity, and so callers cannot
+	// mint unbounded operation IDs (escaping learned per-operation baselines)
+	// by adding unused variable definitions. Declared variable types remain
+	// available separately via VariableTypes.
 	parts := []string{op.typ, op.name, strconv.Itoa(maxDepth), strconv.Itoa(complexity), strings.Join(fields, "\x1f")}
-	for _, n := range varNames {
-		parts = append(parts, n+":"+vars[n])
-	}
 	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
 	return graphqlAnalysis{OperationType: op.typ, OperationName: op.name, DocumentFingerprint: hex.EncodeToString(h[:]), Depth: maxDepth, Complexity: complexity, Fields: fields, VariableTypes: vars, Introspection: introspection}, nil
 }
diff --git a/l7_abuse.go b/l7_abuse.go
index f5d80b2..c497a07 100644
--- a/l7_abuse.go
+++ b/l7_abuse.go
@@ -108,7 +108,7 @@ func (c *l7AbuseController) allowTLSHandshakeAt(scope, identity string, now time
 			c.pruneShardLocked(shard, now)
 		}
 		if len(shard.clients) >= l7AbuseMaxEntriesPerShard {
-			c.evictOldestIdleLocked(shard)
+			c.evictOldestIdleLocked(shard, now)
 		}
 		if len(shard.clients) >= l7AbuseMaxEntriesPerShard {
 			// Saturation must not turn the limiter off. Unknown identities share a
@@ -184,7 +184,7 @@ func (c *l7AbuseController) allowAt(site, identity string, now time.Time) (*abus
 			c.pruneShardLocked(shard, now)
 		}
 		if len(shard.clients) >= l7AbuseMaxEntriesPerShard {
-			c.evictOldestIdleLocked(shard)
+			c.evictOldestIdleLocked(shard, now)
 		}
 		if len(shard.clients) >= l7AbuseMaxEntriesPerShard {
 			// Bound memory without creating an attacker-controlled fail-open bypass.
@@ -257,7 +257,14 @@ func (c *l7AbuseController) pruneShardLocked(shard *l7AbuseShard, now time.Time)
 	}
 }
 
-func (c *l7AbuseController) evictOldestIdleLocked(shard *l7AbuseShard) {
+// evictOldestIdleLocked reclaims at most one entry to make room, but only a
+// genuinely stale one: idle (no in-flight request) AND not seen within the idle
+// TTL. Evicting a recently-seen idle entry would let an attacker cycling many
+// identities reclaim a fresh full-capacity bucket per identity, turning a
+// saturated shard into a fail-open bypass. When every entry is recent the shard
+// stays full and new identities fall to the bounded shared overflow bucket.
+func (c *l7AbuseController) evictOldestIdleLocked(shard *l7AbuseShard, now time.Time) {
+	cutoff := now.Add(-c.idleTTL())
 	var oldestKey abuseClientKey
 	var oldest time.Time
 	found := false
@@ -266,7 +273,7 @@ func (c *l7AbuseController) evictOldestIdleLocked(shard *l7AbuseShard) {
 		active := st.active
 		lastSeen := st.lastSeen
 		st.mu.Unlock()
-		if active != 0 {
+		if active != 0 || !lastSeen.Before(cutoff) {
 			continue
 		}
 		if !found || lastSeen.Before(oldest) {
diff --git a/l7_abuse_test.go b/l7_abuse_test.go
index 156fae2..1925ae5 100644
--- a/l7_abuse_test.go
+++ b/l7_abuse_test.go
@@ -91,19 +91,32 @@ func TestL7AbuseStateIsBoundedPerShard(t *testing.T) {
 	c := newL7AbuseController(L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60})
 	now := time.Unix(1_700_000_000, 0)
 	const targetShard = uint64(0)
-	inserted := 0
-	for n := 0; inserted < l7AbuseMaxEntriesPerShard+64; n++ {
+	// Drive more distinct identities at a single instant than one shard can
+	// hold. The invariant under test is that per-shard state stays bounded;
+	// admissions past saturation are expected to fall to the shared overflow
+	// bucket and may be refused (fail-closed), which is the hardened contract
+	// exercised by TestProductionL7SaturationUsesBoundedOverflowBucket. The
+	// shard must never evict a recently-seen idle entry to mint a fresh
+	// full-capacity bucket for each new identity, as that is the fail-open
+	// bypass the overflow bucket exists to prevent.
+	attempted := 0
+	admitted := 0
+	for n := 0; attempted < l7AbuseMaxEntriesPerShard+64; n++ {
 		identity := fmt.Sprintf("2001:db8::%x", n)
 		key := abuseClientKey{site: "site-a", identity: identity}
 		if l7AbuseShardIndex(key) != targetShard {
 			continue
 		}
+		attempted++
 		st, ok := c.allowAt(key.site, key.identity, now)
-		if !ok {
-			t.Fatalf("identity %q unexpectedly rejected", identity)
+		if ok {
+			admitted++
+			c.releaseState(st)
 		}
-		c.releaseState(st)
-		inserted++
+	}
+
+	if admitted < l7AbuseMaxEntriesPerShard {
+		t.Fatalf("shard admitted only %d distinct identities before saturation; want >= %d", admitted, l7AbuseMaxEntriesPerShard)
 	}
 
 	shard := &c.shards[targetShard]
diff --git a/object_locator_api71.go b/object_locator_api71.go
index b6fdb03..782d213 100644
--- a/object_locator_api71.go
+++ b/object_locator_api71.go
@@ -633,6 +633,45 @@ func (s *objectLocatorStore) activeLocator(operationID, location, field string)
 	return cp, true
 }
 
+// activePathLocator resolves the locator for one dynamic segment of an
+// observed request path. Raw-path samples are positional (param_N), while
+// contract- and operator-declared path locators carry the declared parameter
+// name (orderId, id). A named path locator is bound to the segment only when
+// the operation has exactly one dynamic segment; with several segments the
+// name-to-position mapping is ambiguous and only the positional locator is
+// trusted.
+func (s *objectLocatorStore) activePathLocator(operationID, positional string, dynamicSegments int) (ObjectLocator, bool) {
+	if loc, ok := s.activeLocator(operationID, "path", positional); ok {
+		return loc, true
+	}
+	if s == nil || dynamicSegments != 1 {
+		return ObjectLocator{}, false
+	}
+	now := s.now()
+	s.mu.Lock()
+	defer s.mu.Unlock()
+	s.pruneLocked(now)
+	var found *ObjectLocator
+	for _, v := range s.locators {
+		if v == nil || v.OperationID != operationID || v.Location != "path" || v.Field == positional {
+			continue
+		}
+		if ov, ok := s.overrides[objectLocatorOverrideID(operationID, "path", v.Field)]; ok && ov.Action == objectLocatorOverrideSuppress {
+			continue
+		}
+		if found != nil {
+			return ObjectLocator{}, false
+		}
+		found = v
+	}
+	if found == nil {
+		return ObjectLocator{}, false
+	}
+	cp := cloneObjectLocator(*found)
+	cp.Status = objectLocatorStatusActive
+	return cp, true
+}
+
 func (s *objectLocatorStore) ensureFingerprintKey(configPath string) error {
 	path := apiSecurityStatePath(configPath, "api-object-locator.key")
 	info, err := os.Lstat(path)
diff --git a/object_relationship_api72.go b/object_relationship_api72.go
index eba9a88..841cd0c 100644
--- a/object_relationship_api72.go
+++ b/object_relationship_api72.go
@@ -303,6 +303,12 @@ func (s *objectRelationshipStore) process(ev objectRelationshipObservation) {
 	}
 	meta := apiObservationMeta{BodyPrefix: ev.BodyPrefix, BodyTruncated: ev.BodyTruncated}
 	samples := collectSchemaSamplesFromObservation(ev.Path, ev.RawQuery, ev.ContentType, meta)
+	pathSegments := 0
+	for _, sample := range samples {
+		if sample.Location == "path" {
+			pathSegments++
+		}
+	}
 	for _, sample := range samples {
 		if sample.Location != "path" && sample.Location != "query" && sample.Location != "body" {
 			continue
@@ -313,11 +319,17 @@ func (s *objectRelationshipStore) process(ev objectRelationshipObservation) {
 		if sample.objectValue == "" {
 			continue
 		}
-		locator, ok := s.locators.activeLocator(ev.OperationID, sample.Location, sample.Path)
+		var locator ObjectLocator
+		var ok bool
+		if sample.Location == "path" {
+			locator, ok = s.locators.activePathLocator(ev.OperationID, sample.Path, pathSegments)
+		} else {
+			locator, ok = s.locators.activeLocator(ev.OperationID, sample.Location, sample.Path)
+		}
 		if !ok {
 			continue
 		}
-		objectFingerprint := s.locators.digestValue(ev.OperationID, sample.Location, sample.Path, sample.objectValue)
+		objectFingerprint := s.locators.digestValue(ev.OperationID, locator.Location, locator.Field, sample.objectValue)
 		if objectFingerprint == "" {
 			continue
 		}
diff --git a/sequence_api62_test.go b/sequence_api62_test.go
index 8c2f068..5d6555d 100644
--- a/sequence_api62_test.go
+++ b/sequence_api62_test.go
@@ -277,6 +277,11 @@ func TestAPI62ConcurrentWorkflowLearningAndSnapshotsRemainBounded(t *testing.T)
 	start := time.Date(2026, 9, 24, 7, 0, 0, 0, time.UTC)
 	a := apiOperationID("race62", http.MethodGet, "/items/{id}")
 	b := apiOperationID("race62", http.MethodPost, "/checkout")
+	// Pin the store clock to simulated time before launching workers: the
+	// concurrent snapshot() calls below each run a prune pass, and against
+	// wall-clock they would evict the historical simulated learning mid-flight.
+	// A single write before goroutine creation is safe for the concurrent reads.
+	s.now = func() time.Time { return start.Add(time.Second) }
 	const workers = 32
 	var wg sync.WaitGroup
 	for i := 0; i < workers; i++ {
diff --git a/sequence_api63_test.go b/sequence_api63_test.go
index 4c65f4c..fedd159 100644
--- a/sequence_api63_test.go
+++ b/sequence_api63_test.go
@@ -30,6 +30,13 @@ func api63TestSettings() sequenceSettings {
 
 func api63TrainPath(s *sequenceStore, workflow, site string, ops []string, sessions int, start time.Time) time.Time {
 	at := start
+	// Couple the store clock to the simulated training clock BEFORE the loop:
+	// process() triggers periodic publishSnapshot()/prune passes mid-training,
+	// and against wall-clock those evict the historical simulated edges while
+	// they are still being learned. The closure tracks the advancing `at` so
+	// pruning uses simulated time throughout; it stays frozen at the final
+	// training time once the loop returns.
+	s.now = func() time.Time { return at }
 	for i := 0; i < sessions; i++ {
 		session := fmt.Sprintf("train-%s-%d", workflow, i)
 		for j, op := range ops {
diff --git a/sequence_api64_test.go b/sequence_api64_test.go
index ed3ba9f..358c121 100644
--- a/sequence_api64_test.go
+++ b/sequence_api64_test.go
@@ -15,6 +15,9 @@ import (
 
 func api64TrainWithoutMode(s *sequenceStore, workflow, site string, ops []string, sessions int, start time.Time) time.Time {
 	at := start
+	// Track the simulated training clock so mid-training prune passes do not
+	// evict historical simulated edges against wall-clock (see api63TrainPath).
+	s.now = func() time.Time { return at }
 	for i := 0; i < sessions; i++ {
 		session := site + "-learn-" + itoa(i+1)
 		for j, op := range ops {
@@ -152,6 +155,10 @@ func TestAPI64RecentSessionsAreBoundedTTLAndPrivacyPreserving(t *testing.T) {
 		s.pruneLocked(at.Add(1500 * time.Millisecond))
 		s.stateMu.Unlock()
 	}
+	// Pin the store clock just past the last simulated observation (well within
+	// RecentSessionTTL) so snapshot() keeps the bounded recent-session evidence
+	// instead of pruning it against wall-clock.
+	s.now = func() time.Time { return start.Add(7 * time.Second) }
 	model := s.snapshot()
 	if len(model.RecentSessions) != 2 || model.EvictedRecentSessions == 0 {
 		t.Fatalf("recent sessions not bounded: len=%d evicted=%d", len(model.RecentSessions), model.EvictedRecentSessions)


## CI source-gate restoration — 2026-10-15

Removed re-introduced dead files (listed in the ledgers), restored `debug_sanitize.go`, and corrected two source gates. Deleted file bodies are omitted; only additions/modifications are shown.

diff --git a/debug_sanitize.go b/debug_sanitize.go
new file mode 100644
index 0000000..353e534
--- /dev/null
+++ b/debug_sanitize.go
@@ -0,0 +1,56 @@
+package main
+
+import "strings"
+
+func isSensitiveDebugKey(k string) bool {
+	k = strings.ToLower(strings.TrimSpace(k))
+	for _, part := range []string{"authorization", "proxy-authorization", "cookie", "set-cookie", "password", "passwd", "secret", "api_key", "apikey", "token", "private_key", "peer_token"} {
+		if strings.Contains(k, part) {
+			return true
+		}
+	}
+	return false
+}
+
+func sanitizeDebugValue(key string, v any) any {
+	if isSensitiveDebugKey(key) {
+		return "[masked]"
+	}
+	switch x := v.(type) {
+	case string:
+		return truncateDebugString(x, 4096)
+	case []string:
+		out := make([]string, len(x))
+		for i := range x {
+			out[i] = truncateDebugString(x[i], 4096)
+		}
+		return out
+	case map[string]any:
+		return sanitizeDebugMap(x)
+	case map[string]string:
+		out := make(map[string]any, len(x))
+		for k, v := range x {
+			out[k] = sanitizeDebugValue(k, v)
+		}
+		return out
+	case []any:
+		out := make([]any, len(x))
+		for i := range x {
+			out[i] = sanitizeDebugValue("", x[i])
+		}
+		return out
+	default:
+		return v
+	}
+}
+
+func sanitizeDebugMap(in map[string]any) map[string]any {
+	if in == nil {
+		return nil
+	}
+	out := make(map[string]any, len(in))
+	for k, v := range in {
+		out[k] = sanitizeDebugValue(k, v)
+	}
+	return out
+}
diff --git a/tools/tests/test-api12-source.py b/tools/tests/test-api12-source.py
index 0a0e0f3..fc2f040 100644
--- a/tools/tests/test-api12-source.py
+++ b/tools/tests/test-api12-source.py
@@ -98,7 +98,10 @@ require('data-view="api"' in ui, 'API Security console tab missing')
 for dom_id in ['api_ops_body', 'api_schema_body', 'api_contract_body', 'api_contract_import']:
     require(dom_id in ui, f'API Security UI control missing: {dom_id}')
 
-require('writeJSON(w, http.' not in all_go, 'known writeJSON arity compile defect is still present')
+# The package-level writeJSON(w, v) takes no status code; a status argument
+# is the historical arity defect. Methods such as dashboardReader.writeJSON
+# (w, status, v) legitimately take one, so only bare calls are rejected.
+require(re.search(r'(?<![.\w])writeJSON\(w, http\.', all_go) is None, 'known writeJSON arity compile defect is still present')
 
 require('os.CreateTemp' in persist and '.tmp-*' in persist, 'API security persistence still uses a fixed temporary filename')
 require('len(agg.Fields) >= schemaMaxFields' in schema, 'API-2 aggregate field growth is not bounded across requests')
diff --git a/tools/tests/test-markdown-review-source.py b/tools/tests/test-markdown-review-source.py
index e86789a..88ee6c4 100644
--- a/tools/tests/test-markdown-review-source.py
+++ b/tools/tests/test-markdown-review-source.py
@@ -1,19 +1,24 @@
 #!/usr/bin/env python3
 from pathlib import Path
+import re
 import sys
 
 root = Path(__file__).resolve().parents[2]
 mds = sorted(root.rglob('*.md'))
 fail=[]
-marker='<!-- documentation-review: 2026-09-28; classification:'
+# Every Markdown file carries a dated review marker with a classification.
+# Later review passes (e.g. 2026-09-29) stamp their own date, so any dated
+# marker is accepted rather than pinning the original 2026-09-28 pass.
+marker=re.compile(r'<!-- documentation-review: \d{4}-\d{2}-\d{2}; classification:')
 for p in mds:
     text=p.read_text(encoding='utf-8')
-    if marker not in text:
+    if not marker.search(text):
         fail.append(f'missing review marker: {p.relative_to(root)}')
 ledger=root/'MARKDOWN_REVIEW_2026-09-28.md'
 if not ledger.is_file(): fail.append('missing MARKDOWN_REVIEW_2026-09-28.md')
 else:
-    lt=ledger.read_text(encoding='utf-8')
+    # A file must be recorded in at least one dated review ledger.
+    lt='\n'.join(p.read_text(encoding='utf-8') for p in sorted(root.glob('MARKDOWN_REVIEW_*.md')))
     for p in mds:
         rel=str(p.relative_to(root))
         if f'`{rel}`' not in lt:


## Go 1.26 toolchain migration — 2026-10-15

Moves the project from end-of-life Go 1.25 to Go 1.26 (go1.26.9) to remediate 11 reachable standard-library vulnerabilities reported by govulncheck; bumps golang.org/x/net to v0.60.0 and updates CI, release scripts and the package builder.

diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
index f2600a1..2d45d79 100644
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -18,7 +18,7 @@ jobs:
 
       - uses: actions/setup-go@v5
         with:
-          go-version: '1.25'
+          go-version: '1.26'
           check-latest: true
 
       - name: dependency-free root source-shape gate
@@ -95,9 +95,9 @@ jobs:
       - uses: actions/checkout@v4
       - uses: actions/setup-go@v5
         with:
-          go-version: '1.25'
+          go-version: '1.26'
           check-latest: true
       - name: Install govulncheck
-        run: GOTOOLCHAIN=local go install golang.org/x/vuln/cmd/govulncheck@v1.7.0
+        run: GOTOOLCHAIN=local go install golang.org/x/vuln/cmd/govulncheck@v1.9.0
       - name: Run govulncheck
         run: GOTOOLCHAIN=local govulncheck ./...
diff --git a/build.sh b/build.sh
index 8884130..8ac5307 100755
--- a/build.sh
+++ b/build.sh
@@ -1,7 +1,8 @@
 #!/usr/bin/env bash
 # Build waf-proxy and companion binaries.
 #
-# Requires Go >= 1.25 because Coraza v3.7.0 declares go 1.25.0.
+# Requires Go >= 1.26: go.mod declares go 1.26.0 (Go 1.25 is end-of-life and
+# no longer receives standard-library security fixes).
 # VectorScan build policy:
 #   WAF_VECTORSCAN=auto      build native acceleration when libhs is available (default)
 #   WAF_VECTORSCAN=required  require libhs/pkg-config and fail otherwise
@@ -45,8 +46,8 @@ version_ge() {
   [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
 }
 GO_VERSION="$(GOTOOLCHAIN=local go version 2>/dev/null | awk '{print $3}' | sed 's/^go//' || true)"
-if [ -z "$GO_VERSION" ] || ! version_ge "$GO_VERSION" "1.25.0"; then
-  echo "!! Go >= 1.25.0 is required for Coraza v3.7.0 (found ${GO_VERSION:-unavailable})" >&2
+if [ -z "$GO_VERSION" ] || ! version_ge "$GO_VERSION" "1.26.0"; then
+  echo "!! Go >= 1.26.0 is required by go.mod (found ${GO_VERSION:-unavailable})" >&2
   exit 1
 fi
 
diff --git a/go.mod b/go.mod
index 4d8f73b..b4c9ecb 100644
--- a/go.mod
+++ b/go.mod
@@ -1,6 +1,8 @@
 module waf-proxy
 
-go 1.25.0
+go 1.26.0
+
+toolchain go1.26.9
 
 require (
 	github.com/corazawaf/coraza/v3 v3.7.0
@@ -20,9 +22,9 @@ require (
 	github.com/tidwall/match v1.1.1 // indirect
 	github.com/tidwall/pretty v1.2.1 // indirect
 	github.com/valllabh/ocsf-schema-golang v1.0.3 // indirect
-	golang.org/x/net v0.52.0 // indirect
-	golang.org/x/sync v0.20.0 // indirect
-	golang.org/x/text v0.35.0 // indirect
+	golang.org/x/net v0.60.0 // indirect
+	golang.org/x/sync v0.23.0 // indirect
+	golang.org/x/text v0.42.0 // indirect
 	google.golang.org/protobuf v1.36.11 // indirect
 	rsc.io/binaryregexp v0.2.0 // indirect
 )
diff --git a/qualify-release-host.sh b/qualify-release-host.sh
index 4cec607..9d28e9e 100755
--- a/qualify-release-host.sh
+++ b/qualify-release-host.sh
@@ -2,7 +2,7 @@
 # Phase 0 release-host qualification runner.
 #
 # This script intentionally distinguishes BLOCKED from FAIL. A host that lacks
-# Go >=1.25 or verified real libvectorscan provenance has not failed WAF
+# Go >=1.26 or verified real libvectorscan provenance has not failed WAF
 # correctness; it is simply not a valid host on which to claim the real gates.
 #
 # Usage:
@@ -61,17 +61,17 @@ else
   gov="$(local_go_version || true)"
   if [ -z "$gov" ]; then
     block "could not determine local Go version without toolchain auto-download"
-  elif ! version_ge "$gov" "1.25.0"; then
-    block "Go >=1.25.0 required; local toolchain is go${gov}"
+  elif ! version_ge "$gov" "1.26.0"; then
+    block "Go >=1.26.0 required; local toolchain is go${gov}"
   else
     pass "local Go toolchain go${gov}"
   fi
 fi
 
-if grep -Eq '^go 1\.25\.0$' go.mod; then
-  pass "go.mod pins Go 1.25.0"
+if grep -Eq '^go 1\.26\.0$' go.mod; then
+  pass "go.mod pins Go 1.26.0"
 else
-  fail "go.mod no longer pins Go 1.25.0"
+  fail "go.mod no longer pins Go 1.26.0"
 fi
 if grep -Eq '^require[[:space:]]+github\.com/corazawaf/coraza/v3[[:space:]]+v3\.7\.0[[:space:]]*$' go.mod; then
   pass "go.mod pins Coraza v3.7.0"
diff --git a/release-security-scan.sh b/release-security-scan.sh
index 6a286ae..5a0f246 100755
--- a/release-security-scan.sh
+++ b/release-security-scan.sh
@@ -68,8 +68,8 @@ if ! command -v go >/dev/null 2>&1; then
   [[ "$mode" == "required" ]] && exit 1 || exit 3
 fi
 gov=$(GOTOOLCHAIN=local go version 2>/dev/null | awk '{print $3}' | sed 's/^go//' || true)
-if [[ -z "$gov" ]] || [[ "$(printf '%s\n%s\n' 1.25.0 "$gov" | sort -V | head -n1)" != "1.25.0" ]]; then
-  write_evidence BLOCKED "Go >=1.25.0 required by project; local toolchain is ${gov:-unknown}" "$govuln_version"
+if [[ -z "$gov" ]] || [[ "$(printf '%s\n%s\n' 1.26.0 "$gov" | sort -V | head -n1)" != "1.26.0" ]]; then
+  write_evidence BLOCKED "Go >=1.26.0 required by project; local toolchain is ${gov:-unknown}" "$govuln_version"
   [[ "$mode" == "required" ]] && exit 1 || exit 3
 fi
 
diff --git a/run-phase1-qualification.sh b/run-phase1-qualification.sh
index bb30228..30338cf 100755
--- a/run-phase1-qualification.sh
+++ b/run-phase1-qualification.sh
@@ -38,8 +38,8 @@ pkg-config --exists libhs || { echo "BLOCKED: real libhs/VectorScan is unavailab
 
 ver=$(GOTOOLCHAIN=local go version 2>/dev/null | awk '{print $3}' | sed 's/^go//' || true)
 version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }
-if [[ -z "$ver" ]] || ! version_ge "$ver" 1.25.0; then
-  echo "BLOCKED: Go >=1.25.0 required (found ${ver:-unavailable})" >&2
+if [[ -z "$ver" ]] || ! version_ge "$ver" 1.26.0; then
+  echo "BLOCKED: Go >=1.26.0 required (found ${ver:-unavailable})" >&2
   exit 3
 fi
 
diff --git a/tools/tests/test_waf_package_builder.py b/tools/tests/test_waf_package_builder.py
index 989b963..ff64c45 100644
--- a/tools/tests/test_waf_package_builder.py
+++ b/tools/tests/test_waf_package_builder.py
@@ -26,7 +26,7 @@ class BuilderTests(unittest.TestCase):
 
     def test_project_pins(self):
         go, coraza = mod.read_project_requirements(ROOT)
-        self.assertEqual(go, "1.25.0")
+        self.assertEqual(go, "1.26.0")
         self.assertEqual(coraza, "v3.7.0")
 
     def test_fingerprint_is_stable_and_ignores_dist(self):
diff --git a/tools/waf_package_builder.py b/tools/waf_package_builder.py
index fa575dd..43287ba 100644
--- a/tools/waf_package_builder.py
+++ b/tools/waf_package_builder.py
@@ -381,7 +381,7 @@ def add_common(p: argparse.ArgumentParser) -> None:
     p.add_argument("--version", help="package version; default is YYYY.MM.DD.src<sourcehash>")
     p.add_argument("--commit", help="build source identity; default git SHA or source fingerprint")
     p.add_argument("--source-date-epoch", help="reproducible epoch; default env, git commit, then newest source mtime")
-    p.add_argument("--go-bin", help="Go binary to use (must satisfy go.mod, currently >=1.25.0)")
+    p.add_argument("--go-bin", help="Go binary to use (must satisfy go.mod, currently >=1.26.0)")
     p.add_argument("--vectorscan", choices=("off", "auto", "required"), default="off",
                    help="native VectorScan build policy (default: off for portable Coraza package)")
     p.add_argument("--hsm", choices=("off", "auto", "required"), default="off",


## Console UX qualification + review fixes — 2026-10-18

Rate-limit visitor page for browsers, no mid-token wrapping in event/access tables, scrollable tab row on phones, and Playwright console workflow tests in CI.

diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
index 6d96ee1..a4acb29 100644
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -28,6 +28,16 @@ jobs:
       - name: Console startup, product wording, and unchanged setting values
         run: node --test tools/tests/test-console-copy.mjs
 
+      - name: Install pinned Playwright + Chromium for console workflow tests
+        run: |
+          mkdir -p "$RUNNER_TEMP/pw" && cd "$RUNNER_TEMP/pw"
+          npm init -y >/dev/null
+          npm install --no-audit --no-fund playwright@1.56.1
+          npx playwright install --with-deps chromium
+
+      - name: Console browser workflows (draft/apply, guided setup, permissions, keyboard)
+        run: WAF_PLAYWRIGHT_MODULE="$RUNNER_TEMP/pw/node_modules/playwright" node --test tools/tests/test-console-workflows.mjs
+
       - name: dependency-free root source-shape gate
         run: ./tools/tests/test-go-root-shape.sh
 
diff --git a/block_response.go b/block_response.go
index c52d78e..9460395 100644
--- a/block_response.go
+++ b/block_response.go
@@ -27,6 +27,13 @@ func blockPageReason(reason string) string {
 	return reason
 }
 
+// acceptsHTML reports whether the client explicitly accepts an HTML page,
+// which browsers do on navigation. API clients that send no Accept header or
+// only application/json are not treated as browsers.
+func acceptsHTML(r *http.Request) bool {
+	return r != nil && strings.Contains(r.Header.Get("Accept"), "text/html")
+}
+
 func writeBlockResponse(w http.ResponseWriter, r *http.Request, status int, reason string, jsonMode bool) {
 	id := requestCorrelationID(r)
 	if id != "" {
diff --git a/block_response_copy_test.go b/block_response_copy_test.go
index 4cd8be4..c10244d 100644
--- a/block_response_copy_test.go
+++ b/block_response_copy_test.go
@@ -35,3 +35,32 @@ func TestBlockPageProductLanguagePreservesAPIReason(t *testing.T) {
 		})
 	}
 }
+
+func TestRateLimitPageForBrowsersJSONForAPIClients(t *testing.T) {
+	c := newL7AbuseController(L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60})
+	h := c.wrap("site-a", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
+	for _, tc := range []struct {
+		name, accept, contentType, text string
+	}{
+		{"browser", "text/html,application/xhtml+xml,*/*;q=0.8", "text/html", "Please wait and try again"},
+		{"api-no-accept", "", "application/json", `"reason":"l7_abuse_limit"`},
+		{"api-json", "application/json", "application/json", `"reason":"l7_abuse_limit"`},
+	} {
+		t.Run(tc.name, func(t *testing.T) {
+			req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
+			req.RemoteAddr = "192.0.2.50:1234"
+			if tc.accept != "" {
+				req.Header.Set("Accept", tc.accept)
+			}
+			h.ServeHTTP(httptest.NewRecorder(), req) // consume the single token
+			rr := httptest.NewRecorder()
+			h.ServeHTTP(rr, req)
+			if rr.Code != http.StatusTooManyRequests {
+				t.Fatalf("status=%d want 429", rr.Code)
+			}
+			if !strings.HasPrefix(rr.Header().Get("Content-Type"), tc.contentType) || !strings.Contains(rr.Body.String(), tc.text) {
+				t.Fatalf("content-type=%q body=%s", rr.Header().Get("Content-Type"), rr.Body.String())
+			}
+		})
+	}
+}
diff --git a/l7_abuse.go b/l7_abuse.go
index c497a07..d269890 100644
--- a/l7_abuse.go
+++ b/l7_abuse.go
@@ -154,7 +154,9 @@ func (c *l7AbuseController) wrap(site string, next http.Handler) http.Handler {
 		}
 		state, allowed := c.allowAt(site, identity, time.Now())
 		if !allowed {
-			writeBlockResponse(w, r, http.StatusTooManyRequests, "l7_abuse_limit", true)
+			// API clients keep the machine-readable JSON body; browsers get the
+			// visitor page explaining the limit.
+			writeBlockResponse(w, r, http.StatusTooManyRequests, "l7_abuse_limit", !acceptsHTML(r))
 			return
 		}
 		if state != nil {
diff --git a/static/admin.html b/static/admin.html
index 0c2d2d1..eb67143 100644
--- a/static/admin.html
+++ b/static/admin.html
@@ -153,6 +153,7 @@
   table{width:100%;border-collapse:collapse;font:12px var(--mono)}
   th{color:var(--mut);text-align:left;font-weight:500;padding:7px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
   td{padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-all}
+  td.nw{white-space:nowrap;word-break:normal}
   tr:hover td{background:var(--raised)}
   .sev{border-radius:4px;padding:1px 6px;font-size:11px;white-space:nowrap}
   .sev.critical,.sev.emergency,.sev.alert{background:color-mix(in srgb,var(--red) 20%,transparent);color:var(--red)}
@@ -232,6 +233,7 @@
     .metgrid{grid-template-columns:minmax(0,1fr)}.feedhead,.dashrow,.cardhead,.crawlbar{flex-wrap:wrap}
     .grid2{grid-template-columns:minmax(0,1fr)}.field{min-width:0}.fpolicy{overflow:auto}
     .fbpanel{max-height:90vh}.ux-dialog-body{padding:10px}.tab{padding:10px}
+    .tabs{flex-wrap:nowrap;overflow-x:auto;scrollbar-width:thin}.tab{flex:0 0 auto;white-space:nowrap}
     .dashrow .nm,.dashrow .meta{overflow-wrap:anywhere}.attention-item{overflow-wrap:anywhere}
   }
 </style>
@@ -1145,6 +1147,10 @@
   let mapActive=false;
   function showView(v){
     document.querySelectorAll(".tab").forEach(x=>x.classList.toggle("sel",x.dataset.view===v));
+    // On narrow screens the tab row scrolls sideways; keep the selected tab visible
+    // without scrolling the page itself.
+    const selTab=document.querySelector(".tab.sel"),tabBar=selTab&&selTab.parentElement;
+    if(tabBar&&tabBar.scrollWidth>tabBar.clientWidth) tabBar.scrollLeft+=selTab.getBoundingClientRect().left-tabBar.getBoundingClientRect().left-16;
     document.querySelectorAll(".view").forEach(x=>x.classList.toggle("sel", x.id==="view-"+v));
     mapActive = v==="map";
     if (v==="config") loadDashboard();      // landing = dashboard
@@ -2548,9 +2554,9 @@
       $("homecount").textContent=rows.length?rows.length+" recent":"";
       $("home-empty").style.display=rows.length?"none":"";
       $("homefeed").innerHTML=rows.map(r=>`<tr>
-        <td>${esc(r.time)}</td><td>${esc(r.site)}</td><td>${esc(r.client)}</td>
-        <td><span class="sev ${sevClass(r.severity)}">${esc(uiLabel(r.severity||""))}</span></td>
-        <td>${r.rule_id}</td><td class="mono">${esc(r.uri)}</td><td>${esc(r.msg||"")}</td></tr>`).join("");
+        <td class="nw">${esc(r.time)}</td><td class="nw">${esc(r.site)}</td><td class="nw">${esc(r.client)}</td>
+        <td class="nw"><span class="sev ${sevClass(r.severity)}">${esc(uiLabel(r.severity||""))}</span></td>
+        <td class="nw">${Number(r.rule_id)||0}</td><td class="mono">${esc(r.uri)}</td><td>${esc(r.msg||"")}</td></tr>`).join("");
     }catch(e){}
   }
   function modePill(m){
@@ -2641,9 +2647,9 @@
         rows=rows.filter(r=>logMatchesFilter(r,q));
         $("loghead").innerHTML=`<tr><th>Time</th><th>Site</th><th>Client</th><th>Severity</th><th>Rule</th><th>Inspection step</th><th>URL</th><th>Message</th><th>Review</th></tr>`;
         $("logbody").innerHTML=rows.map(r=>`<tr>
-          <td>${esc(r.time)}</td><td>${esc(r.site)}</td><td>${esc(r.client)}</td>
-          <td><span class="sev ${sevClass(r.severity)}">${esc(uiLabel(r.severity||""))}</span></td>
-          <td>${Number(r.rule_id)||0}</td><td>${esc(inspectionStep(r.phase))}</td><td class="mono">${esc(r.uri)}</td><td>${esc(r.msg||"")}</td><td><button class="btn sm" data-event="${uxState.events.indexOf(r)}">Details</button></td></tr>`).join("");
+          <td class="nw">${esc(r.time)}</td><td class="nw">${esc(r.site)}</td><td class="nw">${esc(r.client)}</td>
+          <td class="nw"><span class="sev ${sevClass(r.severity)}">${esc(uiLabel(r.severity||""))}</span></td>
+          <td class="nw">${Number(r.rule_id)||0}</td><td>${esc(inspectionStep(r.phase))}</td><td class="mono">${esc(r.uri)}</td><td>${esc(r.msg||"")}</td><td><button class="btn sm" data-event="${uxState.events.indexOf(r)}">Details</button></td></tr>`).join("");
         $("logbody").querySelectorAll("[data-event]").forEach(b=>b.onclick=()=>showEvent(uxState.events[+b.dataset.event]).catch(e=>toast(e.message,"err")));
         $("logcount").textContent=rows.length+" events";
         $("log-empty").style.display=rows.length?"none":"";
@@ -2653,8 +2659,8 @@
         rows=rows.filter(r=>logMatchesFilter(r,q));
         $("loghead").innerHTML=`<tr><th>Time</th><th>Site</th><th>Client</th><th>Method</th><th>Path</th><th>Status</th></tr>`;
         $("logbody").innerHTML=rows.map(r=>`<tr>
-          <td>${esc(r.time)}</td><td>${esc(r.site)}</td><td>${esc(r.client)}</td>
-          <td>${esc(r.method)}</td><td class="mono">${esc(r.path)}</td>
+          <td class="nw">${esc(r.time)}</td><td class="nw">${esc(r.site)}</td><td class="nw">${esc(r.client)}</td>
+          <td class="nw">${esc(r.method)}</td><td class="mono">${esc(r.path)}</td>
           <td><b style="color:${statusColor(r.status)}">${r.status}</b></td></tr>`).join("");
         $("logcount").textContent=rows.length+" requests";
         $("log-empty").style.display=rows.length?"none":"";


## Saved-draft control visibility — 2026-10-24

Hide Continue/Discard saved draft when the server reports no saved draft; new Playwright workflow test.

diff --git a/static/admin.html b/static/admin.html
index 72c959e..3b49714 100644
--- a/static/admin.html
+++ b/static/admin.html
@@ -154,6 +154,7 @@
   th{color:var(--mut);text-align:left;font-weight:500;padding:7px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
   td{padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-all}
   td.nw{white-space:nowrap;word-break:normal}
+  .workbar .btn[hidden]{display:none}
   tr:hover td{background:var(--raised)}
   .sev{border-radius:4px;padding:1px 6px;font-size:11px;white-space:nowrap}
   .sev.critical,.sev.emergency,.sev.alert{background:color-mix(in srgb,var(--red) 20%,transparent);color:var(--red)}
@@ -1134,10 +1135,27 @@
       const r=await fetch(path,{...opts,headers,signal:controller.signal});
       if(r.status===401){sessionStorage.removeItem("waf_token");showGate();}
       if(!r.ok){const e=new Error(r.status===401?"Session expired — sign in again":r.status===403?"This account does not have access.":(await r.text()).trim()||("HTTP "+r.status));e.status=r.status;throw e;}
-      const result=await r.json();resourceSuccess(path);return result;
+      const result=await r.json();resourceSuccess(path);noteServerDraft(path,method,r);return result;
     }catch(error){const e=error.name==="AbortError"?new Error("The request timed out. Check the connection and retry."):error;resourceFailure(path,e,mutation?"ACTION":"GET");throw e;}
     finally{clearTimeout(timer);if(registered)uxState.pending.delete(key);}
   }
+  // The server returns a saved draft only when it is newer than the active
+  // configuration and labels the response with X-WAF-Config-Source. Track that
+  // so the draft controls are hidden only when no saved draft exists.
+  function noteServerDraft(path,method,response){
+    let known;
+    if(path==="/api/config?draft=1"){
+      if(method==="GET"){const src=response.headers.get("X-WAF-Config-Source");if(src==="draft"||src==="live")known=src==="draft";}
+      else if(method==="PUT")known=true;
+      else if(method==="DELETE")known=false;
+    }else if(path==="/api/config"&&method==="PUT")known=false;
+    if(known===undefined)return;
+    uxState.serverDraft=known;updateDraftControls();
+  }
+  function updateDraftControls(){
+    const none=uxState.serverDraft===false;
+    $("ux_resume_draft").hidden=none;$("ux_discard_draft").hidden=none;
+  }
   async function downloadAPI(path, filename){
     const r=await fetch(path,{headers:{"Authorization":"Bearer "+getToken()}});
     if(r.status===401){sessionStorage.removeItem("waf_token");showGate();throw new Error("session expired — sign in again");}
@@ -3061,7 +3079,7 @@
   // secrets are never written to browser storage or shown in change previews.
   const uxState={ready:false,saved:null,active:null,activeRaw:null,baseline:"",writing:false,
     resources:new Map(),cache:new Map(),pending:new Set(),endpoints:[],events:[],access:[],scan:new Map(),scanTimers:new Map(),scanResults:new Map(),
-    pageHistory:new Map(),pageOriginal:null,dialogResolve:null,dialogReturn:null,attention:[],previousErrorShare:null};
+    pageHistory:new Map(),pageOriginal:null,serverDraft:null,dialogResolve:null,dialogReturn:null,attention:[],previousErrorShare:null};
   const copyJSON=value=>JSON.parse(JSON.stringify(value));
   function stableConfig(value){
     if(Array.isArray(value))return value.map(stableConfig);
diff --git a/tools/tests/test-console-workflows.mjs b/tools/tests/test-console-workflows.mjs
index 0c0a3c4..ed5b191 100644
--- a/tools/tests/test-console-workflows.mjs
+++ b/tools/tests/test-console-workflows.mjs
@@ -505,6 +505,27 @@ test('discard failure keeps the saved draft available and never claims success',
   } finally { await s.close(); }
 });
 
+test('saved-draft controls hide when the server reports no saved draft and return after saving', async () => {
+  const s = await session();
+  try {
+    await s.page.route('**/api/config?draft=1', route => route.request().method() === 'GET'
+      ? route.fulfill({ status: 200, contentType: 'application/json', headers: { 'X-WAF-Config-Source': 'live' }, body: JSON.stringify(s.active) })
+      : route.fallback());
+    await s.page.locator('#ux_resume_draft').click();
+    await s.page.locator('#ux_discard_draft').waitFor({ state: 'hidden' });
+    assert.equal(await s.page.locator('#ux_resume_draft').isHidden(), true);
+    await tab(s.page, 'sites');await s.page.locator('#site_list [data-sel]').first().click();
+    await s.page.locator('#sites input[data-f="listen"]').fill(':8081');await s.page.locator('#ux_save').click();
+    await s.page.locator('#ux_change_state').filter({ hasText: 'Draft saved' }).waitFor();
+    assert.equal(await s.page.locator('#ux_discard_draft').isVisible(), true);
+    assert.equal(await s.page.locator('#ux_resume_draft').isVisible(), true);
+    await s.page.locator('#ux_review').click();await choice(s.page, 'apply');
+    await s.page.locator('#ux_change_state').filter({ hasText: 'matches active settings' }).waitFor();
+    assert.equal(await s.page.locator('#ux_discard_draft').isHidden(), true);
+    assert.deepEqual(s.errors, []);
+  } finally { await s.close(); }
+});
+
 test('reviewer and viewer cannot discard the shared saved draft', async () => {
   for (const role of ['reviewer', 'viewer']) {
     const s = await session({ role });


## Console change bar and API section navigation — 2026-10-29

Disabled-button styling, Review disabled with no pending changes, collapsing clean change bar on phones, pinned and scroll-synced API section menu, section-jump overshoot fix, and secondary "Add another site" call to action.

diff --git a/static/admin.html b/static/admin.html
index 3b49714..76c6b8b 100644
--- a/static/admin.html
+++ b/static/admin.html
@@ -111,6 +111,7 @@
   .btn.primary:hover{filter:brightness(1.08)}
   .btn.danger{color:var(--red)}
   .btn.danger:hover{border-color:var(--red)}
+  .btn:disabled{opacity:.45;cursor:not-allowed}.btn:disabled:hover{border-color:var(--line);filter:none}
 
   .card{border:1px solid var(--line);border-radius:8px;padding:14px;margin-bottom:14px;background:var(--bg)}
   .cardhead{display:flex;align-items:center;gap:10px;margin-bottom:12px}
@@ -155,6 +156,15 @@
   td{padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-all}
   td.nw{white-space:nowrap;word-break:normal}
   .workbar .btn[hidden]{display:none}
+  /* The API section jump stays reachable below the pinned change bar while scrolling. */
+  .api-jump{position:sticky;top:var(--sticky-top,0px);z-index:30;background:var(--bg);padding:8px 0}
+  #view-api section{scroll-margin-top:calc(var(--sticky-top,0px) + 96px)}
+  @media(max-width:600px){
+    /* With nothing to save or apply, the change bar scrolls away and shows only
+       its status and remaining actions; it pins again once there are edits. */
+    .workbar.clean{position:static}
+    .workbar.clean #ux_review,.workbar.clean #ux_save,.workbar.clean #ux_discard{display:none}
+  }
   tr:hover td{background:var(--raised)}
   .sev{border-radius:4px;padding:1px 6px;font-size:11px;white-space:nowrap}
   .sev.critical,.sev.emergency,.sev.alert{background:color-mix(in srgb,var(--red) 20%,transparent);color:var(--red)}
@@ -443,7 +453,7 @@
 
   <!-- ══ API SECURITY ══ -->
   <div id="view-api" class="view">
-    <div class="row" style="margin-bottom:14px"><div class="field"><label for="ux_api_section">Go to API security section</label><select id="ux_api_section"><option value="api_ops_body">Discovered endpoints</option><option value="api_schema_body">Suggested field definitions</option><option value="api_enforce_body">Field protection</option><option value="api_identity_issuers">Sign-in providers</option><option value="api_sequence_states">API usage patterns</option><option value="api_object_locators">Record ID fields</option><option value="api_bola_evidence">Record-access findings</option><option value="api_graphql_operations">GraphQL</option><option value="api_contract_body">OpenAPI definitions</option></select></div><div class="hint">Each section loads independently. Endpoint selectors show the site, method, and URL.</div></div>
+    <div class="row api-jump" style="margin-bottom:14px"><div class="field"><label for="ux_api_section">Go to API security section</label><select id="ux_api_section"><option value="api_ops_body">Discovered endpoints</option><option value="api_schema_body">Suggested field definitions</option><option value="api_enforce_body">Field protection</option><option value="api_identity_issuers">Sign-in providers</option><option value="api_sequence_states">API usage patterns</option><option value="api_object_locators">Record ID fields</option><option value="api_bola_evidence">Record-access findings</option><option value="api_graphql_operations">GraphQL</option><option value="api_contract_body">OpenAPI definitions</option></select></div><div class="hint">Each section loads independently. Endpoint selectors show the site, method, and URL.</div></div>
     <section>
       <div class="feedhead"><div><div class="eyebrow">API endpoints</div><h3 style="margin:2px 0 0">Discovered endpoints</h3></div><div class="count" id="api_ops_count"></div><button class="btn sm" id="api_refresh">Refresh</button></div>
       <div class="hint" style="margin:6px 0 12px">API endpoints are discovered from live traffic. Organizing, hiding, or reclassifying an endpoint does not change its protection settings.</div>
@@ -3114,6 +3124,16 @@
     const current=snapshotEditors(),pending=configChanges(uxState.active,current),dirty=configText(current)!==uxState.baseline;
     $("ux_change_state").textContent=`${dirty?"Unsaved edits":pending.length?"Draft saved":"Active settings"} · ${pending.length}${pending.length>=200?"+":""} changes compared with active settings${pending.length?" — not active yet":" — matches active settings"}`;
     $("ux_save").disabled=!hasCapability("edit")||!dirty;$("ux_discard").disabled=!dirty;
+    $("ux_review").disabled=!pending.length;
+    $("ux_workbar").classList.toggle("clean",!dirty&&!pending.length);
+    // The dashboard call to action becomes a secondary "add" once a site is active.
+    const hasSite=((uxState.active&&uxState.active.sites)||[]).length>0,wizard=$("ux_wizard");
+    wizard.textContent=hasSite?"Add another site":"Set up a site";wizard.classList.toggle("primary",!hasSite);
+    updateStickyOffset();
+  }
+  function updateStickyOffset(){
+    const bar=$("ux_workbar"),pinned=getComputedStyle(bar).position==="sticky";
+    document.documentElement.style.setProperty("--sticky-top",(pinned?bar.offsetHeight:0)+"px");
   }
   function syncVisibleEditors(){if(!cfg)return;syncSites();syncNodes();syncPools();syncPolicies();syncCIDRRules();}
   function resourceLabel(path){
@@ -3566,7 +3586,33 @@
     $("ux_page_preview").onclick=()=>chooseAction("Page change preview",changeTable(configChanges(uxState.pageOriginal,readPagePolicy())),[['close','Return to editor']]);
     $("ux_dialog_close").onclick=()=>closeUXDialog();
     $("ux_dialog").onclick=e=>{if(e.target===$("ux_dialog"))closeUXDialog();};
-    $("ux_api_section").onchange=()=>{const target=$($("ux_api_section").value)?.closest("section");if(target){target.setAttribute("tabindex","-1");target.scrollIntoView({behavior:"smooth",block:"start"});target.focus();}};
+    if("ResizeObserver" in window)new ResizeObserver(updateStickyOffset).observe($("ux_workbar"));
+    window.addEventListener("resize",updateStickyOffset);
+    (()=>{
+      // Keep the section menu on the section the operator is reading: the last
+      // section whose top has passed just below the pinned menu.
+      const menu=$("ux_api_section");if(!menu)return;
+      const sections=[...menu.options].map(o=>[$(o.value)?.closest("section"),o.value]).filter(([section])=>section)
+        .sort(([a],[b])=>a.compareDocumentPosition(b)&Node.DOCUMENT_POSITION_FOLLOWING?-1:1);
+      // A section chosen from the menu stays selected until the operator scrolls
+      // by hand; otherwise a jump near the end of the page would be relabelled.
+      let queued=false,chosen=null;
+      menu.addEventListener("change",()=>{chosen=menu.value;});
+      for(const type of ["wheel","touchmove","keydown"])
+        window.addEventListener(type,event=>{if(event.target!==menu)chosen=null;},{passive:true});
+      const sync=()=>{
+        queued=false;
+        if(!sections.length||menu.offsetParent===null||document.activeElement===menu)return;
+        if(chosen){menu.value=chosen;return;}
+        const line=menu.closest(".api-jump").getBoundingClientRect().bottom+40;
+        let current=sections[0][1];
+        for(const [section,value] of sections)if(section.getBoundingClientRect().top<=line)current=value;
+        if(innerHeight+scrollY>=document.documentElement.scrollHeight-2)current=sections[sections.length-1][1];
+        menu.value=current;
+      };
+      window.addEventListener("scroll",()=>{if(!queued){queued=true;requestAnimationFrame(sync);}},{passive:true});
+    })();
+    $("ux_api_section").onchange=()=>{const target=$($("ux_api_section").value)?.closest("section");if(target){target.setAttribute("tabindex","-1");target.focus({preventScroll:true});target.scrollIntoView({behavior:"smooth",block:"start"});}};
     $("ux_errors").onclick=async e=>{const retry=e.target.closest?.("[data-resource-retry]");if(!retry)return;const path=retry.dataset.resourceRetry;
       retry.disabled=true;
       try{if(!uxState.ready){await startConsole();return;}
diff --git a/tools/tests/test-console-workflows.mjs b/tools/tests/test-console-workflows.mjs
index ed5b191..136f076 100644
--- a/tools/tests/test-console-workflows.mjs
+++ b/tools/tests/test-console-workflows.mjs
@@ -526,6 +526,61 @@ test('saved-draft controls hide when the server reports no saved draft and retur
   } finally { await s.close(); }
 });
 
+test('change bar: review needs pending changes, disabled actions look disabled, phone bar collapses when clean', async () => {
+  const s = await session();
+  try {
+    const review = s.page.locator('#ux_review');
+    assert.equal(await review.isDisabled(), true);
+    assert.ok(Number(await review.evaluate(el => getComputedStyle(el).opacity)) < 1);
+    assert.equal(await s.page.locator('#ux_wizard').innerText(), 'Add another site');
+    assert.equal(await s.page.locator('#ux_wizard').evaluate(el => el.classList.contains('primary')), false);
+    await s.page.setViewportSize({ width: 390, height: 844 });
+    assert.equal(await s.page.locator('#ux_workbar').evaluate(el => getComputedStyle(el).position), 'static');
+    assert.equal(await review.isHidden(), true);
+    assert.equal(await s.page.locator('#ux_save').isHidden(), true);
+    await tab(s.page, 'sites');await s.page.locator('#site_list [data-sel]').first().click();
+    await s.page.locator('#sites input[data-f="listen"]').fill(':8081');
+    await s.page.locator('#ux_change_state').filter({ hasText: 'Unsaved edits' }).waitFor();
+    assert.equal(await s.page.locator('#ux_workbar').evaluate(el => getComputedStyle(el).position), 'sticky');
+    assert.equal(await review.isVisible(), true);
+    assert.equal(await review.isDisabled(), false);
+    assert.equal(await s.page.locator('#ux_save').isVisible(), true);
+    assert.equal(await s.page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true);
+    assert.deepEqual(s.errors, []);
+  } finally { await s.close(); }
+});
+
+test('API section menu stays pinned below the change bar and follows scrolling', async () => {
+  const s = await session();
+  try {
+    await tab(s.page, 'api');
+    const jump = s.page.locator('.api-jump');
+    assert.equal(await jump.evaluate(el => getComputedStyle(el).position), 'sticky');
+    const barBottom = await s.page.locator('#ux_workbar').evaluate(el => el.getBoundingClientRect().height);
+    assert.ok(parseFloat(await jump.evaluate(el => getComputedStyle(el).top)) >= barBottom);
+    const options = await s.page.locator('#ux_api_section option').evaluateAll(list => list.map(o => o.value));
+    const target = options[Math.min(3, options.length - 1)];
+    await s.page.evaluate(id => document.getElementById(id).closest('section').scrollIntoView({ block: 'start' }), target);
+    await s.page.waitForFunction(id => document.getElementById('ux_api_section').value === id, target);
+    const heading = await s.page.evaluate(id => document.getElementById(id).closest('section').getBoundingClientRect().top, target);
+    const jumpBottom = await jump.evaluate(el => el.getBoundingClientRect().bottom);
+    assert.ok(heading >= jumpBottom - 1, `section top ${heading} hidden under pinned menu ending at ${jumpBottom}`);
+    // Choosing a section from the menu lands it just below the pinned menu and the
+    // menu keeps the choice, even when the page cannot scroll that section to the top.
+    for (const chosen of [options[1], options[Math.min(5, options.length - 1)]]) {
+      await s.page.selectOption('#ux_api_section', chosen);
+      await s.page.waitForFunction(id => {
+        const top = document.getElementById(id).closest('section').getBoundingClientRect().top;
+        const bottom = document.querySelector('.api-jump').getBoundingClientRect().bottom;
+        return top >= bottom - 1 && top < bottom + 140;
+      }, chosen);
+      await s.page.waitForTimeout(400);
+      assert.equal(await s.page.locator('#ux_api_section').inputValue(), chosen);
+    }
+    assert.deepEqual(s.errors, []);
+  } finally { await s.close(); }
+});
+
 test('reviewer and viewer cannot discard the shared saved draft', async () => {
   for (const role of ['reviewer', 'viewer']) {
     const s = await session({ role });


## Review fixes: CI, Coraza v3.8.1, attack alerts, delivery health — 2026-11-26

Base `e371979`. See AI_HANDOFF.md (2026-11-26). Source/test/CI diff (documentation excluded):

diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
index a4acb29..51ffe8d 100644
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -12,7 +12,7 @@ permissions:
 jobs:
   build-test:
     name: build, vet, test (portable)
-    runs-on: ubuntu-latest
+    runs-on: ubuntu-24.04
     steps:
       - uses: actions/checkout@v4
 
@@ -28,16 +28,6 @@ jobs:
       - name: Console startup, product wording, and unchanged setting values
         run: node --test tools/tests/test-console-copy.mjs
 
-      - name: Install pinned Playwright + Chromium for console workflow tests
-        run: |
-          mkdir -p "$RUNNER_TEMP/pw" && cd "$RUNNER_TEMP/pw"
-          npm init -y >/dev/null
-          npm install --no-audit --no-fund playwright@1.56.1
-          npx playwright install --with-deps chromium
-
-      - name: Console browser workflows (draft/apply, guided setup, permissions, keyboard)
-        run: WAF_PLAYWRIGHT_MODULE="$RUNNER_TEMP/pw/node_modules/playwright" node --test tools/tests/test-console-workflows.mjs
-
       - name: dependency-free root source-shape gate
         run: ./tools/tests/test-go-root-shape.sh
 
@@ -105,9 +95,28 @@ jobs:
       - name: real Coraza transaction truth gate
         run: GOTOOLCHAIN=local CGO_ENABLED=1 go test -tags realcoraza -run 'TestRealCoraza' ./...
 
+  # Browser workflow tests run in their own job so a browser-install problem can
+  # never skip the Go build, test and source gates above.
+  console-browser:
+    name: console browser workflows
+    runs-on: ubuntu-24.04
+    steps:
+      - uses: actions/checkout@v4
+      - uses: actions/setup-node@v4
+        with:
+          node-version: '22'
+      - name: Install pinned Playwright + Chromium
+        run: |
+          mkdir -p "$RUNNER_TEMP/pw" && cd "$RUNNER_TEMP/pw"
+          npm init -y >/dev/null
+          npm install --no-audit --no-fund playwright@1.56.1
+          npx playwright install --with-deps chromium
+      - name: Console browser workflows (draft/apply, guided setup, permissions, keyboard)
+        run: WAF_PLAYWRIGHT_MODULE="$RUNNER_TEMP/pw/node_modules/playwright" node --test tools/tests/test-console-workflows.mjs
+
   govulncheck:
     name: dependency vulnerabilities
-    runs-on: ubuntu-latest
+    runs-on: ubuntu-24.04
     steps:
       - uses: actions/checkout@v4
       - uses: actions/setup-go@v5
diff --git a/admin.go b/admin.go
index 171ed02..7b0e0e4 100644
--- a/admin.go
+++ b/admin.go
@@ -506,6 +506,7 @@ func (a *adminServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
 		"notify_unread":       a.srv.notify.unreadCount(),
 		"webhook_delivery":    a.srv.notify.webhookDeliveryStats(),
 		"syslog_delivery":     a.srv.syslog.deliveryStats(),
+		"l7_saturation":       rt.l7Abuse.saturationStats(),
 	})
 }
 
diff --git a/attack_alerts.go b/attack_alerts.go
index d3d2750..c315eb2 100644
--- a/attack_alerts.go
+++ b/attack_alerts.go
@@ -6,32 +6,73 @@ import (
 	"fmt"
 	"net/http"
 	"strings"
+	"sync"
 	"time"
 )
 
 type attackSignalKey struct{}
+
+// attackSignals is per-request evidence gathered while the request is served:
+// whether a security control blocked it, and the highest severity of the WAF
+// rules it matched. It lets the alert engine count requests, not rule hits.
 type attackSignals struct {
-	blocked bool
+	mu       sync.Mutex
+	blocked  bool
+	severity string // highest matched rule severity; "" when nothing matched
 }
 
+// markAttackBlock records a block by a security control (WAF interruption or
+// API schema/identity/GraphQL enforcement). Rate limiting and IP allowlists are
+// access controls and deliberately do not call this.
 func markAttackBlock(r *http.Request) {
+	if r == nil {
+		return
+	}
 	if signals, ok := r.Context().Value(attackSignalKey{}).(*attackSignals); ok {
+		signals.mu.Lock()
 		signals.blocked = true
+		signals.mu.Unlock()
+	}
+}
+
+func (a *attackSignals) noteSeverity(severity string) {
+	rank := severityRank(severity)
+	if a == nil || rank < 0 {
+		return
+	}
+	a.mu.Lock()
+	defer a.mu.Unlock()
+	if current := severityRank(a.severity); current < 0 || rank < current {
+		a.severity = strings.ToUpper(severity)
 	}
 }
 
+func (a *attackSignals) snapshot() (blocked bool, severity string) {
+	a.mu.Lock()
+	defer a.mu.Unlock()
+	return a.blocked, a.severity
+}
+
 func requestAttackSignals(r *http.Request) (*http.Request, *attackSignals) {
 	signals := &attackSignals{}
 	return r.WithContext(context.WithValue(r.Context(), attackSignalKey{}, signals)), signals
 }
 
+// attackWindow tracks one site. Requests are counted inside a window; once an
+// alert fires, the site is in an incident until activity stops for one full
+// window, with at most one follow-up per attackReminderInterval while it lasts.
 type attackWindow struct {
-	start   time.Time
-	matches int
-	blocks  int
-	emitted bool
+	start         time.Time
+	requests      int
+	blocks        int
+	lastEvent     time.Time
+	incidentStart time.Time
+	alertedAt     time.Time
+	incidentTotal int
 }
 
+const attackReminderInterval = time.Hour
+
 func severityRank(value string) int {
 	switch strings.ToUpper(value) {
 	case "EMERGENCY":
@@ -58,6 +99,9 @@ func (c NotifyConfig) validate() error {
 	if err := validateWebhookURL(c.WebhookURL, c); err != nil {
 		return err
 	}
+	if err := validateWebhookProxyURL(c.WebhookProxyURL); err != nil {
+		return err
+	}
 	if c.AttackThreshold < 0 || c.AttackThreshold > 1000000 {
 		return errors.New("notify.attack_threshold must be 0..1000000 (0 defaults to 10)")
 	}
@@ -70,18 +114,20 @@ func (c NotifyConfig) validate() error {
 	return nil
 }
 
-// Counts matches and blocks independently, with one emitted alert per site/window.
-// There are no client/URL/rule-ID keys, raw request values or network calls here.
+// observeAttack records one suspicious request for a site: kind "block" when
+// a security control blocked it, or "match" with the request's highest matched
+// rule severity. It is called at most once per request, so the threshold
+// counts requests, not rule hits. No client, URL, rule ID or request content
+// is kept, and nothing here makes network calls.
 func (n *notifier) observeAttack(site, kind, severity string, now time.Time) {
-	if n == nil {
+	if n == nil || !n.attackOn.Load() {
 		return
 	}
-	n.mu.Lock()
-	cfg := n.cfg
-	if !cfg.OnAttack {
-		n.mu.Unlock()
+	if kind != "match" && kind != "block" {
 		return
 	}
+	n.mu.Lock()
+	cfg := n.cfg
 	minimum := cfg.AttackMinSeverity
 	if minimum == "" {
 		minimum = "CRITICAL"
@@ -90,10 +136,6 @@ func (n *notifier) observeAttack(site, kind, severity string, now time.Time) {
 		n.mu.Unlock()
 		return
 	}
-	if kind != "match" && kind != "block" {
-		n.mu.Unlock()
-		return
-	}
 	window := time.Duration(cfg.AttackWindowSeconds) * time.Second
 	if window == 0 {
 		window = time.Minute
@@ -105,11 +147,10 @@ func (n *notifier) observeAttack(site, kind, severity string, now time.Time) {
 	if n.attacks == nil {
 		n.attacks = make(map[string]*attackWindow)
 	}
-	key := site
-	state := n.attacks[key]
+	state := n.attacks[site]
 	if state == nil {
 		for k, old := range n.attacks {
-			if !now.Before(old.start.Add(window)) {
+			if !now.Before(old.lastEvent.Add(window)) {
 				delete(n.attacks, k)
 			}
 		}
@@ -117,34 +158,60 @@ func (n *notifier) observeAttack(site, kind, severity string, now time.Time) {
 			n.mu.Unlock()
 			return
 		}
-		state = &attackWindow{start: now}
-		n.attacks[key] = state
-	}
-	if !now.Before(state.start.Add(window)) {
-		*state = attackWindow{start: now}
+		state = &attackWindow{start: now, lastEvent: now}
+		n.attacks[site] = state
 	}
-	if state.emitted {
+
+	// An open incident ends after one full window without suspicious requests.
+	if !state.alertedAt.IsZero() && !now.Before(state.lastEvent.Add(window)) {
+		*state = attackWindow{start: now, lastEvent: now}
+	}
+	if !state.alertedAt.IsZero() {
+		state.lastEvent = now
+		state.incidentTotal++
+		if kind == "block" {
+			state.blocks++
+		}
+		if now.Sub(state.alertedAt) < attackReminderInterval {
+			n.mu.Unlock()
+			return
+		}
+		state.alertedAt = now
+		total, blocks, startedAt := state.incidentTotal, state.blocks, state.incidentStart
 		n.mu.Unlock()
+		n.pushContext(notifyAttack, "alert", "WAF activity still ongoing",
+			fmt.Sprintf("Site %s: %d suspicious requests (%d blocked) since this incident started; matches at or above %s. Matches are not necessarily blocked requests.", site, total, blocks, minimum), "", "", nil,
+			&notificationContext{Site: site, Kind: attackContextKind(blocks), StartedAt: startedAt.UTC(), EndedAt: now.UTC()})
 		return
 	}
-	count := 0
-	if kind == "match" {
-		state.matches++
-		count = state.matches
-	} else {
+
+	if !now.Before(state.start.Add(window)) {
+		*state = attackWindow{start: now}
+	}
+	state.lastEvent = now
+	state.requests++
+	if kind == "block" {
 		state.blocks++
-		count = state.blocks
 	}
-	if count < threshold {
+	if state.requests < threshold {
 		n.mu.Unlock()
 		return
 	}
-	state.emitted = true
-	startedAt := state.start
+	state.alertedAt = now
+	state.incidentStart = state.start
+	state.incidentTotal = state.requests
+	requests, blocks, startedAt := state.requests, state.blocks, state.start
 	n.mu.Unlock()
-	// Window-level suppression above is authoritative; do not use the generic
-	// dedupe map which can shorten a deliberately configured alert window.
+	// Incident-level suppression above is authoritative; do not use the generic
+	// dedupe map, which could shorten a deliberately configured window.
 	n.pushContext(notifyAttack, "alert", "WAF activity threshold reached",
-		fmt.Sprintf("Site %s: %d %s events in %ds; minimum match severity %s. Matches are not necessarily blocked requests.", site, count, kind, int(window.Seconds()), minimum), "", "", nil,
-		&notificationContext{Site: site, Kind: kind, StartedAt: startedAt.UTC(), EndedAt: now.UTC()})
+		fmt.Sprintf("Site %s: %d suspicious requests in %ds (%d blocked); matches at or above %s. One alert per incident; a follow-up is sent hourly while it continues. Matches are not necessarily blocked requests.", site, requests, int(window.Seconds()), blocks, minimum), "", "", nil,
+		&notificationContext{Site: site, Kind: attackContextKind(blocks), StartedAt: startedAt.UTC(), EndedAt: now.UTC()})
+}
+
+func attackContextKind(blocks int) string {
+	if blocks > 0 {
+		return "block"
+	}
+	return "match"
 }
diff --git a/block_response.go b/block_response.go
index 1c8130f..9460395 100644
--- a/block_response.go
+++ b/block_response.go
@@ -35,9 +35,6 @@ func acceptsHTML(r *http.Request) bool {
 }
 
 func writeBlockResponse(w http.ResponseWriter, r *http.Request, status int, reason string, jsonMode bool) {
-	if status >= 400 && status < 500 {
-		markAttackBlock(r)
-	}
 	id := requestCorrelationID(r)
 	if id != "" {
 		w.Header().Set("X-Request-ID", id)
diff --git a/build.sh b/build.sh
index 8ac5307..6aae7f1 100755
--- a/build.sh
+++ b/build.sh
@@ -163,7 +163,7 @@ links=[]
 if "vectorscan" in variant: links.append("DYNAMIC_LIBHS_REQUIRED_AT_RUNTIME")
 else: links.append("NO_LIBHS_LINK")
 if hsm == "enabled": links.append("PKCS11_DLOPEN_RUNTIME_WHEN_CONFIGURED")
-obj={"schema_version":2,"version":version,"commit":commit,"artifact_type":artifact_type,"build_variant":variant,"go_version":gov,"coraza_version":"v3.7.0","vectorscan_version":vs,"hsm_pkcs11_enabled":hsm=="enabled","linkage_expectation":";".join(links),"binaries":files}
+obj={"schema_version":2,"version":version,"commit":commit,"artifact_type":artifact_type,"build_variant":variant,"go_version":gov,"coraza_version":"v3.8.1","vectorscan_version":vs,"hsm_pkcs11_enabled":hsm=="enabled","linkage_expectation":";".join(links),"binaries":files}
 pathlib.Path("BUILD_PROVENANCE.json").write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n",encoding="utf-8")
 pathlib.Path("BUILD_SHA256SUMS.txt").write_text("".join(f"{x['sha256']}  {x['name']}\n" for x in files),encoding="utf-8")
 PY2
diff --git a/coraza_observer.go b/coraza_observer.go
index 8c729d5..257bec8 100644
--- a/coraza_observer.go
+++ b/coraza_observer.go
@@ -68,9 +68,16 @@ func (t *observedCorazaTx) observe() {
 		// Use the authoritative interruption, not response status: an application
 		// 403 is not a WAF block; response-phase denies count as well as requests.
 		if in := t.Transaction.Interruption(); in != nil && t.attack != nil && (in.Action == "deny" || in.Action == "drop") {
+			t.attack.mu.Lock()
 			t.attack.blocked = true
+			t.attack.mu.Unlock()
 		}
 		matches := t.Transaction.MatchedRules()
+		if t.attack != nil {
+			for _, m := range matches {
+				t.attack.noteSeverity(m.Rule().Severity().String())
+			}
+		}
 		ids := make([]int, 0, len(matches))
 		seen := make(map[int]struct{}, len(matches))
 		for _, m := range matches {
diff --git a/delivery_health.go b/delivery_health.go
index e045ccf..6f68bca 100644
--- a/delivery_health.go
+++ b/delivery_health.go
@@ -3,11 +3,18 @@ package main
 import (
 	"crypto/rand"
 	"encoding/hex"
+	"errors"
+	"net/url"
 	"strconv"
+	"strings"
 	"sync"
 	"time"
 )
 
+// recentDropWindow is how long a dropped message keeps the delivery flagged
+// for review. A brief outage stops warning on its own once it is over.
+const recentDropWindow = time.Hour
+
 // Transport observations, not a promise that a SIEM received/indexed a message.
 type deliveryHealth struct {
 	mu          sync.Mutex
@@ -15,10 +22,50 @@ type deliveryHealth struct {
 	failed      uint64
 	lastSuccess time.Time
 	lastFailure time.Time
+	lastError   string
+	lastDrop    time.Time
 	generation  uint64
 	epoch       string
 }
 
+// deliveryErrorReason turns a delivery error into a short reason that is safe
+// to show and store: URL wrappers are removed because a webhook URL or its
+// query can carry credentials.
+func deliveryErrorReason(err error) string {
+	if err == nil {
+		return ""
+	}
+	var ue *url.Error
+	if errors.As(err, &ue) {
+		err = ue.Err
+	}
+	reason := err.Error()
+	if strings.Contains(reason, "://") {
+		reason = "request failed"
+	}
+	if len(reason) > 160 {
+		reason = reason[:160]
+	}
+	return reason
+}
+
+// fail records a failed delivery attempt with its reason.
+func (h *deliveryHealth) fail(generation uint64, err error) {
+	h.recordAt(generation, false)
+	h.mu.Lock()
+	defer h.mu.Unlock()
+	if generation == h.generation {
+		h.lastError = deliveryErrorReason(err)
+	}
+}
+
+// noteDrop records that a message was dropped (queue full, backoff, failure).
+func (h *deliveryHealth) noteDrop() {
+	h.mu.Lock()
+	defer h.mu.Unlock()
+	h.lastDrop = time.Now().UTC()
+}
+
 // A process-specific nonce prevents a stale confirmation from matching another
 // node/restart that happens to have the same numeric configuration generation.
 func (h *deliveryHealth) configToken() string {
@@ -50,6 +97,8 @@ func (h *deliveryHealth) invalidate() {
 	h.generation++
 	h.lastSuccess = time.Time{}
 	h.lastFailure = time.Time{}
+	h.lastError = ""
+	h.lastDrop = time.Time{}
 }
 
 func (h *deliveryHealth) recordAt(generation uint64, success bool) {
@@ -59,6 +108,7 @@ func (h *deliveryHealth) recordAt(generation uint64, success bool) {
 		h.sent++
 		if generation == h.generation {
 			h.lastSuccess = time.Now().UTC()
+			h.lastError = ""
 		}
 	} else {
 		h.failed++
@@ -77,10 +127,9 @@ func (h *deliveryHealth) snapshot(enabled bool, depth, capacity int, dropped uin
 	} else if h.lastFailure.After(h.lastSuccess) {
 		state = "degraded"
 	} else if !h.lastSuccess.IsZero() {
+		// No age-based "stale" state: a healthy integration with nothing to
+		// send is not a fault. The last_success timestamp shows its age.
 		state = "last_send_succeeded"
-		if time.Since(h.lastSuccess) > 5*time.Minute {
-			state = "stale"
-		}
 	}
 	stamp := func(t time.Time) string {
 		if t.IsZero() {
@@ -88,7 +137,9 @@ func (h *deliveryHealth) snapshot(enabled bool, depth, capacity int, dropped uin
 		}
 		return t.Format(time.RFC3339Nano)
 	}
+	recentDrops := !h.lastDrop.IsZero() && time.Since(h.lastDrop) < recentDropWindow
 	return map[string]any{"enabled": enabled, "state": state, "sent": h.sent, "failures": h.failed,
-		"last_success": stamp(h.lastSuccess), "last_failure": stamp(h.lastFailure),
+		"last_success": stamp(h.lastSuccess), "last_failure": stamp(h.lastFailure), "last_error": h.lastError,
+		"last_drop": stamp(h.lastDrop), "recent_drops": recentDrops,
 		"queue_depth": depth, "queue_capacity": capacity, "dropped": dropped}
 }
diff --git a/go.mod b/go.mod
index b4c9ecb..fd2d65d 100644
--- a/go.mod
+++ b/go.mod
@@ -5,13 +5,13 @@ go 1.26.0
 toolchain go1.26.9
 
 require (
-	github.com/corazawaf/coraza/v3 v3.7.0
-	github.com/goccy/go-yaml v1.18.0
+	github.com/corazawaf/coraza/v3 v3.8.1
+	github.com/goccy/go-yaml v1.19.2
 	github.com/kaptinlin/jsonschema v0.4.6
 )
 
 require (
-	github.com/corazawaf/libinjection-go v0.3.2 // indirect
+	github.com/corazawaf/libinjection-go v0.3.3 // indirect
 	github.com/goccy/go-json v0.10.5 // indirect
 	github.com/gotnospirit/makeplural v0.0.0-20180622080156-a5f48d94d976 // indirect
 	github.com/gotnospirit/messageformat v0.0.0-20221001023931-dfe49f1eb092 // indirect
diff --git a/graphql_api8.go b/graphql_api8.go
index 95c8238..0f6440d 100644
--- a/graphql_api8.go
+++ b/graphql_api8.go
@@ -2132,6 +2132,7 @@ func (s *graphqlStore) wrap(site string, next http.Handler) http.Handler {
 		w.Header().Set("Content-Type", "application/json")
 		w.Header().Set("Cache-Control", "no-store")
 		w.Header().Set("X-Content-Type-Options", "nosniff")
+		markAttackBlock(r)
 		w.WriteHeader(status)
 		_, _ = w.Write([]byte(`{"errors":[{"message":"request rejected by GraphQL security policy"}]}`))
 	})
diff --git a/identity_api5.go b/identity_api5.go
index fbeca0b..61dfe3e 100644
--- a/identity_api5.go
+++ b/identity_api5.go
@@ -1316,10 +1316,15 @@ func identityAction(mode string) string {
 	return "detect"
 }
 
-func writeIdentityReject(w http.ResponseWriter, status int) {
+func writeIdentityReject(w http.ResponseWriter, r *http.Request, status int) {
 	if status != http.StatusUnauthorized && status != http.StatusForbidden && status != http.StatusServiceUnavailable {
 		status = http.StatusForbidden
 	}
+	// A policy rejection is security enforcement. 503 means the issuer or key
+	// set is unreachable: an operational fault, not attack evidence.
+	if status != http.StatusServiceUnavailable {
+		markAttackBlock(r)
+	}
 	w.Header().Set("Content-Type", "application/json")
 	w.Header().Set("Cache-Control", "no-store")
 	w.Header().Set("X-Content-Type-Options", "nosniff")
@@ -1356,7 +1361,7 @@ func (s *apiIdentityStore) wrap(site string, next http.Handler) http.Handler {
 			v := APIIdentityViolation{OperationID: opID, Mode: rp.Policy.Mode, Action: identityAction(rp.Policy.Mode), Type: vType, IssuerID: rp.Policy.IssuerID, Expected: "cryptographically verified Bearer JWT", Observed: observed}
 			s.recordViolation(v)
 			if rp.Policy.Mode == apiIdentityModeEnforce {
-				writeIdentityReject(w, rp.Policy.UnauthorizedCode)
+				writeIdentityReject(w, r, rp.Policy.UnauthorizedCode)
 				return
 			}
 			next.ServeHTTP(w, r)
@@ -1365,7 +1370,7 @@ func (s *apiIdentityStore) wrap(site string, next http.Handler) http.Handler {
 		if rp.Issuer == nil {
 			s.recordViolation(APIIdentityViolation{OperationID: opID, Mode: rp.Policy.Mode, Action: identityAction(rp.Policy.Mode), Type: "JWT_ISSUER_UNAVAILABLE", IssuerID: rp.Policy.IssuerID, Expected: "enabled trusted issuer runtime", Observed: "issuer configuration unavailable"})
 			if rp.Policy.Mode == apiIdentityModeEnforce {
-				writeIdentityReject(w, http.StatusServiceUnavailable)
+				writeIdentityReject(w, r, http.StatusServiceUnavailable)
 				return
 			}
 			next.ServeHTTP(w, r)
@@ -1383,7 +1388,7 @@ func (s *apiIdentityStore) wrap(site string, next http.Handler) http.Handler {
 				if code == "JWKS_UNAVAILABLE" {
 					status = http.StatusServiceUnavailable
 				}
-				writeIdentityReject(w, status)
+				writeIdentityReject(w, r, status)
 				return
 			}
 			next.ServeHTTP(w, r)
@@ -1394,7 +1399,7 @@ func (s *apiIdentityStore) wrap(site string, next http.Handler) http.Handler {
 		if typ, expected, observed := evaluateIdentityRequirements(rp.Policy, id); typ != "" {
 			s.recordViolation(APIIdentityViolation{OperationID: opID, Mode: rp.Policy.Mode, Action: identityAction(rp.Policy.Mode), Type: typ, IssuerID: rp.Policy.IssuerID, SubjectHash: identitySubjectHash(id), Expected: expected, Observed: observed})
 			if rp.Policy.Mode == apiIdentityModeEnforce {
-				writeIdentityReject(w, rp.Policy.ForbiddenCode)
+				writeIdentityReject(w, r, rp.Policy.ForbiddenCode)
 				return
 			}
 		}
diff --git a/internal/vectoraccel/engine.go b/internal/vectoraccel/engine.go
index ed55094..0684e6a 100644
--- a/internal/vectoraccel/engine.go
+++ b/internal/vectoraccel/engine.go
@@ -112,7 +112,7 @@ func NewManager(cfg Config) (*Manager, error) {
 func (m *Manager) NativeAvailable() bool { return m.native }
 func (m *Manager) NativeVersion() string { return m.version }
 
-const corazaLearningSemanticVersion = "coraza-v3.7.0-matchedrules-v1"
+const corazaLearningSemanticVersion = "coraza-v3.8.1-matchedrules-v1"
 
 func groupRuntimeFingerprint(ruleFingerprint, nativeVersion string) string {
 	h := sha256.Sum256([]byte(ruleFingerprint + "|" + nativeVersion + "|" + corazaLearningSemanticVersion))
diff --git a/l7_abuse.go b/l7_abuse.go
index f629788..6501cd7 100644
--- a/l7_abuse.go
+++ b/l7_abuse.go
@@ -6,6 +6,7 @@ import (
 	"net/http"
 	"net/netip"
 	"sync"
+	"sync/atomic"
 	"time"
 
 	"waf-proxy/internal/tlsfront"
@@ -58,6 +59,38 @@ type l7AbuseController struct {
 	tlsShards  [l7AbuseShardCount]l7AbuseShard
 	overflowMu sync.Mutex
 	overflows  map[abuseClientKey]*abuseClientState
+
+	// Saturation telemetry: while the client table is full, new identities
+	// share a per-site overflow allowance. Operators need to see that.
+	overflowAdmitted atomic.Uint64
+	overflowRefused  atomic.Uint64
+	lastOverflow     atomic.Int64 // unix nanoseconds
+}
+
+func (c *l7AbuseController) noteOverflow(allowed bool) {
+	c.lastOverflow.Store(time.Now().UnixNano())
+	if allowed {
+		c.overflowAdmitted.Add(1)
+	} else {
+		c.overflowRefused.Add(1)
+	}
+}
+
+// saturationStats reports overflow use. "active" means overflow was used in
+// the last ten minutes, i.e. new clients are currently sharing an allowance.
+func (c *l7AbuseController) saturationStats() map[string]any {
+	if c == nil || !c.cfg.Enabled {
+		return map[string]any{"enabled": false, "active": false}
+	}
+	last := c.lastOverflow.Load()
+	stamp := ""
+	if last != 0 {
+		stamp = time.Unix(0, last).UTC().Format(time.RFC3339)
+	}
+	return map[string]any{"enabled": true,
+		"active":            last != 0 && time.Since(time.Unix(0, last)) < 10*time.Minute,
+		"overflow_admitted": c.overflowAdmitted.Load(), "overflow_refused": c.overflowRefused.Load(),
+		"last_overflow": stamp}
 }
 
 func newL7AbuseController(cfg L7AbuseConfig) *l7AbuseController {
@@ -96,10 +129,16 @@ func validateL7AbuseConfig(cfg L7AbuseConfig, accel tlsfront.AccelerationConfig)
 // because no HTTP forwarding metadata exists before the TLS handshake. The
 // scope is the public listener rather than SNI so rotating hostnames cannot
 // evade the bucket.
-func (c *l7AbuseController) allowTLSHandshakeAt(scope, identity string, now time.Time) bool {
+func (c *l7AbuseController) allowTLSHandshakeAt(scope, identity string, now time.Time) (allowed bool) {
 	if c == nil || !c.cfg.Enabled || c.cfg.TLSHandshakePerWindow <= 0 {
 		return true
 	}
+	overflow := false
+	defer func() {
+		if overflow {
+			c.noteOverflow(allowed)
+		}
+	}()
 	key := abuseClientKey{site: scope, identity: c.limiterIdentity(identity)}
 	shard := &c.tlsShards[l7AbuseShardIndex(key)]
 	shard.mu.Lock()
@@ -121,6 +160,7 @@ func (c *l7AbuseController) allowTLSHandshakeAt(scope, identity string, now time
 			// Saturation must not turn the limiter off. Unknown identities share a
 			// bounded overflow bucket until an idle per-identity slot is available.
 			st = c.overflowState(scope, "tls")
+			overflow = true
 			if st == nil {
 				return false
 			}
@@ -179,7 +219,13 @@ func (c *l7AbuseController) wrap(site string, next http.Handler) http.Handler {
 	})
 }
 
-func (c *l7AbuseController) allowAt(site, identity string, now time.Time) (*abuseClientState, bool) {
+func (c *l7AbuseController) allowAt(site, identity string, now time.Time) (state *abuseClientState, allowed bool) {
+	overflow := false
+	defer func() {
+		if overflow {
+			c.noteOverflow(allowed)
+		}
+	}()
 	key := abuseClientKey{site: site, identity: c.limiterIdentity(identity)}
 	shard := &c.shards[l7AbuseShardIndex(key)]
 	shard.mu.Lock()
@@ -202,6 +248,7 @@ func (c *l7AbuseController) allowAt(site, identity string, now time.Time) (*abus
 			// Bound memory without creating an attacker-controlled fail-open bypass.
 			// One bucket per configured site, shared across shards, not sites.
 			st = c.overflowState(site, "http")
+			overflow = true
 			if st == nil {
 				return nil, false
 			}
diff --git a/main.go b/main.go
index 5bf3674..ba870c5 100644
--- a/main.go
+++ b/main.go
@@ -1693,8 +1693,12 @@ func (s *server) logWrap(siteName string, next http.Handler) http.Handler {
 		sw := &statusRecorder{ResponseWriter: w, code: 200}
 		r, signals := requestAttackSignals(r)
 		next.ServeHTTP(sw, r)
-		if signals.blocked {
+		// One observation per request: blocked requests count as blocks, other
+		// requests by their highest matched rule severity.
+		if blocked, severity := signals.snapshot(); blocked {
 			s.notify.observeAttack(siteName, "block", "", time.Now().UTC())
+		} else if severity != "" {
+			s.notify.observeAttack(siteName, "match", severity, time.Now().UTC())
 		}
 		// metrics: count the request, approximate in/out bytes
 		s.metrics.addReq()
@@ -1740,7 +1744,6 @@ func (s *server) buildWAF(policy PolicyConfig, pages []PagePolicy, mode, aiMode,
 				Data:       rule.Data(),
 			}
 			s.matches.add(rec)
-			s.notify.observeAttack(siteName, "match", rec.Severity, matchAt)
 			s.observeMatch(siteName, rec.URI, rec.RuleID, rec.Client, rec.Severity)
 			s.syslog.forwardMatch(rec)
 			if s.matchLogs != nil {
diff --git a/notify.go b/notify.go
index 6babab8..fdecc45 100644
--- a/notify.go
+++ b/notify.go
@@ -15,6 +15,7 @@ import (
 	"bytes"
 	"context"
 	"encoding/json"
+	"errors"
 	"fmt"
 	"log/slog"
 	"net/http"
@@ -30,6 +31,10 @@ type NotifyConfig struct {
 	ClearWebhook        bool   `json:"clear_webhook,omitempty"` // draft intent, consumed on Apply; never HA-shared
 	WebhookAllowHTTP    bool   `json:"webhook_allow_http,omitempty"`
 	WebhookAllowPrivate bool   `json:"webhook_allow_private,omitempty"`
+	// WebhookProxyURL is an optional egress proxy (http:// or https://, no
+	// credentials) for networks that reach chat or ticketing services only
+	// through a proxy. Environment proxy variables are never used.
+	WebhookProxyURL     string `json:"webhook_proxy_url,omitempty"`
 	OnAttack            bool   `json:"on_attack"`
 	AttackThreshold     int    `json:"attack_threshold,omitempty"`
 	AttackWindowSeconds int    `json:"attack_window_seconds,omitempty"`
@@ -115,6 +120,7 @@ type notifier struct {
 	webhookDropped uint64
 	delivery       deliveryHealth
 	attacks        map[string]*attackWindow
+	attackOn       atomic.Bool // fast path: skip the notifier lock when attack alerts are off
 
 	// dedupe map + optional external sink (e.g. syslog)
 	dedupe map[string]time.Time
@@ -143,6 +149,7 @@ func (n *notifier) configure(c NotifyConfig) {
 		n.delivery.invalidate()
 		n.attacks = make(map[string]*attackWindow)
 	}
+	n.attackOn.Store(c.OnAttack)
 	n.cfg = c
 }
 
@@ -227,7 +234,8 @@ func (n *notifier) pushContext(kind, level, title, body, dedupeKey string, actio
 		case n.webhookQ <- webhookJob{url: hook, kind: kindHook, item: item, policy: policy}:
 		default:
 			atomic.AddUint64(&n.webhookDropped, 1)
-			n.delivery.record(false)
+			n.delivery.fail(n.delivery.current(), errors.New("delivery queue full"))
+			n.delivery.noteDrop()
 			n.log.Warn("notification webhook queue full; dropping delivery")
 		}
 	}
@@ -240,6 +248,8 @@ func (n *notifier) webhookWorker() {
 		generation := n.delivery.current()
 		n.mu.Unlock()
 		if !current {
+			// Queued under settings that have since changed: discarded on purpose,
+			// counted, but not flagged against the new settings.
 			atomic.AddUint64(&n.webhookDropped, 1)
 			continue
 		}
@@ -260,13 +270,18 @@ func (n *notifier) webhookWorker() {
 	}
 }
 
-func (n *notifier) sendWebhook(url, kind string, item notification, policy NotifyConfig, versions ...uint64) (bool, error) {
-	success := false
+func (n *notifier) sendWebhook(url, kind string, item notification, policy NotifyConfig, versions ...uint64) (retry bool, err error) {
 	generation := n.delivery.current()
 	if len(versions) > 0 {
 		generation = versions[0]
 	}
-	defer func() { n.delivery.recordAt(generation, success) }()
+	defer func() {
+		if err == nil {
+			n.delivery.recordAt(generation, true)
+		} else {
+			n.delivery.fail(generation, err)
+		}
+	}()
 	if err := validateWebhookURL(url, policy); err != nil {
 		return false, err
 	}
@@ -297,7 +312,6 @@ func (n *notifier) sendWebhook(url, kind string, item notification, policy Notif
 	}
 	_ = resp.Body.Close()
 	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
-		success = true
 		return false, nil
 	}
 	err = fmt.Errorf("webhook HTTP %d", resp.StatusCode)
diff --git a/packaging/deb/tests/test-deb-packaging.sh b/packaging/deb/tests/test-deb-packaging.sh
index 9892d7a..802b40a 100755
--- a/packaging/deb/tests/test-deb-packaging.sh
+++ b/packaging/deb/tests/test-deb-packaging.sh
@@ -25,7 +25,7 @@ cat > "$BIN/BUILD_PROVENANCE.json" <<'EOF2'
   "artifact_type": "PORTABLE_BINARY",
   "build_variant": "portable-coraza",
   "go_version": "1.25.0",
-  "coraza_version": "v3.7.0",
+  "coraza_version": "v3.8.1",
   "vectorscan_version": "not-linked",
   "hsm_pkcs11_enabled": false,
   "binaries": []
diff --git a/packaging/qualification/build-lifecycle-fixtures.sh b/packaging/qualification/build-lifecycle-fixtures.sh
index 8d3dad4..0082feb 100755
--- a/packaging/qualification/build-lifecycle-fixtures.sh
+++ b/packaging/qualification/build-lifecycle-fixtures.sh
@@ -31,7 +31,7 @@ make_tree(){
   python3 - "$bin/BUILD_PROVENANCE.json" "$version" <<'PY'
 import json, pathlib, sys
 out,version=sys.argv[1:]
-obj={"schema_version":2,"version":version,"artifact_type":"PORTABLE_BINARY","build_variant":"portable-coraza","go_version":"1.25.0","coraza_version":"v3.7.0","vectorscan_version":"not-linked","hsm_pkcs11_enabled":False,"binaries":[]}
+obj={"schema_version":2,"version":version,"artifact_type":"PORTABLE_BINARY","build_variant":"portable-coraza","go_version":"1.25.0","coraza_version":"v3.8.1","vectorscan_version":"not-linked","hsm_pkcs11_enabled":False,"binaries":[]}
 pathlib.Path(out).write_text(json.dumps(obj,sort_keys=True)+"\n")
 PY
   if [ "$changed" = 1 ]; then
diff --git a/packaging/rpm/tests/test-rpm-packaging.sh b/packaging/rpm/tests/test-rpm-packaging.sh
index 3eb775c..455769a 100755
--- a/packaging/rpm/tests/test-rpm-packaging.sh
+++ b/packaging/rpm/tests/test-rpm-packaging.sh
@@ -23,7 +23,7 @@ cat > "$BIN/BUILD_PROVENANCE.json" <<'JSON'
   "artifact_type": "PORTABLE_BINARY",
   "build_variant": "portable-coraza",
   "go_version": "1.25.0",
-  "coraza_version": "v3.7.0",
+  "coraza_version": "v3.8.1",
   "vectorscan_version": "not-linked",
   "hsm_pkcs11_enabled": false,
   "binaries": []
diff --git a/positive_schema_api4.go b/positive_schema_api4.go
index 49080cd..b802cab 100644
--- a/positive_schema_api4.go
+++ b/positive_schema_api4.go
@@ -821,6 +821,7 @@ func (s *positiveSchemaStore) wrap(site string, next http.Handler) http.Handler
 		w.Header().Set("Content-Type", "application/json")
 		w.Header().Set("Cache-Control", "no-store")
 		w.Header().Set("X-Content-Type-Options", "nosniff")
+		markAttackBlock(r)
 		w.WriteHeader(status)
 		_, _ = w.Write([]byte(`{"error":"request rejected by API schema policy"}`))
 	})
diff --git a/qualify-release-host.sh b/qualify-release-host.sh
index 9d28e9e..dcd542a 100755
--- a/qualify-release-host.sh
+++ b/qualify-release-host.sh
@@ -73,10 +73,11 @@ if grep -Eq '^go 1\.26\.0$' go.mod; then
 else
   fail "go.mod no longer pins Go 1.26.0"
 fi
-if grep -Eq '^require[[:space:]]+github\.com/corazawaf/coraza/v3[[:space:]]+v3\.7\.0[[:space:]]*$' go.mod; then
-  pass "go.mod pins Coraza v3.7.0"
+# Accept both the single-line form and the usual require ( ... ) block form.
+if grep -Eq '^(require[[:space:]]+)?[[:space:]]*github\.com/corazawaf/coraza/v3[[:space:]]+v3\.8\.1[[:space:]]*$' go.mod; then
+  pass "go.mod pins Coraza v3.8.1"
 else
-  fail "go.mod no longer pins Coraza v3.7.0"
+  fail "go.mod no longer pins Coraza v3.8.1"
 fi
 
 if ! command -v pkg-config >/dev/null 2>&1; then
diff --git a/review_fixes_test.go b/review_fixes_test.go
new file mode 100644
index 0000000..cb4ac26
--- /dev/null
+++ b/review_fixes_test.go
@@ -0,0 +1,273 @@
+package main
+
+import (
+	"context"
+	"errors"
+	"fmt"
+	"io"
+	"log/slog"
+	"net"
+	"net/http"
+	"net/http/httptest"
+	"net/netip"
+	"net/url"
+	"strings"
+	"sync/atomic"
+	"testing"
+	"time"
+)
+
+func quietNotifier(cfg NotifyConfig) *notifier {
+	n := newNotifier(slog.New(slog.NewTextHandler(io.Discard, nil)))
+	n.configure(cfg)
+	return n
+}
+
+func attackAlerts(n *notifier) []notification {
+	var out []notification
+	for _, it := range n.list(1000) {
+		if it.Kind == notifyAttack {
+			out = append(out, it)
+		}
+	}
+	return out
+}
+
+func TestReviewRateLimitAndAllowlistResponsesDoNotRaiseAttackAlerts(t *testing.T) {
+	n := quietNotifier(NotifyConfig{OnAttack: true, AttackThreshold: 3, AttackWindowSeconds: 60})
+	s := &server{notify: n, metrics: newMetrics(), access: newAccessRing(16), syslog: newSyslogEngine(nil)}
+	l7 := newL7AbuseController(L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60})
+	h := s.logWrap("shop", l7.wrap("shop", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})))
+	for i := 0; i < 10; i++ { // one ordinary client bursting: 1 allowed, 9 rate-limited
+		req := httptest.NewRequest(http.MethodGet, "http://shop/", nil)
+		req.RemoteAddr = "198.51.100.7:1000"
+		h.ServeHTTP(httptest.NewRecorder(), req)
+	}
+	if got := attackAlerts(n); len(got) != 0 {
+		t.Fatalf("rate limiting raised an attack alert: %+v", got)
+	}
+}
+
+func TestReviewAlertThresholdCountsRequestsNotRuleHits(t *testing.T) {
+	n := quietNotifier(NotifyConfig{OnAttack: true, AttackThreshold: 3, AttackWindowSeconds: 60, AttackMinSeverity: "CRITICAL"})
+	s := &server{notify: n, metrics: newMetrics(), access: newAccessRing(16), syslog: newSyslogEngine(nil)}
+	// Each request matches five critical rules, as a typical attack request does.
+	h := s.logWrap("shop", http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
+		signals := r.Context().Value(attackSignalKey{}).(*attackSignals)
+		for i := 0; i < 5; i++ {
+			signals.noteSeverity("CRITICAL")
+		}
+		signals.noteSeverity("WARNING")
+	}))
+	serve := func() { h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://shop/", nil)) }
+	serve()
+	serve()
+	if got := attackAlerts(n); len(got) != 0 {
+		t.Fatalf("2 requests (10 rule hits) crossed a 3-request threshold: %+v", got)
+	}
+	serve()
+	got := attackAlerts(n)
+	if len(got) != 1 || !strings.Contains(got[0].Body, "3 suspicious requests") {
+		t.Fatalf("third request should raise exactly one alert: %+v", got)
+	}
+}
+
+func TestReviewOneAlertPerIncidentWithHourlyFollowUp(t *testing.T) {
+	n := quietNotifier(NotifyConfig{OnAttack: true, AttackThreshold: 2, AttackWindowSeconds: 60})
+	start := time.Now()
+	n.observeAttack("shop", "block", "", start)
+	n.observeAttack("shop", "block", "", start)
+	if len(attackAlerts(n)) != 1 {
+		t.Fatal("first alert missing")
+	}
+	// A sustained attack: one request every 30s for 90 minutes, never quiet.
+	at := start
+	for i := 0; i < 180; i++ {
+		at = at.Add(30 * time.Second)
+		n.observeAttack("shop", "block", "", at)
+	}
+	alerts := attackAlerts(n)
+	if len(alerts) != 2 || alerts[0].Title != "WAF activity still ongoing" {
+		t.Fatalf("sustained attack should give the alert plus one hourly follow-up, got %d: %+v", len(alerts), alerts)
+	}
+	// Quiet for a full window ends the incident; the next burst is a new alert.
+	at = at.Add(2 * time.Minute)
+	n.observeAttack("shop", "block", "", at)
+	n.observeAttack("shop", "block", "", at)
+	if got := attackAlerts(n); len(got) != 3 || got[0].Title != "WAF activity threshold reached" {
+		t.Fatalf("new incident after a quiet window should alert again: %+v", got)
+	}
+}
+
+func TestReviewQuietIntegrationIsNotStaleAndDropsAgeOut(t *testing.T) {
+	var h deliveryHealth
+	h.record(true)
+	h.lastSuccess = time.Now().Add(-6 * time.Hour) // healthy, simply nothing to send
+	if got := h.snapshot(true, 0, 256, 0)["state"]; got != "last_send_succeeded" {
+		t.Fatalf("quiet healthy integration flagged: %v", got)
+	}
+	h.noteDrop()
+	if h.snapshot(true, 0, 256, 1)["recent_drops"] != true {
+		t.Fatal("a fresh drop should be flagged")
+	}
+	h.lastDrop = time.Now().Add(-2 * recentDropWindow)
+	if h.snapshot(true, 0, 256, 1)["recent_drops"] != false {
+		t.Fatal("an old drop should stop flagging after the recent-drop window")
+	}
+	h.noteDrop()
+	h.invalidate()
+	if h.snapshot(true, 0, 256, 1)["recent_drops"] != false {
+		t.Fatal("a configuration change should clear the drop flag")
+	}
+}
+
+func TestReviewFailureReasonIsRecordedWithoutURL(t *testing.T) {
+	var h deliveryHealth
+	secret := &url.Error{Op: "Post", URL: "https://hooks.example.test/services/T000/SECRET?token=abc", Err: errors.New("dial tcp 203.0.113.9:443: connect: connection refused")}
+	h.fail(h.current(), secret)
+	got := h.snapshot(true, 0, 1, 0)
+	reason, _ := got["last_error"].(string)
+	if !strings.Contains(reason, "connection refused") || strings.Contains(reason, "SECRET") || strings.Contains(reason, "token=") {
+		t.Fatalf("reason=%q", reason)
+	}
+	h.record(true)
+	if h.snapshot(true, 0, 1, 0)["last_error"] != "" {
+		t.Fatal("a successful send should clear the last error")
+	}
+}
+
+func TestReviewSyslogBacksOffWhileSIEMIsDown(t *testing.T) {
+	ln, err := net.Listen("tcp", "127.0.0.1:0")
+	if err != nil {
+		t.Fatal(err)
+	}
+	port := ln.Addr().(*net.TCPAddr).Port
+	ln.Close() // nothing listens: every dial is refused
+	s := newSyslogEngine(slog.New(slog.NewTextHandler(io.Discard, nil)))
+	cfg := defaultSyslogConfig()
+	cfg.Enabled, cfg.Protocol, cfg.Host, cfg.Port = true, "tcp", "127.0.0.1", port
+	s.storeConfig(cfg)
+	s.deliver("first")
+	s.mu.Lock()
+	failures, retryAt := s.dialFailures, s.retryAt
+	s.mu.Unlock()
+	if failures != 1 || !retryAt.After(time.Now()) {
+		t.Fatalf("first failure should start a backoff: failures=%d retryAt=%v", failures, retryAt)
+	}
+	for i := 0; i < 50; i++ {
+		s.deliver("during backoff")
+	}
+	s.mu.Lock()
+	failures = s.dialFailures
+	s.mu.Unlock()
+	stats := s.deliveryStats()
+	if failures != 1 {
+		t.Fatalf("lines during backoff must not re-dial: dial failures=%d", failures)
+	}
+	if stats["dropped"] != uint64(51) || stats["recent_drops"] != true || !strings.Contains(fmt.Sprint(stats["last_error"]), "refused") {
+		t.Fatalf("backoff drops must be counted and keep the real reason: %v", stats)
+	}
+	if stats["failures"] != uint64(1) {
+		t.Fatalf("backoff drops are not new delivery attempts: %v", stats["failures"])
+	}
+}
+
+func TestReviewUDPSyslogIsReportedUnconfirmed(t *testing.T) {
+	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
+	if err != nil {
+		t.Fatal(err)
+	}
+	defer pc.Close()
+	s := newSyslogEngine(slog.New(slog.NewTextHandler(io.Discard, nil)))
+	cfg := defaultSyslogConfig()
+	cfg.Enabled, cfg.Protocol, cfg.Host, cfg.Port = true, "udp", "127.0.0.1", pc.LocalAddr().(*net.UDPAddr).Port
+	s.storeConfig(cfg)
+	s.deliver("hello")
+	if got := s.deliveryStats()["state"]; got != "sent_unconfirmed" {
+		t.Fatalf("UDP state=%v", got)
+	}
+}
+
+func TestReviewWebhookProxyValidation(t *testing.T) {
+	for _, bad := range []string{"ftp://proxy:21", "http://user:pass@proxy:3128", "http://proxy:3128/path", "http://proxy:3128?x=1", "proxy:3128"} {
+		if validateWebhookProxyURL(bad) == nil {
+			t.Fatalf("accepted %q", bad)
+		}
+	}
+	for _, good := range []string{"", "http://proxy.internal:3128", "https://10.0.0.5:8443/"} {
+		if err := validateWebhookProxyURL(good); err != nil {
+			t.Fatalf("rejected %q: %v", good, err)
+		}
+	}
+}
+
+func TestReviewWebhookProxyIsUsedAndDestinationStillChecked(t *testing.T) {
+	var proxied atomic.Int32
+	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
+		// A forward proxy receives the absolute destination URL.
+		if r.URL.Host == "hooks.example.test" {
+			proxied.Add(1)
+		}
+		w.WriteHeader(http.StatusNoContent)
+	}))
+	defer proxy.Close()
+	public := func(context.Context, string, string) ([]netip.Addr, error) {
+		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
+	}
+	internal := func(context.Context, string, string) ([]netip.Addr, error) {
+		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
+	}
+	var dialer net.Dialer
+	policy := NotifyConfig{WebhookProxyURL: proxy.URL, WebhookAllowHTTP: true}
+	send := func(lookup func(context.Context, string, string) ([]netip.Addr, error)) error {
+		client, transport := webhookClientWithNetwork(policy, lookup, dialer.DialContext)
+		defer transport.CloseIdleConnections()
+		req, _ := http.NewRequest(http.MethodPost, "http://hooks.example.test/notify", strings.NewReader("{}"))
+		resp, err := client.Do(req)
+		if err == nil {
+			resp.Body.Close()
+		}
+		return err
+	}
+	if err := send(public); err != nil || proxied.Load() != 1 {
+		t.Fatalf("delivery through the proxy failed: err=%v proxied=%d", err, proxied.Load())
+	}
+	if err := send(internal); err == nil || proxied.Load() != 1 {
+		t.Fatalf("a destination resolving to a private address must be refused before the proxy: err=%v proxied=%d", err, proxied.Load())
+	}
+}
+
+func TestReviewRateLimiterSaturationIsVisible(t *testing.T) {
+	c := newL7AbuseController(L7AbuseConfig{Enabled: true, RequestsPerWindow: 1, WindowSeconds: 60})
+	if c.saturationStats()["active"] != false {
+		t.Fatal("fresh limiter reported saturation")
+	}
+	now := time.Now()
+	const target = uint64(0)
+	filled := 0
+	for n := 0; filled < l7AbuseMaxEntriesPerShard; n++ {
+		id := fmt.Sprintf("198.51.%d.%d", n/256, n%256)
+		if l7AbuseShardIndex(abuseClientKey{site: "shop", identity: c.limiterIdentity(id)}) != target {
+			continue
+		}
+		if st, ok := c.allowAt("shop", id, now); ok {
+			c.releaseState(st)
+		}
+		filled++
+	}
+	tried := 0
+	for n := 0; tried < 3; n++ {
+		id := fmt.Sprintf("203.0.%d.%d", n/256, n%256)
+		if l7AbuseShardIndex(abuseClientKey{site: "shop", identity: c.limiterIdentity(id)}) != target {
+			continue
+		}
+		if st, ok := c.allowAt("shop", id, now); ok {
+			c.releaseState(st)
+		}
+		tried++
+	}
+	stats := c.saturationStats()
+	if stats["active"] != true || stats["overflow_admitted"] != uint64(1) || stats["overflow_refused"] != uint64(2) {
+		t.Fatalf("saturation not visible: %v", stats)
+	}
+}
diff --git a/security_report_test.go b/security_report_test.go
index 8e58402..3a8c267 100644
--- a/security_report_test.go
+++ b/security_report_test.go
@@ -185,9 +185,20 @@ func TestSecurityBlockAlertsExcludeApplicationResponses(t *testing.T) {
 	if signals.blocked {
 		t.Fatal("application 403 misclassified")
 	}
+	// Rate limiting and IP allowlists are access controls, not attack evidence.
 	writeBlockResponse(httptest.NewRecorder(), r, 429, "l7_abuse_limit", true)
-	if !signals.blocked {
-		t.Fatal("explicit WAF block missed")
+	writeBlockResponse(httptest.NewRecorder(), r, 403, "cidr_policy_denied:office", false)
+	if blocked, _ := signals.snapshot(); blocked {
+		t.Fatal("rate limit or IP allowlist response counted as an attack block")
+	}
+	// An issuer/JWKS outage is operational, not attack evidence.
+	writeIdentityReject(httptest.NewRecorder(), r, http.StatusServiceUnavailable)
+	if blocked, _ := signals.snapshot(); blocked {
+		t.Fatal("identity issuer outage counted as an attack block")
+	}
+	writeIdentityReject(httptest.NewRecorder(), r, http.StatusForbidden)
+	if blocked, _ := signals.snapshot(); !blocked {
+		t.Fatal("API identity policy block missed")
 	}
 }
 
diff --git a/static/admin.html b/static/admin.html
index c6ebf61..6fa2a01 100644
--- a/static/admin.html
+++ b/static/admin.html
@@ -757,6 +757,7 @@
           <div class="eyebrow">Notifications</div>
           <div class="field"><label>Webhook URL (optional)</label><input type="text" id="nt_webhook_url" spellcheck="false" placeholder="https://hooks.slack.com/..."></div>
           <div class="field"><label>Webhook format</label><select id="nt_webhook_kind"><option value="slack">Slack / Teams text</option><option value="generic">Generic JSON</option></select></div>
+          <div class="field"><label for="nt_proxy_url">Outbound proxy (optional)</label><input type="text" id="nt_proxy_url" spellcheck="false" placeholder="http://proxy.internal:3128"><div class="hint">Use when this server reaches chat or ticketing services only through a proxy. No user name or password in the address. The webhook address is still checked before each send.</div></div>
           <div class="field check"><input type="checkbox" id="nt_allow_private"><label for="nt_allow_private">Allow private-network / loopback webhook destinations (explicit exception)</label></div>
           <div class="field check"><input type="checkbox" id="nt_allow_http"><label for="nt_allow_http">Allow unencrypted HTTP webhook delivery (insecure exception)</label></div>
           <div class="hint">HTTPS and public destinations are required by default. DNS answers are checked when connecting; redirects are refused. Link-local/metadata addresses remain forbidden. Existing internal or HTTP hooks need explicit exceptions before Apply.</div>
@@ -2619,6 +2620,7 @@
     notifyClearPending=!!nt.clear_webhook;notifyClearPrevious="";
     $("nt_webhook_url").value=nt.webhook_url||"";
     $("nt_webhook_kind").value=nt.webhook_kind||"slack";
+    $("nt_proxy_url").value=nt.webhook_proxy_url||"";
     $("nt_allow_private").checked=!!nt.webhook_allow_private;$("nt_allow_http").checked=!!nt.webhook_allow_http;
     $("nt_on_attack").checked=nt.on_attack!==false;$("nt_attack_threshold").value=nt.attack_threshold||10;$("nt_attack_window").value=nt.attack_window_seconds||60;$("nt_attack_severity").value=nt.attack_min_severity||"CRITICAL";
     $("nt_on_suggestion").checked=nt.on_suggestion!==false;
@@ -2631,7 +2633,7 @@
   function collectNotify(){
     return { webhook_url:$("nt_webhook_url").value.trim(), webhook_kind:$("nt_webhook_kind").value,
       ...(notifyClearPending?{clear_webhook:true}:{}),
-      webhook_allow_http:$("nt_allow_http").checked,webhook_allow_private:$("nt_allow_private").checked,on_attack:$("nt_on_attack").checked,
+      webhook_proxy_url:$("nt_proxy_url").value.trim(),webhook_allow_http:$("nt_allow_http").checked,webhook_allow_private:$("nt_allow_private").checked,on_attack:$("nt_on_attack").checked,
       attack_threshold:Number($("nt_attack_threshold").value)||10,attack_window_seconds:Number($("nt_attack_window").value)||60,attack_min_severity:$("nt_attack_severity").value,
       on_suggestion:$("nt_on_suggestion").checked, on_ai_block:$("nt_on_ai_block").checked,
       on_member_down:$("nt_on_member_down").checked, on_sync:$("nt_on_sync").checked, on_peer:$("nt_on_peer").checked };
@@ -2660,8 +2662,8 @@
   $("bellclear").onclick=async()=>{ await api("/api/notifications/dismiss",{method:"POST",body:JSON.stringify({all:true})}); loadBell(); };
   function deliveryText(label, stats){
     if(!stats||!stats.state)return label+": unavailable — delivery not verified";
-    const states={disabled:"Off",unverified:"Not verified",degraded:"Delivery failures",last_send_succeeded:"Last send succeeded (not a receipt)",stale:"Previous result is stale"};
-    return label+": "+(states[stats.state]||"Unknown")+" · last successful send "+(stats.last_success||"none")+" · last failure "+(stats.last_failure||"none")+" · failures "+Number(stats.failures||0)+" · dropped "+Number(stats.dropped||0)+" · pending "+Number(stats.queue_depth||0)+"/"+Number(stats.queue_capacity||0);
+    const states={disabled:"Off",unverified:"Not verified",degraded:"Delivery failures",last_send_succeeded:"Last send succeeded (not a receipt)",sent_unconfirmed:"Sent over UDP — delivery cannot be confirmed",stale:"Previous result is stale"};
+    return label+": "+(states[stats.state]||"Unknown")+(stats.last_error?" · last error: "+stats.last_error:"")+" · last successful send "+(stats.last_success||"none")+" · last failure "+(stats.last_failure||"none")+" · failures "+Number(stats.failures||0)+" · dropped "+Number(stats.dropped||0)+" · pending "+Number(stats.queue_depth||0)+"/"+Number(stats.queue_capacity||0);
   }
   async function loadDeliveryHealth(){
     try{const status=await api("/api/status");$("nt_delivery").textContent=deliveryText("Webhook",status.webhook_delivery);$("sl_delivery").textContent=deliveryText("SIEM",status.syslog_delivery);}
@@ -3608,7 +3610,8 @@
   }
   function attentionItems(st,poolRows,matches,access,candidates){
     const out=[],add=(text,view)=>out.push({text,view});
-    for(const [key,label] of [["syslog_delivery","SIEM"],["webhook_delivery","Webhook"]]){const state=st[key];if(state?.enabled&&(state.state==="degraded"||state.state==="stale"||Number(state.dropped)>0))add(label+" delivery needs review: "+state.state+"; "+Number(state.failures||0)+" failures, "+Number(state.dropped||0)+" dropped.","setup");}
+    for(const [key,label] of [["syslog_delivery","SIEM"],["webhook_delivery","Webhook"]]){const state=st[key];if(state?.enabled&&(state.state==="degraded"||state.recent_drops))add(label+" delivery needs review"+(state.last_error?": "+state.last_error:"")+" ("+Number(state.failures||0)+" failures, "+Number(state.dropped||0)+" dropped in total).","setup");}
+    const sat=st.l7_saturation;if(sat?.active)add("Rate limiter is at capacity: new clients share a small per-site allowance ("+Number(sat.overflow_refused||0)+" refused). This usually means a distributed flood; check Logs and the limits under Policies.","policies");
     for(const p of poolRows)for(const m of p.members||[])if(!m.healthy)add("Application server unavailable: "+m.node+" in "+p.name,"pools");
     const failures=access.filter(r=>r.status>=500).length,rejections=access.filter(r=>r.status===403||r.status===429).length;
     if(failures)add(failures+" server-error responses in the latest "+access.length+" stored requests.","logs");
diff --git a/syslog.go b/syslog.go
index dbfdab4..fd68403 100644
--- a/syslog.go
+++ b/syslog.go
@@ -16,6 +16,7 @@ package main
 
 import (
 	"crypto/tls"
+	"errors"
 	"fmt"
 	"io"
 	"log/slog"
@@ -112,6 +113,11 @@ type syslogEngine struct {
 	cancel   chan struct{}
 	dropped  uint64
 	delivery deliveryHealth
+
+	// Reconnect backoff while the SIEM is unreachable (guarded by mu): lines
+	// are dropped without dialling until retryAt, and the outage is logged once.
+	dialFailures int
+	retryAt      time.Time
 }
 
 func newSyslogEngine(log *slog.Logger) *syslogEngine {
@@ -147,6 +153,7 @@ func (s *syslogEngine) configure(c SyslogConfig) {
 	// Publish the immutable snapshot while the connection is serialized, then
 	// force a reconnect so the next background delivery uses the new endpoint.
 	s.storeConfig(c)
+	s.dialFailures, s.retryAt = 0, time.Time{}
 	if s.conn != nil {
 		s.conn.Close()
 		s.conn = nil
@@ -171,7 +178,8 @@ func (s *syslogEngine) enqueue(line string) {
 	case s.queue <- line:
 	default:
 		atomic.AddUint64(&s.dropped, 1)
-		s.delivery.record(false)
+		s.delivery.fail(s.delivery.current(), errors.New("delivery queue full"))
+		s.delivery.noteDrop()
 	}
 }
 
@@ -212,17 +220,48 @@ func (s *syslogEngine) deliver(line string) {
 		atomic.AddUint64(&s.dropped, 1)
 		return
 	}
-	success := false
+	var failure error
+	backingOff := false
 	defer func() {
-		s.delivery.recordAt(generation, success)
-		if !success {
+		switch {
+		case backingOff:
+			// Dropped without an attempt: counted, but neither a success nor a
+			// new failure, so the last real failure reason stays visible.
+			atomic.AddUint64(&s.dropped, 1)
+			s.delivery.noteDrop()
+		case failure == nil:
+			s.delivery.recordAt(generation, true)
+		default:
+			s.delivery.fail(generation, failure)
+			s.delivery.noteDrop()
 			atomic.AddUint64(&s.dropped, 1)
 		}
 	}()
 	if conn == nil {
+		s.mu.Lock()
+		waiting := time.Now().Before(s.retryAt)
+		s.mu.Unlock()
+		if waiting {
+			// Still backing off: drop without dialling (fail-open) and without
+			// logging every line.
+			backingOff = true
+			return
+		}
 		c, err := s.dial(cfg)
 		if err != nil {
-			s.log.Warn("syslog dial failed", "err", err) // fail-open: drop this line
+			failure = err
+			s.mu.Lock()
+			s.dialFailures++
+			delay := time.Second << min(s.dialFailures-1, 6)
+			if delay > time.Minute {
+				delay = time.Minute
+			}
+			s.retryAt = time.Now().Add(delay)
+			first := s.dialFailures == 1
+			s.mu.Unlock()
+			if first {
+				s.log.Warn("syslog dial failed; backing off and dropping lines until the SIEM is reachable", "err", err)
+			}
 			return
 		}
 		s.mu.Lock()
@@ -231,6 +270,10 @@ func (s *syslogEngine) deliver(line string) {
 			c.Close()
 			return
 		}
+		if s.dialFailures > 0 {
+			s.log.Info("syslog connection restored", "failed_attempts", s.dialFailures)
+		}
+		s.dialFailures, s.retryAt = 0, time.Time{}
 		s.conn = c
 		conn = c
 		s.mu.Unlock()
@@ -247,6 +290,7 @@ func (s *syslogEngine) deliver(line string) {
 		err = io.ErrShortWrite
 	}
 	if err != nil {
+		failure = err
 		s.log.Warn("syslog write failed; will reconnect", "err", err)
 		s.mu.Lock()
 		if s.conn != nil {
@@ -256,7 +300,6 @@ func (s *syslogEngine) deliver(line string) {
 		s.mu.Unlock()
 		return
 	}
-	success = true
 }
 
 func (s *syslogEngine) deliveryStats() map[string]any {
@@ -267,6 +310,10 @@ func (s *syslogEngine) deliveryStats() map[string]any {
 	defer s.mu.Unlock()
 	stats := s.delivery.snapshot(s.snapshotCfg().Enabled, len(s.queue), cap(s.queue), atomic.LoadUint64(&s.dropped))
 	stats["receipt_verified"] = false
+	// UDP has no transport acknowledgement: a send never proves delivery.
+	if s.snapshotCfg().Protocol == "udp" && stats["state"] == "last_send_succeeded" {
+		stats["state"] = "sent_unconfirmed"
+	}
 	stats["config_generation"] = s.delivery.current()
 	stats["config_token"] = s.delivery.configToken()
 	cfg := s.snapshotCfg()
@@ -450,10 +497,17 @@ func (s *syslogEngine) testForTarget(expected *uint64, token string) error {
 	if !cfg.Enabled {
 		return fmt.Errorf("syslog is disabled — enable and Apply first")
 	}
-	success := false
-	defer func() { s.delivery.recordAt(generation, success) }()
+	var failure error
+	defer func() {
+		if failure == nil {
+			s.delivery.recordAt(generation, true)
+		} else {
+			s.delivery.fail(generation, failure)
+		}
+	}()
 	conn, err := s.dial(cfg)
 	if err != nil {
+		failure = err
 		return err
 	}
 	defer conn.Close()
@@ -476,6 +530,6 @@ func (s *syslogEngine) testForTarget(expected *uint64, token string) error {
 	if err == nil && n != len(line) {
 		err = io.ErrShortWrite
 	}
-	success = err == nil
+	failure = err
 	return err
 }
diff --git a/tools/tests/test-api3-source.py b/tools/tests/test-api3-source.py
index 3b9e547..3dcb5e6 100644
--- a/tools/tests/test-api3-source.py
+++ b/tools/tests/test-api3-source.py
@@ -78,9 +78,12 @@ require('matchedSites' in api3 and 'UNDECLARED_ENDPOINT' in api3, 'undeclared-en
 require('authObservationFamilies' in api3 and 'anonymous' in api3, 'OpenAPI auth OR/AND/anonymous semantics hardening missing')
 require('RequestMediaTypes' in api3 and 'observedContentTypeMatches' in api3, 'multi-content-type contract drift support missing')
 
-require('github.com/goccy/go-yaml v1.18.0' in gomod, 'OpenAPI YAML parser dependency missing from go.mod')
+# Any version: the parser must stay a direct dependency (checked below), but an
+# exact pin here would block security upgrades pulled in by Coraza.
+require(re.search(r'(?m)^\s*github\.com/goccy/go-yaml v1\.\d+\.\d+\s*$', gomod) is not None, 'OpenAPI YAML parser dependency missing from go.mod')
 # Direct dependency: it must appear before the second require block and must not be marked indirect.
-yaml_line = next((line for line in gomod.splitlines() if 'github.com/goccy/go-yaml v1.18.0' in line), '')
+yaml_line = next((line for line in gomod.splitlines() if 'github.com/goccy/go-yaml v' in line), '')
+require(yaml_line != '', 'goccy/go-yaml requirement line not found')
 require('// indirect' not in yaml_line, 'goccy/go-yaml is used directly but still marked indirect')
 
 # Security boundary: API-3 source must not invoke known blocking/enforcement entry points.
diff --git a/tools/tests/test_waf_package_builder.py b/tools/tests/test_waf_package_builder.py
index ff64c45..c4cef83 100644
--- a/tools/tests/test_waf_package_builder.py
+++ b/tools/tests/test_waf_package_builder.py
@@ -27,7 +27,7 @@ class BuilderTests(unittest.TestCase):
     def test_project_pins(self):
         go, coraza = mod.read_project_requirements(ROOT)
         self.assertEqual(go, "1.26.0")
-        self.assertEqual(coraza, "v3.7.0")
+        self.assertEqual(coraza, "v3.8.1")
 
     def test_fingerprint_is_stable_and_ignores_dist(self):
         with tempfile.TemporaryDirectory() as td:
diff --git a/tools/waf_package_builder.py b/tools/waf_package_builder.py
index 43287ba..ed0dbd6 100644
--- a/tools/waf_package_builder.py
+++ b/tools/waf_package_builder.py
@@ -306,7 +306,7 @@ def load_provenance(root: Path) -> dict:
     if not p.is_file():
         raise BuildError("canonical build did not produce BUILD_PROVENANCE.json")
     obj = json.loads(p.read_text(encoding="utf-8"))
-    if obj.get("coraza_version") != "v3.7.0":
+    if obj.get("coraza_version") != "v3.8.1":
         raise BuildError(f"unexpected built Coraza version: {obj.get('coraza_version')!r}")
     return obj
 
diff --git a/webhook_policy.go b/webhook_policy.go
index b12af82..f8e75f0 100644
--- a/webhook_policy.go
+++ b/webhook_policy.go
@@ -33,6 +33,55 @@ func validateWebhookURL(raw string, policy NotifyConfig) error {
 	return nil
 }
 
+// validateWebhookProxyURL accepts an optional http(s) egress proxy address.
+// Credentials are refused so the value is never a secret.
+func validateWebhookProxyURL(raw string) error {
+	if raw == "" {
+		return nil
+	}
+	u, err := url.Parse(raw)
+	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil ||
+		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
+		return errors.New("notify.webhook_proxy_url must be http:// or https:// host[:port] without credentials or path")
+	}
+	return nil
+}
+
+// checkWebhookDestination applies the destination address policy by resolving
+// the webhook host. It is used when a proxy dials on our behalf; the proxy
+// resolves the name again, so this narrows but cannot fully close that gap.
+func checkWebhookDestination(ctx context.Context, host string, policy NotifyConfig, lookup func(context.Context, string, string) ([]netip.Addr, error)) error {
+	if ip, err := netip.ParseAddr(host); err == nil {
+		if !webhookIPAllowed(ip, policy.WebhookAllowPrivate) {
+			return errors.New("webhook destination is not allowed")
+		}
+		return nil
+	}
+	ips, err := lookup(ctx, "ip", host)
+	if err != nil || len(ips) == 0 {
+		return errors.New("webhook DNS resolution failed")
+	}
+	for _, ip := range ips {
+		if !webhookIPAllowed(ip, policy.WebhookAllowPrivate) {
+			return errors.New("webhook DNS resolved to a forbidden address")
+		}
+	}
+	return nil
+}
+
+type webhookDestinationGuard struct {
+	next   http.RoundTripper
+	policy NotifyConfig
+	lookup func(context.Context, string, string) ([]netip.Addr, error)
+}
+
+func (g webhookDestinationGuard) RoundTrip(req *http.Request) (*http.Response, error) {
+	if err := checkWebhookDestination(req.Context(), req.URL.Hostname(), g.policy, g.lookup); err != nil {
+		return nil, err
+	}
+	return g.next.RoundTrip(req)
+}
+
 func webhookIPAllowed(ip netip.Addr, allowPrivate bool) bool {
 	ip = ip.Unmap()
 	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() && !ip.IsLoopback() {
@@ -87,7 +136,15 @@ func webhookClientWithNetwork(policy NotifyConfig, lookup func(context.Context,
 		}
 		return nil, errors.New("webhook connection failed")
 	}
-	client := &http.Client{Timeout: 6 * time.Second, Transport: transport,
+	var roundTripper http.RoundTripper = transport
+	if proxy, err := url.Parse(policy.WebhookProxyURL); policy.WebhookProxyURL != "" && err == nil {
+		// Through a proxy we dial only the operator-chosen proxy (which may be
+		// on a private network) and check the destination before each send.
+		transport.Proxy = http.ProxyURL(proxy)
+		transport.DialContext = dial
+		roundTripper = webhookDestinationGuard{next: transport, policy: policy, lookup: lookup}
+	}
+	client := &http.Client{Timeout: 6 * time.Second, Transport: roundTripper,
 		// Never forward alert bodies or credentials to a redirected destination.
 		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
 	}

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

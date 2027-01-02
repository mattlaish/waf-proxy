> 2027-01-02: Deleted `tls_fingerprint.go` and `tls_fingerprint_test.go` (owner decision). The JA3/JA4-style helper was never called, and Go's `tls.ClientHelloInfo` lacks the extension list, so its IDs could not match public JA3/JA4 lists. Earlier entries mentioning these files are history. Browser-impersonation detection, if wanted later, needs complete ClientHello data.
> 2027-01-02 fingerprint removal results (go1.26.12): tidy, build, vet, full suite, race, realcoraza, Python gates, console tests and scan pass.
> 2027-01-02: Owner decision: break-glass keeps marking notifications read or dismissed (route matrix finding 3, audited intent and outcome). Recorded in `CORE_A_C2_ROUTE_AUTHORIZATION_EVIDENCE.md` and `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`; no code change.
> 2027-01-02: A C2 side-effect review of global console actions (`CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`). Every action that takes effect immediately was read in source for what it changes beyond its target. One defect fixed: `POST /api/ai/unblock` with an empty site lifted the IP's block on every site, reported success when nothing was removed, and audited neither IP nor count; now a site and a valid IP are required, 404 when nothing was removed, audit `site=… ip=… removed=n` (the console always sent the site). Checked and recorded: the crawler only re-sends paths that already passed the WAF and reached the backend, is same-origin and GET only, and skips destructive-looking links by name; delivery tests only reach the active configured destination; notification actions are shared by design; ignore only restores observation; BOLA and locator controls never block. Test: `TestCoreOperationalActionsAdmitted` extended (two-site block, refusals, audit detail); mutation (unblock ignores site) caught. Left open: owner confirmation of break-glass notification read/dismiss; no rate limit on the AI connector test.
> 2027-01-02 C2 side-effect review results (go1.26.12): operational actions, route matrix, scoped C2 and AI tests pass; mutation caught; full suite, race, realcoraza, vet, Python gates, console tests and scan pass.
> 2027-01-02: Signature Platform step 3 (`platform_readback.go`; owner decision: both checks). New `waf-proxy platform-readback -dir <step 2 directory> -phase approved|rolled-back -admin <console> -target <test site>` with a console session in `WAF_ADMIN_SESSION`. Two independent checks: (1) the running snapshot read from Policy Review is exactly the approved candidate with the `update` rule version, or after the console rollback exactly the previous rules with the `rollback` rule version; (2) the package's test requests are sent to the test site with a unique query marker, and the console's recent matches show the rule firing for MATCH cases only, or never after rollback. If the recent-match list no longer reaches back to a request, or a MATCH case gets 403, the result is INCONCLUSIVE. The rolled-back run gives `rollback_verification` PASS only with a passing approved readback of the same handoff; `platform-content -rollback-evidence <dir>` reports it as ROLLBACK_VERIFICATION for the same site, package version and rule. The step 2 handoff now records each sample's expected result. Policy Review's rule-snapshot block is now `policyReviewRuleBases`, shared with the test console. Tests: `platform_readback_test.go` with the real engine; 4 mutations caught. Real-binary run: approved and rolled-back states (built with the real `wafqualify compare`) on a TLS console with a local reviewer session, both readbacks PASS, rollback_verification PASS, a bad session refused with 401, no token in output. Not run: the console approve and rollback clicks themselves (the states were loaded by restart), and a run with a real Signature Platform package.
> 2027-01-02 Signature Platform step 3 results (go1.26.12): `PlatformReadback`, `PlatformReview`, `PlatformContent` pass; 4 mutations caught; real binary on approved and rolled-back states: both readbacks PASS, rollback_verification PASS, bad session HTTP 401. Full suite, race, realcoraza, vet, Python gates, console tests and scan pass.
> 2027-01-02: Signature Platform step 2 (`platform_review.go`, `platform_content.go`). `waf-proxy platform-content ... -review-out <new directory>` prepares a verified, replayed rule for the existing policy review: active rules, a candidate bundle (the site's bundle plus one marked log-only block for the signature at the end of the entry file, replacing an earlier version, refused if the rule id is used elsewhere), effective site directives, a `wafqualify` corpus from the package's test requests, and `handoff.json` with every SHA-256, the exact `wafqualify compare` command and the console steps. Files are written only when the replay fully passed and the site uses a rule bundle. The comparison report comes from the existing `wafqualify compare`, and the change goes through the existing console rule-version panel and second-person approval; the command submits and approves nothing. Tests: `platform_review_test.go`, including an end-to-end test that builds `wafqualify`, runs the printed command and passes the result through `validRuleVersion` and `reviewRuleChanges`. Mutations caught: replay gate removed; earlier block not replaced. The uploaded `platform_rollout.go` was not ported (it trusts caller-supplied canary, readback and rollback values). Remaining: step 3 (readback and proven rollback on one test site).
> 2027-01-02 Signature Platform step 2 results (go1.26.12): `PlatformReview` and `PlatformContent` tests pass; end-to-end compare report accepted by `validRuleVersion` and `reviewRuleChanges`; 2 mutations caught; full suite, race, realcoraza, vet, Python gates, console tests and scan pass.
> 2027-01-02 shutdown bounds, real binary (temporary config, SIGTERM): default drain 1 s stopped in 2.4 s, complete; `WAF_DRAIN_SECONDS=60` was shortened to 11 s with a warning and stopped in 11.0 s, exit status 0, complete. A second copy started against the same directory could not take the store locks and correctly stopped with exit status 1 (incomplete). A stuck disk was not simulated.
> 2027-01-02: Hard I/O bounds on shutdown (`server_shutdown.go`, `main.go`). The whole stop now works to one deadline, 26 s after the signal, inside the unit's `TimeoutStopSec=30`. Before, the 20 s limit started only after the drain delay, and `WAF_DRAIN_SECONDS` had no cap, so a long drain could run into SIGKILL. The drain delay is now shortened (with a warning) when it would leave the later steps less than 15 s. The steps that waited without any limit (dashboard final persistence, runtime close, and the observation, sequence, GraphQL, object relationship and match log drains) now run under the deadline; a step that times out is recorded and the process exits with status 1 ("retained state requires review"), as the existing bounded waits already did. A watchdog forces exit status 1 at deadline + 2 s, so no blocked step keeps the process alive until SIGKILL. Tests: `server_shutdown_bounds_test.go` (plan and unit timeout agree, bounded step returns or times out, watchdog exits and can be disarmed, source check that every blocking stop in the sequence is bounded; adding an unbounded drain back fails it). Not tested: a real stuck disk or power loss (qualification).
> 2027-01-02 shutdown bounds results (go1.26.12): new tests pass; mutation (unbounded drain added back) fails the source check; full suite, race, realcoraza, vet, Python gates, console tests and scan pass.
> 2027-01-02: Cross-store consistency of the API stores, by evidence (owner decision: prove mixed sets are safe rather than make the periodic save atomic). A crash during the periodic save leaves the 11 API store files from different saves. New `TestAPIStateMixedSetsLoadAndRecover` restarts from old/new mixes of two real generations (the newer adds operations and decisions, an issuer, a sequence mode, an imported contract and a GraphQL policy that refer to the newer operation): every mix loads, keeps every decision (held until its operation is seen), saves again without fencing a store and settles the manifest. All 2,048 mixes passed once (`WAF_API_STATE_EXHAUSTIVE=1`); CI runs the crash-order mixes, single swaps and a fixed sample (240). Startup now shows a mixed set in the admin status (`api_state_startup`) and audit (`api_state.mixed_set_detected`, file names only) instead of only a log line. The periodic save's store list is now one function (`apiStateSaveItems`) shared with the test. Limits: positive schema, object relationships and BOLA candidates are unchanged between the two generations. Remaining A C3/C5 code item: hard I/O bounds on shutdown. See `CORE_A_C5_STATE_PRESERVATION_MATRIX.md`.
> 2027-01-02 results (go1.26.12): mixed-set test 240 mixes in CI mode and all 2,048 exhaustively, pass; full `go test ./...`, race, realcoraza, vet, Python gates, console tests and scan pass.
> 2027-01-01: Signature Platform integration, step 1 of 3, ported from the uploaded `waf-proxy-main-es4a.zip` (built on 81fe9b6) onto this branch. `waf-proxy platform-content` (`platform_content.go`, hook in `main.go`) verifies one signed package with a pinned signer, compiles it to a log-only rule, replays its test set in memory with one site's current rules and, only with `-submit`, sends the results. On demand only; no configuration, rule, listener or live-traffic change. Rule ids 870000000-880000000 are reserved. `internal/rulebundle` also accepts `SecCollectionTimeout` (Coraza ignores it), so a CRS 4 site that kept an old setup file is capturable. Review fixes: `platformCompile` now re-checks the signature id, version, method and path itself and returns an error (it relied on the caller before); the unused `platform_rollout.go` (self-asserted rollout flags with an unkeyed hash called a seal) was not ported. Not changed, owner decision open: a signed `expires_at: null` means no expiry, and the platform's real package sends `null`, so requiring an expiry would refuse every real package. Not done: step 2 (hand the change to policy review) and step 3 (readback and rollback); no evidence from a real installed WAF yet. Step 2 note: ids are a hash of the signature id reduced to 10 million values, so several live platform rules can collide. See `PLATFORM_INTEGRATION.md`.
> 2027-01-01 platform port results (go1.26.12): build, vet, vet realcoraza ok; full `go test ./...` ok; realcoraza ok; race ok; Python gates and console tests pass; scan clean. Mutation: removing the signature-id check in `platformCompile` fails the new test. The uploaded zip itself fails `TestReleaseScriptsAreLFAndBashSyntaxClean` only because the archive dropped the scripts' executable bit.
> 2027-01-01: HA shared TLS session-ticket keys and two-phase policy commit (owner decisions). On an HA pair with typed peer transactions and no `WAF_TLS_SESSION_TICKET_SECRET`, the active node generates a random ticket key per 24-hour epoch (7 kept, persisted 0600 in `config.json.tls-ticket-ring.json`) and the standby copies the ring over the pinned peer lane on each heartbeat, so TLS sessions resume across failover and restart; certificate private keys stay per node, and the standby reports sites whose loaded certificate differs (`ha_ticket_sync.go`). Before committing a replicating reviewed change, the active node asks the standby to prepare the exact transaction (`PUT /api/ha/peer-config?prepare=1`, `ha_peer_prepare.go`); if the standby is down, out of date or refuses, nothing is applied on either node and the operator resubmits (409). A failure after a successful prepare still goes through the existing retry and rejoin. Audit and alert outbox stay per node (owner decision kept). See `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`.
> 2027-01-01 results (go1.26.12): `go test -count=1 ./...` all packages ok; `go vet ./...` ok; new and changed HA tests 5x under `-race` clean; 24 CI Python gates pass. Mutations: no prepare call (3 tests fail), standby candidate check removed (fails), standby ring not applied to live listeners (fails), standby allowed to generate keys (fails).
> 2026-12-31: Console settings coverage. The console's general Apply no longer sends a direct `PUT /api/config` (the server always refused it); it saves the draft and prepares one exact Policy Review proposal per changed scope, in order site inventory, topology, profiles, routing, runtime settings, service settings, policy, then opens Policy Review. New reviewed scope `service_settings` (`core_review_service.go`) covers every setting that had no reviewed path: global `rules` and `request_body_limit`, trusted proxies, L7 abuse, CIDR policy, AI, notifications (except `durable_ingress`, still under runtime settings), syslog, HSM, TLS and vector acceleration, HA, and per-site AI mode, management address, HSM key provider and login CAPTCHA. It is administrator-only, isolated from other scopes, and refused while any temporary exception exists. Secrets appear only as fingerprints in `secret_fingerprints`: an active fingerprint keeps the value, a saved draft's fingerprint takes the new value from the draft, empty clears it; the candidate digest binds the exact bytes and secrets never reach the review journal. HA limits: HA values change only while HA is off; while it is on, the only change is turning it off; on a node with config sync no service change is accepted (the server refuses every local apply under sync); turning HA on with config sync, startup admission flags and the upload scanner binding stay startup-configuration steps (upload binding is an owner decision). `GET /api/policy-review` adds `draft_projection`; a draft whose edits produced an applied change stays current for its remaining groups. Console forms added: global rules file and default body limit, AI workers and queue size, HA node identity, peer pin and peer transactions, backend CRL URLs and refresh, a login CAPTCHA form that saves to a chosen site, and a read-only upload scanner binding panel. Notification saves now carry `durable_ingress` instead of dropping it. HA TOTP sync now matches accounts by username when IDs differ (snapshots carry an account-name map that is never persisted). Results on go1.26.12: tidy clean; build, vet (also realcoraza) OK; `go test ./...`, `-race` and realcoraza tests pass; 24/24 CI Python gates pass; console tests 35/35 and 42/42; govulncheck v1.9.0 PASS. The draft-secret and username-matching tests fail with their fix switched off.
> 2026-12-28: final-v15 merged onto the branch with fixes. HA TOTP sync now has a direction rule: the active node accepts from the standby only a higher replay step and recovery codes spent in the same generation; enrollment, rotation, reset and disable flow active to standby only, so a standby cannot switch off a factor on the node serving logins. A synced secret sealed with a different `WAF_TOTP_ENCRYPTION_KEY` is still adopted (TOTP stays required; login on that node fails closed with decrypt_failed) and the mismatch is logged and audited (`ha.totp.key_mismatch`); a plaintext peer secret is sealed with the local key. The API state manifest is no longer refreshed by single-file writes while an autosave cycle is unsettled (started or failed), so a half-written save is detected again; a clean cycle rewrites it. Console TOTP buttons now ask for the password and, where TOTP is on, a current or recovery code, and enrollment confirms a 6-digit code before activation. Tracked `tools/__pycache__` files removed and ignored. `tls_fingerprint.go` from v15 is included but not wired. TOTP account IDs differ between nodes unless both were set up from the same `config.json`; sync only matches identical account IDs. Results on go1.26.12: tidy clean; build, vet (also realcoraza) OK; `go test ./...`, `-race` and realcoraza tests pass; 24/24 CI Python gates pass; console tests 35/35 and 41/41; govulncheck v1.9.0 PASS with no findings.
> 2026-12-27: CAPTCHA lockout fixes (`captcha_limits.go`). Limits now count an IPv6 client by its /64 (not each address) and an IPv4 client by its address, with an extra shared IPv4 /24 budget (60 verifies/min, 256 active solutions, and a request trigger at 8x the per-client value). Full tables (verify limiter, trigger counter, used-challenge cache) now drop their oldest entries instead of refusing every new visitor, so many addresses can no longer lock real visitors out; an evicted, unexpired challenge could be accepted once more, which only yields a pass cookie (cost: one proof-of-work). Pass cookies are bound to the client key, so IPv6 privacy-address rotation inside a /64 keeps them; existing cookies (v1 binding) are re-challenged once. The global 50/s Google verify cap is unchanged. Results on go1.26.12: tidy clean; build, vet (also realcoraza) OK; `go test ./...`, `-race` and realcoraza tests pass; 24/24 CI Python gates pass; console tests 35/35 and 40/40; govulncheck v1.9.0 PASS with no findings.
> 2026-12-27: TOTP account endpoints hardened after the final-v12 review (`admin_totp.go`). Enroll, disable and recovery-code reset now require the account password plus, when TOTP is on, a current code or an unused recovery code; a session token alone can no longer change the second factor (it could disable TOTP in v12). Failed proofs count against the login limiter. Enrollment is two-step: `POST /api/users/totp/enroll` returns a pending secret (10 min, memory only) and `POST /api/users/totp/confirm` with a valid code activates it and issues recovery codes. TOTP required by `config.json` (`totp_enabled`) cannot be disabled through the API except with the break-glass bearer. A final-v11 `totp-recovery-state.json` is re-keyed by account ID so consumed codes stay consumed. Scope: TOTP state is node-local, like local accounts (HA keeps each node's users); it lives in `/etc/waf/totp-recovery-state.json`, which the offline backup image includes. No console UI yet (API only). Results on go1.26.12: tidy clean; build, vet (also realcoraza) OK; `go test ./...`, `-race` and realcoraza tests pass; 24/24 CI Python gates pass; console tests 35/35 and 40/40; govulncheck v1.9.0 PASS with no findings.
> 2026-12-25: golang.org/x/net v0.60.0 → v0.64.0 (with the minimum x/sync v0.25.0 and x/text v0.44.0 it requires) clears GO-2026-6860, -6866, -7051, -7052. govulncheck on go1.26.12 now reports no findings at all. `release-evidence/` SBOMs record an earlier release build and are not regenerated here.
> 2026-12-25: Go toolchain pin moved from 1.26.9 to 1.26.12 (go.mod, CI, scan script, scanner parser, release evidence). govulncheck found 7 called Go standard-library vulnerabilities in 1.26.9 (crypto/x509, net/http, mime/multipart; GO-2026-6809, -6859, -7037, -7039, -7049, -7051, -7052), all fixed in 1.26.12. The CI scan had hidden them: `tools/govuln_result.py` rejected govulncheck v1.9.0's `SBOM` message. Scan now PASS with no symbol findings; golang.org/x/net v0.60.0 still has 4 module-level advisories (fixed in v0.64.0, not called). The committed `waf-proxy` binary is untracked and ignored. Console browser fixtures updated to the current console (40/40). Earlier entries that say Go 1.26.9 record what ran then.
> 2026-12-25: HA audit and alerts: on an HA node, audit records and alerts (outbox, webhook, Slack, SIEM export, syslog) now carry the node ID so a merged SIEM view shows the source node. Standalone records are unchanged. Drain the alert outbox before rolling an HA node back to an older build.
> 2026-12-25: HA step 3 (part 2, step 3 complete): endpoint ignore/reclassify, imported API contracts (the standby rematches against its own traffic) and schema review approvals (applied only to a candidate of the same reviewed shape, else held) now sync from the active node. Decisions about endpoints the standby has not seen are held until its traffic shows them.
> 2026-12-25: HA step 3 (part 1): object locator overrides, sequence modes and exceptions, and BOLA rules and reviews now sync from the active node; decisions about things the standby has not seen wait until they appear. Operation decisions, contracts and schema reviews remain.
> 2026-12-25: HA step 2: identity, GraphQL and positive schema settings are now edited on the active node and pulled by the standby on each heartbeat (settings only; observations stay per node). See `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`.
> 2026-12-23: HA handover step 1: the failover tool runs `waf-proxy -ha-claim-active /etc/waf/config.json` on the node taking over; epoch fencing makes the former active node step down and refuses stale senders. Config now changes on whichever node is active and syncs to the standby (all existing lanes). See `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`.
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

# Testing Results and Qualification Ledger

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


## 2026-12-09 — M2 / E06.2 R33 Residual Audit Integrity & Delivery Privacy

[E06.2_R33_RESIDUAL_HARDENING_QUALIFICATION.md](E06.2_R33_RESIDUAL_HARDENING_QUALIFICATION.md) and [current scope status](E06.2_R33_SCOPE_STATUS.json); sole exact R32 parent `b93f8dcd022b23f0694aef05cd5363531a1c0aa52ba8107ce25f96c47f37aca2`. Owner authorized E06.2 residual convergence only. R33 strengthens schedule audit capacity/plan/policy and terminal receipt consistency, and projects fixed secret-safe delivery/storage/background syslog diagnostic reasons. No change to planner, approved retention authority, backup requirement, default OFF, data mutation/recovery fences, RBAC or actual production scope. F1 bounded implemented; F2 bounded offline hardening, overall PARTIAL; Q1 BLOCKED_ENVIRONMENT unchanged; Q2 actual integration and Q3 native NOT_RUN; Q4 partial selected privacy, native NOT_RUN; Q5 OPEN. 37 rows, 12 PARTIAL/25 PLANNED/0 accepted; 0/9 E06.2 formal acceptance and 87 inherited gates preserved. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. scope_complete/full_regression_green/release_eligible/installation_approved all false. Exact selected tests and limitations in detached Verification/Gate. No install, deployment, activation, restore/replay, production deletion, Git or E06.3. Continue with owner-approved changed native qualification environment; earlier records below historical.


## 2026-12-09 — M2 / E06.2 R32 Scheduled Metadata TTL & Protected Capacity Policy

[E06.2_R32_SCHEDULED_METADATA_TTL_PROTECTED_CAPACITY.md](E06.2_R32_SCHEDULED_METADATA_TTL_PROTECTED_CAPACITY.md) and [current scope status](E06.2_R32_SCOPE_STATUS.json), sole exact R31 parent `393bb633531956e33735827337d91008484a5294f89685659f91733c7507e5cc`. Explicit owner R32 authorization only. Existing root offline helper now supports bounded scheduled active-only TTL, fresh independently pinned Schema 3 backup/checker, independent expiring recurring approval, run/row/byte/interval/reserve bounds, per-attempt audit, protected capacity diagnostics, no catch-up/replay. R31 one-shot and transaction/HOLD/recovery preserved, no sealed/held/linked/uncertain deletion. Optional source-only timer/oneshot examples NOT installed/enabled; no auto backup, service control, production deletion, deploy, Git, restore/replay or E06.3. Exact current tests and limitations in detached verification/gate; selected component evidence only. F1 BOUNDED_IMPLEMENTED; F2 BOUNDED_SCHEDULED_OFFLINE_ACTIVE_RECLAIM_IMPLEMENTED_PARTIAL_OVERALL; Q1 BLOCKED_ENVIRONMENT, Q2–Q4 NOT_RUN, Q5 OPEN. 37 rows, 12 PARTIAL/25 PLANNED/0 accepted, 0/9 E06.2 formal criteria, 87 inherited gates retained. PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO, all scope_complete/full_regression_green/release_eligible/installation_approved false. Continue E06.2 residual qualification only with owner direction; all prior records below are historical.


Working-tree evidence: 23/23 new schedule tests, 26/26 inherited selected groups, 845 unique selected Go nodes, 17/17 R31 transaction tests. Legacy Markdown review NON_PASS exactly reproduced on R31 and R32 (unchanged failure text); retain historical originals. Exact-final clean results and artifact evidence in detached reports. No native/full regression claim.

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

R13 test entry: `python tools/tests/test-e062-retention-console.py` (actual Chromium panel, fixture API, 390/1440 px), `node --test tools/tests/test-console-copy.mjs` (shipping Console VM and identity/gate hook), and unchanged selected Go component race/vet plus earlier browser fragments. Record raw final source and clean-extract receipts in evidence; these are not full native/browser/IdP qualification.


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

## 2026-11-26 — Review fixes: CI, Coraza v3.8.1, attack alerts, delivery health

CI restored (runner pinned to ubuntu-24.04, browser tests in their own job);
Coraza upgraded to v3.8.1 for 12 reachable advisories; attack alerts count
requests and real security blocks with one alert per incident; delivery
health, syslog backoff, webhook egress proxy and rate-limiter saturation
visibility. Full detail: `AI_HANDOFF.md` (2026-11-26) and `patch.md`.
Validation: go1.26.9 build/vet/test/race/real-Coraza, 18/18 gates, 26/26 copy
and 40/40 browser tests PASS.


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

Handover checkpoint: 2026-09-07 (Asia/Taipei)

This file separates **real execution**, **stub/API integration**, **ABI-only native checks**, **component benchmarks**, and **NOT_RUN release gates**. Do not promote one evidence class into another.

## Final packaged baseline

- Source artifact: `waf-proxy-vectorscan-learning-coraza37-2026-09-04.zip`
- SHA-256: `64dc3034865d20aedaa38e10af5459da844ae6f6d92960e224223ec0ed359b22`
- Size: 342,234 bytes
- Patch artifact: `waf-proxy-vectorscan-learning-coraza37-2026-09-04.patch`
- SHA-256: `a24645a911caaa986c310509103093ba0cdc5e7bdcd4801251ccadd4e17a8398`
- Size: 77,830 bytes
- Patch baseline: TLS Acceleration / modern-NGINX release line

Previous packaging verification already completed:

- ZIP integrity test: PASS
- ZIP re-extract vs source: 106 files, byte-for-byte identical, file modes identical
- patch reconstruction from TLS/modern-NGINX baseline: byte-for-byte/file-mode identical to final source
- diff hygiene: 20 expected files changed for the VectorScan/Coraza phase; unrelated TLS/AI/LB files did not drift

## Real host evidence already obtained

### TLS frontend / modern NGINX

Host evidence previously recorded:

- NGINX 1.26.3
- OpenSSL 3.5.5
- modern syntax generated as `listen ... ssl;` + `http2 on;`
- `nginx -t`: PASS with no deprecated `listen ... http2` warning
- HTTPS -> NGINX -> private Unix socket -> WAF-side endpoint smoke: PASS
- curl negotiated HTTP/2: PASS
- forged Internet-side internal forwarding/private TLS headers were overwritten/cleared: PASS
- kTLS auto detection fell back to software TLS on the available host because kernel kTLS was not available
- QAT auto detection fell back to software TLS because `qatprovider` was unavailable

This proves frontend/fallback behavior on that host. It does **not** prove real QAT hardware acceleration or active kTLS.

## Portable Coraza API-stub regression

Purpose: validate project control flow, compile compatibility with the intended Coraza API surface, Go logic, and race behavior when the real module cannot be downloaded. It is **not** real Coraza correctness evidence.

Final VectorScan/Coraza integration round:

- full repository `go test`: PASS
- `go vet ./...`: PASS
- bounded `go test -race` groups: PASS
  - root package: PASS (~14.4 s in the recorded run)
  - `internal/vectoraccel`: PASS (~1.1 s)
  - `internal/tlsfront`: PASS (~1.17 s)
  - `internal/sigupdate`: PASS (~4.6 s)
  - `cmd/wafbench`: PASS (~1.15 s)

A single all-packages race invocation exceeded the execution runner timeout; no race detector report was produced. The bounded package runs are the recorded PASS evidence.

## Native libhs ABI-only gate

Purpose: compile/link/exercise the actual CGO adapter shape without claiming real VectorScan regex behavior.

Using a local ABI-compatible libhs test library:

- vectorscan build-tag compile: PASS
- vectorscan-tag tests: PASS
- vectorscan-tag `go vet`: PASS
- vectorscan root race: PASS
- scan/close lifecycle paths compiled and ran

This gate found and caused removal of an unsafe `cgo.Handle` integer -> `unsafe.Pointer` bridge. The final adapter uses C-owned context storage carrying `uintptr_t` handle data instead.

**Evidence boundary:** this does not prove `hs_compile_multi`/`hs_scan` correctness, pattern compatibility, performance, SIMD behavior, or real libvectorscan lifecycle.

## Coraza transaction-truth integration

Implemented and covered by project tests/stub API integration:

- Learning truth source is transaction-final `tx.MatchedRules()` after `ProcessLogging()`;
- ErrorCallback remains available for existing match logging/AI/syslog but is not a Learning truth source;
- same transaction/group rule IDs are de-duplicated before Learning counters are updated;
- request-context transaction correlation replaces client/URI correlation, avoiding HTTP/2 identical-request ambiguity;
- semantic fingerprints include rule/adapter/Coraza/native version inputs and force re-Learning on drift;
- false negative or native scan failure moves the group to `FAILSAFE` and Coraza-only processing;
- no-hit skipping is permitted only for an `ACCELERATED` group and verification samples still execute full Coraza.


## 2026-09-07 Phase 0 qualification-automation evidence

A focused release-host qualification slice was added without changing WAF dataplane behavior:

- added `qualify-release-host.sh --preflight|--core` with explicit PASS / FAIL / BLOCKED semantics;
- preflight checks the installed local Go version with `GOTOOLCHAIN=local` so Go's auto-toolchain feature cannot hide an underspecified release host;
- preflight checks exact Go 1.25.0 / Coraza v3.7.0 pins, CGO compiler, `pkg-config libhs`, and real VectorScan package/operator-attested provenance;
- added `TestNativeVectorScanCompileAndScanGate` (`vectorscan && cgo`) to semantically exercise the native multi-pattern compile and scan path and expected rule IDs;
- `build.sh` now reports Go <1.25 deterministically before any module/toolchain download attempt.

Actually executed in this packaging environment:

- host: Linux 6.18.35 x86_64;
- local Go toolchain: **go1.23.2**;
- `pkg-config`: 1.8.1, but `libhs` is **not present**;
- C compiler: GCC 14.2.0;
- NGINX 1.26.3 and OpenSSL 3.5.5 are present (this does not add new TLS evidence beyond the already-recorded real smoke);
- `bash -n` over every root release shell script plus `benchmark/build.sh`: **PASS** after the change;
- `./qualify-release-host.sh --preflight`: **BLOCKED**, exit 3, for Go 1.23.2 + missing real libhs/provenance — expected behavior;
- synthetic command-shim `--preflight` control-flow test: **PRECHECK_PASS** — validates the pass branch only and is explicitly **not** real Go/VectorScan evidence;
- `GOTOOLCHAIN=local WAF_VECTORSCAN=required ./build.sh`: rejected Go 1.23.2 immediately with the explicit minimum-version message and **did not attempt** a Go 1.25/toolchain network download — expected guard behavior.

Not executed here and still **NOT_RUN**: the new native semantic gate, real Coraza v3.7.0 execution, real `realcoraza` truth gate, real libvectorscan compile/scan/race, install/upgrade/uninstall/doctor clean-VM smoke, and production CRS Learning qualification.

## Real Coraza / real VectorScan release gates

The isolated packaging environment could not obtain/run the required real Go 1.25 + Coraza v3.7.0 + libvectorscan stack. These are therefore explicitly **NOT_RUN**:

| Gate | Status |
|---|---|
| Go 1.25 runtime with project source | NOT_RUN |
| real Coraza v3.7.0 full test suite/integration | NOT_RUN |
| `realcoraza` DetectionOnly + `nolog` `MatchedRules()` truth test | NOT_RUN |
| real libvectorscan `hs_compile_multi` | NOT_RUN |
| real libvectorscan `hs_scan` | NOT_RUN |
| real CRS eligible-rule compilation coverage | NOT_RUN |
| production CRS Learning Period false-negative qualification | NOT_RUN |
| native release-host CGO race with real libvectorscan | NOT_RUN |
| real QAT hardware offload | NOT_RUN |
| active kTLS data-path verification on a kTLS-capable kernel | NOT_RUN |
| `govulncheck` against the final dependency tree | NOT_RUN |

These are mandatory truth boundaries. Do not convert the stub/ABI-only PASS results into these rows.

## Historical component benchmark evidence

These measurements are useful for regression context only; they are not end-to-end capacity claims.

### Hot path / ring / request capture

- fixed circular ring add: ~9.8 ns/op, 0 B/op, 0 allocs/op
- bounded ~60 KiB passive JSON scanner: ~35.8 us/op, ~1.3 KiB/op, 14 allocs/op

### P0-A proxy buffer

- fixed 32 KiB BufferPool operation: ~10.9 ns/op, 0 B/op, 0 allocs/op

### P0-B load balancing, 8-member pool

Recorded before -> after examples:

- round robin: ~47.4 ns / 64 B / 1 alloc -> ~20.3 ns / 0 B / 0 alloc
- least connections: ~43.0 ns -> ~15.6 ns / 0 alloc
- IP hash: ~47.2 ns -> ~12.7 ns / 0 alloc
- random: ~48.1 ns -> ~27.4 ns / 0 alloc
- old member context handoff: ~32 ns / 48 B / 1 alloc, removed

### P0-C async observation plane

- old synchronous request observation: ~2.56-2.63 us, 1664 B, 24 allocs
- optimized direct signal store: ~443-445 ns, 48 B, 3 allocs
- dataplane async enqueue: ~35-36 ns, 0 B, 0 allocs

### P0-D match logging

- old per-match JSON `slog.Warn`: ~1.42-1.51 us, 232 B, 8 allocs
- async callback-front enqueue: ~40 ns, 0 B, 0 allocs

### P2 AI lazy path

- old eager unsampled/no-match path: ~1.53 us, 848 B, 17 allocs
- final lazy unsampled/no-match path: ~174 ns, 0 B, 0 allocs
- AI blocklist lookup after atomic snapshot: ~21 ns at 8/32-way; previous mutex path was roughly 90-107 ns

### Ring sharding experiment

Rejected after measurement:

- existing ring: ~9.5-10.2 ns serial; ~26-36 ns at 8-way; ~43-49 ns at 32-way
- 16-shard prototype: ~14.6-15.1 ns serial; ~42 ns at 8-way; ~61 ns at 32-way

Conclusion: retain the simpler current ring; do not reintroduce sharding without new evidence.

## Benchmark harness

`wafbench` is already implemented with:

- deterministic backend mode;
- full HTTP/reverse-proxy mode;
- Coraza-only mode;
- L4 connect/TLS-handshake mode;
- JSON baseline output;
- compare mode;
- CPU/heap profiling;
- clean GET, clean JSON 1/16/64/256 KiB and malicious SQLi/XSS/traversal scenarios.

The technology selection decision is already VectorScan. Use `wafbench` now for production qualification, regression and sizing—not to reopen XDP vs VectorScan selection.

## Artifact Packaging Integrity Gate — 2026-09-09

A mandatory post-packaging release gate is now implemented following the mini-SIEM installer-ZIP incident in which a generated archive contained README text in place of an executable installer while the source repository and deployed data remained unaffected.

Implemented WAF controls:

- `RELEASE_PROCESS.md` — canonical release-artifact integrity policy and evidence boundary;
- `DEVELOPMENT.md` / `TESTING.md` — cross-cutting engineering and test-policy summaries;
- `build-release-artifact.sh` — clean staging, per-artifact `RELEASE_MANIFEST.txt`, deterministic ZIP construction, mandatory post-build verification;
- `verify-release-artifact.sh` — ZIP CRC/path/symlink checks, required-file checks, critical-script size/shebang/mode/syntax validation, complete source-to-package SHA-256 and mode comparison, manifest file-set/hash verification.

Evidence from this stage is recorded only after execution against the newly generated artifact. Artifact-integrity PASS proves delivery-byte/mode fidelity and implemented package checks; it does not prove any still-`NOT_RUN` real Coraza, real VectorScan, production CRS Learning, QAT, kTLS or target-host qualification gate.

### Artifact-gate execution evidence

Actually executed on 2026-09-09 in the packaging environment:

- `bash -n` across all root release shell scripts plus `benchmark/build.sh`: **PASS** after adding the artifact-gate scripts.
- normal complete-source package created by `build-release-artifact.sh`: **PASS** through clean re-extraction and `verify-release-artifact.sh`.
- extracted package/source equality: **PASS**, 117 packaged source files compared by SHA-256 and Unix mode; `RELEASE_MANIFEST.txt` verified independently as generated artifact metadata.
- tamper simulation replacing extracted `install.sh` bytes with `README.md` content: **REJECTED as expected** (`unexpected shell shebang: install.sh`).
- path-traversal simulation containing `../escape.txt`: **REJECTED as expected** (`unsafe archive path`).

A verifier implementation issue was found during this stage: Python `zipfile.extractall()` does not restore Unix executable modes automatically. The verifier was corrected to reapply the ZIP entry's stored Unix mode from `external_attr` before checking extracted permissions. This is a verifier behavior correction, not WAF dataplane behavior.

Real Go 1.25/Coraza v3.7.0, real libvectorscan, CRS Learning, QAT and active-kTLS qualification remain unchanged and **NOT_RUN** where previously recorded.

Patch reconstruction also caught a release-process defect during this stage: the first baseline-relative `git diff --binary` omitted five newly created untracked files. The reconstruction comparison failed with those five files missing. Patch generation was corrected by intent-adding new paths (`git add -N .`) before diff generation; the corrected patch then reconstructed all 117 source files byte-for-byte and mode-for-mode. The failed first reconstruction is not counted as PASS evidence; only the corrected reconstruction is.

## 2026-09-10 Debug Evidence / Phase 1 Qualification Update

Implemented test coverage:

- Debug evidence bounded capture lifecycle: ADDED
- Debug evidence export lifecycle: ADDED

Not run:

- Real Go 1.25 + Coraza v3.7.0 execution
- Real libvectorscan hs_compile_multi/hs_scan
- Production CRS Learning Period qualification
- Production traffic debug capture qualification

## 2026-09-10 Debug Evidence integration update

Implemented source-level gates:
- transaction-final MatchedRules evidence path: ADDED
- candidate coverage comparison: ADDED
- false-negative zero gate helper: ADDED
- debug masking/export foundation: ADDED

Execution boundary:
- Full Go regression: NOT_RUN (toolchain prerequisite unchanged)
- Real Coraza: NOT_RUN
- Real VectorScan: NOT_RUN

## 2026-09-10 Supportability Slice

Added source-level qualification helpers and debug evidence bundle foundation.
Execution of real Go 1.25 dependency gates remains NOT_RUN in this environment.

## 2026-09-13 — Debug/supportability + Phase 1 runner evidence

### Source implementation completed

- request/response/TLS/proxy-LB evidence is correlated by one server-generated debug transaction ID;
- final Coraza truth is read from `tx.MatchedRules()` after `ProcessLogging()` and captured even when VectorScan has no observation;
- VectorScan evidence distinguishes `observed:false` from an observed zero-FN result;
- debug storage is site/tenant scoped, count/TTL bounded, periodically cleaned and sanitized before export;
- debug capture start/stop/export is audited; evidence listing/export requires reviewer-or-higher and capture control requires operator-or-higher;
- `wafctl` doctor/debug/support commands and admin endpoints are implemented;
- support bundles include sanitized config/status/metrics, bounded logs when available, dependency evidence, SPDX-formatted SBOM evidence, manifest and SHA-256 list;
- `cmd/wafqualify` + `run-phase1-qualification.sh` implement real native-VectorScan vs real-Coraza differential replay with a hard zero-false-negative gate and minimum eligible-match evidence requirement.

### Actually executed on the packaging host

Host prerequisites observed during this run:

- local Go: **go1.23.2 linux/amd64**;
- `pkg-config`: available, but `libhs`/VectorScan: **not resolvable**;
- Phase 0 preflight also observed NGINX 1.26.3 and OpenSSL 3.5.5; this is inventory, not new kTLS/QAT evidence.

Executed gates:

| Gate | Result | Evidence boundary |
|---|---|---|
| `bash -n` all root release scripts | PASS | shell syntax only |
| `GO111MODULE=off GOTOOLCHAIN=local go test ./cmd/wafctl` | PASS | stdlib-only CLI masking/bundle unit tests |
| standalone `wafctl` build + `wafctl version` | PASS | CLI compile/smoke only |
| `GOTOOLCHAIN=local go test ./...` | BLOCKED/NOT_RUN | Go 1.23.2 rejected because module requires Go >=1.25 |
| `./qualify-release-host.sh --preflight` | BLOCKED, exit 3 | missing Go >=1.25 and real libhs/provenance |
| `./run-phase1-qualification.sh --rules ./coraza.conf` | BLOCKED, exit 3 | real libhs unavailable; no corpus qualification executed |

The new root debug tests and VectorScan qualification tests are present in source but cannot be counted as executed repository tests on this host because the module-level Go 1.25 prerequisite prevents the root/package build.

### Still NOT_RUN / mandatory live gates

- real Go 1.25 full repository regression/vet/race for this exact source baseline;
- real Coraza v3.7.0 `realcoraza` DetectionOnly+nolog truth gate;
- real libvectorscan `hs_compile_multi`/`hs_scan` semantic and race gates;
- real Phase 1 corpus differential with representative production CRS/traffic;
- production Learning Period qualification with observed false negatives = 0;
- live installed `wafctl doctor`, bounded debug capture/export and support-bundle smoke;
- production privacy review of captured/exported diagnostics;
- `govulncheck` and independent full SBOM/release-host dependency vulnerability evidence;
- real QAT and active-kTLS qualification where applicable.

### 2026-09-13 packaging rehearsal

After source/doc synchronization, `build-release-artifact.sh` was exercised before the final delivery build. Its clean extraction/verifier returned `ARTIFACT_INTEGRITY_PASS files=131`, proving the current packaging path preserves the staged source byte hashes and Unix modes and verifies the generated release manifest. The final delivery ZIP is rebuilt after this ledger entry and must repeat the same gate; its final checksum is external release metadata and is intentionally not self-embedded here.


## Phase 2 implementation update (2026-09-13)

Implemented qualification corpus schema foundation and differential false-negative gate helpers. Full runtime qualification remains deferred until real Go 1.25, Coraza v3.7.0 execution and libvectorscan are available.

## Phase 2 Slice B

Status: IMPLEMENTED_TESTING_DEFERRED

Added lifecycle/audit/CLI implementation. Full tests, race, vet, real Coraza, real libvectorscan and artifact release gates are deferred to final validation stage.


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

## Phase 2 Coverage Expansion Slice B

Status: IMPLEMENTED_TESTING_DEFERRED

Added CRS capability parsing/analyzer foundation. Runtime CRS corpus qualification remains deferred.

## 2026-09-14 — Phase 2 Coverage Expansion Slice C

Implemented but broad testing is deferred per the owner's test-last workflow.

Added source-level validation targets (not yet promoted to PASS evidence):

- deterministic CRS ruleset ingestion from directory or config entrypoint;
- recursive Include / IncludeOptional handling and duplicate rule-ID detection;
- normalized SecRule metadata extraction and capability inventory;
- Coverage Report v2 generation;
- `wafctl coverage analyze` CLI integration;
- analyzer/runtime-classifier parity hardening.

Important correction from the earlier Slice A/B model: the coverage analyzer now reflects the runtime's actual conservative scope. Bare `REQUEST_HEADERS` and `uppercase` are **not** reported eligible because the current VectorScan dataplane supports fixed-name `REQUEST_HEADERS:<name>` and lowercase only. This avoids optimistic coverage reporting.

Current truth boundary: real Go 1.25 full regression, real Coraza v3.7 execution, real libvectorscan scan/compile, representative CRS coverage qualification and Phase 1 zero-FN evidence remain NOT_RUN until final validation on a suitable host.

Slice C validation actually executed on the packaging host (2026-09-14):

- root release shell `bash -n` including `benchmark/build.sh`: **PASS**;
- canonical `GOTOOLCHAIN=local go test ./internal/coverage/...`, `./cmd/wafctl`, and `./...`: **BLOCKED before test execution** because installed Go is 1.23.2 while `go.mod` requires Go >=1.25.0;
- real `pkg-config libhs`: **BLOCKED / unavailable**;
- isolated source-compatibility compile/test check using a temporary Go 1.23 module containing only `internal/coverage/...` and `cmd/wafctl`: **PASS**; this is a syntax/logic regression aid only, not canonical Go 1.25/Coraza qualification evidence;
- isolated `go vet` for the same coverage/wafctl subset: **PASS**;
- `wafctl coverage analyze` synthetic ruleset smoke with Include expansion: **PASS**; 5 rules -> 2 eligible, 3 Coraza-only, 0 unsupported, with expected ARGS/multi-selector/uppercase rejection reasons;
- representative real OWASP CRS inventory/coverage run: **NOT_RUN**;
- real Coraza/libvectorscan Phase 0/1 gates: **NOT_RUN/BLOCKED** by host prerequisites.

Artifact-integrity correction discovered during Slice C packaging: the supplied Slice B ZIP stored release/install shell scripts as mode `0644`, so the release builder was not directly executable and the prior claimed executable-mode PASS could not be reproduced from that artifact. Slice C restores the documented executable scripts to `0755`; final ZIP verification and patch reconstruction must prove those modes are preserved. This is treated as a baseline packaging defect, not ignored.

Final Slice C packaging gate (after implementation):

- `build-release-artifact.sh` clean staging/re-extraction verifier: **PASS** (`ARTIFACT_INTEGRITY_PASS`, 152 packaged source files before generated manifest);
- source/package SHA-256 equality: **PASS**;
- source/package Unix mode equality: **PASS**, including restored `0755` release/install scripts;
- generated release manifest file-set/hash verification: **PASS**;
- baseline-relative binary patch reconstruction from the supplied Slice B ZIP: **PASS**, working source bytes and modes identical after apply.

## 2026-09-14 — Phase 3 Release Hardening Implementation

Status at the pre-repair Phase 3 checkpoint: **QUALIFICATION_REQUIRED**.

At this pre-repair checkpoint, implemented gates existed for deterministic source packaging, release provenance, SPDX/CycloneDX SBOMs, govulncheck evidence, archive hardening, negative mutation testing, reproducibility and optional detached minisign signing. Artifact-identity and evidence-binding gaps identified later are superseded by the Truth-Boundary Repair section below.

Final execution evidence for this Phase 3 source slice must be recorded after the concentrated validation run. Until then, govulncheck, real Coraza, real VectorScan, representative production CRS and organizational signing remain **NOT_RUN / NOT_CONFIGURED** unless explicitly proven by that run.

### Phase 3 concentrated validation evidence — 2026-09-14

Executed on the packaging host:

- root/benchmark release shell `bash -n`: **PASS**.
- `tools/release_evidence.py` Python compile: **PASS**.
- `release-security-scan.sh --mode auto`: **NOT_RUN**, exit 3, because `govulncheck` is unavailable. This is not vulnerability-scan PASS evidence.
- deterministic complete-source packaging + independent extraction verification: **PASS** (`ARTIFACT_INTEGRITY_PASS`).
- negative artifact rejection: **PASS** for traversal, secret-like `.env`, symlink, duplicate ZIP entry, executable-mode loss and installer-content replacement.
- fixed-epoch two-build reproducibility: **PASS**; two independently produced source ZIPs were byte-identical.
- canonical `GOTOOLCHAIN=local go test ./...`: **BLOCKED** because local Go is 1.23.2 while `go.mod` requires 1.25.0.
- `qualify-release-host.sh --preflight`: **BLOCKED**, exit 3: Go 1.23.2, no `pkg-config libhs`, and no established real VectorScan provenance. NGINX 1.26.3 and OpenSSL 3.5.5 were detected.
- `GOTOOLCHAIN=local WAF_VECTORSCAN=required ./build.sh`: **BLOCKED** before build because Go >=1.25.0 is required.
- real Coraza v3.7 transaction truth gate: **NOT_RUN**.
- real libvectorscan `hs_compile_multi` / `hs_scan`: **NOT_RUN**.
- representative production CRS differential / zero-FN Phase 1 qualification: **NOT_RUN**.
- detached release signing: **NOT_CONFIGURED** because no approved organizational minisign key/process was supplied; no signing key was generated or bundled.

Conclusion: Phase 3 release-hardening implementation and portable source-artifact gates are **PASS**, but the overall product remains **QUALIFICATION_REQUIRED** for unavailable runtime/security gates. Do not call this a production-qualified VectorScan release.
- Historical pre-repair check: `--variant native-vectorscan` was rejected when real `pkg-config libhs` provenance was absent. The repaired source-archive builder now rejects binary identities categorically because it only emits `SOURCE_ARCHIVE`.

## 2026-09-14 — Phase 3 Truth-Boundary Repair validation

Status: **QUALIFICATION_REQUIRED**. The repair gates below are source/artifact evidence only; they do not qualify real Coraza/libvectorscan behavior.

Executed on the packaging host:

- shared `internal/capability`, `internal/coverage/...`, `internal/vectoraccel`, and `cmd/wafctl` source-compatibility tests in an isolated Go 1.23 stdlib-only harness: **PASS**;
- isolated `go vet` for the same repair surface: **PASS**;
- classifier parity regression covers the previously divergent fixed-header punctuation, empty regex, implicit phase, exact chain action, negation, multi-selector and unsupported-transform cases: **PASS**;
- `IncludeOptional` coverage/runtime parity and dynamic mandatory-Include fail-closed behavior: **PASS**;
- canonical `GOTOOLCHAIN=local go test ./...`: **BLOCKED before execution** because this host is Go 1.23.2 while `go.mod` requires Go 1.25.0;
- `qualify-release-host.sh --preflight`: **BLOCKED**, exit 3 (Go 1.23.2, no real `pkg-config libhs`, no established real VectorScan provenance); NGINX 1.26.3 and OpenSSL 3.5.5 detected;
- `release-security-scan.sh --mode auto`: **NOT_RUN**, exit 3 because `govulncheck` is unavailable; the emitted evidence is nevertheless schema-valid and source-manifest-bound, and is not PASS evidence;
- deterministic source artifact + repaired `verify-release-artifact.sh`: **PASS** on the validation build, including exact SOURCE_MANIFEST/RELEASE_MANIFEST completeness, schema-v2 `SOURCE_ARCHIVE` identity, provenance cross-digests, govuln source binding, and SPDX/CycloneDX dependency parity with `go.mod`;
- truth-boundary/archive negative mutations: **12/12 rejected**: traversal, secret-like file, symlink, duplicate entry, executable-mode loss, installer replacement, release-manifest omission, source-manifest omission with companion rehashing, forged govuln PASS, source→binary artifact-type relabel, provenance/source mismatch, and SBOM dependency drift;
- standalone fabricated external govuln JSON (`{"status":"PASS"}`) supplied to the builder: **REJECTED** for missing required evidence identity/source-binding fields;
- `build-release-artifact.sh --variant native-vectorscan`: **REJECTED** because the source ZIP builder may emit only `SOURCE_ARCHIVE`; binary identity belongs to actual binary build provenance;
- detached signature verification without installed minisign: shell verifier and `wafctl release verify-signature` both return **NOT_CONFIGURED / exit 3**, not VALID;
- fixed-epoch reproducibility initially **FAILED** after the repair because release evidence ran plain `go version`, which attempted an automatic Go 1.25 download and captured an ephemeral UDP source port in the error text. This was treated as a real release defect. `tools/release_evidence.py` now forces `GOTOOLCHAIN=local` for Go version evidence; the repeated fixed-epoch double build then **PASSed byte-for-byte**.

Still **NOT_RUN / BLOCKED**: real Go 1.25 full suite, real Coraza v3.7 transaction truth gate, real libvectorscan `hs_compile_multi`/`hs_scan`, representative production CRS Phase 1 differential/zero-FN qualification, and real organizational minisign signing/verification with an approved key.

The final delivery artifact is rebuilt after this ledger update and must repeat the artifact verifier, negative truth-boundary gates, reproducibility gate, and baseline-relative patch reconstruction. Its final SHA-256 is external delivery metadata and is intentionally not self-embedded here.

## Phase 4 Slice A

Completed source-level changes:
- ClientIdentityDecision model
- debug evidence field
- wafctl proxy identity show

Remaining validation:
- full Go qualification
- runtime proxy deployment tests
- complete audit event pipeline validation


Phase 4 Slice A follow-up: added client identity audit event model constants CLIENT_IDENTITY_RESOLVED and CLIENT_IDENTITY_HEADER_REJECTED.

## Phase 4 Slice B Validation

Status: `IMPLEMENTED_TESTING_DEFERRED`.

Executed on the corrected source:
- five deterministic L7 unit tests PASS, including continuous refill, site scoping, bounded state, and downstream-panic active-slot release;
- isolated `go test -race -run TestL7Abuse` PASS;
- local 5-worker parallel control-path benchmark: corrected sharded limiter 162.5–179.7 ns/op versus 330.6–337.3 ns/op for the previous global-mutex fixed-window implementation; this is not end-to-end proxy throughput evidence;
- root source-shape gate PASS; temporary dependency-stub whole-repository `go build ./...` and all test-binary compilation PASS.

Not Run / not promoted:
- canonical Go 1.25 real-dependency full `go test ./...` and race suite;
- production proxy traffic/load qualification;
- TLS handshake-rate enforcement qualification (enforcement is not implemented yet).

## Phase 4 Slice C Roadmap Preparation

Status:
PLANNED

No implementation tests executed.

Not Run:
- CIDR policy functional tests
- policy persistence tests
- enforcement integration tests


## Phase 4 Slice C CIDR Policy
- Source implementation: added
- go test ./...: NOT_RUN/BLOCKED (Go 1.25 toolchain download unavailable)

## Phase 4 Slice D
Status: IMPLEMENTED_TESTING_DEFERRED
Runtime qualification remains separate.


## Phase 4 Slice E — Persistent Security State

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented foundation: security state models and in-memory persistence abstraction. Production database durability, HA replication, retention tuning, and external integrations remain deferred.


## Phase 4 Slice F PKI Hardening
- Source changes added.
- Runtime PKI qualification remains NOT_RUN.
- Production CA/CRL infrastructure validation remains deferred.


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


## Phase 5 Slice D

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented source foundation only. NOT_RUN: SOC production workflow, SIEM ingestion, large-scale event search.


## Phase 5 Slice E — Reliability Qualification

Status: IMPLEMENTED_TESTING_DEFERRED

Added reliability qualification model. Execution gates remain NOT_RUN:
- CRS failure injection
- CRL outage validation
- storage failure behavior
- restart recovery
- resource exhaustion testing

## Phase 5 Slice F — Performance Certification

Status: **IMPLEMENTED_TESTING_DEFERRED**.

### Executed PASS evidence

- `gofmt` completed for the new/modified `cmd/wafbench` Go files.
- Isolated standard-library-only Go 1.23 harness for `cmd/wafbench` certification logic: **6 tests PASS**:
  - missing approved target preserves final `NOT_RUN`;
  - explicit target can PASS only with executed comparable evidence;
  - VectorScan benchmark evidence without real zero-FN qualification is BLOCKED;
  - real-format zero-FN PASS evidence permits VectorScan target evaluation;
  - mismatched system identity blocks comparison;
  - mismatched run shape blocks comparison;
  - regression-delta calculation is covered in the same focused suite.
- Repaired canonical `qualification/vectorscan` package: **3 tests PASS** (`ZeroFalseNegative`, false-negative detection, lifecycle transition) in isolated Go 1.23 standard-library-only mode.

The focused tests are source-level regression evidence only. They are not end-to-end performance qualification.

### BLOCKED

- canonical `go test ./...` / `go test ./cmd/wafbench` under the repository's pinned Go 1.25.0 toolchain: packaging host has Go 1.23.2 and cannot reach the Go toolchain download endpoint;
- real Coraza/CRS + VectorScan runtime qualification remains subject to Phase 0/1 release-host gates.

### NOT_RUN

- reverse-proxy-only full TLS benchmark;
- Coraza + production/representative CRS full TLS benchmark;
- validated VectorScan-assisted full TLS benchmark;
- owner-approved Small/Medium/Large/High-Throughput target certification;
- production hardware RPS/Gbps/p95/p99/CPU/RSS certification;
- release-to-release performance regression on a qualified performance host.

`qualification/performance/performance-certification-NOT_RUN.json` intentionally carries no measured throughput values and is not a certification PASS.

### Slice F packaging-mode regression repair

- Initial invocation of `build-release-artifact.sh`: **FAIL/BLOCKED BEFORE PACKAGING** with `Permission denied` because the supplied Slice E baseline stored release tooling as `0644`.
- Restored verifier-required shell/Python release tooling to `0755`: **PASS** mode inspection.
- This initial failure is retained as evidence; it is not counted as an Artifact Integrity PASS. Final artifact verification is performed only after the mode repair.

## 2026-09-16 — Phase 5 Slice G External HSM / PKCS#11

Implementation status: **IMPLEMENTED_TESTING_DEFERRED**.

Actually executed on this packaging host after the final Slice G source changes:

- isolated `internal/hsm`, `CGO_ENABLED=0` stub path: **7/7 PASS**;
- isolated `internal/hsm`, `CGO_ENABLED=1 -tags pkcs11` native-tag path: **7/7 PASS**;
- isolated root HSM/WAF config integration: **5/5 PASS**;
- `cmd/hsmqualify` `CGO_ENABLED=1 -tags pkcs11` build: **PASS**;
- invalid HSM qualification-class rejection: **PASS**;
- deliberate qualifier failure-report secret/module/certificate-path redaction assertion: **PASS**;
- `gofmt` on Slice G Go files: **PASS**;
- all shipped shell scripts `bash -n`: **PASS**;
- `config.sample.json` and both checked-in HSM qualification placeholders JSON parse: **PASS**;
- release Python helpers `py_compile`: **PASS**.

Focused tests cover:

- real in-memory TLS handshake through a supplied `crypto.Signer`;
- forced HSM signing failure -> TLS handshake failure;
- certificate/HSM key mismatch rejection and signer close;
- inline PIN rejection and protected file-secret rules;
- exact session/login/key lookup/sign/health/close lifecycle through the native-interface fixture;
- audit schema restricted to exactly `provider`, `slot`, `key_reference`, `operation`, and `result`;
- filesystem-key fallback rejection;
- external TLS-frontend fallback rejection for HSM-backed sites;
- HSM secret-reference redaction/preservation without mutating live config.

Not executed / not promoted:

- SoftHSM runtime qualification: **NOT_RUN** — `softhsm2-util`, `pkcs11-tool`, and a SoftHSM module were not present on this host;
- real vendor HSM qualification: **NOT_RUN** — no real vendor hardware/service/module/token was available;
- canonical repository-wide Go 1.25 suite: **BLOCKED** — installed Go is 1.23.2 and `GOTOOLCHAIN=local` reports `go.mod requires go >= 1.25.0`; network/toolchain retrieval is unavailable in this environment;
- no mock/native-fixture/SoftHSM result is counted as real vendor HSM qualification.

The source-level PASS evidence above proves implementation behavior within the isolated harness only. It is not a production HSM qualification.

### Slice G source/artifact delivery gates

Executed after the source implementation tests above:

- baseline-relative patch reconstruction from the supplied Phase 5 Slice F source: **PASS**, 215 files byte-for-byte and Unix-mode identical;
- project `build-release-artifact.sh` + mandatory clean-extraction verifier: **PASS**, `ARTIFACT_INTEGRITY_PASS source_files=209 packaged_files=215`;
- independent `verify-release-artifact.sh` rerun: **PASS**;
- clean-extracted final ZIP `internal/hsm` smoke in isolated local harness, stub and native `pkcs11` tag paths: **PASS**;
- fixed-epoch reproducible source release double-build check: **PASS**;
- artifact mutation rejection: **12/12 PASS across segmented execution** (`traversal`, `secret`, `symlink`, `duplicate`, executable `mode`, installer `replace`, release-manifest omission, source-manifest omission, evidence forgery, artifact-type forgery, provenance mismatch, SBOM drift). The all-in-one runner was twice externally timed out after the first ten cases, so the final two cases were rerun explicitly rather than treating the timed-out invocation as a PASS;
- detached producer signature: **NOT_CONFIGURED**.

These packaging/integrity gates do not upgrade SoftHSM, real vendor HSM, Go 1.25, Coraza or VectorScan runtime qualification.

## 2026-09-16 — Enterprise Linux Distribution Packaging Slice A

Executed on the packaging host:

- shell syntax for DEB build/verify/test and maintainer scripts: **PASS**;
- deterministic fixture `.deb` build using `dpkg-deb`: **PASS**;
- same fixture build repeated with the same `SOURCE_DATE_EPOCH`: **PASS**, identical SHA-256 `98eba11bd319ac8df190abee8d323250e26645d847a04c3227e526dc6f958564`;
- extracted package required-file/layout check: **PASS**;
- dpkg conffile declaration check: **PASS**;
- admin secret absent from archive: **PASS**;
- maintainer scripts contain no `curl`/`wget`/`apt`/`dnf`/`yum`/`git clone` fetch path: **PASS**;
- systemd package units use `/usr/bin` and main unit contains `StateDirectory=waf-proxy`: **PASS**;
- native VectorScan fixture without explicit target distribution runtime dependency: **PASS (correctly rejected)**.

Deferred/blocked:

- production `.deb` from canonical Go 1.25 binaries: **BLOCKED** on this host;
- clean Debian 12 package install/start: **NOT_RUN**;
- clean Ubuntu 22.04 package install/start: **NOT_RUN**;
- clean Ubuntu 24.04 package install/start: **NOT_RUN**;
- upgrade/rollback qualification: **NOT_RUN / reserved for Distribution Slice C**;
- clean-host distro qualification: **NOT_RUN / reserved for Distribution Slice D**.

The fixture `.deb` is not a production artifact and is not runtime qualification evidence.


## 2026-09-16 — Enterprise Linux Distribution Packaging Slice B

Executed on the packaging host:

- RPM source/spec invariant validator: **PASS**;
- RPM lifecycle network-fetch / SELinux-weakening negative policy: **PASS**;
- RPM/DEB package shell syntax: **PASS**;
- RPM validator Python compile: **PASS**;
- release source-artifact verifier syntax after RPM critical-file integration: **PASS**.

Blocked/deferred:

- fixture RPM build using `rpmbuild`: **BLOCKED** (`rpmbuild`, `rpm`, `rpm2cpio` absent on this Debian 13 host);
- fixture RPM repeated-byte reproducibility and extracted RPM verifier: **BLOCKED** by the same missing toolchain;
- production RPM from canonical Go 1.25 binaries: **BLOCKED**;
- `go test -run TestReleaseScriptsAreLFAndBashSyntaxClean .`: **BLOCKED**, Go attempted to fetch toolchain 1.25 and network/DNS failed;
- clean RHEL 9 / Rocky 9 / AlmaLinux 9 / Oracle Linux 9 install/start/traffic qualification: **NOT_RUN**;
- SELinux enforcing runtime qualification: **NOT_RUN / Slice D**;
- upgrade/rollback plus `.rpmnew/.rpmsave` behavior: **NOT_RUN / Slice C**.

Source-level PASS is not RPM runtime/package-manager qualification evidence.

Slice B source-delivery gates executed after implementation:

- baseline-relative patch reconstruction from the supplied Slice A complete source ZIP: **PASS**, 238 files byte-for-byte with identical Unix modes;
- complete-source Artifact Integrity Gate: **PASS**, 232 source files / 238 packaged files in the pre-final documentation build;
- fixed-epoch source-release reproducibility: **PASS**;
- clean-extracted source ZIP RPM source-policy test: **PASS**;
- release artifact negative mutations: **12/12 PASS across segmented execution** (`traversal`, `secret`, `symlink`, `duplicate`, executable `mode`, installer `replace`, release-manifest omission, source-manifest omission, evidence forgery, artifact-type forgery, provenance mismatch, SBOM drift). A combined invocation exceeded the external time limit after nine completed cases; the remaining cases were executed individually rather than treating the timed-out process as a PASS;
- detached producer signature: **NOT_CONFIGURED**.

These are source/artifact integrity results only. Actual `.rpm` construction and RHEL-family transactions remain BLOCKED/NOT_RUN as recorded above.


## 2026-09-16 — Enterprise Linux Distribution Packaging Slice C

Executed:

- `packaging/qualification/tests/test_package_lifecycle.py`: **7 PASS / 0 FAIL**.
- `packaging/qualification/tests/test-qualification-source.sh`: **PASS**.
- `packaging/rpm/tests/test-rpm-source.sh`: **PASS** after adding the qualification-only failpoint guard.
- `packaging/deb/tests/test-deb-packaging.sh`: **PASS**; inherited Slice A fixture mechanics remain intact.
- DEB lifecycle fixture build N/N+1/intentional-failure: **PASS**.
- fixed-epoch DEB lifecycle fixture reproducibility: **PASS**, all three package SHA-256 values matched across two builds.
- DEB lifecycle preflight: **PASS**; package metadata bound and all three operator config defaults differ between N and N+1.

Not executed / blocked:

- real DEB package-manager lifecycle transaction: **NOT_RUN** on this shared build host; no claim of `.dpkg-dist` runtime evidence yet.
- RPM lifecycle fixture build: **BLOCKED** (`rpmbuild`, `rpm`, `rpm2cpio` unavailable).
- real RPM lifecycle transaction: **NOT_RUN**.
- production Go 1.25 package lifecycle qualification: **NOT_RUN/BLOCKED** pending qualified release artifacts/hosts.
- clean-host distro matrix: **NOT_RUN**, reserved for Slice D.
- canonical repository test with `GOTOOLCHAIN=local`: **BLOCKED** (`go.mod` requires Go >=1.25.0; installed local toolchain is Go 1.23.2). An implicit Go 1.25 download attempt also failed because this environment cannot resolve/reach `proxy.golang.org`; this is not counted as a test PASS.

Truth boundary: fixture/preflight PASS does not equal a real upgrade/rollback
PASS. The generated admin secret is compared only in memory; lifecycle evidence
contains no secret value or secret fingerprint.


Slice C source-release candidate gates executed after source freeze:

- baseline-relative patch reconstruction: **PASS**, 247 files byte/mode identical;
- complete-source Artifact Integrity: **PASS**, 241 source files / 247 packaged files;
- fixed-epoch complete-source double build: **PASS**;
- release artifact negative mutation rejection: **12/12 PASS** across segmented execution;
- clean-extracted ZIP lifecycle source test: **PASS**;
- clean-extracted ZIP DEB N/N+1/failure fixture build + non-mutating lifecycle preflight: **PASS**;
- qualification script/file executable modes preserved as `0755`: **PASS**;
- detached producer signature: **NOT_CONFIGURED**.

These source-release gates prove complete/reconstructable delivery and truth-boundary enforcement. They do not change the real DEB/RPM transaction `NOT_RUN/BLOCKED` states above.

## 2026-09-16 — Enterprise Linux Distribution Packaging Slice D

Executed on the packaging host:

- `packaging/cleanhost/tests/test_clean_host_qualify.py`: **7 PASS / 0 FAIL**;
- `packaging/cleanhost/tests/test-clean-host-source.sh`: **PASS**;
- shell/Python syntax for the new clean-host runner/tests: **PASS**;
- exact current-host platform guard: **PASS (correctly BLOCKED)** because the
  host is Debian 13, not Debian 12/Ubuntu 22.04/24.04 or a supported RHEL-family
  9 target.

Truth boundary / not executed:

- Debian 12 clean-host install/start/auth/traffic/upgrade/remove: **NOT_RUN**;
- Ubuntu 22.04 clean-host qualification: **NOT_RUN**;
- Ubuntu 24.04 clean-host qualification: **NOT_RUN**;
- RHEL 9 clean-host + SELinux Enforcing qualification: **NOT_RUN**;
- Rocky Linux 9 clean-host + SELinux Enforcing qualification: **NOT_RUN**;
- AlmaLinux 9 clean-host + SELinux Enforcing qualification: **NOT_RUN**;
- Oracle Linux 9 clean-host + SELinux Enforcing qualification: **NOT_RUN**.

A source/preflight PASS is not distro acceptance. Real PASS requires dedicated
clean-host native package transactions and actual systemd/admin/proxy traffic.

Slice D inherited/regression checks on this host:

- Slice C package-lifecycle source/security gate: **PASS**;
- RPM source/security policy gate: **PASS**;
- DEB fixture/package regression: **PASS**;
- clean-host JSON placeholder/schema parse: **PASS**;
- complete-source release verifier/build-script shell syntax: **PASS**;
- repository shipped-script Go regression with `GOTOOLCHAIN=local`: **BLOCKED** because installed Go is 1.23.2 while `go.mod` requires >=1.25.0.

Git metadata is not included in the supplied complete-source ZIP, so no branch,
remote synchronization, commit or push was possible in this packaging workspace.

Slice D source-release gates executed after the initial source freeze:

- baseline-relative patch reconstruction: **PASS**, 261 files byte-for-byte with identical Unix modes;
- complete-source Artifact Integrity: **PASS**, 255 source files / 261 packaged files;
- fixed-epoch complete-source double build: **PASS**, byte-identical ZIP;
- clean-extracted ZIP clean-host source/unit gate: **PASS (7/7)**;
- clean-extracted ZIP Slice C lifecycle source gate: **PASS**;
- clean-extracted ZIP RPM source gate: **PASS**;
- release artifact negative mutation rejection: **12/12 PASS across segmented execution**. Combined batches exceeded the external command time limit during later cases, so unfinished mutation types were rerun individually rather than treating timeout as PASS;
- detached producer signature: **NOT_CONFIGURED**.

These are source/artifact-integrity gates. They do not promote any of the seven
real clean-host distro rows from NOT_RUN.

## 2026-09-16 — Project-local package builder utility

Executed on the current packaging host:

- `python3 tools/tests/test_waf_package_builder.py`: **9/9 PASS**.
- `bash tools/tests/test-waf-package-source.sh`: **PASS** (`WAF_PACKAGE_TOOL_SOURCE_PASS`).
- Python compile/shell syntax/CLI help contract: **PASS** as part of the source gate.
- `./waf-package doctor --format deb`: **BLOCKED as designed** because the selected host toolchain is Go 1.23.2 while `go.mod` requires Go 1.25.0. This verifies fail-closed minimum-Go behavior; it is not a package qualification PASS.

Not run on this shared host:

- real canonical DEB build through `./waf-package deb`: **BLOCKED** pending Go 1.25+ and complete Go module availability;
- real canonical RPM build through `./waf-package rpm`: **BLOCKED** pending Go 1.25+ plus `rpmbuild`, `rpm`, `rpm2cpio`, and `cpio`;
- real DEB/RPM byte reproducibility and clean-host lifecycle qualification remain governed by the existing distribution gates.

### Package-builder inherited regression evidence

Additional executed regression after final CLI/offline-policy hardening:

- `packaging/deb/tests/test-deb-packaging.sh`: **PASS**, deterministic fixture SHA-256 `d02087b0ba1b63b2cd8dfb0bb0dbbbe074b686a5c849073f3b184b7b710473d3`.
- `packaging/rpm/tests/test-rpm-source.sh`: **PASS** (`RPM_SOURCE_VALIDATE_PASS`, network-policy PASS).
- `packaging/qualification/tests/test-qualification-source.sh`: **PASS**.
- `packaging/cleanhost/tests/test-clean-host-source.sh`: **PASS**.

The package utility remains source-qualified only on this host; no real WAF DEB/RPM was produced because the canonical Go 1.25+ build prerequisite is not available here.

### Package-builder source baseline reconstruction

Baseline-relative reconstruction from the prior Slice D complete source archive:
**PASS — 261 comparable source files, byte-for-byte equality and Unix-mode equality; `git diff --check` PASS**.

### Package-builder complete-source artifact gates

Executed on the package-builder candidate complete-source artifact:

- Artifact Integrity Gate: **PASS — 261 source / 267 packaged files**.
- fixed-epoch identical rebuild: **PASS — byte-identical SHA-256**.
- clean extraction + package-tool source gate: **PASS — 9/9 unit tests + source contract**.
- clean extraction + RPM source/security gate: **PASS**.
- release artifact negative mutations: **12/12 rejected PASS**, executed in segmented batches after the combined runner exceeded the tool timeout; only completed rejection evidence is counted.

These gates validate the complete source delivery and do not promote real DEB/RPM package execution from BLOCKED/NOT_RUN.

## 2026-09-17 — Root build integrity repair

Status: **IMPLEMENTED_TESTING_DEFERRED**

Executed on the repair worktree:
- known-good `go.mod` blob parity: PASS (`7654301be21e6297f0260ae52c7fc626c69aa3ea`);
- known-good `go.sum` blob parity: PASS (`7b2ad1b80bc911967ba389bc87c93e7a58ba764c`);
- known-good CRL companion `pki.go` blob parity: PASS (`9a7422111bc0e8ac8b31227024b8c070788242b5`);
- stale debug selectors / zero-argument `Store.List()` source scan: PASS (none);
- CRL store required field/integration cross-reference: PASS;
- TLS helper definition/call cross-reference: PASS;
- required Coraza v3.7.0 indirect dependency presence: PASS;
- `gofmt` on touched Go files: PASS;
- CI workflow contains tidy/build/test/race gates: PASS;
- shell syntax for existing release verifier/builder: PASS.

Not executed:
- `go mod tidy -diff` with Go 1.25: BLOCKED (host Go 1.23.2; toolchain/network unavailable);
- `go build ./...` with Go 1.25: BLOCKED for the same reason;
- full Go test/race/real-Coraza CI: BLOCKED locally and still requires CI evidence.

No compile/test PASS is inferred from static checks.

### Root build integrity repair artifact gates

Candidate complete-source artifact validation executed after the repair:
- complete-source artifact verifier: PASS (`265 source / 271 packaged`);
- fixed-epoch double-build reproducibility: PASS (byte-identical ZIP);
- clean-extract static smoke: PASS;
- baseline-relative full-source reconstruction: PASS (`271` files, byte + Unix mode identical);
- exact-`main@1d52d65` repair patch base-blob validation/apply check: PASS;
- release artifact negative mutations: 12/12 rejected PASS, executed in segmented runs to avoid tool timeout.

These are archive/integrity results only. The mandatory Go 1.25 tidy/root-build/test gate remains BLOCKED locally and the overall Source Baseline Gate remains BLOCKED pending real CI evidence.

## 2026-09-17 — Markdown synchronization evidence

Scope: documentation only. All repository Markdown files were inventoried and
synchronized to the root-build-integrity truth boundary. `HANDOVER_PROMPT.md`
and `HANDOVER_STATUS.md` were rewritten as current-state documents; package and
component READMEs now point back to canonical root gates; `INSTALL.md` now covers
clean package install/preflight, first setup, PostgreSQL boundary, TLS, systemd,
firewall, RHEL SELinux, backup/restore, upgrade/rollback, uninstall, and
troubleshooting.

This documentation work does **not** promote the root Source Buildability Gate.
Exact Go 1.25 tidy/build/vet/test/race/real-Coraza execution remains BLOCKED in
this environment and must be run on CI/release infrastructure.

## 2026-09-17 — OpenAI connector hardening evidence

- isolated `openaiapi` unit tests: **PASS** — 4 top-level / 13 test+subtest events.
- isolated `secretref` unit tests: **PASS** — 4/4 top-level.
- isolated race: **PASS** for both packages.
- isolated vet: **PASS** for both packages.
- source/config/UI contract: **16/16 PASS**.
- `tools/tests/test-openai-integration-source.sh`: **PASS**.
- root `GOTOOLCHAIN=local go test ./...`: **BLOCKED** because host Go 1.23.2 is below required Go 1.25.0. Root OpenAI integration tests therefore remain BLOCKED, not PASS.

### OpenAI hardening inherited regression and reconstruction

- DEB fixture/package regression: **PASS**.
- RPM source/security regression: **PASS**.
- package lifecycle source regression: **PASS**.
- clean-host source regression: **PASS**.
- source hygiene after cleanup: **PASS** (no `__pycache__`, `.pyc`, `.deb`, `.rpm`, `.zip`, or `.tmp` test residue in source tree).
- baseline-relative patch reconstruction: **PASS — 273/273 source files byte-for-byte and Unix-mode identical; `git diff --check` PASS**.

### 2026-09-18 — OpenAI hardening final delivery freeze

Final delivery evidence after source freeze:
- complete-source artifact verifier: **PASS — 273 source / 279 packaged files**;
- fixed-epoch reproducibility: **PASS — byte-identical release ZIPs**;
- clean-extract OpenAI source/config/UI contract: **16/16 PASS**;
- clean-extract isolated `openaiapi` + `secretref` unit, race, and vet: **PASS**;
- baseline-relative source patch reconstruction: **PASS — 273/273 source files byte + Unix-mode identical**;
- final artifact negative mutation rejection: **12/12 PASS** across segmented execution;
- root `GOTOOLCHAIN=local go test ./...`: **BLOCKED** before compilation because host Go 1.23.2 is below required Go 1.25.0.

Delivery-integrity PASS does not promote Source Buildability. Exact Go 1.25 root tidy/build/vet/test/race/real-Coraza and live provider acceptance remain required.


## API-1 Hardening
Status: IMPLEMENTED_TESTING_DEFERRED
- Operation fingerprinting
- Normalization confidence metadata
- ULID/date normalization hardening
- Regression coverage added

## 2026-09-23 — API-3 source/static integration evidence

- `tools/tests/test-api3-source.py`: **PASS — 32 source/wiring/security checks**.
- `python -m py_compile tools/tests/test-api3-source.py`: **PASS**.
- `gofmt` on changed Go files: **PASS**.
- `git diff --check`: **PASS**.
- OpenAPI parser/matcher/version-diff/drift Go tests: **ADDED / NOT_RUN**.
- Go 1.25 tidy/build/vet/test/race/real-Coraza: **DEFERRED to final qualification gate**.

These source/static results do not promote API-3 beyond `IMPLEMENTED_TESTING_DEFERRED`.


## 2026-09-23 — API Security API-1 → API-3 closure evidence

Status: `IMPLEMENTED_TESTING_DEFERRED`.

PASS on this host:

- API-1/API-2 source gate: 65 checks;
- API-3 source gate: 42 checks;
- API-1 exact-source isolated deterministic tests: 4/4;
- API-2 exact-source isolated core deterministic tests: 4/4;
- API-2 operator lifecycle-handler test: 1/1;
- API-3 JSON parser/export/diff/drift isolated harness: 2/2;
- actual `api3_contract_test.go` compile-only gate under a minimal YAML shim: PASS (not YAML runtime evidence);
- API-1 → API-2 → API-3 live-learning/drift integration: PASS;
- OpenAI source contract: 16/16 plus isolated `openaiapi`/`secretref` package tests;
- embedded admin JavaScript syntax: PASS;
- package-tool source gate: PASS;
- package-builder Python tests: 9/9;
- modified Go files: `gofmt` clean.

BLOCKED/NOT_RUN: repository-root Go 1.25 `go mod tidy -diff`, build, vet, full tests, race, real-Coraza and real VectorScan qualification. Host Go is 1.23.2 and Go 1.25/module retrieval is unavailable. These remain release/buildability blockers and are not converted to PASS by isolated evidence.


### API Security root qualification blocker evidence — 2026-09-23

`SOURCE_BASELINE_GATE_RESULT.md` records six exact root commands (`go mod tidy -diff`, build, vet, test, race, and real-Coraza test). All exit 1 before compilation because the host is Go 1.23.2 and `go.mod` requires Go 1.25.0 with `GOTOOLCHAIN=local`. These are `BLOCKED/NOT_RUN`, not test FAIL evidence.


Local executable evidence for this checkpoint is captured in `TESTING_RESULTS.md`; root Go 1.25 blocker evidence is captured in `SOURCE_BASELINE_GATE_RESULT.md`.


## API Security final closure results — 2026-09-23

Current authoritative scoped evidence for the API-1 → API-3 closure:

- API-1/API-2 source gate: **69 checks PASS**.
- API-3 source gate: **47 checks PASS**.
- All repository Go files: **syntax parse PASS** using a module-external parser (no dependency/type claim).
- Modified Go files: **19 files, gofmt-clean**.
- API-1 exact-source isolated tests: **5/5 PASS**, including 32 concurrent writers against atomic persistence.
- API-2 exact-source isolated tests: **8/8 PASS**.
- API-3 exact-source compile-only gate: **PASS** with a minimal YAML dependency shim; this does **not** claim real YAML runtime behavior.
- API-3 deterministic runtime/integration tests not requiring YAML behavior: **4 PASS**.
- OpenAI source contract: **16/16 PASS**; isolated provider/secretref tests PASS; SchemaCandidate advisory test PASS.
- Package builder: **9/9 PASS**; package source gate PASS.
- Python compileall, shell syntax, and admin inline-JavaScript syntax: **PASS**.
- Repository-root Go 1.25 tidy/build/vet/full-test/race/real-Coraza: **BLOCKED/NOT_RUN before compilation** on this Go 1.23.2 host; automatic Go 1.25 acquisition fails due network/DNS.

API-1 through API-5 and API-6.1 through API-6.3 remain `IMPLEMENTED_TESTING_DEFERRED`; API-6.4, API-7.1 through API-7.4 are `IMPLEMENTED_TESTING_DEFERRED`; API-8 remains `PLANNED`. See `TESTING_RESULTS.md`, `API63_SOURCE_GATE_RESULT.md`, and `SOURCE_BASELINE_GATE_RESULT.md`.

## API-5 JWT + Identity-aware API Security checkpoint — 2026-09-23

API-5 is implemented in source and remains `IMPLEMENTED_TESTING_DEFERRED`. `identity_api5.go` provides trusted issuer/JWKS verification, verified-claims-only request context, operation-scoped role/scope/tenant/client authorization, DETECT→ENFORCE lifecycle, semantic-change rollback to DETECT, bounded privacy-preserving evidence, and durable `api-identity.json` state. JWKS fetch is HTTPS-only and bounded; unknown-`kid` rotation refresh is serialized and rate-bounded. Raw bearer tokens, unverified claims and JWKS key cache are not persisted. OpenAI has no identity-enforcement authority.

Local evidence: 17 API-5 deterministic test functions PASS; targeted race PASS; `tools/tests/test-api5-source.py` 72 checks PASS; root source-shape PASS for 97 Go files; admin inline JavaScript syntax PASS; and the external-dependency stub harness passes whole-repository `go build ./...`, `go vet ./...`, and all test-binary compilation. These are not substitutes for the canonical Go 1.25 real-dependency gate, which remains `BLOCKED_ENVIRONMENT/NOT_RUN` (`go mod tidy -diff`, build, vet, full tests, full race, real-Coraza). API-6 remains `PLANNED` and has not started.

## API-6.1 Sequence Foundation evidence — 2026-09-23

- API-6.1 source contract: **PASS, 33 checks**.
- Deterministic/restart/bounded/concurrency test functions: **IMPLEMENTED, 5 functions**.
- Targeted `go test`: **BLOCKED_ENVIRONMENT / NOT_RUN** — no Go executable on host.
- Targeted `go test -race`: **BLOCKED_ENVIRONMENT / NOT_RUN** — no Go executable on host.
- API-1 through API-5 deferred gates: **NOT RERUN** for this API-6.1-only request.

The slice remains `IMPLEMENTED_TESTING_DEFERRED`; API-6.2 through API-6.4 and API-7 remain `PLANNED`.


## API-6.2 Workflow Learning checkpoint — 2026-09-24

API-6.2 is implemented in source and remains `IMPLEMENTED_TESTING_DEFERRED`. The slice adds LEARN-only workflow cohorts, transition observation/session counts, frequency-derived confidence, `LEARNING`/`MATURE`/`STALE` cold-start semantics, workflow depth plus entry/terminal operation summaries, idle and absolute session lifetime, bounded workflow/session/transition state, API-5 verified-identity-only cohort input, durable v2 state with API-6.1 v1 migration, and Reviewer-gated/audited read-only workflow visibility. It adds no anomaly verdict, BLOCK/DENY/403 behavior, BOLA verdict, reset/relearn control, or sequence ENFORCE mode.

Executed source evidence: API-6.1 gate **33/33 PASS**, API-6.2 gate **56/56 PASS**, and Admin inline JavaScript syntax **PASS**. Seven targeted API-6.2 Go tests are present, including concurrency/race-relevant, restart/privacy and bounded-resource/adversarial cases. Canonical Go 1.25 targeted/race execution is `BLOCKED_ENVIRONMENT/NOT_RUN`: the local toolchain is Go 1.23.2 while `go.mod` requires Go 1.25.0, and external toolchain/dependency retrieval is unavailable. No stub or downgraded-toolchain evidence is used as qualification. API-6.3 is `IMPLEMENTED_TESTING_DEFERRED`; API-6.4, API-7.1 through API-7.4 are `IMPLEMENTED_TESTING_DEFERRED`; API-8 remains `PLANNED`.

## API-6.3 Sequence Anomaly Detection evidence — 2026-09-24

Status: `IMPLEMENTED_TESTING_DEFERRED`.

Executed on the exact source tree:

- API-1/API-2 source gate: 69 PASS;
- API-3 source gate: 47 PASS;
- API-4 source gate: 46 PASS;
- API-5 source gate: 72 PASS;
- API-6.1 source gate: 33 PASS;
- API-6.2 source gate: 56 PASS;
- API-6.3 source gate: 45 PASS;
- OpenAI source contract: 16/16 PASS;
- package-builder tests: 9/9 PASS;
- package source gate: PASS;
- root Go source-shape gate: PASS, 103 files;
- changed API-6.3-related Go formatting: PASS;
- embedded Admin Console JavaScript syntax: PASS.

Canonical Go 1.25 targeted and race execution: `BLOCKED_ENVIRONMENT/NOT_RUN` because only Go 1.23.2 is available locally and `go.mod` requires 1.25.0. External module/toolchain retrieval is unavailable. Seven API-6.3 Go test functions are present but not promoted as executed qualification evidence.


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


## 2026-09-24 — API-8 Post-Audit Hardening

Current exact-source dependency-free results: API source gates 69/47/46/72/33/56/45/58/83/100/110/156/259 PASS, post-audit hardening source gate 134 PASS, OpenAI source contract 16/16 + isolated tests PASS, WAF package-source PASS, package-builder 9/9 PASS, and root Go source-shape 110 files PASS. Canonical Go 1.25 qualification remains BLOCKED_ENVIRONMENT / NOT_RUN because the host has Go 1.23.2 and external toolchain retrieval is unavailable.

## 2026-09-25 — Production Correctness & Control-Plane Hardening

Current implementation baseline adds the post-audit production/control-plane hardening described in `PRODUCTION_CONTROL_PLANE_HARDENING.md`. Status remains **IMPLEMENTED_TESTING_DEFERRED**. Exact-source source gates pass through API-8 plus post-audit and production-hardening gates (`190/190` for the new hardening gate), but canonical Go 1.25 build/test/race is still BLOCKED_ENVIRONMENT / NOT_RUN. No API-9 is defined and API-6/API-7 learned/inferred signals retain no direct enforcement authority. The source artifact has no `.git` metadata, so source identity is the parent artifact SHA/manifests rather than Git branch/commit provenance.

## 2026-09-28 — Code Duplication Review results

Dependency-free exact-source results after consolidation: API gates
**69/47/46/72/33/56/45/58/83/100/110/156/259/134/190 PASS**; duplication
review gate **80/80 PASS** with **139 unique Admin/update routes**; OpenAI source
contract **16/16 PASS** plus isolated tests PASS; WAF package-source PASS;
package-builder **9/9 PASS**; root Go source-shape **95 files PASS**. The
new shared `internal/capability` package also passes an isolated dependency-free
unit test under the host Go 1.23 toolchain; this is advisory only. Canonical Go
1.25 repository qualification remains `BLOCKED_ENVIRONMENT / NOT_RUN`.

## 2026-09-30 — Build and Admin Startup Blocker Fix

The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.

`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.

This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.

Release gate clarification: `SOURCE_BASELINE_GATE_RESULT` and archive integrity prove source/package completeness only. Release/buildability requires the exact artifact bytes to pass the pinned Go 1.25 root tidy/build/vet/test gates. The new Admin route-registration regression and blocker source gate are mandatory pre-compilation gates but are not substitutes for compilation.
## 2026-09-30 — OWI-1.0 R3 Dashboard Connector

Status remains **IMPLEMENTED_TESTING_DEFERRED**. This is a product integration slice, **not API-9**, and it does not change API-1 through API-8 enforcement authority. The WAF now exposes a separate read-only management reader at `/api/integrations/dashboard/v1` for required ASSET, DETECTION, POLICY and HEALTH lanes using a dedicated digest-only opaque bearer identity. Optional EVENT/ACTION_STATUS remain disabled and `actions=[]`.

R3 controls implemented in source include per-tenant+principal rate/concurrency plus a global ceiling, strict GET-only handling including HEAD rejection, an 8s default request deadline propagated into source sync and context-aware store-lock acquisition, hard snapshot/export/response bounds, durable cursor/snapshot/revision state, non-blocking WAF security export with explicit GAP semantics, fail-closed durability after write errors, opaque-token expiry/rotation/revoke, owner-only non-symlink token/cursor-secret files, TLS >=1.2 on the built-in reader listener, tenant/scope-bound cursors, and allow-listed sanitization. No Dashboard registry/validator/UI code is modified.

Supporting exact connector-source evidence on the available Go 1.23.2 host is **25 PASS / 2 intentional SKIP**, with the same set passing under `-race`; real subprocess SIGKILL→restart/GAP, store contention deadline/retry, injected write failure/recovery, client cancellation, oversize failure, scope reduction, and accelerated retention expiry are covered. The R3 source gate is **38/38 PASS**. The regenerated product return validates **61 files, 18 positive responses, 15 negative cases and 11 transport cases**. Integrated repository Go 1.25 build/vet/test/race remains `BLOCKED_ENVIRONMENT / NOT_RUN`; G2 Dashboard offline acceptance and G3 live TLS/ACL/intended-runtime qualification remain `NOT_RUN`.

<!-- documentation-review: 2026-09-28; classification: current/canonical; current-authority: DOCUMENTATION_INDEX.md -->


## 2026-10-17 — Console wording verification

Host: Windows, Node v24.19.0, Python 3.12. Source: current local waf-proxy tree;
no Git operation was used. This evidence covers the wording pass only.

- PASS: `node --test tools/tests/test-console-copy.mjs`, 9 executable tests.
  Covers complete console startup, display labels, escaping, exact dropdown values,
  draft-only labels, site/field/policy rendering, API mode buttons, diagnostics,
  and unchanged traffic-control serialization.
- PASS: all 18 dependency-free Python API/production/duplication/TLS/Markdown
  source gates, run with Python UTF-8 mode on Windows.
- PASS: embedded JavaScript compiles; pre/post option-value comparison 132/132;
  API route literals and element IDs unchanged.
- BLOCKED/NOT_RUN: root Go build/vet/test/race, Go-dependent route gate, and
  `TestBlockPageProductLanguagePreservesAPIReason`. No Go/gofmt executable or WSL
  is installed. Route gate was retried with permitted temporary-file access and
  reached a missing-Go error; this is not a test assertion failure or PASS.
- NOT_RUN: live/browser visual qualification and release/package regeneration.

Historical Go results above do not validate these newly changed bytes. CI now
runs the dependency-free console test under Node 22 before the existing Go gates.

## 2026-10-18 — Console workflow UX, local verification

- PASS: `node --test tools/tests/test-console-copy.mjs` — 19/19. Executes the
  embedded script and tests display/request values, diff/secret handling, order,
  affected sites, cached failures, mutation guards and accurate signal labels.
- PASS: `node --test tools/tests/test-console-workflows.mjs` — 15/15 using
  installed headless Edge and bundled Playwright 1.62.1. Intercepted HTTP fixtures
  only; includes wizard, unsaved drafts, apply cancellation/commit payloads,
  field-only exceptions and undo, scope-safe page deletion, scan completion,
  slow/failed API sections, stale-config checks, permission/numeric validation,
  mobile width and modal keyboard focus, and confirmation/POST for clear.
- PASS: all 18 Python API/production/duplication/TLS/Markdown source gates with
  `PYTHONUTF8=1`; source inventory remains 139 Admin/update routes.
- BLOCKED/NOT_RUN: pinned Go tidy/build/vet/full tests/race/gofmt, Go-executing
  route gate, `TestConsoleRuntimeCertificateExpiry`, and the prior
  `TestBlockPageProductLanguagePreservesAPIReason`. Go/gofmt and WSL absent.
- NOT_RUN: live WAF/VM traffic, restart, real network/TLS/HSM/managed-IP acceptance,
  deployment, binary rebuild and release/archive regeneration.

The first browser launch was blocked by Windows sandbox profile/pipe restrictions;
the isolated fixture suite was rerun with scoped execution permission. Initial
test runs found a real narrow-screen overflow (fixed) and test locator issues
(fixed without weakening assertions). Later boundary checks added slow-request,
same-URL scope, draft/page interlock and clear-request coverage. Final passing
results apply to this source slice, not to unchanged shipped artifacts.

State remains IMPLEMENTED_TESTING_DEFERRED. Historical Go PASS above is not
qualification of the 2026-10-18 Go/console changes. Full scope and next steps are
in the newest AI_HANDOFF.md entry.

## 2026-10-24 — Five console workflow regression fixes

- PASS: 21/21 Node console checks, including product profile labels and distinct
  read-only versus destructive saved-draft controls.
- PASS: 27/27 intercepted headless-Edge browser workflows. Added coverage for a
  single different form action; opt-in suggestions and note-only saves; preserving
  sibling policies during a password-only exception; Back with unfinished/invalid
  input; deleted-prefix undo; read-only draft resume; cancelled/successful/failed
  discard; permissions; dual-scope undo; and concurrent-page-change refusal.
- PASS: 18/18 Python source/document gates with PYTHONUTF8=1; source inventory
  contains 140 Admin/update routes. No assertions were relaxed.
- NOT_RUN/BLOCKED: four new Go backend tests (active bytes/runtime preserved,
  authentication/roles, filesystem failure, missing storage), pinned Go tidy-diff,
  root build/vet/full tests/race/gofmt, and the Go-executing route gate. Go/gofmt
  are absent from this host. Existing unexecuted 10/18 Go tests remain deferred.
- NOT_RUN: live WAF/VM/systemd/restart/network/TLS/HSM/managed-IP acceptance,
  deployment, binary rebuild, and package regeneration.

The first expanded browser run caught an asynchronous test wait issue; the test
now waits for the reopened editor to be visible before asserting exact scope.
Final assertions retain the required behavior. Browser API/filesystem behavior
is intercepted fixture evidence, not execution of the Go deletion handler.
Historical Go PASS remains historical. Current state is
IMPLEMENTED_TESTING_DEFERRED until exact-source Go and VM qualification.

## 2026-11-19 — Security-report regression evidence

- PASS: 23 targeted Go security/L7/notification tests (13 new security tests),
  pinned Go 1.26.9 windows/amd64, real dependencies. Includes IPv6 rotation,
  mapped IPv4, cross-shard/site/listener saturation and caps, HTTPS/literal/DNS
  restrictions, mixed DNS rejection and numeric-IP pinning, no redirect delivery,
  threshold/filter/window/caps, delivery reconfiguration generations, SIEM loss,
  HA scope and actual Coraza inline-rule request/response interruption tests.
- PASS: Node 23/23; intercepted headless Edge/Playwright 32/32; 18 Python source
  gates plus Go-backed route-registration gate (13 checks, 140 patterns).
- PASS: pinned tidy-diff clean, native Windows build/vet and Linux cross-build.
- FAIL: complete Windows go test ./... attempted. Failures include Unix private
  file permissions, Linux absolute paths, directory fsync, concurrent renames,
  symlink privileges and executable release-script checks. Not skipped/relabeled.
- BLOCKED: race attempted with CGO=0 (requires CGO) and CGO=1 (gcc unavailable).
  WSL probe reports not installed; no Linux runtime/race result is claimed.
- NOT_RUN: full CRS, native VectorScan/HSM and real VM/HA/SIEM/webhook acceptance,
  release qualification and generated artifacts. SOC/ticketing source absent.

The initial new Coraza fixture used an absolute URI with a path-prefix rule;
it now uses a normal origin-form request, retaining the block assertions. Final
code uses authoritative transaction interruption evidence, not HTTP status guesses,
and covers response-phase blocks too. In-memory inline-rule Coraza PASS is not
the full real-CRS qualification. State remains IMPLEMENTED_TESTING_DEFERRED.

## 2026-11-25 — Complete operator-workflow pass

- PASS: 32 targeted Go tests under pinned portable Go 1.26.9, including seven
  new workflow regressions: staged clear/blank-secret behavior/HA isolation,
  independent read versus handled state, actual local-fixture TCP and webhook
  tests with health updates, role denial, generation/process-token mismatch,
  structured notification context and precise access timestamps.
- PASS: 26/26 actual-script Node checks; 40/40 intercepted headless-browser
  workflows, adding eight cases for all new operating paths. Existing per-field,
  concurrency, permission, mobile and cancellation assertions retained.
- PASS: root tidy-diff clean, native Windows build/vet, Linux cross-build,
  19/19 source/document gates; Go ServeMux gate checks 142 patterns. Desktop and
  390px layouts visually inspected with fixture-only screenshots in temporary
  storage, not product output directories.
- FAIL: full Windows go test ./... was attempted; failures remain in root/HSM/
  secretref/TLS frontend with Unix path/mode/fsync/rename/shell/execute-bit issues.
  No new workflow/security test failed. No assertions were skipped or weakened.
- BLOCKED: race attempted with CGO enabled, gcc unavailable; WSL not installed.
  Linux full tests/race and live VM/HA/delivery/real-CRS/hardware acceptance NOT_RUN.

Expanded tests found a real site-selector redraw race and unwanted optional
monitor defaults on read/navigation; both corrected. The new delivery-confirm
test now waits for its asynchronous dialog before asserting exact destination.
State remains IMPLEMENTED_TESTING_DEFERRED; no deployment/Git/release artifacts.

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

Exact component results, raw logs, command receipts and archive parity in detached E07.2 evidence.


## 2026-12-08 — M2 / E05.1 R1 management OIDC MFA development candidate

[E05.1 R1 management OIDC contract](E05.1_R1_ADMIN_OIDC_MFA.md) supersedes E07.2 R1 for development only. M1 detached Closeout PARTIAL / OPEN (0/7 accepted), M0 deferred not waived. Owner directed E05.1; M2 1/9 entered, 0/9 accepted. Single pinned HTTPS OIDC provider, authorization code / S256 / state / nonce / browser binding, signed RS256 ID token with exact issuer/audience/ACR/AMR/auth_time and explicit group-to-existing-role mapping. Uses existing management session, audit and RBAC; no data-plane JWT policy changes. Opt-in node-local environment, local named passwords disabled when requested even if invalid; emergency token retained, not MFA. Local-only logout and admin revocation, 15-minute maximum SSO session, no remote instant revocation or SAML/local MFA. Selected actual loopback HTTPS component race/vet passed; real IdP/browser, root Go build and native qualification remain open. E05.1 PARTIAL / IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. No Git or deployment. Next E05.2 on owner direction.

UTM+8: 2026-12-08 11:04:27

E05.1 R1 actual source verification: 3 top-level + 42 OIDC subtests PASS (isolated exact/extracted source, loopback HTTPS, synthetic IdP, race/vet); 19 inherited source gates PASS; Console 32/32 PASS; root shape 139 files; E06.1 selected component race/vet PASS. Root tidy/build BLOCKED_ENVIRONMENT. First harness run with module mode off hit legacy ServeMux 404; corrected harness module only, retained logs. No native browser or real IdP pass.

## 2026-12-08 — M2 / E05.2 R1 scoped management RBAC development candidate

[E05.2 R1 site/resource authorization contract](E05.2_R1_SITE_RESOURCE_SCOPED_RBAC.md) supersedes E05.1 R1 for development only. M0 deferred not waived; M1 detached closeout OPEN (0/7); M2 2/9 entered, 0/9 accepted. Opt-in node-local strict OIDC scope, explicit global exception, site/dependency binding, expiring read-only scoped service credentials, emergency master audit, default denial of legacy global routes and narrow exact-path deny delegation. Shared resources remain global-only; impact report and scoped Console added. Component HTTPS race/vet and Console passed; successful real apply/persist and cross-site operational effects, full root Go build, browser, real IdP and HA qualification NOT_RUN/BLOCKED. E05.1/E05.2 PARTIAL; IMPLEMENTED_TESTING_DEFERRED / Production NO-GO. No Git or deployment. Next E05.3 on owner direction.

UTM+8: 2026-12-08 11:30:47



## 2026-12-09 — E06.2 Implementation First (R33 parent; unqualified worktree)

Owner directs implementation first, all formal tests, Native Qualification and Code Review deferred until complete product implementation, before any separately authorized deployment. Exact R33 source parent `cff04d5e3b49bf083b36111b4bb5544d1e62355b75ed654a0962132af91603e1`. New capture-only and independently pinned atomic scheduler-input publication actions, plus fixed tick input SHA-256 recheck, reuse existing offline helper/locks/Schema 3/planner/approval and transaction; no new deletion scope or automatic approval. New deferred cases authored, not run. E06.2 IMPLEMENTATION_PARTIAL, qualification DEFERRED, Production NO-GO, 0/9 formal, 37 slices 12 PARTIAL/25 PLANNED/0 formally accepted. E06.3 not started. 87 inherited gates retained. No source test/build/import, review, installer, deployment, activation, Git, production deletion, environment probe or waiver. Continue E06.2 original-scope residual functionality, not qualification setup. Online mutation not authorized. See `E06.2_IMPLEMENTATION_FIRST.md` and `E06.2_IMPLEMENTATION_FIRST_STATUS.json`; prior records remain historical.

## 2026-12-09 — Implementation First continuation

No product test, build or formal review executed. Three new deferred Go test methods in `enterprise_e062_readback_test.go`, NOT_RUN. Historical evidence unchanged.


## 2026-12-09 — Implementation First: terminal delivery references and correlation-only Console

Exact input worktree SHA-256 `9f37537c6cf37e8e4bf42d6510e72f36c469b791ecda8ba67c0546aab278dae3`; sole numbered development parent remains R33. Current source is an unqualified editable continuation, not a release. All previous source functions, original 37-slice contracts and 87 historical gate records remain in force. Current authority: `E06.2_IMPLEMENTATION_FIRST.md` and `E06.2_IMPLEMENTATION_FIRST_STATUS.json`.

### Source changes

- C04/C05/C06: the existing outbox terminal transition now retains only the original intended SIEM projection SHA-256 for newly expired or terminal-refused SIEM rows. No extra raw body or credential storage, new delivery, retry, replay, store or external network call. The existing durable snapshot commit and bounded 256-outcome / seven-day worker sweep remain. A locally computed digest is NOT a receiver assertion or proof of transmission. Readback distinguishes `expired_intended_payload_delivery_unconfirmed` and `refused_intended_payload_delivery_unconfirmed`; an operator-reported match is still not authenticated external evidence. Older outcomes without a reference, evicted outcomes, ambiguous identity and broken state remain indeterminate. Health shows retained refused/expired rows with and without a reference; counts are not end-to-end loss totals.
- Compatibility: existing outbox v1/v2 readable; first new terminal reference promotes the snapshot to v3 in the same transaction. Subsequent SIEM admission cannot lower the version. Validator restricts new digests to v3 refused/expired outcomes without receiver assertions and canonical lowercase SHA-256. No historical backfill or migration-on-open. Earlier runtimes/checkers reject v3; do not downgrade or edit the marker. Native backup/admission/rollback and schema-transition qualification deferred; no upgrade performed. The existing backup semantic checker uses the shared decoder; no evidence-backup format change.
- C01/C03/C09: existing Console policy-window response validation accepts the selected correlation-only masking marker instead of requiring metadata-only marker. All correlation-only Console search modes reject a mismatched marker or any returned IP/actor/site/action/severity values before rendering. No changes to raw records, existing projections, RBAC, export payload, query visibility, policy or deletion authority. Correlation identifiers and timestamps remain potentially identifying.
- One additional Go test method authored for terminal-reference lifecycle/projection/validation and legacy absence; NOT_RUN. Go formatting performed only; no build or product tests, Code Review, Native Qualification, environment probes, installation, deployment, service activation, production deletion or Git. No E06.3. Archive/hash/roadmap consistency checks are file-integrity checks only.

### Scope disposition and decision boundary

The original bounded local event/export/search, metadata retention (owner-approved offline active-only), receiver assertion, operator-assisted SIEM readback and scoped access contracts have implemented source paths. This checkpoint addresses specific remaining local defects; it does not claim overall implementation closure. A directly authenticated external SIEM query adapter still requires a selected receiver/API/authentication contract if that capability is required. No invented provider, implicit external trust, automatic retry or privilege expansion. Actual external receiver/index integration is a deferred qualification item once its contract is fixed. A cross-restart end-to-end ingress loss ledger, sealed/raw/backup lifecycle, immutable external custody and privileged rollback protection are not established; do not equate bounded evidence with those broader guarantees. Online deletion and automatic independent approval authority remain outside approved mutation scope. No further generic connector or alternate deletion subsystem should be added merely to advance a checkpoint. E06.2 remains IMPLEMENTATION_PARTIAL / qualification DEFERRED / formal 0/9; 12 PARTIAL, 25 PLANNED, 0 formal accepted; all 87 historical gates open or historically recorded, no waiver. Q1–Q5 deferred. Production NO-GO; scope_complete/full_regression_green/release_eligible/installation_approved false. E06.3 remains PLANNED. Next resolve whether the existing operator-assisted readback contract is sufficient for original E06.2 or select the actual direct receiver contract; preserve genuinely open functional gaps and do not repeat qualification-only work.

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

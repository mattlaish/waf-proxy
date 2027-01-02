> 2027-01-02: Deleted `tls_fingerprint.go` and `tls_fingerprint_test.go` (owner decision). The JA3/JA4-style helper was never called, and Go's `tls.ClientHelloInfo` lacks the extension list, so its IDs could not match public JA3/JA4 lists. Earlier entries mentioning these files are history. Browser-impersonation detection, if wanted later, needs complete ClientHello data.
> 2027-01-02: Owner decision: break-glass keeps marking notifications read or dismissed (route matrix finding 3, audited intent and outcome). Recorded in `CORE_A_C2_ROUTE_AUTHORIZATION_EVIDENCE.md` and `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`; no code change.
> 2027-01-02: A C2 side-effect review of global console actions (`CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md`). Every action that takes effect immediately was read in source for what it changes beyond its target. One defect fixed: `POST /api/ai/unblock` with an empty site lifted the IP's block on every site, reported success when nothing was removed, and audited neither IP nor count; now a site and a valid IP are required, 404 when nothing was removed, audit `site=… ip=… removed=n` (the console always sent the site). Checked and recorded: the crawler only re-sends paths that already passed the WAF and reached the backend, is same-origin and GET only, and skips destructive-looking links by name; delivery tests only reach the active configured destination; notification actions are shared by design; ignore only restores observation; BOLA and locator controls never block. Test: `TestCoreOperationalActionsAdmitted` extended (two-site block, refusals, audit detail); mutation (unblock ignores site) caught. Left open: owner confirmation of break-glass notification read/dismiss; no rate limit on the AI connector test.
> 2027-01-02: Signature Platform step 3 (`platform_readback.go`; owner decision: both checks). New `waf-proxy platform-readback -dir <step 2 directory> -phase approved|rolled-back -admin <console> -target <test site>` with a console session in `WAF_ADMIN_SESSION`. Two independent checks: (1) the running snapshot read from Policy Review is exactly the approved candidate with the `update` rule version, or after the console rollback exactly the previous rules with the `rollback` rule version; (2) the package's test requests are sent to the test site with a unique query marker, and the console's recent matches show the rule firing for MATCH cases only, or never after rollback. If the recent-match list no longer reaches back to a request, or a MATCH case gets 403, the result is INCONCLUSIVE. The rolled-back run gives `rollback_verification` PASS only with a passing approved readback of the same handoff; `platform-content -rollback-evidence <dir>` reports it as ROLLBACK_VERIFICATION for the same site, package version and rule. The step 2 handoff now records each sample's expected result. Policy Review's rule-snapshot block is now `policyReviewRuleBases`, shared with the test console. Tests: `platform_readback_test.go` with the real engine; 4 mutations caught. Real-binary run: approved and rolled-back states (built with the real `wafqualify compare`) on a TLS console with a local reviewer session, both readbacks PASS, rollback_verification PASS, a bad session refused with 401, no token in output. Not run: the console approve and rollback clicks themselves (the states were loaded by restart), and a run with a real Signature Platform package.
> 2027-01-02: Signature Platform step 2 (`platform_review.go`, `platform_content.go`). `waf-proxy platform-content ... -review-out <new directory>` prepares a verified, replayed rule for the existing policy review: active rules, a candidate bundle (the site's bundle plus one marked log-only block for the signature at the end of the entry file, replacing an earlier version, refused if the rule id is used elsewhere), effective site directives, a `wafqualify` corpus from the package's test requests, and `handoff.json` with every SHA-256, the exact `wafqualify compare` command and the console steps. Files are written only when the replay fully passed and the site uses a rule bundle. The comparison report comes from the existing `wafqualify compare`, and the change goes through the existing console rule-version panel and second-person approval; the command submits and approves nothing. Tests: `platform_review_test.go`, including an end-to-end test that builds `wafqualify`, runs the printed command and passes the result through `validRuleVersion` and `reviewRuleChanges`. Mutations caught: replay gate removed; earlier block not replaced. The uploaded `platform_rollout.go` was not ported (it trusts caller-supplied canary, readback and rollback values). Remaining: step 3 (readback and proven rollback on one test site).
> 2027-01-02: Hard I/O bounds on shutdown (`server_shutdown.go`, `main.go`). The whole stop now works to one deadline, 26 s after the signal, inside the unit's `TimeoutStopSec=30`. Before, the 20 s limit started only after the drain delay, and `WAF_DRAIN_SECONDS` had no cap, so a long drain could run into SIGKILL. The drain delay is now shortened (with a warning) when it would leave the later steps less than 15 s. The steps that waited without any limit (dashboard final persistence, runtime close, and the observation, sequence, GraphQL, object relationship and match log drains) now run under the deadline; a step that times out is recorded and the process exits with status 1 ("retained state requires review"), as the existing bounded waits already did. A watchdog forces exit status 1 at deadline + 2 s, so no blocked step keeps the process alive until SIGKILL. Tests: `server_shutdown_bounds_test.go` (plan and unit timeout agree, bounded step returns or times out, watchdog exits and can be disarmed, source check that every blocking stop in the sequence is bounded; adding an unbounded drain back fails it). Not tested: a real stuck disk or power loss (qualification).
> 2027-01-02: Cross-store consistency of the API stores, by evidence (owner decision: prove mixed sets are safe rather than make the periodic save atomic). A crash during the periodic save leaves the 11 API store files from different saves. New `TestAPIStateMixedSetsLoadAndRecover` restarts from old/new mixes of two real generations (the newer adds operations and decisions, an issuer, a sequence mode, an imported contract and a GraphQL policy that refer to the newer operation): every mix loads, keeps every decision (held until its operation is seen), saves again without fencing a store and settles the manifest. All 2,048 mixes passed once (`WAF_API_STATE_EXHAUSTIVE=1`); CI runs the crash-order mixes, single swaps and a fixed sample (240). Startup now shows a mixed set in the admin status (`api_state_startup`) and audit (`api_state.mixed_set_detected`, file names only) instead of only a log line. The periodic save's store list is now one function (`apiStateSaveItems`) shared with the test. Limits: positive schema, object relationships and BOLA candidates are unchanged between the two generations. Remaining A C3/C5 code item: hard I/O bounds on shutdown. See `CORE_A_C5_STATE_PRESERVATION_MATRIX.md`.
> 2027-01-01: Signature Platform integration, step 1 of 3, ported from the uploaded `waf-proxy-main-es4a.zip` (built on 81fe9b6) onto this branch. `waf-proxy platform-content` (`platform_content.go`, hook in `main.go`) verifies one signed package with a pinned signer, compiles it to a log-only rule, replays its test set in memory with one site's current rules and, only with `-submit`, sends the results. On demand only; no configuration, rule, listener or live-traffic change. Rule ids 870000000-880000000 are reserved. `internal/rulebundle` also accepts `SecCollectionTimeout` (Coraza ignores it), so a CRS 4 site that kept an old setup file is capturable. Review fixes: `platformCompile` now re-checks the signature id, version, method and path itself and returns an error (it relied on the caller before); the unused `platform_rollout.go` (self-asserted rollout flags with an unkeyed hash called a seal) was not ported. Not changed, owner decision open: a signed `expires_at: null` means no expiry, and the platform's real package sends `null`, so requiring an expiry would refuse every real package. Not done: step 2 (hand the change to policy review) and step 3 (readback and rollback); no evidence from a real installed WAF yet. Step 2 note: ids are a hash of the signature id reduced to 10 million values, so several live platform rules can collide. See `PLATFORM_INTEGRATION.md`.
> 2027-01-01: HA shared TLS session-ticket keys and two-phase policy commit (owner decisions). On an HA pair with typed peer transactions and no `WAF_TLS_SESSION_TICKET_SECRET`, the active node generates a random ticket key per 24-hour epoch (7 kept, persisted 0600 in `config.json.tls-ticket-ring.json`) and the standby copies the ring over the pinned peer lane on each heartbeat, so TLS sessions resume across failover and restart; certificate private keys stay per node, and the standby reports sites whose loaded certificate differs (`ha_ticket_sync.go`). Before committing a replicating reviewed change, the active node asks the standby to prepare the exact transaction (`PUT /api/ha/peer-config?prepare=1`, `ha_peer_prepare.go`); if the standby is down, out of date or refuses, nothing is applied on either node and the operator resubmits (409). A failure after a successful prepare still goes through the existing retry and rejoin. Rolling upgrade: upgrade the standby first, or replicating changes are refused until it runs this build. Audit and alert outbox stay per node (owner decision kept). See `HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`.
> 2026-12-31: Console settings coverage. The console's general Apply no longer sends a direct `PUT /api/config` (the server always refused it); it saves the draft and prepares one exact Policy Review proposal per changed scope, in order site inventory, topology, profiles, routing, runtime settings, service settings, policy, then opens Policy Review. New reviewed scope `service_settings` (`core_review_service.go`) covers every setting that had no reviewed path: global `rules` and `request_body_limit`, trusted proxies, L7 abuse, CIDR policy, AI, notifications (except `durable_ingress`, still under runtime settings), syslog, HSM, TLS and vector acceleration, HA, and per-site AI mode, management address, HSM key provider and login CAPTCHA. It is administrator-only, isolated from other scopes, and refused while any temporary exception exists. Secrets appear only as fingerprints in `secret_fingerprints`: an active fingerprint keeps the value, a saved draft's fingerprint takes the new value from the draft, empty clears it; the candidate digest binds the exact bytes and secrets never reach the review journal. HA limits: HA values change only while HA is off; while it is on, the only change is turning it off; on a node with config sync no service change is accepted (the server refuses every local apply under sync); turning HA on with config sync, startup admission flags and the upload scanner binding stay startup-configuration steps (upload binding is an owner decision). `GET /api/policy-review` adds `draft_projection`; a draft whose edits produced an applied change stays current for its remaining groups. Console forms added: global rules file and default body limit, AI workers and queue size, HA node identity, peer pin and peer transactions, backend CRL URLs and refresh, a login CAPTCHA form that saves to a chosen site, and a read-only upload scanner binding panel. Notification saves now carry `durable_ingress` instead of dropping it. HA TOTP sync now matches accounts by username when IDs differ (snapshots carry an account-name map that is never persisted).
> 2027-01-01: Signature Platform integration, step 1 of 3 (`platform_content.go`, hook in `main.go`, branch `claude/platform-content-step1` from base `8bdcee2`). `waf-proxy platform-content` verifies one signed package with a pinned signer, compiles it to a log-only rule, replays its test set in memory with one site's current rules and, only with `-submit`, sends the results. On demand only; no configuration, rule, listener or live-traffic change. Lab runs send only the labelled complete run; product evidence is accepted only from an installed release build. Rule ids 870000000-880000000 are reserved. `internal/rulebundle` now also accepts `SecCollectionTimeout` (no effect in Coraza), set by the setup file of CRS 3.3.x and 4.0 release candidates: a CRS 4 site that kept such a file was not capturable before and now starts from the captured copy, like other CRS 4 sites. A full CRS 3.3.x rule set stays refused because it contains external lookup rules. Checked: build, vet, full and race tests, real-Coraza gate, all CI source and documentation gates, and a live run against a local platform server. Not done: step 2 (hand the change to the policy review screen) and step 3 (readback and rollback on one test site); no evidence from a real installed WAF exists yet. Next: step 2, after owner approval. See `PLATFORM_INTEGRATION.md`.
> 2026-12-28: final-v15 merged onto the branch with fixes. HA TOTP sync now has a direction rule: the active node accepts from the standby only a higher replay step and recovery codes spent in the same generation; enrollment, rotation, reset and disable flow active to standby only, so a standby cannot switch off a factor on the node serving logins. A synced secret sealed with a different `WAF_TOTP_ENCRYPTION_KEY` is still adopted (TOTP stays required; login on that node fails closed with decrypt_failed) and the mismatch is logged and audited (`ha.totp.key_mismatch`); a plaintext peer secret is sealed with the local key. The API state manifest is no longer refreshed by single-file writes while an autosave cycle is unsettled (started or failed), so a half-written save is detected again; a clean cycle rewrites it. Console TOTP buttons now ask for the password and, where TOTP is on, a current or recovery code, and enrollment confirms a 6-digit code before activation. Tracked `tools/__pycache__` files removed and ignored. `tls_fingerprint.go` from v15 is included but not wired. TOTP account IDs differ between nodes unless both were set up from the same `config.json`; sync only matches identical account IDs.
> 2026-12-27: CAPTCHA lockout fixes (`captcha_limits.go`). Limits now count an IPv6 client by its /64 (not each address) and an IPv4 client by its address, with an extra shared IPv4 /24 budget (60 verifies/min, 256 active solutions, and a request trigger at 8x the per-client value). Full tables (verify limiter, trigger counter, used-challenge cache) now drop their oldest entries instead of refusing every new visitor, so many addresses can no longer lock real visitors out; an evicted, unexpired challenge could be accepted once more, which only yields a pass cookie (cost: one proof-of-work). Pass cookies are bound to the client key, so IPv6 privacy-address rotation inside a /64 keeps them; existing cookies (v1 binding) are re-challenged once. The global 50/s Google verify cap is unchanged.
> 2026-12-27: TOTP account endpoints hardened after the final-v12 review (`admin_totp.go`). Enroll, disable and recovery-code reset now require the account password plus, when TOTP is on, a current code or an unused recovery code; a session token alone can no longer change the second factor (it could disable TOTP in v12). Failed proofs count against the login limiter. Enrollment is two-step: `POST /api/users/totp/enroll` returns a pending secret (10 min, memory only) and `POST /api/users/totp/confirm` with a valid code activates it and issues recovery codes. TOTP required by `config.json` (`totp_enabled`) cannot be disabled through the API except with the break-glass bearer. A final-v11 `totp-recovery-state.json` is re-keyed by account ID so consumed codes stay consumed. Scope: TOTP state is node-local, like local accounts (HA keeps each node's users); it lives in `/etc/waf/totp-recovery-state.json`, which the offline backup image includes. No console UI yet (API only).
> 2026-12-26 (E14.2 nested JSON + aggregate rate limiter & E08.2 dual-provider CAPTCHA): Extended `websocket_inspection.go` with opt-in nested JSON validation (`max_depth` 0..8, `OBJECT`/`ARRAY`, `max_array_items`, duplicate/unknown nested key rejection; flat-only default preserved) and cross-connection `wsAggregateRateLimiter` (`aggregate_messages_per_second`, `aggregate_bytes_per_second`), tested in `websocket_inspection_nested_test.go`. Added opt-in `captcha_challenge.go` / `captcha_challenge_test.go` supporting selectable `provider: "self"` (built-in HMAC-SHA256 + SHA-256 PoW with TTL & nonce replay guard) or `provider: "google"` (reCAPTCHA v2/v3 `siteverify` with optional `min_score`). Now wired into the WAF data-plane site handler (`SiteConfig.LoginCaptcha`, `validateSiteCaptchas` in `Config.validateDraft()`/`Config.validate()`, and `captchaVerifier.wrap()` in `main.go`) to protect against DDoS floods and login retry bursts via optional `paths`, `trigger_after_requests`/`trigger_window_seconds`, signed IP-bound `__waf_captcha_pass` cookie, HTML/JSON challenge responses (HTTP 429), and `/.well-known/waf-captcha-verify`. Follow-up hardening: redacted `SiteConfig.LoginCaptcha.SecretKey` and `UserConfig.TOTPRecoveryHashes` in `handleGetConfig`, wired `captcha.challenged`/`captcha.verified`/`captcha.failed` metadata-only audit events via `&s.wsAudit`, added optional TOTP one-time recovery codes (SHA-256 hashed, single-use, `POST /api/users/totp/reset-recovery`), and added `static/admin.html` login `totp_code`/`recovery_code` inputs plus an E08.2/E14.2 config JSON builder. Final-v11 follow-up: persisted `totpRecoveryState` to `totp-recovery-state.json` (0600 atomic rename next to `configPath`), added optional AES-256-GCM at-rest encryption for `TOTPSecret` via `WAF_TOTP_ENCRYPTION_KEY` (`enc:v1:` prefix, plaintext backward-compatible, fail-closed on missing/invalid key), and added the `.urecovery` Reset TOTP codes button & one-time modal in `static/admin.html`. Note: opt-in threat-intel ENFORCE is a new enforcement capability; C1–C5 OPEN, 37 PARTIAL / 0 PLANNED / 0 accepted, Merge HOLD / Production NO-GO.
> 2026-12-26 (E05.1 opt-in TOTP & E10.2 opt-in ENFORCE): Added optional `totp_enabled` / `totp_secret` on `UserConfig` (`users.go`, blanked on read in `admin.go`) and wired `internal/totp` into `handleLogin` (`admin.go`) with in-memory `lastTOTPStep` replay guard (`login.totp.failed` audit on failure; accounts without TOTP unchanged). Added opt-in `ENFORCE` mode to `threat_policy.go` requiring distinct `AuthorizedUse: "LOCAL_TRAFFIC_ENFORCE"` (plus optional `block_status` 403 default or 429); blocks only active non-exception matches and fails open when feed is unavailable/expired. Added `admin_login_totp_test.go` and `threat_policy_enforce_test.go`. Governance unchanged: C1–C5 OPEN, 37 PARTIAL / 0 PLANNED / 0 accepted, Merge HOLD / Production NO-GO.
> 2026-12-26 (E02.2/E08.3/E12.2/E13.2 edge tests): Added `investigation_e022_edge_test.go`, `bot_observation_edge_test.go`, `csrf_token_validation_edge_test.go`, and `cookie_integrity_edge_test.go` covering state/reason matrices, proof/path/advice bounds, key half-open validity windows, and cookie path/value/MAC domain-separation invariants. No product code or governance boundary changed; C1–C5 OPEN, 37 PARTIAL / 0 PLANNED / 0 accepted, Merge HOLD / Production NO-GO.
> 2026-12-25 (E10.1 & E05.4 edge tests): Added `threat_feed_edge_test.go` (approval schema/TTL/license/null-field refusal, IPv4-mapped IPv6/CIDR/ASN canonicalization, exact `live()` boundaries, symlink & corrupt store rejection) and `fleet_policy_prepare_edge_test.go` (missing-identity 403 refusal, `fleetEditable` projection preservation, strict `reviewJSON` unknown-field refusal). Governance unchanged: C1–C5 OPEN, 37 PARTIAL / 0 PLANNED / 0 accepted, Merge HOLD / Production NO-GO.
> 2026-12-25 (E11.1 & E05.1 additions): Added `upload_clamd_test.go` (loopback Unix-socket mock exercising `clamdEngine.Health`/`Scan` over `zPING`/`zVERSION`/`zINSTREAM`, covering `OK`, `FOUND`, `Heuristics.Encrypted.*`, `ERROR`, signature drift, empty/oversized, and `SO_PEERCRED` UID mismatch). Added standalone stdlib-only `internal/totp` (`totp.go`, `totp_test.go`) implementing RFC 6238 TOTP (SHA-1/SHA-256, 6/8 digits, constant-time verify, clock-skew window, replay-step guard, `otpauth://` URI) as a building block for E05.1 local MFA; NOT wired into live login flows. Governance unchanged: C1–C5 OPEN, 37 PARTIAL / 0 PLANNED / 0 accepted, Merge HOLD / Production NO-GO.
> 2026-12-25 (Workflow/UI/manifest fixes): Excluded asynchronously written `sitemap.json` from `apiStateManifestTrackedNames()` in `api_state_manifest.go` so `api-state-manifest.json` strictly tracks the 11 `api-*.json` stores flushed inside `startAPISecurityAutosave`; updated `api_state_manifest_test.go` to verify `sitemap.json` is ignored and `api-graphql.json` triggers drift. Wired `verifyAPIStateManifest(*configPath)` at startup in `main.go` (warn-only on read/parse error or mismatch; silent when absent for legacy compatibility). In `static/admin.html`, replaced the remaining native `alert(...)` (`L3873`, local IdP snapshot warning) with `toast(..., "warn")` and switched `POST /api/update/stage` (`L5070`) from raw `fetch(...)` to the shared `api()` helper (`Content-Type: application/octet-stream`, uniform 401/timeout/pending handling). Governance unchanged: C1–C5 OPEN, 37 PARTIAL / 0 PLANNED / 0 accepted, Merge HOLD / Production NO-GO.
> 2026-12-25 (Boundaries 1/2/4): Boundary 1 (A C5): added `api_state_manifest.go` / `api_state_manifest_test.go` (`api-state-manifest.json`, SHA-256 torn-snapshot detector), wired into `startAPISecurityAutosave` on clean flush, registered in `packageAPIStateTypes()` and `tools/waf_offline_maintenance.py` (`API_STATE_NAMES`). Pure JSON remains multi-file (not POSIX-atomic). Boundary 2 (HA/E04.2): added `ha_review_fixes_test.go`, `packaging/ha/keepalived.conf.example`, and `tools/ha_node_parity_check.py`. Boundary 4 (modularity): moved `awaitFinalSnapshot` from `main.go` to `server_shutdown.go`. Verified: `gofmt`, `go build ./...`, `go vet ./...`, `go test -count=1 ./...` (20/20), `-race` (PASS), 6/6 source gates, and parity script smoke test.
> 2026-12-25 (Code review fixes): Fixed 7 findings across `ha_active_claim.go` (return `os.Chown` error, log unreadable `ha-epoch.json` in `haLocalEpoch`, log unreadable/mismatched claim in `haReconcileRole`), `ha_store_sync.go` (log `haReconcileRole` error, allow 4 KiB JSON envelope headroom while enforcing `len(out.Intent) <= haStoreIntentMax`), `core_ha_peer_retry.go` (`sleepHAPeerRetry` checks `draining` every 100ms), and `ai.go` (return `io.ReadAll` error). Verified: `go build`, `go vet`, `go test -count=1 ./...` (20/20), `-race` on HA/AI/shutdown (PASS), `node-identity` and `prod-control-plane` gates (PASS).
> 2026-12-25 (A-track): Added `awaitFinalSnapshot(shutCtx, ch)` in `main.go` (plus `shutdown_bound_test.go`) so stalled filesystem I/O during final sitemap/API state flush cannot hang shutdown past `shutCtx`; timeout logs error and marks `shutdownIncomplete=true` (exits 1). Fixed `TestE062R17LiveAnchorMutationRefused` to advance `mtime` deterministically via `os.Chtimes` on coarse-granularity filesystems. Added `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md` classifying all 199 routes from `CORE_A_C2_OPERATION_CATALOGUE.md`. Synced top status banners in `AGENTS.md`, `HANDOVER_STATUS.md`, and `DOCUMENTATION_INDEX.md` to `37 PARTIAL / 0 PLANNED / 0 accepted`, `go1.26.12`, `x/net v0.64.0`, and HA replication complete; C1–C5 OPEN, Merge HOLD / Production NO-GO.
> 2026-12-25: golang.org/x/net v0.60.0 → v0.64.0 (with the minimum x/sync v0.25.0 and x/text v0.44.0 it requires) clears GO-2026-6860, -6866, -7051, -7052. govulncheck on go1.26.12 now reports no findings at all. `release-evidence/` SBOMs record an earlier release build and are not regenerated here.
> 2026-12-25: Go toolchain pin moved from 1.26.9 to 1.26.12 (go.mod, CI, scan script, scanner parser, release evidence). govulncheck found 7 called Go standard-library vulnerabilities in 1.26.9 (crypto/x509, net/http, mime/multipart; GO-2026-6809, -6859, -7037, -7039, -7049, -7051, -7052), all fixed in 1.26.12. The CI scan had hidden them: `tools/govuln_result.py` rejected govulncheck v1.9.0's `SBOM` message. Scan now PASS with no symbol findings; golang.org/x/net v0.60.0 still has 4 module-level advisories (fixed in v0.64.0, not called). The committed `waf-proxy` binary is untracked and ignored. Console browser fixtures updated to the current console (40/40). Earlier entries that say Go 1.26.9 record what ran then.
> 2026-12-25: HA audit and alerts: on an HA node, audit records and alerts (outbox, webhook, Slack, SIEM export, syslog) now carry the node ID so a merged SIEM view shows the source node. Standalone records are unchanged. Drain the alert outbox before rolling an HA node back to an older build.
> 2026-12-25: HA step 3 (part 2, step 3 complete): endpoint ignore/reclassify, imported API contracts (the standby rematches against its own traffic) and schema review approvals (applied only to a candidate of the same reviewed shape, else held) now sync from the active node. Decisions about endpoints the standby has not seen are held until its traffic shows them.
> 2026-12-25: HA step 3 (part 1): object locator overrides, sequence modes and exceptions, and BOLA rules and reviews now sync from the active node; decisions about things the standby has not seen wait until they appear. Operation decisions, contracts and schema reviews remain.
# HA audit and alerts: node ID (2026-12-25 Asia/Taipei)

`node_identity.go`: `server.nodeLabel()` returns `ha.node_id` on an HA node (plain label only), else "". Wired at startup into the admin audit log (`newAdminServer`), the notifier and syslog (`main.go`). Fields: `auditEntry.Node`, `notification.Node`, `outboxRecord.Node`, `siemExportEvent.Node`, all `omitempty`, so standalone records are unchanged. Tests `core_node_identity_test.go`; source gate `tools/tests/test-node-identity-source.py` (CI). Rollback: drain the alert outbox on an HA node first (older builds decode it strictly). The HA replication design is now fully implemented.

# HA step 3: decisions on learned data (2026-12-25 Asia/Taipei)

`ha_store_sync.go` now also syncs object locator overrides, sequence modes and exceptions, BOLA rules and reviews, endpoint ignore/reclassify, imported API contracts and schema review approvals. Endpoint decisions for endpoints the standby has not seen are held (`config.json.ha-held-operations.json`) and applied when `apiOperationStore.note` first records the endpoint. Contracts: the standby rematches against its own observed endpoints of the site recorded in `config.json.ha-contract-sites.json`. Schema approvals apply only to a standby candidate with the same reviewed shape; otherwise they are held (`config.json.ha-held-schema-reviews.json`). Authoring is open on the active node, refused on the standby. Tests: `TestHAStoreSyncDecisions`, `TestHAStoreSyncOperationDecisions`, `TestHAStoreSyncContractsRematchLocally`, `TestHAStoreSyncSchemaReviews`, all mutation-checked. Next: node ID on audit and alert records (design "Audit and alerts").

# HA step 2: API settings sync (2026-12-25 Asia/Taipei)

`ha_store_sync.go`: the standby pulls each synced store's settings from the active node on every heartbeat (`GET /api/ha/peer-store`, epoch-fenced) and applies them with durable audit before and after. Only the settings part syncs (identity issuers and policies; GraphQL contracts and policies; positive schema profiles, versions, deployments and exceptions); observations stay node-local. Authoring and recovery for these stores are allowed on the active node of an HA pair (`coreStoreReady`) and refused on the standby. Tests in `core_ha_store_sync_test.go`, mutation-checked. Contracts and schema review move to step 3 with decisions on learned data. Local issuer trust snapshots must be provisioned on both nodes.

---

# HA handover step 1 (2026-12-23 Asia/Taipei)

Implemented the owner's design: the failover tool (for example keepalived `notify_master`) runs `waf-proxy -ha-claim-active /etc/waf/config.json` on the node taking the virtual IP. `ha_active_claim.go` writes a claim with the next epoch; the server adopts it on the next heartbeat or peer request and switches its persisted role to primary. Epochs travel in `X-WAF-HA-Epoch` on every peer request, response and heartbeat: a node that hears a higher epoch steps down, and a stale sender is refused with 409. With no claims, the static role is unchanged. New tests in `core_ha_handover_test.go` (two-node, TLS both ways): handover and publish from the new active node, step-down, fencing, stale refusal and claim numbering; mutation-checked. Next: step 2 (API authoring stores over a store lane).

---

> 2026-12-23: HA replication design agreed in principle (`HA_ACTIVE_STANDBY_REPLICATION_DESIGN.md`): active role set by the failover tool and fenced by epoch, API authoring stores over a store lane, decisions on learned data later; audit and alerts stay per node. Not yet implemented.
# A C5 state preservation matrix (2026-12-23 Asia/Taipei)

`CORE_A_C5_STATE_PRESERVATION_MATRIX.md` maps each persisted state class to its location, format, cross-references, restore verifier and refusal condition. `core_c5_state_custody_test.go` enforces two invariants: every durable write path the production unit allows is inside the backup roots (`ProtectSystem=strict`), and the maintenance tool's `API_STATE_NAMES` matches the server's state registry (mutation-checked). Owner chose warn and confirm for files outside `/etc/waf`: backup prints each with its fingerprint and an acknowledgement digest; `stage-restore` refuses until `--external-files-provided` matches the exact list (`tools/tests/test-c5-external-files.py`, in CI).

---

# A C3 crash recovery journeys (2026-12-23 Asia/Taipei)

`core_c3_store_crash_recovery_test.go` adds a store-adapter harness. For each crash point (prepared, published, terminal retained) it writes the exact on-disk and audit state the transaction leaves, restarts the store from disk, and settles it through the shipping recovery route. Covered now: identity, GraphQL, positive schema, schema review and contract import stores (each at prepared, published and terminal-retained, plus orphan intents: refused, nothing fabricated). A mutation check confirms the test catches a missing marker clear. All 9 managed API stores are now covered, including the BOLA investigation store and the three observation stores behind `/api/security/investigation/recovery`; a mutation of the shared receipt step fails all 18 prepared/published cases; shutdown I/O bounds and real power loss are qualification items. See `CORE_A_C3_CRASH_RECOVERY_EVIDENCE.md`.

---

# A C4 event durability (2026-12-23 Asia/Taipei)

Inventory of every event producer class (governance and legacy admin audit, the generic mutation audit, notifications, security history, syslog) with admission, persistence and failure marking, in `CORE_A_C4_EVENT_DURABILITY_EVIDENCE.md`. Every response that claims durable audit was checked: each literal `true` is behind a durable-entry check. New `core_c4_event_loss_paths_test.go` covers the untested failure paths: invalid audit identity, full volatile queue, discard after a settings change, durable ingress without an outbox. No code defect found. Remaining C4 items are external. Next: C3 crash recovery per store, then C5.

---

# Upload OFF at startup (2026-12-23 Asia/Taipei)

Owner decision: skip scanning whenever scanning is OFF. Removed the startup hold in `server.apply` and the now-unused `confirmUploadOffStartup`. Before, a site configured OFF outside review was held at startup; because the drain wraps the whole site handler, every request to that site got 503, and a reviewed change could not take the hold. Now an OFF site serves immediately without scanning. The reviewed OFF/ENFORCE transition drain is unchanged. New two-node test `TestR33HATwoNodeUploadOffAtStartupServesAndCanEnforce`. Next on the roadmap: A C3–C5, then store replication.

---

# Six console actions restored (2026-12-23 Asia/Taipei)

Owner asked to give back what the six refused buttons do. `policyReviewMutationAllowed` now admits `POST /api/crawl`, `/api/sitemap/clear`, `/api/learn/clear`, `/api/ai/test` and `/api/ai/unblock` (operational, no policy change; role checks and audit unchanged). `POST /api/notifications/apply` stays fenced because it writes a rule exclusion; the bell's Apply button now uses the exact Policy Review page-preview flow, like learned exclusions. New test `TestCoreOperationalActionsAdmitted`; the C2 catalogue and route matrix were regenerated. Still waiting on the owner: the upload OFF startup question (re-explained in plain terms).

---

# HA bounded dispatch retry (2026-12-22 Asia/Taipei)

Owner chose bounded automatic retry. `core_ha_peer_retry.go` wraps the existing dispatch: after a failed send it retries at 2, 5, 10, 20 and 30 s, each attempt the normal status-query-then-send path. It stops on a terminal or non-pending ledger, draining, an HA config change or a missing config, then falls back to manual resume. Both the post-apply dispatch and the manual resume route use it. The two-node tests cover recovery after a short outage, and boundedness against a peer that never returns; a mutation check confirms the recovery test needs the retry. Delays are per server (`adminServer.haPeerRetry`) so tests run fast.

---

# A C2: scoped resource authorization and operation catalogue (2026-12-22 Asia/Taipei)

New tests `core_c2_scoped_boundary_test.go` and `core_c2_operation_catalogue_test.go`, run against a real two-site runtime over real TLS with enterprise scope enforcement. A reviewer scoped to site `a` gets 403 (authenticated, scope refused) on every global route, and 200 for site `a` / 403 for site `b` on every scoped action with fully valid requests. A mutation check confirms the test catches a removed grant check. The generated catalogue `CORE_A_C2_OPERATION_CATALOGUE.md` lists all 198 routes with role, scope, fence status and console exposure, and fails if the console offers a newly fenced route. Open for the owner: six console actions are refused by the server for every caller (crawl, sitemap clear, learn clear, AI test, AI unblock, notification apply). C2 stays OPEN until that decision and a side-effect review of global handlers.

---

# HA lanes 2–8 over the wire (2026-12-22 Asia/Taipei)

`core_ha_two_node_lanes_test.go` sends each of peer lanes 2–8 between two real nodes over real TLS through the shipping routes, so every lane now has an end-to-end test. For each lane it checks lane selection, the exact change applied on the secondary, nothing node-local changed, matching digests, and audit on both nodes; for lane 8 it also checks that admission paused and resumed on both nodes. The fixture gained a real backend with a TCP monitor (rule rollouts require one) and an admin account (routing, topology, rules and upload changes need one). Finding for the owner: a node that starts with a locally configured upload OFF policy stays held, and a reviewed change cannot take that hold. Remaining roadmap order: A C2, then A C3–C5, then store replication.

---

# Imported-document review and owner decisions (2026-12-22 Asia/Taipei)

The owner chose to review, not exempt, the imported documents. All 149 documents that had no review record were read in full in eight review passes: each file was classified, summarised and spot-checked against the source. Results: 128 historical, 6 superseded, 5 planning, 3 owner decisions, 3 templates, 4 current references. Non-current documents got a top banner and every file got a review marker. No historical text was rewritten. The ledger is `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`, which also lists the documents later work superseded (upload scanning, HA, the second-approver rule, WebSocket terminate, the old route inventory). `DOCUMENTATION_INDEX.md` now leads with the current status. The markdown review gate passes, so every source gate is green.

Owner decisions: break-glass may keep marking notifications read or dismissed. Recovery targets and drill thresholds were approved by the owner unchanged (`qualification/e04.2/RECOVERY_TARGETS.md`, `thresholds.APPROVED.json`). The drill campaign (lab, window, owners) is still unapproved, so the drills remain NOT_RUN.

---

# Two-node HA publication test (2026-12-22 Asia/Taipei)

`core_ha_two_node_test.go` runs a real primary and a real secondary in one process over real TLS. The primary publishes a reviewed page-policy change through the shipping routes and its real peer client, with the certificate pin enforced. The secondary applies and persists the change, both nodes write the durable audit trail, and the primary records `confirmed`. Refusal cases: a wrong pin, and a drifted secondary. Only production change: a test-only root-CA hook that is nil in production. Finding: each change is dispatched once; a failed attempt waits for a manual admin resume, with no automatic retry (owner decision). Lanes 2–8 are not yet exercised over the wire. All packages, real-Coraza and race pass.

---

# HA lane 8: upload scanning, simple model (2026-12-22 Asia/Taipei)

Owner asked for the simple model. Local upload scanning is now allowed on an HA node with typed peer transactions. Each node scans with its own ClamAV under its own local boundary (never replicated), and only each site's reviewed upload policy replicates, through new peer lane 8 (`core_ha_peer_upload.go`). The receiver drains upload admission before applying and stays held if the apply fails. In-flight uploads on a failed node are lost and must be retried; quarantine is per node. Tests in `core_ha_peer_upload_test.go`; all 18 packages, real-Coraza and HA race pass. There is no live two-node test. F remains PARTIAL.

---

# HA lane 7: shared runtime settings (2026-12-22 Asia/Taipei)

Owner chose runtime timeouts as the first HA-capable addition. Reviewed read/idle/backend timeout and passive discovery changes are now allowed on an HA primary with typed peer transactions and replicate through new peer lane 7 (`core_ha_peer_runtime.go`). The durable ingress switches stay standalone-only. Tests in `core_ha_peer_runtime_test.go`; all 18 packages and real-Coraza pass. There is no live two-node transfer test. F remains PARTIAL.

---

# Convergence A–F pass (2026-12-22 Asia/Taipei)

Test evidence and fixes only; A–F remain PARTIAL and C1–C5 OPEN. See `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md`.
- Tests that the package documents recorded as NOT_RUN now run and pass: A 139, B 26, C 38, D 28, E 2 plus `cmd/waffleet`, F 24.
- Fixed: reviewed governance routes (8) now refuse non-named callers before parsing input (`requireNamedGovernance`); the account-review state is no longer disclosed (earlier in this pass).
- The HA hardening gate now verifies the real reviewed publication order (reserve → HA reviewed apply → terminal audit → journal outcome → dispatch). 26/27 gates pass; only the markdown review gate remains red.
- Remaining by owner: external systems/lab, owner decisions and the large F/A design items listed in the evidence document.

---

# Offline-maintenance tests repaired; package A evidence (2026-12-22 Asia/Taipei)

- **E07.2 `test-e072-offline-maintenance.py`: 41/41 pass (was 15 failing).** The tests now run the tool as it really runs: as root, with the `waf` service user, under a private root-owned temp base, and with a freshly built real `waf-proxy` as the pinned target checker instead of `/bin/true`/`/bin/false`. Fixture ownership mirrors `packaging/deb/maintainer/postinst`. The outbox fixture uses the exact sealed snapshot the product writes. Restores supply the independent manifest and checker pins the tool requires. Missing root or `waf` user is a hard failure, not a skip. CI creates the user, builds the binary and runs the suite with sudo.
- **Package A:** all 139 `core_*` test functions run and pass, though the package status still recorded them as NOT_RUN. New `TestCoreRouteAuthorizationMatrix` covers all 198 admin routes. Only the 6 public routes succeed without credentials, a viewer never succeeds on a state-changing route apart from 2 self-service routes, and no route panics. Matrix in `CORE_A_ROUTE_AUTHORIZATION_MATRIX.md`; three findings in `CORE_A_C2_ROUTE_AUTHORIZATION_EVIDENCE.md` (finding 1, account-review state disclosed to unauthorized callers, fixed; 2 and 3 for owner review). C1–C5 still OPEN.
- The per-field CRS exclusion fix was also applied to the owner's pre-pack code (`claude/test-e5j6pr` working copy) with a real-Coraza regression test.

---

# E04.2 HA failure drills started (2026-12-22 Asia/Taipei)

On the owner's instruction, E04.2 (the one PLANNED slice) is now PARTIAL / DRILL_TOOLING_DELIVERED / NOT_RUN. Ledger: 37 PARTIAL, 0 PLANNED, 0 accepted. Production NO-GO.

- `cmd/wafdrill`: receipt backend, fixed-rate VIP traffic with traceable 32-hex `X-Request-ID`s, webhook/syslog event receiver, and an analyzer for cutover time, request loss/duplication, per-second serving node, dual serving, session resets, event loss/duplication and attack leakage. No limit means verdict NOT_APPROVED; a saturated generator is never certified.
- `tools/e042_restore_verify.py`: offline restore evidence (keys, config, policy, data, programs exact; logs may be new) on the E07.2 inventory.
- `qualification/e04.2/`: procedures, D1–D7 matrix, unapproved campaign and threshold templates, NOT_RUN evidence. See `E04.2_IMPLEMENTATION_FIRST.md`.
- Tests: wafdrill unit tests and a loopback failover simulation (race-clean, 10/10 repeat); restore verifier 7 cases, added to CI. No drill has run on a real two-node lab; every acceptance item remains open.

---

# Test and gate repair on `claude/ai-handoff-review-l8lj16` (2026-12-18 Asia/Taipei)

Go 1.26.9: tidy clean, build, vet, `go test ./...` (all packages, run twice), `-race` on the root package and `-tags realcoraza` all pass. Previously 45 root tests failed. Source gates: 23 of 26 pass (previously 14 of 19 listed gates failed).

## Product fix
- **Per-field rule exclusions never took effect** (also present on `main`). Coraza removes targets by exact variable, and CRS rules inspect `ARGS`, so the generated `ARGS_POST:<field>` removal was a no-op. `pagePolicyDirectives` now also emits a guarded `ARGS:<field>` removal that applies only when the query string has no argument of the same name. A query-string value with that name stays inspected. Verified with a real-Coraza test (`TestRealCorazaEnterpriseE011FieldIsolation`).
- Console: the ~15 native `prompt()` dialogs that had come back were replaced with the in-page `askForm` dialog (new `askText` helper). The three chained ticket+reason and host+path prompts became single two-field forms.

## Test and gate updates (code intentionally changed; expectations were stale)
- Named sessions must be backed by live configured users over TLS (`testLiveSession`, `withTestTLS`). Fixtures were given valid `acct_<32hex>` IDs, a valid site, captured rule snapshots, a real runtime via startup `apply`, and durable audit. Direct persisted apply is fenced.
- Legacy full-config HA sync is disabled (`pushConfig` returns false). The old envelope and sender tests now assert that it fails closed. Positive coverage of the typed peer lanes remains unit-level only.
- Other updated expectations: positive-schema ENFORCE cannot swap profiles in place; sequence mode accepts DETECT only; scoped patch binds the site and page digests; security-history shutdown reports refused or broken custody; operations state is v2/v3; restorative and reviewed routes are admitted through the fence.
- Gates were re-pointed at refactored code: the shared autosave table, `bindAPIStateKey`, `noteOperationReferences`, the observation and investigation transactions, and digest-based reopen. The console test harness now uses `deliveryState`/`renderWebhookHealth`.
- `TestOWISnapshotThreePagesDeltaAndTamper` was flaky: the cursor tamper could be a no-op. It now changes a middle character.
- `TestCoreRecoveryMarkerReceiptRetry` was reduced to fail-closed checks. **Coverage gap:** the prepared/published retry journey needs real pending store images.

## Still failing (not papered over)
- `test-production-control-plane-hardening-source.py`: one check, "HA sync occurs only after durable commit". Its own comment says it must stay NON_PASS until reviewed HA publication is implemented.
- `test-markdown-review-source.py`: 147 imported documents have no review marker or ledger entry. The R33 ledger says they were deliberately "not retroactively declared reviewed". This needs a real documentation review.
- `test-e072-offline-maintenance.py`: 15 of 41 fail. They need root, a `waf` system user, a root-owned temp base, and a real target-binary checker in place of `/bin/true`/`/bin/false`. The suite has drifted from the tool's hardened API.
- `test-console-workflows.mjs` (Playwright): 10 of 40 fail. 11 already failed on the unmodified imported console; none are caused by this change.
- Contract matching no longer refreshes object-locator declared sources inline. They refresh at startup and on every locator inventory read.

---

# R33 pack imported onto branch `claude/ai-handoff-review-l8lj16` (2026-12-16 Asia/Taipei)

Base: `main` at `360d028`. The uploaded R33 development worktree (a successor of `main`; it already contains `9669ad0`) was copied in unchanged except for three compile fixes. The two nested 2026-10-06 archives and `release-evidence/provenance.json` on `main` were left as they are. Not merged to `main`; no PR.

## Compile fixes (the uploaded worktree did not build)

- `login_observation.go`, `risk_observation.go`, `risk_observation_test.go`: the login observer's `loginAttempt` type collided with the admin login limiter's `loginAttempt` in `admin_login_hardening.go`; renamed the observer's type to `observedLoginAttempt`.
- `csrf_token_validation.go`: `acceptsWindow`/`currentAt` are methods of `csrfPublicKey`, not `csrfRuntimeKey`; the proof check now calls `key.config.acceptsWindow`/`key.config.currentAt`, as the existing high-water check already does.
- `core_governance_r33_test.go`: test used a non-existent `positiveSchemaStateVersion` constant and `VersionID` field; now uses `corePositiveVersion` and `ID`.

## Verification executed on this branch (Go 1.26.9)

- PASS: `CGO_ENABLED=0 go build ./...`, `go mod tidy -diff`, `go vet ./...`.
- FAIL: `go test ./...`: every sub-package passes; the root package has 45 failing tests. 9 of them pass on `main` (`TestAPI64AdminControlsRequireReviewerPersistAndAudit`, the three `TestConsoleDiscardDraft*`, `TestProductionHAPeerAuthUsesDedicatedToken`, `TestProductionHASyncCoalescesLatestPendingConfig`, the three `TestWorkflow*Delivery*/Webhook*`). The other 36 are tests added by the worktree itself. Sampled causes are tests not updated after deliberate hardening (password sessions must match a configured user, HA peer sync requires TLS, generation and token required). Not yet triaged one by one; the real-Coraza field-isolation failures (`TestRealCorazaEnterpriseE011*`) may be a real per-field exception regression.
- FAIL: CI source gates: 14 of 19 fail (api12, api3, api4, api5, api61, api64, api71, api72, api73, api74, api8, production-control-plane-hardening, markdown-review, console-copy); all 19 pass on `main`.
- NOT_RUN: `go test -race`, real-Coraza CI job, browser workflow job, govulncheck.

Status unchanged: Merge HOLD / Production NO-GO; not released. Next step: triage the 45 test failures and 14 source gates (stale test vs product bug), fix, then rerun the full CI set before any PR to `main`.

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

# R33 — C2–C5 unified takeover, corrective work in progress (2026-12-12 Asia/Taipei)

**Current disposition:** Gemini paused by owner. C1–C5 OPEN; C2–C5 PARTIAL_SOURCE_IMPLEMENTED / IMPLEMENTED_UNTESTED / CORRECTION REQUIRED. Merge HOLD; Production NO-GO; no installation or release approval. 36 PARTIAL / 1 PLANNED / 0 accepted, 37 original slices, 87 original gates, Option A, original three owner decisions, independent E branch unchanged; E04.1 PARTIAL, E04.2 PLANNED_NOT_STARTED. All original release flags false. This entry supersedes the previous Gemini completion claims below, which remain historical evidence only. No new phase, numbered release or promotion of the sealed baseline.

Exact immutable takeover input `a721c81375c9901ade4d945e95c1542974f50b38b185bb0286a1c5722e8a03bb`; sealed rollback baseline remains `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. Cumulative inherited WIP `b6952b121a72b0141dc5f79b31523b0cad9ea5d1b56fcbc9bab9e665d274f13d`. Preserve both original archives and both historical evidence volumes. Current worktree is a complete source snapshot of **unfinished corrective work**, not a new sealed baseline or C2–C5 closure. No Gemini reassignment or parallel mutation.

## Actual corrective source changes and disposition

| Review item | Implemented correction | Remaining obligation |
|---|---|---|
| IR-01 C2 | Restore original default deny for the ten newly admitted mutation patterns in `policy_review.go`; retain original handlers, read paths, draft and evidence recovery authority, original UI unavailable controls. Correct the inherited authored admission test expectation. | Safety dependency/queue/receipt contract and usable reviewed management UI are still OPEN. Refusal is not feature completion. |
| IR-02 C2/C3 | `core_investigation_recovery.go`: BOLA_POLICY uses exact validated disk image and original marker before and after retained-audit proof, clears only that image, confirms settled digest before clearing memory. Different runtime/disk images refuse online clearance and require existing controlled maintenance review/restart; no replay. `core_observation_transactions.go`: when valid disk marker differs from runtime, hold existing mismatch fence even if disposition refuses, compare full invariant metadata, retain restart fence and report adoption only when matching. UI exposes BOLA refusal rather than advertising mismatched online recovery. `bola_policy_api74.go` prevents pruning with held mismatch fence. | Disk-only BOLA disposition, controlled restart proof, clean-image/mismatch and full original write authority coverage, cross-store dependencies OPEN. No automatic success. |
| IR-03 C5 | Remove unsupported empty-history BOLA V3→V5 token rewrite and unnecessary Operation V1→V2 token rewrite from `schema_plan`; remove (3,5) from generic version-token helper. Existing loadable V1/V3 stay supported; no invented history. Three observation loaders always validate pending version/marker pairing. BOLA loader validates row capacity, duplicates, policy identity and validity before adoption, rejects invalid/duplicate rows instead of silently dropping them; existing valid expired rows retain normal retirement unless pending. | All semantic migrations, cross-store restore, external lineage and native compatibility still OPEN/NOT_RUN. Some damaged or historical noncanonical stores now refuse startup instead of silently dropping data. |
| IR-04 | Correct inherited authored Syslog test method reference to existing `deliveryHealth.recordAt`; adjust inherited test expectations to actual audit names and fenced routes. | No tests run, no syntax or compiler verification. |
| IR-05 C3 | `core_audit_capacity.go`: replace fictitious generic HA/SOC/retention action names with exact existing HA terminal action names for bounded reserve. Keep existing SOC/retention reserved capacity path. `core_orphan_diagnostics.go`: remove unsupported generic families whose audit EventID does not establish the same intent linkage; avoid false orphan hint. | Full original transaction evidence inventory, retained custody and reconciliation for distinct journal authorities remain OPEN. Reserve is finite; not retention proof. No new HA functionality. |
| IR-06 C4 | Retain Gemini all-protocol UNCONFIRMED semantics. `syslog.go` and UI explicitly disclose volatile queue and lack of durable failed-message retry; correct old UDP-only label. | Complete necessary producer/admission/outcome coverage and any unaddressed durability issues OPEN. External receiver ACK/dedup and native RPO/throughput OPEN. |
| IR-07 C2/C5 | Record exact pending-management routes and authority distinctions in existing catalogue, current state custody and bounded producer notes below; historical completion matrix not accepted. | Full finite original operation equivalence and state/rule/cert/key/review/receipt custody matrices still OPEN. |

## Owner and qualification boundaries
Expired predecessor TLS recovery remains explicit owner decision (`errTLSRotationPredecessor`); no relaxation. C1 remains OPEN; no E04.1 expansion, no E04.2. Missing original Part02–06 and outer original checksums remain unavailable. No runtime tests, syntax tests, compilation, CI, build, deployment, product execution, Git merge, network probing or live mutation. File hashes, archive CRC, path safety, manifest and byte/mode integrity only. No product PASS or acceptance. All prior historical evidence retained. Actual product source changed; not all IR findings or original C2–C5 obligations have been completed. Do not treat this snapshot as source closure.

---

# Retained historical material (not current completion authority)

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

## Unsealed C2 work in progress — 2026-12-12

Parent `e73e6916b3f640bc0e917eea110c9ad7f513b149874ad1b14a70e03bb8b40a46`. No new candidate, no qualification, no source closure. Existing admin-only draft reconciliation POST is added to the finite mutation admission list; UI exact path uses existing global governance/admin capability. Existing handler, role, marker selectors, retained evidence, and no-replay disposition unchanged. Other legacy mutation routes remain fenced. API operation path identity/cross-reference issue, Sequence reset evidence preservation, Object Locator dependency and commit custody, and BOLA policy pending transaction integration remain open; no blanket allow-list expansion. Unsealed edits only: original sealed manifest is deliberately not regenerated. No tests, syntax checks, compile, deployment, merge, new stage or E04.2.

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

# AI Development Handoff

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

## 2026-12-08 — Enterprise roadmap handover (documents only)

User approved turning the enterprise gap assessment into a roadmap/slice plan.
Read [ENTERPRISE_WAF_ROADMAP.md](ENTERPRISE_WAF_ROADMAP.md): 14 capability tracks
plus E00 qualification, **37 PLANNED slices**, scope/dependencies/acceptance,
and milestones M0-M5. Next proposed slice is **E00.1**; obtain approval before
implementation or qualification actions beyond this documentation request.
Coraza v3.8.1 / split Ubuntu 24.04 CI are present locally; 2026-11-26 Linux
PASS evidence below is historical, not re-executed here. govulncheck and native
qualification are not promoted. Base commit is not rechecked (no Git); e371979
below is a previous slice's recorded base, not a verified current HEAD.
Project remains IMPLEMENTED_TESTING_DEFERRED. Updated planning/index/handover/
patch and Markdown review ledger only; no source, deployment, package or Git.

## 2026-11-26 — Review fixes: CI, Coraza v3.8.1, attack alerts, delivery health

Base: `main` at `e371979`. Implements the 2026-11-26 review findings (design,
code and workflow), approved by the user. Full change list: `patch.md`.

- **CI ran nothing since `97c60be`.** `ubuntu-latest` moved to 26.04, where
  pinned Playwright 1.56.1 cannot install, so every Go/source gate was skipped.
  All jobs now pin `ubuntu-24.04`; browser tests are their own job and can no
  longer skip the Go checks.
- **Coraza v3.7.0 → v3.8.1** (also libinjection-go v0.3.3, goccy/go-yaml
  v1.19.2): 12 reachable advisories (GO-2026-6668..6698: body-processor,
  multipart, cookie and jsDecode WAF bypasses, CPU/file-handle exhaustion,
  audit-log forgery). Pins updated in build, packaging, qualification and the
  VectorScan learning-semantics version (learned groups relearn under the new
  engine). `qualify-release-host.sh` never matched the `require ( … )` block
  form of go.mod; fixed. The API-3 gate no longer pins go-yaml's exact version
  (its "not indirect" check had silently become a no-op; fixed and tested).
- **Attack alerts.** Count requests, not rule hits (one observation per
  request with its highest matched severity; no per-rule global lock).
  Rate-limit 429s and IP-allowlist 403s no longer count; API-4 schema, API-5
  identity (not issuer-outage 503s) and API-8 GraphQL enforcement blocks now
  do. One alert per incident; an incident ends after one quiet window; at most
  one "still ongoing" follow-up per hour (was up to 60 tickets/hour/site).
- **Delivery health.** No age-based "stale" (quiet ≠ broken); drops flag for
  one hour and clear on config change; last failure reason recorded (URL
  wrappers stripped); syslog reconnect backoff 1s→60s with one log line per
  outage; UDP reported as "sent, unconfirmed".
- **Webhook egress proxy** `notify.webhook_proxy_url` (http/https, no
  credentials). Destination DNS is still checked before each send; the proxy
  re-resolves the name (documented residual gap).
- **Rate-limiter saturation** (`l7_saturation` in /api/status, Needs attention
  item) when new clients share the per-site overflow allowance.

Not done here: `AGENTS.md` workflow edits (cloud WIP pushes, commit-message
and doc-slice rules, CI-gate wording) were blocked for an agent to self-apply;
proposed text is in the PR for the user. Branch protection on `main` is a
GitHub setting for the user to enable. The SOC/ticketing on/off slice was lost
with an earlier container and is still to be redone.

Validation (go1.26.9, linux/amd64): tidy clean; build, vet, `go test ./...`,
`go test -race ./...` and the real-Coraza gate PASS; root shape PASS (119
files); 18/18 source gates PASS; 26/26 console-copy and 40/40 Playwright
workflow tests PASS; package-builder 9/9 PASS. govulncheck could not run in this
session (vuln.go.dev blocked); CI provides it. Native VectorScan and hardware
qualification not run. State: `IMPLEMENTED_TESTING_DEFERRED`.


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


## Current maintenance — 2026-10-24 — Five operation-workflow fixes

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

Next: run pinned Go gates including `TestConsoleDiscardDraft*` and the full Admin
route regression, then verify on a disposable VM that discard removes only the
saved draft and never changes running protection. Rebuild embedded HTML only
from that qualified source. Existing return/source ZIPs remain older artifacts.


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


## Current maintenance — 2026-10-18 — Console workflow UX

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


## Current maintenance — 2026-10-17 — Console product language

Active source root remains `C:\Users\mattlai\Projects\waf-proxy`. No Git operation,
source relocation, deployment, or package regeneration was performed. This pass
replaces operator-facing engineering vocabulary in the shipping console and its
suggestions with action/result wording. English is retained. API paths, DOM IDs,
config keys, enum values, policy modes, profile IDs, and protection decisions are
preserved; all 132 option values match the pre-change console.

- Console sections now describe API usage patterns, record ID fields, possible
  unauthorized access, GraphQL protection, system health, and request diagnostics.
  Mode/status/finding labels are translated only for display and remain escaped.
- The Application Servers tab uses application servers and server groups in place
  of nodes/pools. Inspection sensitivity replaces paranoia. Stage numbers and
  implementation/evidence terminology are removed from normal UI copy.
- Node/AI/HA/notification/syslog buttons that only save a draft now say Save draft;
  Setup explains activation through Sites > Apply and that tests use active settings.
- Whole-console execution exposed an existing temporal-dead-zone startup failure:
  early button bindings referenced the later `const liveApply`. Making it a hoisted
  function fixes startup while retaining the same apply implementation.
- Built-in profile labels/descriptions and learner suggestions use product language.
  Display mappings also recognize the old built-in preset labels in saved configs;
  observation-test wording expectations are updated without changing assertions.
  HTML block pages translate known IP/traffic-limit reasons; JSON reason codes stay
  unchanged. Unknown HTML reasons still pass through the escaping template.
- `OPERATOR_GUIDE.md` is the daily operating guide; README/INSTALL link to it.
  Technical history, API/config identifiers, and verification records are retained.
- `tools/tests/test-console-copy.mjs` executes the complete embedded script in a
  simulated DOM and tests startup, friendly labels, escaped values, dropdown values,
  renderers, diagnostics, and unchanged traffic settings. CI runs it under Node 22.
  Source-gate copy assertions track the new language and still check the same
  non-blocking/approval boundaries. The Markdown gate normalizes relative paths
  with `as_posix()` so Windows can verify the same ledger as Linux.

Executed on this Windows host: Node console tests **9/9 PASS**; **18/18** Python
source/document gates PASS; embedded JavaScript syntax PASS. Pre/post console
comparison confirms unchanged API route literals, element IDs, and all 132 option
values. No browser screenshot or live WAF qualification was performed.

Not executed on these changed bytes: Go build/vet/test/race, the new
`TestBlockPageProductLanguagePreservesAPIReason`, and the Go-dependent route gate.
This host has no Go/gofmt executable and no WSL installation; the route gate
reached its `go run` step after temp-directory access was allowed and could not
find Go. Prior Go 1.26.9 PASS below is historical evidence for the prior bytes.
Project state remains `IMPLEMENTED_TESTING_DEFERRED`.

Next: run the existing Go 1.26.9+ qualification gates on the final changed source,
including the block-page copy test, then review actual console layout. No WAF
capability from the proposed feature-completion roadmap was implemented here.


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
| API-1 Discovery + Operation Normalization | `IMPLEMENTED_TESTING_DEFERRED` | durable operation inventory, metadata, controls/UI; 5/5 exact-source isolated tests PASS |
| API-2 Typed Schema Learning | `IMPLEMENTED_TESTING_DEFERRED` | live typed collector, lifecycle, privacy controls, persistence; 8/8 exact-source isolated tests PASS |
| OpenAI SchemaCandidate review | `IMPLEMENTED_TESTING_DEFERRED` | Responses API Structured Outputs, advisory-only; OpenAI source/isolated gates PASS |
| API-3 OpenAPI Contract Management | `IMPLEMENTED_TESTING_DEFERRED` | persistence, import/export, params/enums/security, scoped drift; 47-check source gate + deterministic isolated/integration tests PASS |
| API-4 Positive Schema Enforcement | `IMPLEMENTED_TESTING_DEFERRED` | immutable reviewed profiles; LEARN/DETECT/ENFORCE, exceptions, rollback, bounded durable violation evidence; API-4 7/7 + race + 46-check source gate PASS |
| API-5 JWT + Identity-aware Policy | `IMPLEMENTED_TESTING_DEFERRED` | verified JWT/JWKS identity context, DETECT/ENFORCE operation policy, bounded durable evidence; API-5 17-test + race + 72-check source gate PASS |
| API-6.1 Sequence Foundation | `IMPLEMENTED_TESTING_DEFERRED` | bounded async sessions/transitions, normalized operation IDs, verified/keyed-private correlation, TTL/caps, atomic snapshots, persistence/admin visibility; source gate 33 PASS; Go tests/race `BLOCKED_ENVIRONMENT/NOT_RUN` |
| API-6.2 Workflow Learning | `IMPLEMENTED_TESTING_DEFERRED` | LEARN-only workflow model; source gate 58 PASS; Go 1.25 targeted/race BLOCKED_ENVIRONMENT/NOT_RUN |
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

## Project
WAF Proxy

## Patch Ledger
- `patch.md` is the required current-patch handover and manual version-control
  ledger. Every future source/schema/UI/test/build change must update both this
  handoff and `patch.md`.
- Stage-completion feedback after documentation/handoff updates must end with
  current Taiwan time: `YYYY-MM-DD HH:mm:ss UTC+8 (Taiwan)`.
## AI Git Workflow

AI may perform normal Git operations:

- `git pull`
- `git add`
- `git commit`
- `git push`

Before pushing:

- Run relevant tests and validation checks.
- Update `AI_HANDOFF.md` with completed work, verification results, and next recommended steps.
- Review `git diff` and `git status`.
- Ensure no secrets, credentials, generated binaries, temporary files, or unrelated changes are included.

Never:

- Force push.
- Rewrite history unless explicitly approved.
- Delete branches or change remotes without approval.

## Multi-Agent Coordination

- GitHub is the source of truth.
- Before starting work, synchronize with the latest repository state.
- Do not assume another AI agent's uncommitted local changes exist.
- Do not modify the same repository concurrently with another AI agent unless the work is isolated by branch.
## Objective
Continue development and improvement of the WAF proxy without making major
architectural changes until the imported baseline has been verified on a host
with the required toolchains and Linux runtime dependencies.

## Baseline Date
2026-09-03 (Asia/Taipei; request hot-path optimization slice)

## Repository State
- Branch: `main`, tracking `origin/main`.
- Current local baseline before this slice: `95ab964` (`lf modifed`); the
  uploaded repository also recorded `origin/main` at that commit.
- The worktree was clean before this hot-path slice. Source, UI, configuration,
  tests, README, and handoff documentation are now intentionally modified but
  remain uncommitted and undeployed.
- A `git pull --ff-only` synchronization attempt was made before implementation,
  but the execution environment could not resolve `github.com`. Do not infer
  from that failure that the public remote still points to `95ab964`; synchronize
  on a networked host before merging or pushing.
- No credentials, private keys, generated binaries, dependency directories, or
  local production config were added by this slice.

## Documentation Synchronization on 2026-08-28
- Updated the stale repository base from `8d9c003` to the post-PR-merge main
  baseline `3186015`.
- Reconciled Git policy with `AGENTS.md`: normal pull/add/commit/push operations
  are allowed, while force-push, history rewrite, branch deletion, and remote
  changes remain approval-gated. A user instruction for a particular task may
  still narrow those permissions.
- `patch.md` remains the authoritative concise patch/version ledger; this file
  retains the detailed review, scan evidence, decisions, and implementation
  history.
- No functional implementation or verification claim changed in this sync.

## Architecture and Main Components
- **Core service and configuration (`main.go`)**: a Go 1.25 module pinned to Coraza v3.7.0. It
  defines the node -> member -> pool -> site model, configuration migration and
  validation, per-site Coraza WAF construction, reverse proxies, request logging,
  runtime construction, and atomic runtime swaps on Apply.
- **Data-plane listeners (`listeners.go`, `freebind_*.go`, `ipmanage.go`)**:
  live reconciliation of HTTP/TLS listen sockets; host/SNI routing; Linux
  `IP_FREEBIND`; optional interface address management using `CAP_NET_ADMIN`.
- **Load balancing (`pool.go`)**: weighted round robin, least connections,
  client-IP hash, and random selection; TCP/HTTP/none health monitors with
  rise/fall state and fail-open behavior when all members are down.
- **WAF policy layer (`main.go`, `profiles.go`, `fieldpolicy_test.go`)**:
  Coraza/SecLang rules, named base policies, URL-scoped page policies, virtual
  patches, allow-listed per-field validation, and content-derived profiles.
- **Learning and discovery (`sitemap.go`, `sitemap_persist.go`, `discovery.go`,
  `learn.go`, `profiles.go`)**: passive site maps, an opt-in crawler, discovered
  form shape, traffic/rule aggregation, and reviewed tuning suggestions.
- **AI analysis (`ai.go`)**: asynchronous OpenAI-compatible/Anthropic request
  analysis, redaction, structured verdict validation, site-scoped expiring
  blocklists, and fail-open worker queues. AI calls are not in the proxy hot path.
- **Management plane (`admin.go`, `users.go`)**: localhost-default HTTP API and
  embedded `static/admin.html`, bearer/session authentication, RBAC, users,
  audit records, draft versus live configuration, logs, and operational APIs.
- **Operations/integrations**: HA config synchronization (`ha.go`), syslog
  (`syslog.go`), notifications/webhooks (`notify.go`), metrics (`metrics.go`),
  watchdog support (`watchdog.go`), and signed self-update/rollback
  (`update.go`, `internal/sigupdate`).
- **Deployment**: Debian/Ubuntu systemd installation scripts, a hardened unit,
  interface setup, diagnostics, upgrade/uninstall scripts, and external OWASP
  CRS rules expected under `/etc/waf/crs`.
- **Frontend migration (`web/`)**: an optional Vite/Preact migration target.
  It is not the shipping console. Only the shell, notification bell, and HA tab
  are ported; Config, Pools, Policies, AI Setup, Site Map, and file browser are
  explicit stubs/TODOs. Go currently embeds and serves `static/admin.html`.

## Build, Test, and Development Commands
- Full release build: `./build.sh`
  - requires Go >=1.25, runs `go mod tidy -diff`, vet/tests/race and the real-Coraza gate before producing binaries; native VectorScan builds use CGO/libhs and are not self-contained static binaries.
- Direct backend checks: `go test ./...`, `go vet ./...`, and `go build ./...`.
- Frontend migration development: `cd web && npm install && npm run dev`.
- Frontend migration build: `cd web && npm install && npm run build`; output is
  intended for `static/app`, but it is not yet embedded or served.
- Deployment diagnostics: `sudo /opt/waf-proxy/waf-doctor.sh` after installation
  (or `sudo ./waf-doctor.sh` from the source checkout where appropriate).
- There is no Makefile and no configured CI workflow in this import.

## Verification Performed
- `bash -n build.sh install.sh setup-interfaces.sh uninstall.sh upgrade.sh waf-doctor.sh`
  - PASS: all shipped shell scripts parse successfully.
- `jq empty config.sample.json`
  - PASS: sample configuration is valid JSON.
- Confirmed both the sample's global rules path and default policy rules path
  resolve to `/etc/waf/coraza.conf`.
- Inspected test inventory: 20 Go tests covering AI redaction/config/verdict and
  blocklist behavior, field-policy directive/validation/discovery behavior, and
  signed-update verification/path safety/apply/rollback.
- Reproducibility baseline on a Windows development host using the checksum-
  verified official Go 1.26.0 toolchain:
  - `go mod tidy` completed and generated `go.sum`; it normalized the `go`
    directive to `1.22.0` and recorded Coraza's indirect dependencies in
    `go.mod`.
  - `go mod verify` — PASS (`all modules verified`).
  - `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...` — PASS.
  - Linux root and `internal/sigupdate` test binaries compiled successfully via
    `go test -c`; they cannot be executed on the Windows host.
  - A Linux/amd64 static release-style binary built successfully with
    `-trimpath` and stripped ldflags (13,955,234 bytes).
  - Native Windows `go test ./...` — FAIL at root package compile because
    `update.go` references `sigupdate.ReExec`, which has no Windows
    implementation. `internal/sigupdate` tests themselves passed. This is a
    portability defect, not a Linux deployment regression.
- Linux VM verification on 2026-08-17 using Go 1.26.0:
  - `VERSION=2026.08.17-ai2 COMMIT=local-ai-safety ./build.sh` — PASS through
    `go mod tidy`, `go vet`, `go test`, and static binary build.
  - `go test` passed for both `waf-proxy` and `waf-proxy/internal/sigupdate`.
  - The service started successfully under systemd after allowing `AF_NETLINK`
    in `RestrictAddressFamilies`, which Go requires for interface discovery.
  - Managed-IP reconciliation was verified on data interface `ens37`: existing
    `192.168.1.71/21` plus managed `192.168.1.80/21`; the service was active and
    listening on both addresses at port 443.
  - `/etc/waf/config.json` was verified as valid JSON and retained ownership
    `waf:waf` with mode `0600`.
- Frontend build was not run; the migration remains non-shipping and has known
  dependency/lockfile gaps.
- Hybrid Form Discovery validation on 2026-08-18:
  - New tests cover URL-encoded/JSON/multipart name-only parsing, value
    non-retention, body restoration, passive+crawled merging, action indexing,
    safe observed-GET crawl seeds, and same-origin form-action normalization.
  - `go test -count=1 ./...` — PASS in an isolated Windows test copy using a
    test-only Windows `ReExec` shim for the separately documented platform gap.
  - `go vet ./...` — PASS in the same isolated test copy.
  - `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go vet ./...` — PASS against the
    actual source tree.
  - Linux root and `internal/sigupdate` test binaries compiled successfully.
  - Linux/amd64 static release-style build — PASS (13,979,810 bytes; SHA-256
    `9C7AB8597E7A9B910548745EB3F65A33A938D37670874F78F28097FCB7802317`).
  - Shipping `static/admin.html` inline JavaScript parsed successfully with
    Node (`new Function` syntax check).

## Known Incomplete or Broken Areas
- Windows now has a `ReExec` implementation that starts the replacement binary
  with inherited arguments/environment/standard streams and exits the parent.
  Native Windows compile, tests, and vet pass; production deployment remains
  Linux/systemd, where the existing atomic `syscall.Exec` behavior is unchanged.
- **The Vite/Preact migration is intentionally incomplete** and must not replace
  `static/admin.html` yet. Most application tabs are stubs.
- **The frontend manifest/config are inconsistent**: `web/vite.config.js`
  statically imports `@preact/preset-vite`, but that package is absent from
  `web/package.json`. The documented try/catch cannot recover from an unresolved
  static import, so a clean `npm install && npm run build` is expected to fail.
- **No frontend lockfile is tracked**, so the optional migration build is not
  reproducible.
- **Automated coverage is narrow for the service's scope**: there are no direct
  tests for config validation/migration, listener reconciliation and host/SNI
  routing, load-balancer algorithms and monitor state, admin auth/RBAC and draft
  Apply behavior, HA synchronization, or end-to-end WAF proxying.
- Linux/systemd validation now covers service startup, the systemd netlink
  sandbox requirement, managed IP assignment, and two TLS listen sockets on a
  real data interface. It does **not** yet constitute a full integration suite:
  Host/SNI routing, WAF detection/blocking, pool failover, draft/live Apply,
  graceful drain, HA, watchdog, and signed update still need repeatable tests.
- The source comment near the top of `main.go` still says listener-set/TLS
  changes require restart, while the implementation and later documentation say
  listener changes reconcile live. This is a documentation inconsistency, not a
  demonstrated runtime defect.

## Security and Operational Notes
- Admin defaults to `127.0.0.1:9090`; off-loopback binds require TLS and startup
  checks prevent obvious management/data-plane overlap.
- The systemd service runs as user `waf`, with privileged-port and optional
  managed-IP capabilities. Review whether `CAP_NET_ADMIN` is needed per deployment.
- AI is asynchronous/fail-open and redacts credential headers, but its configured
  API key and the HA peer token are stored in the `0600` config file; protect it
  as a secret.
- Signed updates are disabled unless a publisher public key is configured, and
  update actions are admin-only and localhost-only.
- The packaged `coraza.conf` requires an external OWASP CRS installation before
  a production config using it can compile.

## Important Decisions
- Preserve the current single-process architecture and atomic runtime model for
  now; no architectural refactor was made during baseline review.
- Treat `static/admin.html` as the production console until all Vite/Preact tabs
  are ported, built, embedded/served, and functionally tested.
- Treat draft persistence and live Apply as separate operator workflows; changes
  to this behavior require focused tests because Apply rebuilds WAFs and swaps
  the running runtime.
- Hybrid passive discovery captures at most 64 KiB for POST/PUT/PATCH supported
  content types, restores the request body before Coraza/backend handling, and
  persists only allow-listed field names after a backend response. Field values
  and uploaded content are never placed in discovery state.
- Crawler and passive fields merge by method/action/name with HTML metadata
  authoritative for type and required flags. Discovery provenance is exposed as
  `discovery_source` (`passive`, `crawled`, or `both`) so it cannot collide with
  Page Policy's existing `source` (`ARGS_POST`/`ARGS`).
- Active discovery seeds previously observed GET paths and follows same-origin
  form actions with GET only; it still never submits forms or authenticates.

## Recommended Next Steps
1. Turn the successful local checks into a deployed Linux integration smoke test
   with temporary ports/backend and a local CRS checkout: startup, health
   endpoint, Host routing, WAF detection,
   pool failover, draft save, live Apply, and graceful drain.
2. Add focused tests for admin authentication/RBAC, draft persistence/live Apply,
   monitor rise/fall behavior, and listener reconciliation across real sockets.
3. Keep `web/` experimental and non-shipping until every tab is ported and a
   lockfile plus feature-parity tests make its build reproducible.
4. After the deployed checks, choose the
   next focused feature or defect; avoid broad refactoring before test coverage
   protects runtime Apply and listener behavior.

## Changes Made During This Baseline
- Generated and reviewed `go.sum` using `go mod tidy`; `go.mod` now includes the
  tidy-normalized Go version and indirect dependency graph.
- Updated this handoff with reproducibility, VM/systemd, managed-IP, and Windows
  portability results.
- No application source, runtime configuration, frontend, or architecture
  changes were made in the committed baseline.

## Hybrid Form Discovery
- Added privacy-safe passive field-name discovery for URL-encoded, top-level
  JSON, and multipart write requests, with bounded capture and body restoration.
- Passive observations are committed only after the request reaches a backend
  and receives a response; WAF-blocked requests do not seed field suggestions.
- Merged passive and crawler fields without retaining values, and indexed HTML
  form metadata by resolved action path so `/login` policies can use forms
  rendered on another page.
- Extended crawler seeds with previously observed GET paths and same-origin form
  actions; added completed pages/forms/fields counters.
- Updated the shipping console to show completion summaries and discovery
  provenance, and to seed POST/PUT/PATCH actions without confusing provenance
  with Page Policy request source.
- Added `hybrid_discovery_test.go` and updated the README.

## Recommended Next Step for Hybrid Discovery
1. Build/deploy on the Linux VM and submit a real login once. Confirm `/login`
   exposes passive `username`/`password` fields, preserves backend request body,
   and upgrades provenance to `both` after a successful Discover crawl.
2. Keep policy application manual; do not auto-apply field suggestions during
   the first runtime smoke test.

## Local Coverage Expansion on 2026-08-19
- Added a Windows `sigupdate.ReExec` implementation; native Windows root and
  `internal/sigupdate` tests plus `go vet ./...` now pass without a test shim.
- Added focused tests for legacy config migration, draft/full validation,
  managed-IP shape, weighted round robin, least connections, IP hash, health
  filtering, and all-members-down fail-open behavior.
- Added an in-process runtime smoke test for exact/wildcard/catch-all Host
  routing and `/healthz` transition from 200 to draining 503.
- Marked `web/` explicitly experimental and non-shipping. The production UI
  remains `static/admin.html`; no incomplete Vite output is served.
- Verified a clean source copy with `go mod verify`, native `go test -count=1
  ./...`, native and Linux-target `go vet ./...`, Linux test compilation, and a
  stripped Linux/amd64 build (13,979,810 bytes; SHA-256
  `3DCB0E4B78912BDDFD96933098B8D21873F48B18F657B0B0C7D3405E919FA257`).
- Corrected the stale `main.go` comment: listener/TLS changes reconcile live.
- Deployed systemd, real-socket Apply/drain, WAF blocking, and failover smoke
  checks still require the Linux VM; local tests do not claim those results.

## Per-Field Custom Policies on 2026-08-19
- `FieldPolicy` now supports an optional `allow_pattern` per field. It is
  combined with that field's profile, required flag, length limits, and
  field-only CRS exclusions; sibling fields on the same form are unaffected.
- Patterns are limited to 512 bytes, compiled with Go's regexp validator, and
  rejected if the policy expression contains literal double quotes or line
  breaks before SecLang generation. This protects policy syntax; quotes in
  submitted field values remain governed by the selected pattern (for example,
  `[[:graph:]]` permits visible quote characters).
- The shipping `static/admin.html` editor exposes one custom allow-regex input
  per field. Existing configurations remain compatible because an empty pattern
  preserves the previous profile-only behavior.
- Focused tests prove different directives for `user_id` and `password`, reject
  malformed/injection-shaped patterns, and compile the generated directives
  with Coraza. Native tests/vet, Linux vet/test compilation/build, and shipping
  UI JavaScript syntax all pass. Linux build SHA-256:
  `246151E7BF958EE097A3726B728D90EF271CA9E317243512C1E6AF73434688BE`.

## PKI Slice 1: Backend CA Trust on 2026-08-19
- Added pool-scoped `BackendTLSConfig` with `use_system_ca`, custom PEM
  `ca_files`, `server_name`, and reserved CRL fields. An omitted system-CA flag
  defaults to true for backward-compatible HTTPS pools; HTTP pools are unchanged.
- HTTPS proxy traffic and HTTPS health monitors share the pool's validated
  `tls.Config`. TLS 1.2 is the minimum, standard Go chain/hostname verification
  remains enabled, and there is no skip-verify option.
- Custom CA bundles are appended to the OS trust store by default. Operators may
  explicitly disable the OS store, but full Apply validation then requires at
  least one custom CA. Files are limited to 8 MiB and strictly parsed as PEM
  certificate bundles; empty, malformed, unknown-block, trailing-data,
  duplicate-path, and unreadable inputs fail before runtime swap.
- Draft validation checks schema/enums/ranges without requiring files to exist.
  Full validation and runtime construction load the trust material. Failed Apply
  therefore retains the old runtime under the existing atomic Apply model.
- `revocation_mode`, refresh, and CRL source fields are reserved in the schema
  but full Apply rejects them until Slice 2 implements real revocation checking;
  the service never silently claims hard-fail CRL behavior.
- The shipping pool editor exposes OS CA selection, custom CA file paths, and a
  server-name override. `README.md` and `config.sample.json` document the model.
- Tests dynamically generate CA/leaf material and cover custom-root proxying,
  untrusted roots, hostname mismatch, TLS 1.1 rejection, malformed/oversized CA
  files, HTTP-pool misuse, isolated empty stores, system-CA defaults, and old
  HTTP behavior. No private key fixture or production secret is stored.
- Native `go test -count=1 ./...`, native/Linux `go vet ./...`, Linux test
  compilation, shipping UI JavaScript parsing, and sample JSON validation pass.
  `CGO_ENABLED=0` Linux/amd64 static build: 14,000,290 bytes, SHA-256
  `A5FF6CC1607C94796C76D84AD9F6BDE21F67B2A5ED548D7C9DC6AAA82B932862`.
- No PKCS#11 dependency was added, so the static-build assumption is unchanged.
  Next PKI slice: static CRL parsing, issuer/signature/time validation, immutable
  snapshot, and soft/hard handshake enforcement before adding URL refresh or HSM.

## PKI Slice 2: Static CRL Enforcement on 2026-08-20
- Static pool CRLs now support strict PEM `X509 CRL` bundles and DER files, with
  an 8 MiB per-file limit, at most 32 files/lists, duplicate/blank-path checks,
  and rejection of malformed/trailing/unknown PEM data.
- Apply rejects CRLs whose `thisUpdate` is too far in the future or whose
  `nextUpdate` is absent/expired (five-minute clock skew). For custom CA files,
  matching CRL signatures are also checked at Apply. System-store issuer
  certificates are not enumerable through Go's `CertPool`, so their signature
  check occurs during the verified TLS handshake instead.
- CRLs are loaded into an immutable snapshot behind `atomic.Pointer`; TLS
  handshakes perform no file or network I/O. Standard Go chain and hostname
  verification remains enabled and runs before `VerifyConnection`.
- Every non-root certificate in the verified chain is checked. A valid matching
  CRL that lists a leaf or intermediate serial always fails closed. Soft mode
  allows missing issuer coverage; hard mode requires coverage for every leaf and
  intermediate and requires at least one configured static CRL.
- Wrong issuer signatures, expired/future lists, and revoked serials fail the
  connection in both modes. Failed Apply retains the old runtime and snapshot.
- URL CRLs and `refresh_sec` remain explicitly rejected until Slice 3; there is
  no downloader, background updater, status API, or manual refresh API yet.
- The shipping pool editor, README, and sample config now expose static CRL
  files plus soft/hard mode. Tests dynamically generate all keys/certificates/
  CRLs and cover valid/unrevoked, revoked leaf, revoked intermediate, missing
  coverage, wrong signature, expired, future, malformed, and PEM/DER parsing.
- Native `go test -count=1 ./...`, native/Linux `go vet ./...`, Linux test
  compilation, UI JavaScript parsing, sample JSON validation, and the
  `CGO_ENABLED=0` Linux build pass. Static binary: 14,020,770 bytes, SHA-256
  `E0AC425D40250AB0AED46BDBFE23BA4C180B366FEF3C322C3026B7D7AC988A03`.
- Next PKI slice: SSRF-safe URL downloader, refresh deduplication/scheduling,
  atomic last-known-good swap, `/api/pki/status`, manual refresh, RBAC, and audit.
## Feature Roadmap Review on 2026-08-21

Session type: Claude Code Web/cloud, branch `claude/test-e5j6pr`. This was a
read-and-review session. **No application source, configuration, or frontend
files were changed.** The only modified file is this handoff.

### Verification performed this session
- Container toolchain: Go 1.24.7 (linux/amd64), Node v22.22.2, module proxy
  reachable. Note `go.mod` still declares `go 1.22.0`; 1.24.7 builds it cleanly.
- `go vet ./...` — PASS.
- `go test ./...` — PASS (`ok waf-proxy`, `ok waf-proxy/internal/sigupdate`).
- No systemd, no `CAP_NET_ADMIN`, and no privileged ports in this container, so
  the deployed-VM items in the earlier next-steps list remain unverified here.

### Findings confirmed by code inspection
- **Client IP is the TCP peer everywhere except the AI path.** `clientIP()`
  (`main.go:1375`) returns `RemoteAddr` only. It feeds `ip_hash` member
  selection (`main.go:1336`), the access ring (`main.go:1005`), syslog
  forwarding (`main.go:1010`), and the backend error log (`main.go:1355`); the
  Coraza engine likewise sees `RemoteAddr` through `txhttp.WrapHandler`
  (`main.go:865`). Only `ai.go` resolves a real client address, via its own
  `TrustedProxyCIDRs` (`ai.go:73`, chain walk at `ai.go:510`).
  Consequence behind any CDN, upstream load balancer, or SNAT device: `ip_hash`
  collapses onto one member, the learner's distinct-client signal — the basis of
  its false-positive-versus-attack discrimination — degrades to a single client,
  and every log/SIEM record names the upstream instead of the origin. Nothing
  errors; the results are silently wrong. Treated below as a prerequisite, not
  as an isolated defect.
- **`web/vite.config.js` cannot build**, as previously documented. Line 2
  statically imports `@preact/preset-vite`, which is absent from
  `web/package.json`; the `try`/`catch` around `preact()` cannot recover an
  unresolved static import. No lockfile is tracked. Still non-shipping.
- **`MANIFEST.md` status is stale.** It states the code "has never been compiled
  or run by its author", which the 2026-08-17 VM results and this session's
  passing vet/test contradict.
- No rate limiting, connection capping, or throttling exists anywhere in the
  tree. No manual IP allow/deny list exists — only the AI may add a block. No
  block page, request-correlation ID, or GeoIP/ASN support exists.

### Owner decisions on 2026-08-21
The owner reviewed five candidate features and approved four. Recorded here so a
later session does not relitigate them.

1. **Approved — trusted-proxy client IP + L7 abuse control.** Scope named
   honestly: this is **not** DDoS mitigation. Volumetric L3/L4 attacks cannot be
   answered inside this process and belong to the ISP, a scrubbing provider, or
   an upstream firewall; the product should not claim otherwise, consistent with
   its existing refusal to fake VIP failover. What is in scope is application-
   layer abuse where each request is cheap to send and expensive to serve:
   credential stuffing and brute force, scraping, and API abuse.
2. **Approved — manual IP allow/deny lists**, CIDR-aware, allow wins over deny,
   global or per-site, optional TTL, reusing the AI blocklist enforcement path.
   GeoIP/ASN filtering is a later increment, not part of the first delivery.
3. **Approved — custom block page plus request correlation ID**, stamped onto
   the match record, access log, and syslog event so a user-reported block can
   be traced to the rule that caused it.
4. **Approved — persistence for security state.** The AI blocklist, learner
   aggregates, notification queue, sessions, and audit ring are in-memory and
   are discarded on every restart and upgrade. `sitemap_persist.go` is the
   existing pattern to follow.
5. **Declined — response-side DLP.** Outbound PHI/PII pattern matching was
   considered and rejected by the owner for now. Do not implement it without a
   new decision.

### Recommended next step
Implement item 1 as a single change, in this order:

1. Promote trusted-proxy handling to global configuration and resolve one
   authoritative client address per request. Apply it to the Coraza connection
   address, `ip_hash`, the access ring, syslog, and the learner. Fold `ai.go`'s
   per-connector `TrustedProxyCIDRs` into the global setting, preserving its
   existing behaviour and tests. Default with no trusted proxies configured must
   remain today's behaviour: use `RemoteAddr`.
2. The hot-path limiter core is now implemented as a sharded continuous token
   bucket keyed by site + resolved identity, with bounded/pruned state and a
   concurrent-request cap. Remaining work from the original plan is per-site and
   per-PagePolicy configuration overrides, optional time-boxed blocklist action,
   and actual TLS-handshake-rate enforcement. Do not describe those remaining
   items as implemented. Slowloris coverage remains through
   `read_timeout_sec`/`idle_timeout_sec`.
3. Surface it in the shipping console (`static/admin.html`): limits in the
   page-policy editor, live counters, and notification-bell events on trip.
4. Have discovery suggest limits for authentication endpoints, reusing the
   established learn → suggest → review → apply flow. Nothing auto-applies.

**Constraint carried into implementation:** the limiter is the first component
to sit in the request hot path. Every other subsystem here — AI, syslog,
learner, notifications — is asynchronous and fail-open by deliberate design.
Preserve that discipline: sharded counters, no global lock, and fail-open on any
internal limiter error. Ship the hot-path tests with the feature.

### Deferred, still open
- The integration coverage described in the earlier next-steps list is
  unchanged and still outstanding: admin authentication/RBAC, draft-versus-Apply
  semantics, listener reconciliation over real sockets, WAF blocking, pool
  failover, and drain. Much of it runs in a container without systemd; only
  systemd behaviour, managed-IP assignment, privileged ports, the two-NIC setup,
  and the real-login hybrid-discovery check require the Linux VM.
- `web/` remains experimental and non-shipping; the config defect and missing
  lockfile were not fixed in this session.
- `MANIFEST.md`'s stale status line was not corrected in this session.

## Static and Dynamic Scan on 2026-08-21

Run against the pre-PKI tree on branch `claude/test-e5j6pr` in the Claude Code
cloud container (Go 1.24.7). **No application source was changed.** All scan
scaffolding was created outside the repository; `git status` was clean
afterwards and `go mod verify` reported all modules verified.

### Tools installed and run
`staticcheck`, `gosec`, and `govulncheck` were installed via `go install`;
`golangci-lint` was already present. `semgrep`, `shellcheck`, and `nuclei` were
not available and were not used.

### Static results
- `go vet ./...` — clean.
- `staticcheck ./...` — 2 findings, both unused functions (see below).
- `golangci-lint run ./...` — 20 findings: 17 `errcheck` on `Close()`/`Remove()`
  in cleanup paths, 1 De Morgan style suggestion (`main.go:1309`), 2 unused.
- `gosec -severity=low -confidence=low ./...` — 27 findings over 21 files and
  8,532 lines: 8 HIGH, 11 MEDIUM, 7 LOW (1 additional low-confidence entry).
- `gofmt -l .` — 10 files, all consistent with the project's compact style.
- `bash -n` — all six shipped scripts parse.
- `node --check` on the 83,446 bytes of inline JavaScript extracted from
  `static/admin.html` — parses.
- Secret scan for private keys and provider token patterns — nothing found.
- `go mod verify` — all modules verified.

**Every gosec HIGH was triaged against the source and none is exploitable.** The
triage table is now recorded in README.md under "Security scanning &
verification" so future sessions do not re-litigate it: G115 ×3 are conversions
that cannot overflow, G404 ×2 are non-security uses of `math/rand`, G402 is the
documented `tls_skip_verify` syslog option, G702/G703 flag the sigupdate
path-safety logic its own tests already cover, and G204 is a shell-less
`exec.Command` whose arguments are validated by `net.ParseIP` and
`net.Interfaces()`.

### Static findings worth acting on
- `ipManager.releaseAll` (`ipmanage.go:282`) is unreachable, and its doc comment
  claims it is "called on shutdown". The drain test confirms shutdown never
  releases managed addresses. This matches README's statement that managed IPs
  survive routine restarts, so the behaviour is presumed intentional and **the
  comment is stale**. It is nevertheless dead code in a `CAP_NET_ADMIN` path;
  either wire it up or correct the comment, and say which was intended.
- `signalStore.get` (`profiles.go:410`) is unused dead code.

### Dynamic results
A race-instrumented binary was run live against a throwaway backend on a
separate loopback address, using a minimal SecLang ruleset (no CRS available in
the container). All of the following passed:

- **No data races and no panics** under roughly 1,440 concurrent requests across
  8 workers while five live config Applies swapped the runtime mid-traffic.
  `go test -race -count=1 ./...` also clean. This is the first direct evidence
  that the atomic runtime swap is safe under concurrent load.
- The **management/data-plane separation check** refused startup when the admin
  IP collided with a data-plane listener — verified working, not merely present.
- **Admin authentication**: 401 unauthenticated and with a wrong token across
  `/api/config`, `/api/users`, `/api/audit`, `/api/ai/blocklist`; 200 with the
  correct token.
- **Signed update fails safe**: `/api/update/status` returned 404 with no
  publisher key compiled in.
- **Host routing**: 421 for an undeclared Host and for a missing Host header.
- **WAF enforcement**: SQLi and XSS blocked (403) in query string and POST body;
  benign traffic passed.
- **Draft versus Apply**: draft save returned 200, the live runtime kept serving
  the previous hostname, and the draft-only hostname correctly did not serve.
- **Graceful drain**: `SIGTERM` held `/healthz` at 503 for exactly three seconds
  before listeners closed, logging "stopped cleanly".
- **Request smuggling (CL.TE)**: no desync. The pipelined request appeared in the
  WAF's own access ring, proving it was inspected rather than tunnelled.
- **Protocol abuse**: 8 KB header, 16 KB URL, null bytes, CRLF injection, and an
  unknown method were all handled without error.

### Dynamic evidence for the client-IP finding
A request carrying `X-Forwarded-For: 9.9.9.9` and `X-Real-IP: 8.8.8.8` reached
the backend with both headers rewritten to `127.0.0.1`, the TCP peer. Inbound
XFF is therefore replaced, not appended. Spoofing is correctly neutralised, and
the same mechanism means that behind a CDN or upstream load balancer the backend
also loses the true client address, not only `ip_hash`, the access log, syslog,
and the learner. This is stronger evidence than the earlier code reading and
raises the priority of the trusted-proxy work recorded in the roadmap section
above.

### Open item: dependency vulnerability scan did not run
`govulncheck ./...` **failed**: the container's network policy answers 403 to
`CONNECT vuln.go.dev:443`, so the vulnerability database could not be fetched.
No CVE cross-check has been performed against the dependency tree (Coraza
v3.3.2, libinjection-go v0.2.2, gjson v1.18.0, `golang.org/x/net` v0.34.0 and
the rest). `go mod verify` passing proves checksum integrity only. **Run
`govulncheck ./...` on a host with access to `vuln.go.dev` and treat the release
as unscanned until it passes.**

### Scan coverage limits
Not exercised in this environment: TLS and SNI paths (no certificates), HA,
AI analysis (disabled), managed-IP assignment, systemd behaviour, and privileged
ports. One probe initially looked like a WAF miss — encoded `%2e%2e%2f`
returning 200 — but the cause was the hand-written test rule lacking
`t:urlDecodeUni`, not an engine defect. Recorded so it is not logged as a bug.

## PKI Scan and Rebase on 2026-08-24

The two sections above were written against the pre-PKI tree and are retained
as the record of that session. They are still accurate on this commit: `clientIP`
(`main.go:1388`) continues to return the TCP peer, trusted-proxy resolution
remains confined to `ai.go`, and no rate limiting exists. The approved roadmap
therefore stands unchanged.

One claim in them is now out of date and is corrected here: automated coverage
is no longer narrow across the board. The suite has grown from 20 tests to **43**,
and mTLS/CRL is now the best-covered subsystem in the project.

### Verification of the PKI slices on this commit
- `go build ./...`, `go vet ./...` — clean.
- `go test ./...` — PASS (`waf-proxy`, `internal/sigupdate`).
- `go test -race -count=1 ./...` — PASS, no data races.
- The six static-CRL tests pass, covering revoked and valid serials, soft versus
  hard behaviour on missing coverage, wrong-issuer signatures, expired, future
  and malformed CRLs, leaf plus intermediate checking, and DER parsing.

### Static analysis of the PKI code
- `gosec` reports one finding in `pki.go`: G304 at `readPKIFile` (`pki.go:123`),
  opening an operator-supplied path. Reading operator-specified CA and CRL files
  is the function's purpose; same class as the pre-existing G304 findings.
- `staticcheck` reports SA1019 at `pki.go:256`: `RevocationList.RevokedCertificates`
  is deprecated since Go 1.21. The code deliberately checks both that field and
  `RevokedCertificateEntries`, which is the safe combination; the warning is
  expected, but it will need removing when the field is eventually deleted.
- `ipManager.releaseAll` and `signalStore.get` remain unused on this commit.

### Fuzzing of the untrusted-input parsers
Temporary fuzz targets were written for the parsers that consume attacker- or
operator-supplied bytes, run, and then removed; they are not part of the tree.

- `parseCRLFile` — 47,882 executions, 25 corpus entries, no crash.
- `appendCABundle` — 19,951 executions, 32 corpus entries, no crash.
- `validateBackendServerName` — 419,801 executions, 105 corpus entries, no crash.

No panics, hangs, or crash corpus were produced. Worth making permanent: these
targets are cheap and cover the highest-risk parsing surface in the codebase.

### Review observations on pki.go, none security-critical
- `crlStore.verify` returns after processing the first verified chain, so only
  `VerifiedChains[0]` is checked. Go orders that chain first, so this is
  defensible, but the `return nil` inside the loop makes it read as if all chains
  are checked when only one is.
- `appendCABundle` calls `strings.TrimSpace(string(rest))` each iteration, which
  copies the remaining bundle every time; `parseCRLFile` uses `bytes.TrimSpace`
  on the same pattern and does not. Load-time only and bounded by the 8 MiB cap,
  so this is a consistency cleanup rather than a defect.
- `validateBackendServerName` compiles its regular expression on every call
  instead of once at package level.
- Bounds are sound throughout: 8 MiB per file, 32 CA files, 32 CRL lists, five
  minutes of clock skew enforced in both directions, and TLS 1.2 as the floor.
  No `InsecureSkipVerify` anywhere in this code.

### Branch state
`claude/test-e5j6pr` has twice been rebuilt on the current `main` rather than
rebased commit-by-commit, because this handoff was restructured underneath it
each time. The three review and scan sections are re-applied to the current
documents on each rebuild rather than merged mechanically; treat the newest
copy of this file on `main` as authoritative for structure, and these sections
as the record of what was reviewed, decided, and verified.

The matching `## Security scanning & verification` section in README.md is the
operator-facing half of the 2026-08-21 and 2026-08-24 scans and carries the
gosec triage table those scans refer to. Keep the two together; the scan record
above cites that table by name.

Note for later sessions: `AGENTS.md` and the AI Git Workflow section above now
grant normal Git operations, which the earlier sections predate. The rules that
remain are no force-push, no history rewrite without approval, and no branch or
remote changes without approval.

**Still open:** `govulncheck` has never run against this dependency tree; the
container blocks `vuln.go.dev`. The PKI slices add no new modules, so the gap is
unchanged in scope but now also covers untested certificate-handling paths.

## Candidate: Field-Scoped Learner Suggestions on 2026-08-24

**Status: candidate, not approved.** This is a fifth item proposed after the four
approved on 2026-08-21 and is recorded here for a decision before any build. Do
not start it on the strength of this section alone.

### The requirement
Page policies scope by path, so the finest automatic unit today is "exclude rule
942100 on `/login`". The operator need is finer: a password field may legitimately
contain a quote while a comment field on the same path must stay fully inspected.
The correct unit is therefore **path plus field name**, not path alone. True
per-form scoping is not achievable at the HTTP layer — two forms POSTing to one
URL are indistinguishable unless their field names differ — so field name is both
the practical and the correct key.

### Already built; do not rebuild
A prior analysis concluded this capability was merely "underexposed". That
understates the current state. Verified on this commit:

- The engine emits per-field removal in three places: `PagePolicy.ExcludeTargets`
  at `main.go:1114`, per-field `FieldPolicy` exclusions at `main.go:1119`, and
  policy-level exclusions at `main.go:1264` (global `SecRuleUpdateTargetById`
  or path-gated `ctl:ruleRemoveTargetById`).
- `PageExcludeTarget{RuleID, Target}` exists at `main.go:104`, wired into
  `PagePolicy.ExcludeTargets` at `main.go:134`.
- `FieldPolicy` (`main.go:109`) already carries `Name`, `Source`, `Profile`,
  `AllowPattern`, `Required`, `MinLength`, `MaxLength`, and `ExcludeRuleIDs`,
  with a per-field editor in `static/admin.html` and coverage in
  `fieldpolicy_test.go` proving `user_id` and `password` compile to different
  directives on the same form.

**An operator can already achieve the stated goal through the console today.**
The gap is not enforcement and not the UI for hand-authored policy.

### The actual gap
The learner cannot *suggest* a field-scoped exclusion, because it never records
which field tripped a rule:

- `matchRec` (`admin.go:31`) carries Time, Site, RuleID, Severity, Phase, Client,
  URI, Msg, and Data. There is no matched-variable field.
- The WAF error callback (`main.go:1038`) reads `rule.Rule().ID()`, `Severity()`,
  `Phase()`, `ClientIPAddress()`, `URI()`, `Message()`, and `Data()`. `Data()` is
  the matched *value*, not the variable name; the variable is discarded.
- `ruleAgg` (`learn.go:31`) aggregates count, clients, and severity only, and
  `noteMatch(site, uri, ruleID, client, severity)` (`learn.go:101`) has no field
  parameter.
- `pageRecommendation.SuggestExcl` (`learn.go:142`) is `[]int` — rule IDs alone.
- `handleLearnApply` (`admin.go:658`) accepts `RuleIDs []int` and writes
  whole-rule, path-scoped exclusions.

### The API needed is available
Coraza exposes `types.MatchedRule.MatchedDatas() []MatchData`
(`types/rule_match.go:43`), and `MatchData` exposes `Variable()`, `Key()`, and
`Value()` (`types/rule_match.go:10`). `Key()` is the argument name. The callback
already holds the `MatchedRule`, so the data is one method call away.

### Implementation sketch
1. Capture the matched variable and key in the WAF callback; add a field to
   `matchRec`. Record the name only, never the value — the same rule the hybrid
   discovery work follows.
2. Thread it through `noteMatch` and key `ruleAgg` by rule plus field.
3. Change `SuggestExcl` to carry rule/target pairs rather than bare rule IDs, and
   propose `ruleRemoveTargetById=RULE;ARGS:field` when a rule fires repeatedly on
   one field from many distinct clients.
4. Extend `handleLearnApply` to write `ExcludeTargets` instead of whole-rule
   exclusions, and surface the rule/field pair in the Site Map and the bell.

### Security caveat, and why this must stay review-gated
Excluding a rule on a field is a real security decision. `ARGS:password
!942100` is correct for a value that is hashed and never concatenated into SQL,
and wrong for any field that reaches a query. Suggestions must remain
human-reviewed with no auto-apply, consistent with every other learner
suggestion in this product.

### Dependency worth noting
The learner's false-positive-versus-attack discrimination rests on counting
distinct clients, which is degraded by the client-IP defect recorded in the
2026-08-21 roadmap section. Field-scoped suggestions inherit that weakness, so
the trusted-proxy work should land first or the suggestions will be keyed on
unreliable client counts.

### Decision needed
Approve as a fifth roadmap item, defer behind the four approved on 2026-08-21,
or decline. Until then this section is a record of investigation only.

## Trusted-Proxy Client-IP Resolution on 2026-08-28

**Status: implemented locally; not committed or deployed.** This completes the
client-IP prerequisite in approved roadmap item 1. L7 abuse controls remain a
separate follow-up and were not added in this slice.

### Implementation

- Added root config `trusted_proxy_cidrs`. An empty list preserves the former
  edge behavior: the immediate TCP peer is authoritative and inbound XFF is
  ignored.
- Added one compiled request-path resolver in `clientip.go`. It accepts XFF only
  when the immediate peer is trusted, walks the chain right-to-left, and stops
  at the first untrusted hop. Invalid, over-4-KiB, or over-32-hop chains fail
  safely to the immediate peer. Configuration accepts at most 64 unique IPv4 or
  IPv6 CIDRs.
- The resolver runs outside logging, AI, Coraza, and proxying, so Coraza match
  records, `ip_hash`, access logs, syslog, learner client counts, AI block keys,
  and backend forwarding headers share one address.
- Backend `X-Forwarded-For` is rebuilt from the resolved address and
  `X-Real-IP` is replaced; client-supplied forwarding identity is never appended.
- Existing `ai.trusted_proxy_cidrs` is imported once into the global field on
  config load or admin PUT, then removed from the AI object on the next save.
- The shipping UI retains the control in Setup / AI but labels it explicitly as
  a global upstream-proxy trust setting. `config.sample.json` includes the new
  root field.

### Verification

- `go test -count=1 ./...`: pass on Go 1.26.0 Windows/amd64.
- `go vet ./...`: pass.
- Focused tests cover untrusted spoofing, one and multiple trusted proxies,
  right-to-left trust boundaries, IPv6, malformed/oversized fallback, legacy
  migration, draft validation, and canonical backend XFF/X-Real-IP.
- Shipping inline JavaScript parses with Node `--check`; sample JSON parses with
  `python -m json.tool`.
- `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath`: pass; binary size
  20,030,558 bytes, SHA-256
  `7932329870C7331436E6B463ED708E9C8F4CE5154AF0AF2804F5C88197894039`.
- Race tests were not run on this Windows host because no C compiler is
  installed (`go test -race` requires CGO). The ordinary suite and static Linux
  build passed; rerun `go test -race ./...` on the Linux VM before release.

### Recommended next step

Deploy this build behind the real test proxy/CDN path and verify that one request
produces the same public client address in the Coraza event, access log, syslog,
learner input, backend XFF/X-Real-IP, and AI advisory record. After that, design
the L7 limiter against this resolver; do not key rate limits directly from raw
forwarding headers.
## Request Hot-Path Optimization on 2026-09-03

**Status: implemented locally; not committed, deployed, or real-Coraza verified.**
The goal was to implement the reviewed hot-path wins while explicitly avoiding
the rejected aggregate "everything is under 1 microsecond" characterization.

### Implementation

- `accessRing` and `matchRing` are fixed circular buffers with preallocated
  storage, write index, and size. Snapshot ordering remains newest-first and the
  admin API shape is unchanged.
- `accessRec` retains a `time.Time` internally and custom-marshals the historical
  `HH:MM:SS` field on admin serialization, moving that format allocation off the
  traffic path. `logWrap` also resolves the client once and reuses one record for
  the access ring and syslog.
- AI config/client publication now uses immutable `atomic.Pointer` snapshots and
  an atomic enabled gate. `ai_mode: off` sites receive `next` directly; globally
  disabled AI on an advisory/block site returns after a single atomic load. The
  obsolete AI `statusRecorder` was removed.
- The remaining `statusRecorder` implements `Unwrap()` for compatibility with
  `http.ResponseController` and optional interfaces such as `http.Hijacker`.
- Syslog config is published through `atomic.Pointer[SyslogConfig]`; global and
  per-stream atomic gates let disabled WAF/access/audit/notify hooks return before
  copying a config snapshot. Connection lifecycle remains serialized by the
  existing mutex.
- Added root `passive_discovery_enabled`, default `true`. The admin PUT path also
  defaults it true before decoding so older full-config clients that omit the
  new field preserve historical behavior. The shipping UI and sample config
  expose the toggle.
- `requestBodyPrefixWrap` is now the sole bounded body-prefix reader for passive
  discovery and AI. Both consumers share one `[]byte` through one request-context
  capture object and the request body is restored only once before Coraza/backend
  handling. Passive discovery disabled at build time returns the underlying
  handler and adds no request-body parsing cost.
- AI jobs retain the shared byte prefix and `buildPrompt` writes at most the
  first 2,000 body bytes directly to the builder instead of creating a full body
  string copy.
- Passive JSON discovery uses a bounded top-level scanner that skips values
  lexically instead of decoding each value into `json.RawMessage`; only field
  names are retained.
- No new client-IP context cache was added. Trusted-proxy XFF processing already
  occurs once in `clientIPs.wrap`; caching the normalized address again would add
  a `WithContext`/context value on every request merely to avoid a small number
  of `SplitHostPort` calls.

### Verification

- Real `go test -count=1 ./...` is **NOT_RUN**: the environment cannot resolve
  `proxy.golang.org`, so `github.com/corazawaf/coraza/v3@v3.3.2` cannot be
  downloaded. No real-Coraza pass is claimed.
- A temporary external compile harness using a minimal Coraza API stub passed
  `go test -run '^$' ./...`, all focused hot-path/discovery tests, the full
  repository suite, `go vet ./...`, and `go test -race -count=1 ./...` against
  the final source snapshot. This checks Go compilation and non-Coraza
  regressions only; it is not a substitute for real WAF tests.
- Added focused tests for circular buffer ordering/count and JSON compatibility,
  status-recorder unwrap/Hijacker reachability, AI-off direct wrapping, disabled
  syslog gating, legacy passive-toggle defaulting, disabled passive discovery,
  shared AI/passive body capture, large JSON-value skipping, discovery commit
  flow, and byte-body prompt generation.
- Offline component benchmarks on AMD EPYC 9V74: fixed access-ring add
  `9.825 ns/op`, `0 B/op`, `0 allocs/op`; ~60 KiB JSON scanner `35,846 ns/op`,
  `1,302 B/op`, `14 allocs/op`. These are not end-to-end Coraza benchmarks.
- `config.sample.json` parses and the inline production admin JavaScript passes
  `node --check`. No release binary/hash is recorded because the real dependency
  is unavailable in this environment.

### Recommended next step

On a host with the real Coraza dependency/cache, first synchronize `origin/main`,
then rebase/merge this working slice as appropriate and run `go test -race ./...`,
`go vet ./...`, normal Linux build/release checks, WebSocket/HTTP Upgrade
integration, and representative 1 KiB/16 KiB/64 KiB request-body benchmarks for
passive discovery on/off and AI body capture on/off. Only after those gates pass
should this slice be committed/deployed.


## P0-A ReverseProxy Buffering + Shared Console Theme on 2026-09-04

**Status: implemented locally; real-Coraza validation remains NOT_RUN in this isolated environment.**

### Implementation

- Added `proxy_buffer.go`: one shared 32 KiB `httputil.BufferPool` backed by
  `sync.Pool` of fixed-array pointers. Unexpected buffer capacities are not
  retained. The pointer-backed pool avoids the slice-header allocation observed
  when storing `[]byte` directly in `sync.Pool`.
- `buildProxy` now sets `BufferPool: reverseProxyCopyBuffers` and
  `FlushInterval: 0`. This removes the default per-response 32 KiB copy-buffer
  allocation and avoids opting normal responses into the periodic flush
  timer/mutex path. Streaming behavior remains delegated to Go's
  `httputil.ReverseProxy` streaming detection.
- Added focused P0-A tests for pool shape and `buildProxy` settings, an end-to-end
  proxy copy test that confirms BufferPool Get/Put use on a 64 KiB response, an
  SSE test confirming event-stream flushing still works with `FlushInterval=0`,
  plus a component benchmark.
- Imported the user-supplied `theme.css` byte-for-byte as both
  `static/theme.css` and `web/src/theme.css`. The shipping console embeds and
  serves `/theme.css`; its CSP now allows same-origin styles, and existing
  console tokens alias the canonical `--cg-*` variables. The Preact migration
  tree imports the same theme before its compatibility/layout stylesheet.
- Added a console test that verifies `/theme.css`, the canonical green token,
  the root stylesheet link, and the updated CSP.

### Verification

- Real `go test` with Coraza v3.3.2: **NOT_RUN** because this environment still
  cannot resolve `proxy.golang.org`; no real-Coraza pass is claimed.
- Temporary external Coraza API-stub harness: focused P0-A/theme tests passed,
  full repository `go test -count=1 ./...` passed, `go vet ./...` passed, and
  `go test -race -count=1 ./...` passed. This validates Go integration and local
  regressions only, not Coraza semantics.
- `BenchmarkFixedBufferPoolGetPut` on AMD EPYC 9V74: approximately
  `10.90 ns/op`, `0 B/op`, `0 allocs/op`.
- User-supplied CSS and both repository copies have identical SHA-256
  `83aae56abd54b9837adffcb93138becd01d1bd2941664f1948a13f56a418f753`.
- Shipping inline admin JavaScript passes `node --check`;
  `config.sample.json` parses successfully.

### Release gate / next slice

Before production release, rerun the unmodified tree with real Coraza available,
including race/vet/build and an HTTP streaming/WebSocket integration pass. The
next performance implementation slice is **P0-B: zero-allocation backend member
selection and removal of the per-request member `context.WithValue` handoff**.

## P0-B Zero-Allocation Load-Balancer Hot Path on 2026-09-04

**Status: implemented locally on top of P0-A; real-Coraza validation remains NOT_RUN in this isolated environment.**

### Implementation

- Removed `healthyMembers()` and its temporary `[]*memberRuntime` allocation from
  every backend selection. `poolRuntime.pick` now performs direct zero-allocation
  scans for round-robin, least-connections, IP-hash, and random selection.
- Preserved existing health semantics: healthy members are preferred; if all
  members are marked down, selection fails open across the configured pool.
  Concurrent health transitions between the small counting/selection passes have
  explicit configured-member fallbacks instead of transient nil/503 results.
- Replaced `hash/fnv` object construction in the IP-hash path with an equivalent
  direct FNV-1a loop over the client-IP string; a regression test checks parity
  against `fnv.New32a`.
- Removed the per-request `context.WithValue`/`Request.WithContext` handoff used
  to pass the chosen member from `ReverseProxy.Rewrite` to `lbTransport`.
  `lbTransport` now selects the member itself and keeps that pointer local while
  incrementing/decrementing the member's active-request counter.
- `lbTransport` applies only member scheme/host; pool targets are deliberately
  scheme://host:port with no path/query, so the original request path/query remain
  unchanged. `preserve_host=true` remains honored; otherwise Host is cleared so
  `http.Transport` uses the selected backend host, matching `ProxyRequest.SetURL`.
- `Rewrite` remains responsible for authoritative client forwarding headers and
  no longer mutates the backend target or request context.
- Added `pool_hotpath_test.go` with zero-allocation assertions for all four LB
  methods, FNV compatibility, backend target/path/query behavior, active-count
  lifetime through response-body close, PreserveHost behavior, and benchmarks.

### Verification

- Real `go test` with Coraza v3.3.2: **NOT_RUN** because this environment cannot
  retrieve `github.com/corazawaf/coraza/v3@v3.3.2`; no real-Coraza pass is claimed.
- A temporary external minimal Coraza API-stub harness passed the full repository
  `go test -count=1 ./...`, `go vet ./...`, and `go test -race -count=1 ./...`
  against the P0-B source. This validates Go integration/local regressions only.
- Pre-P0-B 8-member selector benchmark on AMD EPYC 9V74:
  round-robin `47.44 ns/op`, least_conn `42.99 ns/op`, ip_hash `47.16 ns/op`,
  random `48.14 ns/op`; all `64 B/op`, `1 alloc/op`.
- P0-B selector benchmark on the same host/harness (representative run range):
  round-robin ~`19.5–20.6 ns/op`, least_conn ~`15.3–16.1 ns/op`, ip_hash
  ~`12.1–12.5 ns/op`, random ~`27.7–28.2 ns/op`; all `0 B/op`, `0 allocs/op`.
- The removed pre-P0-B member context handoff independently measured
  `32.01 ns/op`, `48 B/op`, `1 alloc/op`.

### Release gate / next slice

Before production release, rerun the unmodified source with the real Coraza
module available and execute race/vet/build plus live HTTP/1.1 and HTTP/2 backend
proxy tests, including preserve-host, backend failures, health transitions, and
least-connections under concurrency. The next planned performance slice is
**P0-C: move host observation, sitemap, learner, and signal telemetry off the
synchronous data plane behind a bounded drop-on-full observation queue**.

### Pre-existing release issue observed during P0-B validation

- `bash -n install.sh` fails at line 132 with `syntax error: unexpected end of file`.
  The identical failure is present in the untouched P0-A source archive, so it
  was not introduced by P0-B. P0-B intentionally does not mix in this unrelated
  installer repair. Fix and validate the installer before calling a production
  release gate fully green.

## P0-C Bounded Asynchronous Observation Plane on 2026-09-04

**Status: implemented locally on top of P0-B; real-Coraza validation remains NOT_RUN in this isolated environment.**

### Implementation

- Added `observations.go` with one bounded 8,192-event non-blocking observation
  queue. Host discovery, live sitemap updates, learner request accounting,
  learner rule-match accounting, and request-shape signals are processed by a
  background worker rather than while a request is waiting.
- Queue saturation never blocks data-plane traffic. Full-queue events are
  dropped, counted atomically, and reported by an aggregated background warning
  at most once per five-second reporting interval.
- Added observation stats (`queue_depth`, `queue_capacity`, `dropped`,
  `processed`, `accepting`) as an additive `observations` object in `/api/metrics`.
- Production `server.observeHost`, `observeRequest`, and `observeMatch` route to
  the async plane; minimal/unit-test servers without a plane preserve the old
  synchronous fallback semantics.
- `hostObserver.note`, `siteMaps.record`, `learnStore.noteRequest/noteMatch`, and
  `signalStore.noteRequestShape` no longer execute from the production request or
  Coraza match callback path. Crawler/admin workflows continue to update their
  stores directly because they are already off the data plane.
- Optimized repeated live passive-field merging with `mergeObservedFields`: the
  signal store mutates its owned field slice in place and avoids rebuilding the
  general crawl merge index/string keys on unchanged requests.
- Lifecycle ordering was hardened: persisted sitemap state now loads before
  listeners are exposed; graceful shutdown stops listeners, drains accepted
  observations, then triggers the final sitemap save.
- Added `observations_test.go` covering eventual host/request/match application,
  drain semantics, drop-on-full behavior, zero-allocation enqueue, and sync vs
  async component/parallel benchmarks.

### Verification

- Real `go test -count=1 ./...`: **NOT_RUN** because `proxy.golang.org` remains
  unreachable and Coraza v3.3.2 cannot be downloaded. No real-Coraza pass is
  claimed.
- Temporary external minimal Coraza API-stub copy: full repository
  `go test -count=1 ./...`, `go vet ./...`, and `go test -race -count=1 ./...`
  passed against the final P0-C source snapshot.
- AMD EPYC 9V74 component benchmark, original pre-P0-C synchronous request
  observation before the live-field merge: ~2.56–2.63 µs/op, 1,664 B/op,
  24 allocs/op.
- After `mergeObservedFields`, direct synchronous request observation is
  ~443–445 ns/op, 48 B/op, 3 allocs/op. The actual P0-C enqueue is ~35–36 ns/op,
  0 B/op, 0 allocs/op.
- Host observation changes from ~213–229 ns/op, 48 B/op, 2 allocs/op to
  ~36–38 ns/op, 0 B/op, 0 allocs/op on the request path.
- Parallel request observation: optimized direct stores ~0.52–0.66 µs/op with
  48 B/op / 3 allocs; queue enqueue ~0.13–0.15 µs/op with 0 B/op / 0 allocs.

### Semantics / risk boundary

- Observation data is explicitly eventual and lossy under overload. It is used
  for visibility, discovery, recommendations, and learning only; WAF verdicts,
  backend routing, authentication, syslog forwarding, and AI enforcement are not
  dependent on successful observation enqueue.
- A single consumer deliberately serializes telemetry work off the request path.
  If a future sustained workload outpaces it, drops are visible in `/api/metrics`
  and the queue can later be sharded without changing the request contract.
- This archive still has no `.git` metadata, so repository synchronization with
  GitHub/main cannot be performed inside the artifact.

### Release gate / next slice

Before production release, rerun the unmodified source with the real Coraza
module available, including race/vet/build and live concurrency/load tests that
verify observation drops do not affect request success. The next performance
slice is **P0-D: remove synchronous per-match structured logging from the Coraza
callback using bounded/rate-limited aggregation so attack floods cannot turn
stdout/log I/O into the data-plane bottleneck.**

### Pre-existing release issue (unchanged)

- Shell release validation is inherited-red rather than P0-C-red: `install.sh` and
  `uninstall.sh` have EOF parse errors; `setup-interfaces.sh`, `waf-doctor.sh`, and
  `upgrade.sh` have CRLF-related bash parse failures. The identical failures are
  present in the P0-B input archive. P0-C intentionally leaves them unchanged,
  but they must be normalized/repaired before a production release gate is green.


## P0-D Bounded Match-Log Aggregation on 2026-09-04

**Status: implemented locally on top of P0-C; real-Coraza validation remains NOT_RUN in this isolated environment.**

### Implementation

- Added `matchlog.go`: an independent bounded 8,192-event non-blocking logging queue so
  rule-match log floods cannot compete with P0-C observation telemetry.
- Coraza's matched-rule callback no longer calls synchronous `slog.Warn`. It preserves
  match-ring recording, asynchronous learner observation, syslog forwarding, AI match
  handling, and WAF verdict/block behavior, then performs only a non-blocking match-log
  enqueue when the plane is available.
- Background aggregation keys on `site + rule_id + client` for a five-second window and
  caps active groups at 1,024. Queue or group saturation drops logging telemetry rather
  than applying backpressure; queue/group drop counters are tracked separately.
- Each emitted `rule match summary` includes count, first/last-seen times, severity/phase,
  and one representative URI/message/data sample. Process-log samples are bounded to
  1 KiB URI, 1 KiB message, and 2 KiB matched data with explicit truncation flags. The
  match ring and syslog record path remain unchanged.
- Drop telemetry is itself rate-limited/aggregated to at most one background warning per
  flush interval.
- `/api/metrics` now includes additive `match_logging` stats: queue depth/capacity, total
  drops, queue drops, group drops, processed events, emitted summaries, active/max
  groups, and accepting state.
- Shutdown ordering drains the match-log plane only after data-plane listeners are down,
  ensuring accepted events are flushed without allowing new request-path enqueue.
- Added `matchlog_test.go` covering same-key aggregation, client separation, no synchronous
  logger call on enqueue, queue saturation/drop accounting, group-cap behavior, accepted
  event draining, log-field truncation, aggregated drop reporting, and benchmarks.

### Verification

- Real `go test -count=1 ./...`: **NOT_RUN** because this environment still cannot resolve
  `proxy.golang.org` and cannot retrieve Coraza v3.3.2. No real-Coraza pass is claimed.
- Temporary external minimal Coraza API-stub copy: full repository `go test -count=1 ./...`,
  `go vet ./...`, and `go test -race -count=1 ./...` all pass against the final P0-D tree.
- AMD EPYC 9V74 component benchmark, successful non-blocking enqueue with a consumer:
  ~39.7–42.7 ns/op, 0 B/op, 0 allocs/op.
- Old-style per-match JSON `slog.Warn` to `io.Discard`: ~1.445–1.514 µs/op, 232 B/op,
  8 allocs/op. This is roughly a 34–38x callback-front CPU reduction before considering
  real stdout/filesystem/journald I/O, which would make synchronous logging more costly.

### Semantics / risk boundary

- Only process-log visibility is lossy under overload. WAF enforcement, match ring, syslog,
  AI match handling, and other security decisions do not depend on the match-log queue.
- Aggregation intentionally changes process-log cardinality from one line per matched rule
  event to one summary per site/rule/client/window. Operators needing every event should use
  the existing match ring/syslog path rather than stdout.
- This archive still contains no `.git` metadata, so GitHub/main synchronization cannot be
  performed from the artifact.

### Release gate / next slice

Before production release, rerun the unmodified source with real Coraza available and run
race/vet/build plus sustained clean-traffic and hostile-match-flood tests. Verify that match
log queue/group drops are visible without affecting request success. The next performance
slice should move to **P1 response-body inspection policy and backend Transport tuning**,
unless the inherited release-script syntax issues are repaired first.

### Pre-existing release issue (unchanged)

The inherited shell-script validation failures from P0-B/P0-C remain out of scope: installer
EOF parse errors and CRLF-related helper-script bash failures must be repaired before a full
production release gate can be green.

## P1 Response Inspection + Backend Transport Tuning on 2026-09-04

**Status: implemented locally on top of P0-D; real-Coraza validation remains NOT_RUN in this isolated environment.**

### Implementation

- `PolicyConfig` adds `response_body_inspection` (`""`/`inherit`/`on`/`off`) and
  `response_body_limit`. `policyDirectives` emits allow-listed
  `SecResponseBodyAccess On|Off` and integer `SecResponseBodyLimit` overrides
  after the policy rules file. Empty/inherit emits no override, preserving old
  configs and the rules-file default.
- `PoolConfig` adds a `transport` object with max-idle-total, max-idle-per-host,
  max-conns-per-host, idle timeout, dial timeout, and TCP keepalive controls.
  Validation rejects negative/excessive values. Zero uses tuned defaults except
  `max_conns_per_host=0`, which remains intentionally unlimited.
- Effective defaults are 2048 total idle, 256 idle per host, unlimited max
  connections per host, 90s idle timeout, 5s dial timeout, and 30s keepalive.
- Backend `http.Transport` ownership moved to `poolRuntime`; sites sharing one
  pool now share one backend keepalive/HTTP2 transport rather than creating a
  separate connection pool per site.
- Runtime replacement/error cleanup/shutdown closes idle connections on retired
  pool transports. Health-monitor transports also close idle connections when
  their goroutine exits; active requests remain unaffected by
  `CloseIdleConnections`.
- `/api/pools` now exposes effective transport values.
- Shipping admin UI adds response-body controls in Policies and backend
  connection-pool controls in Pools & Nodes. `config.sample.json` documents both
  features. Existing theme/P0-A/B/C/D behavior remains intact.
- Added `p1_tuning_test.go` covering response-body directive generation and
  validation, transport defaults/overrides/validation, concrete
  `http.Transport` field application, pool-scoped transport reuse, effective
  pool-status output, default config, and production UI wiring.

### Verification

- Real Coraza `go test -count=1 ./...`: **NOT_RUN** because the isolated
  environment still cannot resolve `proxy.golang.org` to download Coraza
  v3.3.2. No real-Coraza pass is claimed.
- Temporary external minimal Coraza API-stub copy: full repository
  `go test -count=1 ./...`, `go vet ./...`, and
  `go test -race -count=1 ./...` passed against the P1 source tree.
- Production inline admin JavaScript passes `node --check`; sample JSON parses.

### Semantics / risk boundary

- Response-body inspection defaults to the previous rules-file behavior for
  legacy configs. Operators must explicitly choose `off` to trade response WAF
  coverage for lower CPU/memory/latency.
- Pool transport tuning affects connection reuse/capacity only; it does not
  change backend TLS trust, load-balancer choice, health eligibility, request
  routing, or enforcement semantics.
- The pool-scoped transport is safe to share because backend scheme/TLS trust is
  already pool-scoped; site-specific Host preservation remains in each site's
  `lbTransport` wrapper.
- This source archive has no `.git` metadata, so GitHub/main synchronization
  cannot be performed inside the artifact.

### Release gate / next slice

Before production release, rerun the unmodified source with real Coraza and
perform load tests that compare response inspection on/off for representative
HTML/JSON response sizes and verify backend connection reuse under bursty
HTTP/1.1 and HTTP/2 traffic. Also verify tuned pool sizes against backend
connection limits. After that, the next performance work should be selected from
measured bottlenecks (for example XDP prefiltering or regex acceleration) rather
than another generic micro-optimization.

### Pre-existing release issue (unchanged)

The inherited shell-script syntax/CRLF failures from P0-B/P0-C remain out of
scope for this performance slice and still block a fully green production
release gate.

## Benchmark Harness v1.0.0 on 2026-09-04

**Status: implemented on top of P1; real-Coraza build/test remains NOT_RUN in
this isolated environment because `proxy.golang.org` is unreachable.**

### Purpose

Production traffic is currently too low to expose a stable next data-plane
bottleneck. `cmd/wafbench` provides a repeatable artificial-load baseline so the
next architectural change can be selected from measured Coraza, full-proxy, and
L3/L4 costs rather than from traffic volume.

### Implementation

- Added `cmd/wafbench` with five subcommands:
  - `backend`: deterministic fixed-size local backend;
  - `http`: full WAF HTTP/HTTPS load generator with clean/malicious corpus,
    latency/RPS/application-Mbps, HTTP status classes, Linux target-process
    CPU/RSS, host busy/softirq, NIC Mbps/PPS, and generator CPU;
  - `coraza`: direct transaction benchmark against an operator-supplied
    SecLang/CRS file, DetectionOnly by default, audit I/O off by default,
    optional response inspection/limit overrides and CPU/heap profiles;
  - `l4`: legal TCP connect/close or TLS-handshake pressure with the same
    process/host/NIC measurements; no raw SYN generation or spoofing;
  - `compare`: matches HTTP and direct-Coraza scenarios and optionally L4 data.
- Standard corpus: clean GET; clean JSON 1/16/64/256 KiB; SQLi 64 KiB; XSS
  64 KiB; traversal query. Generated JSON corpus is size-stable and validated.
- Coraza-share heuristic is computed from clean GET/JSON scenarios only;
  malicious cases are shown but intentionally excluded from the baseline median.
- Comparison heuristic: >=35% direct-Coraza share favors a regex-acceleration
  feasibility experiment; >=5% softirq plus >=100k aggregate sampled PPS favors
  XDP when the Coraza signal is below threshold; if both qualify, the tool
  explicitly reports both rather than hiding the tradeoff.
- JSON result files include system identity fields (CPU model, kernel, GOOS,
  GOARCH, Go version, CPU count) so baselines remain comparable across hosts.
- Added `benchmark/README.md` and `benchmark/build.sh`.

### Verification

- `cmd/wafbench` unit tests cover fixed-size/valid JSON corpus, histogram
  quantiles, and comparison math.
- Temporary external Coraza API stub: command package `go test`, `go vet`,
  `go test -race`, and build pass.
- Temporary external stub: full repository `go test -count=1 ./...`, `go vet ./...`, and `go test -race -count=1 ./...` pass.
- End-to-end stub smoke passed for `backend -> http`, direct `coraza`, `l4`,
  JSON result generation, `compare`, and CPU/heap pprof file generation.
- Real Coraza v3.3.2 dependency build remains NOT_RUN; do not treat stub
  throughput values as Coraza performance evidence.

### Usage / interpretation boundary

- `--pid`/`--iface` are local `/proc` measurements. For CPU-share comparison, run the tool on the WAF host and pin generator/WAF to disjoint CPU sets. A remote generator can still measure RPS/latency but cannot sample the WAF PID with this version.
- `app_mbps` is application payload throughput, not Ethernet line rate.
- Plain `l4` connect/close against a TLS listener may induce handshake-EOF logs;
  use `--tls` for a TLS listener or a dedicated plaintext benchmark listener.
- Direct Coraza and HTTP comparison must use the same CRS/policy assumptions and
  representative response size; otherwise the Coraza-share ratio is not valid.
- `compare` is a sizing heuristic, not an automatic architecture decision.

### Next step

Run a real-Coraza baseline on the target hardware with the deterministic backend,
collect 1/4/8-core direct Coraza results plus full WAF HTTP and L4 results, then
use `wafbench compare` and CPU profiles to decide whether the next POC is XDP or
VectorScan/Hyperscan-compatible regex acceleration.

## P2 Non-XDP/VectorScan Hardening on 2026-09-04

**Status: implemented on top of the benchmark-harness/P1 tree; real Coraza v3.3.2 validation remains NOT_RUN because the isolated environment cannot resolve `proxy.golang.org`.**

### Implemented

- Repaired the inherited release-script blocker. `build.sh`, `install.sh`,
  `setup-interfaces.sh`, `uninstall.sh`, `upgrade.sh`, `waf-doctor.sh`, and
  `benchmark/build.sh` are LF-normalized, executable, and pass `bash -n`.
  Added `release_scripts_test.go` to enforce no carriage returns, executable
  mode, and Bash syntax in future changes.
- AI request capture is now lazy. The pending map stores only the live
  `*http.Request` under a zero-allocation `pendingKey{client, uri}` key while
  Coraza runs. Full header/query/body/context capture happens only on an actual
  Coraza match or on a request that was pre-selected by the clean sample rate.
  Match analysis remains available even at `sample_rate=0`.
- Clean-request sampling is decided before expensive AI job construction.
  Unsampled/no-match requests no longer allocate header maps, parsed/redacted
  query state, timestamps, or `analysisJob` objects.
- AI queue saturation remains fail-open but is no longer a synchronous log
  amplifier: cumulative drop/enqueue counters were added, saturation warnings
  are limited to one per five seconds, and `/api/metrics` exposes `ai_queue`
  depth/capacity/logical-limit/enqueued/dropped.
- AI workers reuse one ticker each instead of allocating `time.After` timers in
  the worker polling loop.
- AI block-mode reads now use an immutable `atomic.Pointer` blocklist snapshot.
  Add/unblock/janitor writes are copy-on-write under the existing update mutex;
  request-path misses/hits never take that mutex, and expired entries are ignored
  immediately then pruned off-path.
- `statusRecorder.WriteHeader` now suppresses duplicate underlying
  `WriteHeader` calls; implicit `Write` records status 200. Existing `Unwrap`
  behavior for `http.ResponseController`/Hijacker remains.

### Verification

- Every release/build shell script listed above passes `bash -n` after LF
  normalization.
- External minimal Coraza API-stub harness: `go test -count=1 ./...`,
  `go vet ./...`, and `go test -race -count=1 ./...` pass.
- AMD EPYC 9V74 component benchmark for AI-enabled unsampled/no-match traffic:
  lazy path ~169-175 ns/op, 0 B/op, 0 allocs/op; test-only model of the
  previous eager-capture path ~1.49-1.55 us/op, 848 B/op, 17 allocs/op.
- Active-block lookup benchmark on the same host: atomic snapshot ~22 ns/op at
  8-way and ~21 ns/op at 32-way parallelism versus the former mutex model at
  ~93 ns/op and ~115 ns/op respectively; all zero-allocation.
- Real `go test -count=1 ./...` with Coraza v3.3.2 is NOT_RUN: DNS access to
  `proxy.golang.org` is still refused. No real-Coraza pass is claimed.

### Deliberately rejected P2 change

Access-ring sharding was prototyped and benchmarked rather than assumed to be a
win. The current fixed ring is ~9.5-10.2 ns/op serial and ~26-36 ns/op at
8-way / ~43-49 ns/op at 32-way parallelism on the harness host. A 16-shard
prototype regressed to ~14.6-15.1 ns/op serial, ~42 ns/op at 8-way, and ~61
ns/op at 32-way because the global sequence atomic plus shard lock outweighed
the short existing mutex critical section. Production stays on the simple fixed
ring until real profiling says otherwise.

### Remaining non-XDP/VectorScan work

No further host-independent low-risk dataplane change is currently justified by
code inspection alone. TLS/kTLS/QAT/external TLS termination is still a separate
deployment/hardware decision and must not be enabled speculatively. Real Coraza
and `wafbench` results should drive any further dataplane work.

## 2026-09-04 — TLS Acceleration C1-C3 + modern NGINX HTTP/2

Implemented an optional OpenSSL/NGINX TLS acceleration plane without changing
the default Go TLS behavior. New `waf-tlsfront` owns public TLS listeners only
when `tls_acceleration.mode=frontend`; waf-proxy remaps those listeners to
private Unix-domain HTTP sockets and keeps Coraza/policy/backend processing in
the existing Go data plane. Private client IP/port/proto metadata is accepted
only on those Unix listeners and all Internet-supplied forwarding metadata is
cleared before the authoritative chain is rebuilt.

Configuration supports `mode=go|frontend`, `ktls=off|auto|required`,
`qat=off|auto|required`, NGINX worker settings, and HTTP/2. Apply performs
capability detection plus `nginx -t` before changing the live runtime. Auto
modes fail open to OpenSSL software TLS; required modes fail closed. QAT uses
OpenSSL 3 provider configuration (`qatprovider` plus `default`) and is not
claimed real-validated without QAT hardware/provider on the host.

Modern NGINX compatibility: version detection selects standalone `http2 on;`
for NGINX >= 1.25.1 and legacy `listen ... http2` only for older releases. Real
NGINX 1.26.3/OpenSSL 3.5.5 `nginx -t` passed with no deprecation warning. A real
HTTPS/HTTP2 smoke to the generated NGINX config and Unix backend passed and
showed NGINX-overwritten client metadata. On the current host kTLS kernel
capability and Intel `qatprovider` are unavailable, so `auto` correctly fell
back to software TLS.

Verification: direct `internal/tlsfront` tests pass; external minimal Coraza API
stub full `go test -count=1 ./...`, `go vet ./...`, and `go test -race
-count=1 ./...` pass. Real Coraza v3.3.2 remains NOT_RUN because this isolated
environment cannot resolve `proxy.golang.org`. Next performance decision remains
independent: use real wafbench data before selecting XDP or VectorScan.


## 2026-09-04 — VectorScan Learning Accelerator + Coraza v3.7 transaction truth

**Current implementation line:** TLS/modern-NGINX baseline plus optional VectorScan Learning Accelerator. Coraza is authoritative. Source `go.mod` is now Go 1.25.0 with `github.com/corazawaf/coraza/v3 v3.7.0`.

### Architecture / invariants

- `internal/vectoraccel` parses SecLang sources conservatively and groups only eligible standalone positive `@rx` rules whose request input can be reconstructed exactly. Initial sources: `REQUEST_URI`, `REQUEST_FILENAME`, `REQUEST_METHOD`, `REQUEST_PROTOCOL`, fixed-name `REQUEST_HEADERS:name`; transforms require explicit `t:none` and may add only `t:lowercase`. Chains, negation, ARGS/body, multi/aggregate variables and other transforms remain Coraza-only.
- Native acceleration is build-tagged `vectorscan && cgo`, uses libhs `hs_compile_multi`, reusable scratch, cgo.Handle callback IDs carried in C-owned `uintptr_t` context, and RWMutex-protected scan/close lifecycle. Portable builds use the stub factory and never claim native acceleration.
- Per group state is `CORAZA_ONLY`, `LEARNING`, `VALIDATED`, `ACCELERATED`, or `FAILSAFE`. Learning state persists to the configured state file. Runtime fingerprint combines rule fingerprint, native VectorScan version and `coraza-v3.7.0-matchedrules-v1`; drift invalidates stale learning.
- VectorScan executes before Coraza. Only an already-ACCELERATED group with a no-hit result may be skipped, and verification sampling periodically forces full Coraza evaluation. Skip control uses an internal request header stripped at Internet ingress and reverse-proxy egress.
- Learning truth does **not** use ErrorCallback. `coraza_observer.go` preserves Coraza's WAF interfaces, including `experimental.WAFWithOptions`, captures the request-specific Observation from the request context, and observes transaction-final `MatchedRules()` exactly once after `ProcessLogging()` (with `Close()` fallback). This avoids HTTP/2 same-client/same-URI correlation ambiguity.
- Coraza matches are counted once per transaction per group. Any actual matched rule missing from the VectorScan candidate set increments false negatives and immediately sets that group to `FAILSAFE`; native scan errors also fail safe. Reviewer-or-higher may explicitly reset a site's FAILSAFE groups to Learning.

### API/config/build

- Config object: `vector_acceleration.mode=off|auto|required`, `state_path`, `min_samples`, `min_coraza_matches`, `min_learning_sec`, `verification_sample_rate`. Defaults keep acceleration off.
- `GET /api/vector-acceleration`; `POST /api/vector-acceleration/reset`; `/api/metrics` includes `vector_acceleration`.
- `build.sh` requires Go >=1.25.0 and supports `WAF_VECTORSCAN=auto|required|off`; native detection uses `pkg-config libhs`. The build script runs vet/test/race and a `realcoraza` transaction-truth gate on a capable release host.

### Verification truth boundary

Passed in the packaging environment:
- external Coraza v3.7 API-stub: full repository `go test`, `go vet`, and bounded `go test -race` groups;
- native libhs ABI-only test library: vectorscan-tag compile/test/vet/race, including the CGo callback/pointer and scan/close paths;
- release shell syntax/line endings and source hygiene checks.

**NOT_RUN / not claimed:** real Go 1.25 toolchain execution of Coraza v3.7.0, real Coraza DetectionOnly+nolog `MatchedRules()` gate, real libvectorscan `hs_compile_multi/hs_scan`, production CRS coverage/performance. The current container has an older Go toolchain and cannot obtain the required real modules/toolchain. These are release-host gates, not reasons to substitute stub results.

### Next engineering step

Run `WAF_VECTORSCAN=required ./build.sh` on a Go 1.25+ host with real `libvectorscan-dev`, then run DetectionOnly Learning with production CRS/corpus. Do not enable or preserve `ACCELERATED` state across a semantic fingerprint change; the implementation will re-learn automatically. XDP remains separate and deferred.

## 2026-09-07 — New-chat handover checkpoint

This checkpoint is documentation-only and does not change production behavior. Added `DEVELOPMENT_ROADMAP.md`, `TESTING_RESULTS.md`, `HANDOVER_STATUS.md`, and `HANDOVER_PROMPT.md` so a new chat can continue without reconstructing the implementation history. VectorScan remains the selected acceleration direction; XDP is deferred and must not be reintroduced as a selection prerequisite. The immediate release engineering priority is real Go 1.25 + Coraza v3.7.0 + real libvectorscan qualification on a capable Linux host, followed by DetectionOnly Learning Period qualification with zero observed false negatives. Stub/API and ABI-only gates remain explicitly non-production evidence. The project completion timestamp convention in `AGENTS.md` is synchronized to the owner's required `UTM+8: YYYY-MM-DD HH:MM:SS` format.

## 2026-09-07 — Phase 0 release-host qualification automation

A focused qualification slice was added because this packaging host still cannot execute the real Go 1.25 + Coraza v3.7.0 + real VectorScan gates. Production WAF request-processing semantics were not broadened or refactored.

Changes:

- Added `qualify-release-host.sh` with `--preflight` and `--core`. It distinguishes **BLOCKED** release-host prerequisites (exit 3) from a correctness **FAIL** (exit 1), checks the installed local Go toolchain without auto-download, validates exact Go/Coraza pins, CGO/compiler and `pkg-config libhs`, and requires real VectorScan provenance through Debian `libvectorscan-dev` metadata or an explicit reviewed source-install attestation.
- Added `internal/vectoraccel/scanner_native_gate_test.go` under `vectorscan && cgo`. It compiles two native expressions, scans two-hit/clean inputs, and verifies the exact rule-ID set, directly covering the `hs_compile_multi`/`hs_scan` semantic path. This must only be counted as real VectorScan evidence after provenance is established; ABI shims remain non-production evidence.
- Changed `build.sh` to inspect the installed toolchain with `GOTOOLCHAIN=local go version`; an old host now fails with the explicit Go >=1.25 requirement instead of first attempting an implicit Go toolchain download.
- Updated README, INSTALL, MANIFEST, DEVELOPMENT_ROADMAP and TESTING_RESULTS with the new qualification workflow and truth boundary.

Evidence executed on this host:

- release shell `bash -n`: PASS;
- `qualify-release-host.sh --preflight`: expected BLOCKED/exit 3 because local Go is 1.23.2 and real `libhs`/VectorScan provenance is unavailable;
- synthetic command-shim preflight branch: PRECHECK_PASS; control-flow validation only, not real release-host evidence;
- `GOTOOLCHAIN=local WAF_VECTORSCAN=required ./build.sh`: expected early rejection for Go 1.23.2 with no toolchain/network download attempt.

Still NOT_RUN: real Coraza v3.7.0 tests, DetectionOnly+nolog `MatchedRules()` truth gate, real VectorScan semantic test/race, clean-VM install/upgrade/uninstall/doctor smoke, and production CRS Learning Period qualification.

Exact next step: on a Linux release host with Go >=1.25.0 and verified real libvectorscan, run `./qualify-release-host.sh --preflight` and then `./qualify-release-host.sh --core`. Only after `CORE_PASS` should Phase 1 DetectionOnly Learning qualification begin; zero observed false negatives remains mandatory.

## 2026-09-09 — Mandatory Artifact Packaging Integrity Gate

A cross-project release-safety rule is now implemented in this WAF source line. The motivating mini-SIEM incident was a generated ZIP in which an installer script was accidentally replaced by README content even though the source repository and live application data were intact. The WAF release process must therefore validate the extracted artifact itself, not infer package correctness from source tests.

New files:

- `RELEASE_PROCESS.md` — canonical packaging-integrity policy, incident summary and release sequence;
- `DEVELOPMENT.md` — cross-cutting engineering ledger entry;
- `TESTING.md` — artifact test-policy entry;
- `build-release-artifact.sh` — stages a clean complete-source tree, generates `RELEASE_MANIFEST.txt`, creates a deterministic ZIP, invokes the verifier and emits the ZIP SHA-256;
- `verify-release-artifact.sh` — validates ZIP CRC/path safety, rejects symlinks, checks required files and critical scripts, runs shell syntax checks against extracted scripts, compares source/package SHA-256 and modes, and verifies manifest hashes.

This is now a mandatory release gate. It does not change the Coraza/VectorScan architecture or Phase 0 truth boundary. Real Go 1.25/Coraza v3.7.0 and real libvectorscan release-host qualification remains required independently.

Artifact-gate validation executed on 2026-09-09:

- all shipped shell scripts: `bash -n` PASS;
- clean generated complete-source ZIP: artifact verifier PASS;
- 117 source files: extracted ZIP SHA-256 and Unix modes matched the source tree;
- generated `RELEASE_MANIFEST.txt`: file-set/hash verification PASS;
- simulated mini-SIEM-class corruption (`install.sh` replaced with README bytes): correctly rejected;
- simulated ZIP path traversal (`../escape.txt`): correctly rejected.

During validation, the verifier was corrected to restore stored Unix modes from ZIP metadata after Python extraction before permission checks. Final packaging must use the corrected verifier and rebuild the ZIP after documentation/evidence updates.

The 2026-09-09 packaging run also demonstrated why patch reconstruction is mandatory: an initial `git diff --binary` omitted five new untracked files. Reconstruction failed, the patch-generation procedure was corrected to include intent-to-add paths before diffing, and only the corrected reconstruction is valid release evidence.

## 2026-09-10 Continuation

Added Debug Evidence Capture foundation and Phase 1 qualification tracking. Existing Coraza authoritative boundary remains unchanged. Real release-host qualification remains mandatory.

## Latest slice

Debug Evidence now consumes transaction-final Coraza MatchedRules evidence and keeps VectorScan qualification based on candidate coverage with zero false-negative requirement.

## Current Slice

Debug evidence supportability foundation added. Continue with CLI integration, full capture wiring, and release qualification when real dependencies are available.

## 2026-09-13 — Debug/supportability and Phase 1 qualification-runner completion

Current source baseline now contains the operator/debug/qualification implementation requested after the 2026-09-10 supportability foundation.

Implemented source behavior:

- `debugEvidenceWrap` is opt-in per configured site and creates a server-side transaction ID only while capture is enabled. It records bounded request metadata (no body; allow-listed headers), TLS metadata and response status/size/latency.
- The same request context flows through VectorScan, Coraza and the load-balancer transport. `coraza_observer.go` captures transaction-final `tx.MatchedRules()` after `ProcessLogging()` even when VectorScan is disabled/no eligible plan exists. When VectorScan did run, the bundle also records candidates, eligible Coraza matches and FN IDs; otherwise it says `observed:false`.
- Debug evidence is exact-site scoped, count/TTL bounded and periodically cleaned. Sensitive map keys are masked. Debug start/stop/export are audit events. Evidence listing/export requires reviewer-or-higher; enabling/stopping capture requires operator-or-higher.
- Admin API adds `/api/doctor` plus debug status/capture/evidence/export endpoints.
- `cmd/wafctl` implements `doctor`, `debug capture|stop|list|export` and `support bundle`. Incident/support ZIPs are deterministic-entry diagnostic artifacts with manifests/checksums and 0600 local output. Support bundle collects sanitized config/status/metrics, bounded logs when available, dependency evidence and SPDX-formatted SBOM evidence.
- `cmd/wafqualify`, `run-phase1-qualification.sh` and `qualification/corpus/default.jsonl` implement the real Phase 1 differential runner. On a qualified host it builds the actual `vectorscan` CGo path, uses the same native plan scanner, runs real Coraza DetectionOnly transactions, reads final `MatchedRules()` and compares only currently eligible rules. PASS requires zero observed FNs plus a minimum eligible-match count; native scan/FN is FAIL and missing prerequisites/eligible evidence is BLOCKED (exit 3).
- `build.sh`, install/upgrade/uninstall, `waf-doctor.sh`, source-package build/verify scripts are synchronized for the new `wafctl` binary and qualification sources.

Executed on this packaging host on 2026-09-13:

- host local Go: 1.23.2; real `pkg-config libhs`: unavailable;
- root release shell `bash -n`: PASS;
- `GO111MODULE=off GOTOOLCHAIN=local go test ./cmd/wafctl`: PASS;
- standalone stdlib-only `wafctl` build/version smoke: PASS;
- full `GOTOOLCHAIN=local go test ./...`: BLOCKED before execution because go.mod requires Go >=1.25.0;
- `./qualify-release-host.sh --preflight`: BLOCKED/exit 3 for Go 1.23.2 and missing real libhs/provenance;
- `./run-phase1-qualification.sh --rules ./coraza.conf`: BLOCKED/exit 3 because real libhs is absent.

Do not promote any source-level runner/test or BLOCKED transcript into real Coraza/VectorScan/CRS qualification. Exact next live step remains Phase 0 `--core` on Go >=1.25 + verified real libvectorscan, followed by the Phase 1 corpus runner with representative CRS/traffic and zero observed false negatives.

Packaging note: the 2026-09-13 source/doc tree passed a pre-final `build-release-artifact.sh` clean-extraction rehearsal with `ARTIFACT_INTEGRITY_PASS files=131`. The final delivery is rebuilt after ledger synchronization and independently verified/reconstructed before handoff.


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

## 2026-09-14 — Phase 2 Coverage Expansion Slice C handoff

Slice C is implemented on top of the Slice B baseline.

Current source now has a CRS ruleset coverage analyzer rather than only single-rule metadata helpers. `internal/coverage/crs` can load a directory of `.conf` files or follow `Include`/`IncludeOptional` from a config entrypoint, normalize SecRule metadata, identify duplicate IDs, build a versioned capability inventory and produce Coverage Report v2. `wafctl coverage analyze` exposes this locally without requiring the admin API.

Critical semantic decision: coverage eligibility must never be broader than `internal/vectoraccel`'s real dataplane classifier. Slice C therefore corrects the earlier analyzer model to require explicit positive `@rx`, phase 1/2, exactly one supported value (`REQUEST_URI`, `REQUEST_FILENAME`, `REQUEST_METHOD`, `REQUEST_PROTOCOL`, or fixed-name `REQUEST_HEADERS:<name>`), explicit `t:none`, and only optional `t:lowercase`. Bare header collections, uppercase, chains, negation, ARGS/body and multi-selector rules remain Coraza-only.

Analyzer `ELIGIBLE` means only "compatible with the current parser/runtime scope". It is not LEARNING/VALIDATED/ACCELERATED evidence. Phase 0 real release-host qualification and Phase 1 representative CRS differential qualification with zero observed false negatives are still mandatory and remain NOT_RUN on the packaging host.

Next recommended Phase 2 work after final validation: use representative real CRS inventory results to select the next exact transform or fixed-input expansion, implement byte-for-byte Coraza input parity tests first, then extend the runtime classifier and analyzer together. Do not widen the analyzer ahead of the dataplane.

Slice C packaging-host verification: shell syntax passed; canonical Go tests are BLOCKED by local Go 1.23.2 versus the required 1.25.0 and real libhs is absent. A temporary isolated Go 1.23 module containing only the new coverage packages plus `cmd/wafctl` passed focused tests and vet, and a synthetic Include-based `wafctl coverage analyze` smoke produced the expected 2/5 eligible classification. Treat those only as source-level regression evidence; representative CRS, real Coraza and real VectorScan qualification remain NOT_RUN.

Slice C artifact gate also exposed and fixed a supplied-baseline mode defect: release/install scripts in the Slice B ZIP were stored as `0644`. Slice C restores the expected `0755` modes. Clean ZIP verification and baseline-relative patch reconstruction pass with byte-and-mode equality. The final ZIP remains a development source baseline, not evidence that Phase 0/1 real qualification passed.

## Phase 3 release-hardening handoff — 2026-09-14

Formal roadmap Phase 3 is implemented in source and remains qualification-bound.

Canonical release-hardening tools:

- `build-release-artifact.sh`: deterministic complete-source packaging, explicit build variant, generated release evidence/SBOMs, optional minisign.
- `verify-release-artifact.sh`: mandatory clean-extraction integrity/supply-chain gate.
- `release-security-scan.sh`: govulncheck evidence with PASS/FAIL/BLOCKED/NOT_RUN semantics.
- `release-artifact-negative-tests.sh`: corrupt/malicious ZIP rejection suite.
- `verify-reproducible-source-release.sh`: two-build byte reproducibility gate.
- `tools/release_evidence.py`: standard-library provenance + SPDX 2.3 + CycloneDX 1.5 generator.

Do not call Phase 3 fully qualified until the required release host can execute govulncheck and the relevant Phase 0/1 live/runtime gates. Organizational artifact signing is NOT_CONFIGURED unless an approved minisign secret key is supplied externally; never add a signing private key to this repository or release ZIP.

Phase 3 local validation result: shell/Python syntax, complete-source artifact integrity, six negative archive mutations, and fixed-epoch byte reproducibility passed. Packaging host remains BLOCKED for canonical Go tests and native Phase 0/1 gates because it has Go 1.23.2 and no real libhs; govulncheck is unavailable and signing is NOT_CONFIGURED. NGINX 1.26.3 / OpenSSL 3.5.5 were detected by preflight. Preserve these truth boundaries in the next session.

## Current Override — 2026-09-14 Phase 3 Truth-Boundary Repair

This section supersedes older build/test wording above where it conflicts. The current source requires Go 1.25.0 and `build.sh` uses `go mod tidy -diff` rather than mutating dependency files. The exact current baseline has not rerun the full canonical Go 1.25 suite in the packaging environment (Go 1.23.2); historical stub/ABI PASS evidence must stay labeled historical.

Coverage and live VectorScan eligibility now share `internal/capability`; do not reintroduce independent classifier logic. Runtime and coverage both handle `IncludeOptional` consistently. Analyzer eligibility is not promotion evidence.

The source release builder emits only `SOURCE_ARCHIVE`. Actual binary type/variant belongs to `BUILD_PROVENANCE.json` produced after a real build. Release evidence schema v2, source-bound govulncheck evidence, complete source/release manifests, `PROVENANCE.json` cross-digests, and SBOM↔`go.mod` checks are mandatory artifact gates. Unsigned hashes are not producer authentication; only a detached signature verified against an approved public key establishes that boundary.

Phase 0/1 real Go 1.25 + Coraza v3.7 + libvectorscan qualification remains NOT_RUN/BLOCKED on the packaging host and must not be inferred from source/artifact hardening PASS results.

## Phase 4 Slice A progress

Trusted client identity work extends the existing client IP resolver. It does not create a second identity path. Client identity evidence is attached to debug capture and operator visibility is provided through `wafctl proxy identity show`.

Status: IMPLEMENTED_TESTING_DEFERRED


Phase 4 Slice A follow-up: added client identity audit event model constants CLIENT_IDENTITY_RESOLVED and CLIENT_IDENTITY_HEADER_REJECTED.

## Phase 4 Slice B — L7 Abuse Controls (Implementation Start)

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented foundation:
- trusted client identity context reused from Slice A
- configurable L7 abuse middleware boundary
- continuous token bucket keyed by site + trusted client identity
- 64-way sharded state with per-entry locks; no proxy-wide limiter mutex
- bounded state at 1024 entries/shard with amortized idle pruning and oldest-idle eviction
- panic-safe deferred concurrent-request release
- 429 enforcement evidence boundary
- deterministic unit/race coverage plus a local control-path microbenchmark

Not claimed:
- per-site or per-PagePolicy limit configuration overrides
- TLS handshake-rate enforcement (`TLSHandshakePerWindow` is not an implemented enforcement path)
- production traffic/load qualification
- production end-to-end throughput improvement from the microbenchmark
- release readiness

## Phase 4 Slice C — Manual CIDR Policy (Roadmap Entry)

Status: PLANNED

Scope boundary:
- manual CIDR allow policy
- manual CIDR deny policy
- priority evaluation
- policy match evidence
- optional TTL handling

Dependency:
- reuse Slice A ClientIdentityDecision resolved client identity

Not implemented:
- CIDR enforcement engine
- policy persistence
- cleanup worker
- distributed policy sync


## Phase 4 Slice C — Manual CIDR Policy
Status: IMPLEMENTED_TESTING_DEFERRED
Added CIDR policy engine foundation using trusted client identity context.

## Phase 4 Slice D — Custom Block Page / Correlation
Status: IMPLEMENTED_TESTING_DEFERRED
Added correlation ID foundation, reusable block response generation, and security event model foundation.


## Phase 4 Slice E — Persistent Security State

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented foundation: security state models and in-memory persistence abstraction. Production database durability, HA replication, retention tuning, and external integrations remain deferred.


## Phase 4 Slice F PKI Slice 3 Hardening
- Added CRL retrieval boundary hardening foundation.
- Added SSRF-oriented URL validation and Last Known Good CRL retention helpers.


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


## Phase 5 Slice D — Security Operations Experience

Status: IMPLEMENTED_TESTING_DEFERRED

Implemented foundation: security timeline events, investigation query model, change audit model, and structured evidence export. Production SOC workflow and SIEM integration remain deferred.


## Current Work — Phase 5 Slice E

Reliability Qualification foundation implemented. Future sessions must preserve the boundary between reliability framework implementation and executed production qualification evidence.

## Current Work — Phase 5 Slice F Performance Certification

Status: **IMPLEMENTED_TESTING_DEFERRED**.

Canonical implementation:

- `cmd/wafbench/certify.go` — performance certification evidence binding, target evaluation, comparability checks, VectorScan security gate, and regression deltas.
- `cmd/wafbench/certify_test.go` — focused truth-boundary/unit tests.
- `cmd/wafbench/main.go` — exposes `wafbench certify`.
- `cmd/wafbench/model.go` — wafbench evidence version advanced to 1.1.0.
- `qualification/performance/README.md` — operator evidence contract.
- `qualification/performance/target.example.json` — explicitly non-approved target example.
- `qualification/performance/performance-certification-NOT_RUN.json` — placeholder proving no real benchmark was executed on the packaging host.

Certification semantics:

1. `evidence_status=PASS` means only that real benchmark result files are present, executed, hash-bound, and comparable.
2. `target_status=PASS` requires an explicit `waf-proxy-performance-target-v1` target and measured results meeting every stated requirement.
3. final `status=PASS` requires both of the above. If VectorScan results are supplied, it also requires the real `waf-phase1-vectorscan-differential-v1` zero-false-negative PASS report.
4. No target => final `NOT_RUN`; incompatible run shape/system => `BLOCKED`; target miss or failed VectorScan safety evidence => `FAIL`/`BLOCKED` as applicable.

Do not convert component microbenchmarks, theoretical throughput, or the example target into deployment sizing claims. Application Gbps in the report is measured payload throughput (`AppMbps/1000`), not Ethernet line rate.

Baseline hygiene repair completed in this slice: restored the five unique Phase 5 Slice B `qualification/vectorscan` files from the stale nested `waf-work/` mirror into the canonical path, corrected the replay package mismatch, and removed the duplicate tree.

Focused local validation completed with Go 1.23 in isolated standard-library-only harnesses. Canonical Go 1.25 module validation and all real performance qualification remain deferred/blocked on this packaging host.

Next roadmap item after Slice F implementation is **Phase 5 Slice G — External HSM / PKCS#11 Support**. Do not start it by redesigning TLS/PKI; reuse existing PKI/TLS boundaries and keep private keys non-exportable.

Slice F packaging note: the incoming Slice E ZIP regressed executable modes on release/install tooling to `0644`. Slice F restores all verifier-required shell scripts and executable Python release tools to `0755`. Future packaging must preserve those modes; `verify-release-artifact.sh` treats mode loss as an artifact failure.

## Current Work — Phase 5 Slice G External HSM / PKCS#11 Support

Status: **IMPLEMENTED_TESTING_DEFERRED**.

Canonical implementation now includes:

- `internal/hsm/` — config validation, secret-reference resolution, provider/signer abstractions, module/session lifecycle, Linux PKCS#11 CGO adapter, build-disabled stub, health model and audit schema.
- `hsm_integration.go` — site TLS-provider validation, no-fallback rules, config secret-reference redaction/preservation and restricted audit forwarding.
- `main.go` — HSM runtime config, per-site key-provider config, and HSM-backed `tls.Certificate` construction during runtime build.
- `admin.go` — `/api/hsm/status`, `/api/hsm/audit`, and HSM secret-reference redaction on config GET plus draft/applied PUT responses.
- `syslog.go` — HSM audit forwarding with only the approved fields.
- `cmd/hsmqualify/` and `qualification/hsm/` — explicit SoftHSM vs real-vendor qualification paths with separate evidence classes and checked-in `NOT_RUN` placeholders.
- `build.sh` — independent `WAF_HSM_PKCS11=off|auto|required` capability and `pkcs11` build tag. A Coraza-only binary can now be HSM-capable without enabling VectorScan.

Security invariants that future work must preserve:

1. private keys remain inside the PKCS#11 provider; the WAF receives only signing operations;
2. no automatic fallback from HSM to `tls_key` or the external TLS frontend;
3. certificate ↔ HSM key association must be proven before runtime swap;
4. PINs and PIN references must not appear in logs, audit evidence, qualification reports, or admin config responses;
5. HSM audit payload fields are limited to provider, slot, key reference, operation, and result;
6. module loading is allow-listed and Linux ownership/permission checked;
7. SoftHSM PASS is not real-vendor HSM PASS.

Current execution evidence is focused/local only: HSM isolated tests PASS, but SoftHSM runtime and real vendor HSM qualification are `NOT_RUN`; canonical Go 1.25 repository validation is still blocked on this packaging host.

After Slice G packaging, do not invent a new feature slice automatically. The next engineering focus should be concentrated execution/closure of the already-defined Phase 0/1/5 deferred qualification gates on suitable release/production-like hosts.

Slice G delivery-gate state: baseline-relative patch reconstruction PASS (215 source-tree files byte/mode identical); mandatory release artifact verifier PASS; fixed-epoch reproducible source-release check PASS; all 12 negative artifact mutations were rejected across segmented execution; detached signature remains NOT_CONFIGURED. These are source/supply-chain gates only and do not promote SoftHSM/vendor-HSM qualification.

## Current Work — Enterprise Linux Distribution Packaging Slice A

Slice A — Debian / Ubuntu DEB Packaging is implemented in source and remains `IMPLEMENTED_TESTING_DEFERRED`.

Implemented:

- `packaging/deb/build-release-deb.sh` builds the canonical binaries and passes their provenance-bound bytes to the package builder;
- `packaging/deb/build-deb.sh` creates a deterministic `.deb` from `waf-proxy`, `wafctl`, `waf-tlsfront`, `BUILD_PROVENANCE.json`, and `BUILD_SHA256SUMS.txt`;
- package paths use `/usr/bin`, `/usr/sbin`, `/lib/systemd/system`, `/etc/waf`, `/var/lib/waf-proxy`, and `/usr/share/doc/waf-proxy`;
- `config.json`, `coraza.conf`, and `waf-tls-frontend.env` are dpkg conffiles;
- fresh install creates `waf-proxy.env` once, does not print the token, and never rotates it on upgrade;
- package maintainer scripts contain no network fetch and never obtain CRS automatically;
- fresh install does not auto-start before explicit CRS provisioning;
- systemd now declares `StateDirectory=waf-proxy`, fixing persistent learner/security-state writeability under `ProtectSystem=strict`;
- `waf-doctor` auto-detects source-install versus distro-package binary/unit paths;
- package fixture reproducibility/content/security verifier passes.

Truth boundary:

- production `.deb` from real Go 1.25 / Coraza v3.7.0 binaries is BLOCKED on this host because the local Go toolchain is older than 1.25;
- Debian 12 and Ubuntu 22.04/24.04 clean-host installs remain NOT_RUN;
- fixture package evidence must never be reported as production package/runtime qualification.

Next planned distribution slice: **Slice B — RHEL-family RPM Packaging**.


## 2026-09-16 — Enterprise Linux Distribution Packaging Slice B checkpoint

Current authoritative implementation now includes both formal enterprise Linux package source paths: Debian/Ubuntu `.deb` (Slice A) and RHEL-family `.rpm` (Slice B). Slice B status is **IMPLEMENTED_TESTING_DEFERRED**.

RPM implementation is under `packaging/rpm/` and includes the real spec, provenance/checksum-bound deterministic builder, release-host wrapper, package verifier, source-contract validator, source tests, real-toolchain fixture test, CRS guidance, and SELinux boundary documentation. Configuration uses `%config(noreplace)`; `/etc/waf/waf-proxy.env` is created once and remains unowned/preserved; persistent state remains `/var/lib/waf-proxy`; fresh install stays inactive until explicit CRS provisioning; active services only are `try-restart`ed on upgrade. Scriptlets never fetch CRS/packages and never weaken/generate SELinux policy.

Executed source-level RPM validation PASSed. This host is Debian 13 and lacks `rpmbuild`, `rpm`, and `rpm2cpio`, so actual fixture-RPM/reproducibility/extracted-RPM checks are BLOCKED and must not be reported as PASS. Canonical Go 1.25 binary RPM is also BLOCKED here. RHEL/Rocky/Alma/Oracle clean-host and SELinux enforcing tests remain NOT_RUN.

Next roadmap slice: **Enterprise Linux Distribution Packaging Slice C — Package Upgrade / Rollback Qualification**. Do not redesign either package path; validate their lifecycle semantics on suitable package-manager environments.

Slice B delivery-gate checkpoint: baseline-relative reconstruction PASSed for 238 files with byte/mode identity; source Artifact Integrity PASSed; fixed-epoch source release reproducibility PASSed; clean-extracted RPM source validation PASSed; all 12 artifact mutation classes were rejected across segmented execution. Detached signing remains NOT_CONFIGURED. These gates do not change the actual-RPM BLOCKED or clean-host NOT_RUN status.


## 2026-09-16 — Enterprise Linux Distribution Slice C checkpoint

Slice C Package Upgrade / Rollback Qualification is now
`IMPLEMENTED_TESTING_DEFERRED`. Do not redesign the DEB/RPM package paths. The
canonical lifecycle implementation is under `packaging/qualification/` and must
remain offline-safe, destructive only behind explicit dedicated-host opt-in, and
secret-free in evidence. Local source/unit/DEB-fixture/preflight gates PASS.
Real DEB upgrade/rollback remains NOT_RUN; RPM fixture execution is BLOCKED on
this Debian host because RPM tools are absent; real RPM lifecycle remains
NOT_RUN. The next planned distribution work is Slice D clean-host qualification,
while production Go 1.25 package lifecycle can close Slice C when suitable hosts
are available. Baseline-relative Slice B→Slice C patch reconstruction has been executed and PASSes with 247 files byte/mode identical.

Slice C delivery-gate checkpoint: baseline-relative reconstruction PASSed for 247 files with byte/mode identity; complete-source Artifact Integrity PASSed (241 source / 247 packaged); fixed-epoch source-release reproducibility PASSed; all 12 artifact mutation classes were rejected across segmented execution; clean-extracted lifecycle source tests and DEB fixture/preflight PASSed; detached signing remains NOT_CONFIGURED. These delivery gates do not promote the real package-manager lifecycle gates.

## Current Work — Enterprise Linux Distribution Packaging Slice D

Slice D — Clean-host Distribution Qualification is implemented in source and
remains `IMPLEMENTED_TESTING_DEFERRED`.

Canonical implementation is under `packaging/cleanhost/` with checked-in
`qualification/clean-host/` NOT_RUN evidence. Preserve these invariants:

1. only exact Debian 12, Ubuntu 22.04/24.04, RHEL 9, Rocky 9, AlmaLinux 9 and
   Oracle Linux 9 dedicated clean hosts may earn PASS;
2. RHEL-family acceptance requires SELinux `Enforcing`;
3. the runner never fetches packages/dependencies/CRS from the network;
4. `/etc/waf` and `/var/lib/waf-proxy` must be absent before execution;
5. fresh package install must not auto-start before explicit local CRS setup;
6. PASS includes doctor, systemd start, health, break-glass admin API auth,
   actual reverse-proxy traffic, N+1 upgrade preservation and package removal;
7. admin token bytes are compared only in memory and never written or hashed in
   evidence;
8. container/source/preflight results remain NOT_RUN and cannot promote the
   distro matrix.

Current host source tests PASS, but it is Debian 13 and is correctly BLOCKED for
all exact Slice D targets. All seven real distro rows remain NOT_RUN. Do not
claim clean-host distribution closure until dedicated target-host reports exist.

Slice D local regression note: inherited DEB package regression, RPM source gate
and Slice C lifecycle source gate pass. The repository Go shipped-script test is
BLOCKED under `GOTOOLCHAIN=local` because this packaging host has Go 1.23.2 and
the module requires Go >=1.25.0. The supplied complete-source ZIP has no `.git`
metadata, so Git synchronization/commit/push was not available in this workspace.

Slice D source-delivery gates after source freeze: patch reconstruction PASS
(261 files byte/mode identical), Artifact Integrity PASS (255 source / 261
packaged), fixed-epoch reproducible source release PASS, clean-extracted Slice D
source/unit gate PASS, and all 12 negative artifact mutations rejected across
segmented execution. Detached producer signature remains NOT_CONFIGURED. These
do not change the seven real clean-host platform rows from NOT_RUN.

## Current Work — project-local DEB/RPM packaging utility

`./waf-package` and `tools/waf_package_builder.py` are now the intended operator/
developer entry point for producing this project's binary packages after source
changes. Supported commands are `doctor`, `deb`, `rpm`, and `all`. The utility
is deliberately repository-specific and delegates to `build.sh`,
`packaging/deb/build-deb.sh`, and `packaging/rpm/build-rpm.sh`; do not replace
those canonical paths with a parallel implementation.

Important invariants: Go/Coraza pins come from `go.mod`; `GOTOOLCHAIN=local` is
forced; no toolchain/dependency/CRS auto-install/download is allowed; one build
produces provenance-bound binaries; `all` packages those same bytes in both
formats; requested versions use a shared safe spelling; package results are
recorded in `PACKAGE_BUILD_REPORT.json` with SHA-256. Current source tests are
9/9 PASS plus source contract PASS. Real package execution remains BLOCKED on
the current host by Go 1.23.2 (<1.25.0), and RPM also lacks its native package
build tooling. Next action on an appropriate build host: run `./waf-package
doctor --format deb`, then `./waf-package deb --version <release>`; separately
run RPM doctor/build on an RPM-capable host, then execute Slice C/D gates.

Complete-source packaging for the `waf-package` utility also passed source artifact integrity, fixed-epoch reproducibility, clean-extract source regression, and 12/12 negative mutation rejection. These results cover source delivery only; real WAF `.deb`/`.rpm` production builds still require a qualified Go 1.25+ release host (and RPM tools for RPM).

## 2026-09-17 — Root build integrity repair

GitHub `main@1d52d65a73a802e32f02994e51f0a07beb240177` was independently audited
and found non-buildable. Treat any older `SOURCE_BASELINE_GATE_RESULT.md` PASS
that relied only on archive completeness as superseded for buildability claims.

Repair state:
- `go.mod` / `go.sum` restored to the known-good Coraza v3.7.0 dependency graph
  from the previously green CI branch (`go.mod` blob 7654301..., `go.sum` blob
  7b2ad1b...);
- `pki.go` restored to the CRL URL refresh companion implementation expected by
  `pki_url.go` (`crlStore` mutex/config/issuers/roots/status fields plus runtime
  builder integration);
- debug evidence v2 uses `DebugEvidenceStore.List(tenant, limit)` and current
  `DebugBundle` fields (`Tenant`, `TransactionID`, `CapturedAt`);
- `tlsVersionName` is defined and regression-tested;
- CI contains a mandatory `GOTOOLCHAIN=local go mod tidy -diff` gate before
  `go build ./...`.

Local static/source checks pass, but exact Go 1.25 build/test execution is
BLOCKED on this host. Do not promote this repair to TESTED, and do not restore a
Source Baseline PASS, until CI executes the exact repaired bytes successfully.

Process requirement: changes to `main` must go through a PR with required CI.
Branch protection is REQUIRED but was NOT_APPLIED by this session because the
connected GitHub App returned HTTP 403 for branch-ref mutation/protection-like
operations. Do not bypass this by writing repair commits directly to `main`.

Artifact-integrity follow-up for the root build repair: candidate complete-source packaging passed the project verifier (265 source / 271 packaged), fixed-epoch reproducibility, clean-extract static smoke, byte/mode reconstruction, and all 12 negative artifact mutations. These results must not be used to promote source buildability: Go 1.25 tidy/build/test execution is still BLOCKED locally. Final artifact packaging is rerun after recording this evidence so delivery evidence refers to final bytes.

## 2026-09-17 — Documentation consolidation checkpoint

All Markdown files were synchronized after the root-build-integrity audit. Use
`DOCUMENTATION_INDEX.md` as the entry point. `HANDOVER_PROMPT.md` and
`HANDOVER_STATUS.md` now contain only the current continuation truth rather than
a stack of historical next-slice notes. `INSTALL.md` includes the full package
operations lifecycle and explicitly records that PostgreSQL is not currently a
runtime dependency. No implementation status was promoted: root buildability
remains BLOCKED pending exact Go 1.25 CI.

## 2026-09-17 — OpenAI Responses/Structured Outputs hardening

Status: `IMPLEMENTED_TESTING_DEFERRED`. Native OpenAI now uses `/responses` with strict JSON Schema output, `store=false`, secret references, and deterministic provider mocks. `chat_completions` remains for compatible/self-hosted endpoints and legacy inline-key configs preserve their historical wire contract. Isolated `openaiapi`/`secretref` unit+race+vet PASS; root Go 1.25 integration remains BLOCKED. Next mandatory action remains Go 1.25 PR/CI validation before package production.

### OpenAI hardening verification checkpoint

Executed on this source state: isolated `openaiapi` and `secretref` unit/race/vet PASS; OpenAI source/config/UI contract 16/16 PASS; inherited DEB, RPM-source, lifecycle-source, and clean-host-source gates PASS; source hygiene clean after test cleanup. Baseline-relative reconstruction from `waf-proxy-root-build-integrity-repair-docs-sync-2026-09-17.zip` PASS with 273/273 source files byte-for-byte and Unix-mode identical. Repository-root Go 1.25 build/test remains BLOCKED on the local Go 1.23.2 host.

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


## Future API Security Direction

The next major product direction is API-aware WAF evolution. See `API_SECURITY_ROADMAP.md`. Existing discovery/profile capabilities are foundation only.


## API-1 Hardening
Status: IMPLEMENTED_TESTING_DEFERRED
- Operation fingerprinting
- Normalization confidence metadata
- ULID/date normalization hardening
- Regression coverage added


## API Security Slice Continuity — 2026-09-23

Current API Security baseline:
- API-1 Operation Discovery + Normalization: `IMPLEMENTED_TESTING_DEFERRED` — durable inventory/controls/UI; 4/4 isolated tests PASS.
- API-2 Typed Schema Learning: `IMPLEMENTED_TESTING_DEFERRED` — live typed collector/lifecycle/privacy/persistence; 4/4 core isolated tests + 1/1 lifecycle-handler test PASS.
- OpenAI SchemaCandidate review: advisory-only Structured Outputs path; source/isolated OpenAI gates PASS.
- API-3 OpenAPI Contract Management: `IMPLEMENTED_TESTING_DEFERRED` — durable import/export, params/enums/security, expanded live drift; source gate 42 checks + isolated harness PASS.
- API-5 and API-6.1 through API-6.3: `IMPLEMENTED_TESTING_DEFERRED`; API-6.4: `IMPLEMENTED_TESTING_DEFERRED`; API-7 and API-8: `PLANNED`.

Executed integration evidence: API-1 → API-2 → API-3 live-learning/drift test PASS. Admin inline JavaScript syntax PASS. Modified Go files are gofmt-clean.

Qualification boundary: repository-root Go 1.25 tidy/build/vet/test/race/real-Coraza is `BLOCKED/NOT_RUN` because this host only has Go 1.23.2 and cannot retrieve the required toolchain/modules. Do not describe API-1/2/3 as `TESTED`, `RELEASED`, or root-buildable from isolated evidence.

Important boundaries:
- Coraza remains enforcement authority; API-1/API-2/API-3 do not block traffic.
- OpenAI remains advisory and cannot mutate enforcement state.
- Do not persist Authorization/Cookie/JWT secret values or complete request bodies.
- Do not fetch remote OpenAPI `$ref` targets.
- API-4 is now implemented with testing deferred; exact-source Go 1.25 qualification is still required before TESTED/RELEASED.

Exact next step: run the delivered bytes on the pinned Go 1.25 CI/release host, then repeat artifact integrity. See `API_SECURITY_CLOSURE_RESULT.md`.


Local executable evidence for this checkpoint is captured in `TESTING_RESULTS.md`; root Go 1.25 blocker evidence is captured in `SOURCE_BASELINE_GATE_RESULT.md`.

## API-4 handoff — 2026-09-23

API-4 Positive Schema Enforcement is implemented and `IMPLEMENTED_TESTING_DEFERRED`. Runtime source is `positive_schema_api4.go`; deterministic tests are `positive_schema_api4_test.go`; source gate is `tools/tests/test-api4-source.py`. Promotion requires a current operator-approved API-2 candidate. Profiles are immutable/versioned; deployments start in LEARN, must pass through DETECT before ENFORCE, support rollback and bounded scoped exceptions, and store bounded violation evidence in `api-positive-schema.json`. Runtime reads use an atomic snapshot and do not call OpenAI. The shared body capture now records truncation by reading at most `passiveBodyLimit+1` and replaying every consumed byte; ENFORCE rejects unvalidated oversized bodies. Do not mark TESTED or start claims of release readiness until exact Go 1.25 `go mod tidy -diff`, build, vet, full tests, race, and real-Coraza gates pass on the delivery bytes. Next planned product slice is API-6 Sequence Analytics.

## API-5 JWT + Identity-aware API Security checkpoint — 2026-09-23

API-5 is implemented in source and remains `IMPLEMENTED_TESTING_DEFERRED`. `identity_api5.go` provides trusted issuer/JWKS verification, verified-claims-only request context, operation-scoped role/scope/tenant/client authorization, DETECT→ENFORCE lifecycle, semantic-change rollback to DETECT, bounded privacy-preserving evidence, and durable `api-identity.json` state. JWKS fetch is HTTPS-only and bounded; unknown-`kid` rotation refresh is serialized and rate-bounded. Raw bearer tokens, unverified claims and JWKS key cache are not persisted. OpenAI has no identity-enforcement authority.

Local evidence: 17 API-5 deterministic test functions PASS; targeted race PASS; `tools/tests/test-api5-source.py` 72 checks PASS; root source-shape PASS for 97 Go files; admin inline JavaScript syntax PASS; and the external-dependency stub harness passes whole-repository `go build ./...`, `go vet ./...`, and all test-binary compilation. These are not substitutes for the canonical Go 1.25 real-dependency gate, which remains `BLOCKED_ENVIRONMENT/NOT_RUN` (`go mod tidy -diff`, build, vet, full tests, full race, real-Coraza). API-6 remains `PLANNED` and has not started.

## API-6.1 Sequence Foundation checkpoint — 2026-09-23

Implemented only API-6.1 in `sequence_api61.go`/`sequence_api61_test.go`. Runtime collection is a bounded non-blocking telemetry queue placed downstream of API-5 identity verification and upstream of schema/Coraza. Nodes are API-1 normalized operation IDs. Identity correlation is possible only from `VerifiedAPIIdentity`; anonymous correlation uses HMAC over short-lived request-derived session material and persists only digests. Sessions, transitions and recent histories have fixed caps and TTLs; persistence is `api-sequence.json` plus a separate 0600 `api-sequence.key`; admin detail is Reviewer-gated and audited; atomic immutable `SequenceModel` snapshots serve persistence/admin readers. No anomaly detection, mode transition, exception, reset/relearn, or enforcement was added.

`tools/tests/test-api61-source.py`: PASS, 33 checks. Five targeted Go test functions cover deterministic identity/normalization, transition state, TTL/cardinality, restart privacy and concurrent non-blocking snapshots. They and the race gate are `BLOCKED_ENVIRONMENT/NOT_RUN` here because no Go toolchain is installed. Next product slice is API-6.2 Workflow Learning; API-7 remains planned.


## API-6.2 Workflow Learning checkpoint — 2026-09-24

API-6.2 is implemented in source and remains `IMPLEMENTED_TESTING_DEFERRED`. The slice adds LEARN-only workflow cohorts, transition observation/session counts, frequency-derived confidence, `LEARNING`/`MATURE`/`STALE` cold-start semantics, workflow depth plus entry/terminal operation summaries, idle and absolute session lifetime, bounded workflow/session/transition state, API-5 verified-identity-only cohort input, durable v2 state with API-6.1 v1 migration, and Reviewer-gated/audited read-only workflow visibility. It adds no anomaly verdict, BLOCK/DENY/403 behavior, BOLA verdict, reset/relearn control, or sequence ENFORCE mode.

Executed source evidence: API-6.1 gate **33/33 PASS**, API-6.2 gate **56/56 PASS**, and Admin inline JavaScript syntax **PASS**. Seven targeted API-6.2 Go tests are present, including concurrency/race-relevant, restart/privacy and bounded-resource/adversarial cases. Canonical Go 1.25 targeted/race execution is `BLOCKED_ENVIRONMENT/NOT_RUN`: the local toolchain is Go 1.23.2 while `go.mod` requires Go 1.25.0, and external toolchain/dependency retrieval is unavailable. No stub or downgraded-toolchain evidence is used as qualification. API-6.3 is `IMPLEMENTED_TESTING_DEFERRED`; API-6.4 is `IMPLEMENTED_TESTING_DEFERRED`; API-7.1 through API-7.4 are `IMPLEMENTED_TESTING_DEFERRED`; API-8 remains `PLANNED`.

## API-6.3 Sequence Anomaly Detection checkpoint — 2026-09-24

API-6.3 is the current canonical implementation baseline and remains `IMPLEMENTED_TESTING_DEFERRED`. The detector is DETECT-only and emits bounded `SequenceViolation` evidence for unknown transition, prerequisite skipped, unexpected entry point, reversal, abnormal repetition and workflow divergence. It requires mature workflow and relevant sample/session/age/confidence evidence, honors bounded persisted `SequenceException` selectors, and never owns BLOCK/DENY/403 or sequence ENFORCE authority. Sequence state is v3 and accepts v1/v2 state on restore. `GET /api/security/sequence/violations` is Reviewer-gated and audited. API-6.4 operator control workflows are now implemented; see the API-6.4 checkpoint below.

Current executed source/static evidence: API-1/2 69 PASS, API-3 47 PASS, API-4 46 PASS, API-5 72 PASS, API-6.1 33 PASS, API-6.2 56 PASS, API-6.3 45 PASS, OpenAI contract 16/16 PASS, package-builder 9/9 PASS, package source PASS, root shape 103 PASS, changed-file gofmt PASS, Admin JS syntax PASS. Canonical Go 1.25 targeted/race: `BLOCKED_ENVIRONMENT/NOT_RUN` on local Go 1.23.2 with no external retrieval. Next slice: API-6.4 Sequence Operations + Hardening.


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

Executed exact-source evidence: API gates **69/47/46/72/33/56/45/58/83/100 PASS** from API-1/2 through API-7.2; API-7.2 has **9 targeted Go test functions present**; OpenAI source contract **16/16 PASS** plus isolated OpenAI/secretref tests PASS; package-source PASS; root Go source shape **109 files PASS**; package-builder **9/9 PASS**; changed Go files `gofmt` PASS. Canonical Go 1.25 targeted/race remains `BLOCKED_ENVIRONMENT/NOT_RUN` because this host has Go 1.23.2 and external toolchain retrieval is unavailable. Next slice: **API-7.4 BOLA Policy/Evidence/Console**; API-7.4 is `IMPLEMENTED_TESTING_DEFERRED`; API-8 remains `PLANNED`.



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


## Current Work — API-8 Post-Audit Hardening (2026-09-24)

Status: IMPLEMENTED_TESTING_DEFERRED. This pass is not API-9. It fixes CIDR Enabled/expiry runtime truth, implements the previously dead L7 TLS-handshake limit on built-in Go TLS with external-frontend fail-closed validation, closes Console exposure gaps for System/Doctor/Debug/HSM/Vector/CIDR/L7/OpenAPI/Positive-Schema, replaces Sequence/BOLA/GraphQL opaque-ID text inputs with inventory-backed selectors, removes the obsolete non-shipping `web/` frontend, and removes six model-only Security Operations/debug-lifecycle files that were not wired to runtime/API/Console. Phase 5 Slice D is corrected to PLANNED / NOT IMPLEMENTED. Use `static/admin.html` as the only Console source. Canonical Go 1.25 qualification is still required.

## 2026-09-25 — Production Correctness & Control-Plane Hardening

Current implementation baseline adds the post-audit production/control-plane hardening described in `PRODUCTION_CONTROL_PLANE_HARDENING.md`. Status remains **IMPLEMENTED_TESTING_DEFERRED**. Exact-source source gates pass through API-8 plus post-audit and production-hardening gates (`190/190` for the new hardening gate), but canonical Go 1.25 build/test/race is still BLOCKED_ENVIRONMENT / NOT_RUN. No API-9 is defined and API-6/API-7 learned/inferred signals retain no direct enforcement authority. The source artifact has no `.git` metadata, so source identity is the parent artifact SHA/manifests rather than Git branch/commit provenance.

## 2026-09-28 handoff delta — duplication consolidation

Continue from the Code Duplication Review and Consolidation source, not from the
2026-09-25 parent tree. Do not restore deleted compatibility/place-holder files
merely because older ledger sections mention them. Current debug authority is
`debug_bundle.go` + `debug_sanitize.go` + `support_api.go`; current API-2 schema
learning is `schema_api2.go`; current CRL URL hardening is `pki.go` +
`pki_url.go`; current VectorScan runtime/qualification authorities are
`internal/vectoraccel` and `cmd/wafqualify`; current coverage reporting is the
ruleset-aware `internal/coverage/crs` path. Both offline CRS coverage and live
VectorScan SecLang parsing use `internal/capability`.

Older `web/` migration guidance in dated historical sections is superseded: the
`web/` tree does not exist and must not be treated as a current frontend.

## 2026-09-30 — Build and Admin Startup Blocker Fix

The current source fixes two release-blocking defects found during external Go 1.25 review of the 2026-09-28 consolidation baseline. `admin.go` now imports the standard-library `errors` package required by the existing `errors.New(...)` validation paths. Positive-Schema exception state changes now use the unambiguous route `POST /api/security/schema/enforcement/exceptions/{exception_id}/toggle`; the shipping Console uses the same path. The prior `POST /api/security/schema/enforcement/exceptions/{exception_id}` registration is removed because it conflicts with `POST /api/security/schema/enforcement/{operation_id}/mode` under Go 1.22+ `http.ServeMux` specificity rules and can panic during Admin handler construction.

`admin_route_registration_test.go` now makes full Admin handler registration a regression test, and `tools/tests/test-build-startup-blocker-fix-source.py` is wired into `build.sh` and CI. The source gate also registers the complete 139-route Admin/update inventory with the Go standard library in a standalone temporary program; this catches wildcard-pattern ambiguity even when the repository module graph cannot be compiled locally. Current source evidence: blocker-fix gate **13/13 PASS**, route inventory **139/139 accepted by `ServeMux`**, API/source gates through API-8/post-audit/production-hardening/duplication remain PASS, OpenAI source contract and isolated tests PASS, package-source PASS, package-builder **9/9 PASS**, root Go source shape **96 files PASS**, Admin embedded JavaScript PASS, and changed Go files are `gofmt` clean.

This does **not** promote the source to `TESTED` or `RELEASED`. On the current execution host, canonical `GOTOOLCHAIN=local` Go 1.25 `go mod tidy -diff`, root build, vet, targeted Admin/API64 tests, and race remain `BLOCKED_ENVIRONMENT / NOT_RUN` because only Go 1.23.2 is installed and external Go toolchain/module retrieval is unavailable. Packaging/source-manifest integrity is not a substitute for those root compilation gates. No API-security authority changes are introduced: API-6/API-7 remain non-enforcing, API-8 retains explicit deterministic GraphQL ENFORCE authority, and OpenAI remains advisory only.

Continuation point: use this blocker-fixed tree as the current source, not the 2026-09-28 consolidation ZIP. Do not restore the ambiguous exception-toggle route. The next qualification step is to run the exact final bytes under pinned Go 1.25 with `go mod tidy -diff`, `CGO_ENABLED=0 go build ./...`, `go vet ./...`, the targeted Admin route/API64 tests, full tests, and race tests before any buildable/PASS or release claim.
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

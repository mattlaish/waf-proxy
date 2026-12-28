# Markdown Review Ledger — 2026-12-25 A-Track

- `CORE_A_C2_GLOBAL_SIDE_EFFECT_REVIEW.md` — Convergence A C2 global handler side-effect classification from `CORE_A_C2_OPERATION_CATALOGUE.md` (2026-12-25).
- `AI_HANDOFF.md` / `HANDOVER_STATUS.md` — updated top status banners with 2026-12-25 workflow, UI, and manifest fixes (excluding async `sitemap.json`, startup `verifyAPIStateManifest` warn check, `admin.html` `toast()` & `api()` alignment).
- `AI_HANDOFF.md` / `HANDOVER_STATUS.md` — added 2026-12-25 E11.1 (`upload_clamd_test.go`) and E05.1 (`internal/totp`) entries.
- `AI_HANDOFF.md` / `HANDOVER_STATUS.md` — added 2026-12-25 E10.1 (`threat_feed_edge_test.go`) and E05.4 (`fleet_policy_prepare_edge_test.go`) entries.
- `AI_HANDOFF.md` / `HANDOVER_STATUS.md` — added 2026-12-26 E02.2/E08.3/E12.2/E13.2 edge-test entries.
- `AI_HANDOFF.md` / `HANDOVER_STATUS.md` — added 2026-12-26 E05.1 opt-in TOTP login and E10.2 opt-in threat-intel `ENFORCE` entries.
- `AI_HANDOFF.md` / `HANDOVER_STATUS.md` — added 2026-12-26 E14.2 nested JSON + aggregate rate limiter and E08.2 WAF data-plane selectable `self`/`google` CAPTCHA entries (wired into `SiteConfig.LoginCaptcha`, `validateSiteCaptchas`, `main.go` site middleware, `handleGetConfig` redaction, audit events), `final-v12` code-review remediation (preserveCaptchaSecrets, DNT/GPC ENFORCE fix, CAPTCHA audit cooldown & per-IP nonce cap & Google rate limit, WS aggregate limiter wired & max_depth fix, TOTP enroll/disable & account_id-keyed persisted replay guard, atomic ha_active_claim chown, docs sync). TOTP one-time recovery codes (with `totp-recovery-state.json` v2 persistence, optional `WAF_TOTP_ENCRYPTION_KEY` AES-256-GCM `TOTPSecret` encryption), and `admin.html` login/config builder/reset-recovery UI.
- `MARKDOWN_REVIEW_2026-12-25_ATRACK.md` — this dated review ledger.

- `AI_HANDOFF.md` / `HANDOVER_STATUS.md` / `DEVELOPMENT*.md` / `TESTING*.md` / `MANIFEST.md` / `patch.md` — added 2026-12-28 `final-v13` entries (`api_state_manifest` auto-refresh, `admin.html` self-service TOTP UI, `totpStateStore` & HA merge helpers, pure-Go `tls_fingerprint.go`, 25 added files).

- `AI_HANDOFF.md` / `HANDOVER_STATUS.md` / `DEVELOPMENT*.md` / `TESTING*.md` / `MANIFEST.md` / `patch.md` — added 2026-12-28 `final-v14` entries (`POST /api/ha/peer-totp-state` HA peer sync wiring inside `haSyncStores` & `haPeerAuth`, `TestHAPeerTOTPStateSyncConvergence`).

- `AI_HANDOFF.md` / `HANDOVER_STATUS.md` / `DEVELOPMENT*.md` / `TESTING*.md` / `MANIFEST.md` / `patch.md` — added 2026-12-28 `final-v15` consolidated status (done / remaining gaps / NOT_RUN) and 4 code-audit bug fixes (`admin.html` `api()` signature, `auth_method` check, `.urecovery` owner/token gate, and `admin.go` monotonic `UpdatedAt`/`RecoveryGen` HA merge).

<!-- documentation-review: 2026-12-25; classification: review ledger; current-authority: DOCUMENTATION_INDEX.md -->

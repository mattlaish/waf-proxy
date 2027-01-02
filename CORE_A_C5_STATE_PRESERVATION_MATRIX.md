# Convergence A C5 — state preservation matrix (2026-12-23)

C5 stays OPEN only for qualification items (native install, upgrade interruption, restore and rollback runs). The external-file decision is implemented (below). This matrix records what the supported standalone deployment persists, how the existing offline maintenance captures it, and what checks or refuses it on restore. It adds no new recovery engine.

## Why the capture is complete for server-written state

The production unit (`waf-proxy.service`) runs with `ProtectSystem=strict`. The server can write durably only to `/etc/waf` and `/var/lib/waf-proxy` (`ReadWritePaths`, `StateDirectory`) and `/var/log/waf` (`LogsDirectory`); `/run/waf-proxy` is ephemeral. The offline backup captures exactly `etc/waf`, `var/lib/waf-proxy` and `var/log/waf` as whole trees, plus the program and unit files. Two tests now enforce this:

- `TestC5ServiceWritePathsAreBackedUp`: every durable write location the unit allows (including the config directory from `ExecStart` and the audit/outbox overrides) is inside a backup root, and the unit still uses `ProtectSystem=strict`.
- `TestC5BackupToolTracksEveryAPIStateFile`: the maintenance tool's `API_STATE_NAMES` equals the server's state registry (12 state files and 3 key files). A store added on one side only fails the test (checked by mutation).

## Matrix

Restore order follows the existing `stage_restore`: fence the node (offline, hold), verify the whole backup against its manifest, run the target binary's read-only verifiers, stage, then publish atomically. Every verifier prints a fixed `..._VERIFIED_NO_ACTIVATION` line or the restore refuses.

| State | Owner / location | Version or format | Cross-references | Checked on restore by | Refused when |
|---|---|---|---|---|---|
| Main config | `/etc/waf/config.json` | config schema, site lifecycle version 0/1 | rules, certificates, pools, users, HA | manifest digest; `-verify-package-rule-dependencies-dir` | missing, changed, ambiguous keys, unsupported lifecycle version |
| Coraza rules (direct entries) | `/etc/waf` (relative to the unit's working directory) | captured bytes | config `policies[].rules_path` | `check_rule_entry_custody` (tool) and the target's rule-dependency closure check | entry outside `/etc/waf`, missing, noncanonical, symlinked, or changed |
| Managed rule versions | inside `config.json` (`sites[].rule_version`) | current/previous snapshots with replay report | site, policy | `-verify-rule-version-config`; pinned target with the managed-rule checker | target lacks the capability, or snapshots invalid |
| Site TLS pair, pinned (reviewed TLS lifecycle) | under `/etc/waf`, loaded through a rooted handle | leaf SHA-256 pin in config | site hostnames | `verifyLifecycleTLS` inside the rule-dependency check | file outside the root, unreadable, or leaf differs from the pin |
| Site TLS pair, not pinned | path in config; inside `/etc/waf` is captured | none | site | outside the backup roots: listed at backup with its fingerprint | restore staging refuses until `--external-files-provided <digest>` acknowledges the exact list |
| Policy review journal | `/etc/waf/config.json.policy-review/` | journal records, strict | config digests, audit event IDs | `-verify-package-review-journal-dir` | malformed, unknown records, digest mismatch |
| HA peer transactions | inside the review journal directory | proof versions 1–8 | journal, audit | `-verify-package-ha-peer-dir`, `-verify-package-ha-audit-dirs` | unknown version or broken linkage |
| Local accounts | `config.json` users | `acct_` IDs | sessions, journal actors | `-verify-package-local-identity-dir`, `-verify-package-api-local-actors-dir` | unstable or colliding identities |
| 12 API state files + 3 key files | `/etc/waf/api-*.json`, `api-*.key`, `sitemap.json` | per-store version constants (registry) | operation IDs across stores; observation markers embed their predecessor | `-verify-package-api-state-dir` (same Go types and versions as the live loaders); `migrate_api_version_bytes` changes only the version token | unknown version, duplicate keys, deep nesting, invalid pending marker, state without its original key |
| Admin audit | `/var/lib/waf-proxy/admin-audit.jsonl` + sealed segments | non-destructive bounded segments, event IDs | journal, recovery receipts, HA | `-verify-package-ha-audit-dirs`, evidence links | broken linkage, rotation not recovered |
| Notification outbox | `/var/lib/waf-proxy/notification-outbox` | outbox v1–v3, strict envelope | event IDs | `-verify-package-outbox`; restore replay guard | malformed, unknown fields, replay would duplicate |
| Security history, incidents | `/var/lib/waf-proxy` evidence directories | committed history and incident formats | audit, preservation receipts | `-verify-package-history-dir`, `-verify-package-incident-dir`, `-verify-delivery-evidence-dir` | uncommitted or inconsistent evidence |
| Retention governance, preservation receipts | `/var/lib/waf-proxy` | governance custody format | audit linkage | `-verify-package-governance-dir`, `-verify-package-evidence-links-dir` | broken receipt or audit linkage |
| SOC journal | `/var/lib/waf-proxy` | SOC workflow journal | audit | `-verify-soc-workflow-dir` | journal mismatch |
| Raw Coraza audit logs | `/var/log/waf` | rotation catalogue | none | raw activation check (`ExecStartPre`) | unrecovered rotation |
| Dashboard connector state and reader tokens | `/etc/waf/dashboard-*.json` | connector formats | none | captured with `/etc/waf`; no dedicated verifier | — (format errors surface at startup) |
| Admin console TLS pair | path from `WAF_ADMIN_TLS_CERT`/`KEY` in `/etc/waf/waf-proxy.env` | none | none | outside the backup roots: listed at backup | restore refuses until acknowledged |
| TLS session-ticket secret, dashboard reader TLS pair and cursor secret, publisher key | file paths from `waf-proxy.env` | node-local secrets | none | outside the backup roots: listed at backup | restore refuses until acknowledged |

## Certificates and keys outside `/etc/waf` (owner decision 2026-12-23: warn and confirm)

Files the configuration names (site `tls_cert`/`tls_key`, and `WAF_ADMIN_TLS_CERT`, `WAF_ADMIN_TLS_KEY`, `WAF_TLS_SESSION_TICKET_SECRET_FILE`, `WAF_DASHBOARD_READER_TLS_CERT`, `WAF_DASHBOARD_READER_TLS_KEY`, `WAF_DASHBOARD_CURSOR_SECRET_FILE`, `WAF_PUBLISHER_KEY_FILE` in `/etc/waf/waf-proxy.env`) may live outside the backup roots. The backup format is unchanged and these files are not copied. Instead:

- `waf-offline-maintenance backup` prints one `EXTERNAL_FILE_NOT_IN_BACKUP path=... sha256=...` line per external file (`missing`/`unreadable` when it cannot be read) and an `EXTERNAL_FILES_ACK_DIGEST <digest>` line.
- `stage-restore` derives the same list from the backed-up config and env file. If it is not empty, staging refuses with the list until `--external-files-provided <digest>` matches that exact list, confirming the operator provides those files separately. Relative paths resolve under `/etc/waf` and are captured, so they never need acknowledging.
- Tests: `tools/tests/test-c5-external-files.py` (listing, normalisation, exact acknowledgement, fingerprint report), run in CI; the existing offline maintenance suite still passes 41/41.

## Cross-store consistency of the running API stores (2027-01-02)

Owner decision: prove that mixed sets are safe rather than make the periodic save atomic. The periodic save writes the 11 API store files one by one (`apiStateSaveItems`), and each store's own reviewed changes write its file directly with their own crash recovery (C3). A crash during the periodic save therefore leaves files from different saves.

- `TestAPIStateMixedSetsLoadAndRecover` builds two real generations; the newer adds operations, locator overrides, BOLA policies, an issuer, a sequence mode, an imported contract and a GraphQL contract and policy that refer to the newer operation. For each tested mix it restarts: all stores load, every decision is kept (held until the operation it refers to is observed; traffic recreates the operation with the same ID), the next periodic save succeeds without fencing a store, and the manifest is consistent again. The manifest report names exactly the files that came from the newer save.
- CI runs the mixes a crash can leave in save order, every single-file swap and a fixed sample of 240 mixes in total. All 2,048 mixes passed once with `WAF_API_STATE_EXHAUSTIVE=1`.
- Fixture limits: positive schema, object relationships and BOLA candidates are identical in both generations, so they are covered only as unchanged files.
- Startup records a mixed set: admin status `api_state_startup` (time, report, `mixed_set`) and audit `api_state.mixed_set_detected` with file names only.

## Not covered here (qualification)

Native DEB/RPM install, upgrade interruption, restore and rollback on real hosts; listen IP, permissions and backend flow after restore; independent generation lineage for whole-host loss (external custody).

<!-- documentation-review: 2026-12-23; classification: Convergence A C5 preservation matrix; current-authority: DOCUMENTATION_INDEX.md -->

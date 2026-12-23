# Convergence A C5 — state preservation matrix (2026-12-23)

C5 stays OPEN. Native install, upgrade interruption, restore and rollback runs are qualification items, and one owner decision is needed (external certificate paths, below). This matrix records what the supported standalone deployment persists, how the existing offline maintenance captures it, and what checks or refuses it on restore. It adds no new recovery engine.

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
| Site TLS pair, not pinned | any path in config | none | site | **not checked** | **never: see owner decision** |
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
| Admin console TLS pair | path from `WAF_ADMIN_TLS_CERT`/`KEY` | none | none | not checked | never |
| TLS session-ticket secret | `WAF_TLS_SESSION_TICKET_SECRET[_FILE]` | node-local secret | none | not captured unless placed under a backup root | never |

## Owner decision needed: certificates and keys outside `/etc/waf`

The site TLS pair for a site that is not pinned through the reviewed TLS lifecycle, the admin console TLS pair, and the session-ticket secret file can live anywhere the service can read (for example `/etc/letsencrypt`). The backup does not capture those files and nothing warns. Options:

1. **Preflight refusal:** backup and restore refuse when any configured certificate, key or secret path is outside the backup roots. Strict, but it blocks existing deployments with external paths until the files are moved.
2. **Preflight warning plus acknowledgement:** backup records every external path and its digest, and restore requires an explicit acknowledgement that those files are provided separately.
3. **Capture them:** extend the backup to copy the referenced external files. This widens the backup's scope, which the C5 criteria discourage.

## Not covered here (qualification)

Native DEB/RPM install, upgrade interruption, restore and rollback on real hosts; listen IP, permissions and backend flow after restore; independent generation lineage for whole-host loss (external custody).

<!-- documentation-review: 2026-12-23; classification: Convergence A C5 preservation matrix; current-authority: DOCUMENTATION_INDEX.md -->

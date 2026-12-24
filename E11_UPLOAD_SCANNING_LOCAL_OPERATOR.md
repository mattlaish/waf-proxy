> **Documentation review 2026-12-22:** superseded. Parts of this document no longer match the code; do not use it as current authority. Current status: `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md` and `DOCUMENTATION_INDEX.md`. Known stale points: `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`.

# R33 Convergence B — Local upload scanning operator contract

Development-only, IMPLEMENTED_UNTESTED, NO-GO. The shipped configuration remains OFF. Do not install or activate this candidate on production. This file describes the source integration; no daemon, database, service, site, or files were configured or exercised during development.

## Supported boundary

One explicitly selected standalone native-listener site per WAF process. Every body-bearing request on that site must pass the existing complete entity gate (not just requests claiming to be uploads); the existing strict octet-stream and canonical multipart subset, strict ZIP subset, 8 MiB hard input/expanded budgets, 16 parts, 32 archive entries, depth two, expansion ratio 20 and 30-second overall gate deadline remain. Unsupported or encrypted formats, incomplete reads, ambiguous framing and non-CLEAN fail closed. Browser multipart compatibility is not qualified. Other sites are not covered. No HA, external TLS frontend, WebSocket binding, ENFORCE CSRF/Cookie co-binding or AI on that site. Dedicated numeric listener port required. This is not a malware-free guarantee or file-type detector for arbitrary formats.

## Dedicated scanner service (operator authority, not installed by this source)

Use a separately approved local Linux ClamAV daemon, non-root service UID, dedicated private filesystem Unix socket, no TCP socket or external scanning service. Restrict access to the WAF service and approved scanner account. Root/operator manages executable, signatures, configuration, permissions and private temporary storage; service must run in UTC because VERSION timestamp does not include an offset. Verify the deployed daemon actually loads the intended current signatures, has no coverage-suppressing exclusions or limits that can silently return OK for skipped input, and meets the complete-coverage contract for the selected file types. Ensure INSTREAM, PING and VERSION enabled; StreamMaxLength and MaxFileSize cover the WAF entity limit; MaxScanSize, MaxRecursion, MaxFiles, scan-time and format-specific limits cover the approved workload; archive scanning, heuristic alerts, limit alerts (AlertExceedsMax), encrypted-content alerts and required format parsers enabled. Configure resource and temporary-file custody, scanner logging, retention, crash dump/swap and network egress separately. ClamAV may create temporary copies internally. The WAF does not manage freshclam or daemon reloads. No signatures or engine binaries included. Review actual supported ClamAV package and license before installation.

The source checks Linux peer UID, peer PID across each probe/scan sequence, version/signature metadata and timestamp, full command writes, bounded single NUL-terminated response and EOF, deadline and before/after metadata equality. `stream: OK` is accepted as complete only under the explicitly approved trusted daemon contract. The protocol cannot independently prove internal coverage, loaded settings, or prevent a trusted same-UID service from misreporting; version equality is not proof of exact database generation across reloads. Partial/limit/encrypted/unknown/error responses do not create a clean receipt. No raw scanner reply or uploaded bytes are exposed by the scanner management API. Official protocol reference: https://docs.clamav.net/manual/Usage/ClamdProtocol.html ; daemon configuration reference: https://manpages.debian.org/trixie/clamav-daemon/clamd.conf.5.en.html .

## Optional startup configuration

`upload_scanning` is absent/null by default. The example below is deliberately **not approved** and uses a placeholder site/socket UID; do not copy unchanged. After independently establishing the above service and custody contract, an authorized local operator can add the object to the existing full configuration while the service is stopped. Existing configuration custody and authorization apply. Explicit approval boolean is an operator attestation, not runtime proof. The source validates bounds and binding, refuses invalid startup configurations, and refuses runtime changes to this object or the bound site's listener/hostnames/pool name. A service that is absent or unavailable leaves the configured gate fail-closed; it does not remove the gate. No automatic fallback or restart. An older binary that ignores this field must never be used to resume protected traffic without separately established compatibility; full upgrade/restore/rollback qualification remains open.

```json
{
  "upload_scanning": {
    "site": "REPLACE_WITH_EXISTING_SITE",
    "unix_socket": "/run/clamav/clamd.sock",
    "service_uid": 0,
    "approved_local_contract": false,
    "max_bytes": 8388608,
    "timeout_seconds": 15,
    "max_signature_age_hours": 48,
    "failure_mode": "BLOCK",
    "quarantine": false,
    "quarantine_ttl_seconds": 0
  }
}
```

This is an excerpt, not a standalone config. `service_uid` must be the actual separately provisioned nonzero daemon UID. Quarantine remains OFF by default; explicit ON requires TTL 1–86400 seconds, existing eight items / 16 MiB aggregate memory-only limits, and independent approval of sensitive entity custody. No raw download, release, replay or durable forensic archive. No unscanned availability exception is activated in this delivery. Historical hypothetical source policy remains but startup rejects it.

## Existing Console operation

API Security → Local malware scanning: named global OIDC MFA Reviewer+ sees cached health, explicit bounded PING/VERSION probe (requires existing durable audit), current site/failure mode, entity limit, quarantine TTL, metadata list; global named MFA Admin may delete exact quarantine ID. No browser configuration activation, remote engine selection or file submission. Deletion needs original durable intent and terminal; if terminal fails the response is 503 and the copy may already be deleted. Refresh without retry. TTL deletion remains security-priority and does not depend on audit availability. Protected gate audit and response outcomes retain the existing distinction between WAF admission and actual backend delivery. The configured gate is not a qualified protection claim.

## Limitations

The concrete engine service, actual signatures and complete coverage, application multipart compatibility, backend exact-byte proof, health/probe contention, HTTP and archive cases, cleanup, role matrix, latency, physical resource bounds, daemon custody and full product qualification remain NOT_RUN. WAF-side logging minimizes match details and disables debug capture on the protected site; all existing observation, third-party parser and OS/daemon privacy paths are not independently verified. No automatic installation, network access from scanner adapter, package manager, external destination, or live service change occurred. Original A C1–C5, all remaining E11 obligations and 87 historical gates are unwaived.

<!-- documentation-review: 2026-12-22; classification: superseded; current-authority: DOCUMENTATION_INDEX.md -->

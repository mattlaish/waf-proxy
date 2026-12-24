> **Documentation review 2026-12-22:** historical record. Its status lines (counts, NOT_RUN tests, "B–F NOT_STARTED") are dated and are not current truth. Current status: `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md` and `DOCUMENTATION_INDEX.md`. Known stale points: `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`.

# Work Package A — Core Governance & State Recovery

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

<!-- documentation-review: 2026-12-22; classification: historical evidence; current-authority: DOCUMENTATION_INDEX.md -->

> **Documentation review 2026-12-22:** historical record. Its status lines (counts, NOT_RUN tests, "B–F NOT_STARTED") are dated and are not current truth. Current status: `CONVERGENCE_A_F_EVIDENCE_2026-12-22.md` and `DOCUMENTATION_INDEX.md`. Known stale points: `MARKDOWN_REVIEW_2026-12-22_IMPORTED.md`.

# R33 E05.4 — local Fleet Management WebGUI (source only)

Exact sole parent Multi-Site Upload Integration SHA-256 `912c21615bb8b18b48ed24e7b1341fc5f009673f6520a79794bf8edabefe6d60`. Owner explicitly authorized direct implementation of the original E05.4 Fleet management UI on this baseline. No new roadmap phase, no R34, no E04.2, no formal tests, build or deployment.

## Product functionality

Optional Linux `waffleet ui` runs an operator-workstation-only, server-rendered browser interface. Existing CLI inventory is extracted into a common function without changing the observation semantics; UI calls the same `loadPlan`, `tokens`, `observe`, `loadStagePolicies`, `stagePlan`, `applyPlan` authorities and existing local journal. No node-side route, new central daemon/agent dependency, node authorization change, data-plane change, or remote shell/package action. Existing CLI invocation remains independent of UI template parsing.

Three independent launch-time private plan paths: inventory, stage and apply. Preview displays exact plan SHA-256, selected nodes, expected version/commit, TLS identity pin, batch, base and target digests (and exact proposal version for apply). No private file paths, raw policy, token or raw node reply in HTML. Browser cannot select arbitrary node URLs or file paths; only fixed launch-time plans. Inventory uses fresh existing node observations and shows per-node health, version/config/policy drift relative to plan baseline, unknown count and metadata. This is reported monitor health, not qualified health. Apply readback can show expected config drift because the baseline precedes the intended change.

Stage and Apply have distinct plan previews and explicit manually entered exact digest approval. Each request rereads and validates current plan, and stage rereads and pins policy files before dispatch. Stage-only plan cannot become apply plan; separate prepared exact apply plan required. Both use original per-node HTTPS chain/name/leaf pin and distinct private credentials, node-side MFA/RBAC/review, original 1–16 nodes and batch size 1–4, preflight and fresh readback, durable local intent/outcome, pause on failure. No retry, resume, auto approval, auto apply or rollback. No plan generation, no automatic digest inference, no pending replacement. Browser may only trigger the same supported actions; no arbitrary request dispatch. If browser disconnects, an already admitted operation can continue under existing bounded CLI functions; inspect retained journal and node authority before any later action.

Per-node result view reads existing exact plan digest's private journal only; verifies plan identity and node metadata, retained intent preflight and exact success readback with existing predicates. Missing/invalid/unavailable records remain UNKNOWN, refusal/uncertainty distinct, no inferred fleet success. Local retained records are trusted workstation evidence, not independently authenticated remote proof or fresh observation. Reopen preview to view retained receipts for unchanged plan bytes. No additional result database, no automatic journal scan or mutation. Existing exclusive run directory denies replay of same plan digest; no new cross-workstation fence. Terminal response uses original function return; actual journal unavailability is separately displayed.

## Local operator use (not executed)

Run as a trusted non-root Linux workstation user in a private foreground terminal (stderr must be a character device; this is not a full TTY attestation). Prepare exact existing private plans (0600, same owner, single-link regular file), independent node token/policy files and owner-private absolute journal directory (0700). Use only needed flags; no network request or activation at startup. Example after independently obtaining an appropriate binary and approved plans:

```
waffleet ui -port 8787 -journal /absolute/private/fleet-journal \
  -inventory-plan /absolute/private/inventory.json \
  -stage-plan /absolute/private/stage.json \
  -apply-plan /absolute/private/apply.json
```

Open `http://127.0.0.1:8787/` in the trusted local browser. The terminal displays a random 256-bit local login code. Enter it in the login page; no node credentials in the browser. This is separate from independent WAF node authorization. A single 30-minute process-local session, random CSRF token, HttpOnly SameSite Strict cookie, exact IPv4 loopback/Host and POST Origin checks, bounded form, no external assets/scripts, no-store, frame denial and escaped template are used. Login replaces the previous local session; logout is local only. Single operation mutex including login/logout. It is HTTP loopback, not remote-access TLS: trust the workstation, browser, local users/processes and local filesystem; do not proxy, port-forward, expose, share browser profiles or run as a background service with logged credentials. Cookie is not a remote security boundary and HTTP cookies are not port-scoped. Stop via foreground process controls only when no mutation is running; lost process or response may leave node state uncertain. No cancel endpoint or asynchronous job queue.

Preview, independently verify exact plan, then click Observe nodes for fresh inventory, or enter the current exact SHA-256 in the corresponding Stage or Apply form. Inspect per-node results; use Preview for retained evidence. Apply plan must be independently prepared from reviewed node proposals; updating the existing configured private file path is an offline operator action, not a browser editor. No browser credentials/target setup, multi-user central service, independent approval delegation, persistent catalog, remote package upgrades, HA mutation, actual multi-node execution, native UI/browser qualification or independent target digest production is provided.

## Status

E05.4 and A–F remain PARTIAL / IMPLEMENTED_UNTESTED. Fixed C1–C5 OPEN, 36 PARTIAL / 1 PLANNED (E04.2) / 0 accepted, all release flags false, Production NO-GO. All original contracts, dependencies, remaining obligations and historical gates remain; three owner decisions unchanged. Two deferred Go test methods authored, NOT_RUN. Go formatting only; no compilation, browser launch, actual HTTP/network calls, formal tests, E04.2, installation or deployment. UI and template execution, origin/browser compatibility, local credential custody, lock/timeouts and journal behavior need real qualification. No claim of full closure.

<!-- documentation-review: 2026-12-22; classification: historical evidence; current-authority: DOCUMENTATION_INDEX.md -->

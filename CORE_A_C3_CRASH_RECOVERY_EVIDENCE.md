# Convergence A C3 — crash recovery evidence (2026-12-23)

C3 remains OPEN for qualification items only (shutdown I/O bounds, real power loss). Every managed API store now has a tested crash-and-restart journey.

## Transaction boundary (shared by the API governance stores)

Each authoring change runs: durable intent audit → marker written to the store file (`prepared`/`reserved`, state still the base) → state published with the marker (`published`) → terminal audit (`.committed`) → marker cleared. On restart the store loads its file, including any marker, and the owning recovery route settles it through the shared `recoverCoreMarker`:

- `prepared`/`reserved`: only an explicit `accept_prepared_base` with the exact base digest; receipt `.prepared_base_canceled`; the result is never replayed.
- `published` without a terminal: only an explicit `accept_published_state` with the exact result digest; receipt `.published_state_recovered`.
- `published` with the terminal already retained: plain reconcile, no new receipt.
- No marker on disk (orphan intent): refused. Absence of a marker is not proof that nothing ran, so no receipt is written and nothing changes; `GET /api/security/core-orphan-diagnostics` reports the retained evidence.

## Tested end to end (`core_c3_store_crash_recovery_test.go`)

A real runtime over real TLS with enterprise scope; the test writes exactly what the transaction leaves at each crash point, restarts the store from disk, and settles it through the shipping recovery route with a named global admin.

| Store | prepared | published | terminal retained | orphan intent |
|---|---|---|---|---|
| Identity authoring (`api-identity.json`) | canceled to base, no replay | result accepted | reconciled | refused, nothing fabricated |
| GraphQL authoring (`api-graphql.json`) | canceled to base, no replay | result accepted | reconciled | refused, nothing fabricated |
| Positive schema authoring (`api-positive-schema.json`) | canceled to base, no replay | result accepted | reconciled | refused, nothing fabricated |
| Schema review (`api-schema.json`) | canceled to base, no replay | result accepted | reconciled | refused, nothing fabricated |
| Contract import (`api-contracts.json`, result built by the store's own import) | canceled to base, no replay | result accepted | reconciled | refused, nothing fabricated |
| Operation observations (`api-operations.json`, marker phase `reserved`) | canceled to base, no replay | result accepted | reconciled | refused, nothing fabricated |
| Object locators (`api-object-locators.json`) | canceled to base, no replay | result accepted | reconciled | refused, nothing fabricated |
| Sequence (`api-sequence.json`) | canceled to base, no replay | result accepted | reconciled | refused, nothing fabricated |
| BOLA investigation (`api-bola-policy.json`, one evidence review row) | canceled to base, no replay | result accepted | reconciled | refused, nothing fabricated |

Each case also checks: the marker is visible after restart; a wrong digest is refused (409, or 503 for schema review) and the marker stays; the marker is cleared on disk and in memory; exactly one recovery receipt exists; a second attempt is refused. Removing the marker clear from the identity recovery handler makes the test fail. Disabling the recovery receipt in the shared `recoverCoreMarker` makes all 18 prepared and published cases fail across the 9 stores, while the 9 terminal-retained cases (which need no new receipt) still pass.

## Remaining

- The policy review journal has its own reconcile and multi-pending tests (`core_review_*`, `enterprise_e053_journal_test.go`).
- Hard I/O bounds on shutdown, and real power loss (fsync ordering on the actual filesystem) are qualification items.
- Store-specific notes found while building the harness: schema review answers a wrong digest with 503 rather than 409 (still refused, marker kept); observation stores name the first crash phase `reserved`; the locator and sequence stores refuse state written without their original key file, by design.

<!-- documentation-review: 2026-12-23; classification: Convergence A C3 evidence; current-authority: DOCUMENTATION_INDEX.md -->

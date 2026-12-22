# Convergence A — C2 route authorization evidence and test execution (2026-12-22)

Work package A remains PARTIAL. C1–C5 remain OPEN; this adds evidence, not closure.

## Executed evidence (Go 1.26.9, this worktree)

- **All 139 package A test functions run and pass** (52 `core_*_test.go` files). The package's status file listed these tests as NOT_RUN. They now run in the normal root suite and in CI.
- **New `TestCoreRouteAuthorizationMatrix`** (`core_route_authorization_matrix_test.go`) reads every route registered in `admin.go`, 198 of them, 88 state-changing. It calls each one against a real runtime three ways: without credentials, as a live named viewer, and with the break-glass token. Enforced on every route:
  - without credentials, only the six explicitly public routes may succeed (console page, theme, OIDC status/start/callback, login);
  - a viewer never succeeds on a state-changing route, apart from two self-service routes (`POST /api/logout`, and `POST /api/users/password`, which is limited to the caller's own account);
  - no route panics on a minimal request.

  A fresh viewer session is used for every call, so a route that ends the session cannot weaken later checks. Replacing one admin route with an always-200 handler makes the test fail. The full matrix is in `CORE_A_ROUTE_AUTHORIZATION_MATRIX.md`; to regenerate it, run `WAF_ROUTE_MATRIX_OUT=CORE_A_ROUTE_AUTHORIZATION_MATRIX.md go test -run TestCoreRouteAuthorizationMatrix .`.

## Findings from the matrix

1. **Account decision answers before authorizing.** A viewer calling `POST /api/users/decision` gets `409 account decision required` instead of `403`, because the handler checks for a pending account review before the caller's authority. Nothing was changed, but an unauthorized caller learned whether an account review was pending. **Fixed:** without a pending review, only a named admin now gets the 409. Everyone else gets 403. The matrix test asserts this.
2. **Validation before named identity on reviewed routes.** With the break-glass token, reviewed routes returned `400`/`422` for an empty body. The named-identity check runs only after input validation. No mutation happens, but the status code cannot be used as authorization evidence, and input-shape errors leak to unauthorized callers. **Fixed** for the eight routes that require a named identity (syslog test, notification test, sequence exception delete, object-locator override create/delete, BOLA policy create/delete, operation ignore): a shared `requireNamedGovernance` check now answers 403 before any parsing, and the matrix test asserts it. OIDC revoke keeps its deliberate break-glass authority, so its 400 is ordinary validation for an authorized caller.
3. **Break-glass can mark notifications read or dismissed.** `POST /api/notifications/read` and `/dismiss` admit the break-glass token on purpose (`notificationMutationAuthorized`), with a durable intent and outcome audit. Recorded so the owner can confirm it.

## What C2 still needs

The matrix proves who can reach each route. It does not prove each handler's resource scoping or side effects. The C2 obligations are unchanged: per-handler resource and side-effect authorization, and no new privilege for scoped reviewers. Findings 1 and 2 are fixed; finding 3 needs owner confirmation.

<!-- documentation-review: 2026-12-22; classification: Convergence A C2 evidence; current-authority: DOCUMENTATION_INDEX.md -->

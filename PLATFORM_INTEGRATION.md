# Signature Platform integration

Status: steps 1, 2 and 3 implemented. Nothing here enables or changes a live rule: approval and rollback happen only in the console.

`waf-proxy platform-content` checks one reviewed detection package from the
Signature Platform against one site's current rules, in this WAF's own engine,
and can send the results back. It runs only when someone starts it: there is no
background job, listener, console change or configuration change.

## Run it

```sh
read -rs WAF_PLATFORM_TOKEN && export WAF_PLATFORM_TOKEN   # paste the token
waf-proxy platform-content \
  -site shop -platform https://platform.example -tenant default \
  -instance waf-01 -principal waf-01-content \
  -signer <signing key fingerprint> -export <package SHA-256>
```

This prints a JSON report and sends nothing. Add `-submit -environment <label>`
to send the results.

| Option | Meaning |
|---|---|
| `-config` | WAF configuration to read; default `/etc/waf/config.json`. A relative rules path is read from that file's directory |
| `-site` | Site whose current rules are used |
| `-signer` | Trusted signing key fingerprint. Get it from the platform owner by a separate route, not from the package. Comma separated during key rotation |
| `-corpus` | Test set id, needed only when a package has several |
| `-ca` | PEM file that replaces the system trust store for the platform |
| `-principal` | Service principal; omit it when using a personal access token |
| `-evidence` | `lab` (default) or `product` |

The token needs `detection.signature.export` read and, to submit,
`detection.signature.validation` write, both scoped to this product instance. It
is read only from the environment, never printed, and never sent to a redirect.
The connection is direct (proxy variables are ignored) and uses HTTPS; plain
HTTP is accepted only for a loopback IP address.

Exit status 1 means the command refused, or could not send, the results. Exit
status 0 means the check finished, which is not the same as passing: read
`results` in the report.

## Hand a rule to policy review (step 2)

Add `-review-out <new directory>` to prepare the rule for the existing policy
review. Files are written only when `COMPILE`, `POSITIVE_REPLAY` and
`NEGATIVE_REPLAY` all passed and `EVASION_REPLAY` passed or was not run, and
only for a site whose rules are a captured rule bundle. The directory must not
exist; files are created with mode 0600.

| File | Contents |
|---|---|
| `active-rules.snapshot` | The site's current rules, the same bytes the WAF pins |
| `candidate-rules.snapshot` | The same bundle with one marked, log-only block for this signature at the end of the entry file |
| `effective-site.conf` | The site's effective policy directives |
| `corpus.jsonl` | The package's test requests in `wafqualify` format |
| `handoff.json` | Package identity, every file's SHA-256, the compare command and the next steps |

Then:

1. In Policy Review, check that the site's active snapshot and context SHA-256
   match `handoff.json`. If they differ, the running WAF is not using the saved
   configuration and the proposal will be refused.
2. Run `compare_command` from `handoff.json`. This is the existing
   `wafqualify compare`, unchanged; it writes `replay-report.json`.
3. In Policy Review, Rule version: choose the candidate and the report with
   their SHA-256 pins, prepare, and submit the proposal.
4. A second named reviewer approves or rejects it. Until then nothing changes.

The block is marked `# BEGIN Signature Platform <id> version <n>` ... `# END
Signature Platform <id>` and records the export SHA-256 and signer. A newer
version of the same signature replaces the block. If the rule id is used
anywhere else in the site's rules, the command refuses.

`wafqualify compare` needs a response for every sample in an effective
comparison. The rule only reads the request, so each sample carries a plain
200 response with no body. Test requests this command cannot replay are left
out of the corpus and listed in `corpus_skipped`.

Sites still on the old single-file rule format are refused; capture them as a
bundle first (see `INSTALL.md`, reviewed rule versions).

## Read back and prove rollback (step 3)

After the step 2 proposal is approved, and again after the rule is rolled back
with the console's existing Rule version rollback, run on the WAF host:

```sh
read -rs WAF_ADMIN_SESSION && export WAF_ADMIN_SESSION   # a console session token
waf-proxy platform-readback -dir <step 2 directory> -phase approved \
  -admin https://127.0.0.2:9443 -admin-ca <console CA PEM> -target http://127.0.0.1:8080
# ...roll back in the console, get it approved, then:
waf-proxy platform-readback -dir <step 2 directory> -phase rolled-back ...
```

The session must be a named global reviewer (OIDC, or a local account with a
stable account ID) over TLS, because the running rules are read from Policy
Review. It is read only from the environment, never printed or written, and
never sent to a redirect. `-target` is the test site's listener; the `Host`
header is the site's hostname from the step 2 corpus. Use a test site: the
test requests reach its backend.

Each run makes two independent checks and writes `readback-<phase>.json` into
the directory (a new run replaces it):

1. **Running rules.** After approval, the site's running snapshot is exactly
   the candidate and its rule version is the `update` from the active rules.
   After rollback, the snapshot is exactly the previous rules and the rule
   version is a `rollback` to them. Old rules restored any other way do not
   count.
2. **Test traffic.** Each test request is sent with a unique
   `waf-platform-readback=<marker>` query parameter (the rule reads only the
   path) and the console's recent matches are searched for that marker. After
   approval the rule must fire for `MATCH` cases and not for `NO_MATCH` cases;
   after rollback it must never fire.

The console keeps only the latest 250 matches. If all of them are newer than a
test request, that case is `INCONCLUSIVE`. A `MATCH` case the site answers with
403 is `INCONCLUSIVE`, because the site's own rules may have stopped inspection
before the new rule.

The rolled-back run sets `rollback_verification`: `PASS` only when this run
passed and a passing approved readback of the same handoff is in the
directory. To report it, add `-rollback-evidence <step 2 directory>` to a normal
`platform-content` run; it is accepted only for the same site, package version
and rule, and becomes that run's `ROLLBACK_VERIFICATION`. Lab runs still send
only the labelled complete run.

## What it checks

1. **Package.** Published, unexpired, addressed to this instance, built for the
   exact engine version in this binary, unaltered, and signed by a pinned key.
   The rule must also say the same thing as the signed signature.
2. **Rule.** Method plus exact or partial path, log-only. Any other condition is
   refused rather than dropped. Paths are decoded twice and normalized, and the
   query string is ignored; the platform package does not specify this, so the
   report states it.
3. **Load.** The rule is added after the site's own rules in a separate
   in-memory engine.
4. **Replay.** Every test request runs in memory through the same Coraza handler
   live traffic uses, with and without the new rule. Nothing goes to a backend
   and audit logging is off.

Results are `PASS`, `FAIL`, `INCONCLUSIVE`, `UNSUPPORTED` or `NOT_RUN`. If the
site's own rules stop a request before the new rule is reached, the result is
`INCONCLUSIVE`, never "no match". `ROLLBACK_VERIFICATION` is `NOT_RUN` unless
`-rollback-evidence` supplies a finished step 3 readback.

Generated rules use ids 870000000-879999999, derived from the signature id so a
new version replaces the old one. Id 880000000 is used only inside a replay. Do
not use these ids in site rules; a clash is reported as a failed load.

## Evidence labels

| `-evidence` | Accepted when | Sent |
|---|---|---|
| `lab` | Always | One complete run labelled `LAB_REAL_ENGINE` |
| `product` | A release build at `/usr/local/bin/waf-proxy` or `/usr/bin/waf-proxy`, reading `/etc/waf/config.json` | One complete run labelled `PRODUCT_INTEGRATION`, plus the three individual results |

The platform's individual results carry no label and count toward its
`deployment_ready`, so a lab run never sends them. The label describes where the
command ran; it is not proof against someone who controls the host.

## Limits

- It reads the saved configuration, not the memory of the running process.
- Not replayed: vector acceleration, temporary exceptions, AI decisions, login,
  CSRF, upload and WebSocket handling, and response rules.
- Test requests with headers, a body or other conditions are `UNSUPPORTED`.
- The site's rules must be capturable by `internal/rulebundle`, as for reviewed
  rule versions. Checked with the CRS 4.7.0 layout from `INSTALL.md`. A full
  CRS 3.3.x rule set is refused because it contains external lookup rules
  (`@rbl`, `@geoLookup`). A refusal prints the reason.

- Expiry: the signed envelope must contain `expires_at`. A number is enforced;
  `null` means the package does not expire, and the platform currently sends
  `null`. Until it sends a real expiry, the pinned signer and the export SHA-256
  you pass are the only controls on an old package.

## Not built

The uploaded `platform_rollout.go` was not ported: it records canary, readback
and rollback values supplied by the caller, which proves none of them. Step 3
measures them instead.

## Tests

`go test -run PlatformContent .` covers a package captured from the platform,
altered packages, test-set binding, matching, inconclusive cases, audit log
isolation, and what is and is not sent. `go test -run PlatformReview .` covers
step 2; its end-to-end test builds `wafqualify`, runs the printed compare
command, and passes the result through the same rule-version checks a proposal
meets. `go test -run PlatformReadback .` covers step 3 against the real
engine, including a stale engine after rollback, rules restored without a
rollback, matches pushed out of the recent list, and a wrong session. `platformCompile` re-checks every value
it writes into the rule (signature id, version, method, path), so a caller that
skips verification still cannot break out of the rule text.

<!-- documentation-review: 2027-01-02; classification: integration guide; current-authority: DOCUMENTATION_INDEX.md -->

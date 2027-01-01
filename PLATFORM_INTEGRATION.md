# Signature Platform integration

Status: steps 1 and 2 of 3 implemented. Nothing here enables or changes a live
rule; only a person can, in Policy Review.

`waf-proxy platform-content` checks one reviewed detection package from the
Signature Platform against one site's current rules, in this WAF's own engine,
can send the results back, and can prepare the change for Policy Review. It runs only when someone starts it: there is no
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
| `-prepare` | New folder for the two files to import in Policy Review |

The token needs `detection.signature.export` read and, to submit,
`detection.signature.validation` write, both scoped to this product instance. It
is read only from the environment, never printed, and never sent to a redirect.
The connection is direct (proxy variables are ignored) and uses HTTPS; plain
HTTP is accepted only for a loopback IP address.

Exit status 1 means the command refused, or could not send, the results. Exit
status 0 means the check finished, which is not the same as passing: read
`results` in the report.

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
`INCONCLUSIVE`, never "no match". `ROLLBACK_VERIFICATION` is always `NOT_RUN`.

Generated rules use ids 870000000-879999999, derived from the signature id so a
new version replaces the old one. Id 880000000 is used only inside a replay. Do
not use these ids in site rules; a clash is reported as a failed load.

## Put a checked rule into review

1. Add `-prepare <new folder>` to the command. The folder must not exist yet.
   It receives `rules.bundle` (the site's full current rules with this rule added
   at the end) and `replay-report.json`; the printed report shows both SHA-256
   values. The files are readable only by the user who ran the command.
2. In the console open **Policy Review**, then **Rule version**. Select the site,
   both files, and enter the two SHA-256 values. Choose **Prepare one-site
   candidate**, then **Prepare policy version**.
3. Refresh, check the version, and choose **Apply my version** or withdraw it.

The review form asks for independently approved hashes. For that, have a second
person run the same command: the rules hash is the same as long as the package
and the site are unchanged. The report hash differs because it holds a time.

Nothing is written unless every test request passed, no blocking decision
changed, and no other rule's matches changed. The rule only logs. A newer version
of the same signature replaces the old one; an older version, an identical rule,
or a platform rule edited by hand is refused. If the site changes after the files
are made, Policy Review refuses them: run the command again.

To undo, choose **Prepare previous version** in the same section and apply it.

Before you apply, know that:

- From then on the site runs its reviewed copy. Later edits to
  `/etc/waf/coraza.conf` or the CRS files do not reach it; use Policy Review.
- Only rule sets that include other files (the normal CRS layout) qualify. The
  simple single-file rule format cannot hold these rules.
- The WAF also requires: every site's rules can be captured, a health monitor
  with a reachable backend, no temporary exception, and no direct in-place
  updates (`WAF_UPDATE_INSTALL_DIR`).
- Each site stores its current and previous rules in the configuration, about
  2.2 MB with CRS 4.7.0. The limit is 32 MB in total, about 15 such sites.
- Rollback goes back one change. Taking out an older platform rule from under a
  newer change is not supported yet.
- One person may both submit and apply; that is how Policy Review works today.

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

## Not built yet

- Step 3: readback to the platform, a proven rollback on one test site, and
  removal of any single platform rule.

## Tests

`go test -run PlatformContent .` covers a package captured from the platform,
altered packages, test-set binding, matching, inconclusive cases, audit log
isolation, what is and is not sent, and the full prepare, submit, apply, restart,
update and rollback cycle through the admin API.

<!-- documentation-review: 2027-01-01; classification: integration guide; current-authority: DOCUMENTATION_INDEX.md -->

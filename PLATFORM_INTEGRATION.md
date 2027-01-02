# Signature Platform integration

Status: steps 1 to 3 implemented, checked in a lab only. Nothing here enables or changes a live
rule; only a person can, in Policy Review.

`waf-proxy platform-content` checks one reviewed detection package from the
Signature Platform against one site's current rules, in this WAF's own engine,
can send the results back, can prepare the change for Policy Review, and can
report what is running. It runs only when someone starts it: there is no
background job, listener or configuration change.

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
| `-remove` | Signature id whose rule to take out. Used with `-site` and `-prepare`; does not contact the platform |
| `-deployment` | Platform deployment id to report on. Needs `-admin` |
| `-rollback-proof` | Folder of a rollback proof. Needs `-admin` and `-probe` |
| `-admin`, `-admin-ca` | This WAF's console address, and a PEM file with the only CA trusted for it. The token is read from `WAF_ADMIN_TOKEN` |
| `-probe`, `-probe-ca` | The test site's own address with port, and its CA |

The token needs `detection.signature.export` read and, to submit,
`detection.signature.validation` write, both scoped to this product instance.
`-deployment` also needs `detection.signature` read for the tenant and, to send,
`detection.signature.deployment` write for this instance. The token is read only from the environment, never printed, and never sent to a redirect.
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
`INCONCLUSIVE`, never "no match". `ROLLBACK_VERIFICATION` is `NOT_RUN` unless a
rollback proof was finished in the same run.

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
- Rollback goes back one change. To take out a platform rule from under a newer
  change, use `-remove`.
- One person may both submit and apply; that is how Policy Review works today.

## Remove one rule

```sh
waf-proxy platform-content -site shop -remove <signature id> -prepare <new folder>
```

This prepares the same two files for Policy Review, with only that rule taken
out. Changes made after it stay. It works without the platform, so a withdrawn
signature can still be removed. A rule edited by hand is refused.

## Report what is running

A person first creates the deployment on the platform. Then, on the WAF:

```sh
read -rs WAF_ADMIN_TOKEN && export WAF_ADMIN_TOKEN
waf-proxy platform-content <the usual options> \
  -deployment <deployment id> -admin https://127.0.0.1:9090 \
  -evidence product -submit
```

Leave out `-submit` to only look. The command asks the running WAF for the hash
of each site's rules (`rules_sha256` in `/api/status`) and refuses if they are
not the saved ones, if the running WAF is another build, or if the deployment is
for another WAF, package or rule. Only the installed WAF may send a report.

| Reported | Meaning |
|---|---|
| `ENABLED_DETECT` | This exact rule is in the running rules and logs a matching request |
| `ROLLED_BACK` | It was in the previous approved rules and is gone |
| `DISABLED` | A newer version replaced it |
| `NOT_IMPORTED` | It is not there, and the previous rules did not have it |

A withdrawn or expired package can still be reported on, because its rule may
still be running. The platform shows a finished rollback as in sync only with the
matching platform fix of 2027-01-01.

## Prove a rollback on a test site

Run the same command three times with the same proof folder:

```sh
waf-proxy platform-content <the usual options> \
  -rollback-proof <folder> -admin https://127.0.0.1:9090 \
  -probe http://<test site address>:<port>
```

1. Before the rule is applied. The folder must not exist yet.
2. After applying it in Policy Review.
3. After **Prepare previous version** and applying that. Add
   `-submit -environment <label>` here to send the result.

Each run sends two real requests to the site, and they reach its backend: a
`HEAD` for a unique path, which proves the address leads to this site, and the
package's first matching GET or HEAD test request. Use a test site. Packages
with only other methods are refused.

`ROLLBACK_VERIFICATION` is `PASS` only if the running rules are byte for byte the
original ones and the request was logged by this rule only while it was live. If
the rule is gone but the rules differ or still log, it is `FAIL`, and that folder
cannot be used again. Anything else, such as a changed answer, another build or
saved rules that are not running, stops without a result.

The platform uses the newest complete run. Send the finished proof last: a later
run without it reports `NOT_RUN` for rollback again. Repeating the third step
checks the site again and sends a new run.

## Evidence labels

| `-evidence` | Accepted when | Sent |
|---|---|---|
| `lab` | Always | One complete run labelled `LAB_REAL_ENGINE` |
| `product` | A release build at `/usr/local/bin/waf-proxy` or `/usr/bin/waf-proxy`, reading `/etc/waf/config.json` | One complete run labelled `PRODUCT_INTEGRATION`, plus the three individual results |

The platform's individual results carry no label and count toward its
`deployment_ready`, so a lab run never sends them. The label describes where the
command ran; it is not proof against someone who controls the host.

## Limits

- Checking and preparing read the saved configuration. Only `-deployment` and
  `-rollback-proof` ask the running WAF.
- The proof folder is protected by file permissions, not signed.
- On a very busy site the test request can drop out of the recent logs before it is
  read; the live step then stops and can be repeated.
- Not replayed: vector acceleration, temporary exceptions, AI decisions, login,
  CSRF, upload and WebSocket handling, and response rules.
- Test requests with headers, a body or other conditions are `UNSUPPORTED`.
- The site's rules must be capturable by `internal/rulebundle`, as for reviewed
  rule versions. Checked with the CRS 4.7.0 layout from `INSTALL.md`. A full
  CRS 3.3.x rule set is refused because it contains external lookup rules
  (`@rbl`, `@geoLookup`). A refusal prints the reason.

## Not built yet

- Blocking rules. Everything here only logs.
- Automatic or scheduled reporting.

## Tests

`go test -run PlatformContent .` covers a package captured from the platform,
altered packages, test-set binding, matching, inconclusive cases, audit log
isolation, what is and is not sent, and the full prepare, submit, apply, restart,
update and rollback cycle through the admin API. Report back, rollback proof and
removal run against a listening WAF with its console routes.

<!-- documentation-review: 2027-01-01; classification: integration guide; current-authority: DOCUMENTATION_INDEX.md -->

# Signature Platform integration

Status: steps 1 to 3 and blocking stage 2 implemented, checked in a lab only. Nothing here enables
or changes a live rule; only a person can, in Policy Review. Rules are log-only unless `-block` is
given.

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
| `-block` | Use the form of the rule that answers 403. Without it, everything is log-only |
| `-permit` | Platform deployment id whose permit allows `-block -prepare`. Needs `-admin` |
| `-accept-logged` | With `-block -prepare`: the exact number of real requests the log-only rule logged, after you checked them |
| `-probe`, `-probe-ca` | The test site's own address with port, and its CA |

The token needs `detection.signature.export` read and, to submit,
`detection.signature.validation` write, both scoped to this product instance.
`-deployment` also needs `detection.signature` read for the tenant and, to send,
`detection.signature.deployment` write for this instance. `-permit` needs
`detection.signature.deployment` read for this instance. The token is read only from the environment, never printed, and never sent to a redirect.

`WAF_ADMIN_TOKEN` may be the console's static token, except for `-block
-prepare`: the WAF does not show its history to that token. Use the session token
of a signed-in reviewer, operator or administrator (`token` in the answer of
`POST /api/login`).

The connection is direct (proxy variables are ignored) and uses HTTPS; plain
HTTP is accepted only for a loopback IP address.

Exit status 1 means the command refused, or could not send, the results. Exit
status 0 means the check finished, which is not the same as passing: read
`results` in the report.

## What it checks

1. **Package.** Published, unexpired, addressed to this instance, built for the
   exact engine version in this binary, unaltered, and signed by a pinned key.
   The rule must also say the same thing as the signed signature.
2. **Rule.** Method plus exact or partial path, log-only unless `-block` is given. Any other condition is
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
changed, and no other rule's matches changed. Without `-block` the rule only
logs. A newer version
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

## Block with a checked rule

The blocking form is the same rule with `deny,status:403` in place of `pass`. It
is another artifact, so the platform needs its own test results and approval.

1. Test the blocking form and send the results, labelled `BLOCK`:
   `waf-proxy platform-content <the usual options> -block -submit -evidence product -environment <label>`
2. Prove the rollback of the **log-only** rule on this site, then apply the
   log-only rule again and leave it unchanged for 7 days. The proof takes the
   rule out, so doing it later starts the 7 days again.
3. On the platform, a second person approves blocking for this exact artifact and
   one application, and a person creates the deployment (`CANARY_BLOCK` first).
   The application must have the same name as the WAF site.
4. Prepare the change, then import and apply it in Policy Review as usual:

```sh
waf-proxy platform-content <the usual options> -block -prepare <new folder> \
  -permit <deployment id> -admin https://127.0.0.1:9090
```

It writes the files only if all of this holds:

- The site's engine mode is On, and the log-only form of this exact rule is live.
- The WAF's own record of applied changes shows that it ran unchanged for 7 days,
  with inspection on and no page setting that switched it off.
- The WAF's history is complete enough to show what the rule logged. If the rule
  logged real requests, the command stops and gives their number, and time,
  method, status and request id of the newest 20. The history has no paths: look
  the requests up in your own logs. Then repeat with `-accept-logged <number>`.
- The platform's permit is signed by a pinned key, valid now, and for this
  package, artifact, test set, engine settings, WAF and site.
- Every test passes, only this rule's own test requests become blocked, and no
  other rule's matches change. The report marks the newly blocked ones.

`apply_before` is the time limit: the end of the next UTC day, or the permit's
expiry if that is sooner. The WAF refuses to submit or apply the change later,
and also refuses a return to an earlier version that switches blocking on again.
A rule that already runs is not affected, and a restart does not check the limit.

**The 7 days must start after this WAF version is installed on the site.** For
each request the history keeps 16 rules. Older versions kept the first 16 that
matched, and on a site with CRS its silent setup rules filled them all, so this
rule is missing from those records. The command cannot recognise such records: it
would count them as "nothing logged". If the log-only rule was applied under an
older version, take it out and apply it again after the update.

Rules with a message are now recorded first, and rules without a message that do
not log are not recorded at all unless they stopped the request. If 16 other rules with a message
match a test request before this one, `-block -prepare` refuses.

### Switch it off

No permit, waiting time or platform is needed: **Prepare previous version** in
Policy Review, `-remove`, or the site's engine mode DetectionOnly or Off. Page
settings (`Off` or an excluded rule id) do **not** stop this rule: they are
evaluated after it.

### Report and prove

`-block -deployment` reports `CANARY_BLOCK`, `ENABLED_BLOCK` or `ROLLED_BACK`. If
the rule blocks and the platform's permit is no longer valid, it still reports
this, gives the reason as `blocking_without_permit`, and ends with exit status 1.
It never switches the rule off by itself.

`-block -rollback-proof` uses its own folder and the same three steps, but starts
with the log-only rule live: the test request must be answered normally before,
403 while blocking, and normally and logged again after the rollback. The
platform asks for this proof before `ENABLED_BLOCK`.

### What blocking does not protect against

- A person who edits the configuration or writes an own blocking rule by hand is
  not held to these checks. The time limit is not signed.
- A permit cancelled between preparing and applying is noticed only by the next
  `-block -deployment`.
- The history holds 200,000 rows for all sites of a WAF and never frees any. A
  normal request on a site with CRS 4.7.0 takes about 4, so it is full after
  about 50,000 requests, and blocking can then not be prepared. Plan the 7 days
  on a WAF with little traffic.
- The history's counters of lost records start again with each WAF start.
- `CANARY_BLOCK` and `ENABLED_BLOCK` are the same rule on one site.
- With two nodes, each needs its own record of 7 days to prepare a change, and a
  standby that receives the change after its time limit refuses it.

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
| `CANARY_BLOCK`, `ENABLED_BLOCK` | With `-block`: this exact blocking rule is in the running rules |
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

The engine settings hash sent with the results covers the site's rules without
platform rules, so adding or removing one keeps earlier results valid. Results
and unfinished proof folders from before blocking stage 2 do not count any more:
test and prove again.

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

- Automatic or scheduled reporting.

## Tests

`go test -run PlatformContent .` covers a package captured from the platform,
altered packages, test-set binding, matching, inconclusive cases, audit log
isolation, what is and is not sent, and the full prepare, submit, apply, restart,
update and rollback cycle through the admin API. Report back, rollback proof and
removal run against a listening WAF with its console routes.

`go test -run PlatformBlock .` covers the blocking form, its markers and time
limit, the permit, the 7-day record, the history check, and the full cycle from
log-only to blocking, rollback and removal.

<!-- documentation-review: 2027-01-02; classification: integration guide; current-authority: DOCUMENTATION_INDEX.md -->

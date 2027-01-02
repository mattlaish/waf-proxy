# Stage 3, day 0: log-only rule and rollback proof on one test site

Work on a copy outside the repository and replace every placeholder in CAPITALS there. Do not commit
the filled-in copy, and never write tokens or passwords into it.

**Status:** steps 3 to 9 were run in a lab as shell commands, with the console steps clicked by a
script. The build, backup and install commands in steps 1 and 2 were not run.

## Before you start

- [ ] The test site is on a standalone WAF with a working backend and little traffic: under about
      2,700 requests a day for the whole WAF.
- [ ] The WAF console uses HTTPS. Over plain HTTP, Policy Review does not load and the history is
      refused.
- [ ] `COMMIT` is set when building. Without it, the WAF refuses to send `product` results.
- [ ] The platform runs its branch `claude/ai-handoff-review-5edmpw`.
- [ ] You have the package SHA-256, and the signing key fingerprint obtained separately from the
      package.
- [ ] The signature does not expire during the trial, and real visitors do not use its path.

## 1. Build (build machine)

```bash
git clone --branch claude/platform-content-step1 https://github.com/mattlaish/waf-proxy.git
cd waf-proxy
git checkout --detach a3e16a4 # the exact version checked in the lab
VERSION=2027.01.02-trial1 COMMIT=$(git rev-parse HEAD) ./build.sh
```

## 2. Install (test WAF)

### New Debian or Ubuntu host (recommended)

Copy the built folder there, then:

```bash
sudo ./install.sh
sudo ./setup-interfaces.sh    # sets up HTTPS; note the address and certificate path it prints
```

Then:

1. Install CRS 4.7.0 (`INSTALL.md`, section 4).
2. Set the site's address and a working backend with a health monitor.
3. Turn the site's engine mode **On**.
4. Start the WAF: `sudo systemctl enable --now waf-proxy`

### Existing WAF

Do not run `install.sh`. Stop the WAF, back up, then follow
`E07.2_R1_OFFLINE_LIFECYCLE_AND_RECOVERY.md`.

```bash
sudo /usr/bin/python3 -I tools/waf_offline_maintenance.py backup /var/lib/waf-maintenance/before-trial \
  --ack OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED
sudo /usr/bin/python3 -I tools/waf_offline_maintenance.py verify /var/lib/waf-maintenance/before-trial
```

## 3. Prepare the shell

Run `sudo -i`, then `bash`. Use this same shell for all remaining steps.

```bash
set -o pipefail
mkdir -m 700 /root/waf-trial && cd /root/waf-trial
SITE=SITE_NAME
CONSOLE=https://CONSOLE_IP:9090
CONSOLE_CA=/PATH/TO/admin.crt
PROBE=http://SITE_IP:PORT          # for https, also add -probe-ca FILE in steps 5 and 7
TEST_PATH=/PATH_THE_RULE_MATCHES
LABEL=test-site-1

pc() { waf-proxy platform-content -site "$SITE" -platform https://PLATFORM_ADDRESS \
  -tenant TENANT -instance INSTANCE_ID -principal PRINCIPAL_ID \
  -signer SIGNER_FINGERPRINT -export PACKAGE_SHA256 "$@"; }
show() { jq '{results,submitted,enforcement,prepared,stage:.rollback_proof.stage}'; }
api() { curl -fsS --noproxy '*' --cacert "$CONSOLE_CA" \
  -H @<(printf 'Authorization: Bearer %s' "$WAF_ADMIN_TOKEN") "$CONSOLE$1"; }
history_ok() { api "/api/audit/search?history=security&mask=metadata&site=$SITE&limit=1" |
  jq '.security_history|{state,rows,row_limit,lost:(.process_dropped_batches+.process_refused_batches+.process_append_uncertain_batches)}'; }
login() { local u p c; read -rp 'Console user: ' u; read -rsp 'Password: ' p; echo
  read -rp 'One-time code (blank if none): ' c
  WAF_ADMIN_TOKEN=$(P="$p" C="$c" jq -n --arg u "$u" '{username:$u,password:env.P,totp_code:env.C}' |
    curl -fsS --noproxy '*' --cacert "$CONSOLE_CA" -H 'Content-Type: application/json' \
      --data-binary @- "$CONSOLE/api/login" | jq -er .token) && export WAF_ADMIN_TOKEN && echo "login ok"; }
```

Then sign in. Run `login` again if a console command later answers 401.

```bash
read -rsp 'Platform token: ' WAF_PLATFORM_TOKEN; echo; export WAF_PLATFORM_TOKEN
```

```bash
login
```

## 4. Check before changing anything

```bash
history_ok
api /api/status | jq --arg s "$SITE" '{version,commit,site:(.sites[]|select(.name==$s)|{name,engine})}'
pc | tee 1-check.json | show
```

Continue only if:

- [ ] The history is `ready`, `lost` is 0, and `rows` is far below 200,000.
- [ ] The engine is `On`, and the version and commit are the ones you built.
- [ ] The first four results are `PASS`. `ROLLBACK_VERIFICATION` is `NOT_RUN` for now.

## 5. Start the proof and apply log-only

```bash
pc -rollback-proof proof-log -admin "$CONSOLE" -admin-ca "$CONSOLE_CA" -probe "$PROBE" | tee 2-before.json | show
pc -prepare change-1 | tee 3-prepare.json | show
```

Copy the `change-1` folder to the computer you use for the console. Then in the console:

1. Open **Policy Review**, then **Rule version**, and select the site and both files.
2. Enter `rules_sha256` and `report_sha256` from the output.
3. Choose **Prepare one-site candidate**, then **Prepare policy version**.
4. Refresh, check it, and choose **Apply my version**.

```bash
pc -rollback-proof proof-log -admin "$CONSOLE" -admin-ca "$CONSOLE_CA" -probe "$PROBE" | tee 4-live.json | show
```

- [ ] `stage` is `live`.

## 6. Roll back

In **Rule version**, choose **Prepare previous version**, then prepare and apply it as before.

## 7. Finish the proof and send it

```bash
pc -rollback-proof proof-log -admin "$CONSOLE" -admin-ca "$CONSOLE_CA" -probe "$PROBE" \
  -submit -evidence product -environment "$LABEL" | tee 5-after.json | show
```

- [ ] All five results are `PASS`, and `submitted` is `true`.

## 8. Apply log-only again and test the blocking form

```bash
pc -prepare change-2 | tee 6-prepare.json | show
```

Apply `change-2` as in step 5. **The 7 days start now.** Date and time applied (UTC): ____________

```bash
pc -block -submit -evidence product -environment "$LABEL" | tee 7-block.json | show
```

This only tests the blocking form in memory; nothing is blocked.

- [ ] `enforcement` is `BLOCK`, four results are `PASS`, and rollback is `NOT_RUN`.

## 9. Final check

```bash
RULE=$(jq -r .rule 7-block.json | grep -oP 'id:\K[0-9]+' | head -1)
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "$PROBE$TEST_PATH"; sleep 2
api "/api/audit/search?history=security&mask=metadata&site=$SITE&kind=transaction_match&limit=5&rule_id=$RULE" | jq .matched_in_sample
history_ok
unset WAF_ADMIN_TOKEN WAF_PLATFORM_TOKEN
```

- [ ] The test request got its normal answer, not 403.
- [ ] The match count is at least 1. These requests count again on day 8, so note that they are yours.
- [ ] The history is still `ready`, with `lost` at 0.

## If something goes wrong

- **Any refusal (`PLATFORM_CONTENT_REFUSED`) or failed result:** stop and ask. Do not work around it.
- **The site misbehaves:** use **Prepare previous version** and apply it. Page settings do not stop
  the rule.

## Until day 8

Do not change the WAF build, the site's rules or its page settings.

Keep `5-after.json`, `7-block.json` and the last `history_ok` output for review. They contain no
tokens, but they do include the site name, rule and hashes.

<!-- documentation-review: 2027-01-02; classification: operator checklist; current-authority: DOCUMENTATION_INDEX.md -->

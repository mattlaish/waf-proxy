# E04.2 — HA failure drills

2026-12-22 · Implementation First · DRILL_TOOLING_DELIVERED / PARTIAL / NOT_RUN · Production NO-GO

## Scope and authority

Original scope: 網路分割、雙主、程序／主機重啟、憑證輪替、滾動更新及備份還原演練 (network partition, dual primary, process and host restart, certificate rotation, rolling update and backup/restore drills). Dependencies E04.1 and E07.2 remain PARTIAL and are not waived. Acceptance: record cutover time and request/session/event loss and duplication; verify the VIP and the traffic that actually flows; restore configuration, policy, keys and data offline, not merely confirm that `/healthz` answers.

Started on the owner's explicit instruction of 2026-12-22. This delivery is the drill method and the measuring tools. **No drill has been run** on a two-node lab; nothing here is an accepted result.

## What is delivered

| Asset | Purpose |
|---|---|
| `cmd/wafdrill` | Drill measurement tool (Go). `backend`: receipt-logging application behind both WAF nodes. `traffic`: fixed-rate traffic through the VIP, every request tagged with a traceable 32-hex `X-Request-ID` (the format the WAF keeps in its access audit). `events`: webhook / syslog receiver that records only the drill IDs found in WAF events. `analyze`: joins the three logs into a report. |
| `tools/e042_restore_verify.py` | Offline restore evidence: snapshot a fenced node's managed state, restore, compare. Keys, config, policy, data and programs must match byte-for-byte with mode and ownership; only logs may be new. Uses the E07.2 maintenance inventory. |
| `drill-matrix.csv` | The seven drills: fault, who injects it, traffic, measurements, evidence. All NOT_RUN. |
| `campaign-approval.UNAPPROVED.json` | Lab, window, permitted faults, stop conditions, owners. Null values block execution. |
| `thresholds.UNAPPROVED.json` | Per-drill limits in the exact format `wafdrill analyze --thresholds` reads. All null, so every verdict stays NOT_APPROVED until the owner sets numbers. |
| `thresholds.APPROVED.json` | Owner-approved per-drill limits (2026-12-22), from `RECOVERY_TARGETS.md`. Use these with `wafdrill analyze --thresholds`; the campaign approval still blocks execution. |
| `run-evidence.NOT_RUN.json` | Empty evidence record. No fabricated timings or counts. |

`wafdrill` never injects faults. Partitions, kills, reboots, certificate swaps, upgrades and restores are done by the operator or lab automation, and the exact times are recorded so the analyzer can attribute interruptions to the fault window.

## What the report measures

| Acceptance item | Measurement in `wafdrill analyze` |
|---|---|
| Cutover time | `interruptions[]`: each run of consecutive failed normal requests, from the first failed send to the next successful send, flagged when it overlaps the fault window; `longest_interruption_ms`. |
| Request loss | `normal.lost` with status / timeout / transport breakdown. |
| Request duplication | `receipts.duplicated`: one request ID reaching the application more than once (replay by an LB, proxy or retry). `processed_but_client_failed`: work done for a request the client saw fail, the case where a client retry would duplicate. |
| VIP and actual traffic | `nodes.timeline`: per second, which WAF node forwarded traffic, taken from the TCP peer the backend saw rather than from configuration. `dominant_node_switches` and `dual_serving_seconds` (both nodes serving in the same second, which is the dual-primary symptom for an active/standby design). |
| Session loss | `sessions.session_resets`: virtual users whose application session cookie changed across the drill. |
| Event loss and duplication | Blocked attack-shaped requests expected to produce WAF events vs drill IDs actually delivered; duplicates counted per transport, because the same event on webhook and syslog is not a duplicate. |
| Protection during failover | `attack.leaked_to_backend`: attack-shaped requests that reached the application. |
| Correlation | `correlation_id_mismatch`: the WAF did not echo the drill request ID. |
| Generator honesty | `generator_saturated`: ticks not sent because too many requests were outstanding. Any saturation makes the verdict `INCONCLUSIVE_GENERATOR_SATURATED`. |
| Offline restore | `e042_restore_verify.py compare` verdict `RESTORED_EXACT` / `NOT_RESTORED` per category, followed by a traffic drill to show the restored node actually serves and enforces policy. |

A verdict is `PASS` only when every metric has an approved numeric limit and none is exceeded. Any missing limit gives `NOT_APPROVED`.

## Running one drill (reference procedure, not executed)

```
# on the backend host
wafdrill backend --listen 10.0.2.5:8080 --label app --out receipts.jsonl
# on the event host (point the WAF webhook / syslog here)
wafdrill events --run 0a1b2c3d --webhook 10.0.2.6:18090 --syslog-udp 10.0.2.6:5514 --out events.jsonl
# on the generator host, through the VIP
wafdrill traffic --run 0a1b2c3d --target https://203.0.113.10/drill --host shop.example \
  --ca lab-ca.pem --rate 100 --duration 10m --sessions 50 --attack-every 25 --out sent.jsonl
# the operator injects the fault and records exact UTC start and end times
wafdrill analyze --sent sent.jsonl --receipts receipts.jsonl --events events.jsonl \
  --fault-start 2026-12-22T10:05:00Z --fault-end 2026-12-22T10:06:30Z \
  --thresholds thresholds.approved.json --out report.json
```

Backup / restore drill, on a fenced node, around the E07.2 `waf-offline-maintenance` backup and restore:

```
python3 tools/e042_restore_verify.py snapshot --root / --out before.json
# ... offline backup, damage or replace the node, offline restore ...
python3 tools/e042_restore_verify.py compare --before before.json --root / --out restore-report.json
```

## Admission before any run

1. Separate written authorization for an isolated lab you own, addresses, time window, the specific faults allowed, stop conditions and a recovery owner. Never point drills at production or third-party systems.
2. E00.1 same-version identity for both nodes, the generator and the backend: binary hashes, effective configs, rules and the CRS manifest.
3. An external VIP / load balancer with its own health checks and fencing. E04.1 assigns VIP ownership to the external system; the WAF does not move addresses itself.
4. The owner fills in `campaign-approval` and `thresholds`, and their hashes are pinned in the run evidence before traffic starts.
5. Clock sync on all hosts, recorded in the evidence (interruption timing depends on it).

## Known limits of this delivery

- Only a loopback simulation has run: two reverse proxies on separate loopback addresses behind a switchable VIP (`TestLoopbackFailoverDrillEndToEnd`). It shows the tooling measures a 300 ms outage and a node move correctly. It says nothing about the real WAF's failover behaviour.
- The legacy full-config HA sync is disabled and only the typed peer lanes exist (E04.1, Convergence F). Drills that depend on cross-node policy replication can only exercise what those lanes actually replicate.
- E07.2's offline-maintenance test suite now passes 41/41 against a freshly built real `waf-proxy` (as root, with the `waf` service user). E07.2 itself is still PARTIAL, so the rolling-update and restore drills sit on a tool that is tested but not qualified.
- In-flight TLS connections and application sessions are not migrated by the WAF (E04.1 state matrix). The drills measure that loss; they do not prevent it.

<!-- documentation-review: 2026-12-22; classification: E04.2 drill method and tooling, not executed; current-authority: DOCUMENTATION_INDEX.md -->

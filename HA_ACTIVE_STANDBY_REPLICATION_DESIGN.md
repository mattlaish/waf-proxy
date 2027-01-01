# HA active/standby configuration replication — design (2026-12-23)

Status: steps 1, 2 and 3 and node IDs on audit and alerts implemented and tested (2026-12-25). Shared TLS session-ticket keys and the two-phase policy commit implemented and tested (2027-01-01).

## Owner decisions

- The pair is always active/standby. Configuration is changed on whichever node is active and syncs to the standby.
- The failover tool (for example keepalived) tells the WAF which node is active by running a local command on the node that takes over.
- Admin audit: each node keeps its own and exports it to the SIEM. No copying.
- Alert outbox: each node delivers its own alerts. A dead node's backlog is sent when it returns.

## Today

- "Active" means the node whose static `ha.role` is `primary`. Only that node sends peer transactions; the receiver accepts them only while its role is `secondary`.
- After a failover the standby serves traffic but cannot publish config until both nodes' roles are edited.
- The API governance stores (identity, GraphQL, positive schema, contracts, schema review, and decisions on learned data) are refused on HA entirely (`coreReviewStoreReady` requires a standalone node).

## Step 1 — active role from the failover tool, fenced by epoch (implemented)

How to use it with keepalived, on both nodes (runs as root on the node that takes the virtual IP):

```
vrrp_instance WAF {
    ...
    notify_master "/usr/local/bin/waf-proxy -ha-claim-active /etc/waf/config.json"
}
```

The command prints `HA_ACTIVE_CLAIMED epoch=N` and exits; it never contacts the peer. The running server adopts the claim on its next heartbeat (or the next peer request) and switches `ha.role` in `config.json` to `primary`. The former active node switches to `secondary` as soon as it hears the higher epoch, through the heartbeat, a peer request or a response.

Implementation: `ha_active_claim.go` (claim file `config.json.ha-claim.json`, epoch state `config.json.ha-epoch.json`, both inside `/etc/waf` and so inside the backup); epoch carried in `X-WAF-HA-Epoch` on every peer request, response and heartbeat; stale epochs refused with 409; the role switch persists the config and rebuilds the runtime with the loaded rule bytes pinned. After a switch, any proposals still pending against the old config must be resubmitted, and a sender transaction the former active node had not delivered stays unresolved for the existing rejoin flow.

Tests (`core_ha_handover_test.go`, two real nodes over real TLS in both directions): the claim makes the standby primary; its next publication reaches the former primary, which steps down and applies the change; the former primary can no longer publish. Fencing: a node with a newer claim makes the active node step down when they next talk; a stale epoch is refused with 409; requests without an epoch (no claims anywhere) keep working; the next claim is one more than anything seen. Removing either the stale refusal or the step-down on a response makes the tests fail.


- The failover tool runs a local, root-only command on the node taking over, for example `waf-proxy -ha-claim-active`. It atomically writes a node-local claim `{node_id, epoch, issued}` with the next epoch: one more than the highest epoch this node has seen from itself or its peer.
- The effective role is primary when this node holds the highest known epoch, and secondary otherwise. Peer status reports carry the epoch. A node that sees a higher peer epoch stops sending at once, and its existing peer journal keeps any pending transaction for reconciliation.
- Every peer transaction carries the sender's epoch. A receiver refuses transactions below the highest epoch it has seen, so a stale former active node cannot overwrite the new one.
- Network split: both nodes may claim active and publish locally. Neither accepts the other's transactions (the receiver must be in the secondary role and on the current epoch). On heal, the lower epoch steps down and the existing divergent-rejoin flow reconciles it. Split brain cannot propagate, but it can diverge until healed; a witness is the remedy and stays external.
- The static `ha.role` remains the starting role when no claim exists, so existing deployments are unchanged until the failover tool starts using the command.

## Step 2 — API authoring settings sync from the active node (implemented)

Implementation choice: the standby pulls rather than receiving a push transaction. On every heartbeat it compares the digest of each synced store's settings with the active node's (`GET /api/ha/peer-store?name=...`, peer token, epoch-fenced) and, when they differ, fetches and applies them. Each apply writes durable audit records before (`ha_store.sync_intent`) and after (`ha_store.synced`), or `ha_store.sync_refused`. A crash at any point is repeated on the next heartbeat, so the pair always converges on the active node's settings, and no new transaction journal is needed.

- Only the settings part of each store syncs. Identity: issuers and policies. GraphQL: schema contracts and policies. Positive schema: profiles, versions, deployments and exceptions. Observations from each node's own traffic (violations, observed GraphQL operations and persisted queries) stay node-local.
- The active node serves its settings only while it is primary and has no unresolved local transaction marker. The standby refuses to serve, and refuses settings that fail the store's own validation.
- Authoring for these stores is now allowed on the active node of a typed-peer HA pair (`coreStoreReady`), and stays refused on the standby. The same applies to their recovery routes.
- Local issuer trust snapshots in `/run/waf-issuer-trust` are node-local: provision them on both nodes, or a synced issuer that uses one fails closed on the node without it.
- Contracts and schema review are deferred to step 3, because their records are tied to operations and candidates learned from each node's traffic.

Tests (`core_ha_store_sync_test.go`, two real nodes): identity settings reach the standby and are persisted while its own violations are kept; a second sync changes nothing; an unresolved marker on the active node blocks serving; the standby never serves; authoring is allowed only on the active node; after a handover the direction reverses; GraphQL and positive schema settings sync. Skipping the standby's disk write makes the test fail.

## Step 3 — decisions on learned data, contracts and schema review (implemented)

Owner decisions (2026-12-25): a decision about something the standby has not observed is held until it appears; sequence detect mode is applied on the standby even before its own workflow matures (detect only alerts); for API contracts, the imported contracts sync and the standby matches them against its own observed endpoints.

Implemented (same pull mechanism as step 2; lists sorted so the digest is stable):

- Object locator field overrides (the whole override list).
- Sequence site modes and exceptions.
- BOLA rules and evidence reviews (the transaction predecessor history stays node-local).

These decisions are already stored as keyed lists separate from the observations, so "hold until seen" needs no extra machinery: a decision waits in the list until the matching operation, field or candidate is observed. Authoring for these stores is allowed on the active node of an HA pair (the shared observation-management gate now names its store) and refused on the standby.

Tests: `TestHAStoreSyncDecisions` (an override and a BOLA rule for an operation the standby never saw, plus a sequence mode, all reach and persist on the standby; converged on a second sync).

Also implemented (2026-12-25, part 2):

- Endpoint decisions (ignore and reclassify). These live inside each node's observed endpoint records, so the active node sends a list of decisions keyed by the endpoint's stable discovery identity. On the standby, a decision for an endpoint it has seen is applied to that record; a decision for an endpoint it has not seen is held in `config.json.ha-held-operations.json` and applied the moment its own traffic first records that endpoint; a decision withdrawn on the active node is reset. The held list is written before the endpoint records change.
- API contracts. Imported contracts, their versions and operations, and version comparisons sync. Match results do not: the standby matches each contract again against its own observed endpoints of the same site, which it learns from the active node's match and remembers in `config.json.ha-contract-sites.json`. A match that found nothing carries no endpoint identity and is copied as-is. The rematch runs when the contract or match changes on the active node, not continuously.
- Schema review approvals. An approval is bound to the learned field shape the operator reviewed (fields, locations, types, formats, enums, required and sensitive flags; not sample counts). The standby applies an approval only to its own candidate of the same shape; otherwise it holds it in `config.json.ha-held-schema-reviews.json` until its own learning reaches that shape. This keeps the standby from approving fields nobody reviewed. A return-to-candidate on the active node withdraws the approval on the standby. Enforcement itself already reaches the standby through the positive schema profiles synced in step 2.

Authoring for endpoint decisions, contracts and schema review (and their recovery routes) is now allowed on the active node of an HA pair and refused on the standby.

Tests: `TestHAStoreSyncOperationDecisions` (ignore and reclassify reach seen endpoints; an unseen endpoint's decision is held across a restart and applied on first sight; a withdrawn decision is reset; a forged decision is refused), `TestHAStoreSyncContractsRematchLocally` (the standby matches one of two endpoints because it has seen only one; a contract the standby matched nothing for still converges), `TestHAStoreSyncSchemaReviews` (same-shape approval applies, a different shape is held and applied once learned, a withdrawal returns the candidate). Breaking the held apply, the withdrawal reset, the standby's match-site record or the shape check each makes a test fail.

## Audit and alerts (implemented 2026-12-25)

No replication. On an HA node, each record now carries the node's `ha.node_id` as `node`:

- admin audit records (persisted file, in-memory list and the syslog `AUDIT` line);
- alerts: the notification, its outbox record, the generic webhook JSON (`node`), the Slack text (`Node: ...`), the SIEM export event (`node`) and the syslog `NOTIFY` line (also in metadata-only mode; a node ID is not personal data).

A standalone node adds nothing, so its records are byte-identical to before. The ID is added only when it is a plain label (letters, digits, `-`, `_`, `.`, at most 64 characters). Rollback note: an older binary reads the alert outbox strictly, so on an HA node it would refuse outbox records that carry `node`; drain the outbox before rolling an HA node back to a build from before this change.

Tests: `TestNodeIDOnAuditAndAlerts` (two real nodes, each audit record names its own node; notification, outbox record and SIEM event carry it; an invalid label is refused; syslog line), `TestNodeIDAbsentStandalone`. Source gate `tools/tests/test-node-identity-source.py` (in CI) checks the production wiring.

## Shared TLS session-ticket keys (implemented 2027-01-01)

Owner decision: share session-ticket keys only. Site certificate private keys stay provisioned on each node, with a parity check.

- Applies to an HA pair with typed peer transactions (pinned peer certificate and dedicated token) when `WAF_TLS_SESSION_TICKET_SECRET` is not set. If that secret is set, the existing derived-key mode is used unchanged.
- The active node generates a random 32-byte key for each 24-hour epoch and keeps the 7 newest (`ha_ticket_sync.go`). The ring is written to `config.json.tls-ticket-ring.json` (0600, atomic, inside `/etc/waf` and so inside the backup; it holds secrets, so protect backups accordingly) before a new key is used.
- The standby copies the ring on each heartbeat from `GET /api/ha/peer-ticket-keys` (peer token, pinned TLS, epoch fenced; served only by the active node) and applies it to its live TLS listeners at once. A ring with a future epoch, a wrong key size, the wrong order or too many keys is refused. Before its first copy the standby uses process-local keys.
- After a failover the new active node continues the ring, so sessions issued by either node keep resuming. A restart reloads the persisted ring.
- Key material is never logged, audited or shown; status shows only a ring fingerprint, key count and epoch (`tls_session_tickets` in the admin status).
- Certificate parity: the same reply carries each site's loaded leaf certificate SHA-256 (public data). The standby reports sites whose certificate differs or that only one node serves, in `tls_session_tickets.peer_parity`, with an audit record and a warning alert the first time each difference is seen.

Tests (`ha_ticket_sync_test.go`): the ring reaches the standby and persists 0600; a second sync changes nothing; listeners attached before the copy pick it up and a session from the active node resumes on the standby (TLS 1.2 and 1.3); restart reload; after a handover the new active node rotates and the former one copies it, keeping the older key; the standby never serves; refusals; keys never in audit; certificate comparison with real certificates. Breaking the live-listener update or letting the standby generate keys makes the tests fail.

## Two-phase policy commit (implemented 2027-01-01)

Owner decision: the standby must agree; policy changes are refused while the standby is down.

- Before the active node commits a reviewed change that replicates (all peer lanes), it sends the exact transaction it will dispatch to `PUT /api/ha/peer-config?prepare=1` on the standby (`ha_peer_prepare.go`). The standby runs the same checks as the real transaction (secondary role, node IDs, epoch, no pending local review, settled review and peer journals, no existing record for the ID, matching base digest, full candidate validation on a config that matches its disk) and proves audit space for the commit. It answers `prepared` and writes nothing.
- The active node commits only on a `prepared` answer bound to this transaction's proof, target and the standby's current base. Otherwise it cancels the reservation exactly like an expired review (`ha_peer.prepare_refused` with a reason, then the existing not-dispatched records), changes nothing on either node, and answers 409 telling the operator to bring the standby back and resubmit. The prepare times out after 5 seconds.
- Upgrade order: upgrade the standby first. A standby on an older build refuses the prepare (it rejects the query), so the active node would refuse every replicating change until the standby runs this build. Shared ticket keys need no order: an older active node answers 404 and the standby keeps its current keys.
- The prepare holds no lock on the standby. On a pair with typed peer transactions the standby's replicated config changes only through transactions from the active node, and the active node holds its apply lock from prepare to commit. If the standby still fails between prepare and commit (crash, disk, network), the existing automatic retry (about one minute), status check and reviewed rejoin apply as before. So this is a validated prepare, not a blocking distributed lock: a failure inside that window can still leave the standby behind until retry or rejoin, never ahead or different.

Tests (`core_ha_two_node_test.go`): the standby down, drifted or reached over a wrong pin refuses, and neither node changes (the active node's config file is byte-identical); after the standby returns the same change is confirmed; a standby that prepared and then drops out converges through the bounded retry, or stays pending; the standby prepares the exact message, refuses it once its own disk and runtime base moved, refuses malformed input, and the active node never prepares. Removing the prepare call or the standby's candidate check makes the tests fail.

## Not in scope

Automatic role switching by the WAF itself (unsafe without a witness), a shared outbox, and an audit mirror.

<!-- documentation-review: 2026-12-25; classification: HA replication design (steps 1-3, shared ticket keys and two-phase commit implemented); current-authority: DOCUMENTATION_INDEX.md -->

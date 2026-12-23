# HA active/standby configuration replication — design (2026-12-23)

Status: design agreed with the owner in principle; implementation in steps. Nothing here is built yet.

## Owner decisions

- The pair is always active/standby. Configuration is changed on whichever node is active and syncs to the standby.
- The failover tool (for example keepalived) tells the WAF which node is active by running a local command on the node that takes over.
- Admin audit: each node keeps its own and exports it to the SIEM. No copying.
- Alert outbox: each node delivers its own alerts. A dead node's backlog is sent when it returns.

## Today

- "Active" means the node whose static `ha.role` is `primary`. Only that node sends peer transactions; the receiver accepts them only while its role is `secondary`.
- After a failover the standby serves traffic but cannot publish config until both nodes' roles are edited.
- The API governance stores (identity, GraphQL, positive schema, contracts, schema review, and decisions on learned data) are refused on HA entirely (`coreReviewStoreReady` requires a standalone node).

## Step 1 — active role from the failover tool, fenced by epoch

- The failover tool runs a local, root-only command on the node taking over, for example `waf-proxy -ha-claim-active`. It atomically writes a node-local claim `{node_id, epoch, issued}` with the next epoch: one more than the highest epoch this node has seen from itself or its peer.
- The effective role is primary when this node holds the highest known epoch, and secondary otherwise. Peer status reports carry the epoch. A node that sees a higher peer epoch stops sending at once, and its existing peer journal keeps any pending transaction for reconciliation.
- Every peer transaction carries the sender's epoch. A receiver refuses transactions below the highest epoch it has seen, so a stale former active node cannot overwrite the new one.
- Network split: both nodes may claim active and publish locally. Neither accepts the other's transactions (the receiver must be in the secondary role and on the current epoch). On heal, the lower epoch steps down and the existing divergent-rejoin flow reconciles it. Split brain cannot propagate, but it can diverge until healed; a witness is the remedy and stays external.
- The static `ha.role` remains the starting role when no claim exists, so existing deployments are unchanged until the failover tool starts using the command.

## Step 2 — API authoring stores over a store lane

- A new typed peer lane carries one store's change: store name, exact base digest and the complete clean target image (bounded by the existing state limit). It uses the same reserve → local apply → durable audit → dispatch order and the bounded retry.
- The receiver applies it with the store's own marker protocol (prepared/published markers, then readback), and refuses on any base mismatch. Crash recovery on the receiver is therefore the same as on a standalone node, which is already tested for every store.
- Order: identity, GraphQL, positive schema, contracts, schema review. On the standby these stores stay read-only for authoring.

## Step 3 — decisions on learned data

Observation stores (operations, sequence, locators, BOLA candidates and relationships) are learned from each node's own traffic and stay node-local. Only the decisions replicate: endpoint ignore, reclassification, field overrides, BOLA rules and evidence reviews, and sequence modes and exceptions. A decision that names an object the standby has not observed yet is kept as pending intent there and applied when the object appears, rather than refused. This needs its own small design review.

## Audit and alerts

No replication. Add the node ID to audit and alert records so a merged SIEM view shows the source node.

## Not in scope

Automatic role switching by the WAF itself (unsafe without a witness), a shared outbox, and an audit mirror.

<!-- documentation-review: 2026-12-23; classification: HA replication design (agreed in principle, not implemented); current-authority: DOCUMENTATION_INDEX.md -->

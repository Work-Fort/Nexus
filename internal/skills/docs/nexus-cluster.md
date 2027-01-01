---
name: nexus-cluster
description: Run Nexus as a cluster - peers, Raft consensus and membership, the witness, node control (cordon, drain, taints, lend), VM ownership across nodes, replication, NFS mounts and drive tiering.
---

# Clusters

A cluster is several Nexus daemons with the scheduler on (`scheduler.enabled: true`). See the `nexus-cli` skill for
picking a daemon, and `nexus-jobs` for jobs and policy. Examples use `node-a`, `node-b` and `witness`.

## Two planes: peers and consensus

- **Data plane, `peers.list`:** where this daemon reaches each other daemon (proxy, leases, heartbeats, placements).
  `url` is the primary address; `fallback_urls` are tried when the primary link is down (for example a VPN path).
  `link` is the peer's address on the private link, where a worker engine is reached.
- **Control plane, `cluster.consensus`:** embedded Raft for the small coordination core (leader, job queue,
  job-to-node assignment, VM ownership records). Its `peers` take `id`, `address`, `fallback_addresses`, `role`
  (`voter`, `witness`, `non_voter`) and `raft_id`. Without `cluster.consensus.peers` the Raft peers are derived from
  `peers.list` (name, url, fallback_urls, role) plus this node.

```yaml
machine:
  name: node-a
peers:
  list:
    - name: node-b
      url: http://node-b.example.com:8377
      fallback_urls: [http://node-b.vpn.example.com:8377]
    - name: witness
      url: http://witness.example.com:8379
      role: witness
cluster:
  consensus:
    enabled: true
    node_id: node-a          # default: machine.name
    role: voter              # an ephemeral node defaults to non_voter
    vip: {enabled: true, cidr: 192.0.2.100/24, interface: eth0}   # announced by the leader with gratuitous ARP
```

- A `cluster.ephemeral: true` node (a laptop that may undock) is a non-voter, never the leader or VIP holder, and never the only
  holder of state.
- `GET /v1/cluster/consensus` answers `{enabled, term, leader, leader_id, commit_index, holding_vip, vip_cidr}`.
  `nexus node status` shows the same.

## Membership and Raft IDs

Every member has a stable numeric Raft ID. IDs come from a counter that never reuses one, also after a node is removed,
so a node that joins later never takes over a removed node's identity. Pin `raft_id` on a peer when the cluster already
gave it one; two peers with the same `raft_id` are refused at config check.

Add or remove members on a running cluster over the API (any node forwards to the leader):

| Method and path | |
|---|---|
| `POST /v1/cluster/members` | `{"id": "node-c", "addr": "http://node-c.example.com:8377", "role": "voter"}`; `non_voter` joins as a learner |
| `DELETE /v1/cluster/members/{id}` | remove a member; its Raft ID is retired |

A new node with no Raft state sets `cluster.consensus.join: true` and its own entry with the `raft_id` the cluster gave
it: it then learns membership from the leader instead of bootstrapping a cluster of its own.

## The witness

Raft needs a majority. Two permanent nodes can't survive losing one, so add a third voter that runs no workloads:
`nexus-witness`. It votes and replicates the log but never campaigns, so it never leads or holds the VIP. Run it on a
small always-on machine on the LAN.

| Flag | Environment | Default |
|---|---|---|
| `--id` | `NEXUS_WITNESS_ID` | `witness` |
| `--listen` | `NEXUS_WITNESS_LISTEN` | all addresses, port 8379 |
| `--data-dir` | `NEXUS_WITNESS_DATA_DIR` | `/var/lib/nexus-witness` |
| `--peers` | `NEXUS_WITNESS_PEERS` | `id=URL[=role[=raft_id]]`, comma-separated |
| `--tick-ms` | `NEXUS_WITNESS_TICK_MS` | `100` |
| `--tls-ca`, `--tls-cert`, `--tls-key` | `NEXUS_WITNESS_TLS_CA`, `_CERT`, `_KEY` | any of them turns on mTLS (client certificates required, both ways) |
| `--peer-token`, `--peer-token-file` | `NEXUS_WITNESS_PEER_TOKEN`, `_FILE` | shared bearer token, sent and required |

```ini
# /etc/systemd/system/nexus-witness.service.d/peers.conf
[Service]
Environment=NEXUS_WITNESS_PEERS=node-a=http://node-a.example.com:8377,node-b=http://node-b.example.com:8377
Environment=NEXUS_WITNESS_PEER_TOKEN_FILE=/etc/nexus-witness/peer-token
```

The witness serves `/v1/raft/msg`, `GET /healthz` (`{id, raft_id, role, term, leader, leader_id, commit_index}`, also
without auth) and `GET /metrics`. Prefer the token file over the flag: flags are visible to other processes.

## Metrics

`GET /metrics` on every node and on the witness has the Raft series:

| Metric | |
|---|---|
| `nexus_raft_term` | current term |
| `nexus_raft_is_leader` | 1 on the leader |
| `nexus_raft_commit_index`, `nexus_raft_applied_index` | log progress; a growing gap means the node lags |
| `nexus_raft_peers_total{role}` | members by role, this node included |
| `nexus_raft_peer_reachable{peer}` | 1 if the last send to the peer succeeded |
| `nexus_raft_elections_total` | campaigns this node started |
| `nexus_raft_send_errors_total{peer}` | failed sends |

Alert when no node reports `nexus_raft_is_leader 1`, or when `nexus_raft_peer_reachable` stays 0.

## Node control

Node commands act on the daemon you are connected to.

```sh
nexus node status                           # cordon, taints, consensus, memory lending, RDMA, storage warnings
nexus node cordon                           # no new workloads; running ones continue
nexus node uncordon
nexus node member list                      # the cluster's voters, witnesses and non-voters
nexus node member add node-c https://node-c.example.com:8377 --role voter
nexus node member remove node-c
nexus node drain                            # cordon, and report what would be evicted or waited for
nexus node drain --evict --to node-b        # also migrate containers and evict preemptible jobs now
nexus node evacuate --to node-b             # cordon and migrate now
nexus node taint dedicated=gpu:NoSchedule   # replaces all taints; no argument clears all but "ephemeral"
nexus node lend                             # lend part of the desktop reserve to preemptible jobs
nexus node reclaim                          # take it back; cancels the jobs using lent memory
nexus node link auto                        # peer routing: auto, primary or fallback URLs
nexus node reconcile --dry-run              # compare local VMs with cluster ownership
```

- Taint effects: `NoSchedule`, `PreferNoSchedule`, `NoExecute`. Read the current list with
  `nexus node status --json` before `taint`, which sets the whole list.
- `lend` and `reclaim` (formerly away and back) only move memory on an interactive node between the desktop and
  preemptible jobs. Use `cordon` to stop ordinary placements.
- Drain an ephemeral node before undocking it.

## VM ownership across nodes

With consensus on, the cluster records which node owns each VM. Each node also keeps a local, durable **hold** per VM
and writes it before acting:

| Hold | Meaning |
|---|---|
| `held` | this node owns the VM and may start it |
| `releasing` | fenced for a move away: stopped, can't start until the move is decided |
| `incoming` | being received for a move: can't start until the move commits |
| `fenced` | another node owns the VM with no move to explain it; the copy is kept, never started or claimed |

- Starting a VM this node doesn't hold is refused with 409 and `"check": "fenced"`. Deleting a VM with an open move is
  refused with `"check": "move_open"`.
- A migrated VM keeps its owner principal; only the owning node changes.
- Import and clone write a `held` hold for the new VM; when the hold can't be written, the new VM is removed again.
- `nexus node reconcile` (also run at start and on reconnect) deletes only what the cluster explains (a VM moved away
  by a committed move, the incoming copy of an aborted move) and reports anything else.
- Upgrade every node, witness included, together to a release with ownership records, and don't roll back below it.

## Storage

- **Btrfs replication:** drives are sent incrementally (`btrfs send -p`) to replicas on permanent nodes, never to an
  ephemeral node. The receiver accepts streams on `POST /v1/storage/receive` only under
  `storage.replication_receive_roots`; parent cursors live in `storage.replication_state_path`.
- **NFSv4 shared mounts:** `storage.nfs_mounts` entries (`name`, `server`, `export_path`, `mount_point`, `transport`,
  `read_only`, `rdma_ibdev`, `extra_options`). `transport: auto` mounts over RDMA (port 20049) while the RDMA link is
  healthy and over TCP (port 2049) otherwise; `rdma` and `tcp` force one. `nexus storage nfs list`,
  `mount NAME` and `unmount NAME` manage them (`GET /v1/storage/nfs`, `POST .../mount`, `POST .../unmount`); an ephemeral node unmounts on drain.
- **Hot/cold drive tiering:** with `cold-drives-dir` set (a local or NFSv4.2 directory marked once with
  `nexus drive cold-init DIR`, drives dir on btrfs), drives whose VMs have been stopped, or that were detached, for
  `cold-drives-cooldown` (24h) move to the cold store and their hot volume is removed. Starting a VM, attaching,
  cloning, snapshotting or exporting stages them back first. To turn tiering off, run with `cold-drives-offload: false`
  until every drive is hot, then unset `cold-drives-dir`.

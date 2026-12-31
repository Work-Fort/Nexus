# VM Mobility and Multi-Homed Clusters

Status: **design, approved** (2026-12-21, including the decisions in
section 15). Nothing in this document is built
unless section 2 says so.

## 1. Goal

One Nexus cluster spans more than one site. A node at another site joins the
existing cluster over a routed link (a VPN) and becomes one more node the
cluster can place work on. Taints and tolerations decide what runs there. An
agent VM moves between any two nodes of the cluster, in either direction,
without losing data, and a node can be emptied, powered off and brought back.

Hard requirements:

- A VM never runs on two nodes at once, whatever crashes or disconnects.
- Secret material that belongs to a node never leaves that node.
- A move over a slow link is streamed, incremental and resumable, and uses
  bounded memory on both ends.
- A move that cannot complete is refused **before** the source VM is stopped.
- Callers address the cluster, not a node. "Where does this agent run" is a
  placement decision.

Assumed link between sites: tens of Mbit/s in one direction, a few hundred in
the other, 30–60 ms round trip, short dropouts.

Not goals:

- Live migration of memory (section 8.6 says why).
- Keeping a VM's IP address across nodes (section 11.3).
- Automatic restart of a VM on another node when its node dies. A VM's state
  drive exists on one node only, so there is nothing to restart from.
- Moving between two clusters that share nothing. The answer to "two
  deployments" is to make them one cluster (section 5.6 covers adopting a
  node that already has VMs). The existing `target_url` form stays for
  one-off transfers between standalone nodes, with weaker guarantees
  (section 7.7).

## 2. What Exists Today

Checked in the code on `master`. File references are for reviewers.

### 2.1 Usable building blocks

| Block | Where | State |
|---|---|---|
| Raft learner role | `internal/infra/consensus/raft.go` (`RoleNonVoter`, `AddLearner`, `RemoveNode`) | Works. `POST`/`DELETE /v1/cluster/members` changes membership at run time. No CLI. |
| VIP refuses non-voters | `internal/infra/consensus/vip.go`, config validation | Works. |
| Job taints and tolerations | `scheduler/internal/domain/taints.go` | Works for jobs. |
| VM eviction taints | `internal/domain/eviction.go` | Works. VM tolerations are parsed from tags. |
| Cold migration | `internal/app/migrate.go` (`MigrateVM`) | Works on a fast link with small drives. See 2.2. |
| Drain and evacuation | `scheduler/internal/service/node_control.go` (`EvacuateNode`) | Works; runs on the node being emptied. |
| Transparent VM forwarding | `internal/infra/httpapi/peer_forward.go`, `cmd/vm_forwarder.go` | `/v1/vms/{ref}` reaches the owning node from any member. `GET /v1/vms` aggregates. |
| Leader forwarding | `scheduler/internal/infra/httpapi/leader_forward.go` | Membership, cluster sync, keys and policy only. |
| mTLS listener and client | `internal/infra/auth/mtls.go` | Works. No certificate reload. |
| `btrfs send -p` and receive | `pkg/btrfs`, `cmd/nexus-btrfs` | The helper supports a parent. Nothing on the VM path uses it. |
| Streaming image sync between peers | `scheduler/internal/service/images.go` (`SyncImageFromPeer`), `/v1/images/*` | Whole-image tar, piped. Not used by migration. |
| Drive replication library | `internal/infra/storage/replication.go`, `live_replication.go` | **Not wired.** Only tests construct it. |

### 2.2 Gaps and defects found

The work item listed six gaps. Reading the code confirmed them and found more.
Each has an implementation item in section 14.

Transfer:

1. The archive is held in memory in six places: `imgBuf` and `driveBuf` on
   export, `io.ReadAll` per entry on import, the migrate buffer, the export
   handler's buffer and the import handler's `RawBody`.
   `docs/backup-restore-design.md` says the archive is never fully buffered;
   the code does the opposite.
2. Every move sends the full image and a full `btrfs send` of every drive.
   The stream validator (`pkg/btrfs/stream.go`) rejects incremental streams.
3. The VM is stopped for the whole export, transfer and import.
4. The unified daemon's HTTP server has a 15 s read and 60 s write timeout.
   Import, export and migrate don't lift them, and import sets no body limit
   of its own. A large or slow import depends on framework defaults. **Not
   verified at run time**; item M1 replaces the path either way.
5. When a peer has fallback URLs, `EndpointPool.DoStream` puts the whole
   primary request, upload included, under the 1 s probe timeout and then
   re-sends to the fallback. A slow upload can be cut and sent twice.

Correctness:

6. **Source drives are left behind.** `deleteVMLocked` only detaches drives.
   The subvolume and its record stay on the source, so moving the VM back
   fails with "drive name already exists".
7. **A VM can end up on both nodes.** With `start=true`, if the import
   succeeds and the start fails, the import handler returns an error and
   keeps the imported VM. The source sees the error and restarts its copy.
8. The destination gives the VM a **new ID** and no owner. Callers that hold
   the ID lose the VM.
9. The writable root filesystem and the VM's snapshots are not moved.
10. A share the destination lacks is skipped with a log line. An unknown
    network falls back to the default bridge. Neither is reported.
11. A crash between the import and the source delete leaves two copies. A
    failed source delete is only logged.

Secrets:

12. Drives have no role or attribute. Export treats all drives alike.
13. `Env` is written to the manifest in clear.
14. `secret_files`, planned separately, is not on `master` or any pushed
    branch. This design does not depend on it (section 9.4).

Cluster:

15. Joining changes Raft only. `peers.list`, `cluster.members` and the
    endpoint pool are static config and need a restart. A node added through
    the API can't be forwarded to.
16. The leader allocates a Raft ID as highest-in-use + 1. The joiner computes
    its own from the sorted names in its config. They agree only by luck.
    After the highest node is removed, its ID is handed out again.
17. A joiner builds its first Raft state from its own config, not from the
    leader. After a Raft snapshot, peer addresses are not restored.
18. Raft messages and Raft snapshots share one 2 s timeout. Election and
    heartbeat ticks are fixed (10 and 1).
19. Peer trust is one shared token for the whole cluster. A token principal
    may do anything. No handler ties the caller to the node it claims to be.
20. There is no node liveness beyond the head polling `/v1/claims`. An
    unreachable peer is still an eviction candidate.
21. VM records in Raft are a best-effort copy of each node's database, with
    no retry and no periodic resync. VM names are unique per node only.
22. VMs are not placed by the scheduler. `POST /v1/vms` creates on the node
    that receives it. Eviction picks a target without checking memory,
    shares, devices, runtime or networks.
23. Links have no latency, direction or site attribute.

## 3. Design in One Page

- **Sites are zones.** Each node declares a zone. Raft voters live in one
  zone, the home zone. Nodes in other zones join as learners and carry an
  automatic `zone=<name>:NoSchedule` taint.
- **The cluster directory lives in Raft.** Node addresses, zones, taints and
  certificate identities are replicated and drive the endpoint pool. Static
  peer lists become a bootstrap seed.
- **Every member is an entry point.** The VIP stays as a convenience on the
  home LAN. Callers hold a list of member URLs.
- **Peer trust is per node.** Each node presents its own certificate; its
  name must match its directory record.
- **Raft arbitrates ownership.** Each VM has an owner node and an epoch in
  Raft. A move commits with one compare-and-swap. A node starts a VM only
  while it holds it.
- **A move is a session, not an archive.** The destination checks everything
  first. Drives are pre-copied while the VM runs, as btrfs snapshots sent in
  small acknowledged chunks. Then the VM stops, a small final delta goes
  over, ownership is swapped in Raft, and the destination starts it.
- **Drives have a locality.** A `node` drive never leaves its node. On a
  move, the destination attaches its own drive of the same name.
- **Images sync by digest**, blob by blob, skipping what the other side has.
- **Callers get three verbs:** place (`placement` on create), move
  (`POST /v1/vms/{id}/move`) and empty (`nexus node evacuate`), each with
  status they can poll.

## 4. Vocabulary

| Term | Meaning |
|---|---|
| Zone | A group of nodes joined by fast local links. One site. |
| Home zone | The zone that holds the Raft voters. |
| Remote node | A member outside the home zone. Always a learner. |
| Directory | The node and VM records in the Raft state machine. |
| Owner | The node that holds a VM and may start it. |
| Epoch | A counter on the VM's ownership record. It rises on every transfer. |
| Fenced | Stopped, and barred from starting until Raft decides the move. |
| Base | A read-only drive snapshot both nodes keep after a move, so the next move between them sends only the difference. |

## 5. Joining a Remote Node

### 5.1 Role

Options:

| Option | For | Against |
|---|---|---|
| A. Raft learner | Gets the directory, policy and keys by replication. Never counts for quorum or elections. The role exists. | Holds a copy of cluster state, including hashed API keys. |
| B. Voter | None for a remote node. | WAN latency and dropouts would affect quorum and elections. |
| C. Not a Raft member; polls the leader | Holds less state. | A second replication path to build and keep correct. |

**Recommendation: A.** Config validation enforces it: a node whose zone is
not the home zone must have role `non_voter`, and may not hold the VIP.
Hashed API keys already replicate to every member; a remote node is a full
member and is trusted with them.

### 5.2 Zones

A new key `cluster.zone` (string, default `default`). The home zone is
recorded in the directory when the cluster is first formed.

- A node outside the home zone gets the automatic taint
  `zone=<its zone>:NoSchedule`, the same way an ephemeral node gets
  `ephemeral=true:NoSchedule` today (`EffectiveTaints`, `PeerAdmitsVM`).
- Nodes also carry the label `zone=<name>` for selectors.
- `ephemeral` and `zone` are independent. A remote node is permanent unless
  it also says `ephemeral: true`.

### 5.3 Join procedure

There is no join command today, and the three hazards in 2.2 (16, 17 and
15) make a manual join unsafe. The new flow:

1. **On any member**, the operator registers the node:

   ```sh
   nexus cluster member add <name> --address <url> [--fallback-address <url>] \
     --zone <zone> --role non_voter
   ```

   The leader, in one Raft entry, allocates the Raft ID from a counter kept
   in the state machine (never reused), writes the node's directory record
   (name, Raft ID, addresses, zone, role, expected certificate name), and
   then proposes the learner. The command prints a **join descriptor**:
   cluster ID, the node's Raft ID, and the current member addresses. It
   holds no secrets.

2. **On the new node**, with its certificate already in place:

   ```sh
   nexus cluster join --descriptor <file>
   ```

   The daemon writes the Raft ID and seed addresses to its state directory
   and starts Raft with **no** bootstrap state. It learns membership and
   everything else from the leader's snapshot.

3. The node reports its inventory, shares and VMs (5.6). Its directory
   record turns `ready`. Until then nothing is placed on it.

Repeating either step is safe. Adding a name that exists updates its
addresses. Joining with a descriptor for another cluster ID is refused.

Config-file joining stays for the first nodes of a cluster.
`cluster.consensus.peers[]` gains an optional `raft_id` so a config-defined
cluster and a descriptor never disagree.

### 5.4 The directory replaces static peer lists

- The directory's node records become the source for the Raft transport, the
  endpoint pool (`EndpointPool.SetPeer` exists and has no caller), VM
  forwarding, eviction candidates and gossip targets. Each node applies
  changes as the entries arrive. No restart.
- `peers.list` and `cluster.consensus.peers` stay as seeds and as the
  definition of the first members. Where both name a node, the directory
  wins after the first start.
- Restoring a Raft snapshot rebuilds the peer address table from the
  directory.
- An address in the directory must be reachable from every member. A VIP is
  never a member address.

### 5.5 Peer trust

Options:

| Option | For | Against |
|---|---|---|
| A. Shared peer token (today) | Simple. | One secret for all sites. Leaks at one site expose every node. Can't tell nodes apart. |
| B. Per-node mTLS, bound to the directory | Each node already serves mTLS with its own certificate. A node can be cut off alone. | Needs certificate reload and a member rule in the policy engine. |
| C. Nexus runs its own CA and issues node certificates | Self-contained. | A second PKI beside the one the deployment already has. |

**Recommendation: B.** Certificates are issued and renewed outside Nexus.

- A node's directory record names its certificate subject (CN or first DNS
  SAN, as `ExtractMTLSPrincipal` reads it today).
- A new built-in rule: a client certificate whose subject matches a `ready`
  directory record is a **member** principal. A member may call the
  peer-to-peer endpoints (Raft, gossip, move sessions, image blobs, node
  status) and nothing else. This replaces "a peer token may do anything".
  Operator ACLs still take precedence.
- Identity is checked per message: a Raft message's sender, a gossip entry's
  node and a move session's source must equal the calling member.
- `peers.accept_workers_from`, an address allowlist, accepts member names as
  well as addresses, because addresses seen through a VPN can be translated.
- A cluster setting `cluster.peer_auth` in the directory: `token_or_mtls`
  (today's behaviour, the default for existing clusters) or `mtls`. With
  `mtls`, no member accepts the shared token on peer endpoints. A cluster
  with a remote node must be on `mtls`; `member add` with a zone other than
  the home zone refuses otherwise.
- The daemon reloads its certificate and key when the files change, so a
  renewal needs no restart.
- Removing a member revokes it at once: its directory record goes, so its
  certificate no longer maps to a member.

### 5.6 Adopting a node that already has VMs

A node that has been running on its own can join and keep its VMs.

- Before the join completes, the node sends its VM and drive names to the
  leader. A VM or drive name that already exists elsewhere in the cluster
  blocks the join, with a list. The operator renames and retries.
- After the join the node writes ownership records for its VMs (section 7.1)
  at epoch 1.
- Owners, API keys and policy on the joining node are replaced by the
  cluster's. The join command says so and requires `--adopt`.

### 5.7 Reaching the cluster API

The VIP is announced with ARP, so it exists on one LAN segment.

Options:

| Option | For | Against |
|---|---|---|
| A. Any member is an entry point; callers hold a URL list | No new moving parts. Forwarding mostly exists. | Callers must hold more than one URL. |
| B. Route the VIP (BGP) | One address everywhere. | Needs router cooperation at every site. Deployment-specific. |
| C. External load balancer or DNS | One name. | A dependency outside Nexus. |

**Recommendation: A.** B and C remain possible in front of it, as the
operator's choice.

- Every member answers the whole API. A request for a VM goes to its owner
  (exists). A request that needs the leader goes to the leader (extended to
  placement, moves, node and member commands).
- The CLI and client library already take a list (`NEXUS_DAEMONS`,
  `daemons:` in the client config) and pick the first healthy one. That is
  the contract for callers too: **configure at least two member URLs**, in
  the caller's own site first.
- `GET /v1/cluster/members` returns the directory, so a caller can refresh
  its list.
- A remote node reaches the cluster through the member addresses in the
  directory, never through the VIP.
- `GET /v1/vms` no longer drops unreachable nodes silently. It answers from
  the directory and marks records from an unreachable node `stale: true`,
  with `unreachable_nodes` in the response.

### 5.8 Raft over a slow link

A learner does not vote and does not count toward commit, so elections and
write latency among the voters do not change. What does need work:

| Concern | Today | Change |
|---|---|---|
| Message timeout | 2 s for every peer | Per-peer, from the directory. Default 2 s in-zone, 10 s across zones. |
| Snapshots | Sent as one message under the same 2 s | A separate streamed endpoint, chunked and resumable like a drive (8.2), with no fixed deadline. A returning learner always needs this. |
| Sender queue | 512 messages, one in flight per peer | Unchanged. Entries batch up to 1 MiB per message; at 60 ms round trip that is ample. |
| Learner with no leader contact | Forgets the leader after 10 ticks | Unchanged. It keeps running its VMs and retries. |
| Learner proposals | Posted to the leader, 3 s timeout, failures logged | A durable outbox per node, retried with backoff. A full resync of the node's VM and drive records on every reconnect and every 10 minutes. |
| `tick_ms` differs between nodes | Not checked | Voters must agree; checked on join. A learner's value does not matter. |
| Compaction every 1,000 entries | Fixed | Unchanged. A learner that falls behind gets a snapshot. |

Election and heartbeat ticks stay fixed. Nothing in this design needs them
changed, because voters never sit across the slow link.

### 5.9 When the link drops

Decisions are made so that a dropout is safe by construction and needs no
judgement call by either side.

| What | Behaviour |
|---|---|
| The remote node's running VMs | Keep running. Nothing in the cluster can start them elsewhere, so there is no reason to stop them. |
| Starting or restarting a VM the remote node holds | Allowed. Holding is local, durable state (7.2). |
| Creating a VM on the remote node | Refused until the link returns: the name must be reserved in Raft. |
| A move in progress | Pauses and resumes (8.2), or is decided by Raft (7.4). Never both sides running. |
| The cluster's view | The leader marks the node `unreachable` after 30 s without a heartbeat (configurable) and adds the taint `node.unreachable:NoSchedule`. No new placements, no moves to it, not an eviction target. Its VMs show as `stale`. |
| Jobs on the node | Existing rules: shown as unknown, not re-queued while the member is silent. |
| When the link returns | The taint is removed after 3 heartbeats. The node drains its outbox and resyncs its records. Paused moves resume. |

Heartbeats are new: each member posts a small heartbeat to the leader,
over mTLS, every 5 s. The leader keeps the result in memory and writes only
the transitions (`ready` ↔ `unreachable`) to Raft.

A per-VM setting `on_isolation` (`continue`, default; or `stop` after a
grace period) covers workloads that must not run without the cluster. It is
not needed for safety.

## 6. Placement

### 6.1 VMs are placed, by the same rules as jobs

`POST /v1/vms` on any member gains:

```json
"placement": {
  "node": "<name>",
  "zone": "<name>",
  "tolerations": ["zone=<name>:NoSchedule"]
}
```

All fields are optional.

- `node` or `zone` restricts the candidates. Naming a node or zone implies
  tolerating that zone's automatic taint; other taints still apply.
- With neither, candidates are all nodes whose taints the VM tolerates. The
  node that received the request is preferred when it qualifies, so a
  single-site cluster behaves as today.
- The existing `tolerate-*` tags keep working. `tolerations` is the
  first-class form and is stored on the VM.
- The placement is stored on the VM and re-checked on every move and
  eviction.

A candidate must pass one shared admission check, used by create, move and
eviction (today eviction checks taints only):

- taints and tolerations; cordon and drain state; `ready`;
- memory: the VM's claim fits `capacity − reserved − claimed`;
- runtime available (runc, Kata);
- every host share the VM names exists, with compatible flags;
- every `node`-locality drive the VM names exists there (9.2);
- the VM's network exists there by name;
- devices, if any, exist there;
- drive space for the portable drives.

### 6.2 Keeping local-only work off remote nodes

- The zone taint keeps everything off a remote node unless it opts in. That
  is the default the work item asks for.
- RDMA gangs and cluster jobs never span zones. `ChooseClusterMembers`
  already requires an active link to the head; links are extended (below)
  and a pair in different zones is never eligible for a gang.
- Devices and capabilities are already matched against each node's
  inventory, so a remote node without them is not chosen.
- Shared mounts (NFS) are per-node config; a job that needs one names it as
  a capability, as today.

### 6.3 Links between zones

`ClusterLink` gains `latency_ms`, `up_mbps`, `down_mbps` and `zone_pair`.
The move engine measures throughput in each direction while it transfers
and publishes it through the existing gossip store. Uses:

- progress and ETA for moves (8.5);
- choosing which side pulls an image;
- a cap on concurrent moves across a zone pair (default 1).

A link's bandwidth is the operator's to limit:
`mobility.max_mbps` per zone pair and direction, default unlimited.

## 7. Ownership and Fencing

### 7.1 The ownership record

The VM record in Raft changes from a copy to the authority on **where** a VM
lives. The node's own database stays the authority on **what** the VM is.

```
vm:    id, name, owner_node, epoch, placement, state (copy), move_id
move:  id, vm_id, from, to, epoch, phase, started_at, decided (none|committed|aborted)
```

- A VM's ID and name are the same on every node and unique in the cluster.
  Creation reserves the name with a compare-and-swap.
- `owner_node` changes in exactly two ways: `commit_move` and the operator's
  `force_owner` (7.6). Both check the epoch and raise it.
- One open move per VM.

### 7.2 What each node keeps locally

Each node keeps a durable `hold` state per VM in its own database:

| State | Meaning | May start the VM |
|---|---|---|
| `held` | This node owns it. | Yes |
| `releasing` | Fenced for move M. Stopped. | No |
| `incoming` | Being received for move M. | No |
| (none) | Not here. | No |

Every path that starts a VM (API, restart policy, boot, health restarts)
checks `held` under the VM's lock. The state is written and synced to disk
**before** the action it guards.

A node does not need the cluster to start a VM it holds. That is why a
remote node keeps working through a dropout.

### 7.3 The move, step by step

```mermaid
sequenceDiagram
    participant S as Source
    participant R as Raft (leader)
    participant D as Destination
    S->>D: 1. open session, preflight
    S->>R: 2. begin_move (CAS on epoch)
    S->>D: 3. pre-copy drives and image (VM running)
    S->>R: 4. check leader reachable
    Note over S: 5. stop VM, hold = releasing
    S->>D: 6. final delta, root filesystem
    D-->>S: 7. verified, ready
    S->>R: 8. commit_move (CAS)
    R-->>D: 9. commit applied
    Note over D: hold = held, start VM
    R-->>S: 10. commit applied
    Note over S: delete VM, keep bases
```

1. **Preflight.** The destination runs the admission check (6.1) and reports
   what it already has: image blobs, bases per drive, free space. Any
   failure ends the move here. The source VM has not been touched.
2. **Begin.** `begin_move` in Raft, conditional on the epoch and on no open
   move. The destination sets `incoming`.
3. **Pre-copy.** Section 8. The VM keeps running.
4. **Leader check.** The source confirms it can reach the leader now. If
   not, it waits. It does not stop the VM without a leader to commit to.
5. **Fence.** The source stops the VM and writes `releasing`.
6. **Final sync.** The last drive delta and the root filesystem changes.
7. **Verify.** The destination checks each received snapshot against the
   source's snapshot ID and the manifest digest, prepares the VM (record,
   network, container) and answers `ready`.
8. **Commit.** `commit_move`: owner becomes the destination, epoch + 1,
   conditional on the move being undecided. **This entry is the handoff.**
9. The destination sees the commit applied in its own Raft log (it is a
   member), writes `held` and starts the VM if asked.
10. The source sees the commit, deletes the VM, its portable drives and its
    record, and keeps the bases (8.3).

### 7.4 Abort, crash and partition

Before step 8 a move can be aborted by `abort_move`, conditional on the move
being undecided. `commit_move` and `abort_move` are compare-and-swaps on the
same field, so exactly one wins. After an abort the source writes `held` and
restarts the VM if it was running; the destination discards `incoming`.

Either node may propose the abort: the source on any error, the destination
if the session has been silent past its deadline (default 15 minutes of no
progress, configurable). The operator may too (`nexus vm move cancel`).

Each node recovers on start, and whenever it applies a move entry, by one
rule: **look at the move's `decided` field in Raft and act on it.**

| Crash or disconnect at | Source | Destination | Result |
|---|---|---|---|
| 1–3 (pre-copy) | `held`, VM running | `incoming` | Session resumes, or times out and aborts. VM never stopped. |
| 5–7 (fenced, undecided) | `releasing`, VM stopped | `incoming` | Resume and commit, or abort and restart on the source. VM is down meanwhile, never doubled. |
| 8, commit proposed, outcome unknown to the source | `releasing` | `incoming` or `held` | Both read the outcome from Raft. |
| 9, destination crashed before start | deleted or `releasing` | Reads committed → `held`, starts | One copy. |
| 10, source crashed before delete | Reads committed → deletes | `held` | One copy. The leftover is cleaned on the source's next start. |
| Source lost for good after commit | — | `held` | Complete. |
| Destination lost for good before commit | Abort → `held` | — | Complete on the source. |
| A node cut off from the leader while fenced | Stays `releasing` | Stays `incoming` | VM stays down until the node can read the decision. |

The last row is the cost of never running two copies: a node that cannot
learn the decision will not start the VM. The exposure is kept small:

- step 4 refuses to fence without a reachable leader;
- the fenced window is only the final delta, a few seconds to a few minutes
  on the assumed link;
- the destination's timeout aborts a stalled move, and the source restarts
  as soon as it can read that.

### 7.5 Cleanup

`nexus node reconcile` (also run at start and on reconnect) compares the
node's VMs, drives, holds and session directories with Raft and:

- deletes VMs and portable drives whose owner in Raft is another node and
  whose move is committed;
- discards `incoming` data for aborted or unknown moves;
- reports, and never deletes, anything it cannot explain (a VM held locally
  with no record, a record with no VM). Those need the operator.

### 7.6 Operator override

`nexus vm owner set <vm> --node <name> --epoch <n>` writes ownership
directly. It goes through Raft, needs the current epoch, and is for a node
that is gone for good while holding a VM, or mid-move. It cannot be run
against a minority: it needs the leader. The command states that the
operator must have confirmed the other node is off.

### 7.7 Standalone nodes

A node with no cluster keeps `POST /v1/vms/{id}/migrate` with `target_url`.
It uses the same session and transfer code (section 8). With no Raft, the
source's own journal decides: it deletes its copy only after the destination
confirms it holds the VM, and it never restarts its copy after sending the
"you hold it" message unless the destination confirms it discarded the VM.
A lost confirmation leaves the VM down on the source until the operator
resolves it. Clusters do not use this path.

### 7.8 Upgrading a cluster to ownership records

The release that adds the node directory and ownership records adds new Raft
commands (`register_node`, `reserve_vm`, `begin_move`, `commit_move`,
`abort_move`, `force_owner`). An older binary does not know them:

- **Upgrade every node, witness included, together.** While versions are
  mixed, VM creation fails: the name reservation needs every node, and
  the leader in particular, to know `reserve_vm`.
- **Do not roll back below this release** once any new command is committed.
  An older binary can't replay the log or apply a snapshot that holds one, so
  it would not start. Back up `raft.db` before upgrading if a rollback might
  be needed, and restore that backup (losing changes made since) to go back.
- Existing `raft.db` files boot as they are. On the first start each node
  claims its own VMs as held at epoch 1 and reports them; a single-node or
  Raft-less install behaves as before.

## 8. Transfer

### 8.1 Sessions

The archive POST is replaced, for moves, by a session on the destination.
All routes are member-only.

| Route | Purpose |
|---|---|
| `POST /v1/moves/sessions` | Open: manifest, preflight. Answers with what the destination has. |
| `GET /v1/moves/sessions/{id}` | State and per-stream offsets, for resuming. |
| `PUT /v1/moves/sessions/{id}/streams/{stream}/chunks/{offset}` | One chunk. |
| `POST /v1/moves/sessions/{id}/streams/{stream}/finish` | Total length and digest; the destination verifies. |
| `POST /v1/moves/sessions/{id}/ready` | Step 7. |
| `DELETE /v1/moves/sessions/{id}` | Discard. |

A stream is one drive snapshot, or the root filesystem changes.

The manifest is today's export manifest plus: VM ID, owner, placement,
image digest, drive localities, timeouts, template, and for each portable
drive the snapshot being sent and its parent. Its version rises to 3;
`min_version` makes older daemons refuse it, as they do for nested
containers today.

### 8.2 Chunks: bounded memory and resuming

Options for carrying a drive:

| Option | Memory | Resume after a dropout | Notes |
|---|---|---|---|
| A. One HTTP body per drive, piped | Bounded | No. `btrfs receive` can't resume a stream. | Server timeouts apply to the whole body. |
| B. Spool the send stream to disk on the receiver, resume by offset | Bounded | Yes, also across restarts | Needs free space equal to the stream; assumes the stream is byte-identical when regenerated. |
| C. Acknowledged chunks between two long-lived processes | Bounded | Yes, across dropouts | A daemon restart loses the stream in progress. |
| D. rsync-like file sync | Bounded | Yes | Loses btrfs properties and snapshots; slow on many small files. |

**Recommendation: C.**

- The source runs `btrfs send` once per stream. It reads the output in
  chunks (default 4 MiB), compresses each with zstd, and sends it with its
  offset and SHA-256.
- The destination runs `btrfs receive` once per stream, fed from a pipe. It
  checks the offset and digest, writes the chunk to the pipe, and
  acknowledges.
- The source keeps only unacknowledged chunks (a window of 4 by default).
  Memory per stream is the window on the source and one chunk on the
  destination: tens of MiB, whatever the drive's size.
- A dropout stalls both processes on their pipes. The source retries the
  same chunk with backoff; a chunk at an offset already written is
  acknowledged again and not rewritten. Nothing is re-sent beyond the
  window.
- Each chunk is its own short request, so server timeouts, body limits and
  endpoint failover apply per chunk. Failover between a peer's addresses
  becomes safe, because a chunk is idempotent.
- If either daemon restarts mid-stream, that stream starts again. Streams
  already finished are kept. Pre-copy runs in rounds (8.4), so what is lost
  is at most the round in progress.

B was rejected because it doubles the space needed on a node that is
receiving because another is being emptied, and relies on stream
reproducibility. It can be added later as an option for very large first
copies.

### 8.3 Incremental drives and bases

- Each stream is a read-only snapshot of the drive. The first copy to a
  node is a full send. Later ones use `btrfs send -p <base>`.
- After a successful move, **both** nodes keep the final snapshot as the
  base for that drive and that peer. On the destination the received
  snapshot stays read-only and untouched; the live drive is a writable
  snapshot of it. (Today `ReceiveVolume` clears the read-only flag on the
  received subvolume, which destroys its use as a parent.)
- Moving back sends only what changed since the base. btrfs matches the
  parent by its received ID, which is the documented way to send in both
  directions.
- The stream validator accepts an incremental stream only when its parent
  is the base the session negotiated, and keeps bounding size by the
  drive's quota.
- Retention: one base per drive and peer by default
  (`mobility.retain_bases`). A base pins the space of data changed since.
  `nexus drive bases list|prune` shows and frees them. With no common base
  the move falls back to a full send and says so in the preflight.
- A base of a portable drive holds the same data as the drive, so it is
  protected the same way and deleted with `--forget` on the move, or by
  prune.

This is the "Drive Mobility" item (#25) from the earlier clustering notes,
scoped to moves. Continuous replication for failover is not part of it.
The unwired replication library is either deleted or rebased on the chunk
transport in item M4; its receive endpoint, which runs a plain unvalidated
`btrfs receive`, is removed.

### 8.4 Pre-copy

1. Snapshot each portable drive while the VM runs. A btrfs snapshot is
   atomic, so the copy is crash-consistent.
2. Send it against the base, or in full.
3. Repeat against the snapshot just sent, until the next delta is estimated
   under 10 seconds of transfer, or 3 rounds have run.
4. Fence (7.3 step 5), snapshot again, send the final delta.

`mode: cold` skips the rounds and goes straight to step 4, for VMs that are
stopped anyway.

### 8.5 Progress and ETA

`GET /v1/moves/{id}` reports, per stream and in total: bytes sent, bytes
estimated, current rate, and an ETA. The estimate for a full send is the
subvolume's referenced size; for a delta it is the size reported by a
metadata-only send. The ETA is labelled an estimate. Rates come from the
link measurements (6.3).

### 8.6 Downtime

With pre-copy, the VM is down for: its stop grace period, the final delta,
the root filesystem changes, the Raft commit, and the start. Everything
else happens before the stop, including the image, the network and the
container on the destination.

Live migration of memory is not proposed. For runc it means CRIU, which is
fragile with networking, devices and nested containers. For Kata it needs
hypervisor migration that containerd does not drive. The agents this is
built for restart cleanly.

### 8.7 The root filesystem

Options:

| Option | Result |
|---|---|
| A. Recreate from the image (today) | Changes outside drives are lost. |
| B. Send the changes as a layer | Kept. Works with any snapshotter and runtime. Sent in full each time. |
| C. btrfs-send the root snapshot | Needs identical parent subvolumes on both nodes, which separately unpacked images are not. |

**Recommendation: B, on by default.** containerd's diff service produces
the changes between the image and the VM's root as a layer stream. It goes
as one chunked stream after the fence, and the destination applies it on a
fresh root from the same image digest. `rootfs: discard` on the move, or as
a VM setting, gives option A.

VM snapshots are not moved in the first version. A VM that has snapshots is
refused at preflight unless `--drop-snapshots` is given. Item M10 adds them.

### 8.8 Images

Options:

| Option | Skips shared layers | Resumable | Needs |
|---|---|---|---|
| A. Whole-image tar between peers (exists) | No | No | Nothing |
| B. Every node serves its image store read-only as an OCI registry API; peers pull by digest | Yes | Yes (ranged blob requests) | A small read-only endpoint |
| C. A cluster registry service | Yes | Yes | A service to deploy and keep available at every site |

**Recommendation: B**, with C as an ordinary registry any node can also
pull from.

- Each VM records the **digest** of its image when it is created or its
  image is updated. Today only the reference string is stored.
- Each member serves `GET /v2/.../manifests/<digest>` and
  `GET /v2/.../blobs/<digest>` from its content store, member-only. The
  destination pulls with containerd's normal resolver, which fetches only
  the blobs it lacks and verifies each by digest.
- At preflight the destination checks for the digest and pulls from the
  source during pre-copy.
- **Parity without a move:** `POST /v1/images/sync` gains `nodes` and
  `zone` targets. A cluster setting `images.pinned` lists references every
  ready node keeps present; a node that lacks one pulls it from a peer by
  digest. An image is built or imported once, on one node, and the rest
  follow.
- To verify in M5: that the image manager behind `/v1/images/*` in the
  unified daemon is the store VMs use.

## 9. Secrets and Drive Locality

### 9.1 The attribute

A drive gains `locality`:

| Value | Meaning |
|---|---|
| `portable` (default) | Moves with its VM. |
| `node` | Belongs to this node. Its data never leaves it. |

This is an attribute on the drive, set through the API. No naming pattern
is involved.

Enforcement is in the storage layer, below every feature that reads a
drive:

- `SendVolume` and snapshot-send refuse a `node` drive. So do export, move,
  replication and any later feature built on them, without each having to
  remember.
- The manifest lists a `node` drive by name, mount path and read-only flag,
  with no data.
- A plain `export` of a VM with a `node` drive lists it the same way and
  says so in the output. Restoring such an archive needs the drive to exist.
- Local clone and local snapshot are allowed. They stay on the node, and
  the copy is `node` too.
- `portable → node` is allowed at any time. `node → portable` is refused.
  To make the data portable, an operator copies it inside a VM to a new
  drive, which is a visible act.
- The drive's record in Raft carries the name and locality, never content.

### 9.2 On a move

- The destination must have a drive with the **same name** and locality
  `node`, not attached read-write to another VM. It is attached at the same
  mount path with the same flags.
- If it is missing, the preflight fails with the drive's name. The source
  VM has not been stopped.
- A `node` drive can be reserved for a VM (`for_vm: <id>`), so no other VM
  can attach it.
- After the move, the source's `node` drive stays where it is, detached. It
  is ready for the VM's return.

Provisioning the drive and its contents on each node is the deployment's
job. Nexus provides the means: `POST /v1/drives` gains `node` (forwarded to
that node, as VM routes are) and `locality`.

### 9.3 Other places secrets can sit

| Place | On a move | Guidance |
|---|---|---|
| Portable drives | Move. | Don't keep node secrets there. |
| `env` | Moves, in the manifest, over mTLS, and is stored on the destination. | Not for secrets that must stay on a node. |
| Root filesystem | Moves with `rootfs: preserve`. | Use `rootfs: discard` for a VM that writes secrets outside drives. |
| Host shares | Never move. The destination's own share is mounted. | Suits credentials that are the same on every node. |
| Bases | Hold portable drive data only. | — |

### 9.4 `secret_files`

When `secret_files` lands, the same rule applies to it: the manifest carries
the reference, never the content, and the preflight asks the destination
whether it can supply every referenced secret. This design needs nothing
from it, and it needs nothing from this design beyond the preflight hook.

### 9.5 Host shares

- `GET /v1/node/shares` lists a node's shares: name, container path,
  writable, subpath rules, and whether the host path exists. Host paths are
  not returned.
- Preflight compares the VM's shares with the destination's. A missing
  share, or one with weaker flags than the VM uses, fails the move before
  the stop. Import no longer skips a missing share silently.

## 10. Leaving, Shutdown and Return

### 10.1 Emptying a node

`nexus node evacuate` exists and becomes asynchronous:

```sh
nexus node evacuate [<node>] [--to-zone <zone> | --to-node <name>] [--include-pinned]
nexus node evacuate status [<node>]
```

- It cordons the node and creates one move per VM the node holds, running
  or stopped, through the leader. Today only running VMs are moved, and
  only from the node the command runs on.
- Targets come from the shared admission check (6.1). A VM with no eligible
  target is reported with the reason, per check.
- Concurrency follows the zone-pair cap.
- Pinned VMs are listed as blocking unless `--include-pinned`.
- The status ends with `safe_to_power_off: true` when the node holds no VM,
  has no open move and no running job.

### 10.2 Powering off

| Intent | Command | Effect |
|---|---|---|
| Off for a while | `nexus node maintenance on` | Stays a member. Marked `maintenance`: no placements, no alerts for being unreachable. |
| Gone | `nexus cluster member remove <name>` | Removed from Raft and the directory. Refused while it owns a VM, unless forced. |

A learner that is off costs the cluster nothing: the leader's sends to it
fail and are dropped, and quorum is unaffected.

### 10.3 Coming back

1. The node starts. It needs a valid certificate and a correct clock
   **before** the daemon starts. That is the deployment's responsibility
   (certificate renewal after a long power-off is tracked outside Nexus).
   With an expired certificate the daemon stays up, serves its local API,
   reports `cluster: certificate expired` in `nexus node status`, and
   retries when the file changes.
2. It catches up by Raft snapshot (5.8), reconciles (7.5) and resyncs its
   records.
3. `nexus node maintenance off`. The node is `ready`.
4. Agents return by `move` or by placement. Bases kept on both sides make
   the return incremental.

A node that was **removed** and starts again finds that the cluster does
not know its Raft ID. It stops taking part, keeps its local VMs runnable,
and reports that it must join again. Joining again gives it a new Raft ID
and wipes its old Raft state; Raft IDs are never reused, so a stale log
can't be mistaken for a current one.

## 11. API and CLI

### 11.1 For callers

One contract for orchestrators and operators:

| Need | Call |
|---|---|
| Run an agent at a site | `POST /v1/vms` with `placement.zone` or `placement.node` |
| Move an agent | `POST /v1/vms/{id}/move` → `202 {move_id}` |
| Watch a move | `GET /v1/moves/{id}`; `GET /v1/moves/{id}/events` (SSE) |
| List moves | `GET /v1/moves?vm=&node=&state=` |
| Cancel a move | `POST /v1/moves/{id}/cancel` (before commit) |
| Where is each agent | `GET /v1/vms`, `GET /v1/vms/{id}`: `node`, `zone`, `epoch`, `move`, `stale` |
| Would a move work | `POST /v1/vms/{id}/move?dry_run=true` → the preflight result |
| Empty a node | `POST /v1/node/evacuate` → `202`; `GET /v1/node/evacuate` |
| Cluster entry points | `GET /v1/cluster/members` |

Move request:

```json
{
  "target_node": "<name>",
  "target_zone": "<name>",
  "mode": "precopy",
  "start": true,
  "rootfs": "preserve",
  "forget_base": false
}
```

Move status:

```json
{
  "id": "…", "vm_id": "…", "from": "…", "to": "…",
  "phase": "preflight|precopy|fenced|final_sync|committing|starting|done|aborted|failed",
  "decided": "none|committed|aborted",
  "streams": [{"name": "…", "bytes_sent": 0, "bytes_estimated": 0}],
  "rate_mbps": 0, "eta_seconds": 0, "eta_is_estimate": true,
  "downtime_seconds": 0,
  "error": {"code": "…", "check": "…", "message": "…"}
}
```

What changes for callers compared with today:

- The VM's **ID and name survive a move**. Its owner (the principal) too.
- There is no URL to switch. A caller keeps its member URL list.
- `POST /v1/vms/{id}/migrate` stays, as a synchronous wrapper over `move`,
  and is marked deprecated.
- A preflight failure is a `409` with a machine-readable `check`:
  `taint`, `memory`, `runtime`, `share`, `node_drive`, `network`, `device`,
  `space`, `image`, `snapshots`, `node_unreachable`.

Behaviour callers rely on (agreed with the orchestrator that runs workers):

- **Create is idempotent by name across the cluster.** A second
  `POST /v1/vms` with a name that exists returns `409` with check
  `name_exists` and the existing `vm_id`. It never creates a second VM, so
  a caller may retry on another member URL after a timeout.
- **Unreachable is not gone.** `GET /v1/vms/{id}` for a VM whose owner
  can't be reached returns the record from the directory with
  `stale: true`, never `404`.
- **Capacity errors keep their code.** No room is `503` with code
  `insufficient_capacity` and a `scope`: `node` when `placement.node` named
  a full node; `zone` or `cluster` when the leader tried every eligible
  node in the zone or the cluster.
- **Start on a fenced or moving VM** returns `409` with check `fenced` (a
  move is open) or `node_unreachable`. It does not queue or retry.
- **Delete during a move** cancels the move and then deletes, while the
  move is undecided. Once the move is committed it returns `409` with check
  `move_committed`; the caller deletes on the new owner.
- **Move events** go out on the existing event and webhook path, as job
  events do: `vm.move_started`, `vm.move_committed` and `vm.move_failed`,
  each carrying the move status body. Callers don't need to hold the SSE
  stream open.
- **`node_url` keeps working.** Every member URL answers the whole API, so a
  caller that still sends to one node is unaffected until it moves to
  `placement`.
- **Types.** The move request and status bodies and the three `vm.move_*`
  events are defined in the shared Proto repository before M3 ships, and
  callers use the generated types.

Changes in the orchestrators that call Nexus are their own work items.

### 11.2 CLI

```sh
nexus vm move <vm> (--node <name> | --zone <name>) [--cold] [--no-start] [--rootfs discard] [--dry-run]
nexus vm move status <vm|move-id> [--watch]
nexus vm move cancel <vm|move-id>
nexus vm owner set <vm> --node <name> --epoch <n>
nexus cluster member add|remove|list
nexus cluster join --descriptor <file> [--adopt]
nexus node evacuate [status]
nexus node maintenance on|off
nexus node reconcile [--dry-run]
nexus node shares
nexus drive create … --locality node [--node <name>] [--for-vm <vm>]
nexus drive bases list|prune
nexus image sync <ref> (--node <name> | --zone <name>)
```

MCP tools mirror these. The web UI's cluster view gains zone and readiness
per node, a moves table with progress, and the evacuation status.

### 11.3 Networking

A VM's address is given by the node it runs on, and every node uses the
same default subnet. So a moved VM gets a new address, and its DNS record
is local to its new node. That is unchanged by this design.

- A VM's network must exist by name on the destination (preflight).
- Callers should reach agents through whatever the agent connects out to,
  not by VM address.
- Stable addresses and cross-node VM networking are a separate design.

## 12. Security Model

| Threat | Control |
|---|---|
| A node at another site is compromised | It holds its own certificate only. Removing it from the directory cuts it off. It can't vote or lead. It can read replicated cluster state (the directory, policy, hashed API keys) and the data of VMs placed on it. |
| A leaked shared token | `cluster.peer_auth: mtls` turns the token off on peer endpoints. Required once a remote node exists. |
| A member impersonates another | Raft sender, gossip node and move source are checked against the caller's certificate. |
| A non-member calls peer endpoints | Session, blob and Raft routes are member-only. |
| Node secrets leave a node | `node` drives are refused by the storage layer on every send path. `node → portable` is refused. |
| A hostile or broken stream | Per-chunk and whole-stream digests. The btrfs stream validator bounds size and accepts only the negotiated parent. Receives land in a staging directory first. |
| Data in transit | TLS 1.3 between members. The VPN is not relied on for confidentiality. |
| A caller moves a VM it shouldn't | `move` needs the same rights as stop + delete on the source, and the privileged checks `migrate` does today. Placement onto a tainted node needs a toleration; policy can limit who may set tolerations and `placement`. |
| A VM moves itself | `runs_as` continues to bar the identity inside the VM from moving it. |
| Two copies running | Section 7. |
| Quota evasion by moving | The destination charges the VM's owner on preflight; the source releases on commit. |

The owner now survives a move. That is sound because principals, keys and
policy are cluster-wide in Raft; it was dropped before because a
destination could not check a foreign owner.

## 13. Test Plan

Conventions as elsewhere in the repo: limits and timeouts are proven with
tiny limits, fake clocks and injected faults, never by consuming real
memory, CPU or time.

**Unit**

- Ownership state machine: every interleaving of `begin`, `commit`, `abort`
  and `force_owner`; epoch checks; one open move per VM.
- Hold states: every start path refuses `releasing` and `incoming`.
- Admission check: one table of cases shared by create, move and eviction.
- Chunk protocol: duplicate, out-of-order, corrupt and replayed chunks; the
  window never exceeds its bound.
- Stream validator: full stream; incremental with the negotiated parent;
  incremental with any other parent (refused); over quota (refused).
- Storage: every send path refuses a `node` drive; `node → portable`
  refused.
- Raft IDs never reused; join descriptor for another cluster refused.
- Member principal: certificate maps to a member only when the directory
  has it and it is `ready`; identity mismatch refused per message.

**Memory bound**

- Send and receive a drive much larger than the process's memory limit
  using a sparse file and a stub `btrfs` helper that generates data, with
  the Go memory limit set low. Assert peak heap stays within the window.
  No real large allocation on the test machine.

**Kill at each step**

- The move engine exposes a named fault point before and after every step
  of 7.3. For each point and each side: stop the daemon there, restart it,
  and assert: at most one node holds the VM; the VM ends up runnable on
  exactly one node; no drive or record is orphaned after `reconcile`.
- The same with the link cut instead of a restart, using the partition
  transport the Raft tests already have.
- Fenced and cut off from the leader: assert the VM stays down, then
  recovers when the link returns.

**End to end, two and three daemons**

- For runc and for Kata: move there and back; the second move is
  incremental (assert bytes sent); ID, name, owner, env and drives intact;
  root filesystem changes kept, and dropped with `rootfs: discard`.
- Preflight failures, each asserted to leave the source VM running:
  missing share, missing `node` drive, missing network, no memory, missing
  runtime, VM has snapshots, target unreachable.
- A `node` drive: its content differs on the two nodes after a move; a
  marker written to it on the source is never found on the destination.
- Image by digest: the destination lacks one layer; assert only that blob
  is fetched.
- Resume: drop the connection mid-stream several times; assert the move
  completes and nothing before the window is re-sent.
- Join: a learner joins by descriptor with no static config on the other
  members; is reachable by forwarding without a restart; leaves; rejoins
  with a new Raft ID.
- Adopt: a standalone node with VMs joins; a name clash blocks it.
- Link down: the remote node's VMs keep running and restart locally; the
  node is tainted `unreachable`; records show `stale`; all clear on return.
- Raft snapshot to a learner over a transport limited to a low rate.
- Evacuate, maintenance on, restart, maintenance off, move back.
- `cluster.peer_auth: mtls`: a peer token is refused on peer endpoints.

**Slow link**

- The e2e harness gains a rate, delay and drop shaper on the test
  transport (in-process, not `tc`). The suites above run once through it at
  the assumed link's figures, scaled down with small drives.

**UI**

- Screenshots of the cluster view and moves table at 1440x900 and 390x844,
  light and dark.

## 14. Implementation Items

In order. Each is one work item and one pull request unless it says
otherwise. Estimates are agent wall-clock time.

**Stage 1: safe moves inside today's cluster**

| # | Item | Depends on | Estimate |
|---|---|---|---|
| M1 | Fix the defects that lose or double a VM today: delete source drives on a completed migrate; remove the imported VM when its start fails; stream export and import instead of buffering; lift timeouts and set an explicit body limit on those routes; stop wrapping uploads in the probe timeout; correct `backup-restore-design.md`. | — | 2 h |
| M2 | Ownership in Raft: stable VM ID and cluster-unique names; owner and epoch; `begin`/`commit`/`abort`; hold states on every start path; reconcile; durable outbox and periodic resync. | — | 4 h |
| M3 | Proto types for move bodies and events (first); move sessions and the chunk transport; manifest v3; preflight with the shared admission check; `GET /v1/node/shares`; the new `move` API with status; `migrate` becomes a wrapper. Cold mode only. | M2 | 4 h |
| M4 | Incremental drives: keep received snapshots read-only; bases; validator accepts the negotiated parent; pre-copy rounds; progress and ETA; remove or rebase the unwired replication code and its receive endpoint. | M3 | 3 h |
| M5 | Images by digest: record the digest on the VM; read-only registry endpoint per member; pull from a peer; `images sync` targets and `images.pinned`. | M3 | 3 h |
| M6 | Drive locality: the attribute, storage-layer refusal, manifest and preflight handling, `for_vm`, drive creation on a named node. | M3 | 2 h |
| M7 | Root filesystem changes as a layer; `rootfs` option. | M3 | 2 h |

**Stage 2: the multi-homed cluster**

| # | Item | Depends on | Estimate |
|---|---|---|---|
| C1 | Directory-driven peers: node records feed the Raft transport, endpoint pool, forwarding and eviction; never-reused Raft IDs; peer table restored from snapshots. | — | 3 h |
| C2 | Join: `member add`, join descriptor, `cluster join`, adoption with name checks, `member remove` and the rejoin path. | C1 | 3 h |
| C3 | Peer trust: member principal and its rule; per-message identity checks; `cluster.peer_auth`; certificate reload. | C1 | 3 h |
| C4 | Zones: `cluster.zone`, home zone, automatic taint and label, validation of roles by zone; link attributes; no gangs across zones. | C1 | 2 h |
| C5 | Raft over a slow link: per-peer timeouts; streamed snapshots on the chunk transport. | C1, M3 | 2 h |
| C6 | Liveness: heartbeats, `unreachable` taint, `stale` records, `on_isolation`, maintenance mode. | C1 | 2 h |
| C7 | Placement: `placement` on create, leader-side choice, forwarding of create and node commands; eviction and evacuation use the admission check; asynchronous evacuation with status. | M3, C4 | 3 h |

**Stage 3: around it**

| # | Item | Depends on | Estimate |
|---|---|---|---|
| U1 | CLI, MCP tools and web UI for moves, members, zones and evacuation. | M3, C2, C7 | 3 h |
| U2 | The slow-link shaper in the e2e harness and the suites that use it. | M3 | 2 h |
| M10 | Moving VM snapshots. | M4, M7 | 2 h |

Stage 1 can ship and be used between the nodes of today's cluster before
Stage 2 starts. C1–C4 have no dependency on Stage 1 and can run in
parallel with it. M2 and C1 both change the Raft state machine; one worker
should own both, or they should merge in that order.

No item carries a breaking change. Existing routes keep their shapes;
`migrate` keeps working; `cluster.peer_auth` defaults to today's behaviour;
a cluster with one zone behaves as it does now.

## 15. Decisions Needed

Each has a recommendation; approval of this document approves them.

1. **Remote nodes are Raft learners** (5.1), not polled outsiders.
2. **Any member is the entry point; callers hold a URL list** (5.7). The
   VIP is not extended across sites.
3. **A fenced VM stays down when its node can't reach the leader** (7.4),
   as the price of never running two copies.
4. **The root filesystem moves by default** (8.7). The alternative is
   today's behaviour, where changes outside drives are dropped.
5. **A `node` drive is matched on the destination by name** (9.2), with the
   attribute, not the name, deciding that it stays.
6. **A VM with snapshots is refused until M10** (8.7), not moved without
   them.
7. **VM addresses still change on a move** (11.3). Stable addressing is a
   separate design.
8. **The owner survives a move, and joining replaces a node's own keys and
   policy with the cluster's** (5.6, 12).

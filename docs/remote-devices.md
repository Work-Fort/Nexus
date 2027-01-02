# Remote Devices

Remote devices are physical devices attached to a client machine, such as an
Android phone on a desktop's USB port. A client app connects them to Nexus
over an outbound WebSocket tunnel, and Nexus leases them to VMs and jobs. They
are separate from host devices (`/v1/devices`, the node's own `/dev/*`).

Everything is in memory. A device exists while its tunnel is connected. A
lease lasts until its VM stops, exits on its own or is deleted, its job ends, its TTL expires,
or the tunnel drops, whichever comes first. Leases do not survive a daemon
restart.

## Attaching to a VM or a job

`POST /v1/vms` and `POST /v1/jobs` accept two optional top-level fields:

```json
{
  "principal": "agent-7",
  "remote_devices": [{"kind": "adb", "owner": "<oidc-subject>", "serial": "<optional>"}]
}
```

- `remote_devices` takes at most one selector per kind. Leaving out `serial`
  takes the first free connected device of that kind and owner. Leaving out
  `owner` matches every owner.
- `principal` becomes the lease's `lessee` and is sent to the authorizer.
  Left out by an authenticated caller (client certificate, OIDC or API key),
  it defaults to the caller's subject.
- Nexus binds one TCP listener per lease and injects
  `NEXUS_DEVICE_<KIND>=<host>:<port>`, for example `NEXUS_DEVICE_ADB`.
  - **VMs:** the listener binds the VM's CNI gateway address. A per-lease
    nftables rule lets only the VM's address reach that port. The listener
    also refuses connections from any other address.
  - **Jobs:** the listener binds loopback.
- If attaching fails, the create or submit is refused and nothing is kept:
  - `404`: no matching connected device;
  - `409`: every matching device is already leased;
  - `403`: the authorizer said no.
- Jobs with remote devices must run on the node the client connected to.
  Build jobs and cluster-placed jobs can't take remote devices.

A shared ADB key can be mounted read-only with the existing `host_shares`
(for example at `/run/workfort-adb/adbkey`).

### Devices another node holds (create-time attach)

When the device's tunnel is on another node, the node creating the VM asks
the device node with the peer-only `POST /v1/peer/remote-devices/{id}/attach`
(`PeerAttachRemoteDeviceRequest`). It never uses the interactive lease route
or the owner-lend shortcut. The device node, in order:

1. checks the single hop: `caller.origin_node_id`, `target_node_id` and the
   authenticated device-peer mTLS transport peer (see below) must be the same node (`403
   UNAUTHORIZED_PEER`);
2. checks `expected_registration_epoch` (`409` when stale, `400` when missing
   after the cutover);
3. refuses a caller acting for another `worker_principal` without
   `device:delegate` or `node:admin` (`403`, before anything is leased);
4. matches `expected_owner`, `expected_kind` and `expected_serial` exactly
   (`404 DEVICE_NOT_FOUND`);
5. asks the authorizer about `worker_principal`, even when the caller owns
   the device (`403`);
6. admits `request_id`: a repeat with the same inputs (authorization
   rechecked) returns the original lease and expiry (`ttl_sec` counts only
   the first time); changed inputs, or a request_id whose lease or
   reservation has ended, answer `409 REQUEST_ID_CONFLICT` and never lease
   again; one still in flight waits briefly, then answers `503`;
7. binds the lease to the exact `(vm_id, vm_instance_id)` or
   `(job_id, attempt_id)` through the cross-node bridge path and commits it.

`POST /v1/peer/remote-devices/leases/{lease_id}/confirm` reports
`committed: true` only for a committed, unexpired create-time attach;
`active` alone proves the reservation. A node without a binder fails closed
with `503` and no side effect; older nodes without the route answer `404`.

Job attempt targets travel to the target node only as a typed
`PeerRemoteDeviceTarget` job target (never the legacy `vm_id`), so an older
node refuses them before any side effect. The target node binds a job
attempt's bridge only while it holds its own short-lived prepared
reservation for that attempt, made when the attempt is started with its own
network namespace: the bridge listens on the attempt's gateway, a per-lease
firewall rule admits only the attempt's address, and without a namespace,
addresses or firewall the attempt is never prepared (the attach fails
closed). Streams start only once the device node's commit is known and the
attempt is running; a started attempt never takes a new bind and job
attempts are never visible to interactive hot-lend. A newer attempt, the
reservation's expiry, a failed store, cancel or the attempt's end tears its
bridges down and ends the device node's leases. Each job submission with
`remote_devices` gets a fresh attempt id.

### Device-peer mTLS transport (`remote_device_peers`)

With authentication on, every cross-node remote-device RPC
(`/v1/peer/remote-devices/*`: `/attach`, `/bridges`, `/leases/{id}/confirm`,
`DELETE /leases/{id}`, the `/leases/{id}/stream` WebSocket, `/resolve-vm` and
`/query`) travels only over a dedicated per-node mTLS transport. It is
separate from Raft (`cluster.consensus.peers`), the cluster peer pool and the
peer token, and a device-peer certificate grants nothing else.

The section is bootstrap configuration only (never stored in the database or
shown by an API):

```yaml
scheduler:
  auth:
    mtls:
      enabled: true          # required: an mTLS listener
  remote_device_peers:
    enabled: true
    ca_file: /etc/nexus/device-peer-ca.crt          # issuer of device-peer client certs
    server_ca_file: /etc/nexus/device-peer-srv.crt  # optional: verifies peer servers (default: ca_file)
    cert_file: /etc/nexus/device-peer.crt           # this node's dedicated client cert
    key_file: /etc/nexus/device-peer.key
    peers:
      node-a:                                       # this node: dns_san and pins, no urls
        dns_san: nexus-peer-node-a.example.net
        allowed_spki_sha256:
          - "<64 lowercase hex: sha256 of node-a's leaf SubjectPublicKeyInfo>"
      node-b:
        dns_san: nexus-peer-node-b.example.net
        allowed_spki_sha256:                         # 1 pin, or 2 during a key rotation
          - "<64 lowercase hex sha256>"
        urls: ["https://node-b.example.net:8443"]
        server_name: ""                              # optional TLS name override for IP URLs
```

- **Inbound:** a client certificate is a device peer only when it verifies
  against `ca_file` (not just the listener's broader client CAs) for client
  auth, has an Extended Key Usage of exactly `clientAuth` (no `serverAuth`,
  `any` or unknown usages: dual-use server/service certificates are refused),
  carries exactly one DNS SAN (no CN fallback, no wildcard, no IP, URI or
  email SAN) that maps to a node, and has a public key whose SPKI SHA-256 is
  one of that node's `allowed_spki_sha256` pins. A certificate the CA issued
  for the right SAN but with any other key (for example after a rekey to an
  unapproved key) is refused. The check runs on every HTTP request, including
  reused keep-alive connections and resumed TLS sessions. Such a caller may use only
  `/v1/peer/remote-devices/`; every other path answers `403`, whatever the
  policy says, and policy, capabilities and bootstrap admins never grant it
  anything. A certificate from `ca_file`, or one carrying a mapped `dns_san`
  from another CA, that fails these checks is refused outright: it never
  falls back to `cluster:peers` or the peer token. Certificates naming
  `auth.mtls.san_suffix` stay agent certificates.
- **Outbound:** calls use only the configured `https://` URLs, TLS 1.3, the
  server roots and standard hostname checks, never send the peer token or a
  bearer header, and refuse redirects. TLS session resumption is off, and
  when this node's certificate is rotated (or a rotation is refused) idle
  connections are closed, so the next call handshakes with the new key. A node absent from `peers` fails
  closed (`503`); the cluster directory never changes these endpoints.
- **Own certificate:** at start and on every rotation, `cert_file` must chain
  to `ca_file` for client auth, be currently valid, have a `clientAuth`-only
  EKU, carry exactly this node's `dns_san`, have a key pinned by this node's
  own `allowed_spki_sha256`, and not be (by path or public key) the server, authz or
  enrollment certificate. A rotation that fails (including a half-written
  pair: a new `cert_file` with the old `key_file`) is refused and nothing is
  served until a valid pinned pair is in place.
- **Startup checks:** a disabled section with fields set, a missing self
  entry, duplicate (case-insensitive) or wildcard `dns_san`, a `dns_san`
  matching `auth.mtls.san_suffix`, or a non-`https://` URL refuse startup.
  So does any entry (this node included) whose `allowed_spki_sha256` is
  missing, empty or longer than two, a pin that is not exactly 64 lowercase
  hex characters (no `sha256:` prefix, colons or spaces), a pin listed twice
  for one node, or a pin shared by two nodes. There is no CA-only mode.
- **Computing a pin:** the lowercase hex SHA-256 of the leaf certificate's
  DER `SubjectPublicKeyInfo`:

  ```sh
  openssl x509 -in device-peer.crt -noout -pubkey \
    | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1
  ```

  Renewing a certificate with the same key (new serial, new expiry, or a
  renewed issuing CA) keeps the pin, so no config change is needed.
- **Rotating a node's key without downtime:**
  1. Add the new key's pin as the node's second `allowed_spki_sha256` entry
     on every node (its own entry included), then restart each daemon.
  2. Install the node's new `cert_file` and `key_file`; it is picked up on
     the next call without a restart, and idle outbound connections close.
  3. Verify cross-node attaches work from and to the node.
  4. Remove the old pin everywhere and restart each daemon. The restart is
     what ends long-lived connections (for example `/leases/{id}/stream`
     WebSockets) and TLS sessions made with the old key; requests on them
     are refused once the old pin is gone, and reconnecting with the old key
     is refused.
- **Disabled:** with authentication on, cross-node remote devices are off
  (`503`); the peer routes never accept the peer token or `cluster:peers`
  node certificates. Devices on the node the client talks to, Raft and all
  other APIs keep working.

## Discovery and standalone leases

| Method and path | Result |
|---|---|
| `GET /v1/remote-devices` | `{"devices": [{id, kind, serial, label, owner, connected_at, busy?, session_only?, lease}]}` |
| `POST /v1/remote-devices/{id}/lease` | body `{"vm_id"?, "job_id"?, "ttl_sec"? \| "expires_at"? \| "until_revoked"?}`; answers `200 {lease_id, device_id, endpoint, expires_at? \| until_revoked?, lent_by?, lessee?, vm_id?, job_id?}` |
| `PATCH /v1/remote-devices/{id}/lease` | change the duration: body `{"ttl_sec" \| "expires_at" \| "until_revoked", "lease_id"?}`; answers `200` with the lease |
| `DELETE /v1/remote-devices/{id}/lease` | `204` |
| `GET /v1/remote-devices/{id}/session-grants` | who may use a [session-only device](#session-only-devices): `200 {device_id, kind, serial, grants?: [{"kind": "agent" \| "team", "id"}]}` |
| `PUT /v1/remote-devices/{id}/session-grants` | replace that list: body `{"grants": [{"kind", "id"}], "notify_direct"?}`; answers `200` with the list |

The bodies and answers are Proto's `workfort.nexus.v1` types:
`LeaseRemoteDeviceRequest`, `ExtendRemoteDeviceLeaseRequest`,
`RemoteDeviceLease`, `RemoteDeviceList`, `RemoteDeviceSessionGrants` and
`PutRemoteDeviceSessionGrantsRequest`, written as ProtoJSON with
snake_case names. Fields with their default value are left out (a free device
has no `lease` key), and the request bodies accept lowerCamelCase names too.

- `busy` is `true` when the client reported that another process on its host
  holds the device (left out when `false`). It is advisory: a device
  selector prefers devices that are not busy (then the earliest connected,
  then by id), but a busy device can still be leased, since the report may
  be stale. It is cleared when a stream on the device becomes ready.
- An active `lease` carries `last_stream_close`, `{reason, side, closed_at}`,
  when its most recent stream ended: `reason` is the client's or Nexus's
  reason (at most 256 bytes; for example `busy` when another process on the
  client host holds the device), and `side` is `client` (the client sent
  `stream_close`), `tcp` (the TCP connection to the lease's listener ended)
  or `bridge` (Nexus ended it: ready timeout, release, tunnel failure). A
  later stream of the lease becoming ready clears it.
- **Duration.** Give at most one of `ttl_sec` (seconds from now),
  `expires_at` (an RFC 3339 deadline, also for more seconds than `ttl_sec`
  holds) and `until_revoked: true` (no deadline); more than one is `400`.
  There is no maximum. With none of them (also from an older sender) a
  standalone lease gets the finite default of 3600 seconds; absence never
  means `until_revoked`. An `until_revoked` lease still ends on `DELETE`, when
  its VM run or job ends, when the device is unregistered or the client's
  tunnel disconnects. Transport liveness (pings, read timeouts) is unrelated
  to the duration. A lease reports either `expires_at` or `until_revoked`.
  `remote_devices` selectors on `POST /v1/vms` take the same three fields;
  without one a create-time lease is bound to the VM run.
- **Owner lends.** A device's owner (the authenticated subject equal to the
  device's `owner`) may lease it to a VM without `device:use` or
  `device:attach`. The owner's own authenticated request is the consent for
  that one lease. `lessee` is the verified recipient: the identity the VM
  runs as (`runs_as`), else the VM's owner, never the lender; when Nexus
  can't resolve it there is no lease (`403`). With an authorizer configured,
  Nexus asks it with `owner_lend: true` whether that recipient is eligible
  (known, active and holding `device:use`); no standing grant is written,
  and only an answer with reason `owner_lend` is accepted. A standing check
  that was denied is never retried as an owner-lend. The lease records
  `lent_by` (the owner) unless the owner is the lessee; an owner leasing
  without a target uses the device itself.
  Anyone else needs `device:use` or `device:attach`, then the authorizer
  checks them, as before (their lease has no `lent_by`).
- **Extend.** `PATCH` replaces the duration with exactly one of `ttl_sec`,
  `expires_at` or `until_revoked`; none is `400` and changes nothing. The device's owner, `device:attach`
  or `node:admin` may extend; the lessee alone may not. `404` when the device
  holds no lease; `409` when `lease_id` is given and no longer names the
  device's lease.
- **Take back.** The device's owner may always end a lease on their device
  with `DELETE`.
- With `vm_id`, the lease binds that VM's gateway and is released when the VM
  stops, exits or is deleted.
- With `job_id`, the lease is released when that job ends.
- When a policy is configured, leasing needs the `device:use` (or
  `device:attach`) capability, except for the device's owner (above). The
  lease routes are open to any caller with a nexus rule at the policy layer;
  their handlers make these checks.
- **Acting for another identity.** `principal` on `POST /v1/vms` and on a job
  document must be empty or the authenticated caller's own subject, unless
  the caller holds `device:delegate` or `node:admin`; otherwise the request
  is refused with `403`, with or without `remote_devices`, before any device
  is leased. Personal `device:use` rights alone never let a caller act for a
  different worker, even one Hive allows to use the device. Because
  `device:use` and `device:delegate` permit leasing other identities' devices
  or acting for them, only a super admin (`policy:admin`) can add, change or
  remove a rule that grants either, or change a group such a rule names.
  Upgrading: a service that names other principals (for example a workflow
  service launching VMs or jobs for agents) needs `device:delegate` added to
  its rule before this release is deployed.
- The tunnel's `lease_updated` message carries the lease, `lent_by` included,
  and its `lease_generation`, on every grant, extension and end.
- Each `stream_open` carries the stream's binding from Nexus's own lease
  record: `kind`, `device_id`, `recipient` (the lessee), `lease_id` and
  `lease_generation`. A lease that can't fill all of them in opens no
  stream, except for `adb`, which keeps the older frame without any binding.
  The recipient never appears in the guest's `endpoints.json`.
- An authenticated caller may end only a lease on a device it owns, a lease
  it holds, or, with `device:attach` or `node:admin`, any lease; others get
  `403`. Without authentication, over loopback, or between cluster peers, any
  caller may end a lease.

## Authorization (optional)

```yaml
authz:
  hive_url: https://authz.example
  ca_file: /etc/nexus/authz-ca.pem      # optional
  cert_file: /etc/nexus/authz-client.pem # optional client certificate
  key_file: /etc/nexus/authz-client.key
  token_file: /etc/nexus/authz-token     # optional bearer token, re-read on every check
```

When `hive_url` is set, Nexus calls `POST <hive_url>/v1/authz/check` once for
each candidate device of a lease:

```json
{"capability": "device:use", "principal": "agent-7",
 "resource": {"type": "device", "kind": "adb", "serial": "<resolved>", "owner": "<owner>"}}
```

- The authorizer answers `{"allowed": true|false, "reason": "..."}`.
  `"allowed": false`, a non-2xx status, or no answer at all denies the lease.
- A standalone lease from an OIDC bearer caller leaves out `principal` and
  forwards the caller's `Authorization` header, so the authorizer checks the
  caller. A caller authenticated otherwise (client certificate, API key) is
  sent as the `principal` instead, and its credentials are never forwarded.
  Either way the authorizer never checks Nexus's own identity for the caller.
- Without `hive_url`, every lease is allowed (the local trusted mode).

### Revocation (`GET <hive_url>/v1/authz/invalidations/stream`)

A lease granted on an authorizer answer holds only while that answer holds.
With `hive_url` set, Nexus follows the authorizer's feed of authorization
changes (server-sent events, with the same certificate and token as the
check; it needs `authz:check`). Turn it off with
`authz.invalidation_stream: false`; leases are then checked once, at grant.

- Nexus resumes from the epoch and seq of the last event it took. A GAP (on
  first connect, after a reset, or when events are gone) or an event that
  breaks the order rechecks every lease; broken order also reconnects.
- A seq that skips numbers is no loss; another epoch without a GAP, or a seq
  that is not higher, is broken order.
- An event suspends the leases it matches (DEVICE_GRANT by owner, kind and
  serial; AGENT_ACCESS and TEAM_MEMBERSHIP by Hive agent ID, compared only
  with a lease checked for a Hive agent ID (`agt_...`): a lease checked for
  another kind of principal, or a team change without an agent, matches;
  anything else matches all) and rechecks them with `POST /v1/authz/check`. A lease granted as an
  owner-lend is rechecked as one; a standing-grant lease never is.
- A suspended lease carries no traffic: its streams are closed and new
  connections are refused. That holds for local and peer-relayed leases. The
  connections of a standing grant are held instead during a recheck (below).
- A denied lease ends for good: its streams close, its firewall rule and any
  peer bridge are torn down, and a later grant needs a new lease.
- While the feed is down (refused, lost, or silent for 45 seconds), every
  authority-bound lease is suspended, also leases granted meanwhile. After
  reconnecting, each is rechecked and resumes only when its check began
  after the last matching event or outage and allowed it. An event that
  arrives while a check is out voids that answer: the lease is checked again.
- A check that fails allows nothing: the lease stays suspended and is asked
  again with backoff (up to 30 seconds) until the authorizer answers, the
  lease ends, or the feed is lost.
- Renewal (`PATCH .../lease`) asks the authorizer again, in the lease's mode.
  With the feed down, a failed check, or a change during the check it is
  refused (503) and the lease is left as is; a denial ends the lease (403).
- An owner using its own device is not authority-bound and is never suspended.

### Standing grants attach by themselves

With `authz.hive_url` set, nobody has to lend a device that a standing grant
already covers. A running VM with `runs_as` sees every connected device that
identity may use, on this node or another, in
`/run/nexus/remote-devices/endpoints.json`, as an `until_revoked` lease with an
endpoint of its own. Several VMs may see the same device: seeing it does not
reserve it.

- Only `runs_as` counts. A VM without it gets nothing, whoever owns the VM, and
  the check is never an owner-lend.
- Nexus looks again when a VM starts, a device connects, a grant changes, a
  lease ends, or the cluster's device view changes. A failed attach is retried
  with a backoff of up to a minute. Nothing polls.
- A VM holds the device only while it has a TCP connection open to its
  endpoint. Only then does the device show a lease. Each session has a lease ID
  and `lease_generation` of its own, not the lease ID in `endpoints.json`, and no
  deadline to change (`PATCH` answers `400`).
- While the device is in use, by another VM's connection or by a lease somebody
  asked for, a new connection stays open and waits. The device is never taken
  from its holder. When it is free, the connection that has waited longest gets
  it, if its VM is still authorized; what it sent meanwhile is delivered. Up to
  64 connections of a VM may wait for one device; more are closed.
- A waiting connection is closed when its VM stops or loses the grant, when the
  device is unplugged, and when the authorizer's invalidation stream is lost.
- The device's node decides the order, also for VMs on other nodes.
- A VM that gets a lease of its own on the device sees only that one until it
  ends. A device in use through a standing grant can't be leased until the
  connection ends.
- The endpoint goes when the grant is removed, the device is unplugged or the
  VM stops. An authorization change that concerns the device holds the traffic
  of these connections until the authorizer has answered again, then closes
  those it denies; others go on.
- `DELETE /v1/remote-devices/{id}/lease` ends the session in progress, but the
  grant still stands, so the VM may connect again. Remove the grant to keep the
  device free.
- Without an authorizer, or while its invalidation stream is down, nothing is
  attached.

Between nodes, the VM's node sends the attach with the caller auth method
`standing_grant`: the `runs_as` identity, asked for by the node itself. The
device's node accepts it only from that node over its verified transport, for a
VM run, without a deadline, and after its own check of the grant. The VM's node
accepts the resulting bridge only while it is asking for exactly that device,
VM run and identity. A node on an older version refuses the method, so devices
are attached across nodes once both run this version.

### Session-only devices

A client registers a device with `session_only: true` when nothing identifies it
beyond this share: a browser tab, or a serial port without a hardware ID. Such a
device has no standing grants. Its owner lists the Hive agents and teams that may
use it for as long as it is shared, with
`PUT /v1/remote-devices/{id}/session-grants`:

```json
{"grants": [{"kind": "agent", "id": "agt_..."}, {"kind": "team", "id": "team_..."}]}
```

- Only the device's owner may read or change the list; anyone else gets `403`.
  The call may go to any node. On a device that is not session-only both routes
  answer `400`.
- `PUT` replaces the whole list: `{}` clears it. Duplicates are dropped. The number
  of grants has no limit of its own (a body that is too large is `413`). A grant
  of another kind or without an ID refuses the whole call with `400`.
- A new share starts with an empty list, which allows nobody. The list is kept
  only in the memory of the device's node, never stored or replicated. It is gone
  when the device is unregistered, the client disconnects or the node restarts.
  Registering the same device with another `session_only` value is a new share.
- A VM whose `runs_as` identity is listed, or is a member of a listed team, sees
  the device and takes turns on it as with a standing grant (above), also on
  another node. Closing a connection ends that use only; the VM may connect again.
- With `notify_direct: true` the agents that the call adds are told (see
  [Telling an agent](#telling-an-agent-of-a-shared-device)). It is off by default.
- Every change takes effect at once. All leases on the device are rechecked, and
  pass no data until the authorizer has answered for the new list; those it
  denies end. Changes of teams and agents come over the invalidation stream.
- A lease asked for by hand, or lent by the owner, needs the recipient to be
  listed too. The owner's own use does not.

The check is the one of every device (`POST /v1/authz/check`), with the list in
`session_grants`, always with an explicit `principal` and never with `owner_lend`:

```json
{"capability": "device:use", "principal": "agt_...",
 "resource": {"type": "device", "kind": "serial", "serial": "<registered serial>", "owner": "<owner>"},
 "session_grants": {"agent_ids": ["agt_..."], "team_ids": ["team_..."]}}
```

Only the reasons `session_agent` and `session_team` allow it: any other answer,
such as that of an authorizer that ignores `session_grants`, denies. So does an
empty list, a failed check, and an invalidation stream that is down. Without
`authz.hive_url` nobody but the owner can use a session-only device.

Between nodes, only `session_only` is replicated. Another node asks the device's
node for the list when it looks for devices for its VMs
(`POST /v1/peer/remote-devices/query` as `standing_grant`, for one device), and
the device's node checks again on attach. A node on an older version does not
attach session-only devices of other nodes.

## Telling an agent of a shared device

```yaml
flow:
  url: https://flow.example
  ca_file: /etc/nexus/flow-ca.pem       # optional
  cert_file: /etc/nexus/flow-client.pem # optional client certificate, reloaded when renewed
  key_file: /etc/nexus/flow-client.key
  token_file: /etc/nexus/flow-token     # optional bearer token, re-read on every call
```

With `flow.url` set, the device's node tells Flow when a person shares a device with
one agent, and Flow tells the agent, waking it if it is dormant
(`POST <url>/v1/resource-share-events`, Proto's `CreateResourceShareEventRequest`).
Set it on every node that devices connect to. Without it nobody is told.

An agent is told (`action: "shared"`) when:

- the device's owner lends it the device (`scope: "lease"`, a lease with `lent_by`); or
- a `PUT .../session-grants` with `notify_direct: true` adds it to the list
  (`scope: "session"`).

Nobody is told for teams and their members, agents that were in the list already, a
call that adds more than 5 agents, a changed deadline, a lease somebody takes for
itself, or a recipient that is a person (`oidc:...`). A standing grant tells nobody
either: not when it attaches a device, nor when the device or the VM comes back.

- **One notice per share.** An agent that runs is told once its VM has the endpoint in
  `endpoints.json`. A dormant one is told at once, and not again when its VM gets the
  endpoint. If the agent may run on another node, the device's node gives it 3 seconds
  to attach before it counts as dormant. An agent that runs but that the authorizer
  doesn't allow isn't told until its VM ends.
- **The end.** When the lease ends for any reason, the agent leaves the list or the
  device is gone, an agent that was told gets `action: "revoked"` with the same
  `version` and `online_only: true`, which never wakes it and cancels a notice that
  still waits. An agent lent a device that it was already told of by its list gets no
  notice for the lease, neither for its start nor for its end.
- **Ephemeral workers.** Nexus doesn't know which agents are ephemeral workers. Flow
  does, and never wakes them. Their access to the device is the same.
- **Only a notice.** It gives no access, and access never waits for it. If Flow is slow
  or down, leases, lists and revocations work as ever. Nexus tries three times while
  Flow doesn't answer or answers `429` or `5xx`, then logs a warning and gives up.
  Pending notices are not stored, so a restart loses them.
- **Contents.** The device's kind and ID (`rdev_...`), the agent, the device's owner,
  the scope, a version and the deadline. Never the label or tab title, a URL, the
  serial, an address, the endpoint or the lease ID.

## Tunnel protocol (`GET /v1/remote-devices/connect`, WebSocket)

The owner of the registered devices is the authenticated subject. Without
authentication (or over loopback), the client may name the owner with
`?owner=`. If it doesn't, the owner is `local`.

Nexus pings every 15 s and drops a connection that sends nothing for 45 s.
Dropping a connection unregisters its devices, revokes their leases, closes
their streams and listeners, and removes their firewall rules.

**Control frames (text, JSON):** each frame is a message of Proto's
`workfort/nexus/v1/remote_device_tunnel.proto` (`RegisterRemoteDevicesFrame`,
`RemoteDeviceStreamReadyFrame`, `RemoteDeviceStreamCloseFrame`,
`RemoteDevicesRegisteredFrame`, `RemoteDeviceLeaseUpdatedFrame`,
`RemoteDeviceStreamOpenFrame`, `RemoteDeviceTunnelErrorFrame`), encoded with
Proto's wire helpers. Nexus writes snake_case field names and leaves out
fields at their default value: an ended lease has no `lease`, an empty
`registered` has no `devices`, and `busy`, `local_id` and `reason` are left
out when empty. It accepts snake_case or lowerCamelCase names from clients and
ignores unknown fields. Clients must treat a missing field as its default
(Scope `v0.85.3` and later do).

| Sender | Frame | Meaning |
|---|---|---|
| Client | `{"type":"register","devices":[{"kind","serial","label","local_id","busy","session_only"}]}` | The full set of attached devices, sent on connect and on every hotplug. A device left out is unregistered and its lease revoked. A device kept (same `kind` and `serial`) keeps its id and lease. The optional `busy` says another process on the client host holds the device; every snapshot replaces it. The optional `session_only` makes it a [session-only device](#session-only-devices). |
| Client | `{"type":"stream_ready","stream_id":N}` | The client is ready for the stream (for ADB: it claimed and reset the USB interface). |
| Either | `{"type":"stream_close","stream_id":N,"reason":"..."}` | Closes a stream. A client that can't open the device because another process holds it sends `"reason":"busy"`. |
| Nexus | `{"type":"registered","devices":[{"id","kind","serial","local_id"}]}` | Answers `register`. |
| Nexus | `{"type":"lease_updated","device_id":"rdev_...","lease":{...}}` | A lease was granted or changed (`lease` set) or ended (`lease` left out; older Nexus versions sent `null`). |
| Nexus | `{"type":"stream_open","stream_id":N,"device_id":"rdev_..."}` | A TCP connection arrived at the device's lease listener. |
| Nexus | `{"type":"error","code":"...","message":"..."}` | Reports an error. |

Nexus sends control frames in the order it commits the changes they report:
a device's `registered` comes before any `lease_updated` for it, a lease's
`lease_updated` comes before any `stream_open` on it, concurrent changes to
one lease arrive in commit order (the last `lease_updated` is the lease's
current state), and nothing about a lease follows its ended `lease_updated`.
This holds for leases bound to a VM on another node too.

**Data frames (binary):** a 4-byte big-endian `stream_id`, then raw bytes, at
most 256 KiB per frame. Nexus closes a stream that receives a larger frame.

Nexus forwards no TCP bytes until `stream_ready` arrives. If it doesn't
arrive within 5 s, Nexus closes the stream. An `adb` device carries one
stream at a time: a second TCP connection to a lease is closed at once (one to a
standing grant's endpoint waits, see above). When a stream ends, Nexus sends
`stream_close`, so the client resets the interface before the next connection.

## Exclusive ownership in the cluster

In a cluster, each remote device registration is owned by exactly one node, recorded in the
replicated cluster state (`ClusterFSM`). Ownership is keyed by a stable device key derived from the
device's owner, kind and serial, carries a registration epoch that grows with every new claim, and
is bound to one tunnel session. Lease lookups and listings use a linearizable read (Raft
`ReadIndex` plus local apply), so they never need to ask every peer: an offline or sleeping
ephemeral node that owns no device is not on the lease path.

- **Claims, renewals, releases, lease projections and cutover coverage** go to the Raft leader's
  peer routes (`/v1/peer/remote-devices/ownership/*`). Only cluster peers that are known,
  non-removed and not witnesses may call them, and the owner is pinned to the authenticated
  transport peer. A lost reply is reconciled with a linearizable read of the exact session, epoch
  and projection revision, never retried blindly.
- **No timeout takeover.** An owner's advisory liveness only hides a stale row from public listings;
  it never hands the device to another node. Lease calls on a device whose owner is unreachable
  fail closed with `503`.
- **Release needs verified isolation.** Before an owner releases a session it stops admission,
  closes the tunnel and joins its streams, and gets a verified teardown (`204 No Content`) from
  every VM host holding a pending or active bridge. A bare `404` or `409` is not proof.
- **VM host DELETE fence.** `DELETE /v1/peer/remote-devices/bridges/{lease_id}` is serialized with
  bridge creation, persists a fence keyed by the authenticated peer and lease id (with the
  generation and VM instance) even when it arrives before the create, joins the bridge's stream
  goroutines, and answers `204`. A later create for that tuple fails with `STALE_GENERATION`.
- **Owner cleanup obligations.** The device node records each bridge it asks a VM host to bind in
  `remote-device-cleanup-obligations.json` (state directory) before sending the create, and clears
  it only after a verified teardown. After a restart it drives every recorded VM host to verified
  teardown and never resumes the old session.
- **Registration.** Each device of a `"register"` frame is claimed in the cluster before it
  appears in `"registered"`. A refused device (`bad_device` for a missing or duplicated kind or
  serial, `already_owned` when another node owns it, `unavailable` when the claim cannot be
  confirmed) gets its own `"error"` frame; the other devices of the frame still register. A
  reconnect on the same node releases the old session once its teardown is verified and claims
  again at the next epoch, keeping the device ID.

### Cutover

Ownership is switched on cluster-wide in two phases, driven by the Raft leader once every
non-removed node (witnesses included) has recorded the `remote-device-ownership-v1` capability:

1. **Preparing.** From the prepare barrier on, every new registration is claimed in the cluster.
   Each workload node claims the devices it registered before the barrier and then records its
   coverage barrier.
2. **Active.** The leader activates once every non-removed non-witness node has recorded coverage.
   Activation is irreversible. From then on listings are answered from the replicated state alone
   (no peer calls, so an owner that is slow or unreachable never stalls them), and lease calls ask
   only the device's owner node, so an offline node that owns nothing is never contacted.

### Limitation

Without an external fence (for example power control), a permanently lost owner node strands the
devices it had registered: they stay owned and their lease calls answer `503` until the node
returns or is shut down and removed. Devices registered on other, healthy nodes are not affected.

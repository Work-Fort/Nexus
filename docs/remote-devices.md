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

## Discovery and standalone leases

| Method and path | Result |
|---|---|
| `GET /v1/remote-devices` | `{"devices": [{id, kind, serial, label, owner, connected_at, lease}]}` |
| `POST /v1/remote-devices/{id}/lease` | body `{"vm_id"?, "job_id"?, "ttl_sec"?}`; answers `200 {lease_id, device_id, endpoint, expires_at}` |
| `DELETE /v1/remote-devices/{id}/lease` | `204` |

- A standalone lease's `ttl_sec` defaults to 3600; the maximum is 7 days.
- With `vm_id`, the lease binds that VM's gateway and is released when the VM
  stops, exits or is deleted.
- With `job_id`, the lease is released when that job ends.
- When a policy is configured, leasing and releasing need the `device:use`
  (or `device:attach`) capability.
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

## Tunnel protocol (`GET /v1/remote-devices/connect`, WebSocket)

The owner of the registered devices is the authenticated subject. Without
authentication (or over loopback), the client may name the owner with
`?owner=`. If it doesn't, the owner is `local`.

Nexus pings every 15 s and drops a connection that sends nothing for 45 s.
Dropping a connection unregisters its devices, revokes their leases, closes
their streams and listeners, and removes their firewall rules.

**Control frames (text, JSON):**

| Sender | Frame | Meaning |
|---|---|---|
| Client | `{"type":"register","devices":[{"kind","serial","label","local_id"}]}` | The full set of attached devices, sent on connect and on every hotplug. A device left out is unregistered and its lease revoked. A device kept (same `kind` and `serial`) keeps its id and lease. |
| Client | `{"type":"stream_ready","stream_id":N}` | The client is ready for the stream (for ADB: it claimed and reset the USB interface). |
| Either | `{"type":"stream_close","stream_id":N,"reason":"..."}` | Closes a stream. |
| Nexus | `{"type":"registered","devices":[{"id","kind","serial","local_id"}]}` | Answers `register`. |
| Nexus | `{"type":"lease_updated","device_id":"rdev_...","lease":{...}\|null}` | A lease was granted (`lease` set) or ended (`lease` is `null`). |
| Nexus | `{"type":"stream_open","stream_id":N,"device_id":"rdev_..."}` | A TCP connection arrived at the device's lease listener. |
| Nexus | `{"type":"error","code":"...","message":"..."}` | Reports an error. |

**Data frames (binary):** a 4-byte big-endian `stream_id`, then raw bytes, at
most 256 KiB per frame. Nexus closes a stream that receives a larger frame.

Nexus forwards no TCP bytes until `stream_ready` arrives. If it doesn't
arrive within 5 s, Nexus closes the stream. An `adb` device carries one
stream at a time: a second TCP connection is closed at once. When a stream
ends, Nexus sends `stream_close`, so the client resets the interface before
the next connection.

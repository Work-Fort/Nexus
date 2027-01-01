---
name: nexus-vms
description: Create, run, stop, check and back up Nexus VMs, with drives, drive snapshots, host shares, isolated networks, devices, health and metrics.
---

# VMs

VM arguments take a name or an ID. Add `--json` to commands that print data. See the `nexus-cli` skill for connecting.

## Lifecycle

```sh
nexus vm create web --image docker.io/library/nginx:alpine --cores 2 --memory 4 --tag team-a
nexus vm start web                          # create does not start the VM
nexus vm list --tag team-a
nexus vm get web                            # state, address, health, last exit
nexus vm exec web -- nginx -t               # exits with the command's exit code
nexus vm logs web --tail 100 --follow
nexus console web                           # interactive shell; leave with ~. on a new line
nexus vm stop web
nexus vm delete web
```

- `--memory` takes units (`768M`, `1.5G`, `2G`); a bare number is GiB. Limits are kept in MiB; the API takes `memory_mib`
  (or `memory_gib` in whole GiB, not both unless they agree). A Kata VM needs at least 256 MiB. `--runtime` picks the runtime handler, for example `io.containerd.kata.v2` for a microVM.
- To send stdin or read binary output, use the WebSocket `GET /v1/vms/{id}/exec/stream` (`client.ExecStreamBinary` in Go;
  messages are `ExecStreamClientMessage` and `ExecStreamServerMessage` of `workfort.nexus.v1`). `nexus vm exec` and the
  `POST` endpoints carry text. Use the output as a complete file only after an `exit` with code 0, not `timed_out`, not
  `truncated`, on a call you did not cancel; otherwise it only explains the failure. A process left in the background
  keeps the stream open while it holds stdout or stderr, and may survive a timeout or cancel inside the VM.
- To let a program run commands in one VM without giving it rights of its own, mint an exec token as the VM's creator:
  `POST /v1/vms/{id}/exec-tokens` with `{"ttl_sec":600}`. The token (`nxe_...`) is shown once, works only as
  `Authorization: Bearer` on the exec calls of that VM's ID, and ends with the VM's run at the latest.
  `DELETE /v1/vms/{id}/exec-tokens` ends all of them.
- For short-lived VMs use `--idle-timeout 30m`, `--max-duration 2h` and `--stopped-ttl 10m`.
  `nexus vm heartbeat web` resets the idle timer.
- `nexus vm env web KEY=VALUE` sets variables for the next start. Values on the command line are visible to other
  processes, so deliver secrets as files on a drive instead.
- `--runs-as NAME` names the identity inside the VM, which then can't stop, change or delete it.

### Identity, labels and secrets

```sh
nexus vm create app --image docker.io/library/debian:stable --user 1000:1000 --additional-gid 44 --label team=a
nexus vm create legacy --image docker.io/library/debian:stable --allow-root --allow-root-reason "needs to bind port 80"
```

- `--user` takes numeric `UID:GID` only (no names); `--additional-gid` adds supplementary groups (at most 64).
- Running as uid 0 (no `USER` in the image, `USER 0`, or `--user 0:N`) is opt-in: `allow_root` with a reason, which is
  kept and audited, and allowed by the caller's policy limits. Without it the daemon setting `vm-root-check` decides:
  `warn` (default) logs it, `enforce` refuses with 403.
- Labels are free `key=value` pairs set at create (at most 32), carried on the VM's events and webhooks. They mean
  nothing to Nexus and are no authorization signal. Nexus adds `nexus.secrets=missing` when a VM lost its secret files.
- Every VM gets `NEXUS_VM_ID` with its own ID in its environment.
- `secret_files` in `POST /v1/vms` (or at start) put files at `/run/nexus/secrets/<name>` on a read-only `noswap` tmpfs.
  They are held in the daemon's memory only, never stored or returned, and an explicit stop or delete wipes them.
  Responses list `secrets` (name, mode, uid, gid) without content.

### Holds and interrupts

```sh
nexus vm hold web --reason "investigating" --hold-id case-7   # nothing starts or resumes it
nexus vm interrupt web --reason "investigating"               # hold, and pause it if running
nexus vm release web --generation 1                           # an interrupted VM is stopped
nexus vm release web --generation 1 --resume                  # thaw it and continue instead
```

- A held VM answers start and resume with 409 and `"check": "held"`; restart policies, health restarts and the reaper
  leave it alone. Stop and delete still work. Holds survive daemon restarts.
- VM output has `held`, `hold_generation`, `paused` and `hold` (`{held, generation, hold_id, reason, principal}`).
  A release needs the current generation (409 with `"check": "hold_generation"` otherwise) unless `--force`.
- Hold events carry the typed hold; release events add `release_outcome`: `stopped`, `resumed` or `released`.
- `stop_hold: true` means the VM was stopped explicitly and stays stopped, whatever its restart policy, until started.

### Change an existing VM

```sh
nexus vm stop web
nexus vm update-image web docker.io/library/nginx:stable   # the VM must be stopped
nexus vm update-resources web --cores 4 --memory 8         # the VM must be stopped; 0 removes a limit
nexus vm start web
```

## Stopping

A stop sends the stop signal, then kills the VM when its grace period ends: `--grace`, else the VM's own setting, else
10 seconds.

```sh
nexus vm stop-grace web 5m                  # the VM's own setting, at most 1h; 0s restores the default
nexus vm stop web --grace 30m               # this stop only; waits until the VM has stopped
nexus vm stop web --grace 30m --async       # return at once; the VM shows as "draining"
nexus vm stop web --grace 1s                # shorten a stop that is already under way
nexus vm stop web --force                   # kill at once: no stop signal, no grace period
```

- A later `--grace` can shorten the remaining time, never extend it.
- Use `--force` for a guest that no longer responds. It also cuts short a drain in progress, and can't be combined with
  `--grace`. Prefer a normal stop otherwise: the guest gets no chance to shut down cleanly.
- A stop can't be cancelled. While draining, start and updates are refused with 409.
- A VM stopped with `--async` stays stopped, whatever its restart policy, until it is started explicitly.

## Restarts and health checks

```sh
nexus vm restart-policy web always backoff --max-tries 5   # none|on-boot|always, immediate|backoff|fixed
nexus vm health-check web --http 8080/livez --interval 30s
nexus vm health-check db --cmd pg_isready --cmd=-q
nexus vm health-check web --off
```

- `always` restarts the VM when its main process exits, and at boot. `--max-tries 0` removes the limit.
- `on-boot` starts VMs that were running when the host restarted, or that the Nexus shutdown stopped. It does not revive
  VMs that were stopped explicitly (`stop_hold: true`) or that exited on their own, such as an idle agent that went to
  sleep. Start those with `nexus vm start`.
- A health check restarts a VM that keeps failing, up to `--max-restarts` times, then gives up and leaves it running.
  `nexus vm get` shows this. Each call replaces the whole check.

## Backups and snapshots

```sh
nexus vm export web --output web.tar.zst
nexus vm import web.tar.zst
```

```sh
nexus vm snapshot create web before-upgrade   # the VM must be stopped
nexus vm snapshot list web
nexus vm snapshot restore web before-upgrade  # also rolls back its attached drives; the VM must be stopped
nexus vm snapshot delete web before-upgrade
```

Cloning a VM from a snapshot has no CLI command: use the HTTP API or the MCP tool `snapshot_clone` (the others are
`snapshot_create`, `snapshot_list`, `snapshot_restore` and `snapshot_delete`).

| Method and path | |
|---|---|
| `POST /v1/vms/{id}/snapshots` | take a snapshot: `{"name": "before-upgrade"}` |
| `GET /v1/vms/{id}/snapshots` | list them |
| `POST /v1/vms/{id}/snapshots/{snap}/restore` | put the VM back to the snapshot |
| `POST /v1/vms/{id}/snapshots/{snap}/clone` | new VM from it: `{"name": "web-copy"}` |
| `DELETE /v1/vms/{id}/snapshots/{snap}` | delete it |

## Drives

Drives keep data apart from a VM's root filesystem. Attach and detach them while that VM is stopped:

```sh
nexus drive create data --size 10G --mount-path /data
nexus drive attach data --vm web
nexus drive attach data --vm reader --read-only   # any number of readers, at most one writer
nexus drive detach data --vm web                  # --vm is needed with several attachments
nexus drive clone data data-copy                  # copy-on-write
nexus drive resize data 20G                       # live, it may stay attached
nexus storage usage                               # what jobs, VMs and drives hold on this node's disks
```

Cloning a drive that a running VM can write needs `--allow-live`, and the copy is only crash-consistent.

A drive is authorized on its own owner and tags, attached or not: your policy's `vm_scope` must cover the drive (`owner: self` covers drives you own, `tags` covers drives with one of the tags) to see, attach (read-only too), detach, clone, delete, pin or stage it. New drives are yours; with a scope by tag, give them a tag your scope names (`nexus drive create data --tag agent ...`, `nexus drive clone data copy --tag agent`), since a clone doesn't copy tags. A drive with no owner is refused with 403 ("has no owner") until an operator assigns one with `nexus drive set-owner <drive> <owner> [--tag t]` (`PUT /v1/drives/{id}/owner`, MCP `drive_set_owner`); only `*`, `node:admin`, the local host or a cluster peer may do that.

### Drive snapshots

A drive snapshot is a read-only copy of a drive kept outside every VM. You can take one while a running VM writes to
the drive (it is crash-consistent), and it outlives the drive: deleting the drive keeps its snapshots.

```sh
nexus drive snapshot create data before-upgrade [--expires-in 72h]   # name defaults to manual-<time>
nexus drive snapshot list data                                        # newest first, also a deleted drive's
nexus drive snapshot restore <id> data-restored [--mount-path /data]  # a new drive; --mount-path once the source is deleted
nexus drive snapshot rollback <id>                                    # stop the drive's VMs first
nexus drive schedule list                                             # schedules you can see
```

- With `drive:create` on the drive you may take, restore and roll back (rollback also needs `vm:launch` on each VM the
  drive is attached to). A rollback first saves the current data as a `pre-rollback` snapshot, so you can undo it.
- You can't delete a snapshot, change its expiry, change schedules or snapshot space: those need
  `drive:snapshot-admin`, which agents don't hold. Ask an operator.
- MCP: `drive_snapshot_list`, `drive_snapshot_get`, `drive_snapshot_create`, `drive_snapshot_restore`,
  `drive_snapshot_rollback`, `drive_schedule_list`, `drive_schedule_get` (and the admin tools `drive_snapshot_expire`,
  `drive_snapshot_delete`, `drive_snapshot_space`, `drive_schedule_create|update|pause|resume|delete`).
- Writes to a drive fail with "disk quota exceeded" when its snapshot space is full (`snapshot_space_full` on the
  drive). No snapshot is deleted to make room; ask an operator to raise it.

## Host shares

The operator lists host directories in the daemon's configuration; a VM can attach only those, by name:

```yaml
host_shares:
  - name: models
    host_path: /srv/models
    container_path: /models
    read_only: true        # the default; false lets the VM write to /srv/models
    auto_attach: false     # true: every new VM gets it
```

```sh
nexus vm create trainer --image docker.io/library/debian:stable --share models
```

With `allow_subpaths: true` a VM can also attach one directory below a share, as `<share>/<subpath>`. With
`subpaths_only: true` it can attach only those, never the whole share:

```yaml
host_shares:
  - name: accounts
    host_path: /srv/accounts
    container_path: /run/accounts
    subpaths_only: true    # implies allow_subpaths; can't be combined with auto_attach
```

```sh
nexus vm create worker --image docker.io/library/debian:stable --share accounts/team-a
```

This mounts `/srv/accounts/team-a` at `/run/accounts/team-a`. The directory must exist, also at every start; Nexus never
creates it. If it is missing, the API answers 400 with `"code": "share_subpath_not_found"`.

Change the shares of a stopped VM; the next start uses them, and the root filesystem stays:

```sh
nexus vm shares worker                                                  # list, with rw or ro
nexus vm shares worker --add accounts/team-b --remove accounts/team-a   # keep the rest
nexus vm shares worker --set models --set accounts/team-b               # exactly these
nexus vm shares worker --set ""                                         # none
```

`auto_attach` shares always stay. In the API: `PATCH /v1/vms/{id}/shares` with `add` and `remove`, or `PUT` with `shares`.

`nexus vm shares` and `nexus vm get` print `rw` or `ro` and the path in the VM beside each entry (`?` when this node no
longer configures the share). The API's VM output has `shares` (the entries) and `share_mounts`:
`[{"entry": "models", "container_path": "/models", "writable": false}]`, never the host path.

Access:

- A share is read-only unless the operator configured it with `read_only: false`; then the VM can write to the host
  directory.
- `vm:launch` on a VM lets a caller attach every share that isn't restricted, writable ones included.
- **`exec` equals access:** anyone with `vm:exec` on a VM can read, and for a writable share write, what its shares
  expose. `host-share:attach` limits who attaches a share, not who uses a VM that has it.

### Restricted shares

`restricted: true` on a share (not with `auto_attach`) lets only callers that the policy grants `host-share:attach` for
it attach it, plus `*`, `node:admin`, `policy:admin`, `policy:delegate`, the local host and cluster peers. `share_scope` limits a grant to some entries:

```jsonc
{ "principals": ["group:team-a"], "capabilities": ["vm:launch", "host-share:attach"],
  "share_scope": { "shares": ["accounts/team-a", "team-a-cache"] } }
```

- `<share>` covers the share and everything below it; `<share>/<a>` covers `<a>` and below, by path segment
  (`accounts/team-a` doesn't cover `accounts/team-ab`). Without `share_scope` the grant covers every restricted share.
- A whole subpath segment `{subject}` stands for the caller's name: `accounts/{subject}` gives `alice` `accounts/alice`
  and `bob` `accounts/bob`. VM owners are checked by the same name. A name that isn't a valid segment (OIDC persons,
  `oidc:<subject>`) gets nothing from that entry.
- Any policy admin (`policy:admin` or `policy:delegate`) can change rules that grant `host-share:attach`.
- Without a policy with `nexus` rules a restricted share is open to everyone (the daemon logs a warning).
- Create, `PUT`/`PATCH` shares and import check the entries they **add**; a refusal is 403 with
  `"code": "share_not_permitted"`, never naming the host path. Removing a share needs no grant. A migration is checked
  on the destination against the VM's owner.
- **Start check:** every start and rebuild re-checks restricted entries against the VM's owner (subject and policy
  groups only). The daemon setting `host-share-start-check` is `warn` (default: log and start; owner-less VMs are
  exempt) or `enforce` (refuse with `share_not_permitted`; the VM stays stopped until the share is detached or the
  grant restored). A running VM keeps its mounts.
- **Under `enforce`** create, import and `PUT`/`PATCH` shares also check the resulting restricted entries against the
  VM's owner, whoever the caller is, and refuse before anything is stored or mounted. It fails closed: no owner, an
  owner that is `*` or a `group:` name, an ungranted owner, or no policy with `nexus` rules refuses every restricted
  entry; unrestricted and `auto_attach` shares always pass. To clean up a stopped VM holding refused entries, remove
  all of them with `PUT`/`PATCH` (no `host-share:attach` needed); a change that keeps one is refused.

To see what you may attach, run `nexus host-shares` (`GET /v1/host-shares`). It lists every share this node offers
with `rw`/`ro`, its path in the VM, whether it is restricted, and whether you may attach it: `yes`, `no`, or the
`<share>/<subpath>` entries a `share_scope` limits you to. In the API that is `attachable` and `attachable_subpaths`.
It never shows host paths.

Roll out in this order: grant every consumer `host-share:attach` (with a `share_scope`) first, then mark the share
`restricted`, then run with `host-share-start-check: warn` and clear the warnings, then switch to `enforce`.

## Networks

```sh
nexus network create ci --cidr 10.90.0.0/24 --isolation sandbox
nexus vm create job-1 --image docker.io/library/debian:stable --network ci
nexus network policy ci --isolation strict
nexus network list
```

| Isolation | Effect |
|---|---|
| `none` | no restrictions on forwarding |
| `vpc` (default) | separate from other Nexus networks; internet access and firewall rules allowed |
| `strict` | only traffic inside the network and what firewall rules allow; no host, host DNS or internet |
| `sandbox` | public internet plus host DNS and DHCP; no host services, VPN or private address ranges. For untrusted code |

`--rules` takes a JSON array of firewall rules. `nexus network vpn-status` shows the VPN provider.

## Devices

Devices of the node itself are mapped by an operator and attached to a VM:

```sh
nexus device create kvm --host-path /dev/kvm --container-path /dev/kvm --permissions rw
nexus device attach DEVICE_ID --vm web
nexus device detach DEVICE_ID
```

**Remote devices** are attached to a client machine, such as an Android phone, and reach Nexus through a tunnel. They
have no CLI command. Ask for one when creating the VM with `POST /v1/vms`:

```json
{"name": "android-test", "image": "registry.example.com/android:1", "remote_devices": [{"kind": "adb"}]}
```

The VM gets the address in `NEXUS_DEVICE_<KIND>`, here `NEXUS_DEVICE_ADB`. The lease ends with the VM or the tunnel.
404 means no such device is connected, 409 that all are leased. `GET /v1/remote-devices` lists them;
`POST` and `DELETE /v1/remote-devices/{id}/lease` manage standalone leases.

## Health and metrics of the VM service

- `GET /health` returns `{"version", "status", "checks"}`: HTTP 200 when healthy, 218 when degraded, 503 when
  unhealthy.
- The `shm-space` check watches `/dev/shm`, which holds the memory of Kata VMs. If it fills up, running Kata VMs crash.
  With `reclaim_guest_freed_memory = true` in the host's Kata config (Nexus ships none), memory the guest has freed
  returns to the host, so a VM's use follows its guest's use, including guest page cache, rather than growing to its
  declared size. This holds for VMs started after the setting is in place.
- Creating or starting a VM without enough `/dev/shm` or host memory is refused with 503 and
  `"code": "insufficient_capacity"`; other 503s don't have that code. Stop VMs or ask for less memory; don't retry in a
  loop.
- If the operator sets `max-kata-shm-ratio`, the declared memory of Kata VMs tagged `reserve-memory` stays reserved while
  they are stopped, so other VMs can't take it. `do-not-reap` alone only exempts a VM from the reaper and reserves
  nothing. An existing `reserve-memory` VM can start even when the ratio is exceeded,
  as long as `/dev/shm` and host memory have enough free. Creating a new one must fit within the ratio.
- `GET /metrics` is served when the scheduler runs too. It has `nexus_shm_bytes_available`, `nexus_vms_total` (by
  `runtime` and `state`), `nexus_vm_allocated_memory_bytes` (running VMs), `nexus_vm_reserved_memory_bytes` (stopped
  `reserve-memory` VMs, so `allocated + reserved` can be compared with `/dev/shm` times `max-kata-shm-ratio`),
  `nexus_vm_draining` (1 while a stop drains), `nexus_vm_health` and `nexus_vm_restarts_total`, among others.

## In a cluster

With consensus on, each VM is owned by one node. A node refuses to start a VM it doesn't hold (409, `"check": "fenced"`),
migrated VMs keep their owner principal, and import and clone take a hold for the new VM. See the `nexus-cluster` skill.

## When a request is refused

- 403: the policy doesn't grant your identity this action on this VM. See `nexus-jobs` for policies.
- 409: the VM is in the wrong state, usually running or draining, or `check` names the condition (`held`, `fenced`,
  `hold_generation`, `move_open`). Check `nexus vm get` first.

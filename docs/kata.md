# Kata Containers Setup

## Overview

Nexus uses Kata Containers with Firecracker as the production VM runtime.
Each container runs inside a dedicated microVM with its own kernel, providing
hardware-level isolation. The containerd Go client uses `io.containerd.kata.v2`
as the runtime handler — all lifecycle operations (create, start, stop, exec,
delete) work identically to the runc development runtime.

## Installation

Kata 3.x ships as a self-contained tarball under `/opt/kata/`. The containerd
shim must be discoverable in PATH:

```bash
ln -s /opt/kata/bin/containerd-shim-kata-v2 /usr/local/bin/
```

No containerd config changes are needed — containerd v2 auto-discovers shims
by binary name (`containerd-shim-kata-v2` → runtime `io.containerd.kata.v2`).

Use Kata 4.0.0 or later to capture VM output, and install `nexus-vm-logger` with
the daemon. VMs also start without either, but may then have no
[logs](architecture.md#vm-logs).

## Kernel Modules

Kata requires three vhost kernel modules for virtio networking and VM sockets:

| Module | Purpose |
|--------|---------|
| `vhost_net` | Host kernel accelerator for virtio network |
| `vhost_vsock` | Host support for VM sockets (guest ↔ host communication) |
| `vhost` | Core vhost infrastructure (loaded as dependency) |

### Load modules (immediate)

```bash
sudo modprobe vhost_net
sudo modprobe vhost_vsock
```

### Load modules at boot

Create `/etc/modules-load.d/kata.conf`:

```
vhost_net
vhost_vsock
```

### Verify

```bash
lsmod | grep vhost
kata-runtime check
```

`kata-runtime check` should print `System is capable of running Kata Containers`.

## KVM Access

The nexus user must have access to `/dev/kvm`. On Arch Linux this is
typically handled by adding the user to the `kvm` group:

```bash
sudo usermod -aG kvm $USER
```

Verify permissions:

```bash
ls -la /dev/kvm
# Should show crw-rw-rw- or group kvm with rw
```

## Unprivileged Operation

Nexus runs without root. Kata/Firecracker needs:

- `/dev/kvm` access (via group or permissions)
- vhost modules loaded (one-time setup by root)
- containerd socket access (via `containerd` group)

No `CAP_SYS_ADMIN` is needed on the nexus binary for Kata operations —
containerd and the Kata shim handle VM creation via their own privileges.

## Verification

```bash
# Check Kata installation
kata-runtime --version
kata-runtime check

# Test through Nexus (with daemon running)
curl -X POST http://127.0.0.1:9600/v1/vms \
  -d '{"name":"kata-test","role":"agent","runtime":"io.containerd.kata.v2"}'
curl -X POST http://127.0.0.1:9600/v1/vms/<id>/start
curl -X POST http://127.0.0.1:9600/v1/vms/<id>/exec \
  -d '{"cmd":["uname","-r"]}'
# Should return Kata's guest kernel (e.g. 6.18.12), not the host kernel
```

## Offline isolated executor (`ISOLATION_PROFILE_KATA_OFFLINE`)

Isolated evaluation jobs run in an ephemeral Kata microVM with no network
(`network: none`, loopback only in the guest), no guest data channel
(`channel_mode = NONE`) and no shared host surface: host shares, host volumes,
shared caches, device classes (`gpu`, `npu`, `rdma`, CDI), remote devices and
persistent workspaces are refused. Only QEMU/KVM is accepted. Any other VMM is
refused, and nothing ever falls back to `runc`, Podman or host steps.

Isolated capability probing and advertisement stay off by default. They are an
explicit opt-in.

### Durable sequence

Every step below is one `BEGIN IMMEDIATE` SQLite transaction on the isolated
job record (`isolated_jobs`). Steps marked *(live)* happen on the host between
transactions.

1. **Claim (Gate 2):** `pending -> running`, only for an admitted attempt with
   no cancel requested.
2. **Sandbox generation:** a unique per-step `sandbox_generation`
   (`^[a-z0-9][a-z0-9-]{0,62}$`) is persisted before any OS or containerd
   resource is created for the step. A generation is never reused, in the
   same job or any other.
3. *(live)* **Sandbox:** a child network namespace with
   `net.vsock.ns_mode = local` and `net.vsock.g2h_fallback = 0` (the host root
   namespace is never changed). Kata starts in that namespace, and a pinned,
   host-owned gate binary runs in the sandbox instead of the image entrypoint.
   Only stdin, stdout and stderr cross the microVM boundary, so the gate
   writes the guest's kernel, interfaces and routes to stdout as one framed,
   size-bounded report, then waits for `RELEASE <token>` on stdin. EOF, a
   broken pipe, a timeout or a malformed or wrong token make the gate exit
   125 without running anything. Before running the workload the gate points
   stdin at `/dev/null` and removes the token from the environment, so the
   workload never sees either. The gate (`nexus-isolated-gate`) is a static
   binary built alongside the daemon.
4. *(live)* **Verification:** the containerd shim, a QEMU child process with
   active KVM VM and vCPU descriptors, shim and VMM in the child namespace, no
   foreign vsock descriptors, `virtiofsd` in a private namespace with a
   read-only export, a guest with only loopback (IPv4 and IPv6 routes) and a
   distinct guest kernel, and no guest data vsock listener.
5. **Evidence:** the observed evidence is appended to the job's evidence. It is
   append-only. Earlier steps' evidence is never dropped or changed, including
   when the output receipt is recorded.
6. **Release fence:** `workload_released = 1` commits only if the job is still
   `running`, `PASSED` evidence for this generation is already persisted, the
   generation is the live one, no cancel was requested, no final
   success was committed and the live policy allows it. Only after this commit
   does the host send the release token. From then on the attempt *may have
   run* (`failed_pre_execution = false`), even if the token never arrived.
7. **Final success intent:** the final step's outputs are archived to a durable
   staging area outside the scratch root (`<state>/isolated-staged/<job>/<generation>.tar`,
   written atomically and synced). Before they are uploaded, `final_succeeded = 1`
   is recorded with a stable `sink_key` and the expected output digest (a
   lowercase hex SHA-256). The commit needs the final step's own generation to be
   the live, released sandbox with persisted `PASSED` evidence; once committed the
   job can only finish `done`. A
   committed final success beats a late cancel: the cancel is answered
   `ALREADY_COMPLETED`.
8. **Receipt and finish:** the verified output receipt (its digest must match
   the committed digest) is recorded once and never replaced, then the job
   finishes `done` and the staged archive is deleted.

The step plan is checked before anything is launched: at least one step, and
exactly the last step is final. Quarantine is checked inside the admission,
claim, sandbox-begin and release transactions, independently of the caller's
policy. A cancel for a running job interrupts its active execution at once,
killing the sandbox even while it blocks on launch, report or wait.

When verification or the fence fails, the workload is never released. The
sandbox is torn down and verified, and the job finishes `failed` or
`cancelled`.

### Teardown verification and quarantine

Teardown is verified independently, not trusted from "delete returned nil".
All six checks must pass:

1. the containerd task, container and snapshot return not-found;
2. the shim, VMM and `virtiofsd` processes are gone (matched by start time);
3. the child namespace's bind mount is unmounted and its path is absent;
4. listeners are closed and grants revoked;
5. the scratch directory is removed;
6. the host root vsock sysctls are unchanged.

Listener closure (check 4) is never inferred from closed stdio or a missing
namespace path. After the task is deleted, and before the child namespace's
handle is closed and its bind mount removed, teardown dumps the vsock sockets
of the namespace: through the retained handle, or after a restart through the
bind mount while it still exists. Only a dump that observed no sockets passes.
Each generation also has a small durable state record outside the scratch root
(`<state>/isolated-netns-state/<generation>.json`, written atomically and
synced): `allocated` is written before the namespace is created, and
`verified_closed` after a dump observed no sockets, before the namespace is
removed. When a later teardown finds the namespace already gone, it passes only
on a `verified_closed` record, or when no record, container, task or process of
the generation exists (the namespace was never created). An `allocated` record
with a missing path, or a sandbox without any record, fails closed.

If any check fails, the job records `cleanup_status = failed`. A committed,
receipted success still finishes `done`, so the head never reruns it. While any
isolated job has a failed cleanup, or orphan cleanup failed at startup, the node
is quarantined: isolated admission (Gate 1) and start (Gate 2) are refused and
no isolated capability is advertised. Only a later independent verification
lifts the quarantine. It moves `cleanup_status` from `failed` to `verified` and
never touches the terminal state, evidence or receipt.

A failed step-to-step teardown also quarantines the node and fails the job. A
cancel while the workload runs kills it (listeners and streams are revoked
first) and finishes the job `cancelled`. A failed upload tears the runtime
resources down at once (keeping the staged archive) and leaves the job
`running` with its final success intent committed; the next start finishes it.

### Restart reconciliation

The daemon reconciles offline isolated jobs before any worker starts or any
isolated capability is advertised. A daemon without an isolated sandbox
backend starts normally when there is nothing to reconcile. If any isolated
job is left to reconcile, the daemon quarantines isolated work. Reconciliation
covers:

- a finished job with a failed cleanup gets teardown and verification again;
- a `running` job with a committed final success finishes `done`: an already
  recorded receipt is reused; otherwise the sink is asked for `(sink_key, digest)`,
  and only on an authoritative absence is the staged archive rehashed against the
  digest and uploaded again under the same key. A sink error keeps the job
  `running` and the staged archive intact for the next start. When the
  sandbox teardown is verified, a sink outage alone does not quarantine the
  node; an unverified teardown does;
- any other `running` job has an unknown outcome. It is torn down, verified and
  finished `failed` with `daemon_restarted` (`failed_pre_execution = false`).
  It is never reset to `pending`;
- orphaned isolated containers, child namespace mounts and scratch directories
  are removed. Any failure quarantines the node;
- staged output archives are kept only for `running` jobs with a committed final
  success. Interrupted temporary files and every other archive (abandoned before
  commit, or left after `done`) are removed. A staging cleanup error quarantines
  the node and is retried on the next start;
- child namespace state records are kept only for `running` jobs (so a
  `verified_closed` record still proves the closed namespace of a committed
  success awaiting its upload) and for jobs whose cleanup failed. Interrupted
  temporary files and every other record are removed. A cleanup error
  quarantines the node and is retried on the next start.

A persisted receipt is reused only when its digest equals the committed output
digest; otherwise the job stays `running`, its staged archive is kept and the
node is quarantined. A job begun by the executor never adopts evidence or a
receipt already written by another writer.

### Host backend

The host backend creates, for each step, a fresh child network namespace `C`
as `<netns root>/<sandbox_generation>` (see
[Privileged helpers](#privileged-helpers) for the root). It is made from a
disposable parent with `child_ns_mode = local`; `net.vsock.ns_mode = local` is
verified and `net.vsock.g2h_fallback = 0` is set and verified inside `C` only.
The host root namespace is left at `{global, global, 1}`. The backend also
creates a `0700` scratch directory per generation.

The sandbox is started through the wrapped `io.containerd.kata-isolated.v2`
runtime handler, which joins `C` before the shim starts. Containers carry the
labels `nexus.isolated=true`, `nexus.member_job_id`, `nexus.attempt`,
`nexus.step` and `nexus.sandbox_generation`. Each container gets no CNI
network, no OCI hooks, `no_new_privileges` and two mounts: the pinned
`nexus-isolated-gate` binary, read-only, at `/.nexus/nexus-isolated-gate` (from
the read-only host mount `<netns root>/<sandbox_generation>.gate`), and
the generation's output directory at `/out` (`nosuid,nodev,noexec`). On the host
that directory has mode `0733`, so a workload that does not run as root in the
guest can create files in it but not list it. Its parents, the generation's
scratch directory and the scratch root, are `0700`, so no other host user can
reach it. Such a workload should write flat files directly under `/out` and make
them readable to all (`0644`, set explicitly because a umask can narrow it): the
daemon must be able to read them for the archive and remove them. The gate is
the process argv. The image entrypoint is never used. The process environment is
a minimal `PATH` plus the gate token; nothing is inherited from the image
configuration.

The gate writes its framed guest report (kernel, interfaces, IPv4 and IPv6
routes) on stdout. It then waits on stdin for `RELEASE <token>`. EOF, a broken
pipe, a timeout or a wrong token makes it exit `125` without running anything.

The host verifies the shim executable from containerd's `shim.pid`, a QEMU VMM
with active `kvm-vm` and `kvm-vcpu` descriptors, shim and VMM in `C`, no
foreign vsock descriptors, `virtiofsd` in a private namespace with the expected
split read-only exports, a loopback-only guest and no host listener in `C`.
Only then is the evidence entry persisted and the release fence taken.

Beneath that read-only export, `virtiofsd` must have exactly three mounts, each
once. What each must be is derived on the host, never read from the mounts
themselves:

| Mount | Must be |
|---|---|
| `/passthrough/<container id>/rootfs` | an overlay of exactly the upper, work and ordered lower snapshots that containerd's metadata gives for the container |
| `/passthrough/sandbox-<8 hex digits>-nexus-isolated-gate` | a read-only mount of the pinned gate, with no writable mount that reaches it |
| `/passthrough/sandbox-<8 hex digits>-out` | a writable mount of the output directory this generation created |

Kata does not apply a container mount's `ro` to `virtiofsd`'s own view. Nexus
therefore gives it a host mount of the gate that is read-only before anything is
started. If the mount is writable in `virtiofsd` all the same, verification
fails and the workload is never released.

After the final step, the output directory is archived as a deterministic tar
(sorted names, zeroed times and owners). The SHA-256 of that archive is the
committed digest. Teardown records the shim, VMM and `virtiofsd` start times
during verification and checks them again afterwards.

Teardown does not need the launching process's memory. After a restart, and for
orphans, it derives the child namespace path from the generation, reads the
shim's pid from containerd's `shim.pid` and records the shim and every
descendant with its start time before deleting the task. It also scans every
process for a command line still naming the container id or the namespace
path, so a generation whose processes were never recorded (no task started, or
the shim already gone) is still verified rather than assumed clean.

The daemon wires this backend into startup reconciliation whenever the
containerd runtime is available. It needs no Kata configuration for teardown
and orphan cleanup. Launching refuses unless the handler's explicit Kata
configuration is QEMU-only (see [Isolated runtime setup](#isolated-runtime-setup)). Uploads and upload reconciliation fail closed until an output sink
is bound.

### Isolated runtime setup

A member that runs isolated jobs needs, besides Kata:

| File | Place |
|------|-------|
| `nexus-isolated-gate` (`0755 root:root`) | next to the `nexus` binary and the two helpers below |
| `containerd-shim-kata-isolated-v2` (`0755`) | a directory in the `PATH` of both containerd and the daemon, such as `/usr/bin` |
| `nexus-isolated-netns` (`0750 root:nexus`, `cap_sys_admin,cap_net_admin+ep`) | next to the `nexus` binary; only for a daemon that is not root |
| `nexus-isolated-verify` (`0750 root:nexus`, `cap_sys_ptrace+ep`) | the same |
| Kata's Rust shim | `/opt/kata/runtime-rs/bin/containerd-shim-kata-v2` |
| the QEMU-only Kata configuration | `/etc/nexus/kata-isolated/configuration.toml` |

The `nexus-virt` package installs the first four, with owner, mode and
capabilities. The release archive has them too, and its notes show how to
install them. The configuration is yours to create.

**Kata configuration.** Kata's own shims fall back to a default file when no
path is given. The isolated runtime never does: it uses exactly
`/etc/nexus/kata-isolated/configuration.toml` (and `config.d` next to it).
Both the daemon and the isolated shim refuse when that file is missing or does
not parse, when it has any `[hypervisor.*]` table other than
`[hypervisor.qemu]`, or when `hypervisor_name` in `[runtime]` is not `qemu`.
Start from Kata's QEMU file:

```bash
sudo install -d -m 0755 /etc/nexus/kata-isolated
sudo install -m 0644 \
  /opt/kata/share/defaults/kata-containers/runtime-rs/configuration-qemu-runtime-rs.toml \
  /etc/nexus/kata-isolated/configuration.toml
```

The file must be a copy, not a symlink: Kata reads `config.d` next to the real
file. The daemon's user must be able to read it, so check `/etc/nexus` too.

**containerd.** containerd v2 finds the shim by its name
(`io.containerd.kata-isolated.v2` is `containerd-shim-kata-isolated-v2`), and
the daemon names the configuration in each container's runtime options and in
its `io.katacontainers.config_path` annotation. So containerd needs no
configuration. To also start sandboxes through CRI with this handler, name the
same file there:

```toml
# /etc/containerd/config.toml (version = 3)
[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.kata-isolated]
  runtime_type = 'io.containerd.kata-isolated.v2'
  [plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.kata-isolated.options]
    ConfigPath = '/etc/nexus/kata-isolated/configuration.toml'
```

The shim still refuses a sandbox whose bundle has no such annotation or no
verified child network namespace, so ordinary CRI pods do not start with it.

**What the shim does.** On `start` it reads the bundle's `config.json` and
requires a network namespace directly beneath one of the
[netns roots](#privileged-helpers), named after a sandbox generation. That must
be a namespace file, not a symlink, in a directory of mode `0700` that belongs
to root or to a member of group `nexus` (in `/run/user/<uid>`, to that user).
The namespace itself must be isolated
(`ns_mode = local`, `g2h_fallback = 0`, loopback only). It then checks the Kata
configuration named in the annotation, unsets `KATA_CONF_FILE`, joins the
namespace and execs Kata's shim, which keeps the arguments, stdin, stdout and
stderr. Anything else is an error, and nothing starts. `delete` checks only that
the annotation names a clean absolute path, because the file may already be gone.

Kata 4.5.0 and later refuse a `KATA_CONF_FILE` that is not one of Kata's own
files, so the shim removes the variable even if containerd's environment has it.
Kata then reads the path from the runtime options (`ConfigPath`), which the
daemon always sets to the same file as the annotation. Kata does not read the
annotation: a CRI handler without `ConfigPath` would use Kata's default file.

**Image user.** An isolated step's image must have a numeric `USER` (`UID` or
`UID:GID`; the GID defaults to 0). An image with a name or no `USER` is refused:
resolving a name means mounting the image, which a daemon that is not root
cannot do.

**Teardown.** Kata's `virtiofsd` may still be exiting when containerd reports the
sandbox deleted, so the daemon checks for up to 5 seconds that its processes are
gone. If any is left then, the node is quarantined.

### Privileged helpers

A daemon that runs as root does every step itself. Any other daemon (the
dedicated `nexus` account or a personal install) holds no capability and runs
two helpers. Both run only for root and group `nexus`:

| Helper | Capabilities | Operations |
|---|---|---|
| `nexus-isolated-netns` | `cap_sys_admin`, `cap_net_admin` | `create`, `gate`, `teardown`, `list`, `inspect <generation>`, `listen <generation> <port>` |
| `nexus-isolated-verify` | `cap_sys_ptrace` | `verify-live`, `verify-teardown` (one JSON request on stdin) |

Neither has a DAC capability, and no binary has both `cap_sys_admin` and
`cap_sys_ptrace`. They take a sandbox
generation, never a path, a pid or a command: they derive the namespace path,
the container id and the shim from it. The daemon keeps policy, release, the
inference proxy, grants, output archives and cleanup.

- `gate` mounts the `nexus-isolated-gate` installed next to the helper
  read-only at `<netns root>/<generation>.gate`; `teardown` removes it. The file
  must belong to root and be writable by no one else, and must be the same file
  as the one next to the daemon.
- `verify-live` compares the gate with the one installed next to that helper. It
  gets the output directory as an open descriptor and the rootfs as snapshot
  ids, never as paths.
- `listen` binds one `AF_VSOCK` listener (port 1025 or higher) in the child
  namespace and passes it to the daemon with `SCM_RIGHTS`. The daemon asks only
  for a `KATA_INFERENCE` sandbox. It refuses a truncated message or any number of
  descriptors other than one, and compares the socket's family, state, port and
  inode with the sockets of the child namespace.
- `verify-live` returns the pid and start time of the shim, VMM and
  `virtiofsd`. The channel is bound to exactly that VMM, and teardown must find
  exactly those processes gone. A missing or changed identity fails the job.
- A process that opens and closes descriptors while `verify-live` lists them is
  scanned again, up to three times. If no scan is complete, the job fails.
- If a helper fails before the release, the workload never starts. If one fails
  during teardown, the node is quarantined.

**Netns root.** The daemon and the helper accept only these directories, owned by
the daemon's user with mode `0700`:

| Daemon | Root |
|---|---|
| root, or the owner of that directory (the `nexus` account; created by `dist/nexus.tmpfiles`) | `/run/nexus/netns/isolated` |
| any other user | `/run/user/<uid>/nexus/netns/isolated` |
| `--isolated-netns-root DIR` | one of the above, or a `netns DIR` entry of `/etc/nexus/helper-roots` (or `isolated` beneath one) |

**Host requirements** for every isolated member:

- Linux 5.12 or newer, for a mount that is read-only from the start.
- containerd's `overlayfs` snapshotter with its default root,
  `/var/lib/containerd`. The rootfs layers are verified only there.

**Host requirements** for a daemon that is not root:

- The daemon runs in the host's initial user namespace. `nexus-isolated-netns`
  makes the child namespace there, so only a process with `cap_sys_admin` on the
  host can enter it, and refuses a namespace that any other user namespace owns.
  It needs `cap_net_admin` to write the `net.vsock.*` sysctls of the namespaces
  it makes. It never writes the host's, and checks that they are unchanged.
- `kernel.yama.ptrace_scope` below 3: `nexus-isolated-verify` inspects the
  descriptors of root's shim, VMM and `virtiofsd`.
- The `vhost_vsock` module, for `KATA_INFERENCE`.
- Access to the containerd socket, as for any Nexus daemon.

**A second daemon on the same host,** such as a standalone test member, needs its
own root, so that it never removes another daemon's namespaces as orphans. Run it
as another user, or list a directory for it (`netns /run/nexus-test/netns` in
`/etc/nexus/helper-roots`), create that directory with mode `0700` for its user,
and start it with:

```bash
nexus daemon --isolated-netns-root /run/nexus-test/netns \
  --isolated-netns-helper /opt/nexus-test/bin/nexus-isolated-netns \
  --isolated-verify-helper /opt/nexus-test/bin/nexus-isolated-verify
```

The helper flags default to the binaries next to `nexus`, then those in `PATH`.
Give such a member its own state directory and containerd namespace as well.

### Check the Kata configuration in use

Kata's shim logs the path it uses. After the first sandbox:

```bash
containerd-shim-kata-isolated-v2 --version     # prints "... (Rust) ..."
journalctl -u containerd --since -10min | grep 'get config path'
```

Each line of an isolated sandbox must show
`get config path "/etc/nexus/kata-isolated/configuration.toml"`. A line with
`get config path ""` means a shim fell back to Kata's default file: check that it
belongs to an ordinary `io.containerd.kata.v2` VM.

## Inference channel (`ISOLATION_PROFILE_KATA_INFERENCE`)

`KATA_INFERENCE` is `KATA_OFFLINE` plus exactly one host `AF_VSOCK` channel to
one allowlisted inference endpoint (`channel_mode = SINGLE_ENDPOINT`). It is
opt-in: isolated capability probing and advertisement stay off by default, and
`KATA_OFFLINE` never gets a channel (`channel_mode = NONE`, zero guest data
listeners, no `NEXUS_VSOCK_*` variables). An offline job that names an
`inference_endpoint` is refused.

### Bootstrap ceilings

The host bootstrap config declares ceilings only (`scheduler.isolated.inference_endpoints.<name>`). The API can never loosen
them, and a job spec names only the allowlist key (`isolation.inference_endpoint`),
never a URL, host or port.

```yaml
scheduler:
  isolated:
    inference_endpoints:
      local:
        origin: https://inference.example:8443  # exact https origin, no path
        ca_file: /etc/nexus/inference-ca.pem    # pinned CA; system roots are not used
        auth_env: INFERENCE_UPSTREAM_TOKEN      # host-side credential source
        route: /v1/chat/completions             # the single exact POST route
        models: [model-a]
        max_tokens: 4096                        # per request
        max_requests: 200                       # per grant
        max_token_budget: 400000                # per grant
        max_concurrency: 2
        max_request_bytes: 1048576
        idle_timeout: 60s
        total_timeout: 10m
```

An invalid entry fails config load. Each endpoint names exactly one `route`:
`/v1/chat/completions`
or `/v1/responses` (a grant takes that route, never a silent choice); prefixes, `GET /v1/models` and `/v1/completions` are never
allowed.

### Durable grants

Each claimed `(sandbox_generation, member_job_id, attempt)` gets one durable
grant in `isolated_channel_grants` within the ceiling: endpoint, one exact
route, model set, per-request token cap, request and token budgets,
concurrency and `state = active|revoked`. The grant is checked at admission
(Gate 1), at start (Gate 2) and on every accepted connection and request. It
must name the member's current attempt and the live, uncancelled generation;
it refuses use after final success, refuses admission/start while isolated
work is quarantined, and refuses every request until the release fence has
committed `workload_released = 1` for that exact generation. Exhausting a
budget revokes it durably. Startup reconciliation revokes every grant still
active from a prior daemon lifetime.

### Lifecycle

1. The launcher selects a port `>= 1025` (port `1024` is reserved for Kata
   control) and binds the listener synchronously inside the child network
   namespace before the sandbox starts. A bind failure aborts the launch.
2. The step gets only `NEXUS_VSOCK_HOST_CID=2` and
   `NEXUS_VSOCK_INFERENCE_PORT=<port>`. No URL, credential or product variable
   enters the guest; the trusted job launcher formats its own client URL, for
   example `vsock://${NEXUS_VSOCK_HOST_CID}:${NEXUS_VSOCK_INFERENCE_PORT}/v1`.
   The launcher handoff contract (`domain.LauncherClientEnv`): check
   `NEXUS_VSOCK_HOST_CID` is `2` and `NEXUS_VSOCK_INFERENCE_PORT` is `>= 1025`,
   set `<CLIENT>_OPENAI_BASE_URL=vsock://2:<port>/v1` and a positive
   `<CLIENT>_MAX_OUTPUT_TOKENS` no larger than the grant's `max_tokens`, then
   unset both `NEXUS_VSOCK_*` variables before exec, so a guest check that
   refuses any `NEXUS_*` variable still holds.
3. The prepared listener is unbound and denies everything. Verification
   observes the live guest CID and VMM and binds the channel to them; any
   other peer CID, or a dead VMM, is refused. The verifier accepts exactly one
   host vsock listener in the child namespace, on the selected port.
4. Evidence records `channel_mode = SINGLE_ENDPOINT` and
   `enforced_inference_endpoint` before the release fence.
5. On revocation, exhaustion, cancel, timeout, step exit or daemon shutdown
   the grant is revoked durably, the listener closed, in-flight upstream
   requests cancelled and every open stream closed, all before the Kata task
   is killed. Teardown treats a channel that is not revoked or still has open
   streams as an open listener.

### Request enforcement

Raw HTTP/1.1 only, `Host: vsock.local` only, origin-form URI equal to the
grant's route, `POST` only. The body must be exactly one JSON object within
`max_request_bytes`, with no duplicate keys at any level and no trailing bytes;
the canonical re-encoding is what goes upstream. The model must be in both the
grant and the ceiling. The token cap is route specific and required:
`max_tokens` or `max_completion_tokens` on `/v1/chat/completions`,
`max_output_tokens` on `/v1/responses`; any other token cap field is refused.
Chat completions take exactly one of `max_tokens` and `max_completion_tokens`,
and `n`, if present, must be `1`.

Each route has a strict positive allowlist of top-level and nested keys; any
other key is refused and only validated content is re-encoded upstream.
Images are inline `data:image/` URIs only (no remote URLs, `file_id` or
`input_file`). Tools are inline `function` tools only; provider-executed tools
(`web_search`, `file_search`, `code_interpreter`, `mcp`, ...) are refused.
Opaque `extra_content` is refused. On `/v1/responses`, `store` is required
and must be literal `false` (missing, `null` or `true` is refused); replayed
items carry no `id` and reasoning items no `encrypted_content`; and `background`, `previous_response_id`, `conversation`, `include`,
`metadata`, `user`, `prompt` and `service_tier` are refused. Replayed
assistant, reasoning and tool items are checked by the same rules as fresh
input.

The whole exchange is bounded: simultaneous connections are capped, the
total deadline starts before the body is read, and idle and total deadlines
apply to every guest read and write, so a stalled body or a stalled reader
frees its slot. Revocation closes the listener and every guest connection,
cancels upstream requests, closes idle upstream connections and waits for
in-flight handlers to drain.
Concurrency is limited to the smaller of the grant and the ceiling. The
upstream request carries only an explicit header allowlist (`Content-Type`,
`Accept`) plus the host-side `Authorization`; the upstream CA and origin are
pinned and redirects are refused.

## Trusted fixture harness

The harness is the only way isolated jobs are advertised, submitted and
executed. It is off by default: with no `trusted_fixture_harness` section no
isolated capability is probed or advertised, no isolated loop runs, and
`POST /v1/jobs` with `isolation` is refused. It never falls back to an
ordinary job.

```yaml
scheduler:
  isolated:
    trusted_fixture_harness:
      enabled: true
      allowed_submitters: [apikey:fixture-runner]  # who a head accepts jobs from
      allowed_discovery_peers: [head-a]            # who a member advertises to
      fixtures:
        unit:
          profile: kata_offline
          image: registry.example/fixture@sha256:<64 hex>
          steps:
            - {name: build, tool: make, argv: [make]}
            - {name: test, tool: make, argv: [make, test]}
        eval:
          profile: kata_inference
          inference_endpoint: local                # a configured ceiling
          image: registry.example/eval@sha256:<64 hex>
          steps:
            - {name: eval, tool: eval, argv: [eval, --n, "1"]}
```

Configure the same fixtures on the static head and on its members.
`enabled: true` alone fails config load: submitters, discovery peers and
fixtures must all be non-empty and every image digest-pinned. Load also refuses
`cluster.role: auto`, two fixtures with the same isolation, tools and arguments,
and a fixture that pins `env`, `workdir` or `inputs`, which the isolated
executor cannot honor.

### What a job may contain

A job must match one fixture verbatim: the same isolation and the same ordered
steps, each with the exact `tool` and `args`. A step may leave out `name` and
`image`; if present they must equal the fixture's. The only top-level keys are
`id`, `isolation`, `steps`, `network`, `owner`, `labels` and `notes`; any other
key, including `source_commit`, `guards`, `start_after` and `output_sink`, is
refused. The match is made at head submit, at member admission (also for a peer
that calls `/v1/cluster/placements/v2/isolated` directly) and again at member
start. What starts is the fixture's own plan, never values copied from the job.

```json
{"id": "unit-1", "isolation": {"profile": "ISOLATION_PROFILE_KATA_OFFLINE"},
 "steps": [{"tool": "make", "args": ["make"]}, {"tool": "make", "args": ["make", "test"]}]}
```

### Execution

- The static head keeps the job in its own isolated storage (no Raft writes)
  and offers it to its members over the v2 placement routes. A job that no
  member can take for 2 minutes, or that members refuse 5 times in one
  generation, fails with `isolation_unavailable`.
- A member runs its admitted jobs one at a time, each for at most 1 hour. It
  neither admits, starts nor advertises isolated work until startup
  reconciliation has run, nor while it is quarantined.
- Outputs are kept on the member under `<state>/isolated-outputs`. The receipt
  names the object and its digest.

### Following a job

`job.finished` carries the submitted job id, but no receipt or evidence, and a
redacted error. Delivery is at least once and a requeued job sends one event
per generation, so a delayed event may describe an earlier generation. Treat it
as a trigger only, and read `GET /v1/jobs/{id}` as the recorded submitter for
the authoritative state, receipt and isolation evidence. The job reads
`pending` until it ends.

### Cancelling a job

`POST /v1/jobs/{id}/cancel` on the head cancels an isolated job. The caller must
be one who may read it: the recorded submitter or `node:admin`. Forwarded
requests get `403`. The answer is the job, as `GET /v1/jobs/{id}` returns it.

The head stores the cancel first and then sends it to the member. The member
revokes the inference grant, closes the listener and every open stream, and only
then kills the sandbox. If the member cannot be reached, the head sends the
cancel again until the attempt has ended. The job then reads `cancelled` and one
`job.finished` is sent. A job whose final step already succeeded finishes
`done`. A finished job, and a member's own attempt id, get `409`.

### Testing with two processes

This runs a static head and one member as separate daemons. The member needs KVM
and the [isolated runtime setup](#isolated-runtime-setup); the head needs
neither. They can share a machine if each has its own configuration, state
directory, database and listen address.

1. Give each daemon a peer certificate from the same CA. The head's identity
   must be its machine name, which is what the member lists in
   `allowed_discovery_peers`. The v2 placement routes refuse peers without one.
2. Set `cluster.role: head` on the head, with the member in `cluster.members`,
   whose URL is in `peers.list`, and `cluster.role: member` on the member.
   `role: auto` is refused.
3. Put the same `isolated.trusted_fixture_harness` section on both, and the
   `isolated.inference_endpoints` ceiling for an inference fixture on both too.
   The credential named by `auth_env` is needed on the member only.
4. Pull the fixture's image, by digest, into the member's containerd namespace.
   The member never pulls it itself.
5. Start the member, then the head. Each logs
   `isolated trusted fixture harness enabled`.
6. Submit a fixture job to the head as an allowed submitter, and read it back:

   ```bash
   curl -X POST "$HEAD/v1/jobs" -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
     -d '{"id":"unit-1","isolation":{"profile":"ISOLATION_PROFILE_KATA_OFFLINE"},
          "steps":[{"tool":"make","args":["make"]},{"tool":"make","args":["make","test"]}]}'
   curl "$HEAD/v1/jobs/unit-1" -H "Authorization: Bearer $KEY"
   ```

7. On the member, check the shim's `get config path` log lines as above.
8. To test a live cancel, submit an inference fixture that streams, wait until
   the stream is open, and cancel it:

   ```bash
   curl -X POST "$HEAD/v1/jobs/eval-1/cancel" -H "Authorization: Bearer $KEY"
   ```

   The stream ends at once and the job reads `cancelled`.

A job that fails with `isolation_unavailable` found no member that advertises the
capability: check the gate, the shim, the Kata configuration and the member's log.

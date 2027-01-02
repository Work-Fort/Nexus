# Nexus

HTTP service for managing agent and service VMs via containerd, and a cluster
job scheduler. Designed to run as an unprivileged systemd user service.

## Quick Start

```bash
mise run build          # build/nexus, with the scheduler's web page inside
build/nexus daemon
```

`nexus daemon` runs two services in one process, each on its own listener:

| Half | Listens on | Turned on by |
|------|------------|--------------|
| VM service | `listen`, default `127.0.0.1:9600` | `vm-enabled` (default `true`) |
| Scheduler | `scheduler.listen`, default `127.0.0.1:8377` | `scheduler.enabled` (default `false`) |

Both are configured in one file, `~/.config/nexus/config.yaml`: the VM
service's keys at the top level (environment: `NEXUS_` plus the key, such as
`NEXUS_DB`), the scheduler's under `scheduler:` (environment:
`NEXUS_SCHEDULER__` plus the key, with `__` between levels). See
`nexus daemon --help` for the VM service's flags. One user unit,
`dist/nexus.service`, runs the daemon.

### Checks as a cloud job

`mise run ci:job` runs the checks that need no real machine (vet, lint, race unit
tests with the PostgreSQL suites, the scheduler web checks) in the public
`ghcr.io/work-fort/nexus-build` image. See `images/nexus-build/README.md`.

### Guides for agents

The binary has short usage guides built in, for agents and people. They need no
daemon or configuration:

```bash
nexus skills list              # name and description, tab-separated; --json for JSON
nexus skills show nexus-vms    # print one as Markdown
```

They are `nexus-cli` (connecting), `nexus-vms` (VMs, drives, shares, holds),
`nexus-jobs` (jobs, builds, cloud pools, policy) and `nexus-cluster` (peers,
Raft and the witness, node control, VM ownership, replication and tiering).

## Scheduler

The scheduler is a job queue and multi-machine scheduler with memory claims,
inference engines, builds, disk tiering and a link-aware cluster. Its commands
are `nexus` subcommands (`nexus add`, `nexus status`, `nexus mcp`,
`nexus config check`, ...). Its spec, configuration and operation are in
[scheduler/README.md](scheduler/README.md). A machine that runs only the
scheduler (no containerd or Kata) sets:

```yaml
vm-enabled: false
scheduler:
  enabled: true
  # ... see scheduler/README.md, or run "nexus config init"
```

Jobs carry optional `labels`, and the scheduler pushes job events (submitted,
started, step finished, artifacts ready, finished) to receivers subscribed with
`nexus admin webhooks add`, signed per [Standard Webhooks](https://www.standardwebhooks.com):
see "Webhooks" in [scheduler/README.md](scheduler/README.md).

`GET /metrics` on the scheduler's listener serves its Prometheus series
(`nexus_` prefix). With the VM service enabled as well, they include the
[health and restarts of VMs](#health-checks). The VM service on its own serves no
`/metrics`; `GET /v1/prometheus/targets` on its listener lists the VMs'
node_exporter targets.

In a cluster with consensus, upgrade every node (witness included) to the
release that adds VM ownership records together, and don't roll back below it
afterwards: see "Upgrading a cluster to ownership records" in
[docs/vm-mobility-design.md](docs/vm-mobility-design.md).

### Broker-only node

A cloud broker (a node with `cloud.accounts`) can run on a small always-on
machine that runs no workloads of its own: it only brokers the cloud pools of
its accounts (`cloud:<pool>` steps). Set `scheduler.local_workloads: false`:

```yaml
vm-enabled: false
scheduler:
  enabled: true
  local_workloads: false
  results_root: /var/lib/nexus/results   # cloud step outputs are collected here
  ntfy: {topic: <topic>}
  cloud:
    accounts:
      main: {provider: aws, region: <region>, credentials_file: <path>}
  cluster:
    consensus:
      enabled: true
      node_id: broker
      role: non_voter          # any role works
      # peers or join: as on the other nodes
```

With `local_workloads: false` the node runs no VMs, engines, builds, step tools
or service containers:

- it carries the `no-local-workloads` taint, which no toleration matches:
  placement never picks it for local work (a job waits with the reason
  `local work refused on a node without local workloads`), only for cloud jobs;
- every local launch on it is refused (the runtime router and the step runner
  return `this node runs no local workloads`), so a job submitted to it
  directly fails rather than running there;
- it manages no model server unless told to (`baseline.manage` defaults to
  false; `baseline.manage: true` and `rdma.enabled: true` are refused), so no
  `server` block, unit hash or tools are needed; shared engine and build-profile
  definitions are accepted and never run on it;
- as a cloud broker it needs no metadata block (nothing local could reach the
  instance metadata service), so it starts without the VM service and
  `config check` reports the block as not required.

`vm-enabled: true` together with `local_workloads: false` is refused. On the
host the node needs only the `nexus` binary: no containerd, CNI plugins, btrfs,
Kata or the `nexus-nft` helper. A broker that allows local workloads
(the default) still needs the VM service and its metadata block.

#### Stateless broker

`scheduler.stateless: true` makes a broker-only node write nothing to its disk,
temporary files included. Its state is in PostgreSQL, and the logs, outputs and
spans of its jobs are in the pools' object storage, so any machine with the same
configuration can take over:

```yaml
vm-enabled: false
scheduler:
  enabled: true
  stateless: true
  local_workloads: false
  db: postgres://<user>@<host>/<database>
  outputs: {serve: true}
  ntfy: {topic: <topic>}
  cloud:
    accounts:
      main: {provider: aws, region: <region>, credentials_file: <path>}
```

`local_workloads: false` alone does not turn it on. Options that need the disk
(a SQLite database, `results_root`, `builds.workspace_root`, consensus, the VM
service and others) are refused at start, before any file is opened, and so is
`--log-output file` or `both`: a stateless broker logs to standard error. See
"Stateless cloud brokers" in [scheduler/README.md](scheduler/README.md).

### Upgrading the daemon

After installing a new version, restart the service with systemd:

```sh
systemctl --user restart nexus
```

`nexus daemon restart` isn't an upgrade step. It asks the running daemon to
reload in place: the same process re-executes itself with its old arguments
and environment, under the unit systemd already loaded, so updated database
config, engines, tools and consensus take effect. `nexus daemon reload`
re-reads the config file without restarting at all. Neither one swaps the
binary the service runs or picks up a changed unit file; `systemctl --user
restart nexus` does (run `systemctl --user daemon-reload` first if the unit
file changed).

`nexus daemon stop`, `restart` and `reload` find the daemon and sign in like
the VM commands: `--addr`, `NEXUS_ADDR`, the `daemons` list, then `listen` in
the configuration file, with the same client certificate, key, CA
(`--client-cert`, `--client-key`, `--ca-cert` or `NEXUS_CLIENT_CERT`,
`NEXUS_CLIENT_KEY`, `NEXUS_CA_CERT`) and token. `--url`, `--machine`, `-l` or
`NEXUS_SCHEDULER__URL` still name a daemon explicitly; `scheduler.url` is not
used for them.

### Private registries

By default image pulls are anonymous and trust the system CA store. To pull
from a private OCI registry, configure the trust bundle and credentials:

| Daemon setting | Scheduler (`registry:`) | Meaning |
|---|---|---|
| `registry-ca-file` | `ca_file` | PEM CA bundle trusted in addition to the system roots |
| `registry-auth-file` | `auth_file` | Docker/Podman `auth.json`; its hosts are trusted with credentials |
| `registry-cert-file`, `registry-key-file` | `cert_file`, `key_file` | Client mTLS identity, reloaded when the files change |
| `registry-trusted-origins` | `trusted_origins` | Further origins (`host[:port]` or `scheme://host[:port]`) allowed to receive credentials, e.g. a token realm on another host |
| `registry-hosts-dir` | `hosts_dir` | containerd `certs.d` style directory (`<host>/hosts.toml`, `ca.crt`) |

The scheduler also trusts `caches.registry_url`'s host with
`caches.registry_username`/`registry_password`. OCI artifact push and pull use
the same settings.

- **Credentials stay on their origin.** Credentials and the client certificate
  go only to trusted origins, matched on exact scheme, host and port: not to
  subdomains, sibling hosts or other ports. A `WWW-Authenticate` realm on
  another origin must be listed in `trusted_origins` to receive credentials;
  a credentialed token request to an unlisted realm fails without contacting
  it. A redirect to any other origin drops credentials, also when that origin
  is itself trusted, so one registry's credentials never reach another.
- **Blob redirects are followed without credentials.** A registry that
  redirects blob downloads to presigned object storage is followed over a
  separate transport that never sends `Authorization` or cookies and never
  presents the client certificate. Redirects from HTTPS to plain HTTP on
  another origin are refused.
- **Cached private images are re-authorized.** Before a VM or job reuses an
  image already in containerd from a trusted registry, Nexus resolves the
  reference at the registry with the configured credentials. A refusal fails the
  start, so a pull made earlier with other credentials never authorizes a later
  one. When the tag now points at another digest, the image is pulled again.
  Images from other registries are reused from the cache as before.
- **Callers need image scope for private images.** A caller whose
  `image:import` permission has an `image_scope` may create VMs from an image
  of a trusted (possibly private) registry only when that scope covers its
  repository, even when the image is already in the node's cache from another
  project's pull.

### Snapshotter

`snapshotter` picks the containerd snapshotter for new VMs' root filesystems.
It defaults to `overlayfs`.

- **`root_size` requires `snapshotter: btrfs`.** On another snapshotter,
  creating a VM with a `root_size` is refused (HTTP 400).
- **Kata on btrfs depends on the Kata configuration.** The btrfs snapshotter
  hands Kata the rootfs as a block device. With `shared_fs = "virtio-fs"` and
  `disable_block_device_use = true`, the VM fails to start with `ENODEV: No such
  device`. Other configurations may work, so Nexus logs a warning when it creates
  such a VM and does not refuse it. `runc` VMs are not affected. The setting has
  to be in [the configuration of the installed shim](#kata-containers).
- **Changing the setting leaves existing VMs where they are.** They keep
  running, and can be snapshotted and restored, on the snapshotter they were
  created with. A snapshot can't be restored or cloned onto a different
  snapshotter (HTTP 400), so a VM from before the change can't be cloned from its
  snapshots until the setting is changed back.
- **An image update moves a VM to the configured snapshotter.** Its earlier
  snapshots stay on the old one. They can still be deleted, but not restored
  while the VM is on the new one (HTTP 400). If the VM has a `root_size` that the
  new snapshotter can't apply, the update is refused and the VM stays as it was.

## Prerequisites

- **containerd** >= 2.0 running as a system service
- Socket access: add your user to the `containerd` group (see below)
- **Kata Containers** (optional): install to `/opt/kata` and symlink the shim

### containerd Socket Access

```bash
sudo groupadd -f containerd
sudo usermod -aG containerd $USER

# Set socket group permanently in containerd config
sudo mkdir -p /etc/containerd
sudo containerd config default | sudo tee /etc/containerd/config.toml > /dev/null
CONTAINERD_GID=$(getent group containerd | cut -d: -f3)
sudo sed -i "s/gid = 0/gid = $CONTAINERD_GID/" /etc/containerd/config.toml
sudo systemctl restart containerd
```

### Privileged Helpers and the `nexus` Group

The daemon itself runs unprivileged. Privileged operations go through small
helper binaries that carry file capabilities: `nexus-netns`,
`nexus-cni-exec`, `nexus-quota`, `nexus-secrets`, `nexus-btrfs`, `nexus-dns`,
`nexus-nft`, `nexus-vmm-kill`, `nexus-isolated-netns` and
`nexus-isolated-verify` (the last two for [isolated Kata sandboxes](docs/kata.md#privileged-helpers)).
They are installed `root:nexus`, mode `0750`, so only root and members of
the `nexus` group can execute them. The group is created by
`/usr/lib/sysusers.d/nexus-virt.conf` (package) or `dist/nexus.sysusers`
(`mise run install:local`).

Add the user that runs `nexus.service` (a systemd user unit) to the group,
then log that user out and back in so its user manager picks up the group:

```bash
sudo usermod -aG nexus <user>
```

`nexus-vmm-kill` (`cap_kill`) reclaims a Kata VM whose guest stopped
answering: when stopping or deleting the VM can't reap its task, the daemon
asks it to `SIGKILL` the VM's hypervisor, which runs as root. It only kills a
root-owned QEMU, Cloud Hypervisor or Firecracker process whose arguments name
that VM's sandbox with a Kata marker (`sandbox-<id>`, `/run/vc/vm/<id>/`, ...).
When the task's PID is the shim's, or there is none, it finds the hypervisor
in `/proc`, holding a pidfd on each candidate while it checks it. Set
`vmm-killer` to `""` to disable it.

**Where the helpers may act.** `nexus-btrfs`, `nexus-quota`, `nexus-secrets`
and `nexus-netns` only act on directories Nexus owns, opened without
following symlinks; any other path is refused before a mount, ioctl or exec:

- `/var/lib/nexus` and `/run/nexus` (network namespaces: `/run/nexus/netns`);
- the calling user's own `$XDG_DATA_HOME/nexus`, `$XDG_STATE_HOME/nexus`
  (default `~/.local/share/nexus`, `~/.local/state/nexus`) and
  `$XDG_RUNTIME_DIR/nexus` (network namespaces: `$XDG_RUNTIME_DIR/nexus/netns`
  or `/tmp/nexus-netns-<uid>`), each owned by that user and writable by no
  one else;
- directories listed in `/etc/nexus/helper-roots`, one absolute path per
  line, or `netns <path>` for network namespaces. The file and `/etc/nexus`
  must be owned by root and not group- or world-writable, and the file must
  not be a symlink, or the helpers refuse to run.

`nexus-quota` finds a drive's subvolume ID through the drive's parent
directory and never opens the drive itself, so limits, usage and snapshot
groups also work on a drive whose root belongs to another user with mode
`0700`, with `cap_sys_admin` alone. Only a snapshot into a snapshot group
still needs the drive to be readable.

A `drives-dir` or `cold-drives-dir` outside these, or `root_size` on a btrfs
containerd snapshotter (its snapshots live under containerd's own directory,
for example `/var/lib/containerd/io.containerd.snapshotter.v1.btrfs`), needs
its directory listed in `/etc/nexus/helper-roots`:

```bash
sudo install -d -m 0750 -o root -g nexus /etc/nexus
echo /srv/nexus-drives | sudo tee -a /etc/nexus/helper-roots
sudo chown root:nexus /etc/nexus/helper-roots
sudo chmod 0640 /etc/nexus/helper-roots
```

`/etc/nexus/helper-roots` may also be `0644 root:root`; either way it must not
be group- or world-writable. The modes match
[docs/dedicated-account.md](docs/dedicated-account.md).

**Use a dedicated Btrfs filesystem for `drives-dir`.** With `quota-helper`
set, drives use Btrfs quotas. On a filesystem that also holds `/` or system
snapshots (a `.snapshots` directory), deleting snapshots can then stall every
write to it for a long time. Nexus checks this when it starts: it logs a
warning, lists it in `storage_warnings` of `GET /v1/node/status` (also shown by
`nexus node status`) and sets the `/metrics` gauge
`nexus_storage_btrfs_shared_root` to `1`.

**Upgrading** from a release that installed the helpers `0755`: the package
upgrade (or a re-run of `install:local`) switches them to `root:nexus 0750`.
Until the daemon's user is in the `nexus` group, the daemon cannot execute
them: it logs the helpers as "not found" and disables the features they back
(quotas, DNS, nft forwarding), and VM networking fails with "permission
denied". Add the user as above, log in again, and restart `nexus.service`.

`nexus-vm-logger`, which records the output of VMs, is not one of them: the
containerd shim runs it, and it needs neither capabilities nor the group.

### Host DNS

The daemon registers the VM domains (`nexus` and `dns-domains`) with
systemd-resolved, so that the host itself can resolve VM names. DNS inside VMs
doesn't depend on this.

It does that on a link of its own, `nexus-dns`, which it creates at start and
removes at shutdown. This is a dummy link (the kernel needs the `dummy` module)
with the address `192.0.2.53/32`, and it carries no traffic. The VM bridge isn't
used, because systemd-resolved ignores a bridge that no running VM is on.

The package installs a polkit rule, `/etc/polkit-1/rules.d/49-nexus-resolved.rules`,
that allows this for local users with an active session and, on `nexus-dns`, for
members of the `nexus` group. A daemon that runs without a login session, for
example through lingering, needs the group and systemd 256 or newer: older
versions don't tell polkit the interface, so the group is refused. The group
counts only once the user manager has it
(see [above](#privileged-helpers-and-the-nexus-group)). `mise run install:local`
doesn't install the rule.

**Members of the `nexus` group can change the DNS settings of `nexus-dns`**: the
DNS servers, the domains and the default route, and reset them. The rule doesn't
let them change any other link.

**Upgrading** from v0.39.1 or older, which registered on the VM bridge:

- If you changed the bridge name in the rule, the package keeps your file and
  saves the new one as `.pacnew`. Replace yours with it. The rule no longer
  depends on `bridge-name`.
- The old registration can stay on the bridge, because the new rule doesn't let
  the group remove it. It does no harm while the daemon runs: it names the same
  DNS server. It is gone after a reboot, or remove it with
  `sudo resolvectl revert nexus0` (or your `bridge-name`).

If the registration is refused (`SetLinkDNS: Access denied` in the log), the
`resolved-dns` health check is `unhealthy` and the health endpoint answers 503.
The same happens if the link can't be created, or if systemd-resolved doesn't use
it. The daemon runs on, and the check tries again every 30 seconds.

To turn host DNS off, set `dns-loopback` to an empty value and restart the
daemon. The health check is then gone too.

```yaml
dns-loopback: ""   # or --dns-loopback= or NEXUS_DNS_LOOPBACK=
```

### Kata Containers

```bash
sudo ln -sf /opt/kata/bin/containerd-shim-kata-v2 /usr/local/bin/containerd-shim-kata-v2
```

Then pass `--runtime io.containerd.kata.v2` to use Kata instead of runc.

Kata has two shims, and each reads its own configuration. The first file that
exists is used, and then the files in `config.d/` next to it, in name order.
`containerd-shim-kata-v2 --version` says which shim is installed.

| Shim | Configuration |
|------|---------------|
| `(Rust)` | `/etc/kata-containers/runtime-rs/configuration.toml`, then the same below `/usr/share/defaults` and `/opt/kata/share/defaults` |
| `(Golang)` | `/etc/kata-containers/configuration.toml`, then the same below `/usr/share/defaults` and `/opt/kata/share/defaults` |

**The host owns the Kata configuration; `nexus-virt` ships none** and adds no
drop-in of its own. It does ship the guest kernel, `/usr/share/nexus/vmlinux`,
which the host configuration may use as `kernel =`. Nexus doesn't decide that.
Upgrading from a release that installed `/etc/kata-containers/configuration.toml`
removes that file (pacman keeps a `.pacsave` if it was edited). No running host
read it, because it only applied to the Go shim.

Expected layout for the Rust shim:

- The main file is `/etc/kata-containers/runtime-rs/configuration.toml`. It has
  to be a **real copy** of the default (not a symlink): `config.d/` is looked up
  next to the real main file, after symlinks are resolved, so with a symlink to
  `/opt/kata/...` drop-ins in `/etc/kata-containers/runtime-rs/config.d/` are
  never read.
- Settings go in drop-ins in `config.d/` next to it (read in name order).
- Recommended: `reclaim_guest_freed_memory = true` in `[hypervisor.qemu]` (see
  [memory headroom](#memory-headroom-and-devshm)), once checked on a canary VM,
  and `kernel = "/usr/share/nexus/vmlinux"` if the shipped guest kernel is wanted.
- VMs with nested containers (Podman or Docker inside the VM) get a copy of the
  configuration the shim resolves, made by Nexus, plus the virtiofsd xattr
  drop-in. That doesn't change with the host layout.

The `kata-kernel` health check looks at the configuration of the installed shim.
The shim has to be in the daemon's `PATH`. If the daemon can't ask it for its
version, or the kernel is older than `kata-kernel-version`, the check is
degraded. That is only reported, in the health status and the log: Kata VMs can
still be created. `kata-kernel-version: ""` turns the check off.

Running commands (exec, console and command health checks) in a Kata VM that
runs systemd (`--init`) needs Kata 4.0.0 or newer. A VM created by an older
Nexus release also has to be stopped and started once.

### Memory headroom and `/dev/shm`

Kata's QEMU backs guest memory with files in `/dev/shm`, which Linux sizes at
half the host's RAM by default. Setting
`reclaim_guest_freed_memory = true` in the host's Kata configuration (Nexus
ships none) adds a virtio-balloon device with
free-page reporting, so memory a guest frees goes back to the host and a VM's
`/dev/shm` use follows what its guest uses (guest page cache still counts). It
applies to VMs started after the setting is in place, and only the Kata Rust
shim (runtime-rs, 4.4.0 or newer) reads it. Once `/dev/shm` is
full, every running Kata VM faults (`kvm run failed Bad address`) even while the host still has free RAM.
Nexus checks for headroom before it creates or starts a VM and answers
`503 Service Unavailable`, with the requested and available sizes, when there
isn't enough. The response has `"code": "insufficient_capacity"`, which other 503s
don't, so a client knows to wait for capacity:

| Key | Default | Refuses |
|-----|---------|---------|
| `min-shm-free` | `auto` = min(2Gi, 10% of `/dev/shm`) | creating (with a memory limit) or starting a Kata VM while `/dev/shm` has less free |
| `min-host-mem-free` | `2Gi` | starting any VM while the host's `MemAvailable` is lower |
| `max-kata-shm-ratio` | `0` (off) | a Kata VM whose memory limit, added to that of the running and the `reserve-memory` Kata VMs, exceeds this multiple of `/dev/shm` |

`max-kata-shm-ratio` reserves the memory of Kata VMs tagged `reserve-memory`: it
counts them even while they are stopped, so other VMs can't take their place
during a restart or an image update. `do-not-reap` only keeps the reaper away
and reserves nothing; add `reserve-memory` as well where you need both (a
change from earlier releases, where `do-not-reap` reserved). A policy needs
`allow_do_not_reap` for a principal to set `reserve-memory`. Starting an existing `reserve-memory` VM is
exempt from the ratio, also when other VMs have already exceeded it; the other
checks still apply. Creating a new one is not exempt.

A Kata VM whose memory limit is larger than `/dev/shm` is always refused. `0`
turns a check off. The `shm-space` health check is degraded when `/dev/shm`'s
free space falls below min(15%, 4 GiB) or the running Kata VMs declare more
memory than it holds, and unhealthy below min(5%, 1 GiB); it doesn't stop VMs
from being created. `/metrics` has `nexus_shm_bytes_total`,
`nexus_shm_bytes_used`, `nexus_shm_bytes_available` and
`nexus_vm_allocated_memory_bytes{runtime}`, the declared memory of the running
VMs by runtime handler.

### Running an init system in a VM

With `--init` (`init` in the API) a VM runs its image's init system instead of
the image's command. A provisioning template, a script that prepares and starts
the init system, is picked by the image's distro.

`--template <name or ID>` (`template`) picks the template instead, and turns on
init mode by itself. A template that does not exist is refused with 400.

An image update keeps the template, unless the new image is of another distro:
the VM then gets the template of that distro, also if its old one was picked
with `--template`.

If a policy is active, either one needs `vm:privileged` as well as `vm:launch`
on any runtime but Kata (see [Privileged VMs](#privileged-vms)).

### Running containers inside a VM

With `--nested-containers` (`nested_containers` in the API) a VM can run
containers of its own, for example with Podman. It is off by default.

```bash
nexus vm create box --image registry.example/podman:latest \
  --runtime io.containerd.kata.v2 --nested-containers
```

The VM then has no `no_new_privs`, an uncovered and writable `/proc`, a writable
cgroup2 mount, `/dev/fuse`, `/dev/net/tun`, `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`,
`CAP_SYS_PTRACE` and `CAP_SYS_RESOURCE`, and an open files limit (`RLIMIT_NOFILE`)
of 65536 soft and 1048576 hard.

- **It needs Kata.** Any other runtime is refused with 400. With Kata these rights
  end at the VM's own kernel. Nexus goes by the name of the handler, so
  `io.containerd.kata.v2` works and a path to a shim does not.
- **It needs `vm:nested-containers`** (or `vm:privileged`) as well as `vm:launch`,
  if a policy is active (see [Privileged VMs](#privileged-vms)).
- It is set on create, works with and without `--init`, and is kept across image
  updates, clones, snapshot restores, migration and export/import. Hosts whose
  Nexus doesn't know the option refuse to import such a VM.

**Storage.** A Kata VM's root disk and drives are virtiofs, where the kernel's
overlay filesystem doesn't work. Install `fuse-overlayfs` in the image, attach a
drive for the containers, and configure `/etc/containers/storage.conf`:

```toml
[storage]
driver = "overlay"
graphroot = "/data/containers"   # on a drive mounted at /data
runroot = "/run/containers/storage"

[storage.options.overlay]
mount_program = "/usr/bin/fuse-overlayfs"
```

Rootless Podman reads `~/.config/containers/storage.conf` instead, and needs
paths that its user may write to. On a drive it also needs `force_mask`:

```toml
[storage]
driver = "overlay"
graphroot = "/data/me/containers"   # on a drive; the user owns /data/me
runroot = "/run/user/1000/containers"

[storage.options.overlay]
mount_program = "/usr/bin/fuse-overlayfs"
force_mask = "private"
```

Without it, images with folders that are not writable (mode 555) fail to load,
because root in a user namespace can't create files in them on virtiofs. With it
Podman keeps the real modes in extended attributes. Kata turns these off, so
Nexus starts these VMs with a copy of the host's Kata configuration that turns
them on. The host only stores them as `user.virtiofs.*`, so a VM can't set
attributes such as `security.capability` on the host's files. An existing VM gets
this at its next start.

The copy is made at every create, recreate and start, in `kata-nested/` in the
daemon's state directory. If that isn't possible, for example because the host's
`virtio_fs_extra_args` already has `--xattr` or `--xattrmap` (or the older
`-o xattr` or `-o xattrmap=...`), the VM starts with the host's configuration,
and the daemon logs a warning with the reason. Podman run as root works without
this.

**Cgroups.** Without an init system nothing enables the cgroup controllers for
containers, and Podman run as root fails because `pids` is not available. Turn
cgroups off in `/etc/containers/containers.conf`:

```toml
[containers]
cgroups = "disabled"
```

Limits for a single container, such as `--memory` and `--pids-limit`, then don't
apply. The limits of the VM still do.

Tested with Kata 4.4.0 (Rust shim), Debian 13 and Podman 5.4.2:

| Podman | Storage | Result |
|--------|---------|--------|
| root | on a drive, `fuse-overlayfs` | works |
| rootless | on a drive, `fuse-overlayfs` and `force_mask = "private"` | works (1) |
| rootless | on a drive, without `force_mask` | fails for images with folders of mode 555 |
| rootless | on a tmpfs, without `force_mask` | works |
| any | kernel overlay on the root disk or a drive | fails |
| any | kernel overlay on a tmpfs | works |
| rootless | networking, with storage on a drive | **untested** |
| Docker | | **untested** |

(1) Tested with a VM made by Nexus `v0.39.0`, with the overlayfs snapshotter:
loading an image, `podman run`, correct modes and owners, and `podman run` again
after stopping and starting the VM. A shared volume was only tested with
containerd's `ctr` and the same virtiofsd option.

Veth, bridge and nftables masquerading in a user namespace work in an earlier
test without Podman.

## API

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/vms` | Create a VM (optional `labels`, see [Labels](#labels)) |
| `GET` | `/v1/vms` | List VMs (optional `?role=agent\|service`) |
| `GET` | `/v1/vms/{id}` | Get a VM |
| `PATCH` | `/v1/vms/{id}` | Update a VM's root size, shell, `stop_grace_sec` or `runs_as` |
| `DELETE` | `/v1/vms/{id}` | Delete a VM |
| `POST` | `/v1/vms/{id}/start` | Start a VM; 409 with `"check": "held"` while it is held |
| `POST` | `/v1/vms/{id}/stop` | Stop a VM (see [Stopping VMs](#stopping-vms)) |
| `POST` | `/v1/vms/{id}/interrupt` | Pause and hold a VM (see [Interrupting a VM](#interrupting-a-vm)) |
| `POST` | `/v1/vms/{id}/pause` | Freeze a running VM in place |
| `POST` | `/v1/vms/{id}/resume` | Thaw a paused VM; 409 with `"check": "held"` while it is held |
| `POST` | `/v1/vms/{id}/hold` | Keep anything from starting or resuming the VM |
| `DELETE` | `/v1/vms/{id}/hold` | Release the hold named by `?generation=N`; a paused VM is stopped unless `resume=true` |
| `PUT` | `/v1/vms/{id}/resources` | Change a stopped VM's cores and memory (see [Changing cores and memory](#changing-cores-and-memory)) |
| `PUT` | `/v1/vms/{id}/shares` | Replace a stopped VM's host shares (see [Host shares](#host-shares)) |
| `PATCH` | `/v1/vms/{id}/shares` | Attach or detach individual host shares of a stopped VM |
| `GET` | `/v1/host-shares` | List the host shares this node offers and whether the caller may attach each (see [Restricted shares](#restricted-shares)) |
| `PUT` | `/v1/vms/{id}/restart-policy` | Set when a VM is restarted after it exited (see [Limiting restarts](#limiting-restarts)) |
| `PUT` | `/v1/vms/{id}/health-check` | Set or remove a VM's health check (see [Health checks](#health-checks)) |
| `POST` | `/v1/vms/{id}/exec` | Execute a command in a running VM |
| `POST` | `/v1/vms/{id}/exec-tokens` | Mint a short-lived token for exec in this VM only (see [Exec tokens](#exec-tokens)) |
| `DELETE` | `/v1/vms/{id}/exec-tokens/{token_id}` | End one exec token and what runs with it |
| `DELETE` | `/v1/vms/{id}/exec-tokens` | End all exec tokens of a VM and what runs with them |
| `POST` | `/v1/drives/{id}/attach` | Attach a drive to a stopped VM, optionally read-only (see [Sharing a drive between VMs](#sharing-a-drive-between-vms)) |
| `POST` | `/v1/drives/{id}/detach` | Detach a drive from a stopped VM (`?vm_id=` with several attachments) |
| `PUT` | `/v1/drives/{id}/owner` | Assign a drive's owner and tags, operators only (see [Who may use a drive](#who-may-use-a-drive)) |
| `PUT` | `/v1/drives/{id}/snapshot-space` | Set how much a drive's snapshots may hold, `drive:snapshot-admin` only (see [Drive snapshot space](#drive-snapshot-space)) |
| `GET` | `/v1/drive-snapshots` | List drive snapshots (`?drive=`, `?deleted=true`), see [Drive snapshots](#drive-snapshots) |
| `POST` | `/v1/drive-snapshots` | Take a drive snapshot: `{"drive", "name", "expires_in"}` |
| `GET` | `/v1/drive-snapshots/{id}` | Get a drive snapshot |
| `POST` | `/v1/drive-snapshots/{id}/restore` | Restore a drive snapshot as a new drive: `{"name", "mount_path", "owner", "tags"}` |
| `POST` | `/v1/drive-snapshots/{id}/rollback` | Roll a drive back to a snapshot (its VMs stopped); takes a `pre-rollback` snapshot first |
| `PATCH` | `/v1/drive-snapshots/{id}` | Change a snapshot's expiry: `{"expires_at": "<RFC 3339>"\|"never"}`, `drive:snapshot-admin` only |
| `DELETE` | `/v1/drive-snapshots/{id}` | Delete a drive snapshot (its record stays 90 days), `drive:snapshot-admin` only |
| `GET`, `POST` | `/v1/drive-snapshot-schedules` | List or create snapshot schedules (creating: `drive:snapshot-admin`) |
| `GET`, `PATCH`, `DELETE` | `/v1/drive-snapshot-schedules/{id}` | Get, change, pause, resume or delete a schedule (`?snapshots=keep\|delete`); changes: `drive:snapshot-admin` |
| `POST` | `/webhooks/sharkfin` | Sharkfin webhook (find-or-create agent) |

### Exec tokens

An exec token lets a program run commands in one run of one VM, and do nothing
else. `POST /v1/vms/{id}/exec-tokens` with `{"ttl_sec": 600}` returns `id`,
`vm_id`, `token` and `expires_at`. The token is shown once and only its hash is
stored. `POST /v1/keyed/vms` with `"exec_token": true` (and optionally
`exec_token_ttl_sec`) also returns one as `exec_token` in its first answer; a
replay with the same key doesn't. If that answer is lost, or carries no token,
end all tokens of the VM and mint a new one.

- **Use:** send `Authorization: Bearer nxe_...` to `POST /v1/vms/{id}/exec`,
  `POST /v1/vms/{id}/exec/stream` or the WebSocket `GET /v1/vms/{id}/exec/stream`,
  on any node of the cluster. `{id}` must be the VM's ID, not its name. Any other
  call is a 403. A token that isn't valid, or is sent in any other way, such as in
  the URL, is a 401. Other rights of the caller never count.
- **Who:** only the authenticated identity that created the VM may mint, and it
  needs `vm:launch` and `vm:exec` for the VM as it is now. To end tokens it needs
  `vm:launch` only. The identity a VM `runs_as` may do neither. A VM made without
  authentication, or before this version, has no creator and gets no tokens.
- **Lifetime:** `ttl_sec` counts from the mint and is cut to what is left of the
  VM's `max_duration_sec`, which is also the default. For a VM without one the
  default is 15 minutes. A token minted while the VM isn't running is for its next
  run, and the start doesn't extend it.
- **End:** a token ends when its time is up, when it is revoked, when the VM's
  process exits (also when the VM is restarted right away), when the VM gets
  another owner and when it is deleted. Commands running with it are stopped. A
  restart of the daemon alone, which the VM survives, doesn't end it.

### Labels

A VM can carry free `key=value` labels, set when it is created. Nexus gives them
no meaning: they are for the creator's own bookkeeping, and for webhook
subscriptions to select the VM's events by.

```bash
nexus vm create web --label team=build --label example.org/item=42
```

```json
{"name": "web", "labels": {"team": "build", "example.org/item": "42"}}
```

- The rules are those of job labels: at most 32 labels; keys are 1 to 63
  characters of letters, digits, `.`, `_`, `/` and `-`; values are at most 256
  characters. Anything else answers `400`.
- Get, list (`nexus vm get` shows them too), the VM event stream
  (`GET /v1/vms/events`) and the VM's webhook events carry them in `labels`,
  together with the labels Nexus sets itself (such as `nexus.secrets`), which
  replace a VM label of the same key.
- They can't be changed after create. Changing the image, recreating the
  container, a clone, an export and import, and a migration keep them.
- Unlike tags, labels play no part in policies or authorization.

### Projects, endpoints and Prometheus discovery

A VM can name the Hive project it belongs to (`project_id`, beside `owner`)
and declare its network endpoints at create (`POST /v1/vms`):

```json
{"name": "api", "project_id": "prj_1",
 "endpoints": [{"name": "metrics", "port": 9100, "protocol": "http", "roles": ["metrics"]},
               {"name": "ui", "port": 8080, "protocol": "http", "roles": ["ui"]}]}
```

Endpoint names are unique DNS labels; ports are 1 to 65535 inside the VM;
protocols are `http`, `https`, `tcp`, `tls` and `udp` (reserved). Roles are
open lowercase strings and grant nothing. `path` (http and https only) is the
path scraped for the role `metrics`, `/metrics` by default. Both fields are
kept through clone, export/import and migration, and are shown on get, list
and the VM event stream.

`GET /v1/sd/prometheus` is Prometheus HTTP service discovery for the
`metrics` endpoints of this node's running VMs. Each target is the node's
advertised address: `scheduler.advertise_address` (a host name or IP address
the operator sets; Nexus never guesses it) with the port of the first
`mtls_listen` address, or of the first `listen` address without one. When
`advertise_address` is unset, the target is the address the request reached.
Targets carry `__metrics_path__` set to
`/v1/vms/{id}/endpoints/{name}/metrics` and the labels
`__meta_nexus_project_id`, `__meta_nexus_vm_id`, `__meta_nexus_vm_name`,
`__meta_nexus_endpoint_name`, `__meta_nexus_node_id` and
`__meta_nexus_vm_label_<key>`. Nexus forwards each scrape to the VM (10 MB
body limit, 10 s timeout). Both routes take the metrics-only right
`vm:metrics` (or `node:admin`). Both honour `vm_scope`: discovery lists only
the VMs the caller's `vm:metrics` rules cover (`node:admin` sees all), so a
scoped scraper is never handed a target that answers 403.

```yaml
# Nexus config
scheduler:
  mtls_listen: ["0.0.0.0:8443"]
  advertise_address: node-a.example.net
```

```yaml
scrape_configs:
  - job_name: nexus-vms
    scheme: https
    http_sd_configs:
      - url: https://<node>:8443/v1/sd/prometheus
```

#### Preview endpoints

An endpoint with the role `preview` (protocol `http` or `https`) is reached
through Nexus at `/v1/vms/{id}/endpoints/{name}/proxy/`, on any node of the
cluster:

```json
{"name": "app", "port": 5173, "protocol": "http", "roles": ["preview"]}
```

Requests of any common method, WebSockets and event streams included, go to
the endpoint's port inside the VM with the path below `/proxy` and the query as
they were sent. The caller needs `vm:preview` (or `node:admin`), which honours
`vm_scope`. Previews are for services, such as a gateway that serves them to
browsers from a separate origin: a person signed in with OIDC gets 403, whatever
the policy grants. Nexus also answers 403 for a VM outside that scope, 404 for
an endpoint without the role, and 503 while the VM is not running. When the VM
stops or is deleted, open connections end.

The VM never sees the caller's credentials: `Authorization`,
`Proxy-Authorization`, `Cookie`, `Origin`, `X-Forwarded-*` and `X-Nexus-*` are
removed. Redirects are returned to the caller, not followed. `Set-Cookie`,
`Clear-Site-Data` and `Service-Worker-Allowed` are removed from responses, as
they would affect the whole origin Nexus is served from. Every response of the VM
carries `Content-Security-Policy: sandbox` in place of the VM's own policy, so a
browser that opens a preview directly on Nexus runs none of its scripts. A
gateway replaces that header with the policy for its own preview origin.

#### Publishing endpoints on host ports

A node can publish VM endpoints on its own host ports, so a gateway reaches
them without routing to the VM network. Every endpoint gets a host port, except
one whose protocol is `udp` and one whose roles are only `metrics`, `preview` or
both, which is reached through Nexus instead. An endpoint that has another role
beside `preview` is published, and its host port does not check `vm:preview`. The
endpoint's `address` on get, list, the event stream and webhooks is
`<advertised address>:<host port>`, and it is empty while the endpoint is not
published.

The settings are a runtime setting kept in the database, not in the config
file. `PUT /v1/node/publish` (`node:admin`) stores and applies them;
`GET /v1/node/publish` shows them with the live ports and any errors:

```json
{"addresses": ["192.0.2.10", "2001:db8::10"],
 "port_min": 30000, "port_max": 30999,
 "allowed_sources": ["198.51.100.7", "2001:db8:1::/64"]}
```

- `addresses` are the publish addresses host ports bind to: this node's own
  IPv4 and IPv6 addresses, never `0.0.0.0` or `::`. The operator decides which
  addresses these are. The node's `advertise_address` must be an IP address
  among them, or the settings are refused.
- `port_min` and `port_max` bound the host ports. A (VM, endpoint) keeps its
  port across restarts; a deleted VM's ports are freed. When the range is full
  the endpoint is not published and the reason shows in the status.
- `allowed_sources` are the only sources that reach a published port. Every
  other source is dropped, on IPv4 and IPv6; a family with no entry reaches
  nothing. Apps behind a published port may rely on this allowlist.

The rules live in Nexus's own `inet nexus` nftables table, applied through
the `nexus-nft` helper, outside the host firewall: a `prerouting` DNAT for the
allowed sources, a drop on the host port for everyone else, and a forward
accept for the DNATed connection. They are swapped in as one transaction, so a
port is never reachable without its allowlist. When the helper fails, nothing
new is published, `address` stays empty and the error is logged and shown in
the status. Nexus reconciles the ports at start and after a VM is created,
deleted, migrated or gets a new address, so no port points at an old address.
A port DNATs only when the VM has an address of the publish address's family.

A published host port is reachable only from the allowed sources, but other
VMs on the same Nexus network can reach the VM's port directly
(`<VM IP>:<port>`) unless the network isolates VMs from each other. So an app
that trusts identity headers set by the proxy in front of it runs on a network
with `strict` or `sandbox` isolation, or alone on its own network.

### Container user and root

A VM's container runs as the image's `USER`. A VM can name its own numeric user
and supplementary groups instead:

```bash
nexus vm create web --image example/app --user 1000:1000 --additional-gid 44 --additional-gid 105
```

```json
{"name": "web", "image": "example/app", "user": "1000:1000", "additional_gids": [44, 105]}
```

- `user` must be a numeric `UID:GID`, both parts given (`1000` alone or a name
  answers `400`). It replaces the image's `USER`, so it also works for images
  with a named `USER`.
- `additional_gids` are numeric (for device groups, for example), at most 64;
  duplicates are dropped. They are set as given, without looking at the
  image's `/etc/group`.
- `exec`, streamed exec and the console run as the same user and groups.

**Root is opt-in.** A VM whose container would run as uid 0 (no `USER` in the
image, `USER 0`, `USER 0:0`, or `user: "0:<gid>"`) needs `allow_root: true`
and a reason in `allow_root_reason`. What happens without them depends on the
daemon's `vm-root-check` setting (see [Enforcing the root check](#enforcing-the-root-check)):
under `enforce` the VM is refused with `403`, leaving nothing behind; under
`warn` (the default) it runs and a warning is logged.

```bash
nexus vm create box --init --allow-root --allow-root-reason "runs systemd"
```

```json
{"name": "box", "init": true, "allow_root": true, "allow_root_reason": "runs systemd"}
```

- `allow_root` without a reason, or a reason without `allow_root`, answers
  `400` in both modes. VMs with `init` run systemd as root, so they need the
  opt-in too.
- Under a policy, the caller also needs `"allow_root": true` in its `limits`
  (OR'd across matching rules, off by default); without it the request answers
  `403` under `enforce`. Without a policy only the per-VM opt-in is needed.
- Each container created as root by opt-in is written to the log as an
  `audit` warning with the VM, its owner, the image, the user and the reason.
- The check runs on create, image update (before the old container is
  removed), clone and import. The user, groups and opt-in are kept on the VM,
  shown on get, and kept through image updates, recreating the container,
  clones, export and import, and migration. Recreating an existing VM's
  container (drive, device or share changes) doesn't check root again, so VMs
  created before the check keep working; changing their image, cloning or
  importing them needs the opt-in (under `enforce`).
- An image update can change the opt-in in the same step, for example to move
  a VM onto an image that runs as root:

  ```bash
  nexus vm update-image box my-image:2 --allow-root --allow-root-reason "runs systemd"
  nexus vm update-image box my-image:3 --no-allow-root
  ```

  ```json
  PUT /v1/vms/box/image
  {"image": "my-image:2", "allow_root": true, "allow_root_reason": "runs systemd"}
  ```

  Omitting `allow_root` keeps the VM's opt-in and reason; `false` clears both.
  A reason with `allow_root` omitted or `false` answers `400`. Setting it
  needs the policy limit as on create. Under `enforce`, a caller whose policy
  doesn't grant `allow_root` also can't move a VM that has the opt-in onto a
  root image (`403`). The new opt-in is stored only once the new container is
  in place: a refused update leaves the VM as it was.

#### Enforcing the root check

`vm-root-check` in `config.yaml` (flag `--vm-root-check`, environment
`NEXUS_VM_ROOT_CHECK`) is `warn` (default) or `enforce`:

```yaml
vm-root-check: enforce
```

- `enforce` refuses, with `403`, a VM that runs as root without the opt-in,
  and an `allow_root` request whose policy limits don't grant it.
- `warn` refuses neither. Where `enforce` would refuse, the daemon logs one
  warning per check, `VM container runs as root without opt-in; refused under
  vm-root-check: enforce`, with the VM's ID, name, owner, image, `user`
  (`uid:gid`) and `check` (`no allow_root opt-in` or `allow_root not granted
  by policy limits`).

Field checks (`user`, the reason, `additional_gids`) answer `400` in both
modes, and the opt-in `audit` warning is logged in both. To switch a node
over, run it in `warn`, opt in or set a non-root `USER` on the VMs the
warnings name, then set `enforce` and restart the daemon.

### Changing cores and memory

The CPU cores and memory of an existing VM can be changed while it is stopped:

```bash
nexus vm stop web
nexus vm update-resources web --cores 4 --memory 8
nexus vm start web                         # applies the new values
```

In the API it is `PUT /v1/vms/{id}/resources` with `cores`, a memory limit or
both, and over MCP `vm_update_resources`. A value left out stays as it is, and
0 removes the limit, as when creating a VM.

### Memory limits

A VM's memory limit is kept in MiB, so it can be smaller than 1 GiB or not a
whole number of GiB:

```bash
nexus vm create lead --memory 768M
nexus vm update-resources lead --memory 1.5G
```

- `--memory` takes `768M`, `768MiB`, `1.5G` or `2GiB`; a bare number is GiB, as
  it always was (`--memory 8` is 8 GiB). The result must be whole MiB.
- The API (`POST /v1/vms`, `PUT /v1/vms/{id}/resources`) and the MCP tools
  (`vm_create`, `vm_update_resources`) take `memory_mib`. `memory_gib` still
  works and means `memory_gib` x 1024 MiB. Giving both is a `400` unless they
  name the same amount.
- Responses carry `memory_mib`, and `memory_gib` rounded up to whole GiB for
  older readers (768 MiB reads as `memory_gib: 1`).
- The runc cgroup limit, the Kata VM size, `/dev/shm` admission and metrics all
  use the exact MiB value.
- A Kata VM needs at least 256 MiB (Kata's smallest guest); a smaller limit is
  refused with `400`. 0 (no limit) is always allowed.
- Policy caps (`max_memory_gib`, `max_persistent_memory_gib`) stay in GiB and
  are compared in MiB: under a 1 GiB cap, a 768 MiB and a 256 MiB VM fit.
- Exported archives record `memory_mib` (and `memory_gib` rounded up); archives
  from before carry only `memory_gib`, which is read as GiB.

- The VM keeps its ID, name, network address, drives, devices, environment and
  root filesystem.
- A running VM is refused with 409, also while it is draining. A pending restart
  after a crash is cancelled: the VM stays stopped until it is started.

- If a policy is active, a higher value must fit the limits of the VM's owner,
  including those for VMs tagged `do-not-reap`. If the policy has no rule for the
  owner's name, the caller's limits apply. A value can always be lowered.

### Host shares

A VM can mount directories of the host that the daemon's configuration lists:

```yaml
host_shares:
  - name: models
    host_path: /srv/models
    container_path: /models
  - name: accounts
    host_path: /srv/accounts
    container_path: /run/accounts
    subpaths_only: true
```

| Key | Default | Effect |
|-----|---------|--------|
| `read_only` | `true` | `false` lets VMs write to the share |
| `auto_attach` | `false` | `true` attaches the share to every new VM |
| `allow_subpaths` | `false` | `true` also lets a VM attach one directory below the share, as `<share>/<subpath>` |
| `subpaths_only` | `false` | `true` implies `allow_subpaths` and refuses the share itself, so that no VM gets all of its directories. Can't be combined with `auto_attach` |
| `restricted` | `false` | `true` lets only callers granted `host-share:attach` for it attach the share (see [Restricted shares](#restricted-shares)). Can't be combined with `auto_attach` |

```bash
nexus vm create web --share models --share accounts/team-a
```

`accounts/team-a` mounts `/srv/accounts/team-a` at `/run/accounts/team-a`, with
the share's `read_only` setting. New directories below a share need no change to
the configuration.

- Each segment of a subpath starts with a letter or digit, followed by letters,
  digits, `.`, `_` or `-`.
- The directory must exist, and symlinks must not lead out of the share. Nexus
  checks this when it creates, changes or starts the VM, and never creates the
  directory. The daemon's user must be able to look it up.
- If the directory does not exist, the API answers 400 with
  `"code": "share_subpath_not_found"`.
- If the share's filesystem doesn't respond within 5 seconds, such as a hung NFS
  mount, the API answers 503. The VM can still be stopped and deleted.
- It is a bind mount, so a running VM sees changes to the files in the directory
  at once.
- A VM with a share that the configuration no longer permits, such as a subpath
  after `allow_subpaths` was removed, does not start until that share is
  detached.
- A clone made from a snapshot starts without host shares.

Who can reach a share:

- A share is read-only unless the operator configured it with `read_only: false`.
  Then the VM can write to the host directory, and the host sees those writes.
- `vm:launch` on a VM lets a caller attach every share that isn't
  [restricted](#restricted-shares), writable ones included.
- **`exec` equals access:** anyone with `vm:exec` on a VM can read, and for a
  writable share write, what its shares expose. Granting `host-share:attach`
  limits who can *attach* a share, not who can use a VM that has it.

Only leave a share unrestricted if every caller with `vm:launch` may see it, and
may change its files when it has `read_only: false`.

To see which attached shares a VM can write, `nexus vm shares` and `nexus vm get`
print `rw` or `ro` beside each entry, with its path in the VM:

```bash
$ nexus vm shares web
models          ro  /models
accounts/team-a rw  /run/accounts/team-a
```

The API's VM output keeps `shares` as a list of entries and adds
`share_mounts`, one object per attached share. It never contains the host path:

```json
"shares": ["models", "accounts/team-a"],
"share_mounts": [
  {"entry": "models", "container_path": "/models", "writable": false},
  {"entry": "accounts/team-a", "container_path": "/run/accounts/team-a", "writable": true}
]
```

An entry whose share this node no longer configures is missing from
`share_mounts`; the CLI prints `?` for it.

The shares of an existing VM can be changed while it is stopped:

```bash
nexus vm stop web
nexus vm shares web --add accounts/team-b --remove accounts/team-a  # keep the rest
nexus vm shares web --set models                                    # or: exactly these
nexus vm start web                                                  # uses the new mounts
```

In the API it is `PATCH /v1/vms/{id}/shares` with `add` and `remove`, or
`PUT /v1/vms/{id}/shares` with the complete list in `shares`.

- The VM keeps its ID, name, network address, drives, devices, environment and
  root filesystem.
- `auto_attach` shares always stay: `PUT` adds them, and removing one with
  `PATCH` is refused with 400.
- All shares that the VM would have are checked. One that no longer exists has to
  be removed in the same change.
- A running VM is refused with 409, also while it is draining. A pending restart
  after a crash is cancelled: the VM stays stopped until it is started.

#### Restricted shares

A share configured with `restricted: true` can be attached only by callers that
the [policy](#limiting-vm-permissions) grants `host-share:attach` for it, by holders of `*`,
`node:admin`, `policy:admin` or `policy:delegate`, and by the local host and cluster peers:

```yaml
host_shares:
  - name: accounts
    host_path: /srv/accounts
    container_path: /run/accounts
    subpaths_only: true
    restricted: true
```

```jsonc
"nexus": [
  // Team A may attach its own accounts directory and its cache.
  {
    "principals": ["group:team-a"],
    "capabilities": ["vm:launch", "host-share:attach"],
    "share_scope": { "shares": ["accounts/team-a", "team-a-cache"] }
  },
  // Operators may attach every restricted share.
  { "principals": ["group:ops"], "capabilities": ["host-share:attach"] }
]
```

- `share_scope.shares` lists `<share>` or `<share>/<subpath>`. `<share>` covers
  the share and every directory below it; `<share>/<a>` covers `<a>` and
  everything below it. Matching is by path segment, so `accounts/team-a` does
  not cover `accounts/team-ab`.
- A subpath segment may be `{subject}`, which stands for the caller's own
  name, so one rule gives each identity its own directory:
  `accounts/{subject}` covers `accounts/alice` for `alice` and `accounts/bob`
  for `bob`. The name is the caller's identity, the same one a VM owner is
  checked by. `{subject}` must be a whole segment of the subpath (not the
  share name, not part of a segment). When the name isn't a valid subpath
  segment (an OIDC person is `oidc:<subject>`), the entry grants nothing; the
  rule's other entries still do.
- `host-share:attach` without a `share_scope` covers every restricted share.
  Several matching rules add up.
- A `share_scope` without `host-share:attach` in the same rule, an empty or
  `null` scope, unknown keys, a scope on a rule that grants `*`,
  `node:admin`, `policy:admin` or `policy:delegate`, and a scope on a rule that matches every cluster peer make the
  policy fail to load. Share names aren't checked against the
  configuration, because the policy is cluster-wide and shares are per node: a
  misspelled name grants nothing.
- Any admin, delegated ones included, can add, change or remove a rule that
  grants `host-share:attach` (see [admin tiers](#storing-the-policy-in-the-database)).
- Unrestricted shares are unchanged: `vm:launch` on the VM is enough, and
  `host-share:attach` is never needed for them.
- Without a policy with `nexus` rules, a restricted share is open to every
  caller, as the daemon trusts its network. It logs a warning at start.

When it is checked:

- Creating a VM, `PUT` and `PATCH` of its shares, and an import (also with
  `start=true`) check every entry that they **add** and that names a restricted
  share. Entries a VM already has are kept without a check, and removing a
  share never needs `host-share:attach`.
- A refused entry answers 403 with `"code": "share_not_permitted"`. The detail
  names the entry, never the host path. The check runs before Nexus looks at the
  host, so a refused caller learns nothing about the directories below a share.
- A migration is checked on the destination against the VM's owner. If the
  owner may not attach a restricted share there, the migration fails before
  anything is created.
- **The start check:** a grant can be revoked after the share was attached, so
  every start (also restarts after a crash or a failed health check, boot
  recovery, and an image update or a change of drives, devices or shares,
  which rebuild the container) checks each restricted entry again, against the
  VM's **owner**. The daemon setting `host-share-start-check` (flag
  `--host-share-start-check`, environment `NEXUS_HOST_SHARE_START_CHECK`)
  decides what happens when the owner is no longer granted:

  ```yaml
  host-share-start-check: enforce   # default: warn
  ```

  - `warn` logs one warning per such entry, with the VM, its owner and the
    entry (never the host path), and starts the VM.
  - `enforce` refuses the start with `"code": "share_not_permitted"`. The VM
    stays stopped until the share is detached or the grant is restored.
    Enforce also checks the owner when shares are set: create, import (with
    or without `start=true`) and `PUT`/`PATCH` shares refuse, before anything
    is stored, mounted or looked at on the host, a VM whose resulting
    restricted entries its owner isn't granted, whoever the caller is (an
    admin creating a VM for another owner included). It fails closed: a
    restricted entry is refused for a VM without an owner (created or
    imported from the local host, for example), an owner that is a pattern
    (`*` or a `group:` name) rather than a subject, an owner nobody granted,
    and every owner while no policy with `nexus` rules is in force.
    Unrestricted and `auto_attach` shares are never refused. A stopped VM
    holding refused entries can always be cleaned up: a `PUT`/`PATCH` that
    removes every refused entry succeeds (it adds nothing, so it needs no
    `host-share:attach`) and the VM starts again; a change that keeps one of
    them is refused and changes nothing.
- Owners, at start and on migration, are checked by name: the owner's subject
  and the policy `groups` that list it. Groups that only came from the owner's
  credential (an OIDC `groups` claim, certificate groups) aren't known then, so
  grants meant to survive restarts should name subjects or policy groups. Under
  `warn` a VM without an owner is exempt; under `enforce` it may only have
  unrestricted shares.
- A running VM keeps its mounts until it stops; revoking a grant unmounts
  nothing. Stop the VM to take a share away at once.

Which shares may I attach? `nexus host-shares` (`GET /v1/host-shares`, any
caller with a `nexus` rule) lists every share this node offers, sorted by name,
with `rw` or `ro`, its path in the VM, how it attaches (`auto`, `subpaths`,
`subpaths-only`, `restricted`) and whether the caller may attach it: `yes`,
`no`, or the `<share>/<subpath>` entries a `share_scope` limits it to. The API
returns `name`, `container_path`, `writable`, `allow_subpaths`,
`subpaths_only`, `auto_attach`, `restricted`, `attachable` and
`attachable_subpaths`, never the host path. Attaching any share also needs
`vm:launch` on the VM.

```sh
nexus host-shares
NAME      MODE  PATH           ATTACH                    ATTACHABLE
accounts  rw    /run/accounts  subpaths-only,restricted  accounts/team-a
models    ro    /models        -                         yes
```

Rolling out, in this order:

1. **Grant consumers first.** Give every identity that attaches the share (for
   example a service that adds per-account folders with `PATCH` shares)
   `host-share:attach`, with a `share_scope` for exactly the entries it uses.
2. **Mark the share restricted** with `restricted: true` and restart the
   daemon. From now on, callers without a grant get 403 when they attach it.
3. **Warn.** Keep `host-share-start-check: warn` (the default) and read the
   warnings: they name existing VMs whose owners aren't granted. Grant those
   owners, or detach the share.
4. **Enforce.** Once the warnings have stopped, set
   `host-share-start-check: enforce` and restart the daemon.

### Secret files

A VM can be given files that it should have, but nobody should be able to read
back through Nexus, such as a per-run capability token. Unlike `env`, they are
never stored and never returned.

```bash
curl -X POST localhost:8377/v1/vms -d '{
  "name": "worker",
  "secret_files": [
    {"name": "token", "content_b64": "c2VjcmV0", "mode": 256, "uid": 1000, "gid": 1000}
  ]
}'
```

Each file appears at `/run/nexus/secrets/<name>`, with the `mode` (permission
bits as a number: 256 is `0400`, the default), `uid` and `gid` asked for (default
`0`). The directory is a read-only tmpfs owned by `root:root 0755`, on runc and
Kata alike, so nothing in the VM can add, change or replace a file.

- `name` is 1 to 64 of `A-Z a-z 0-9 . _ -`, and not `.` or `..`. At most 16
  files, 64 KiB each and 256 KiB in all.
- The content is held in the daemon's memory only: never in the database, the
  cluster state, logs, events, export archives or responses. VM responses, the
  MCP tools and events show `secrets`, a list of `name`, `mode`, `uid` and `gid`,
  never the content or a hash of it.
- The files are delivered when the VM starts, on a tmpfs of the host (`noswap`,
  see below) that is bind-mounted into the VM and removed when the
  VM stops.
- An explicit **stop** or **delete** wipes them. A later start without
  `secret_files` starts the VM without any, and `secrets` is `[]`.
- To give a VM new files, stop it and start it with them:
  `POST /v1/vms/{id}/start` takes `secret_files` (and `secret_files_on_restart`),
  and replaces the whole set. There is no other way to change them.
- `secret_files_on_restart` says what a restart by the restart policy or the
  health check does: `drop` (the default) starts the VM without them, `keep`
  reuses the in-memory copy while the daemon runs.
- After a **daemon restart** the files are gone. A VM that is started again
  without the files it was given (by `on-boot` or `always`, or by a restart with
  `drop`) still starts, gets the label `nexus.secrets=missing` in `labels`, and a
  `secrets_missing` event is published. Re-supply them with a stop and a start,
  or replace the VM. The label is for reconciliation only and is no
  authorization signal. A VM that kept running across the daemon restart keeps
  its files until it stops.
- A migrated or moved VM starts on its new host without secret files.
- Secret files need the `nexus-secrets` helper (`cap_sys_admin,cap_chown`, see
  above). Without it, requests with `secret_files` are refused with 400.
- Secret files need a kernel whose tmpfs supports `noswap` (Linux 6.4+). On
  older kernels a start with secret files fails unless the operator sets
  `secrets-allow-swap: true` (flag `--secrets-allow-swap`), accepting that secret
  pages may be swapped out.
- The daemon keeps the files under `$XDG_RUNTIME_DIR/nexus/secrets`. Without
  `XDG_RUNTIME_DIR` (run it as a systemd user service), secret files are
  disabled and requests with them are refused with 400.
- Drive and host share mount paths at or under `/run/nexus/secrets` are refused.
- Nexus only delivers the files and keeps them out of its API. Who may read a
  file inside the VM is up to its `mode`, `uid` and `gid`, and to the users the
  VM's processes run as.

### Resizing a drive

A drive can grow or shrink while it stays attached, even to running VMs:

```bash
nexus drive resize tools 20G
```

- Nexus moves the volume's quota limit and, when the drive has snapshots, its
  snapshot group's limit (size plus snapshot space), then records the new
  `size_bytes`. Don't change the qgroup limits by hand: the recorded size would
  no longer match them.
- Growing needs room in the owner's storage quota for the extra bytes, and for
  the extra snapshot space when that follows the drive's size.
- Shrinking measures the drive first and fails if it uses more than the new
  size (400), or if its usage can't be measured or trusted, for example while
  the quota numbers need a rescan (409).
- A cold drive can grow (it gets the new limit when it is staged back) but not
  shrink; stage it hot first.
- In the API it is `POST /v1/drives/{id}/resize` with `{"size": "20G"}`, over
  MCP `drive_resize`. It needs `drive:create` for the drive.

### Sharing a drive between VMs

A drive can be attached read-only to any number of VMs, plus writable to at most
one. One VM (or the host) updates the files and every other VM reads them:

```bash
nexus drive create tools --size 2G --mount-path /opt/tools
nexus drive attach tools --vm agent-1 --read-only
nexus drive attach tools --vm agent-2 --read-only
nexus drive attach tools --vm updater                # the only writable attachment
nexus drive detach tools --vm updater                # --vm is needed with several attachments
```

- A second writable attachment is refused with 409; attaching the same VM twice
  is refused with 400.
- Attaching and detaching need **that** VM to be stopped. The other VMs attached
  to the drive keep running.
- `nexus drive detach` without `--vm` works only when the drive has one
  attachment. In the API it is `POST /v1/drives/{id}/detach?vm_id=<vm>`, over MCP
  `drive_detach` with `vm_id`.
- A drive can't be deleted while any VM has it attached. A clone checks only the
  writable attachment: with readers only it is always allowed, with a running
  writer it needs `allow_live`. Deleting a VM removes only that VM's attachment;
  exporting a VM keeps its own attachment and mode.
- Drives belong to one node. Sharing works between VMs on the same node.
- Drive JSON lists `attachments: [{vm_id, read_only}]`. `vm_id` and `read_only`
  are also set when the drive has exactly one attachment.

Writes show up in the readers without restarting them. With runc every VM
bind-mounts the same host directory, so a change is visible at once. Kata VMs see
it through virtio-fs: with the `virtio_fs_cache = "auto"` of Kata's default
configuration, cached names and attributes expire after about a second and file
data is re-read when a file is opened. Update files by writing a temporary file
and renaming it into place (or by switching a symlink): a reader that already has
the old file open keeps reading the old contents until it opens the file again.
`virtio_fs_cache = "always"` would keep stale names and data in the VMs, so
don't use it for shared drives.

Rolling back to an older Nexus after this upgrade shows shared drives as detached
(the upgrade moves attachments to a new table and clears the old columns), so
reattach them after a rollback.

### Drive snapshots

A drive snapshot is a read-only, crash-consistent btrfs snapshot of one drive,
kept outside every VM. It can be taken while a running VM writes to the drive,
and it **outlives the drive**: deleting the drive (or its VM) keeps its
snapshots, which can still be restored as new drives. The full rules are in
`docs/drive-snapshots-design.md`; how to protect agents' drives with schedules
is in [the operator guide](docs/drive-snapshots-operator-guide.md).

```sh
nexus drive snapshot create data before-upgrade --expires-in 72h
nexus drive snapshot list data                 # newest first; --deleted lists deleted ones' records
nexus drive snapshot restore <id> data-copy    # a new drive; the source may be deleted
nexus drive snapshot rollback <id>             # the drive's VMs must be stopped
nexus drive snapshot expire <id> never         # snapshot admins
nexus drive snapshot delete <id>               # snapshot admins

nexus drive schedule create agent-state --tag agent-state --interval 1h --keep 48 --max-age 168h
nexus drive schedule list
nexus drive schedule pause agent-state         # resume, update, delete (--delete-snapshots)
nexus drive snapshot-space data 20Gi           # snapshot admins
```

- Anyone who may change a drive (`drive:create` covering it) may snapshot it,
  restore its snapshots as new drives and roll it back (with `vm:launch` on
  each VM it is attached to). None of these loses data: a rollback first takes
  a `pre-rollback` snapshot, and newer snapshots stay.
- Deleting a snapshot, changing its expiry, managing schedules and setting
  snapshot space need **`drive:snapshot-admin`** covering the drive; `*`,
  `node:admin`, `policy:admin` and `policy:delegate` imply it.
- Schedules run at fixed UTC times: multiples of `--interval` (at least `15m`)
  since the Unix epoch, plus `--offset`. Each keeps, per drive, its newest
  `--keep` snapshots, and with `--max-age` also expires older ones (the newest
  always stays). Manual, `pre-rollback`, `pre-offload` and `pre-delete`
  snapshots never count towards `--keep`.
- A drive that a schedule matches, or that has snapshots, gets a `pre-delete`
  snapshot when it is deleted; only a snapshot admin removes it.
  `nexus drive delete` says how many snapshots remain and until when.
- Over MCP: `drive_snapshot_list`, `_get`, `_create`, `_restore`, `_rollback`,
  `_expire`, `_delete`, `drive_snapshot_space`, and `drive_schedule_list`,
  `_get`, `_create`, `_update`, `_pause`, `_resume`, `_delete`.
- The web UI shows a drive's snapshots and the schedules covering it from the
  Drives page (`#/drives/<id>`); it offers the admin-only changes only to
  callers who hold `drive:snapshot-admin` (`can_snapshot_admin` in
  `GET /v1/auth/me`). In the same way it offers to change a stopped VM's
  owner only to operators (`can_set_vm_owner`).
- **The protection needs a policy with `nexus` rules.** Without a policy, or
  with one that has no `nexus` rules, every caller is exempt and may delete
  snapshots.

### Drive snapshot space

A drive's snapshots (see `docs/drive-snapshots-design.md`) can't take more
space than you give them, and running out never costs a snapshot:

- With the quota helper (`nexus-quota`), each drive with snapshots has a
  level-1 btrfs qgroup that holds the drive and all of its snapshots, with what
  they share counted once. Its limit is the drive's size plus its **snapshot
  space**. The drive's own limit (its size) is unchanged.
- The snapshot space is the largest of the matching snapshot schedules', else
  the drive's own setting (`PUT /v1/drives/{id}/snapshot-space` with
  `{"bytes": N}`, `drive:snapshot-admin` only; 0 means the drive's size), else
  the drive's size.
- When the group is full, writes **to the drive** fail with "disk quota
  exceeded". Nexus never deletes a snapshot early to make room: raise the
  snapshot space or delete snapshots. Drive responses then show
  `snapshot_space_full: true`, the health check `drive-snapshot-space` is
  degraded, and the daemon logs it.
- The owner's storage quota (`max_storage_gib`) counts the snapshot space as
  declared bytes, next to the drive's size, from the drive's first snapshot for
  as long as the drive or any of its snapshots exists. Once the drive is
  deleted, its remaining snapshots count at the drive's recorded size. A
  caller's first manual snapshot of a drive must fit its quota; an admin's
  setting applies even past the quota.
- A drive's first snapshot puts the existing drive into its group, which
  rescans the filesystem's quota numbers once and can take as long as such a
  rescan. Drives created since this version joined their group when they were
  created and skip it.
- Without the quota helper nothing is enforced; only the declared charge
  applies.

Drive responses have `snapshot_count`, `snapshot_space_bytes` (the effective
space) and `snapshot_space_full`. Each snapshot's `exclusive_bytes`, the space
only it holds, is measured every minute, for information only.

`/metrics` has `nexus_drive_snapshot_space_used_ratio{drive,owner,node}`: the
group's used bytes over its limit, for every drive with snapshots on that
node. At 1 writes to the drive fail. Alert well before that, routed to the
operator, so the space is raised in time:

```yaml
groups:
  - name: nexus-drive-snapshots
    rules:
      - alert: NexusDriveSnapshotSpaceHigh
        expr: nexus_drive_snapshot_space_used_ratio > 0.8
        for: 15m
        labels:
          severity: warning
        annotations:
          summary: "Drive {{ $labels.drive }} has used {{ $value | humanizePercentage }} of its snapshot space"
          description: >-
            Writes to drive {{ $labels.drive }} (owner {{ $labels.owner }}, node {{ $labels.node }})
            fail once its snapshot space is full. Raise it with
            PUT /v1/drives/{id}/snapshot-space or delete snapshots.
```

### Interrupting a VM

To stop an agent in the middle of something harmful, interrupt its VM:

```sh
nexus vm interrupt <vm>     # POST /v1/vms/{id}/interrupt
```

An interrupt holds the VM and, if it is running, pauses it:

- **Pause** (`nexus vm pause`) freezes the VM's processes in place, through the
  cgroup freezer for runc and through the shim for Kata. The VM keeps its memory
  and state, and `state` reads `paused`. `nexus vm resume` thaws it.
- **Hold** (`nexus vm hold`) keeps the VM as it is: no restart policy, pending or
  boot restart, health restart, reaper, start or resume brings it back, also
  across daemon restarts. `held` is true meanwhile. Stop and delete still work.
  Starting or resuming a held VM answers `409` with `"code": "held"` and
  `"check": "held"`; other `409`s on start or resume carry no `check`.
  A hold and an interrupt take an optional opaque `hold_id` and a `reason`
  (`--hold-id`, `--reason`); each new hold increments the VM's
  `hold_generation`. Get and list show `hold_generation`, `hold_id`,
  `hold_reason` and `held_by` (the principal). Holding a held VM keeps its hold.
- **Release** (`nexus vm release <vm> --generation N`, `DELETE
  /v1/vms/{id}/hold?generation=N` or `{"generation": N}`) must name the current
  generation; a missing or stale one answers `409` with `"check":
  "hold_generation"`. `--force` (`{"force": true}`) releases any generation and
  is logged with the principal. Releasing a paused (interrupted) VM **stops**
  it, never thaws it, so its next start is a fresh launch. Only `--resume`
  (`{"resume": true}`) thaws it, continuing the exact command that was
  interrupted. Releasing a VM that is not paused neither starts nor resumes it.

After looking, release it (which stops it), continue it with `release
--resume`, or stop it: stopping a paused VM kills it at once rather than
thawing it for a grace period, and the hold keeps it stopped. `state` reads
`paused` from Nexus only; it says nothing about whether the agent's runner
noticed. The hold never waits for any runner or Flow acknowledgement.

Holds, releases, pauses and resumes are sent to the webhook subscriptions as
`vm.held`, `vm.released`, `vm.paused` and `vm.resumed` (Standard Webhooks, the
same outbox as the job events; subscriptions can select them with `events`).
Each event carries the VM's [labels](#labels) as its labels, so a subscription's
`label_filter` selects the events of the VMs with those labels; a VM without
labels only reaches subscriptions without a filter.
The data is a `workfort.nexus.v1.VmEvent` with the VM's id, name, `runs_as`, `labels`,
the hold's `reason`, and in `metadata` its `hold_generation`, `hold_id`, the
`principal` and, for a release, the `outcome` (`stopped`, `resumed` or
`released`). The identity a VM runs as may not pause, resume, hold or release it.
The routes are under `/v1/vms/{id}/`, so any cluster member forwards them to the
VM's node. The web UI has Interrupt, Resume, Stop and Release on the Cluster &
VMs page, and the MCP server has `vm_interrupt`, `vm_pause`, `vm_resume`,
`vm_hold` and `vm_release`.

#### Lifecycle webhooks

The VM lifecycle goes to the same webhook subscriptions as `vm.created`,
`vm.started`, `vm.stopped`, `vm.deleted` and `vm.moved`, signed per Standard
Webhooks like the hold events, and with the VM's [labels](#labels) as the
webhook labels, so `label_filter` works the same way. Subscriptions can select
them with `events` (`--event vm.created`); a subscription without `events`
receives every type, the lifecycle events included. The data is a
`workfort.nexus.v1.VmEvent` with the VM's id, name, node, owner, `runs_as`,
`state` after the operation, `tags`, `labels`, `project_id` and `endpoints`
(hold events carry `project_id` and `endpoints` too).

- An event is sent only after the operation succeeded; a failed operation
  sends none. Sending never blocks or fails the operation: an error is logged.
- `vm.stopped` is sent once for every change from running to stopped: a stop
  Nexus made (an API stop, the stop of a health restart or before a
  migration), the main process exiting on its own, a crash or out-of-memory
  kill (with `exit_code`), fencing, a daemon shutdown that stops its VMs, and
  deleting a running VM (by a user or the reaper; `vm.stopped` comes before
  `vm.deleted`). A restart (by the restart policy, a health restart or at
  daemon start) sends `vm.started` again.
- A move (migration or eviction) sends `vm.moved` from the node that runs the
  VM afterwards, with that node in `node_id`. The source node sends no
  `vm.deleted` for it. Any other import sends `vm.created`.
- Events can be lost (for example when a daemon stops before queuing one) or
  arrive out of order. Treat them as hints and reconcile against
  `GET /v1/vms`, which is the source of truth.

### Stopping VMs

A stop sends the VM's stop signal and kills the VM if it has not exited within
its grace period. The grace period is, in order:

1. `grace_sec` in the stop request (1-3600), for that stop only.
2. The VM's `stop_grace_sec` (0-3600), set on create or with `PATCH`.
   It is kept across image updates, clones and export/import.
3. 10 seconds.

The body of `POST /v1/vms/{id}/stop` is optional:

```json
{"grace_sec": 1800, "async": true}
```

Every explicit stop, with or without `async` or `force`, holds the VM stopped,
whatever its restart policy, also across daemon restarts, host reboots and image
updates, until it is started explicitly. `stop_hold` is true meanwhile. Stopping a
VM that is already stopped holds it the same way. VMs that were running when the
daemon or the host went down are not held, so their restart policy applies (see
[Starting VMs at boot](#starting-vms-at-boot)).

`async` only controls waiting. Without it the request waits and returns 204 once
the VM has stopped. A client that disconnects does not shorten the grace period.
With `async` it returns 202 once the signal was sent, and the VM drains in the
background:

- `state` stays `running` until the VM has exited, so exec and logs keep
  working. `draining` is true and `drain_deadline` says when it will be killed.

`"force": true` (`nexus vm stop --force`) skips the stop signal and the grace
period and kills the VM at once; it can't be combined with `grace_sec`. Use it
for a guest that no longer responds. Each call to the runtime while stopping is
bounded, so a wedged guest (for example a Kata VM out of memory) can't hang a
stop: if its task can't be deleted in time, Nexus kills the task's host process
(for Kata, the VMM) and tries once more, then reports the error.

While a VM is being stopped, with or without `async`:

- Stopping it again sends no second signal. An explicit `grace_sec` may shorten
  the remaining time but not extend it. A stop cannot be cancelled.
- `"force": true` kills it at once, cutting the grace period short.
- Start, image and resource updates, and migration return 409. Delete goes ahead, giving the VM
  at most 10 more seconds. The reaper and the crash monitor leave it alone.
- If the daemon restarts with `vm-detach-on-shutdown` set, or crashes, it
  carries on with the remaining time and sends no second signal. Without that
  setting, shutting the daemon down gives every VM at most 10 seconds.

```bash
nexus vm create web --stop-grace 5m        # setting for every stop
nexus vm stop-grace web 10m                # change it; 0s restores the default
nexus vm stop web --grace 30m --async      # return at once, drain in the background
nexus vm stop web --force                  # kill at once
nexus vm get web                           # State: draining, Drain Deadline: ...
nexus vm update-image web registry.example/web:v2
nexus vm start web                         # restart policy applies again
```

### Health checks

A VM can have a health check. Nexus then restarts the VM when it keeps failing,
a limited number of times. Without one, which is the default, nothing changes.

```bash
nexus vm health-check web --http 8080/livez
nexus vm health-check db --cmd pg_isready --cmd=-q --interval 1m
nexus vm create web --health-http 8080/livez --health-max-restarts 5
nexus vm get web                           # Health: healthy, Health Restarts: 0 of 5
nexus vm health-check web --off
```

In the API it is the `health_check` object of `POST /v1/vms`, and the body of
`PUT /v1/vms/{id}/health-check`. The `PUT` replaces the whole check;
`{"disabled": true}` removes it. The VM need not be stopped.

```json
{"http": {"port": 8080, "path": "/livez"}, "interval_sec": 30, "max_restarts": 3}
```

| Field | Default | Meaning |
|-------|---------|---------|
| `http` | | Send a GET to `port` and `path` on the VM's current address. Set this or `command` |
| `command` | | Run this in the VM, as a list of arguments, with the user and environment of its main process |
| `failure_exit_codes` | all but 126, 127 | Non-zero exit codes of `command` that mean the VM is broken |
| `interval_sec` | 30 | Time between the end of a check and the next one |
| `timeout_sec` | 10 | Time to wait for an answer. A command that takes longer is killed, but not processes it started |
| `start_period_sec` | 120 | Time after a start, or after the check was set, in which failures don't count |
| `failure_threshold` | 5 | Failures before the VM is restarted |
| `timeout_threshold_sec` | 600 | Time with timeouts before the VM is restarted |
| `max_restarts` | 3 | Restarts without recovering before Nexus gives up; must be unset with `observe_only` |
| `observe_only` | false | Only report health in `health` and events; never restart the VM for it |

A check has one of these results:

- **Healthy**: a 2xx status, or exit code 0. Both thresholds start over.
- **Failed**: any other status (redirects are not followed), a refused or broken
  connection, or a failure exit code. Counts towards `failure_threshold`.
- **Timed out**: no answer in time. The VM may only be busy, so this counts
  towards `timeout_threshold_sec` instead, measured from the first timeout.
- **Error**: the check could not be carried out, for example because the command
  does not exist. The state is `error`, and the VM is never restarted for it.

Failures and timeouts are counted separately, and neither resets the other. A VM
that alternates between them is restarted when the first threshold is reached.

A health restart stops the VM with its normal grace period, during which it shows
as draining, and starts it again. It does not depend on the restart policy. After
the first restart the VM has to be up for 5 minutes before it is restarted again;
this doubles with each further restart, up to an hour. VMs that are stopped, being
stopped or having their image updated are left alone.

After `max_restarts` restarts without recovering, Nexus **gives up**: the VM keeps
running and being checked, but is not restarted. Ten healthy minutes in a row, an
explicit start, or setting the check again start over.

With `"observe_only": true` the check only observes: states and their events
(`healthy`, `unhealthy`, `health_error`) work as above, but Nexus never restarts
the VM for its health or gives up on it, also after a daemon restart. The
`restart_policy` for crashes is unaffected. Switching a VM to an observe-only
check while a health restart is under way is refused (409) until the VM runs again.

The check survives image updates, clones and export/import. VM responses have:

| Field of `health` | Meaning |
|-------------------|---------|
| `state` | `starting`, `healthy`, `unhealthy` (a threshold was reached) or `error`; only while the VM runs |
| `restarts`, `gave_up` | Health restarts since the VM last recovered, and whether Nexus gave up |
| `last_failure`, `last_failure_at` | The last check that failed or timed out |
| `last_error` | Why the check could not be carried out |

`GET /v1/vms/events` reports `unhealthy`, `healthy`, `health_error`,
`health_restart` and `gave_up` (and `secrets_missing`, see [Secret files](#secret-files)). Each event's `data` is a `workfort.nexus.v1.VmEvent`
([Work-Fort/Proto](https://github.com/Work-Fort/Proto)) in snake_case ProtoJSON, with the VM's
`runs_as`, `state`, `tags` and, while a stop drains, `drain_deadline`. `/metrics` has, labelled with `vm_id` and `vm`:

| Series | Meaning |
|--------|---------|
| `nexus_vm_health{state}` | 1 for the current state |
| `nexus_vm_gave_up{cause}` | 1 if Nexus gave up; `cause` is `health` or `exits` |
| `nexus_vm_restarts_total{cause}` | Automatic restarts since the daemon started |

- Setting a command on an existing VM needs `vm:exec` as well as `vm:launch`.
- Everyone who can see the VM can see the check and its last failure. Keep secrets
  out of the command and path; a command can read them from the VM's environment.
- Output of the VM counts as activity. If it logs every request, an HTTP check
  keeps it from reaching its idle timeout.

### Why a VM exited

`exit_reason` (`Last Exit` in `nexus vm get`) says why a VM last stopped, and
`last_exit_code` has the exit code of its main process:

| `exit_reason` | Meaning |
|---|---|
| `exited` | the main process exited with code 0 |
| `crashed` | the main process exited with another code |
| `oom_killed` | the kernel's OOM killer ended the main process or the VMM |
| `runtime_lost` | code 255, and the VMM, guest agent or containerd shim went away. On a Kata VM every 255 counts, so also that of a main process that exits with 255 itself |
| `stopped` | the VM was stopped through the API |

`exit_detail` has up to 512 bytes of diagnostic detail when there is any, for
example that `/dev/shm` was nearly full when a Kata VM was lost. `exited` events
carry it as `metadata.exit_detail`. The restart policy treats `oom_killed` and
`runtime_lost` like `crashed`.

### Starting VMs at boot

`restart_policy` also says which VMs Nexus starts when it comes up, for example
after a host reboot:

| VM before the restart | `none` | `on-boot` | `always` |
|---|---|---|---|
| running when the host or the daemon went down, or stopped by the daemon's own shutdown | stays stopped | started | started |
| lost its runtime (`runtime_lost`) | stays stopped | started | started |
| exited on its own, with any exit code | stays stopped | stays stopped | started, unless `restart_gave_up` is set |
| stopped explicitly (`stop_hold`) or held | stays stopped | stays stopped | stays stopped |

So `on-boot` brings back what was running and does not wake a VM that had
finished, such as an idle agent that put itself to sleep by exiting. Once such a
VM is started again, the next reboot restores it. VMs that kept running while
only the daemon restarted are left running under every policy.

### Limiting restarts

With `restart_policy: always`, a VM whose main process exited is restarted
without limit. `restart_max_tries` limits the tries in a row, counting starts that
fail:

```bash
nexus vm create web --restart-policy always --restart-max-tries 5
nexus vm restart-policy web always backoff --max-tries 5   # 0 removes the limit
```

`restart_tries` counts them, and starts over once the VM has been up for 10
minutes. At the limit `restart_gave_up` is set, a `gave_up` event is sent, and the
VM stays stopped, also across daemon restarts, until it is started explicitly or
the limit is set again. Health restarts are not counted.

### Identities in policy rules

A rule names callers by how they authenticate, so a person can never pass for an
agent or a cluster peer that has the same name:

| Caller | Named in a rule as |
|--------|--------------------|
| agent (client certificate with the agent suffix), API key | its name, e.g. `agent-runner` |
| cluster peer (other client certificate) | its name or `peer:<name>`, and `cluster:peers` |
| person (OIDC token) | `oidc:<subject>`, its email, or `group:<group>` |

- A person's email counts only when the token's `email_verified` is true.
- Groups from a token that name identities Nexus gives out itself
  (`cluster:peers`, `peer:…`, `system:…`, `oidc:…`, `agent:…`, `user:…`) are ignored.
- `runs_as` names a person only as `oidc:<subject>`.
- With `auth.oidc.subject_claim` set to anything but `sub`, the subject is
  `oidc:<value>` everywhere, also as the owner of what the person creates.
  `nexus config check` warns about claims users can choose (`preferred_username`,
  `name`, `email`, …): prefer `sub`, which the provider assigns.
- Deprecated: with the default `sub` claim, a rule may still name a person by the
  bare subject. The daemon logs a warning naming the `oidc:<subject>` to write
  instead.

### Limiting VM permissions

The authorization policy is a HuJSON file. Its `nexus` rules grant capabilities
to identities. With `vm_scope`, a rule's capabilities cover only some VMs:

```json5
{
  "nexus": [
    // May manage any VM tagged "agent", and any VM it owns.
    {
      "principals": ["agent-runner"],
      "capabilities": ["vm:launch", "vm:exec", "vm:delete"],
      "vm_scope": {"tags": ["agent"], "owner": "self"}
    },
    // May manage every VM: no vm_scope.
    {"principals": ["group:operators"], "capabilities": ["vm:launch", "vm:exec", "vm:delete"]}
  ]
}
```

| Field | A VM is in scope when |
|-------|-----------------------|
| `tags` | it carries any of these tags |
| `owner` | it is owned by the caller; the only value is `"self"` |

With both, either is enough. A policy with an empty, `null`, misspelled or
misplaced `vm_scope` does not load. Neither does a `vm_scope` on a rule that
grants `*`, `node:admin`, `policy:admin` or `policy:delegate`, which always cover every VM, or on a rule for `*` or
`cluster:peers`, which [match every cluster peer](#in-a-cluster).

Several rules can match one identity. A rule's scope applies only to the
capabilities of that rule. If any matching rule grants a capability without a
`vm_scope`, that capability covers every VM.

| Capability | Actions limited by its scope |
|------------|------------------------------|
| `vm:launch` | create, import, clone, start, stop, end the [exec tokens](#exec-tokens) of a VM one created (minting also needs `vm:exec`), env, image, cores and memory, host shares, tags, restart policy, health check, shell, root size, take, restore or clone a snapshot, export, migrate |
| `vm:exec` | exec, streaming exec, console, a health check that runs a command (with `vm:launch`); this also reads and writes whatever the VM's host shares expose |
| `vm:delete` | delete a VM or a snapshot |
| `vm:read` | list and get VMs (`GET /v1/vms`, `GET /v1/vms/{id}`), endpoints included; read-only, see [below](#who-can-read-a-vms-environment-and-logs) |
| `vm:privileged` | give a VM [more rights than usual](#privileged-vms) (with `vm:launch`) |
| `vm:nested-containers` | run [nested containers](#running-containers-inside-a-vm) in a Kata VM (with `vm:launch`), without the rest of `vm:privileged` |
| `drive:create` | create, attach (read-only too), detach, clone, delete, resize, pin-hot or stage-hot a drive; take, restore or roll back a [drive snapshot](#drive-snapshots); the scope covers the drive by its own owner and tags (see [Who may use a drive](#who-may-use-a-drive)) |
| `drive:snapshot-admin` | delete a drive snapshot or change its expiry, manage snapshot schedules, set a drive's snapshot space (see [Drive snapshots](#drive-snapshots)) |
| `device:attach` | attach or detach an already-defined device (see [Host devices](#host-devices)) |
| `host-share:attach` | attach a [restricted host share](#restricted-shares); limited by `share_scope`, not `vm_scope` |

`vm:launch` on a VM includes attaching any configured [host share](#host-shares)
to it that isn't restricted, also one with `read_only: false`, which the VM can
write. A [restricted share](#restricted-shares) also needs `host-share:attach`,
optionally limited by a `share_scope`.

A heartbeat needs `vm:launch` or `vm:exec`. Anything outside the scope is refused
with 403, over HTTP and MCP alike. An identity with a scoped rule needs a `nexus`
rule for each of these capabilities; an `acls` rule alone is not enough for it.

- **New VMs** must be in the caller's `vm:launch` scope. Clones carry no tags, so
  cloning a snapshot needs `"owner": "self"` or a rule without a scope.
- **Templates and networks** are shared with VMs outside any scope, so a scoped
  identity can't update a template or a network's policy.
- **Protected tags**: a tag named in any `vm_scope` decides who may control a VM.
  Only an identity with `vm:launch` from a rule without a scope may add it to or
  remove it from an existing VM. A scoped identity may create a VM with a
  protected tag only if its own `vm:launch` scope names that tag.

#### Host devices

- **Defining** a host device mapping (`POST /v1/devices`, MCP `device_create`,
  or importing an archive that carries devices) chooses the host path, so it
  needs **`node:admin`**.
- **Attaching** or detaching an already-defined device needs
  **`device:attach`**.
- Devices that expose host memory, I/O ports, firmware, CPU registers or raw
  storage are refused for **everyone**, local callers and node admins
  included: `/dev/mem`, `/dev/kmem`, `/dev/port`, `/dev/nvram`,
  `/dev/snapshot`, `/dev/cpu/*`, any block device, and disk, partition,
  device-mapper, loop and SCSI or NVMe passthrough paths (`/dev/sd*`,
  `/dev/nvme*`, `/dev/disk/*`, ...), also when reached through a symlink.
  A device mapping defined before this guard is not attached either.
  To allow one, name its path in the bootstrap config file:

  ```yaml
  devices-allow-dangerous:
    - /dev/sdb
  ```

#### Who may use a drive

A drive is checked on its own owner and tags, whether or not it is attached, and
also after its VM was deleted. A rule's `vm_scope` covers a drive exactly as it
covers a VM: `"owner": "self"` covers drives the caller owns, `tags` covers drives
with one of the tags, and a rule without a `vm_scope` covers every drive that has
an owner.

| Action | Capabilities whose scope must cover the drive |
|--------|-----------------------------------------------|
| get, list (others' drives are left out) | `drive:create`, `vm:launch` or `vm:exec` |
| attach (read-only too), detach, clone, delete, resize, pin-hot, stage-hot | `drive:create` |
| export, snapshot, restore, clone a snapshot or migrate a VM: each attached drive | `drive:create` or `vm:launch` |

- **New drives** are owned by the caller and may carry tags
  (`nexus drive create data --tag agent ...`, `nexus drive clone src copy --tag agent`).
  Owner and tags must be in the caller's `drive:create` scope, and a protected tag
  needs a scope that names it, as for new VMs. A clone doesn't copy the source's
  tags, so a scope by tag needs `--tag`.
- **Drives without an owner** (made before drives had owners, or by the local host
  without an owner) belong to the operator: the local host, cluster peers, `*`,
  `node:admin`, `policy:admin` and `policy:delegate`. Everyone else gets 403 naming the fix. An operator assigns an
  owner and tags:

  ```sh
  nexus drive set-owner data agent-a --tag agent   # replaces owner and tags
  ```

  Over the API it is `PUT /v1/drives/{id}/owner` with `{"owner": ..., "tags": [...]}`,
  over MCP `drive_set_owner`. Only operators may change a drive's owner or tags.
- **Import** gives the drives the importer as owner, with the archive's drive tags
  (or the VM's, for older archives). A **migration** keeps each drive's owner and
  tags.
- The local host, cluster peers and policies without `nexus` rules are not limited.

> **Upgrading:** identities with a `vm_scope` lose access to drives outside it,
> also detached drives that used to be reachable through no VM at all. Existing
> drives without an owner are refused to every identity that isn't an operator
> until one is assigned: list them as an operator (`nexus drive list --json`,
> empty `owner`) and run `nexus drive set-owner` for each.

#### Privileged VMs

Two kinds of VM need another capability in addition to `vm:launch`:

- VMs with `init`, or created with a `template`, which turns it on, on any
  runtime but Kata, need `vm:privileged`, because they have `CAP_SYS_ADMIN` on the
  host's kernel. Without a `runtime`, the daemon's default counts.
- VMs with [`nested_containers`](#running-containers-inside-a-vm), which always run
  on Kata, need `vm:nested-containers` or `vm:privileged`. Prefer
  `vm:nested-containers`: it never allows `init` without Kata.

The capability is needed to create, import, clone or migrate such a VM, and to
change its image. Starting, stopping and restarting one needs nothing new. `init` on Kata
needs only `vm:launch`.

```json5
// May create privileged VMs, but only with the tag "sandbox".
{"principals": ["ci"], "capabilities": ["vm:privileged"], "vm_scope": {"tags": ["sandbox"]}, "limits": {"max_vms": 5}}
// May run nested containers in its own Kata VMs, but no other privileged VM.
{"principals": ["builder"], "capabilities": ["vm:nested-containers"], "vm_scope": {"owner": "self"}, "limits": {"max_vms": 5}}
```

- The `vm_scope` of either works like that of `vm:launch`: a new VM must be in
  both scopes. Clones carry no tags, so a scope by tag doesn't cover them.
- `limits` of all matching rules are combined and the most generous one wins, with
  0 or absent meaning unlimited. Repeat the limits in a rule that adds this
  capability.
- `*`, `node:admin`, `policy:admin` and `policy:delegate` include both. Policies that have only `acls` rules don't
  limit them.

> **Upgrading:** identities with only `vm:launch` can no longer create VMs with
> `init` on runc. Grant them `vm:privileged` if they should. The same goes for
> VMs with a `template`, which used to be ignored without `init`.

#### Who can read a VM's environment and logs

`vm:read` is the read-only right for listing VMs: it allows `GET /v1/vms` and
`GET /v1/vms/{id}` (with `project_id` and `endpoints`). It grants no writes
(create, start, stop, delete), exec, console, logs, `env` or endpoint metrics.
Like any `nexus` capability, it also passes the HTTP check for the other
read-only `GET` requests (drives, templates, networks, node and cluster status
and so on, but not admin paths); each handler's own scope rules then decide what
the caller sees. Grant it to read-only callers such as endpoint registries
instead of `vm:launch`. Any other `nexus` capability also allows the VM reads,
as before.

Every identity that may read VMs sees their names and state. `env` is left out,
and `GET /v1/vms/{id}/logs` returns 403, unless a `nexus` rule grants the caller
`vm:launch` or `vm:exec` for that VM. The local host, cluster peers without a
`vm_scope`, `*`, `node:admin`, `policy:admin` and `policy:delegate` see everything. Policies that have only `acls` rules hide nothing.

> **Upgrading:** this also applies without any `vm_scope`. Read-only rules without
> `vm:launch` or `vm:exec` no longer see `env` or logs.

#### In a cluster

The host that receives a request reads the VM's owner and tags from the VM's
host, checks the caller, and only then forwards the request. If it can't read
them, it answers 502 and forwards nothing. The other hosts may run an older
version, but a host enforces scopes only on requests it receives itself, so
upgrade every host that clients connect to before adding a `vm_scope`.

Hosts trust each other's forwarded requests, so scopes don't limit cluster peers:

- A caller with the shared peer token is always a peer, and never limited.
- A client certificate is a peer unless one of its names ends in the agent suffix
  (`scheduler.auth.mtls.san_suffix`). Without a suffix configured, **every**
  client certificate is a peer, and is in the group `cluster:peers`.
- A certificate that counts as a peer is still limited if a rule with a
  `vm_scope` matches it, by name or through a group. Rules combine as usual, so
  one that grants `cluster:peers` a capability without a scope lifts the limit on
  that capability. Give agents certificates with the suffix to keep them apart.
- Don't put a host's own certificate in a rule with a `vm_scope`: requests that
  it forwards would be limited too. A `vm_scope` for `*`, `cluster:peers` or a
  group containing `cluster:peers` would do that to every host, so such a policy
  does not load. List the identities, or a group of them, instead.

- A scoped identity must send these to the VM's own host: create, import, clone,
  and changes to drives, devices, templates and networks.
- `vm:privileged` and `vm:nested-containers` are checked before forwarding too, so
  a host with an older version can't be used to avoid them. Without `vm:privileged`
  for every VM, a caller who creates a VM with `init`, a `template` or
  `nested_containers` on another host has to name a Kata `runtime`, because that
  host's default is not known. `nested_containers` also needs
  `vm:nested-containers` for every VM then. Without a sufficient capability for
  every VM, clones of privileged VMs must be sent to the VM's own host.
- A forwarded log that is being followed is checked when it starts. On the VM's
  own host it also ends when the VM leaves the caller's scope.
- A migrated VM has no owner on its new host, so `"owner": "self"` no longer
  covers it. Use a tag for VMs that migrate.

#### The identity that runs in a VM

A VM's optional `runs_as` names the identity that runs inside it, such as an
agent. That identity may not stop, change or delete the VM, so a mistake can't
leave it offline: another identity has to do it. Nexus answers 403.

| Refused | Still allowed |
|---|---|
| stop, start, delete, migrate | read, logs, metrics |
| image, cores and memory, root size, environment, shell | exec and console |
| attach or detach drives and devices, restore or delete a snapshot | heartbeat |
| tags, restart policy, stop grace period, health check, `runs_as` itself | take a snapshot, clone, export |

- It applies to every identity, also with `*`, `node:admin` or an `acls` rule,
  and also without a policy. The authenticated identity is compared, exactly; a
  person authenticated by OIDC matches only `oidc:<subject>`, never a bare name.
- The local host and cluster peers are exempt, as for `vm_scope`, and the host
  that receives a request checks it before forwarding it. The daemon's own
  restarts and the reaper are not affected.
- Set it on create (`runs_as`, `--runs-as`) or later with `PATCH`, which works on
  a running VM. That needs `vm:launch` for the VM. It is kept across image
  updates and migration. Clones and imports don't get it.
- It guards against mistakes, not against an administrator, who can use another
  identity or the host.

```bash
nexus vm runs-as agent-vm agent-1      # protect the VM from agent-1
nexus vm runs-as agent-vm --clear
```

#### Testing a policy

`nexus policy check POLICY_FILE TESTS_FILE` checks expectations against a policy.
`vm` describes the VM that an action is for. Without it, the check only says
whether the capability is granted for some VM. A `job_scope` is not checked: a limited
`build:submit` counts as granted.

A test case has these fields: `name`, `username`, `groups`, and either
`capability` or `method` + `path`; `vm` (`owner`, `tags`); the resource checks
`vms`, `cores`, `memory_gib`, `storage_gib`, `gpu`, `allow_root` and
`allow_do_not_reap`, checked against the principal's merged `limits` (no
matching rule denies); and `expect` (`allow` or `deny`). An unknown field is an
error.

```json5
{
  "tests": [
    {"username": "agent-runner", "capability": "vm:exec", "vm": {"tags": ["agent"]}, "expect": "allow"},
    {"username": "agent-runner", "method": "POST", "path": "/v1/vms/db/stop", "vm": {"owner": "someone", "tags": ["db"]}, "expect": "deny"},
    {"username": "agent-runner", "capability": "vm:launch", "allow_root": true, "expect": "deny"}
  ]
}
```

#### Storing the policy in the database

The daemon keeps the policy in its database, as immutable numbered revisions; the
newest is active. With consensus on, revisions are replicated through Raft, so
every node, also one that joins or restarts later, applies the same revision.
A new revision takes effect at once on every node, for HTTP, MCP and VM quota
checks alike, without a restart.

```sh
nexus policy check permissions.hujson tests.hujson          # offline, before pushing
nexus admin policy set permissions.hujson --comment "import" --expected-revision 0
nexus admin policy get                                      # --raw prints the document only
nexus admin policy history
nexus admin policy show 3 --raw
nexus admin policy set new.hujson --dry-run                 # validate only
nexus admin policy rollback 3 --comment "undo onboarding"   # stored again as a new revision
```

| Method | Path | |
|--------|------|-|
| `GET` | `/v1/admin/policy` | the active revision with `raw_policy` (404 when none is stored) |
| `GET` | `/v1/admin/policy/revisions` | revisions, newest first, without documents (`?include_raw=true` adds them) |
| `GET` | `/v1/admin/policy/revisions/{revision}` | one revision with its document |
| `PUT` | `/v1/admin/policy` | store a new revision: JSON `{"raw_policy", "comment", "expected_revision", "dry_run"}`, or the HuJSON document itself with `?comment=` and `?expected_revision=` |
| `POST` | `/v1/admin/policy/rollback` | `{"revision", "comment", "expected_revision"}`: store an earlier revision again |

A document that does not parse or validate is refused with 400, and the active
policy stays. With `expected_revision` (0 when none is stored yet), a write
fails with 409 if another revision became active in between. `?dry_run=true`
validates without storing. On a follower, writes are forwarded to the leader.

`auth.policy_url` and `auth.policy_file` are deprecated: they apply only until
the first revision is stored, after which they are ignored (the daemon logs a
warning while they are still configured). The configuration then needs only what
the daemon starts with: listen address, database, TLS files, OIDC and bootstrap
admins.

**Admin tiers.** The policy routes need one of these:

| Tier | Who | May |
|------|-----|-----|
| super-admin | `auth.bootstrap_admins`, `policy:admin` or `*`, loopback | everything; `policy:admin` grants every capability, as `*` does |
| delegated operations admin | `policy:delegate`, `key:admin` or `admin:keys` | everything a super-admin may do with the policy, API keys and `POST /v1/admin/reload`, except grant, change or revoke super-admin rights |

`policy:delegate` is the admin tier. It grants every capability except `*` and
`policy:admin` by itself, those added in later versions included, so its rule
needs no list of capabilities. Like `*`, `node:admin` and `policy:admin`, it
reaches every VM, drive, host share, image and job; no scope can limit it, and a
policy with a scope on such a rule does not load. Like `*` and `policy:admin`, it
may use all hardware unless its own rule sets hardware limits. Other limits of
its rules apply as written. `key:admin` and `admin:keys` grant only the
administration in the table, and the
[explicit-only grants](#reading-jobs) still have to be given by name.

> **Upgrading:** `policy:delegate` and `policy:admin` used to grant only policy and
> key administration. Before upgrading, move any `vm_scope`, `job_scope`,
> `share_scope` or `image_scope` off rules that grant either (put the scoped
> capabilities in a rule of their own): such a policy no longer loads, and a daemon
> that has it stored does not start. Remove
> `tests` that deny a `policy:delegate` holder another capability: they fail the
> next time the policy is saved. Identities that should only manage keys
> and policy need `key:admin` instead.

The only thing reserved for super-admins is super-admin rights themselves. A
delegated admin gets 403 when a request would:

- add, remove or change a rule granting `*` or `policy:admin`;
- add, remove or change a rule or group naming a super-admin: a bootstrap admin,
  or a principal or group (nested ones included) that such a rule names. That
  covers adding anyone to a super-admin group and adding a super-admin to
  another group;
- switch to or from a policy with only `acls`, or change the `acls` of one:
  without `nexus` rules, whoever the `acls` let `PUT /v1/admin/policy` is a
  super-admin. With `nexus` rules, `acls` are free to edit;
- create, register or revoke an API key of a super-admin.

Everything else is theirs to change, their own rules included: every other
capability with or without a scope, `limits` (also `allow_root`), `tests`, and
rollbacks to earlier revisions. They may also seed the first policy within the
same boundary; while `auth.policy_url` or `auth.policy_file` still applies, that
policy's super-admins must stay as they are.

**Shared policy API (`workfort.policy.v1`).** The same revision store is also
served at `/v1/policy/shared` in the shared WorkFort policy contract (ProtoJSON
`workfort.policy.v1` messages), with the same admin tiers and checks:

| Method | Path | Does |
|--------|------|------|
| `GET` | `/v1/policy/shared` | the active snapshot: revision, `hujson` and the structured `policy` (revision 0 when none is stored) |
| `PUT` | `/v1/policy/shared` | save `draft.hujson` with `base_revision` (or `If-Match`): 200 saved, 409 stale revision, 422 invalid, 403 when a delegated admin's diff changes super-admin rights (nothing is saved) |
| `POST` | `/v1/policy/shared/validate` | the same checks for the caller's tier, never saves |
| `POST` | `/v1/policy/shared/eval` | may `principal` hold `permission` (all known capabilities when empty), under the active policy or a `draft` |
| `GET` | `/v1/policy/shared/capabilities` | every capability, `privileged` for those only super-admins may grant (`*` and `policy:admin`) |
| `GET` | `/v1/policy/shared/revisions`, `/revisions/{revision}` | revision history (`?before=&limit=`) and snapshots |
| `POST` | `/v1/policy/shared/rollback` | save an earlier revision again; 403 when a delegated admin's rollback would change super-admin rights |

Structured drafts (`draft.policy`) are refused with 422: Nexus rules carry
limits and scopes the structured form cannot express, so send HuJSON.

`nexus policy group` and `nexus policy rule` edit groups and rules through this
API. Each edit reads the policy, applies the change, saves it with the revision
it read and, on 409, reads again and retries (up to three times):

```sh
nexus policy group list
nexus policy group add-member agents agent2 --note "onboard agent2"
nexus policy rule list
nexus policy rule add --principal group:agents --capability vm:launch \
  --json '{"vm_scope": {"owner": "self"}, "limits": {"max_vms": 2}}'
nexus policy rule delete 3
```

```yaml
auth:
  require_auth: true
  # subjects, emails or "group:<token group>"; never locked out by any policy
  bootstrap_admins: ["ops-breakglass"]
```

Bootstrap admins are allowed every request whatever the policy says, so a policy
can never lock them out. While no policy is stored and `bootstrap_admins` is
set, only they (and loopback callers) may use the admin routes.

### Limiting job permissions

`build:submit` covers every request that changes jobs or bundles. With
`job_scope`, a `nexus` rule of the [policy](#limiting-vm-permissions) grants it
only for the caller's own build jobs with the listed
[build profiles](scheduler/README.md#builds):

```json5
{
  "nexus": [
    // May build with the profile "render", and control those jobs of its own.
    {
      "principals": ["render-worker"],
      "capabilities": ["build:submit"],
      "job_scope": {"build_profiles": ["render"]}
    }
  ]
}
```

| Action | Allowed with a `job_scope` |
|--------|----------------------------|
| Submit, dry run, validate, render | build jobs with a listed profile, also when a cluster member runs them; no jobs that need the whole cluster |
| `owner` of a new job | the caller's identity, which is filled in when left out; any other name is refused |
| `priority` of a new job | 0 or lower |
| Cancel, pause, resume, requeue | jobs the caller owns that use a listed profile; a requeued job gets at most priority 0 |
| Change the priority, move | no |
| Create, change, delete or sync bundles | no |
| Read jobs | only the jobs the caller submitted, as without a `job_scope` (see [Reading jobs](#reading-jobs)) |
| Read bundles | as without a `job_scope` |

Anything else is refused with 403 and the reason, over HTTP and MCP alike.
`nexus build` sends `$USER` as the owner, so pass the identity with `--owner`.

- **Several rules:** the profiles of all matching rules with a `job_scope` add up.
  A matching rule that grants `build:submit` without one lifts the limit, and so
  do `*`, `node:admin`, `policy:admin` and `policy:delegate`. An `acls` rule does not.
- **Other capabilities** of the rule are not limited. A rule may have a `vm_scope`
  as well.
- **Invalid policies:** a policy does not load if a `job_scope` is empty, `null`,
  misspelled or misplaced, or is on a rule that doesn't grant `build:submit`, that
  grants `*`, `node:admin`, `policy:admin` or `policy:delegate`, or that is for `*` or
  `cluster:peers`.
- **Identities:** a job's owner has only letters, digits, `.`, `_` and `-`, and at
  most 48 characters. An identity with another name can't submit jobs with a
  `job_scope`.
- **Peers:** the local host and cluster peers are not limited, with the same
  [exceptions for certificates](#in-a-cluster) as for `vm_scope`. A limited caller
  can't change jobs or bundles through `/v1/peers/`; it must use the host itself.

What it does not cover:

- Callers without a `job_scope` can write any owner. If one submits a job with a
  listed profile under a limited identity's name, that identity can control it.
- Reads: see [Reading jobs](#reading-jobs).
- `/mcp` needs `node:admin` or an `acls` rule. Such a rule also opens the MCP tools
  that change the queue and the configuration, which `job_scope` doesn't limit.
- Build commands run on the host as the daemon's user unless the profile puts them
  in a sandbox or container. Code in the repository can then call the daemon as
  the local host, which is not limited.

> **Upgrading:** versions without `job_scope` refuse to load a policy that has it.
> Upgrade every host before adding it to a shared policy file.

### Reading jobs

When a policy is in force, an ordinary job is read only by the identity that
submitted it and by callers that read every job. Reads are the job's detail, its
entry in `GET /v1/jobs` (lists and totals count only the jobs the caller may
read), its render, step logs and followed logs, files, engine log, artifacts,
and the MCP job tools.

- **Submitter:** the daemon records the authenticated caller of `POST /v1/jobs`
  as the job's `submitted_by`, namespaced by how it authenticated
  (`<auth method>:<identity>`, for example `oidc:<subject>`, `mtls:<subject>` or
  `apikey:<id>`), so the same name from two methods never matches. It never comes from the job document, and a requeue keeps it.
  The `owner` grants no reads, nor does `build:submit`: a service that submits
  jobs for others (and names them as the owner) reads them as itself.
- **Reading every job:** `node:admin`, and `job:read_all`, which reads every job
  but controls none.
- **Project oversight:** a job bound to a Hive project (`hive_project_id`, below)
  is also read by the project's Leads now (`lead_agent_ids`), by holders of
  `job:read:project:<hive_project_id>`, and by holders of `job:read:team:<team id
  or slug>` for the team that owns the project now. Leads and owning teams come
  from a fresh reading of Hive's directories (`hive_directory_url`, revalidated
  with `If-None-Match` on every decision); when Hive can't be read these paths
  refuse. Nexus reads them as its Hive service identity: the `authz` block's
  `cert_file`/`key_file` (reloaded when renewed), `ca_file` and `token_file`
  (sent as `Authorization: Bearer`, read on every request) when configured,
  else the daemon's own client certificate. Setting `authz.hive_url` alone does
  not turn the directory on; `hive_directory_url` does. An agent oversees only with an explicit active access state in Hive;
  quarantined principals read nothing through oversight. All of it is read only.
- **Project of a job:** `hive_project_id` on `POST /v1/jobs` binds the job to a
  Hive project. The caller needs `job:submit:project:<hive_project_id>`, or, for
  a trusted service submitting for others, `job:assert_project`; the project must
  exist in Hive's directory. A caller holding any `job:submit:project:` grant
  must name one of its projects. The project never changes (requeues keep it),
  and nothing infers it from `owner`, `labels` or `principal`.
- **Delegated reads:** `POST /v1/delegated/jobs/{id}/read`, `/log` and `/artifact`
  (Proto `delegated_job_read.proto`) let a service holding `job:delegated_read`
  read a job for a person or agent, with the same rules as a direct read for that
  viewer. The context must match the stored job's project and current attempt.
  `/artifact` authorizes the viewer and then answers a short-lived signed link
  straight to the node that holds the job (it never sends artifact bytes). The
  link is `GET <origin>/v1/artifact-links/<token>` on that node; the token is the
  only credential and binds the origin, the job and its attempt, the artifact's
  name, SHA-256 digest and size, and the expiry. Before serving, the node checks
  all of them against the job and hashes the file on disk, so a replaced, retried
  or removed artifact never makes an issued link serve anything else. Links and
  tokens are never logged or stored. Configure it per node (bootstrap only):

  ```yaml
  builds:
    artifact_links:
      origin: https://node-a.example:8377   # viewer-reachable; never taken from a request
      key_file: /etc/nexus/artifact-link.key  # >= 32 bytes, the same on every node
      ttl_seconds: 300                        # 60 to 3600
  ```

  Without `artifact_links` the route answers a typed 503 and gives no link.
- **Explicit-only grants:** `job:delegated_read`, `job:assert_project`,
  `job:submit:project:*`, `job:read:project:*` and `job:read:team:*` are granted
  only by name, never by `*`, `node:admin`, `policy:admin` or `policy:delegate`.
- **Jobs without a submitter:** jobs submitted without authentication (local host,
  no policy) and jobs stored before `submitted_by` was recorded. When a policy is
  in force only callers that read every job read them.
- **Control answers:** a caller allowed to cancel, pause, resume, requeue or move
  a job it may not read gets only the job's id, attempt and state back.
- **Peers:** `/v1/peers/{name}/v1/jobs/...` is forwarded only for callers that read
  every job, as the peer takes the read as this daemon's own. A head's own placed
  jobs are read on the head: their output reads are checked against the head's
  job and then fetched from the member. Cluster peers read every job of a member.
- **Without a policy** every caller reads every job, as before.

### Limiting image imports

`image:import` lets an identity load container images into a host's image
store: `POST /v1/images/import` (an OCI or Docker archive), `POST /v1/images/pull`
and `POST /v1/images/sync`. `node:admin` allows them too, as before. With
`image_scope`, a `nexus` rule grants `image:import` only for the listed image
repositories, so an image builder can load the images it builds and can't
overwrite others:

```json5
{
  "nexus": [
    {
      "principals": ["image-builder"],
      "capabilities": ["image:import"],
      "image_scope": {"repositories": ["ghcr.io/example/adjutant", "ghcr.io/example/tools/*"]}
    }
  ]
}
```

`nexus image import FILE` (or `-` for standard input) sends an archive with the
client's usual certificate and token settings:

```sh
podman save --format oci-archive ghcr.io/example/adjutant:1.2.3 | nexus image import -
```

- **Repositories:** an entry is a repository name without tag or digest, or a
  prefix ending in `/*` that covers every repository below it. Every entry starts
  with its registry host (`ghcr.io/example/app`, `localhost/app`,
  `docker.io/library/app`), and references are compared by their full name,
  registry host included: with only `ghcr.io/example/adjutant` listed,
  `evil.example/example/adjutant:v1` is refused. References are normalized as
  Docker does (`app:1` is `docker.io/library/app:1`).
- **Archives:** a limited caller's archive is spooled to the host's temporary
  directory and checked before anything is loaded. It must be uncompressed, and
  every image in it must have a full name (`io.containerd.image.name` or
  `org.opencontainers.image.ref.name` in `index.json`, `RepoTags` in
  `manifest.json`) in a listed repository; otherwise the import is refused with
  403 and the reason. Callers without a scope stream the archive as before.
- **Pull and sync:** the reference's repository must be listed.
- **Several rules:** the repositories of all matching rules with an
  `image_scope` add up. A matching rule that grants `image:import` without one
  lifts the limit, and so do `*`, `node:admin`, `policy:admin` and `policy:delegate`. An `acls` rule does not.
- **Invalid policies:** a policy does not load if an `image_scope` is empty,
  `null`, misspelled or misplaced, names a tag or digest or a repository without
  its registry host, or is on a rule that
  doesn't grant `image:import`, that grants `*`, `node:admin`, `policy:admin` or
  `policy:delegate`, or that is for
  `*` or `cluster:peers`.
- **Peers:** the local host and cluster peers are not limited, as for
  `job_scope`.

> **Upgrading:** versions without `image_scope` refuse to load a policy that has
> it. Upgrade every host before adding it to a shared policy file.

## Architecture

Hexagonal (Ports & Adapters):

```
domain/          Pure types + port interfaces (VMStore, Runtime)
app/             Use cases (VMService, webhook handler)
infra/sqlite/    VMStore adapter (sqlc + goose migrations)
infra/containerd/ Runtime adapter (containerd v2 Go client)
infra/httpapi/   HTTP handlers (stdlib net/http)
cmd/             CLI wiring (Cobra + Viper)
```

## Known Limitations

### Named USER directives in container images

Nexus reads the OCI image config from containerd's content store without
performing client-side overlay mounts. This allows nexus to run as an
unprivileged user (no `CAP_SYS_ADMIN` required).

The trade-off: containerd's `oci.WithImageConfig()` mounts the container's
rootfs to resolve named users (e.g., `USER nginx`) against `/etc/passwd` and
to look up supplemental groups from `/etc/group`. Since we skip that mount,
**only numeric USER directives are supported** (e.g., `USER 1000:1000`).

This does **not** affect processes running inside the VM/container. Once the
container starts, the guest kernel mounts the rootfs normally and all user/group
resolution works as expected. The limitation only applies to the initial process
identity set in the OCI spec at creation time.

If an image uses a named USER directive, container creation will fail with an
error indicating the non-numeric user. To fix this, either:

1. Rebuild the image with a numeric USER (e.g., `USER 1000:1000`)
2. Set a numeric `user` (`UID:GID`) on the VM (see [Container user and root](#container-user-and-root))

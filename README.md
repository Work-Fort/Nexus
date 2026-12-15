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

`GET /metrics` on the scheduler's listener serves its Prometheus series
(`nexus_` prefix). The VM service serves no `/metrics`; `GET
/v1/prometheus/targets` on its listener lists the VMs' node_exporter targets.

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
`nexus-cni-exec`, `nexus-quota`, `nexus-btrfs`, `nexus-dns` and `nexus-nft`.
They are installed `root:nexus`, mode `0750`, so only root and members of
the `nexus` group can execute them. The group is created by
`/usr/lib/sysusers.d/nexus-virt.conf` (package) or `dist/nexus.sysusers`
(`mise run install:local`).

Add the user that runs `nexus.service` (a systemd user unit) to the group,
then log that user out and back in so its user manager picks up the group:

```bash
sudo usermod -aG nexus <user>
```

**Upgrading** from a release that installed the helpers `0755`: the package
upgrade (or a re-run of `install:local`) switches them to `root:nexus 0750`.
Until the daemon's user is in the `nexus` group, the daemon cannot execute
them: it logs the helpers as "not found" and disables the features they back
(quotas, DNS, nft forwarding), and VM networking fails with "permission
denied". Add the user as above, log in again, and restart `nexus.service`.

`nexus-vm-logger`, which records the output of Kata VMs, is not one of them: the
Kata shim runs it, and it needs neither capabilities nor the group.

### Kata Containers

```bash
sudo ln -sf /opt/kata/bin/containerd-shim-kata-v2 /usr/local/bin/containerd-shim-kata-v2
```

Then pass `--runtime io.containerd.kata.v2` to use Kata instead of runc.

## API

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/v1/vms` | Create a VM |
| `GET` | `/v1/vms` | List VMs (optional `?role=agent\|service`) |
| `GET` | `/v1/vms/{id}` | Get a VM |
| `PATCH` | `/v1/vms/{id}` | Update a VM's root size, shell or `stop_grace_sec` |
| `DELETE` | `/v1/vms/{id}` | Delete a VM |
| `POST` | `/v1/vms/{id}/start` | Start a VM |
| `POST` | `/v1/vms/{id}/stop` | Stop a VM (see [Stopping VMs](#stopping-vms)) |
| `POST` | `/v1/vms/{id}/exec` | Execute a command in a running VM |
| `POST` | `/webhooks/sharkfin` | Sharkfin webhook (find-or-create agent) |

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

Without `async` the request waits and returns 204 once the VM has stopped. A
client that disconnects does not shorten the grace period. With `async` it
returns 202 once the signal was sent, and the VM drains in the background:

- `state` stays `running` until the VM has exited, so exec and logs keep
  working. `draining` is true and `drain_deadline` says when it will be killed.
- Once stopped, the VM stays stopped, whatever its restart policy, also across
  daemon restarts and image updates, until it is started explicitly. An `async`
  stop of a VM that is already stopped holds it the same way.

While a VM is being stopped, with or without `async`:

- Stopping it again sends no second signal. An explicit `grace_sec` may shorten
  the remaining time but not extend it. A stop cannot be cancelled.
- Start, image update and migration return 409. Delete goes ahead, giving the VM
  at most 10 more seconds. The reaper and the crash monitor leave it alone.
- If the daemon restarts with `vm-detach-on-shutdown` set, or crashes, it
  carries on with the remaining time and sends no second signal. Without that
  setting, shutting the daemon down gives every VM at most 10 seconds.

```bash
nexus vm create web --stop-grace 5m        # setting for every stop
nexus vm stop-grace web 10m                # change it; 0s restores the default
nexus vm stop web --grace 30m --async      # drain, then stay stopped
nexus vm get web                           # State: draining, Drain Deadline: ...
nexus vm update-image web registry.example/web:v2
nexus vm start web                         # restart policy applies again
```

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
2. Override the user at creation time (not yet implemented)

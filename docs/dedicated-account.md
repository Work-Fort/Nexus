# Running Nexus Under a Dedicated `nexus` Account

Nexus can run in two ways:

- **Personal single-user install:** the daemon runs as your own user
  (`systemctl --user`), reading `~/.config/nexus/config.yaml`. Add yourself to
  the `nexus` group so you can run the privileged helpers.
- **Dedicated account:** on shared desktops and cluster nodes the daemon runs
  as the non-login system account `nexus` (`user@<nexus-uid>.service` with
  linger), with config in `/etc/nexus` and state in `/var/lib/nexus`. Desktop
  users and Nexus are isolated from each other.

The package ships both: `/usr/lib/sysusers.d/nexus-virt.conf` creates the
`nexus` account and group, and `/usr/lib/tmpfiles.d/nexus-virt.conf` creates
its directories.

## The `nexus` group is not a private boundary

Group `nexus` exists so its members can run the setcap helpers (`nexus-netns`,
`nexus-cni-exec`, `nexus-quota`, `nexus-secrets`, `nexus-btrfs`, `nexus-dns`,
`nexus-nft`; installed `root:nexus` mode `0750`). Anyone in the group is
**not** trusted with Nexus state. Everything private is owner-only:

| Path | Mode | Owner |
|---|---|---|
| `/etc/nexus` (non-secret config: `config.yaml`, `env`) | `0750` | `root:nexus` |
| `/etc/nexus/private` (private keys, peer tokens, TLS certs and keys) | `0700` | `nexus:nexus` |
| `/var/lib/nexus` and its `.config`, `.local/share`, `.local/state` | `0700` | `nexus:nexus` |
| Files inside `/etc/nexus/private` | `0600` | `nexus:nexus` |

`nexus.service` sets `UMask=0077`, so databases, Raft state, sockets, keys and
logs the daemon creates are owner-only. Transient units the daemon starts with
`systemd-run --user` (build steps, workloads, engines) don't inherit the
daemon's unit settings, so Nexus sets `--property=UMask=0077` on each of them.
The secret store root and the Raft state directory are created `0700`.

No helper carries `cap_dac_override` or `cap_dac_read_search`. Helpers that
run another program with raised capabilities only run root-owned binaries from
directories no unprivileged user can write: `nexus-btrfs` runs `btrfs` from
`/usr/bin`, `/usr/sbin`, `/bin` or `/sbin` with a fixed `PATH`, and
`nexus-cni-exec` runs a CNI plugin only when the plugin and every directory
above it are root-owned and not group- or world-writable (this also applies to
a custom CNI bin directory). Neither honours the caller's `PATH`.

## Configuration lookup

Without `--config`, the daemon reads, in order:

1. `NEXUS_CONFIG`, when set (it can be set in `/etc/nexus/env`, which
   `nexus.service` loads when present);
2. `~/.config/nexus/config.yaml`, when it exists;
3. `/etc/nexus/config.yaml`, when it is readable.

A personal install keeps working unchanged. The `nexus` account has no
`~/.config/nexus/config.yaml` by default, so it uses `/etc/nexus/config.yaml`.

## Keeping desktop homes out of reach: `denied_host_paths`

`denied_host_paths` is a top-level, bootstrap-only config key: it is read from
the config file at startup, never stored in the database or Raft, and can't be
changed over the API. It is empty by default.

```yaml
denied_host_paths: [/home, /root]
```

Nexus refuses any `host_shares` host path (at startup and again when a VM
starts) and any `scheduler.builds.allowed_volumes` or build profile volume
host path that, once symlinks are resolved on both sides:

- **equals or lies under** a denied path (`/home`, `/home/alice`), or
- **is an ancestor of** a denied path (`/` when `/home` is denied, `/home` when
  `/home/alice` is denied), because mounting it would expose the denied
  folder.

Unrelated paths such as `/srv/models` stay allowed.

## Setup

```sh
# as root, after installing the package
install -m 0640 -o root -g nexus config.yaml /etc/nexus/config.yaml
install -m 0600 -o nexus -g nexus node.key /etc/nexus/private/node.key
usermod --add-subuids 100000-165535 --add-subgids 100000-165535 nexus
loginctl enable-linger nexus
systemctl --user -M nexus@ enable --now nexus.service
```

Point `scheduler.auth.*` key and certificate paths at `/etc/nexus/private/...`.

## Required hardening on shared nodes

- Keep private keys and tokens `0600 nexus:nexus` in `/etc/nexus/private`.
- Audit `getent group nexus` before cutover. Only accounts that must run the
  helpers belong in it; for a dedicated install that is normally just `nexus`.
- Set `scheduler.auth.allow_loopback: false`, or bind only authenticated mTLS/OIDC
  listeners, so a second local desktop user can't control Nexus over
  `127.0.0.1:8377`.
- Set `denied_host_paths` (for example `[/home, /root]`).

## Verification checklist before migrating a host

1. **Cold boot with zero human logins.** Check that `user@<nexus-uid>.service`
   and `nexus.service` come up through linger:

   ```sh
   systemctl status "user@$(id -u nexus).service"
   systemctl --user -M nexus@ status nexus.service
   ```

2. **Real job launch and cleanup.** Run a real build or workload job as
   `nexus`. While it runs, check that its transient unit has `UMask=0077` and
   that files it creates are owner-only; afterwards check the unit is gone:

   ```sh
   systemctl --user -M nexus@ show -p UMask '<unit>'
   systemctl --user -M nexus@ list-units 'nexus-*'
   getent group nexus
   ```

3. **Second desktop user isolation.** Log a desktop user in and out. Check that
   the user, and also a non-`nexus` account that is a member of group `nexus`,
   can't read `/var/lib/nexus`, `/etc/nexus/private`, the Nexus TLS keys or
   database, and can't control the daemon. Check that `nexus`, its child
   units and its helpers can't read `/home/<desktop-user>`, including through a
   `host_shares` entry or an ancestor share (both refused by
   `denied_host_paths`).

4. **Personal install regression.** On a personal machine, check that
   `~/.config/nexus/config.yaml` and `systemctl --user` keep working unchanged.

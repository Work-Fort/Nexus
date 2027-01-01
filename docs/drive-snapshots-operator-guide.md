# Drive snapshots: operator guide

This guide is for the people who run a Nexus cluster and want agents' data
drives (for example the `/state` drive each agent keeps its work on) to be
recoverable, also when the agent itself deletes or overwrites them. The rules
behind it are in [`drive-snapshots-design.md`](drive-snapshots-design.md); the
commands are summarised in the README under *Drive snapshots*.

## 1. What you get

- **Scheduled, read-only snapshots** of the drives you choose, at fixed UTC
  times, kept by retention (the newest N per drive, optionally also a maximum
  age).
- **Out of the VM's reach.** Snapshots live on the host, outside every VM, and
  survive the drive's deletion. A drive that a schedule matches gets one more
  `pre-delete` snapshot when it is deleted, which only a snapshot admin can
  remove.
- **Agents can recover, but can't destroy.** An agent that may change a drive
  may take snapshots of it, restore one as a new drive and roll the drive back
  (a rollback first saves the current data as a `pre-rollback` snapshot). It
  can't delete snapshots, shorten their expiry, change schedules or shrink the
  snapshot space. Those need `drive:snapshot-admin`.
- **Bounded space.** A drive and its snapshots share a limit of the drive's
  size plus its snapshot space. When it is full, writes to the drive fail; no
  snapshot is ever deleted early to make room.

## 2. The protection needs a policy with `nexus` rules

Without a policy, or with a policy that has **no `nexus` rules**, every caller
is exempt from scopes and capabilities: any agent could delete snapshots and
schedules. Nothing in this guide protects anything until the active policy has
`nexus` rules.

Check what is active:

```sh
nexus admin policy get --raw
```

A minimal shape that protects agents' drives (adapt the names):

```json5
{
  "groups": {
    "root":   ["oidc:<your subject>"],
    "backup": ["backup-operator"],
    "agents": ["agent-a", "agent-b"],
  },
  "nexus": [
    // operators: "*" implies drive:snapshot-admin
    {"principals": ["group:root"], "capabilities": ["*"]},
    // a dedicated snapshot admin, limited to agents' state drives
    {"principals": ["group:backup"], "capabilities": ["drive:snapshot-admin", "drive:create"],
     "vm_scope": {"tags": ["agent-state"]}},
    // agents: their own VMs and drives, never drive:snapshot-admin
    {"principals": ["group:agents"], "capabilities": ["vm:launch", "vm:exec", "vm:delete", "drive:create"],
     "vm_scope": {"owner": "self"}, "limits": {"max_storage_gib": 100}},
  ],
}
```

- **Any policy admin may grant `drive:snapshot-admin`**, delegated admins
  (`policy:delegate`, `key:admin`) included; `policy:delegate` holds it already.
  They can also mint keys for its
  holders, so give those capabilities only to identities you trust with
  backups. Store the policy:

  ```sh
  nexus policy check permissions.hujson tests.hujson
  nexus admin policy set permissions.hujson --comment "drive snapshot admins" --expected-revision <n>
  ```

- Never give agent identities `drive:snapshot-admin`, `*`, `node:admin`,
  `policy:admin` or `policy:delegate`.
- The local host, cluster peers and the daemon itself are always exempt, as
  for every other drive action. Keep the daemon's port reachable only from
  where it has to be (see the README on network exposure).
- A scoped snapshot admin (with a `vm_scope`) can manage schedules only for
  selectors inside its scope: a schedule by tag needs a scope that names the
  tag, a schedule by owner needs `"owner": "self"` of that owner, and a
  schedule for every drive (`--all`) needs a rule without a `vm_scope`.

## 3. Schedules for agents' `/state` drives

Mark the drives you want protected so one schedule finds them all. A tag is
the simplest selector: give every agent's state drive the same tag when it is
created (`nexus drive create state --size 20G --mount-path /state --tag agent-state`),
or let an operator add it to existing drives
(`nexus drive set-owner <drive> <owner> --tag agent-state`, which replaces the
drive's tags).

Then create the schedule as a snapshot admin:

```sh
# hourly, keep two days of hourly snapshots, and never more than a week old
nexus drive schedule create agent-state-hourly --tag agent-state \
  --interval 1h --keep 48 --max-age 168h --snapshot-space 10Gi

# plus a daily snapshot at 03:00 UTC kept for two weeks
nexus drive schedule create agent-state-daily --tag agent-state \
  --interval 24h --offset 3h --keep 14
```

- Runs fall on multiples of `--interval` since the Unix epoch, plus `--offset`,
  in UTC. The shortest interval is `15m`.
- Each schedule's retention counts only the snapshots it took. Several
  schedules on one drive (hourly plus daily) each keep their own.
- Manual, `pre-rollback`, `pre-offload` and `pre-delete` snapshots never count
  towards `--keep`, so an agent can't push scheduled snapshots out by taking
  many of its own.
- A schedule can also select drives by owner (`--owner agent-a`), one drive
  (`--drive <name or id>`) or every drive (`--all`).
- The daemon on each drive's node runs the schedule. After downtime it takes
  one catch-up snapshot, not one per missed run. Failed and skipped runs (a
  cold drive is skipped) appear in `nexus drive schedule list` under LAST
  ERROR and in the log.
- `nexus drive schedule pause|resume <name>` stops and restarts a schedule.
  `nexus drive schedule delete <name>` keeps its snapshots as manual snapshots
  (which never expire); `--delete-snapshots` deletes them too.

## 4. Snapshot space

A drive and all of its snapshots may hold the drive's size plus its snapshot
space. A snapshot costs nothing when it is taken and grows as the drive
overwrites data the snapshot still holds, so the space needed depends on how
much of the drive changes within the retention window.

- The snapshot space is the largest `--snapshot-space` of the schedules
  matching the drive, else the drive's own setting, else the drive's size
  (`0` means the drive's size).
- Set one drive's own space: `nexus drive snapshot-space <drive> 20Gi`.
- The space counts against the owner's storage quota (`max_storage_gib`) as
  declared bytes, for as long as the drive or any of its snapshots exists. A
  schedule you set applies even if it puts the owner over quota; plan the
  quota with the snapshot space in it.
- When the space is full, writes **to the drive** fail with "disk quota
  exceeded", the drive shows `snapshot_space_full` (also in the web UI), and
  the health check `drive-snapshot-space` degrades. Raise the space or delete
  snapshots; Nexus never deletes one for you.
- Alert before that happens. The README's *Drive snapshot space* section has
  the `NexusDriveSnapshotSpaceHigh` alert rule on
  `nexus_drive_snapshot_space_used_ratio` (80% for 15 minutes); route it to
  the operator.
- Without the quota helper (`nexus-quota`) nothing is enforced; only the
  declared charge applies.

## 5. Recovering data

```sh
nexus drive snapshot list <drive>               # also works for a deleted drive's name or ID
nexus drive snapshot restore <id> <new-drive>   # a new drive; --mount-path once the source is deleted
nexus drive snapshot rollback <id>              # replace the drive's data; its VMs must be stopped
```

- Restoring makes a new drive and never touches the old one. It needs
  `drive:create` on the source drive, and the new drive is checked like any
  new drive (owner, tags, quota).
- A rollback needs `drive:create` on the drive and `vm:launch` on every VM it
  is attached to. Newer snapshots stay, and the pre-rollback snapshot keeps
  the data from just before, so a rollback can itself be undone. A cold drive
  is staged back first.
- Snapshots stay on the node they were taken on. After a VM migrates, its old
  snapshots are restorable on the old node as snapshots of a deleted drive.

## 6. Housekeeping

- Deleted snapshots keep their record (who, when, why: `admin`, `retention`
  or `schedule-deleted`) for 90 days: `nexus drive snapshot list --deleted`.
- `nexus drive delete` says how many snapshots of the drive remain and until
  when. A deleted drive's space is freed only when its last snapshot goes.
- Give a manual snapshot an expiry, or remove one:
  `nexus drive snapshot expire <id> 720h|2027-01-31T00:00:00Z|never`.
- Every snapshot and schedule change is logged with the caller as
  `principal` (`daemon` for schedule runs and expiry).

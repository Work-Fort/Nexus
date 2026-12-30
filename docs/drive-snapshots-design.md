# Drive snapshots: scheduled, read-only, and out of the VM's reach

Status: **approved design** (@workfort, with the two additions in rules 3 and
9; work item: scheduled
read-only drive snapshots that the drive's own VM can't delete). It builds on
[drive-access-design.md](drive-access-design.md), which decides who may use a
drive. This document comes first, before the code.

## 1. Problem

A drive such as an agent's `/state` drive has no backup that the agent can't
destroy. The agent's VM holds its own Nexus client certificate. If a hostile
binary runs inside the VM, it can use that identity to delete or overwrite the
drive and every copy of it that the identity can reach. "Out of the agent's
reach" therefore means out of reach of the VM's filesystem **and** of the
VM's own Nexus identity.

## 2. Current behaviour (checked against `master` at `f833f431`)

- `CreateSnapshot` / `RestoreSnapshot` (`internal/app/snapshot.go`) snapshot a
  VM's rootfs and every attached drive, but only while the VM is **stopped**.
  `DeleteSnapshot` needs only `vm:delete` for the VM. So the VM's own identity
  can delete them whenever its rules grant `vm:delete` on its VM.
- `CloneDrive --allow-live` (`internal/app/drive_clone.go`) takes a
  crash-consistent read-only btrfs snapshot of a drive that is attached
  writable, then makes a writable **drive** from it. The new drive can be
  deleted again by anyone whose `drive:create` scope covers it. A snapshot kept
  with `snapshot_name` has no database record, so nothing lists, restores or
  expires it.
- `BtrfsStorage.SnapshotVolume` (`internal/infra/storage/btrfs.go`) creates
  read-only snapshots in `<drives dir>/.snapshots/<name>`. VM snapshots use the
  names `<drive>@<snapshot>`, and kept clone snapshots use whatever name the
  caller chose. A VM sees only its own drive subvolumes, bind-mounted one by one,
  never the drives directory.
- Deleting a drive, or a VM together with its drives, removes the subvolume.
  Nothing outlives it.
- Quotas: `nexus-quota set-limit` puts a referenced-bytes limit on a drive's
  level-0 qgroup. The owner's storage quota (`usedStorageBytesForOwner`,
  `internal/app/vm_service.go`) adds up the **declared** sizes of root disks
  and drives, not what they really use.
- `BtrfsReplicator` (`internal/infra/storage/replication.go`) and the live
  stream runner can send drives incrementally, but nothing uses them for VM
  drives yet.
- Cold tiering (`docs/cold-drive-tiering.md`) replaces an idle drive's hot
  volume with a send stream in the cold directory.
- Runtime policy changes that touch `*` or `policy:admin` need the super-admin
  tier (`internal/infra/auth/admin_tier.go`). Delegated admins (`policy:delegate`,
  `key:admin`) can't make them.

## 3. Rules

1. **A drive snapshot is a read-only btrfs snapshot of one drive, plus a
   database record.** It is crash-consistent: what a power cut at that moment
   would have left. It can be taken while the drive is attached writable to a
   running VM. Applications that need more than that (SQLite in WAL mode,
   fsync'd files) get exactly what they would get after a crash.
2. **Snapshots live outside every VM.** On disk they live at
   `<drives dir>/.drive-snapshots/<drive id>/<snapshot id>`, a directory that
   is never mounted into a VM and that the VM snapshot and clone names can't
   collide with. Only the host can make them writable again, and Nexus never
   does that: restoring always makes a new writable snapshot from them.
3. **Snapshots outlive their drive.** Deleting a drive (also with its VM, or
   when its VM migrates) keeps its snapshots. They keep the drive's ID, name,
   owner and tags as they were when the drive was deleted, and they expire only
   by retention (rule 8). That is the whole point: if the agent deletes its
   drive, the backup is still there.

   **`pre-delete` snapshot.** Before a drive that an enabled schedule matches,
   or that already has snapshots, is deleted (directly or with its VM), the
   daemon takes a `pre-delete` snapshot of it. It never expires by schedule or
   retention; only `drive:snapshot-admin` removes it. So a deletion nobody
   notices until after retention still leaves one copy, and a deleted drive
   keeps at most one such snapshot, charged to the owner's quota like any
   other. A migration moves the drive and takes none. Drives no schedule
   matches and that have no snapshots (for example short-lived worker drives)
   get none either.
4. **Who may do what.** A snapshot is authorized like its drive (the drive's
   current owner and tags; for a deleted drive, the recorded ones), using the
   drive-access rules: `vm_scope` covers it, unowned drives belong to the
   operator, and the same callers are exempt (`*`, `node:admin`, local host,
   cluster peers, the daemon itself, everyone when the policy has no nexus
   rules).

   | Action | Capability whose scope must cover the drive |
   |---|---|
   | list, get snapshots and schedules (filtered, not refused) | `drive:create`, `vm:launch` or `vm:exec` |
   | take a manual snapshot | `drive:create` |
   | restore as a new drive | `drive:create` on the source drive; the new drive is checked like a new drive (drive-access rule 6) |
   | roll back a drive | `drive:create` on the drive, plus `vm:launch` on every VM it is attached to |
   | delete a snapshot, change its expiry | **`drive:snapshot-admin`** |
   | create, change, pause or delete a schedule; set a drive's snapshot space | **`drive:snapshot-admin`** (covering every drive the selector names; a selector without owner or tags needs an unscoped rule) |

   None of the actions an agent may take loses data. A manual snapshot
   can't be deleted by the agent that took it. Restoring makes a new drive.
   A rollback first takes a `pre-rollback` snapshot of the current state.
5. **`drive:snapshot-admin` is a protected capability.** Only the super-admin
   tier may put it into a rule, as for `*` and `policy:admin`, so an identity
   with `key:admin` or `policy:delegate` can't mint a key that holds it.
   Agent identities never hold it. The route ACL admits it for the snapshot
   admin routes (section 5); `node:admin` and `*` imply it as today.
6. **Schedules are runtime settings in the database**, not config. A
   schedule has:
   - a **selector**: one drive (by ID), or `owner` and/or `tags` (it covers
     drives whose owner matches, or that carry one of the tags, matched the
     same way as `vm_scope`), or every drive (`all: true`);
   - an **interval** (a Go duration, at least `15m`) and an **offset**. Runs
     fall on multiples of the interval since the Unix epoch, plus the offset,
     in UTC. For example `interval 24h offset 3h` runs daily at 03:00 UTC. No
     cron syntax is needed;
   - **retention**: `keep` (1–1000, the newest N snapshots of this schedule
     for each drive), and optionally `max_age` (also expire snapshots older
     than this, but always keep the newest one);
   - **snapshot space** (rule 9);
   - `enabled`, the creating principal, and timestamps.

   A drive matched by several schedules gets snapshots from each one. Each
   schedule's retention applies only to the snapshots it took.
7. **The daemon runs the schedules** on the drive's node (drives are local to a
   node). If the daemon was down at a run time, it takes one catch-up snapshot
   when it starts, not one per missed run. A run that fails is retried at the
   next run time and recorded on the schedule (`last_run_at`, `last_error`)
   and in the log.
8. **Expiry is done only by the daemon, and only by retention.** Manual,
   `pre-rollback`, `pre-offload` and `pre-delete` snapshots don't count towards any
   schedule's `keep`. So no caller can push scheduled snapshots out of the
   window by taking many snapshots of its own. Manual snapshots never expire
   unless an admin gives them an expiry, and a caller may give its own manual
   snapshot an expiry when it takes it. `pre-rollback` snapshots expire after
   `max(7 days, the longest max_age of the drive's schedules)`. Snapshots of a
   deleted drive keep expiring under the schedule that took them. When a
   schedule is deleted, the admin chooses whether its snapshots are deleted
   with it or kept as manual snapshots (the default).
9. **Space is bounded and charged, and it never costs a snapshot.** For each
   drive with snapshots, Nexus creates a level-1 qgroup that holds the drive
   and all of its snapshots, and limits its exclusive bytes to
   `size + snapshot space`. The snapshot space is the largest `snapshot_space`
   of the schedules matching the drive, or else the drive's own setting, and
   defaults to the drive's size.
   - A new snapshot costs nothing at first. It grows as the drive overwrites
     data the snapshot still holds. The drive's own limit (its size) is
     unchanged.
   - When the group is full, writes **to the drive** fail with "disk quota
     exceeded". The daemon never deletes a snapshot early to make room:
     otherwise a hostile VM could destroy its backups just by churning data.
     The daemon reports `snapshot_space_full` on the drive (drive response, a
     health warning, the log), and an admin raises the space or deletes
     snapshots.
   - **Early warning.** Each drive's snapshot group usage is exported as a
     metric (`nexus_drive_snapshot_space_used_ratio{drive,owner,node}`, used
     bytes over `size + snapshot space`), and the operator docs ship an alert,
     `NexusDriveSnapshotSpaceHigh`, at 0.8 for 15 minutes, routed to the
     operator, so the space is raised before the drive stops taking writes.
   - The owner's storage quota counts each drive's snapshot space as
     declared bytes, alongside the drive's size, for as long as the drive or
     any of its snapshots exists. A manual snapshot of a drive that has no
     snapshot space yet must fit the caller's quota. A schedule set by an
     admin is applied even if it puts the owner over quota (the admin's
     decision); the usage view shows it.
   - Each snapshot record shows its measured exclusive bytes (refreshed by the
     scheduler pass), for information only.
   - Without the quota helper (quotas off), nothing is enforced, and only the
     declared charge applies.
10. **Restore.**
    - *As a new drive*: `CloneVolume` from the snapshot into a new drive with
      the source drive's size (or the recorded size for a deleted drive), a
      new owner and tags as for clone, and a quota as for clone. This works
      also when the source drive was deleted.
    - *Roll back*: the drive must exist and be hot or staged back, and every VM
      it is attached to must be stopped. Those VMs are locked for the duration.
      Nexus first takes a `pre-rollback` snapshot, then replaces the drive's
      volume with a writable snapshot of the chosen one (`RestoreVolume`),
      sets its quota again and puts it back into the drive's level-1 qgroup.
      Newer snapshots stay.
11. **Cold drives.** Snapshots stay on the hot tier. Before offloading a drive
    that an enabled schedule matches, the daemon takes a `pre-offload`
    snapshot under that schedule if the drive was written after its newest
    snapshot. A cold drive's scheduled runs are skipped (it can't change while
    cold) and recorded as `skipped: cold`. Scheduled runs don't stage a drive
    back. Taking a manual snapshot or rolling back stages it back first, as
    clone does today. Rolling back a cold drive leaves it hot, and its cold
    stream is removed after the hot record is durable, as staging back does.
    Moving snapshots to the cold tier (as incremental streams) is later work,
    not part of this design.
12. **Replication.** When drive replication is wired up for VM drives, the
    scheduled snapshots become the replication points: each run sends the new
    snapshot incrementally, with the previous replicated one as parent, and
    the replica keeps the same snapshot set. The primary's daemon applies
    retention on both sides, and an admin's delete reaches the replica too.
    The replica is a permanent node, never an `ephemeral` one. Until
    replication exists for VM drives, snapshots are local to the drive's
    node.
13. **Migration and export.** Snapshots stay on the node they were taken on.
    Migrating a VM moves the drive but not its snapshots; they become
    snapshots of a deleted drive on the old node (rule 3) and can still be
    restored there as new drives. The destination's schedules apply to the
    drive from then on. Export archives don't include drive snapshots.
14. **Audit.** Every snapshot change is logged with the caller as `principal`
    (`daemon` for schedule runs and expiry): create, restore, rollback, expiry
    change, delete, expiry by retention, and every schedule and snapshot space
    change. A deleted snapshot keeps its record as a tombstone (`deleted_at`,
    `deleted_by`, `delete_reason`: `admin`, `retention` or `schedule-deleted`)
    for 90 days, listed with `--deleted`. The daemon removes old tombstones.

## 4. Data

SQLite migration `035`, PostgreSQL `024`:

- `drive_snapshots`: `id`, `drive_id`, `drive_name`, `node_id`, `owner`,
  `tags` (JSON; the drive's at creation, updated when the drive is deleted),
  `size_bytes` (the drive's at creation), `name` (unique per drive among the
  live ones; schedule runs are named `<schedule>-<UTC timestamp>`), `kind`
  (`manual`, `scheduled`, `pre-rollback`, `pre-offload`, `pre-delete`), `schedule_id`
  (nullable), `created_at`, `created_by`, `expires_at` (nullable),
  `exclusive_bytes`, `deleted_at`, `deleted_by`, `delete_reason`.
- `drive_snapshot_schedules`: `id`, `name` (unique), `drive_id`, `owner`,
  `tags` (JSON), `all_drives`, `interval_seconds`, `offset_seconds`, `keep`,
  `max_age_seconds`, `snapshot_space_bytes` (0 = the drive's size),
  `enabled`, `created_by`, `created_at`, `updated_at`, `last_run_at`,
  `last_error`.
- `drives.snapshot_space_bytes` (default 0 = the drive's size), and
  `drives.snapshot_qgroup` (the level-1 qgroup ID, empty until the first
  snapshot).
- Domain: `domain.DriveSnapshot`, `domain.DriveSnapshotSchedule`,
  `domain.DriveSnapshotStore`. Storage port additions:
  `SnapshotDrive(ctx, volume, driveID, snapID)`,
  `DeleteDriveSnapshot`, `CloneFromDriveSnapshot`,
  `RollbackFromDriveSnapshot`, `EnsureSnapshotGroup(ctx, volume, driveID,
  limitBytes) (qgroup string, err error)`, `SnapshotUsage`. The noop
  backend answers `ErrValidation` ("drive snapshots need btrfs").
- `nexus-quota` gains `group-ensure <btrfs-dir> <level-1 id> <limit>`,
  `group-assign <path> <level-1 id>` and `usage <path>`. New snapshots join the
  group as they are created (`btrfs subvolume snapshot -i`), which needs no
  rescan. Assigning an **existing** drive volume to its group once marks qgroup
  data inconsistent. The helper then runs a rescan and waits for it, so a
  drive's first snapshot can take as long as a rescan of the filesystem.
- New drives start in **no** group (only their own `0/<id>` qgroup), so their
  copy-on-write clones keep the qgroup numbers consistent. The first snapshot
  joins the group only with positive evidence that no rescan is needed:
  `qgroups/inconsistent` must read exactly `0` (a missing or unreadable flag
  fails closed), and the drive's `0/<id>` must hold everything it references
  exclusively. A drive that shares data with another volume or snapshot (a
  CoW clone, or the source of one) is refused with 409 and nothing is left
  behind: no group, no recorded `snapshot_qgroup`, no snapshot. Re-joining a
  drive already in its group (after a rollback) is not refused for sharing
  data with its own snapshots. Both checks sync the filesystem before they
  read the counters, so a snapshot right after a CoW clone sees its sharing.
  A snapshot into an existing group also requires consistent qgroups and
  `1/G.Exclusive == 1/G.Referenced`: sharing among the group's members is
  fine, data shared with a volume outside the group is refused with 409.
- A volume or snapshot in a group is never CoW-cloned out of it. Drive clone
  (`POST /v1/drives/clone`) and snapshot restore take `allow_full_copy`
  (default `false`): without it, a grouped source fails with 409 before
  anything is copied; with it, the new drive is a full copy streamed through
  an `io.Pipe` from `btrfs send` into `btrfs receive` (no temporary file),
  staged, limited and only then published. The copy is sent from a pinned
  read-only snapshot (the retained clone snapshot when there is one), which
  is also what is measured. Full copies reserve their bytes per
  filesystem (shared by every owner and drive) and must leave
  `max(5 GiB, 15% of the filesystem)` free; a copy that does not fit next to
  the ones in flight fails with 409. VM snapshot clones of grouped drive
  volumes fail with 409.
- `nexus-quota group-detach <path> <level-1 id>` takes a volume out of its
  group and destroys the group, refusing while the group has another member;
  it is idempotent and never rescans: when the kernel marks qgroups
  inconsistent, the operator runs one rescan per node after every unused
  group is detached, and first snapshot joins fail closed until then. At
  start, before the API listens, the daemon detaches every local drive that
  has no snapshots (older versions grouped drives at creation) and clears its
  recorded group. A drive that pass fails on (for example while a transient
  clone volume still sits in its group) is retried after 5 s, 15 s and 60 s,
  then on every snapshot space pass, until it is detached, gets a snapshot,
  or is gone. Only those drives are retried: a drive whose snapshots are
  deleted at runtime stays in its group, since detaching it would mark the
  qgroups inconsistent without the operator asking.

## 5. API, CLI, MCP

| Route | ACL capability | CLI |
|---|---|---|
| `GET /v1/drive-snapshots?drive=&deleted=` | authenticated, filtered | `nexus drive snapshot list [<drive>] [--deleted]` |
| `POST /v1/drive-snapshots` `{drive, name, expires_in}` | `drive:create` | `nexus drive snapshot create <drive> [<name>] [--expires-in 72h]` |
| `GET /v1/drive-snapshots/{id}` | authenticated, filtered | `nexus drive snapshot get <id>` |
| `POST /v1/drive-snapshots/{id}/restore` `{name, mount_path, owner, tags, allow_full_copy}` | `drive:create` | `nexus drive snapshot restore <id> <new drive>` |
| `POST /v1/drive-snapshots/{id}/rollback` | `drive:create` | `nexus drive snapshot rollback <id>` |
| `PATCH /v1/drive-snapshots/{id}` `{expires_at}` | `drive:snapshot-admin` | `nexus drive snapshot expire <id> <time\|never>` |
| `DELETE /v1/drive-snapshots/{id}` | `drive:snapshot-admin` | `nexus drive snapshot delete <id>` |
| `GET/POST /v1/drive-snapshot-schedules`, `GET/PATCH/DELETE …/{id}` (`?snapshots=keep\|delete`) | non-GET: `drive:snapshot-admin` | `nexus drive schedule list\|create\|update\|pause\|resume\|delete` |
| `PUT /v1/drives/{id}/snapshot-space` `{bytes}` | `drive:snapshot-admin` | `nexus drive snapshot-space <drive> <size>` |

The new resources live under their own path prefixes, not under
`/v1/drives/{id}/…`, so the route ACL (`capabilitiesForHTTP`) can tell them
apart from drive changes without parsing drive names. The service checks each
action's scope as in rule 4. MCP tools: `drive_snapshot_list`, `_create`,
`_restore`, `_rollback`, `_delete`, `_expire`, and `drive_schedule_*`. Drive
responses gain `snapshot_count`, `snapshot_space_bytes` and
`snapshot_space_full`. The web UI shows a drive's snapshots and schedules on
the drive page. Changing them is offered only to callers who hold
`drive:snapshot-admin`.

## 6. Effect on existing deployments

- Nothing changes until someone takes a snapshot or creates a schedule.
- With no policy, or a policy without nexus rules, every caller is exempt, so
  the protection needs a policy that has nexus rules. The operator guide must
  say so.
- VM snapshots (`/v1/vms/{id}/snapshots`) and kept clone snapshots are
  unchanged and are not drive snapshots.
- Deleting a drive no longer frees all of its space while it has snapshots.
  The drive response and `nexus drive delete` say how many snapshots remain,
  and until when.

## 7. Work items (after approval)

1. Store, domain and migrations; storage port and `nexus-quota` group
   commands; manual create, list, get and restore as a new drive; snapshots
   survive drive deletion, with the `pre-delete` snapshot. Includes the `drive:snapshot-admin` capability,
   its super-admin protection, the route ACL and audit tombstones.
2. Rollback, with the `pre-rollback` snapshot and VM locking.
3. Schedules and retention: schedule CRUD, the daemon's run and expiry loop,
   catch-up after downtime, and `pre-offload` snapshots with cold tiering.
4. Snapshot space: level-1 qgroups, the declared quota charge,
   `snapshot_space_full`, usage refresh, the
   `nexus_drive_snapshot_space_used_ratio` metric and the
   `NexusDriveSnapshotSpaceHigh` alert (80%).
5. CLI, MCP, web UI (Playwright screenshots at 1440x900 and 390x844, light
   and dark), and operator docs.
6. Later, after drive replication for VM drives exists: replicate snapshots
   (rule 12). Also later: move snapshots to the cold tier, and carry
   snapshots along with a migration.

## 8. Decisions (@workfort, #nexus#1697)

- `drive:snapshot-admin` is grantable by the super-admin tier only.
- When snapshot space is full, writes to the drive fail, with an alert at 80%
  first (rule 9).
- Snapshots of a deleted drive keep expiring by their schedule, and a
  `pre-delete` snapshot that never expires by schedule is kept (rule 3).

# Cold drive tiering

Nexus can move the btrfs drives of idle VMs off the drives directory (hot,
usually NVMe) into a cold directory, as `btrfs send` stream files, and stage
them back when they are used again.

## Setup

The cold directory may be local or on NFSv4.2. Nexus uses only plain file
operations there (create, write, fsync, rename, remove), never btrfs ioctls.

1. Create and mount the directory yourself. Nexus never creates it.
2. Mark it, once, with the directory mounted:

   ```sh
   nexus drive cold-init /path/to/cold
   ```

   This writes a `.nexus-cold-store` marker file. While the marker isn't
   visible (for example the share isn't mounted), Nexus offloads nothing and
   settles no interrupted transfer, and logs an error, so drives never land on
   the local disk under an empty mount point.
3. Start the daemon with `--cold-drives-dir /path/to/cold` (or
   `cold-drives-dir` in the config file). The drives directory must be on
   btrfs.

| Setting | Default | Meaning |
|---|---|---|
| `cold-drives-dir` | empty (off) | The marked cold directory |
| `cold-drives-cooldown` | `24h` | How long a drive must be idle before it is offloaded |
| `cold-drives-compress` | `true` | Write new streams zstd-compressed |
| `cold-drives-scan-interval` | `5m` | How often to look for idle drives |
| `cold-drives-max-concurrent` | `1` | How many offloads run at once |
| `cold-drives-offload` | `true` | `false` keeps only staging back (see below) |

## What counts as idle

A drive is idle when it isn't pinned (`nexus drive pin-hot`) and every VM it
is attached to is stopped, with no automatic restart pending, for the
cooldown, or it has been detached for the cooldown. The drives of a VM that
was created but never started count as idle from the VM's creation (or the
daemon's start, whichever is later). A drive that uses more than its size
(possible without quota enforcement) is kept hot, because staging back bounds
the receive at the drive's size.

## Staging back

Starting a VM (by hand, at boot, or by an automatic restart), attaching,
cloning, snapshotting, restoring a snapshot and exporting all stage cold
drives back first. To stage a drive back now:

```sh
nexus drive stage-hot <drive>
```

The received volume is synced to disk before the drive is recorded hot, and
the cold stream is removed only once that record is durable in the database
(SQLite writes tier changes with `synchronous=FULL`; a committed PostgreSQL
transaction is durable already). A hot drive has no stream in the cold
directory.

## Turning tiering off or downgrading

Cold drives can only be staged back while tiering is on. Before unsetting
`cold-drives-dir`, moving the drives directory off btrfs, or downgrading to a
release without tiering, stage every drive hot:

1. Restart with `--cold-drives-offload=false`, so nothing new is offloaded.
2. Run `nexus drive stage-hot` for each drive whose tier (`nexus drive list`)
   isn't `hot`.
3. Then turn tiering off.

Staging back removes each drive's stream, and deleting a drive removes its
stream whenever `cold-drives-dir` is set (also with offloads off, and when
tiering stays off because the drives dir isn't btrfs), so a drained cold
directory holds nothing but its marker.

With tiering off, using a drive that isn't hot fails with a clear error, and
the daemon logs the affected drives at start.

## Crash safety

An offload writes the stream to a temporary file, syncs it, writes its
SHA-256 sidecar, renames it into place, reads it back to the end to check the
digest, records the drive cold (durably), and only then removes the hot
volume. Every tier change is durable before Nexus acts on it.

At daemon start, before any VM is restored, Nexus removes leftover temporary
files and receive staging directories and settles drives a crash left between
tiers. Recovery never deletes a hot volume: where a drive has both a hot
volume and a complete cold stream, it moves the volume aside to
`<drives dir>/.quarantine-<drive>-<timestamp>`, keeps the stream, and logs an
error with the path. Inspect a quarantined volume (it may hold writes newer
than the stream, if the database lost a recent change) and remove it by hand
(`btrfs subvolume delete`) once you no longer need it.

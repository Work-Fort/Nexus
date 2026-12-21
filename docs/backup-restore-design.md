# Backup/Restore Design

Approved design for feature #4 from `docs/remaining-features.md`.

## Summary

Self-contained portable export of a VM and its drives as a `.tar.zst` archive.
Uses btrfs send/receive for drive data and containerd image export for the OCI
image. Import recreates everything to a startable state on any Nexus instance
with a btrfs filesystem.

## Archive Format

```
manifest.json               # VM config + drive/device metadata
image.tar                   # OCI image (containerd export)
drives/
  <drive-name>.btrfs        # btrfs send stream per drive
```

The entries come in this order: `manifest.json` first, then `image.tar`,
then the drives. Import reads the archive as one stream and relies on that
order: it refuses an archive that does not start with `manifest.json`, or
that has a drive before `image.tar`. Entries it does not know, and drive
streams for drives the manifest does not list, are skipped.

### manifest.json

```json
{
  "version": 1,
  "vm": {
    "name": "worker",
    "role": "agent",
    "image": "docker.io/library/alpine:latest",
    "runtime": "io.containerd.kata.v2",
    "root_size": "10G",
    "dns": {
      "servers": ["172.16.0.1"],
      "search": ["nexus.local"]
    }
  },
  "drives": [
    {"name": "data", "size": "5G", "mount_path": "/data"}
  ],
  "devices": [
    {
      "name": "gpu",
      "host_path": "/dev/vfio/42",
      "container_path": "/dev/vfio/42",
      "permissions": "rwm",
      "gid": 109
    }
  ]
}
```

- `version` field for future compatibility.
- VM fields use user-facing values (k8s size strings, not raw bytes).
- IDs, IPs, timestamps, and netns paths are NOT exported — regenerated on import.
- Devices included only if caller opts in (`include_devices=true`).

## Export Flow

1. Validate VM exists and is **stopped** (reject running VMs with 409).
2. Build `manifest.json` from VM record + attached drives + optionally devices.
3. Open a tar.zst writer on the response body (HTTP) or file (CLI).
4. Write `manifest.json` to the archive.
5. Export the OCI image via containerd into a spool file, then copy it into
   the archive as `image.tar`.
6. For each drive: `btrfs send` of a read-only snapshot of the drive into a
   spool file (the storage backend takes and removes the snapshot), then copy
   it into the archive as `drives/<name>.btrfs`.

A tar entry needs its size before its data, and neither the image export nor
a send stream knows its size in advance. Each is therefore spooled to a file
in the spool directory (`spool-dir`, by default `<state-dir>/spool`) and
copied into the archive from there; the file is removed afterwards. Memory use
stays bounded whatever the size of the image or drives; disk use peaks at the
size of the largest entry. Keep `spool-dir` on disk, not on a tmpfs.

Over HTTP the archive is streamed as it is written. An error found before
the first byte (VM running, not found, not allowed) is answered with its
status. An error found later can't change the status any more, so the server
drops the connection instead of ending the response, and the client sees an
incomplete download rather than a short archive that looks complete.

## Import Flow

The archive is read as one stream; no entry is held in memory whole.

1. Decompress and open the tar reader.
2. Read `manifest.json`, the first entry (at most 4 MiB), and validate its
   version and required fields.
3. Check devices, host shares, name conflicts (VM name, drive names: 409 if
   either exists), sizes and quotas, before anything is created.
4. Import the OCI image via containerd `client.Import`, reading the
   `image.tar` entry as it arrives.
5. For each drive entry, as it arrives:
   - Run `btrfs receive` on the stream into a new subvolume, refusing a
     stream that materialises more than the drive's size.
   - Set the drive's quota.
   A policy-bound import is charged the declared drive size, or the entry's
   size if that is larger; it fails if the larger charge is over quota.
6. Read the compressed stream to its end, which checks the last frame's
   checksum, so a truncated archive fails here.
7. Create VM record in store (state=created, new ID, no IP).
8. Create drive records attached to the new VM.
9. If devices included:
   - Check if each `host_path` exists on this host.
   - Missing: warn by default, error only if `strict_devices=true`.
   - Create device records for valid devices, attached to the new VM.
10. Create containerd container (wire up drives, devices).
11. With `start=true`, start the VM. If the start fails, the imported VM and
    its drives are deleted again before the error is returned.
12. Return the new VM object.

On failure at any step, clean up the partially created resources (received
subvolumes, store records, network). An image already imported into
containerd stays.

## Migration

`POST /v1/vms/:id/migrate` moves a VM to a cluster peer (`target_node`) or to
a daemon at `target_url`:

1. Stop the VM if it runs, and hold its lock so nothing starts it.
2. Export it (as above) into a pipe that is the body of
   `POST /v1/vms/import?start=<was running and start>` on the destination.
   The archive is never held whole in memory on either side.
3. If the destination answers with an error, or the upload fails, restart
   the VM here if it was running. Because the destination removes a VM whose
   start failed (Import Flow, step 11), the VM then exists only here.
4. On success, delete the VM here, and then the drives that went with it
   (their subvolumes and records), so moving the VM back finds no drive of
   the same name. A drive that another VM here still uses stays. A failure to
   delete is reported in the answer's `cleanup_error`, besides being logged.

When the peer has fallback addresses, the upload goes to the first address
that starts taking it. The probe timeout (1 s) only covers getting that far: an
upload that has started runs as long as it needs, and one that fails partway
is not sent again to a fallback address; the migration fails instead.

## Timeouts and Limits

Export, import and migrate lift the server's read and write timeouts for
their request, also when it is forwarded to the VM's node, since they take as
long as their archives take to send. The client's context ends them.

Import over HTTP caps the request body at `import-max-size` (default `1Ti`,
`0` disables the cap) and answers 413 when it is exceeded.

## API

```
POST /v1/vms/:id/export?include_devices=false
  → 200 OK, Content-Type: application/zstd
  Body: streaming tar.zst archive

POST /v1/vms/import?strict_devices=false&start=false
  Content-Type: application/zstd
  Body: tar.zst archive (streamed, at most import-max-size)
  → 201 Created
  Body: { vm: vmResponse, warnings: string[] }

POST /v1/vms/:id/migrate
  Body: { target_node | target_url, start }
  → 200 OK
  Body: { id, name, from_node, to_node, was_running, new_id, cleanup_error }
```

## CLI

```
nexus export <vm-id-or-name> -o backup.tar.zst [--include-devices]
nexus import backup.tar.zst [--strict-devices]
```

CLI calls the same `VMService.ExportVM` / `VMService.ImportVM` methods, writing
to/reading from files instead of HTTP streams.

## Error Handling

| Scenario | Behavior |
|----------|----------|
| Export running VM | 409 Conflict. Must stop first. |
| Name conflict on import | 409 Conflict. Caller deletes/renames first. |
| Corrupt or truncated archive | Error during tar read, btrfs receive or the final checksum check. Clean up partial resources. |
| Archive larger than `import-max-size` | 413. Clean up partial resources. |
| Start fails after import (`start=true`) | The imported VM and its drives are deleted, then the error is returned. |
| Missing OCI image in archive | Error. Archive is malformed. |
| btrfs receive fails | Clean up created subvolumes, return error. |
| Device host_path missing | Warn unless `strict_devices=true`, then error. |
| Disk full (ENOSPC) | btrfs receive fails. Clean up partial subvolume. |

## Prerequisites

- btrfs filesystem on both source and target hosts
- `btrfs send` and `btrfs receive` available (btrfs-progs)
- containerd running with the target OCI image accessible
- VM must be stopped before export

## Testing

- **Unit tests**: manifest serialization/deserialization, version validation,
  name conflict detection.
- **Integration tests**: export VM with drives, import on same host with
  different name, verify drives restored, verify VM startable.
- **E2E test**: create VM + drive, write data, export, delete original, import,
  start, verify data intact.

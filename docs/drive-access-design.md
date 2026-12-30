# Drive access: who may use which drive

Status: **approved design** (work item: check a drive's owner before anyone
attaches, clones or deletes it). This document comes first, before the code.

## 1. Problem

A drive holds data that outlives its VM: agent state, transcripts, settings,
seed and `-secrets` drives. Today Nexus never authorizes a drive on its own
terms. It authorizes the VMs around the drive, and a drive with no VM around it
has no protection at all.

## 2. Current behaviour (checked against `master` at `da9c7844`)

- `domain.Drive.Owner` (`internal/domain/drive.go`) is set by `CreateDrive`
  (`internal/app/vm_service.go`): the caller's subject, or a requested owner
  that `policyOwner` (`internal/app/quota.go`) allows. Only the storage quota
  reads it (`usedDriveBytesForOwner`). No action checks it. Drives have no tags.
- `GetDrive` and `ListDrives` return every drive to anyone the route ACL
  admits. A `GET` is admitted for every authenticated caller
  (`capabilitiesForHTTP`, `internal/infra/auth/policy.go`).
- `DeleteDrive` checks nothing beyond the route ACL (`drive:create`).
- `AttachDriveWithOptions` checks `drive:create` on the target VM
  (`resolveToChange`, `internal/app/vm_scope.go`) and, with `authorizeAttached`,
  on each VM the drive is **already** attached to. `DetachDriveFromVM`,
  `CloneDrive` (`internal/app/drive_clone.go`), `SetDrivePinHot` and
  `StageDriveHot` (`internal/app/drive_tiering.go`) check only the VMs the drive
  is attached to. So a drive with no attachments (detached, or its VM was
  deleted or replaced) can be attached, read-only or writable, cloned, pinned,
  staged or deleted by anyone who may change any VM. An attached drive can be
  attached read-only by anyone whose scope covers the VM holding it.
- `ExportVM`, `CreateSnapshot`, `RestoreSnapshot`, `CloneSnapshot`
  (`internal/app/backup.go`, `snapshot.go`) and `MigrateVM` (`migrate.go`) copy,
  roll back or move every drive attached to the VM after checking only the VM.
- `ImportVM` gives every drive in the archive the imported VM's owner, so a
  migrated VM with another owner's drive attached read-only hands that drive
  to the VM's owner on the destination.
- VM create takes no drives (`domain.CreateVMParams`). Drives are attached
  afterwards, through the attach path.
- A nexus rule without `vm_scope` covers every VM (`vmAccess`,
  `internal/infra/auth/vm_scope.go`).

## 3. Rules

1. **A drive is an authorization subject.** It has an owner and, new, tags.
   Both stay when the drive is detached or its VM is deleted.
2. **Drive scope is `vm_scope`.** No new policy key. A rule's `vm_scope` covers
   a drive exactly as it covers a VM: `owner: self` covers drives whose owner is
   the caller, `tags` covers drives carrying one of the tags. A rule without a
   `vm_scope` covers every drive that has an owner.
3. **Every drive action checks the drive itself**, whether or not it is
   attached, in addition to today's checks on the VMs involved:

   | Action | Capabilities whose scope must cover the drive |
   |---|---|
   | get, list (filtered, not refused) | `drive:create`, `vm:launch` or `vm:exec` |
   | attach (read-only too), detach, clone (source), delete, resize, pin-hot, stage-hot | `drive:create` |
   | VM export, snapshot, restore, clone-from-snapshot, migrate: each attached drive | `drive:create` or `vm:launch` |

   Out of scope fails with 403 (`ErrForbidden`) and names the drive. `get` of a
   drive out of scope is 403 too, not 404: the name space is shared and
   unique, so hiding a name protects nothing.
4. **Exempt callers** are as today: a rule granting `*` or `node:admin`, the
   local host (`loopback`), cluster peers, the daemon's own internal steps, and
   every caller when the policy has no nexus rules (or there is no policy).
5. **Unowned drives** (owner empty: drives created before owners existed, or
   by the local host without an owner) belong to the operator. Exempt callers
   may use them as before. Every other caller is refused, even by a rule
   without `vm_scope`, with:
   `drive "<name>" has no owner; an operator must assign one first (nexus drive set-owner <name> <owner>)`.
   Nothing is assigned automatically at upgrade.
6. **New drives.** `CreateDrive` and `CloneDrive` take optional tags. The new
   drive's owner and tags must lie within the caller's `drive:create` scope, and
   a tag protected by a `vm_scope` needs a scope naming it, exactly as
   `CheckNewVM` does for VMs. Clone does not copy the source's tags.
7. **Import and migration.** The archive manifest records each drive's owner
   and tags. A migration (the importer is a cluster peer) keeps them. A normal
   import gives the drives the importer as owner (as today) and the manifest's
   drive tags, or the VM's tags for archives without drive tags; they are checked
   like new drives. `CloneSnapshot` drives get the clone's owner and no tags, as
   the clone VM does.
8. **Assigning an owner** is an operator action: `PUT /v1/drives/{id}/owner`
   with `{"owner": "...", "tags": [...]}`, CLI
   `nexus drive set-owner <drive> <owner> [--tag t]...`, MCP `drive_set_owner`.
   Only exempt callers may call it (`*`, `node:admin`, local host). It replaces
   both owner and tags. The owner must not be empty.
9. **Audit log.** Every drive change logs the caller as `principal` (`local`
   for callers without one): create (also drives made by import and VM clone),
   attach, detach, clone, delete (also drives removed with a deleted or
   migrated VM), pin-hot and owner assignment.

## 4. Data and API shapes

- `domain.Drive.Tags []string` (`json:"tags,omitempty"`), stored as a JSON array
  in a new `tags` column on `drives` (SQLite migration `034`, PostgreSQL `023`,
  default `[]`). Tag names follow `nxid.ValidateName`, at most 20.
- `domain.DriveStore.UpdateDriveOwner(ctx, id, owner, tags)`.
- `auth.PolicyEngine.DriveAccess(p, caps...)` returns an `auth.DriveAccess`
  whose `Allows(owner, tags)` applies rules 2, 4 and 5;
  `CheckNewDrive(p, owner, tags)` applies rule 6.
- Create-drive and clone-drive bodies gain `tags`; the CLI gains `--tag`.

## 5. Effect on existing deployments

- No policy, or no nexus rules: no change.
- Callers with unscoped rules: no change for owned drives; unowned drives need
  an operator to assign an owner (rule 5).
- Callers with a `vm_scope`: lose access to drives outside it, including
  detached drives of their own VMs that someone else owns.

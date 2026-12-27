# Keyed creates and conditional cleanup

Nexus implements `workfort.nexus.v1` `keyed_create_api.proto` (Work-Fort/Proto
v0.103.0): drives and VMs that a repeated call can't create twice, and that a
cancelled run can remove again if nobody used or changed them.

| Route | Request | Answer |
|---|---|---|
| `POST /v1/keyed/drives` | `CreateDriveRequest` (`idempotency_key` required) | `201 CreateDriveResponse{drive, revision}` |
| `POST /v1/keyed/vms` | `CreateVmRequest` (`idempotency_key` required) | `201 CreateVmResponse{vm, revision}` |
| `POST /v1/keyed/drives/{drive_id}/conditional-delete` | `ConditionalDeleteDriveRequest` | `ConditionalDeleteDriveResponse` |
| `POST /v1/keyed/vms/{vm_id}/conditional-delete` | `ConditionalDeleteVmRequest` | `ConditionalDeleteVmResponse` |

`POST /v1/drives` and `POST /v1/vms` refuse a body with `idempotency_key`
(400), since they would ignore it.

## Replay

The replay key is (authenticated caller, effective owner, operation,
idempotency key); calls without an authenticated identity share the caller
`local`. The effective owner is resolved as the create would: an empty owner
is the authenticated caller, so `""` and the caller's own name are one key. The record
(`keyed_records`, SQLite and PostgreSQL) holds a SHA-256 of the normalized
request, the status, the resource ID and the create revision (always `1`). The
key is reserved before the create runs.

- Same key, same request: the original drive or VM and revision, after the
  caller is authorized again, against the current policy, to create it (and
  to read it). A caller whose rights were revoked gets
  `403 DELEGATION_DENIED`.
- Same key, other request: `409 IDEMPOTENCY_CONFLICT`.
- Name taken by another resource: `409 RESOURCE_NAME_TAKEN`. The key is
  released, as for every refusal that changed nothing.
- A reservation whose create never finished (a crash, a lost database write):
  `409 OUTCOME_UNKNOWN`.
- The key created a resource that is gone: `409 RESOURCE_CHANGED`.

The content (`content_b64`) of `CreateVmRequest.secret_files` is not part of
the hash: a replay with other content returns the first VM and installs
nothing.

## Revision, use and the fence

Every change of a keyed VM (anything through the VM change path but delete)
and every owner, pin or snapshot-space change of a keyed drive raises its
revision. The first start of a VM, and the first attachment, snapshot or clone
of a drive, also sets a lasting "used" mark that detaching or emptying never
clears.

Conditional delete takes the ID (never a name), the key that created it and
the revision that create returned. In one statement it checks the key
(`RESOURCE_CHANGED`), the used mark (`RESOURCE_IN_USE`) and the revision
(`RESOURCE_CHANGED`), and fences the resource. Any later use or edit is
refused. A failed check changes nothing. After removal, the same call answers
`already_removed: true`.

The cleanup's own `idempotency_key` is kept too, per caller, with a hash of
the resource ID, expected key and expected revision: the same cleanup key with
the same inputs replays (`already_removed: true`), with other inputs it is
`409 IDEMPOTENCY_CONFLICT`. A refused cleanup frees its key.

`expected_revision` is read as ProtoJSON writes int64, a JSON string (`"1"`),
or as a JSON number (`1`).

## Limits

- Records are stored on the node that served the call; they are not yet
  replicated through the cluster consensus log. Keyed creates run on the node
  that serves them; conditional cleanup of a VM is forwarded to the VM's node
  like `/v1/vms/{id}`.

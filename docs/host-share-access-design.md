# Host share access: who may attach which share

Status: **design, for review**. No code changes yet. Implementation is a
separate item after approval.

## 1. Problem and goals

The daemon's configuration lists host directories (`host_shares`) that VMs may
mount by name. Today, any caller that may create or change a VM can attach
**every** configured share, including shares configured with
`read_only: false`. On a node that serves more than one team, a share meant for
one team (a writable model cache, one team's accounts directory) can't be
limited to that team.

Goals:

1. An operator can mark a share as **restricted** and grant it to particular
   identities or groups. Shares that aren't marked behave exactly as they do
   today.
2. The check covers every path that gives a VM a share: create, change, import,
   migration, and the start paths that rebuild the container.
3. Revoking a grant has a defined, documented effect on existing VMs.
4. The docs say plainly that a share can be writable, and how to tell.

Out of scope:

- Authentication of the API itself. Identities come from the existing auth
  middleware (mTLS, OIDC, API keys, loopback). Without a policy the daemon
  trusts its network, as it does today.
- File permissions inside a share. That stays the host's job (uid/gid,
  `additional_gids`).
- Protecting a share from someone who can already run commands in a VM that
  has it (`vm:exec`). That person can read and write whatever the VM can.
- Services that create VMs for several projects under one identity. Nexus sees
  only the service's identity. The service must check its own projects
  (stated in the item, kept as is).
- Reloading `host_shares` without a restart (not possible today; unchanged).
- Per-share limits for drives, devices or templates.

## 2. Current behaviour (checked against `master` at `4ca3f0f7`)

### 2.1 Configuration

- `HostShareConfig` in `internal/config/config.go:384` has `Name`, `HostPath`,
  `ContainerPath`, `AutoAttach`, `ReadOnly *bool`, `AllowSubpaths`,
  `SubpathsOnly`. `decodeHostShares` (`config.go:554`) accepts snake and kebab
  keys.
- `cmd/daemon.go:429-458` turns each entry into a `domain.HostShare`
  (`internal/domain/vm.go:26`). It sets `Writable: rs.ReadOnly != nil &&
  !*rs.ReadOnly`, so a share is read-only unless `read_only: false` is set. It
  validates the share with `domain.ValidateHostShare` (`vm.go:70`) and refuses
  duplicate names. Shares are read once, at daemon start.

### 2.2 Selecting and mounting

- `VMService.hostShareAllowlist` (`internal/app/vm_service.go:3478`) builds a
  name → share map from config.
- `VMService.resolveHostShareMounts` (`vm_service.go:3556`) adds every
  `auto_attach` share, then every requested entry that `selectHostShare`
  (`vm_service.go:3501`) finds, as `<share>` or `<share>/<subpath>`. **It takes
  no caller and no owner, and there is no per-share check of any kind.** An
  unknown name is a 400. Duplicate `container_path`s and paths nested under a
  read-only share (`checkHostShareNesting`, `vm_service.go:3625`) are refused.
- `hostShareToMount` (`vm_service.go:3546`) makes a bind mount with
  `ReadOnly: !Writable`, `nosuid`, `nodev`.
- `hostSharesForVM` (`vm_service.go:3681`) re-resolves a stored VM's
  `vm.Shares` against the **current** config at each start. Names no longer
  configured are skipped with a warning; entries that the config no longer
  permits (for example a subpath after `allow_subpaths` was removed) are an
  error, so the VM doesn't start.

### 2.3 What authorizes a share today

Only the VM-level checks:

- `CreateVM` (`vm_service.go:509`): the route's ACL, `vm:launch` and the
  `vm_scope` checks in `authorizeNewVM` (`internal/app/vm_scope.go:125`).
- `UpdateShares` / `PatchShares` (`vm_service.go:1962`, `:1969`) →
  `changeShares` (`vm_service.go:2003`): `resolveToChange(ctx, ref,
  capVMLaunch)` plus `authorizePrivileged`. Then `resolveHostShareMounts` on the
  whole new list.

The README's capability table (`README.md:991`) lists "host shares" under
`vm:launch`, which is accurate: `vm:launch` on a VM means every share.

### 2.4 The policy model this design builds on

- Policy rules (`NexusPolicyRule`, `internal/infra/auth/policy.go:54`) grant
  capabilities to principals and groups, optionally limited by `vm_scope`
  (`internal/infra/auth/vm_scope.go:31`) or `job_scope`
  (`internal/infra/auth/job_scope.go:22`).
- `expandIdentities` (`policy.go:460`) resolves a principal's subject, email,
  peer ID, groups from its credential, and policy `groups`.
- `scopeExempt` (`vm_scope.go:189`) exempts the local host (loopback), cluster
  peers, and everyone when the policy has no `nexus` rules.
- `checkScopeKeys` (`vm_scope.go:76`) rejects misspelled or misplaced
  `*scope*` keys, so a typo can't read as "no limit". `checkScopesSparePeers`
  (`vm_scope.go:162`) stops a scoped rule from matching every peer.
- The policy is stored in the database and replicated across the cluster
  (`StorePolicyHolder`, `internal/infra/auth/policy_store_holder.go:14`), so it
  changes without a restart. Admin tiers (`internal/infra/auth/admin_tier.go`)
  separate super admins (`policy:admin`) from delegated admins
  (`policy:delegate`).

### 2.5 Every path that sets or uses a VM's shares

| Path | Code | Shares today |
|---|---|---|
| Create | `CreateVM`, `vm_service.go:721` | `params.Shares` + `auto_attach` shares, via `resolveHostShareMounts` |
| Change (stopped VM) | `changeShares`, `vm_service.go:2003` | whole new list re-resolved; `auto_attach` can't be removed |
| Import | `ImportVM`, `internal/app/backup.go:437` | manifest's `shares` via `hostShareMountsForVM`; names this host lacks are skipped; `auto_attach` shares are **not** added; owner = remote caller (`backup.go:472`) |
| Import and start | `ImportAndStartVM`, `backup.go:857` | as import, then start |
| Export | `ExportVM`, `backup.go:142`; manifest `Shares` at `backup.go:193` | writes share names only, never share contents |
| Migration | `MigrateVM`, `internal/app/migrate.go:49` | source checks `vm:launch` + privileged, then streams an export to the peer's `/v1/vms/import`; the peer imports as a cluster peer (scope-exempt) |
| Clone from snapshot | `CloneSnapshot`, `internal/app/snapshot.go:245` | clone gets **no** shares (also `README.md:605`) |
| Restore snapshot | `RestoreSnapshot`, `snapshot.go:178` → `recreateContainer` | keeps the VM's shares |
| Start | `startVMLocked`, `vm_service.go:945` → `checkVMHostShares` (`:3644`) and `buildStartOpts` (`:1080`) | re-resolved from `vm.Shares` |
| Restarts | crash monitor `restartVM` → `startAgain` (`internal/app/crash_monitor.go:391`), boot recovery `RestoreVMs` (`internal/app/restart.go:231` → `buildStartOpts`) | same start code |
| Rebuild container | `recreateContainer`, `vm_service.go:2602` (called from image, resources, shares, devices, drives changes and `snapshot.go:455`); `UpdateImage`, `vm_service.go:1695` | re-resolved from `vm.Shares` |
| Reconnect after daemon restart | `RestoreVMs` | a surviving task keeps its existing mounts |

Not affected: templates (no share field), drive clone, MCP (no share
parameter in `internal/infra/mcp`), Proto (`github.com/Work-Fort/Proto`
v0.30.0 has no host share fields).

### 2.6 Where the item's description is out of date

- *"The API field and the `--share` flag call all shares read-only."* No longer
  true. Commit `db1e06e3` (first in v0.57.0) changed both: the create field
  (`internal/infra/httpapi/handler.go:63`), the VM output field
  (`handler.go:513`) and the flag (`internal/cli/vmcli/vm.go:199`) now say
  "Allowlisted host share(s)", without "read-only".
- *"The README doesn't describe `host_shares` at all."* No longer true.
  `README.md:563` ("Host shares") documents the keys, including `read_only`
  defaulting to `true` and `false` making a share writable. The skill doc
  (`internal/skills/docs/nexus-vms.md:105`) does too.
- What is still missing in the docs:
  - The API and CLI help don't say that a share may be writable, and nothing
    tells a caller which attached shares are writable.
  - The policy section of the README doesn't warn that `vm:launch` lets a
    caller attach every share, writable ones included.
- Found while checking: the export manifest has no owner, and `ImportVM` sets
  the owner to the remote caller (`backup.go:472`). For a migration the caller
  is the source node, so the migrated VM's owner becomes the peer's subject
  (for example `peer:<address>` with a peer token,
  `internal/infra/auth/middleware.go:193`). This matters for section 5.4 and is
  listed as its own work item.

## 3. Options

### Option A: an `allowed` list on each share in the daemon config

```yaml
host_shares:
  - name: team-a-cache
    host_path: /srv/cache/team-a
    container_path: /cache
    read_only: false
    allowed: [alice, group:team-a]
```

- Simple to read: the share and its users sit together.
- Only someone who can edit the host's config can change it.
- But identities and groups are defined in the policy, so the config refers to
  names it doesn't own. Changing a grant needs a daemon restart on every node.
  Each node's list can drift. Grants get no policy revision history and no
  admin-tier protection.

### Option B: a `share_scope` in policy rules; a share named anywhere is restricted

A policy rule grants shares; any share that some rule names becomes restricted,
like protected tags in `vm_scope` (`PolicyEngine.protectsTag`).

- Grants live with every other grant, change live, use policy groups, and are
  replicated and versioned.
- But protection exists only while some rule names the share. Deleting the last
  rule, or misspelling the share's name, silently opens it to everyone with
  `vm:launch`. That is fail-open, which is the wrong default for a writable
  host directory.

### Option C (recommended): `restricted` in config, grants in policy

- The share's config says **whether** it is restricted (`restricted: true`).
  Only the host's operator sets this, and it fails closed: a restricted share
  that no rule grants can be attached only by callers exempt from scopes
  (loopback, cluster peers) and by holders of `*` or `node:admin`.
- The policy says **who** may attach it, through a new capability
  `host-share:attach`, optionally limited by a new `share_scope`, following the
  existing `build:submit` + `job_scope` pattern.

This keeps Option B's live, grouped, versioned grants and Option A's
fail-closed, host-owned marker. The cost is two places to look. `nexus` can
show the effective result (section 4.4).

## 4. Interface changes (Option C)

### 4.1 Daemon config

New optional key per share, default `false`:

```yaml
host_shares:
  - name: accounts
    host_path: /srv/accounts
    container_path: /run/accounts
    subpaths_only: true
    restricted: true          # new; default false = today's behaviour
```

- `restricted: true` with `auto_attach: true` is refused at config load, like
  `subpaths_only` + `auto_attach` today. "Every VM gets it" and "only some
  callers get it" contradict each other. (Open question Q2.)
- No change for existing configs.

### 4.2 Policy

New capability `host-share:attach` and new rule key `share_scope`:

```jsonc
"nexus": [
  // Team A may attach its own accounts directory and the shared cache.
  {
    "principals": ["group:team-a"],
    "capabilities": ["vm:launch", "host-share:attach"],
    "share_scope": { "shares": ["accounts/team-a", "team-a-cache"] }
  },
  // Operators may attach every restricted share.
  { "principals": ["group:ops"], "capabilities": ["host-share:attach"] }
]
```

Rules:

- A caller may attach a **restricted** share entry `E` when it is scope-exempt
  (`scopeExempt`, unchanged meaning), or a rule matching it grants `*` or
  `node:admin`, or a rule matching it grants `host-share:attach` with no
  `share_scope`, or a rule matching it grants `host-share:attach` with a
  `share_scope` that covers `E`.
- `share_scope.shares` entries are `<share>` or `<share>/<subpath>`, with the
  same syntax rules as VM entries (`HostShare.Select`). `<share>` covers the
  share's root and every subpath. `<share>/<a>` covers `<share>/<a>` and
  everything below it. Matching is by path segments, so `accounts/team-a` does
  not cover `accounts/team-ab`.
- `share_scope` without `host-share:attach` in the same rule, an empty
  `shares` list, a `null` scope, unknown keys inside it, and a `share_scope`
  that would match every peer are all rejected at parse time. This extends
  `checkScopeKeys` and `checkScopesSparePeers`, and adds `checkShareScope` next
  to `checkJobScope`.
- `share_scope` can't be validated against share names at parse time: the
  policy is cluster-wide and shares are per node. Each node logs a warning
  when a policy names a share it doesn't have.
- **Unrestricted shares are unchanged:** `vm:launch` on the VM is enough, as
  today. `host-share:attach` is never needed for them.
- With no policy, or a policy without `nexus` rules, everyone is exempt, as
  today. The daemon logs a warning at start when restricted shares exist and
  no policy is in force.

### 4.3 API and CLI

No new endpoints and no new request fields. Behaviour changes:

- `POST /v1/vms`, `PUT`/`PATCH /v1/vms/{id}/shares` and `POST /v1/vms/import`
  answer **403** with a new problem code `share_not_permitted` when an entry
  names a restricted share that the caller may not attach. The detail names
  the share, never its host path.
- The VM output's `shares` stays a list of strings, so clients don't break. A
  new sibling field `share_mounts` lists `{ "entry", "container_path",
  "writable" }` for each attached share, so a caller can see which shares are
  writable. The host path is never returned.
- CLI: `nexus vm shares <vm>` prints `rw` or `ro` beside each entry; `nexus vm
  get` shows the same. `--share` flag help and API `doc:` strings say: "a share
  is read-only unless the operator configured it with `read_only: false`; a
  restricted share needs the `host-share:attach` permission".
- Proto: no change (no host share fields in `nexus.v1`).

### 4.4 Explaining access

`GET /v1/host-shares` (new, read-only) lists the shares this node offers **to
the caller**: name, container path, `writable`, `allow_subpaths`,
`subpaths_only`, `auto_attach`, `restricted`, and `attachable` (whether this
caller may attach it, and for a scoped grant, which subpaths). It never returns
`host_path`. CLI: `nexus host-shares`. This answers "why was I refused" without
reading the policy. (Optional; can ship after the enforcement items.)

## 5. Behaviour on every path

"Check" below means the attach check from section 4.2.

### 5.1 Create

Check every requested entry against the caller. `auto_attach` shares are never
restricted (section 4.1), so they need no check. A node admin who sets another
`owner` is checked as the caller; the owner is not checked at create (see 5.6
for start).

### 5.2 Change (`PUT` / `PATCH` shares)

Check only entries that the change **adds**. Entries already on the VM are
kept without a caller check, so a caller can still remove a share or change an
unrelated one. Removing never needs `host-share:attach`.

### 5.3 Import

Check every manifest entry that names a restricted share on this node, against
the caller, before anything is created (next to `checkImportDevices`). Entries
this host doesn't have are skipped as today.

### 5.4 Migration

The destination imports from a cluster peer, which is scope-exempt, and
`restricted` is the destination's own config, which the source can't read. So:

1. The migration carries the VM's owner (work item W1). The destination accepts
   the owner from the manifest **only** when the importing caller is a cluster
   peer (`Principal.IsClusterPeer`). From anyone else it ignores the field and
   uses the caller, as today.
2. On a peer import, the destination checks the manifest's restricted entries
   against that owner, using the owner-by-name evaluation from 5.6. If that
   fails, the import fails before anything is created, and the source restarts
   its copy as it already does on any failed migration.
3. The source also checks the user's own right to move the VM, as today. It
   doesn't check shares itself.

### 5.5 Export, clone, snapshot restore

- Export writes names only; no check needed.
- Clone from snapshot gets no shares today; unchanged. If clones later carry
  shares, they go through 5.1.
- Snapshot restore keeps the VM's shares; it is a start path (5.6).

### 5.6 Start and every container rebuild

Grants can be revoked after a share was attached. At start, re-check each
restricted entry against the VM's **owner**:

- The owner is evaluated by name: the subject plus the policy's `groups` that
  list it. Groups that only came from the owner's credential (OIDC `groups`
  claim, certificate groups) aren't known at start time. Grants meant to
  survive restarts should name subjects or policy groups. Documented as such.
- VMs with no owner (created over loopback, or before ownership existed) are
  exempt under `warn`. Under `enforce` the check fails closed: a missing owner,
  a pattern owner (`*`, `group:...`) and an unresolvable policy (none, or no
  `nexus` rules) refuse every restricted entry, and create, import and share
  changes check the resulting entries against the owner before anything is
  stored or mounted.
- New setting `host-share-start-check: warn | enforce`, default `warn`, the
  same rollout as the existing `vm-root-check` setting. `warn` logs and starts.
  `enforce` refuses to start, like a share the config no longer permits:
  `checkVMHostShares` fails with the `share_not_permitted` code and the VM stays
  stopped until the share is detached or the grant is restored.
- This covers explicit start, crash and health restarts, boot recovery,
  `UpdateImage` and every `recreateContainer` caller, because they all go
  through `checkVMHostShares` / `hostShareMountsForVM`.
- A running VM keeps its mounts until it stops. Revoking doesn't unmount
  anything live. Operators who need that stop the VM.

## 6. Security and failure cases

- **Fail closed:** `restricted: true` with no matching grant blocks everyone
  but exempt callers and admins. A misspelled share name in a policy grants
  nothing.
- **Fail open, deliberately:** with no policy the daemon trusts its network
  (no-auth design), and a restricted share is open to all. A warning is logged
  at start.
- **Delegated admins:** a `policy:delegate` admin can write ordinary rules,
  including `host-share:attach` grants. Whether grants for *writable* shares
  need the super-admin tier is open question Q1.
- **Subpath escape:** grants match on cleaned path segments. The host-side
  symlink check (`checkSubpathOnHost`) still runs after the grant check, so a
  symlink can't lead from a granted subpath into an ungranted one.
- **No host paths in errors** or in the new `share_mounts` / `host-shares`
  output.
- **Exec equals access:** anyone with `vm:exec` on a VM can use its shares.
  The docs say so next to `host-share:attach`.
- **Multi-project services:** one identity means one set of grants (section 1).
- **Peer spoofing of owner (5.4):** the manifest owner is honoured only from
  authenticated cluster peers, which can already act as the node.
- **Policy outage:** if no policy can be loaded, behaviour follows the
  existing holder (last good engine kept), so grants don't flap.
- **Config drift across nodes:** a share may be restricted on one node and not
  another. Migration to a node where it's restricted fails clearly (5.4).
  Migration to one where it's unrestricted succeeds, which is that operator's
  choice.

## 7. Test plan

All tests use the existing fakes, fake clock and `go test -timeout 60s`; e2e
runs through the repository's heavy-run wrapper.

Unit (`internal/infra/auth`):

- Parse: `share_scope` accepted only with `host-share:attach`. Empty list,
  `null`, unknown keys, bad entries, misplaced at top level or in `acls`, and
  matching every peer are rejected.
- Matching: root vs subpath, segment boundaries (`team-a` vs `team-ab`), `*`,
  `node:admin`, unscoped grant, union of several rules, groups from policy and
  from the credential, exempt callers.

Unit (`internal/config`, `cmd`):

- `restricted` decodes. `restricted` + `auto_attach` is refused. A warning is
  logged for restricted shares with no policy.

Unit (`internal/app`, with a fake runtime):

- Create, change (added vs kept entries, removal), import and import-and-start:
  allowed, refused with `share_not_permitted`, nothing left behind on refusal.
- Peer import with a manifest owner: honoured from a peer, ignored from a
  non-peer, refused when the owner isn't granted.
- Start, restart, `UpdateImage` and `recreateContainer` in `warn` and
  `enforce`, including a grant revoked after attach and an owner-less VM.
- Unrestricted shares: every existing test passes unchanged.

HTTP (`internal/infra/httpapi`):

- 403 problem code and detail without host path. `share_mounts` shows
  `writable`. `GET /v1/host-shares` shows `attachable` per caller and never
  `host_path`.

e2e (`tests/e2e`), on runc and on Kata:

- A writable restricted share: a granted identity creates a VM, writes a file,
  and the file appears on the host; an ungranted identity is refused.
- A read-only share stays read-only inside the VM (a write fails) on both
  runtimes.
- `enforce`: revoke the grant, stop, and start fails; detach the share and the
  start succeeds.
- Export and import between two daemons in the harness, with the share
  restricted on the importer.

The e2e harness needs a policy and two identities. If it doesn't support that
yet, adding it is part of W5.

## 8. Implementation work items (in order)

1. **W0 – docs (`docs:`):** say in the API `doc:` strings, `--share` help, the
   README policy section and the skill doc that a share is read-only unless
   configured `read_only: false`, and that `vm:launch` lets a caller attach
   every share. Independent of the rest; can ship now.
2. **W1 – carry the owner on migration (`fix:`):** an `owner` field in the
   export manifest, honoured on import only from cluster peers. Fixes the
   owner becoming the peer's subject after a migration.
3. **W2 – policy (`feat:`):** `host-share:attach`, `share_scope`, parse
   checks, and `PolicyEngine.HostShareAccess(p)` plus an owner-by-name
   variant, with unit tests.
4. **W3 – config (`feat:`):** `restricted` key, the `auto_attach` conflict, the
   no-policy warning.
5. **W4 – enforce on attach (`feat:`):** create, change (added entries),
   import, peer import with owner; the `share_not_permitted` problem code.
6. **W5 – enforce at start (`feat:`):** `host-share-start-check` (default
   `warn`) in `checkVMHostShares`; e2e on runc and Kata.
7. **W6 – visibility (`feat:`):** `share_mounts` in the VM output, `rw`/`ro` in
   the CLI, `GET /v1/host-shares` and `nexus host-shares`; README and skill doc
   for the whole feature.

None of these is a breaking change. Existing configs, policies and clients
behave as before until an operator sets `restricted: true`.

## 9. Open questions for @workfort

- **Q1:** Should a `host-share:attach` grant that covers a *writable*
  restricted share need the super-admin tier (`policy:admin`), so delegated
  admins can't hand out write access to host directories? Recommendation: yes,
  enforced in `CheckDelegatedPolicyChange`. Because the policy doesn't know
  which shares are writable on which node, the simple form is "any
  `host-share:attach` rule is super-tier".
- **Q2:** `restricted` + `auto_attach`: refuse (recommended, simplest), or
  attach automatically only to VMs whose caller is granted?
- **Q3:** When should the default of `host-share-start-check` move from `warn`
  to `enforce`? Recommendation: in the release after W5, once operators have
  seen the warnings.
- **Q4:** Is a per-subject placeholder in `share_scope` wanted (for example
  `accounts/{subject}`, so each identity gets its own directory without one
  rule per identity)? Recommendation: not in this round; it can be added
  later without breaking anything. **Done later:** a whole subpath segment
  `{subject}` expands to the caller's identity (the name a VM owner is checked
  by); a name that is not a valid segment, such as `oidc:<subject>`, makes the
  entry grant nothing.
- **Q5:** Should `GET /v1/host-shares` (section 4.4) be part of this round, or
  a follow-up?

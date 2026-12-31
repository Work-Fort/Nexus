# Persistent VM Hardware Claims and Jobs-Only Policy

Status: **design, for review**. No code changes come with this document.

## 1. Problem and goals

Nexus runs two kinds of workload that may need host hardware (GPU, NPU, RDMA,
or another device):

- **Jobs:** scheduler jobs, builds and engines, which run as `WorkloadSpec`s
  through `RuntimeRouter`. They declare `DeviceClasses` and a memory claim, and
  give the hardware back when they finish.
- **VMs:** containers managed by `VMService`. They are made persistent by the
  `do-not-reap` tag and get hardware only through manually defined `Device`
  mappings.

Operators need two things:

1. **First-class hardware claims on persistent VMs.** A VM declares the device
   classes it needs, the same way a job does. The claim is checked against the
   runtime's isolation (runc or Kata), persisted with the VM, carried through
   every lifecycle operation, visible in the API, and counted by the scheduler
   so jobs don't double-book it.
2. **A policy guardrail.** An operator can allow hardware for ephemeral work
   and deny it, or cap it by class and count, on persistent VMs.

### In scope

- `device_classes` on VMs (`gpu`, `npu`, `rdma`), plus marking an explicit
  device mapping as shared or exclusive.
- New policy limits for hardware on persistent VMs, enforced on every path
  that can produce a persistent VM holding hardware.
- Scheduler accounting for devices and memory held by running VMs on the same
  node.
- Showing the claims in `GET /v1/vms`, `nexus vm list/inspect`, and
  `GET /v1/node/status`.

### Out of scope

- Fractional GPU sharing, GPU memory quotas, or limits on GPU compute time.
  amdgpu has no cgroup compute controls, so this design doesn't offer them.
- VFIO passthrough of whole GPUs into Kata. Kata VMs still take only explicit,
  exclusive, non-CDI device mappings.
- Remote devices (`RemoteDevices` / `RemoteDeviceManager`). They are leased
  per VM already and are a separate system.
- Cost or spend controls. These are only resource policy limits.
- Moving VMs to another node because of a hardware claim. Placement of VMs
  stays as it is today.

## 2. Current behaviour (checked against master `6a42d0e8`)

Where the work item's description is out of date, the item says so in **bold**.
This section records the behaviour being replaced. The decisions that replace
it (#workfort#3788, #workfort#3794, #workfort#3796) are in sections 3 to 5.

### 2.1 VM device model

- `internal/domain/device.go`: a `Device` is a 1:1 mapping (`HostPath`,
  `ContainerPath`, `Permissions`, `GID`, `VMID`). One `VMID` means one device
  mapping can be attached to only one VM. The model has no class and no shared
  flag. Two VMs can still share a GPU node if an operator defines two mappings
  with the same `HostPath`. Nothing stops this, and nothing counts it.
- `domain.CreateVMParams` (`internal/domain/vm.go`) has no device field at all.
  You can only attach devices after the VM exists, with
  `VMService.AttachDevice` (`internal/app/vm_service.go`). That needs the VM
  stopped and recreates its container.
- When the container is created or recreated, `VMService` reads
  `deviceStore.GetDevicesByVM` and passes the mappings as
  `domain.WithDevices(...)`, for example in the start path (CDI devices, around
  `vm_service.go:1495`) and in recreate / image update (around
  `vm_service.go:2243`). `internal/infra/containerd/recreate.go` refuses CDI
  devices on Kata.

### 2.2 Job device model

- `internal/domain/workload.go`: `DeviceClass` (`gpu`, `npu`, `rdma`),
  `WorkloadDevice{Shared bool}`, `WorkloadSpec.DeviceClasses`.
- `WorkloadSpec.Validate` refuses `gpu`, `npu` and `rdma` classes, CDI devices
  and shared devices under `IsolationKata`.
- `RuntimeRouter.Run` probes `HostInventory` and calls `inv.ResolveSpec(spec)`
  to turn classes into concrete shared device nodes (render nodes, `/dev/kfd`,
  `/dev/accel/*`, uverbs, and RDMA by `node_guid` / PCI address). VMs never go
  through this path.

### 2.3 Policy

- `domain.NexusPolicyLimits` (`internal/domain/authz.go`, aliased in
  `internal/infra/auth/policy.go`) has a single `GPU bool`, plus
  `AllowDoNotReap`, `MaxPersistentVMs`, `MaxPersistentCores` and
  `MaxPersistentMemoryGiB`.
- `PolicyEngine.EffectiveLimits` / `mergeMatchingLimits` ORs `GPU` across the
  rules that match. The persistent caps are merged separately, in the
  `mergeCap` block around `policy.go:414`.
- **Where `GPU` is checked:** only in `AttachDevice`
  (`vm_service.go:3041`, through `isGPUDevicePath`) and in import
  (`checkImportDevices`, `internal/app/backup.go:1009`). `isGPUDevicePath`
  (`internal/app/device_check.go`) only matches `/dev/kfd`, `/dev/dri`,
  `/dev/nvidia` and CDI `*/gpu=*`. **NPU (`/dev/accel`) and RDMA
  (`/dev/infiniband`) mappings pass any policy that matches.** The `GPU`
  boolean is not checked for jobs submitted to the scheduler.
- **Persistence:** `do-not-reap` is checked at create (`quota.go`, around line
  140), on tag change (`SetTags`, `vm_service.go:2007`), on owner change
  (`vm_owner.go:127`) and through `enforcePersistentPolicy`
  (`vm_service.go:3759`). `reserve-memory` needs `AllowDoNotReap` as well. No
  check joins persistence and hardware.
- Admin tier changes (`internal/infra/auth/admin_tier_limits.go`) treat
  `!before.GPU && after.GPU` as a widening that needs a higher tier.
- The description mentions DB-backed runtime policy (`wi_79c28d5f`). This design
  doesn't depend on it. The new limits are fields of `NexusPolicyLimits`, so
  they travel wherever those limits are stored.

### 2.4 Lifecycle paths and devices today

| Path | Function | Devices today |
|---|---|---|
| Create | `VMService.CreateVM` | none can be given |
| Attach / detach | `AttachDevice` / `DetachDevice` | GPU gate only; VM must be stopped |
| Start / restart | `StartVMWithOptions`, `crash_monitor.go` `startAgain` | re-reads attached mappings; no policy check |
| Recreate / image update | `UpdateImageWithOptions` | keeps the mappings |
| Tags | `SetTags` | adding `do-not-reap` doesn't look at devices |
| Owner change | `vm_owner.go` | doesn't look at devices |
| Export | `ExportVM(includeDevices)` (`backup.go:158`) | the manifest includes devices only when asked |
| Import | `ImportVM(strictDevices)` / `checkImportDevices` | GPU gate; a missing device is a warning unless the import is strict |
| Snapshot clone | `CloneSnapshot` (`snapshot.go:253`) | **does not copy devices** |
| Migrate | `MigrateVM` (`migrate.go:148`, calls `exportVMLocked(..., false, ...)`) | **drops devices** silently |
| Delete | `deviceStore.DetachAllDevices` | frees the mappings |

### 2.5 Scheduler accounting

- The scheduler under `scheduler/` doesn't read VMs at all. Node memory is
  `MemorySettings.CapacityGiB - ReservedGiB` (`scheduler/internal/domain/build.go`),
  where `ReservedGiB` is a static config number.
- A running VM's memory, and any device it holds, is invisible to job
  placement. A GPU VM and a GPU job can both run on one node, and their memory
  can add up to more than the node has. **The description's "scheduler
  memory/hardware reservation accounting" for VMs doesn't exist yet. This
  design adds it.**

## 3. Options

### Option A: policy guardrail only

Add per-class policy grants and replace `isGPUDevicePath` with a classifier for
every hardware class. Keep the device model as it is.

- Small and quick. It closes the NPU and RDMA policy holes.
- No first-class claims, no Kata validation, no scheduler accounting. Jobs can
  still double-book memory with VMs. This only meets half the goal.

### Option B: VM device-class claims resolved through `HostInventory`, with a policy guardrail and scheduler accounting (recommended)

- VMs get `DeviceClasses`, persisted on the VM record. They are resolved at
  every container create or recreate through the same `HostInventory.ResolveSpec`
  logic jobs use, so device paths are never stored and always reflect the
  current host (uverbs indices are unstable).
- Explicit `Device` mappings get a `Class`, always derived by the server (never
  taken from the caller), and a `Shared` flag.
- One shared function, `checkHardwarePolicy`, is called on every mutation path
  in section 5.
- The VM service publishes its running VMs' claims to the scheduler through a
  small port, so placement subtracts them.

Trade-offs: it touches the domain, the store, the API, the CLI and the
scheduler, as about seven small items. It reuses the job resolver and
validation instead of adding new ones.

### Option C: run persistent hardware VMs as long-running scheduler jobs

Turn a persistent VM with hardware into a scheduler "service job" with a lease.

- The scheduler gets one accounting model.
- It's a big rework of the VM lifecycle (drives, snapshots, export, console,
  owner and policy). It would duplicate `VMService` inside the scheduler. Not
  proportionate to the problem.

**Decision: Option B** (#workfort#3788, #workfort#3794, #workfort#3796), with
zero legacy mode: the coarse `gpu: true` limit is removed and no grant is
widened automatically. The policy guardrail and its enforcement ship first; the
rest follows in later slices (section 9).

## 4. API, CLI, config and proto changes

With no policy bound, behaviour is as today. For policy-bound principals this is
a breaking change: `gpu: true` is removed, and hardware needs an explicit
per-class grant (#workfort#3788, #workfort#3794, #workfort#3796).

### 4.1 Domain

```go
// internal/domain/vm.go
type VM struct {
    // ...
    DeviceClasses []DeviceClass // persisted; resolved at each container create
}
type CreateVMParams struct {
    // ...
    DeviceClasses []DeviceClass
}

// internal/domain/device.go
type Device struct {
    // ...
    Class  DeviceClass // set by the server from HardwareClassOf
    Shared bool        // may be attached to more than one VM at a time
}

// HardwareClassOf returns the class of a host path (after following symlinks)
// or CDI spec: gpu (/dev/kfd, /dev/dri, /dev/nvidia*, CDI */gpu=*),
// npu (/dev/accel*), rdma (/dev/infiniband*), or "device" for anything else.
// Caller labels are never used. The dangerous-device check runs first.
func HardwareClassOf(hostPath string) DeviceClass
```

`DeviceClassHost DeviceClass = "device"` is added for explicit mappings outside
the three schedulable classes. It is a policy class only and can't be used in
`device_classes` (validation refuses it there).

### 4.2 Policy limits

The `GPU bool` field (`gpu: true`) is removed. There is no legacy mode and no
fallback that derives classes from it (#workfort#3788).

```go
// internal/domain/authz.go, NexusPolicyLimits
JobDeviceClasses         []DeviceClass `json:"job_device_classes,omitempty"`        // ephemeral scheduler jobs
VMDeviceClasses          []DeviceClass `json:"vm_device_classes,omitempty"`         // regular, untagged VMs
AllowPersistentHardware  bool          `json:"allow_persistent_hardware,omitempty"` // default false
PersistentDeviceClasses  []DeviceClass `json:"persistent_device_classes,omitempty"` // do-not-reap VMs; explicit
MaxPersistentHardwareVMs int           `json:"max_persistent_hardware_vms,omitempty"` // 0 = no sub-cap
```

Semantics (#workfort#3794, #workfort#3796):

- **No policy bound (open / local trusted mode):** everything is allowed, as
  today.
- **Classes:** `gpu`, `npu`, `rdma` and `device` (a policy-only catch-all).
  Unknown classes are refused when the policy is loaded.
- **Hardware limits are opt-in.** While no rule in the policy sets any of the
  fields above, hardware isn't limited: the ordinary capabilities
  (`device:attach`, `vm:launch`, `build:submit`) decide. Once any rule sets one,
  even to an empty list or `false`, the limits below apply to every principal.
- **A `"*"` rule that sets none of these fields grants all hardware**, for jobs,
  regular VMs and persistent VMs, with no cap. One that sets any of them gets
  exactly what it sets. Tagging a VM `do-not-reap` still needs
  `allow_do_not_reap`.
- **Grants are per workload type and never cross.** A job grant never grants VM
  hardware, a regular VM grant never grants persistent VM hardware, and the
  reverse of each also holds. Under an opted-in policy an empty or absent list
  grants nothing, except on the `"*"` rule above.
- **Persistent VMs fail closed:** holding hardware needs
  `allow_persistent_hardware` and every held class listed in
  `persistent_device_classes`. An empty list does not mean all classes.
- **The jobs-only guardrail** is `job_device_classes` alone. It denies hardware
  on both regular and persistent VMs.
- **Cap:** `max_persistent_hardware_vms` is one cap per owner. A VM counts once,
  however many classes it holds. 0 means no sub-cap.
- **Merging across rules:** `allow_persistent_hardware` is ORed, each class list
  is united only with the same list, and the cap follows `mergeCap`, so an
  unrelated rule's 0 can't lift it.
- **Admin tiers:** turning `allow_persistent_hardware` on, adding a class to any
  list or raising the cap counts as a widening in `admin_tier_limits.go`. So does
  removing the policy's last hardware limit, which opens hardware to everyone.
- **Validation:** unknown classes and a negative cap are refused at policy load.

**Scheduler jobs:** `Submit` checks the effective request, after build-profile
expansion, against `job_device_classes`. That covers device classes, explicit
devices and delegated jobs.

### 4.3 HTTP API

- `POST /v1/vms`: `"device_classes": ["gpu"]`.
- `POST /v1/devices`: `"shared": true` (optional, default false). The class is
  derived by the server and is not an input.
- `GET /v1/vms` and `GET /v1/vms/{id}`: a new `hardware` object:

  ```json
  "hardware": {
    "device_classes": ["gpu"],
    "resolved": [{"class": "gpu", "shared": true}],
    "devices": [{"id": "dev_…", "name": "cam0", "class": "device", "shared": false}]
  }
  ```

  `resolved` is filled in only while the VM is running. Raw host paths are
  omitted from API responses (a later slice; the `host_path` field in section
  4.8 is left unset).
- `GET /v1/vms?hardware=true` lists only VMs that hold hardware.
- `PATCH /v1/vms/{id}`: `device_classes` can change only while the VM is
  stopped, and the container is then recreated, as with `AttachDevice`.
- `GET /v1/node/status`: `"hardware_claims": [{"vm": "<id>", "persistent": true,
  "classes": ["gpu"], "memory_gib": 32}]`, and
  `"supports_vm_device_classes": true` on a node whose VM service takes
  `device_classes` on `POST /v1/vms` and `POST /v1/keyed/vms` (the positive
  capability check callers make before create).
- `POST /v1/keyed/vms` normalizes `device_classes` (known classes, duplicates
  dropped in first-seen order) before hashing the request, so a replay with
  other classes, or the same classes in another order, is an idempotency conflict (409) and never deletes anything.
- In `HostDevice` responses, `vm_id` is the first attachment; a shared mapping
  may be attached to more VMs.
- Errors use the existing sentinels: `ErrForbidden` (403) for policy refusals,
  `ErrValidation` (400) for Kata or unknown-class refusals,
  `ErrInsufficientCapacity` (409) when an exclusive device is busy.

### 4.4 CLI

```sh
nexus vm create --device-class gpu --device-class rdma ...
nexus vm set-device-classes <vm> gpu,npu     # VM stopped
nexus device create --shared ...
nexus vm list --hardware                     # new HARDWARE column: "gpu,rdma +1 dev"
nexus vm inspect <vm>                        # "Hardware:" section
nexus node status                            # hardware claims table
```

`nexusctl` wrappers follow, as they do for the other `vmcli` commands.

### 4.5 MCP

`vm_create` gains `device_classes`. `vm_inspect` and `vm_list` return the
`hardware` object. Exactly the same shapes as HTTP.

### 4.6 Store and migrations

- `vms.device_classes` (TEXT, a JSON array, default `'[]'`).
- `devices.class` (TEXT, default `''`) and `devices.shared` (BOOLEAN, default
  false).
- SQLite and Postgres migrations, both additive. Existing rows keep today's
  behaviour.
- The store attach rule changes (later slice): one table,
  `device_attachments(device_id, vm_id)`, replaces `devices.vm_id` for all
  attachments. It enforces exclusivity on the physical device, so two mappings
  of the same node can't both be held exclusively.

### 4.7 Export manifest

`ExportManifest` gains `"device_classes": [...]` (version bump in place, and
old archives import with an empty list). `ManifestDevice` gains `class` and
`shared`.

### 4.8 Proto

Nexus already has Proto bindings for the VM routes that Flow and Hive call.
The first version of this doc said it had none. That was wrong.
`internal/servicecalls/servicecalls.go` (`Typed`) maps them to
`github.com/Work-Fort/Proto` (pinned at `v0.140.0` in `go.mod`,
`proto/workfort/nexus/v1/vm_api.proto`):

| Route | Request | Response | Writer today |
|---|---|---|---|
| `POST /v1/vms` | `workfort.nexus.v1.CreateVmRequest` | `workfort.nexus.v1.Vm` | hand-built (`vmResponse`, `internal/infra/httpapi/handler.go`) |
| `POST /v1/keyed/vms` | `CreateVmRequest` | `CreateVmResponse` | hand-built |
| `GET /v1/vms`, `GET /v1/vms/{id}` | none | `Vm` (bare array for the list) | hand-built |
| `PUT /v1/vms/{id}/owner`, `/image`, `PATCH .../env`, `.../shares`, `POST .../hold`, `.../interrupt`, `.../pause`, `.../resume`, `DELETE .../hold` | per route | `Vm` | hand-built |

How these bindings work today:

- `internal/infra/typedbody.Middleware` decodes each typed request body with
  the generated type (`wire.Unmarshal`), then passes it on to the handler as
  snake_case JSON. `normalizeBody` keeps keys that the handler's huma schema
  declares but the message doesn't have. Keys that neither knows are dropped.
- `TestTypedRequestsMatchHandlerSchemas`
  (`internal/infra/httpapi/typed_bodies_test.go`) fails when a request field
  in Proto isn't read by its handler, unless that field is listed in
  `pendingRequestFields`.
- `CreateVmRequest` has fields 1–38 and `Vm` has fields 1–61. Neither has
  host-device or device-class fields. `remote_devices` (`CreateVmRequest` 33,
  `Vm` 59) is a separate thing: client devices lent through a bridge.
- The routes that only the UI or CLI use stay untyped. These are
  `PATCH /v1/vms/{id}`, `POST /v1/devices`, `POST /v1/devices/{id}/attach`
  and `/detach`, and `GET /v1/node/status` (all `uiCLI` in `servicecalls.go`).
  `HostDevice`, `CreateHostDeviceRequest` and `AttachHostDeviceRequest`
  (`device_api.proto`) exist in Proto, but Nexus doesn't bind them. No
  `NexusPolicyLimits` message exists in Proto.

**Changes (all additive; no field is renumbered or removed):**

```proto
// vm_api.proto
message CreateVmRequest {
  // ... fields 1-38 unchanged
  // Device classes the VM claims at each start: "gpu", "npu", "rdma".
  repeated string device_classes = 39;
}

message Vm {
  // ... fields 1-61 unchanged
  // Hardware the VM holds. Unset when it holds none.
  VmHardware hardware = 62;
}

// VmHardware is the hardware a VM claims and, while it runs, holds.
message VmHardware {
  repeated string device_classes = 1;
  // Devices resolved from device_classes. Only while the VM is running.
  repeated VmResolvedDevice resolved = 2;
  // Host devices attached explicitly (POST /v1/devices/{id}/attach).
  repeated VmHardwareDevice devices = 3;
}

message VmResolvedDevice {
  string class = 1;
  string host_path = 2;
  bool shared = 3;
}

message VmHardwareDevice {
  string id = 1;
  string name = 2;
  // "gpu", "npu", "rdma" or "device".
  string class = 3;
  bool shared = 4;
}

// device_api.proto (kept in step for when the device routes get typed)
message HostDevice             { /* 1-8 unchanged */ string class = 9;  bool shared = 10; }
message CreateHostDeviceRequest { /* 1-5 unchanged */ string class = 6; bool shared = 7; }
```

**Order, following Proto's adoption rule (the side that reads a body adopts
its type first; Proto `docs/service-calls.md`):**

1. **Nexus reads `device_classes` first.** Add `DeviceClasses` to
   `CreateVMInput.Body` (`json:"device_classes,omitempty"`) in the same change
   that implements it. Until Proto has field 39, `normalizeBody` keeps the key
   because the handler's schema declares it. So the CLI, the UI and the MCP
   can use it straight away. Flow and Hive can't, because their generated
   writers don't have the field yet.
2. **Proto release:** add the fields above (`CreateVmRequest.device_classes`,
   `Vm.hardware` and the three new messages). Proto's own checks run as usual.
3. **Nexus bumps `github.com/Work-Fort/Proto`** in `go.mod`. With the bump,
   `TestTypedRequestsMatchHandlerSchemas` passes with no
   `pendingRequestFields` entry, because the handler already reads
   `device_classes`. `TestTypedRoutesNameRealMessages` and
   `TestServiceRoutesHaveTypes` (`internal/servicecalls/servicecalls_test.go`)
   don't change, because no route is added or retyped.
4. **Responses:** `vmResponse` (hand-built) gains
   `Hardware *vmHardwareJSON json:"hardware,omitempty"`, with the same keys as
   `VmHardware`. Writing it before callers read it is safe. Generated readers
   in Flow and Hive ignore keys they don't know, and a key is left out when
   the VM holds no hardware. Flow and Hive read `Vm.hardware` once the Proto
   release has it. The writer stays hand-built here. Moving `Vm` to
   `WriterWire` is a separate change.
5. **Not bound in this work:** the device routes, `PATCH /v1/vms/{id}` and
   `GET /v1/node/status` stay `uiCLI`. The device fields in `device_api.proto`
   only keep Proto true to Nexus's JSON. Policy limits stay in Nexus's
   DB-backed policy, with no Proto message.

The ordering also holds the other way. An older Nexus that gets
`device_classes` from a newer Flow or Hive drops it: the old handler schema
doesn't declare the key, and the old message doesn't have the field. The VM
would then start with no hardware and no error. To stop that being silent,
callers make a positive capability check that the node supports
`device_classes` before create (later slice).

## 5. Mutation paths

Every VM path below calls one function:

```go
// checkHardwarePolicy decides whether vm (as it would be after the change)
// may hold its hardware. It is a no-op with no policy bound, or for the
// loopback principal.
func (s *VMService) checkHardwarePolicy(ctx context.Context, owner string,
    persistent bool, classes []DeviceClass, devices []Device, excludeVMID string) error
```

It checks:

1. Every class (from `device_classes` and from `HardwareClassOf` on every
   explicit device) is in `persistent_device_classes` when `persistent`, or in
   `vm_device_classes` otherwise.
2. When `persistent` and any hardware is held, `allow_persistent_hardware` is
   set, and the owner's other persistent hardware VMs (excluding
   `excludeVMID`) number fewer than `max_persistent_hardware_vms` (if not 0).

**Enforced from day one** (#workfort#3796): `AttachDevice`, `SetTags` adding
`do-not-reap`, owner change, `ImportVM`, `CloneSnapshot`, and every new
acquisition (`StartVM`, crash-monitor restart, `UpdateImage` / recreate).
Tightening a policy does not force-stop running VMs, but their next acquisition
is checked and refused with 403. `DetachDevice` and `DeleteVM` are always
available, so an out-of-policy VM can be cleaned up.

| Path | What changes |
|---|---|
| `CreateVM` | validate classes and isolation (Kata refuses gpu/npu/rdma); `checkHardwarePolicy` with `persistent` taken from `params.Tags` |
| `AttachDevice` | replace the GPU-only check with `checkHardwarePolicy` using the VM's tags; shared devices may attach to several VMs; Kata refuses shared or CDI |
| `DetachDevice` | never refused by hardware policy |
| set device classes (new) | VM stopped; validate; `checkHardwarePolicy`; recreate the container |
| `SetTags` adding `do-not-reap` | `checkHardwarePolicy(persistent=true)` with the VM's current hardware. This is the "tag a hardware VM persistent" bypass |
| owner change (`vm_owner.go`) | `checkHardwarePolicy` for the new owner |
| `StartVMWithOptions`, crash-monitor restart | `checkHardwarePolicy` again; resolve classes through `HostInventory` (fail with a clear error if a class is missing on this host); check that no exclusive device is held by another running VM or job |
| `UpdateImageWithOptions` / recreate | keep classes and devices; `checkHardwarePolicy` again; resolve again |
| `ExportVM` | write `device_classes` always (it names classes, not host paths); devices only with `includeDevices`, as today |
| `ImportVM` | validate classes against the destination host's inventory; `checkHardwarePolicy`; a missing class is a warning unless the import is strict, matching `strictDevices` |
| `CloneSnapshot` | copy `device_classes` to the clone; `checkHardwarePolicy` for the clone. Explicit devices are not copied (as today), because a non-shared mapping can't be in two places |
| `MigrateVM` | carry `device_classes` (they're portable); the target validates against its inventory and policy, and the migration fails before cutover if it can't. Explicit devices stay dropped, but the migration now returns a warning naming them instead of dropping them silently |
| `DeleteVM` | never refused by hardware policy; free attachments and publish the release to the scheduler |
| Scheduler `Submit` | effective request after build-profile expansion (device classes, explicit devices, delegated jobs) against `job_device_classes` |
| Policy reload | running VMs are not force-stopped; `GET /v1/vms?hardware=true` together with the policy shows what's out of policy |

## 6. Scheduler accounting

- A new port, `domain.VMClaimSource` with
  `RunningClaims(ctx) []VMClaim{VMID, MemoryBytes, Classes, ExclusiveHostPaths}`,
  is implemented by `VMService` and given to the scheduler in
  `scheduler/cmd/daemon/daemon.go`.
- Placement on the local node subtracts the sum of `MemoryBytes` of running VMs
  that have a memory limit from `Usable()`. For a VM without a memory limit,
  the scheduler can't know its share, so it counts as 0 (see Q5).
- An exclusive device held by a VM makes the same host path unavailable to
  jobs' exclusive devices. Shared classes (render nodes, uverbs) stay
  shareable, as between jobs today.
- Peers learn a node's VM claims through the existing gossip observational
  state (`ObservationalStore`), so a leader placing on another node sees them.
  This is observational, not consensus: each node still admits claims on its
  own resources, as Phase 6 settled.
- Machine-exclusive benchmarks refuse a node with any running hardware VM.

## 7. Security and failure cases

- **Bypass by tag:** creating a non-persistent GPU VM and then adding
  `do-not-reap` is closed by the `SetTags` check. Adding `reserve-memory`
  already needs `AllowDoNotReap`, which doesn't change.
- **Bypass by clone, import or migrate:** each of these paths calls
  `checkHardwarePolicy` for the resulting VM.
- **Bypass by path:** `HardwareClassOf` resolves symlinks, as
  `isGPUDevicePath` does today (`/dev/char/<maj>:<min>`), so an alias of a
  render node is still a GPU. The existing dangerous-device guard
  (`checkDangerousDevice`) runs first, unchanged.
- **Kata:** classes, shared devices and CDI devices are refused at create,
  attach and set time, not only when the container starts.
- **Inventory changes after a reboot** (uverbs renumbered, a GPU missing): the
  VM's classes are resolved again at every start. A missing class fails the
  start with `ErrUnavailable`, and the VM keeps its declared claim, so it
  starts again once the device is back.
- **Exclusive device busy:** the start fails with `ErrInsufficientCapacity`;
  the crash monitor's restart backoff applies.
- **Daemon restart:** claims come from the store and the runtime, so no state
  lives only in memory.
- **Policy tightened while VMs run:** they keep running. New mutations are
  refused. Section 5 shows how to audit.
- **Unauthenticated default:** with no policy bound, nothing is refused, and
  nothing warns.

## 8. Test plan

Unit tests (`go test -timeout 60s`, no real hardware; inventory and devices
faked):

- `HardwareClassOf`: every prefix, CDI names, a symlink alias, and an unknown
  node gives `device`.
- `NexusPolicyLimits` merging: OR of `AllowPersistentHardware`, the union of
  classes within each workload type only (no job-to-VM widening), `mergeCap`
  for `MaxPersistentHardwareVMs`, negative and unknown values refused, and
  admin-tier widening detection.
- `checkHardwarePolicy`: a table over persistent or not, each class, the cap
  reached, `excludeVMID`, and loopback.
- Each path in section 5 with a fake policy: create, attach, set classes,
  `SetTags` adding `do-not-reap`, owner change, import (strict and not),
  clone, and migrate (target refuses before cutover).
- Validation: Kata with classes, shared or CDI devices is refused on create,
  attach and set.
- Store: the SQLite and Postgres migrations, shared attach to two VMs,
  exclusive attach refused with `ErrDeviceAttached`.
- Scheduler: `Usable()` minus VM claims, exclusive path conflicts, the
  benchmark refusal, and gossip of claims, with a fake `VMClaimSource`.
- Export and import round trip, and an old manifest without
  `device_classes`.

e2e (the existing e2e suites, with fake device nodes created under a test
`/dev` root through inventory injection, as the current inventory tests do):

- runc: create a VM with `--device-class gpu` and check the resolved nodes
  appear in the container spec; stop, start and check they're resolved again;
  inspect and list show `hardware`.
- runc: a jobs-only policy (`job_device_classes: ["gpu"]`, no
  `vm_device_classes`, no `allow_persistent_hardware`): a GPU job succeeds,
  while both an untagged GPU VM and a `do-not-reap` GPU VM get 403. A
  `vm_device_classes: ["gpu"]` grant allows the untagged VM, and adding the
  tag later gets 403.
- runc: `MaxPersistentHardwareVMs: 1` allows the first and refuses the second.
- Kata: `--device-class gpu` gets 400; an exclusive non-CDI device attach still
  works.
- Export, import and clone keep the classes; migrate between two e2e daemons
  keeps them and warns about explicit devices.
- Scheduler e2e: a running VM with a 4 GiB limit on a node with 8 GiB usable
  makes a 6 GiB job wait.

## 9. Implementation work items (in order)

1. **Policy guardrail and day-one enforcement** (#workfort#3796):
   `HardwareClassOf`, `DeviceClassHost`, the new `NexusPolicyLimits` fields,
   removal of `GPU`, merging, validation and admin-tier widening.
   `checkHardwarePolicy` replaces `isGPUDevicePath` and is wired into
   `AttachDevice`, `SetTags`, owner change, `ImportVM`, `CloneSnapshot`,
   `StartVM`, crash-monitor restart and `UpdateImage` / recreate. Scheduler
   `Submit` checks `job_device_classes`. This alone gives operators the
   jobs-only policy.
2. **Attachment table (later slice):** a single `device_attachments` table with
   physical-device exclusivity, plus the `devices.class`, `devices.shared` and
   `vms.device_classes` migrations.
3. **VM device classes (later slice):** `CreateVMParams.DeviceClasses`,
   validation including Kata, bounded memory required for hardware VMs,
   resolution through `HostInventory` at start, restart and recreate, the
   set-classes operation, export, import, clone and migrate.
4. **API, CLI and MCP surface (section 4.8), later slice:**
   - Add `device_classes` to `CreateVMInput.Body` and the `hardware` object to
     `vmResponse`, plus `--device-class`, `--hardware`, the list and inspect
     columns, the MCP fields and generated API docs.
   - Omit raw host paths from API responses.
   - Callers make a positive capability check that the node supports
     `device_classes` before create, so an older Nexus can't drop the key
     silently.
   - The Proto release, the `go.mod` bump and the Flow and Hive adoption follow
     the order in section 4.8.
5. **Scheduler accounting (later slice):** a local pre-launch reservation of
   devices and memory, the `VMClaimSource` port, exclusive path conflicts,
   gossip to peers, and `/v1/node/status` `hardware_claims`.
6. **Web UI:** show hardware on the VM and cluster views, with the usual
   1440x900 and 390x844 light and dark screenshots. The UI copy comes from the
   Lead.

## 10. Open questions for @workfort

None are open. #workfort#3788, #workfort#3794 and #workfort#3796 settled the
earlier questions:

- **Q1:** NPU, RDMA and other devices need an explicit per-class grant. There is
  no legacy mode.
- **Q2:** scheduler `Submit` is checked against `job_device_classes` from day
  one.
- **Q3:** a single attachment table holds all attachments (later slice).
- **Q4:** running VMs are not force-stopped, but every new acquisition is
  rechecked and refused if out of policy.
- **Q5:** hardware VMs require bounded memory (later slice).
- **Q6:** one `max_persistent_hardware_vms` cap per owner, not per class.
- **Q7:** callers make a positive capability check before create (later slice).

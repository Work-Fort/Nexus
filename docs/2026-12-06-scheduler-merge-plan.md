# Scheduler Merge and Cluster Architecture Plan

Status: **active architecture plan** (updated 2026-12-10; Phase 6 complete)

## Goal

Nexus becomes a container engine plus a work-management and scheduling daemon
for clusters of machines with large amounts of unified memory. This plan merges
a separately developed scheduler codebase into Nexus. The scheduler is a job
queue and multi-machine scheduler with memory claims, inference engines, builds,
disk tiering and a link-aware cluster. The plan then turns the combined code
into one product.

Guiding direction:

- **Clustering from day one.** The two live machines (about 32 CPUs and 256 GB
  between them) must keep working through every phase. A third node joins
  soon, and 4–5 later.
- **Memory is the scheduled resource.** On unified-memory machines the GPU's
  memory and the system's memory are the same pool. Inference engines run
  behind their own ports and are first-class objects, because they need memory
  allocated.
- **Every workload runs in a container.** Build steps, step tools, benchmarks
  and inference engines all run in containers. Only the Nexus daemon and its
  small privileged helpers (network, storage quota, DNS, GPU clocks) run on the
  host. That is the same split Docker, Kubernetes and Podman use.
- **Generic product.** Nothing specific to one deployment goes in code, docs or
  history.
- **No authentication.** The daemon trusts its network. Exposing it beyond the
  cluster is the user's choice, made with a proxy in front.

## Decisions Already Made

| Topic | Decision |
|---|---|
| History | Keep the scheduler's history. It is rewritten outside the repo, so the old product name, real hostnames and network-specific wording are removed from all 273 commits, file paths and messages, then merged in. |
| Name | Everything is "Nexus". There is no compatibility code for the old name. |
| License | The whole repository moves to Apache-2.0. Every file has one author, so relicensing is clean. |
| Runtime | containerd and Podman both sit behind one runtime interface, and each job type chooses one. |
| Inference engines | Treated generically (llama-server, Gufo, any image). No engine is special-cased. |
| Host boundary | Workloads only. The daemon and its helpers stay on the host. |
| Toolchain | Go 1.27 (the `go.mod` minimum is 1.27.0; mise pins the latest patch). |

## Phase 0: Preparation (done)

- Go 1.27.4 and golangci-lint 2.15.0.
- The scheduler's history is rewritten and verified. Every past version of every
  file, every path and every message has been scanned, and none of the removed
  terms remain. The rewritten tip builds and vets.
- The rewrite is a re-runnable script kept outside the repository, so it can be
  re-run at cutover if live fixes land in the scheduler first.
- A heavy-run wrapper is in place (one heavy run at a time, a memory and CPU
  cap, and a watchdog for spinning tests).

## Phase 1: Land the history as one module (done)

*Done 2026-12-06. Results: vet and lint clean, 42 packages' unit tests pass, the
scheduler's service tests pass (391), scheduler e2e 115/115, web tests 62/62,
screens 18/18.* The mise tasks ended up under a `scheduler:` namespace
(`scheduler:test:e2e`, `scheduler:test:web`, `scheduler:screens`,
`scheduler:release`, ...). Heavy tasks are wrapped when invoked, not inside the
task files, because the wrapper is machine-local.

Follow-ups:
- `scheduler/internal/service` tests take about 6 minutes, mostly real waiting.
  Move them to a fake clock; CI's default 10-minute per-package timeout is
  close.
- About 21 root files aren't gofmt-clean under Go 1.27, and CI doesn't check
  formatting.

1. Move the rewritten history into `scheduler/`, merge it with
   `--allow-unrelated-histories`, and make the merge commit conventional
   (`feat: merge cluster scheduler`).
2. In one follow-up commit:
   - delete `scheduler/go.mod`;
   - rewrite the imports from `nexus/internal/...` to
     `github.com/Work-Fort/Nexus/scheduler/internal/...`;
   - resolve the dependency versions into the root `go.mod`.
3. Merge the mise tasks:
   - the scheduler's web build (pnpm) and Playwright suites become `web:*` and
     `screens` tasks;
   - its e2e suite becomes `e2e:scheduler`;
   - every heavy task runs through the wrapper.
4. Relicense to Apache-2.0: `LICENSE.md`, every SPDX header (including the 11
   GPL-2.0 and MIT files), the AUR `license=` field and the README.
5. Put golangci-lint in CI. It isn't in CI today, and `master` has one existing
   violation in `drive_clone_test.go`. Expect findings in `scheduler/`, because
   its layering was never lint-checked. Fix them, or scope narrow exclusions
   with a tracking note.
6. Exit criteria: `ci`, both e2e suites, the web tests and the screens all pass
   on the merge result.

The scheduler keeps its own daemon, API, MCP server and UI in this phase. The
VM service is unchanged.

## Phase 2: One binary, one daemon, live cutover (done)

*Code done 2026-12-06.* `nexus daemon` runs both the VM service (API on 9600,
`vm-enabled` default `true`) and the scheduler (API, MCP, and embedded web UI on
8377, `scheduler.enabled` default `false`), configured via
`~/.config/nexus/config.yaml` (scheduler keys nested under `scheduler:`, env
vars `NEXUS_SCHEDULER__*`, `nexus_` Prometheus metrics, `dist/nexus.service`,
and AUR `nexus-virt` packaging with `-tags ui` and `nexus-amdgpu-clocks`).
Live cutover follows via the `nexus-virt` package.

The two codebases now collide on:
- the binary name `nexus`;
- the `NEXUS_` environment prefix;
- `~/.config/nexus/config.yaml`.

Resolution:

- **One binary.** `nexus daemon` starts both the VM service and the scheduler.
  The scheduler's client commands become `nexus` subcommands. `nexusctl`'s
  overlap is reviewed in Phase 6.
- **One config file.** The scheduler's keys move under a top-level section
  (`cluster:`, `engines:`, `builds:`, `memory:` and so on, roughly as they are
  today). Its environment variables are renamed to match.
- **Listeners.** Both HTTP APIs stay as they are for now: the VM API on 9600
  and the scheduler API on 8377, each configured separately. Unifying them is
  Phase 6.
- **The scheduler API stays on port 8377.** Monitoring and network policy
  already target it.
- **Metric names change prefix only, and keep identical labels.** Monitoring
  alert rules depend on the labels. The release notes list every renamed
  metric.
- **Environment overlap.** The scheduler reads every `NEXUS_*` variable as
  config, so `NEXUS_DB` and other VM-service variables must be namespaced
  apart.
- **Live migration.** The code contains no old-name fallback. Instead, the
  release notes carry paste-ready steps: move config, the database and units
  to the new paths, check the config, restart, and roll back if needed. The
  deploy operator does the install. Releases are immutable binaries with
  sha256 sums, never a build directory. The live install is a systemd
  **user** unit on each machine, with no VM daemon installed, so this is a
  fresh install. These must carry over:
  - the usage ledger (export it first, then migrate);
  - engine and state definitions;
  - cluster, peer and tiering config;
  - job history, if the database moves cheaply.

## Phase 3: One runtime interface, enforced claims (done)

**Completed 2026-12-10:**
- Unified `WorkloadRuntime`/`WorkloadSpec` and atomic `ExitRecord` persistence across `containerd` (`runc` default, `kata` opt-in, `ExecStream` IO wait/cancel, VM hostname wiring, `VMService.Shutdown` hardening) and `podman` (enforced `--memory`/`--memory-swap` claims, memlock, systemd-run exit-status capture, verified teardown).
- Host inventory probe (`gpu`, `npu`, `rdma` via sysfs PCI addr & node GUID, capabilities; never implicitly granting `npu`) wired into `RuntimeRouter`, scheduler `QueueState`, `Submit`/`Validate`, and `PlaceSpec` placement gating.
- Containerd-backed `steprun.ContainerRunner` (`StepRunner` + `OOMReporter`, `Attach`, verified `Teardown`) and `WorkloadSpec` builders for Podman engines and containerd steps.

Define one runtime port for **run-to-completion** and **long-running**
containers, backed by **Podman** (for engines and the model server) and
**containerd** (for builds, VMs, and services — `runc` by default for shared
devices such as GPU `/dev/kfd` + render nodes and RDMA uverbs; Kata opt-in for
untrusted workloads that need no GPU).

The port must cover:

- image by digest, command, environment, and working directory;
- mounts: bind (read-only or read-write), tmpfs with a size limit, and the
  existing drives;
- **hard memory limit = the declared claim, with swap 0**, set on the
  container's own cgroup;
- a CPU quota and weight;
- devices that can be **shared** between containers (GPU render nodes, RDMA
  uverbs) as well as exclusive ones;
- **device classes as schedulable resources:** `gpu`, `npu` (`/dev/accel/*`
  via `amdxdna`, never given implicitly), and `rdma`;
- **machine capabilities** (e.g. a kernel module such as `vcan`) that a job can
  require, matched at placement;
- logs captured to a file or stream, a persisted exit code, wait, kill on
  cancel, and explicit verified teardown (Podman containers outlive their
  systemd units, and containerd shims can behave similarly).

This closes the gaps in today's VM runtime:

- no limits;
- no command override;
- the main process's output is discarded;
- the exit code isn't kept;
- read-write drives are the only mounts;
- devices are exclusive to one VM;
- `ExecStream` doesn't wait for IO or kill on cancel.

**Memory model (unchanged from the scheduler).** Placement uses *declared*
claims (engine, build, and baseline) against `capacity - reserved`, never
measured usage. On unified memory, cgroup accounting doesn't reliably include
GPU allocations, so the runtime enforces the claim and the scheduler never
trusts measurements.

## Phase 4: RDMA serving (done)

**Completed 2026-12-10:**
- Stable RDMA device resolution (`ResolveRDMADevice`) matching `node_guid` / `pci_addr` / `ibdev` across unstable `uverbsN` indices (`internal/domain/workload.go`, `internal/infra/inventory`).
- `RDMAMonitor` with `ibv_devinfo` and `ib_write_bw` parsers, 10 Gb/s degradation threshold vs 24.8 Gb/s nominal baseline, strict unresponsive-router debugfs skip guard (never reading `/sys/kernel/debug/thunderbolt/*` when dead), and zero module unloads (`internal/domain/rdma.go`, `internal/infra/rdma`).
- Stable link identifiers (`subnet`, `macs`, `rdma_pci_addrs`, `rdma_node_guids`, `health`), down-link filtering, degraded-link demotion, and uniform high-throughput placement preference (`scheduler/internal/domain/cluster_links.go`, `scheduler/internal/config/config.go`).
- Distributed RDMA gang builder (`BuildRDMARankWorkloadSpec` with swap=0 memory claim, unlimited memlock, host networking, `--group-add keep-groups`, rank-0 serving flags vs rank-1 bootstrap flags, `--tp-rdma-device`) and `RDMAGangCoordinator` (all-rank memory pre-check, atomic launch/rollback, coordinated restart with token rotation).

Support distributed tensor-parallel serving (such as TP2 across two nodes) over
USB4 RDMA:

- **Gang-start both ranks** with their declared memory claims, each receiving
  its rank, peer address on the best link, and the RDMA device for that link.
- **Stable device mapping:** `uverbs` indices are unstable across
  reloads/reboots, so map RDMA devices by NHI PCI address or node GUID.
- **Container setup:** memlock unlimited, host networking, and images carrying
  `rdma-core` 66 with the USB4 provider patches.
- **Serving & restarts:** only rank 0 serves the API; restart both ranks
  together on failure.
- **Link health & safety:** monitor `ibv_devinfo` (`PORT_ACTIVE`), driver
  debugfs state, and short `ib_write_bw` probes (healthy direct links ~24.8
  Gb/s; degraded under 10 Gb/s). Never read `/sys/kernel/debug/thunderbolt/*`
  on a node whose router stopped answering, and never unload or reload kernel
  modules (driver updates are reboot-only).
- **Placement:** prefer uniform high-throughput links and incorporate measured
  link quality/throughput (identifying links by subnet or MAC rather than
  unstable interface names).

## Phase 5: Containerized builds, registry, and shared caches (done)

**Completed 2026-12-10:**
- Mise file-task `#NEXUS key=value` header parser (`memory_gib`, `workspace_mib`, `artifacts`, `cache`, `devices`, `capabilities`, `timeout_min`, `tolerations`, `preemptible`, `shards`, `matrix.*`) and topological DAG level discovery (`scheduler/internal/domain/mise_task.go`, `scheduler/internal/infra/misetasks`).
- Deterministic content-hashed toolchain image builder (`ToolchainImageHash`/`Tag`/`PinnedRef`/`RenderToolchainContainerfile`) and fixed-path containerd RAM-disk build specs (`/src` RO, `/work` tmpfs inside memory claim, `/artifacts` RW, cache env injection in `scheduler/internal/domain/{toolchain,build_container}.go`).
- Matrix/shard job group fan-out planner (`ExpandJobGroup`), single-flight read-only shared commit checkout manager (`SharedCheckoutManager`), and cascading failure tracker (`JobGroupTracker` in `scheduler/internal/domain/job_group.go`, `scheduler/internal/service/job_group.go`).
- Persistent containerd service specs (`RegistryServiceSpec`, `SCCacheServiceSpec`, `GoCacheServiceSpec` in `internal/domain/services.go`), shared HTTP + `GOCACHEPROG` server/client (`internal/infra/caches`), and OCI Distribution v2 artifact push/pull client with SHA-256 verification (`internal/infra/artifacts`).

- **Build definitions from mise file tasks:** builds are defined in each
  repository's **mise file tasks**, with scheduling config in
  `#NEXUS key=value` header lines beside `#MISE` headers (`memory_gib`,
  `artifacts`, `cache`, `devices`, `timeout`, `tolerations`, `preemptible`).
  The task graph comes from mise (`mise tasks info --json`, `mise tasks deps`),
  and each task becomes its own job fanned out across nodes. Remove host
  execution, config-defined build profiles, and repo allowlists.
- **Toolchain images:** built from the repository's `mise.toml`/`mise.lock`
  plus an optional Containerfile, tagged by content hash, with support for
  refresh-then-pin-by-digest workflows.
- **RAM-disk workspace & fixed paths:** the tmpfs workspace counts inside the
  memory claim, and every checkout mounts at fixed in-container paths so
  shared compiler caches hit across nodes.
- **Job groups (fan-out):** one submission fans out independent
  tasks/matrices/shards sharing a read-only source checkout copied once per
  machine.
- **Downloadable artifacts:** job outputs downloadable over the API like CI
  artifacts (and storable as OCI artifacts).
- **Cluster registry & shared caches:** run the container registry and shared
  caches (an `sccache` store and a Go `GOCACHEPROG` backend) as Nexus-managed
  service containers on permanent nodes.

| Build type | What parallelizes |
|---|---|
| Rust | shared `sccache` (WebDAV), `mold`, incremental workspaces kept on a node |
| C / C++ (incl. Qt) | shared `sccache` or `ccache`, fan-out of lint/test/sanitizer jobs |
| Zephyr / embedded | fan-out of gate tasks and board/app matrices of small pristine builds |
| Go | shared `GOCACHEPROG` cache, test suites sharded across nodes, platform matrix |

## Phase 6: Elections, taints, interactive nodes, and replicated storage (done)

**Completed 2026-12-10:**
- Embedded Raft coordination core (`internal/infra/consensus/raft.go`) with voter, witness, and non-voter/ephemeral roles, deterministic coordination FSM (`enqueue_job`, `assign_job`, `complete_job`, `set_taints`, `set_cordon`), HTTP RPCs + partition-injectable test transport, LWW-Map + G-Counter CRDT gossip store (`gossip.go`), floating VIP + GARP failover (`vip.go`), and standalone `nexus-witness` binary + systemd service (`cmd/nexus-witness`).
- Kubernetes-style `NoSchedule`, `PreferNoSchedule`, `NoExecute`, `ephemeral` taints, toleration parser, cordon/drain planner, and ephemeral governance exclusions (`scheduler/internal/domain/taints.go`).
- Single unified memory capacity scheduler (`scheduler/internal/domain/scheduling_policy.go`) enforcing no preemption of ordinary jobs, multi-node/exclusive reservations with draining, anti-starvation priority ageing, and `preemptible` backfill on memory-lending or reserved nodes.
- Interactive workstation resource reservation (`nexus.slice` swap=0 caps, `systemd-oomd` kill ordering), memory-lending `memory.reclaim` controller (`internal/domain/interactive.go`, `internal/infra/interactive`), and incremental `btrfs send/receive` drive replicator rejecting ephemeral primary/target holders (`internal/domain/replication.go`, `internal/infra/storage/replication.go`).

- **Elected head & consensus:** replace the fixed head with leader elections
  using embedded Raft for the small coordination core (leader, job queue,
  job→node assignment); each node admits claims on its own resources
  idempotently; CRDTs or gossip carry observational state (inventory, link
  measurements, ledger counters, cache/image locations). The leader announces
  a floating virtual IP on the shared LAN with gratuitous ARP (`kube-vip`
  style).
- **Witness voter:** a small separate `nexus-witness` binary and systemd service
  running on an Ethernet LAN gateway node as a non-leading Raft voter (no
  workloads).
- **Taints, tolerations, cordon, and drain:** Kubernetes-style (`NoSchedule`,
  `PreferNoSchedule`, `NoExecute`) plus `ephemeral` taints for
  laptops/transient nodes (non-voters, never leader or VIP, never sole holder
  of state, drained before disconnect).
- **Scheduling policy:** maximize utilization with **no preemption of ordinary
  jobs** and one memory capacity per node (no pools; quotas/time windows
  deferred). Big multi-node jobs reserve their nodes, drain them, and start
  (with anti-starvation ageing); smaller jobs fill remaining capacity beside
  models. Benchmarks stay machine-exclusive. Jobs may opt into `preemptible` to
  use borrowed capacity (lent desktop memory or backfill into reserved nodes) and get
  requeued when reclaimed.
- **Interactive nodes & memory lending:** interactive workstations reserve a fixed
  desktop share (e.g. memory and cores) while Nexus workloads run in
  `nexus.slice` capped at the remainder and ordered first for `systemd-oomd`.
  A lending hook (`nexus node lend` / `nexus node reclaim`) uses cgroup
  `memory.reclaim` to lend idle desktop memory exclusively to `preemptible`
  jobs.
- **Replicated storage & service infrastructure:** native replicated `btrfs`
  drives on permanent nodes (periodic snapshots + incremental
  `btrfs send/receive` over USB4; DRBD later for strict sync durability),
  while keeping CNI networks, internal DNS, drives, and snapshots first-class
  for long-running service containers.

## Phase 6.1: Upstream Library Consolidation & Reliability Fixes

- Replace custom hand-rolled infrastructure with verified **Apache-2.0** (plus minimal MIT/BSD-3-Clause) upstream Go libraries:
  - Consensus: `go.etcd.io/raft/v3` (Apache-2.0) with `PreVote`, `CheckQuorum`, witness non-leading voters, and non-voting learners for transient nodes.
  - OCI artifacts: `oras.land/oras-go/v2` (Apache-2.0) for streaming push/pull and auth.
  - Systemd & cgroups v2: `github.com/coreos/go-systemd/v22` (Apache-2.0) and `github.com/containerd/cgroups/v3` (Apache-2.0, already indirect).
  - Netlink & GARP failover: `github.com/vishvananda/netlink` (Apache-2.0) and `github.com/mdlayher/arp` (MIT).
  - Single-flight checkout dedup: `golang.org/x/sync/singleflight` (BSD-3-Clause, already indirect), plus shared `internal/caps` ambient capability helper.
- Deferred reliability fixes: refresh daemon-managed mounts (`/etc/resolv.conf`, `/sbin/nexus-init`) and network namespace paths on `containerd.Runtime.Start()`, parallelize `VMService.Shutdown()`, include new helper binaries in `install:local`, and stabilize `TestKill9ThenStartNonePolicy`.

## Phase 6.2: Live Daemon Wiring (Phases 3–6) (done)

**Completed 2026-12-10:**
- Added opt-in backwards-compatible Phase 6.2 configuration blocks (`runner.step_launch: container`, `cluster.consensus` + `vip`, `cluster.taints`, `cluster.ephemeral`, `interactive`, `caches`, `rdma`) and validation in `scheduler/internal/config/`.
- Added `NodeControl` + `RouterGangRankLauncher` in `scheduler/internal/service/` exposing node status/taints/cordon/drain, `LendMemory`/`ReclaimMemory` desktop memory lending, consensus status, scheduling preview, RDMA port probing and gang start/teardown, build-group expansion/tracking, and OCI artifact push/pull.
- Wired `RuntimeRouter` (`podman` + optional `containerd`), `steprun.ContainerRunner`, `ObservationalStore`, `RaftNode` + background tick loop + `VIPManager`, `LendController`, `rdma.Monitor` + `RDMAGangCoordinator`, `GoCacheServer`, `SharedCheckoutManager`, and `OCIArtifactClient` into `scheduler/cmd/daemon/daemon.go`, mounted live cluster endpoints (`/v1/node/*`, `/v1/cluster/consensus`, `/v1/cluster/schedule-preview`, `/v1/rdma/*`, `/v1/build-groups/*`, `/v1/artifacts/oci/*`, `/v1/raft/msg`, `/v1/gossip/*`, `/v1/cache/*`) in `scheduler/internal/infra/httpapi/cluster_control.go`, and added `nexus node status|lend|reclaim|taint|cordon|uncordon|drain` CLI commands.

## Phase 6.3: Live Storage, Replication, and NFSv4 Shared Mounts (RDMA & IP) (done)

**Completed 2026-12-10:**
- Added reentrant pause/resume, step-timeout park-to-paused, and unlimited reboot recovery for `model_fetch` (and opt-in `reentrant: true` tools) in `scheduler/internal/domain/job.go`, `scheduler/internal/config/config.go`, `scheduler/internal/service/runner.go`, and `scheduler/internal/service/background.go`.
- Added `-p <parent>` + `SendContext`/`ReceiveContext` support to `pkg/btrfs` and `cmd/nexus-btrfs`, atomic persisted parent cursors (`StatePath`) on `BtrfsReplicator`, and streaming `LiveBtrfsStreamRunner` + path-safe `ReceiveHandler` (`POST /v1/storage/receive`) in `internal/infra/storage/live_replication.go`.
- Added unified NFSv4 shared mount management (`proto=rdma,port=20049` when healthy and `proto=tcp,port=2049` fallback, plus `RenderNFSExportLine`) using `github.com/moby/sys/mountinfo` (Apache-2.0) in `internal/domain/nfsmount.go` and `internal/infra/storage/nfsmount.go`, wired into config, `NodeControl` (incl. auto-unmount on ephemeral drain), daemon, and `/v1/storage/nfs*` HTTP routes.

## Phase 7: One API, one MCP server, one UI (done)

**Completed 2026-12-10:**
- Replaced `github.com/spf13/viper` with `github.com/knadh/koanf/v2` across `internal/config`, root CLI commands, and `cmd/nexusctl`, removing `spf13/viper` from `go.mod` and retiring standalone port `9600` (`DefaultListenAddr = "127.0.0.1:8377"`).
- Consolidated VM CLI subcommands (`vm`, `console`, `drive`, `device`, `template`, `network`, `mcp-bridge`) into `internal/cli/vmcli` mounted directly on the root `nexus` CLI while preserving `nexusctl` wrappers.
- Unified HTTP API and MCP server onto port `8377` (`RegisterVMRoutes`, `RegisterTools`, `NewHandlerWithExtras`, `DaemonOptions` / `RunDaemonWithOptions`), preserving both Postgres and SQLite stores with no added authentication layer.
- Upgraded `scheduler/web` to `@voidable/theme@0.13.1` and `@voidable/ui@0.13.1` (keeping `@voidable/ui-solid@0.1.4` and `solid-js@1.9.19`), added the live `#/cluster` ("Cluster & VMs") view with `Lend memory`/`Reclaim memory` & `Cordon`/`Uncordon` toggles, NFSv4 transport table, and microVM status table, and verified light/dark desktop (`1440x900`) and mobile (`390x844`) layouts in Playwright.

## Phase 7.5: Exploratory Infrastructure (Ahead of Phase 8) (done)

**Completed 2026-12-10:**
- **Distributed ThinLTO (`cmd/nexus-dtlto-distributor`):** Added LLVM 21/22+ DTLTO JSON parsing, validation, and batched `JobGroupPlan` partitioning (`scheduler/internal/domain/dtlto.go`), `LocalShardExecutor` + `RemoteClusterExecutor` (port `8377` `/v1/jobs` submission & cancellation) + `Distributor` (`scheduler/internal/infra/dtlto/distributor.go`), the `nexus-dtlto-distributor` binary, and build task entries.
- **Optional strict-sync block replication (DRBD):** Added `SyncBlockBackend` / `SyncBlockResource` strictly rejecting ephemeral nodes (`internal/domain/blocksync.go`) and pure Apache-2.0 external `drbdadm` CLI adapter (`internal/infra/storage/drbd.go` with zero GPL linking).

## Phase 8 (Last): Desktop integration (done)

**Completed 2026-12-10:**
- Added standalone C++17 / Qt 6 Quick client (`desktop/nexus-desktop.pro`) modeled on Allot & PiHub: hexagonal pure C++17 static core (`-fno-exceptions -fno-rtti`, `NEXUS_EXPECT`), `QNetworkAccessManager` adapter for local/LAN/VPN port `8377` endpoints, atomic `QSaveFile` endpoint profiles, live Omarchy theme & i18n, keyboard-first UI, and headless CLI (`status --json`, `lend`, `reclaim`, `toggle-lend`, `cordon`, `uncordon`, `drain`, `endpoints`, `bar install`).
- Added Omarchy Quickshell bar plugin (`desktop/omarchy-plugin/manifest.json`), offscreen Qt Quick + unit tests, `mise run desktop:ci`, AUR recipe `nexus-virt-desktop-ui` (`desktop/aur/PKGBUILD`), and dual-tag `mathieudutour/github-tag-action@v7` workflows (`v*` and `desktop-v*`).

## The Earlier Nexus Roadmap

The open items from `remaining-features.md` (#20 network migration, #21 the
VM hostname leak, #22 `install:local` with running VMs, stale mount/netns reuse
on restart, and parallel `Shutdown`) are resolved across Phase 3 and Phase 6.1.

## Resolved Decisions (2026-12-06/07)

- **Head role:** elected via embedded Raft (Phase 6), not a fixed machine.
- **Build profiles & allowlist:** dropped; builds come from mise file tasks with
  `#NEXUS` headers and project toolchain images.
- **Artifacts:** downloadable over the API and storable as OCI artifacts
  (Phase 5).
- **Preemption & memory pools:** no preemption of ordinary jobs, except
  `preemptible` jobs using borrowed capacity; one memory capacity per node (no
  pools); quotas and time windows deferred.

## Testing Conventions

- Every test, build and `pnpm` command runs through the heavy-run wrapper, with
  `go test -timeout 60s` (longer only for e2e).
- Limits, timeouts and flake fixes are proven with tiny limits, fake clocks or
  an already-cancelled context, never by consuming real CPU, memory or time.
- No deliberate out-of-memory tests on development machines.
- Every UI change gets Playwright screenshots at 1440x900 and 390x844, in light
  and dark, reviewed before reporting.

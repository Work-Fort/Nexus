# Scheduler Merge and Cluster Architecture Plan

Status: **draft for owner review** (2026-12-06)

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

## Phase 2: One binary, one daemon, live cutover

*Estimate: about 3 hours.*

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

## Phase 3: One runtime interface, enforced claims

*Estimate: about 4–6 hours.*

Define one runtime port for **run-to-completion** and **long-running**
containers, with an adapter for containerd (extending today's VM runtime) and
one for Podman (extracted from the scheduler's engine code).

The port must cover:

- image by digest, command, environment, and working directory;
- mounts: bind (read-only or read-write), tmpfs with a size limit, and the
  existing drives;
- **hard memory limit = the declared claim, with swap 0**, set on the
  container's own cgroup;
- a CPU quota and weight;
- devices that can be **shared** between containers (GPU render nodes) as well
  as exclusive ones;
- **device classes as schedulable resources:** `gpu` and `npu` (the NPU on
  Ryzen AI Max machines is `/dev/accel/*`, through the `amdxdna` driver; a
  candidate for speech-to-text and embeddings). A job asks for a class, and
  the machine's inventory says what it has. The NPU is never given to a
  container implicitly;
- **machine capabilities** (e.g. a kernel module such as `vcan`) that a job can
  require, matched at placement;
- logs captured to a file or stream, a persisted exit code, wait, and kill on
  cancel;
- teardown that is explicit and verified. Podman containers outlive their
  systemd units, and containerd shims are expected to behave the same way.

This closes the gaps in today's VM runtime:

- no limits;
- no command override;
- the main process's output is discarded;
- the exit code isn't kept;
- read-write drives are the only mounts;
- devices are exclusive to one VM;
- `ExecStream` doesn't wait for IO or kill on cancel.

**Memory model (unchanged from the scheduler).** Placement uses *declared*
claims (engine, build and baseline) against `capacity - reserved`, never
measured usage. On unified memory, cgroup accounting doesn't reliably include
GPU allocations, so the runtime enforces the claim and the scheduler never
trusts measurements.

## Phase 4: Every workload in a container

*Estimate: about 4 hours.*

- **Build steps** run in the build profile's image, pinned by digest. The
  per-build RAM-disk workspace is mounted in, and memory is capped at the
  claim. Network access is set per profile. This makes the open question about
  a sandbox wrapper moot.
- **Step tools** (benchmarks and similar) become tool images.
- **Remove host execution** of steps entirely. Nothing in production uses
  builds yet, so there is nothing to migrate.
- **Build images per project.** Base pinned by digest, packages locked by
  checksum, the tag derived from a hash of the toolchain definition (rebuilt
  only when it changes), and the same in-container source and build paths on
  every machine. Identical paths and toolchains are what make shared compiler
  caches hit across machines.
- **The RAM-disk workspace counts inside the memory claim.** tmpfs pages can't
  be reclaimed; a real build peaked near 49 GB.
- **Job groups (fan-out).** One submission becomes many independent jobs (a
  CI gate's tasks, a board or platform matrix, test shards), placed across the
  cluster and waited on as a group. The jobs share a read-only source checkout,
  which is copied to each machine once, not once per job.
- **Shared caches as a cluster service.** A network sccache store for Rust and
  C/C++, and a `GOCACHEPROG` backend for Go. Caching plus parallel whole jobs is
  what speeds up the target workloads. Splitting single compiles is not:
  distributed Rust compiles measured slower than local, and Go compiles are
  already fast.

| Build type | What parallelizes |
|---|---|
| Rust | shared sccache, `mold`, incremental workspaces kept on a node |
| C / C++ (incl. Qt) | shared sccache or ccache; distributed compiles can help |
| Zephyr | fan-out of gate tasks and board/app matrices of small pristine builds |
| Go | shared build cache, test suites sharded across nodes, platform matrix |

## Phase 5: Images on every machine

- A registry on the cluster, pulls by digest, and image builds as jobs.
- This fixes "image_absent", where an image built on one machine is missing on
  the others.
- Image list and garbage-collection endpoints.

## Phase 6: One API, one MCP server, one UI

- The HTTP APIs, MCP servers and web UIs merge into one each. The VM features
  join the cluster model: long-lived services and VMs, drives, snapshots and
  Kata.
- **No authentication, no permissions.** Nexus runs on a trusted local cluster.
  If it is exposed beyond that, the user puts an HTTPS proxy in front of it,
  with client-certificate authentication or whatever else they choose. Later,
  Nexus may check parameters a proxy passes along with a connection, if that
  becomes necessary.

## Phase 7: Cluster growth

- Run the main engine on a node other than the head.
- Multi-hop routing across machines.
- Link measurements through the API instead of config. Measured bandwidth
  changes, for example when a link comes up at a lower generation and retrains
  later.
- Per-link quality, not only bandwidth: some ports lose packets under heavy
  two-way traffic, so placement must prefer other links for two-way-heavy
  jobs. Identify links by subnet or MAC address; interface names aren't stable
  across driver reloads.
- Use several links at once.
- Run the first real distributed-inference cluster job.

## Later: Distributed ThinLTO

lld's Integrated Distributed ThinLTO (`--thinlto-distributor=<program>`) hands
ThinLTO back-end compilations to an external distributor during the link.
Nexus could be that distributor, placing each back end as a short container job.
Plain linking doesn't distribute usefully. rustc doesn't support distributed
ThinLTO yet (recheck periodically); it already applies to clang/lld C and C++
builds. Nothing is committed here.

## The Earlier Nexus Roadmap

The open items from `remaining-features.md` (#20 network migration, #21 the
VM hostname leak, #22 `install:local` with running VMs) are deferred and get
re-checked against the runtime port in Phase 3. #21 may become a field of the
port.

## Open Questions for the Owner

1. ~~VM daemon on the live machines?~~ Answered 2026-12-06: no, only the
   scheduler, so Phase 2 is a fresh install.
2. ~~Runtime defaults~~ — decided 2026-12-06: Podman for
   engines and the model server (that is what's deployed), and containerd for
   builds, VMs and services.
3. Which node is the cluster head? Today it's the node that runs the model
   server; an earlier plan made the other node the head.
4. The scheduler's earlier open questions are still open:
   - serving build artifacts over the API;
   - (the build sandbox wrapper is moot: build steps run in containers);
   - repo allowlist vs patterns;
   - memory pools;
   - build preemption;
   - quotas and time windows.

## Testing Conventions

- Every test, build and `pnpm` command runs through the heavy-run wrapper, with
  `go test -timeout 60s` (longer only for e2e).
- Limits, timeouts and flake fixes are proven with tiny limits, fake clocks or
  an already-cancelled context, never by consuming real CPU, memory or time.
- No deliberate out-of-memory tests on development machines.
- Every UI change gets Playwright screenshots at 1440x900 and 390x844, in light
  and dark, reviewed before reporting.

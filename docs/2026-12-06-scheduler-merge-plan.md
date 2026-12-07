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

## Phase 1: Land the history as one module

*Estimate: about 2–3 hours of agent time.*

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
- **Live migration.** The code contains no old-name fallback. Instead, the
  release notes carry paste-ready steps: move config, the database and units
  to the new paths, check the config, restart, and roll back if needed. The
  deploy operator does the install. Releases are immutable binaries with
  sha256 sums, never a build directory.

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
- Link measurements through the API instead of config.
- Use several links at once.
- Run the first real distributed-inference cluster job.

## The Earlier Nexus Roadmap

The open items from `remaining-features.md` (#20 network migration, #21 the
VM hostname leak, #22 `install:local` with running VMs) are deferred and get
re-checked against the runtime port in Phase 3. #21 may become a field of the
port.

## Open Questions for the Owner

1. Do the live machines run the existing Nexus VM daemon today, or only the
   scheduler? This decides whether the Phase 2 cutover is a fresh install or a
   merge of two installs.
2. ~~Runtime defaults~~ — decided 2026-12-06: Podman for
   engines and the model server (that is what's deployed), and containerd for
   builds, VMs and services.
3. The scheduler's earlier open questions are still open:
   - serving build artifacts over the API;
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

# Cloud Job Runtime: Bring Your Own Compute

Status: **design, for review** (2026-12-21). Nothing in this document is
built. Implementation is a separate set of work items (section 14) after
this is approved.

## 1. Problem and Goals

The goal behind this work is to **cut compute spend while running more
work**. A cluster sized for its peak is idle most of the day; a cluster
sized for its average queues at the peak. The usual answers are to buy
another node or to rent an always-on machine. Both pay for idle time.

Bring Your Own Compute (BYOC) adds a third answer: a Nexus node hands a job
to a compute pool in a cloud account **the operator owns**, and the operator
pays the provider only for the seconds the job runs.

In scope:

- A cloud-agnostic contract for running a **run-to-completion job** in a
  remote pool: pool configuration, credential binding, input and output
  staging, logs, exit status, timeouts, concurrency and spend guardrails.
- The first adapter, AWS Batch, covering Fargate (serverless CPU) and
  managed EC2 compute environments (large CPU and memory, GPU).
- A plain statement of which workloads this can carry, which it cannot, and
  when a remote Nexus node (`docs/vm-mobility-design.md`) is the better
  tool (sections 4 and 5).

Not in scope:

- VMs. Nothing on the VM API (`POST /v1/vms`, exec, console, drives, host
  shares, move) runs in a cloud pool. Section 4 says what this means for
  agent workers.
- Long-running services and inference engines.
- Creating cloud infrastructure. The operator creates the queue, compute
  environment, roles, bucket and log group. Nexus uses them.
- A hosted or multi-tenant service, billing, or reselling compute. The
  account and the bill are the operator's.
- Adapters other than AWS Batch. The contract is shaped so that Google
  Cloud Batch, Cloud Run Jobs, Azure Container Apps Jobs and plain ECS
  `RunTask` fit without touching the scheduler again (section 7.9).
- Automatic overflow from a full cluster into a pool. Version 1 is opt-in
  per build profile. Overflow is a later item (L1) because it is a policy
  about spending money and deserves its own decision.

Hard requirements:

- With no `cloud:` block in the config, nothing changes: no new listener,
  no new dependency initialised, no behaviour difference.
- Cloud credentials are never stored in the Nexus database, never
  replicated through Raft, never returned by the API, and never placed in
  the environment of a job.
- A cloud job that Nexus loses track of stops by itself. Every submission
  carries a provider-side timeout.
- A daemon restart does not lose, duplicate or orphan a running cloud job.
- Callers see the same job API: same submit, status, log and artifact
  routes.

## 2. What Exists Today

Checked in the code on `master`. File references are for reviewers.

### 2.1 Where the work item's description is out of date

The work item says jobs are dispatched behind `domain.WorkloadRuntime` by
`RuntimeRouter`, so a cloud provider plugs in as a sibling adapter "with
zero scheduler or API changes". That is not how `master` works:

1. **Jobs do not go through `RuntimeRouter`.** Job steps go through a
   different port, `domain.StepRunner` (`scheduler/internal/domain/ports.go`).
   The router's only caller of `Run` is the RDMA gang launcher
   (`scheduler/internal/service/rdma_launcher.go`, `StartRank`). Registering
   a cloud adapter in the router would make no job use it.
2. **One `StepRunner` per daemon**, chosen at start from
   `runner.step_launch` (`scheduler/cmd/daemon/daemon.go`). There is no
   per-job or per-profile dispatch.
3. **The only job path that reaches `WorkloadRuntime.Run`** is
   `steprun.ContainerRunner.Start`
   (`scheduler/internal/infra/steprun/container.go`), with
   `runner.step_launch: container`, and it calls the containerd adapter
   directly, not the router.
4. **A job has no `runtime`, `image` or `command`.** The operator owns
   those in `builds.profiles.*` (`BuildProfileConfig` in
   `scheduler/internal/config/config.go`; `BuildProfile` in
   `scheduler/internal/domain/build.go`). A job names a profile, a
   repository, a ref and parameters (`BuildSpec`). So the selector for a
   cloud pool is the profile's `runtime`, not a job field.
5. **`/v1/jobs/{id}/artifacts` is not backed by the OCI artifact client.**
   `internal/infra/artifacts` (`OCIArtifactClient`) is called only by
   `POST /v1/artifacts/oci/push|pull`. It holds whole files in memory, the
   push route caps the body at 16 MiB, and it sends no credentials
   (`caches.registry_username` and `registry_password` are parsed and never
   read). It is not usable for staging as it is.
6. **Fargate's limits have moved.** The description gives 16 vCPU and
   120 GiB. The provider's guide now recommends EC2 only above 32 vCPU or
   244 GiB. Nexus must not hard-code either figure: each pool declares its
   own limits (section 8.1).
7. **Nexus has authentication and a policy engine** (API keys, mTLS, OIDC,
   policy rules with capabilities and `job_scope`; `internal/infra/auth`).
   Older text that says the API has no login
   (`scheduler/README.md`, a comment in
   `scheduler/internal/infra/httpapi/api.go`) is stale. This design uses
   the policy engine as it is.

So the scheduler does change. The design keeps the change small and
provider-free: one new `StepRunner` that drives any `WorkloadRuntime`, and
providers as `WorkloadRuntime` adapters behind it.

### 2.2 Usable building blocks

| Block | Where | State |
|---|---|---|
| Runtime port | `internal/domain/workload.go` (`WorkloadRuntime`, `WorkloadSpec`, `ExitRecord`, `RuntimeRouter`) | Works for containerd and Podman. `Validate` accepts only those two kinds. `RuntimeRouter.Run` resolves device classes against **this host's** inventory. |
| Step port | `scheduler/internal/domain/ports.go` (`StepRunner`, `StepCommand`, `StepProcess`, `StepHandle`, `OOMReporter`) | Works. `Attach` finds a step again after a daemon restart from `StepHandle{Unit, PID, Status}`. |
| Build profiles | `BuildProfile.Check`, `validateBuilds` | `runtime` is one of `""`, `podman`, `containerd`, `kata`. `memory_gib` must fit this host's memory. |
| Step command for builds | `Runner.buildCommand` (`scheduler/internal/service/build.go`) | Expands `{workspace}` and `{artifacts}` placeholders, builds a `podman run` line or passes container hints. |
| Source fetch | `buildFetch`, `gitfetch.Git.Fetch` | Runs git in the daemon, with the daemon user's own git credentials, into a tmpfs workspace. |
| Step logs | `<results_root>/<job>/<NN-step>.log`; `GET /v1/jobs/{id}/steps/{step}/log` with `follow`, `tail`, `offset` (`FollowStepLog`) | Reads the **file**. Never calls `WorkloadRuntime.Logs`. |
| Artifacts | `collectArtifacts` → `Workspaces.Collect` (`scheduler/internal/infra/workspace`); `GET /v1/jobs/{id}/artifacts` | Workspace-relative globs, size caps, no symlinks, sha256, kept under `<results_root>/<job>/artifacts`. Swept by `sweepArtifacts`. |
| Exit and OOM | `StepResult` (`scheduler/internal/domain/types.go`); `claim_exceeded` for builds when the step's process reports `OOMKilled()` | Works for systemd units. |
| Timeouts | `step.timeout_min`, `guards.job_timeout_min`, profile `timeout_min` | Enforced by a timer in the daemon. |
| Caller limits | `JobScope{BuildProfiles}` (`internal/infra/auth/job_scope.go`); capability `build:submit` | A policy rule can limit a caller to named profiles. |
| Job events and webhooks | `scheduler/internal/service/job_events.go`, types from the shared Proto module | `job.submitted`, `job.started`, `job.step_finished`, `job.artifacts_ready`, `job.finished`. No runtime or pool field. |
| Config sections | `scheduler/internal/config` (koanf; `scheduler:` section; `NEXUS_SCHEDULER__*`) | A new section is a pointer field on `Config`, a `validateX`, and an `initX` in the daemon. A changed section is reported as restart-required by `reload.go` without extra code. |
| Fixed-path build spec | `BuildContainerWorkloadSpec` (`scheduler/internal/domain/build_container.go`) | **Not wired** (tests only). Its fixed in-container paths are the model for the cloud task layout. |

### 2.3 Gaps this design must close

1. Nothing selects a runtime per profile at run time.
2. `WorkloadSpec` has no execution timeout, no CPU or GPU count, no disk
   size and no secret references.
3. Source, logs and artifacts assume a local filesystem.
4. `Service.inventoryValidate` and `RuntimeRouter.Run` refuse a job whose
   device classes this host lacks. A GPU profile for a cloud pool would be
   refused on a node without a GPU.
5. `validateBuilds` refuses a profile whose `memory_gib` exceeds local
   memory.
6. The local memory guard in `runStep` (`MemAvailableGiB`) stops a step
   when *this host* is low on memory. It must not apply to a remote step.
7. There is no per-profile or per-pool concurrency cap, and no spend cap.
   `builds.slots` is 1 to 8 for the whole build lane.
8. The usage ledger (`usage_intervals`) records lane occupancy on a
   machine. It has no CPU, memory, price or provider fields.
9. Nexus has no secret store and no secret references. Profile `env` is
   plain config, and `GET /v1/config/builds` returns it to any principal
   that matches a policy rule.
10. Host-launched steps inherit the daemon's whole environment
    (`steprun/detached.go`, `steprun/steprun.go`). Cloud credentials in
    the daemon's environment would be readable by local job steps.

### 2.4 Defects found on the way (not fixed by this design)

Each should get its own work item; W4 must not copy them.

- **D1. An image profile can run on the host.** In `buildCommand`, a
  profile with `image` and `runtime: containerd` or `kata`, when
  `runner.step_launch` is not `container`, falls through to the raw step
  argv with no container. Neither `validateBuilds` nor `BuildProfile.Check`
  refuses the combination, and `scheduler/README.md` says the step runs in
  a container. A new runtime value would fall into the same branch unless
  handled first; this design handles it explicitly and adds a refusal for
  unknown values.
- **D2. The containerd workload adapter never reports OOM.**
  `ctrWorkloadHandle.monitor` (`internal/infra/containerd/workload.go`)
  builds the `ExitRecord` without `OOMKilled`, though the package has an
  OOM watcher (`exit.go`). `claim_exceeded` cannot fire in container mode.
- **D3. `ContainerRunner` ignores `StepCommand.MaxSeconds`** and sets no
  labels on its workloads.
- **D4. Stale documentation**, listed in 2.1 item 7, plus
  `docs/value-and-moat.md` (section 15, question 8).

## 3. Design in One Page

- **A cloud pool is a named, operator-configured target** on a node:
  provider, queue, credentials reference, staging bucket, limits, caps and
  an optional daily budget.
- **A build profile opts in** with `runtime: cloud:<pool>`. Jobs are
  submitted exactly as today. Callers that may use the profile are limited
  by the existing `job_scope`.
- **The node brokers the job.** It fetches the source with its own git
  credentials, uploads it to the pool's staging store, submits one provider
  task for the job attempt, pumps the task's logs into the usual step log
  files, downloads the outputs and runs the usual artifact collection.
  Status, log and artifact routes are unchanged.
- **Providers are `WorkloadRuntime` adapters.** One cloud-agnostic
  `StepRunner`, the remote runner, drives any of them. A second provider
  is one adapter and one staging driver.
- **A small static binary, the stager, runs inside the task.** It unpacks
  the source, runs the profile's steps in order, and uploads the outputs.
  It speaks plain HTTPS to pre-signed URLs, so the task needs no storage
  credentials and no route into the cluster.
- **Nothing connects inward.** The node calls the provider's API. The task
  talks to the staging store and its image registry only.
- **Credentials stay in a file the operator names**, or come from a
  credential helper. Secrets a job needs are provider-side secret
  references, resolved by the provider. Nexus never holds their values.
- **Spend is bounded four ways:** a provider-side timeout on every task, a
  per-pool concurrency cap, per-job size limits, and an optional daily
  budget on an estimate. A pool can be paused with one command.

## 4. What Can Run Where

| Workload | Cloud pool | Why |
|---|---|---|
| Test shards, lint, sanitizer and matrix jobs | **Yes. Best fit.** | Independent, short, no warm state. Many at once for the price of the seconds used. |
| GPU batch: renders, speech-to-text, encoding | **Yes**, on a pool backed by GPU instances | No GPU sits idle between jobs. Start takes minutes from zero. |
| Clean builds | Yes | Works. Each task pulls its image and starts with cold compiler caches unless the operator provides a cache in the cloud (L5). |
| Incremental builds that rely on a kept workspace or the cluster's shared caches | **Stays on nodes** | The value is the warm state. In a pool every run is cold, so it is slower and costs money a node does not. |
| Jobs that need a device class `npu` or `rdma`, a host capability, a host `volumes` path or an NFS mount | Stays on nodes | A pool has none of these. Refused at config check. |
| Cluster jobs, RDMA gangs, inference engines, model serving | Stays on nodes | Unified memory, links and long life. |
| Benchmarks | Stays on nodes | They measure the nodes. |
| Jobs using step tools (`tools.*`) rather than a build profile | Stays on nodes | Tools run host commands by definition. |
| Agent VMs with drives, shares, exec or console | **Stays on nodes** (or a remote Nexus node, section 5) | The VM API has no cloud equivalent. |
| Ephemeral agent workers | **Not in version 1. Possible as a job, see below.** | |

### 4.1 Ephemeral agent workers

Today an agent worker is a VM made through `POST /v1/vms`. The orchestrator
attaches drives and shares, injects configuration and talks to the worker
through the VM. None of that exists in a cloud pool, and this design does
not emulate it.

A worker **can** run in a pool if it is reshaped into a job:

- one image holding the agent harness and tools, in a registry the pool
  can pull from;
- one command that runs to completion and exits;
- everything it needs fetched by dialling **out** (its work item, its
  repository, chat, the model provider). Nothing dials in: no exec, no
  console, no VM address;
- its credentials delivered as provider-side secret references (section
  9.3), not as drives or host shares;
- network reach from the pool to every service it dials. If those services
  are on a private network, connecting the pool's network to it is the
  deployment's job. Nexus does not build that path.

What is missing in Nexus for this is small and listed as item L2: a build
profile needs a repository today (`parseBuild`), so a profile with no
source is new; and the orchestrator must submit a job instead of creating
a VM, which is that project's own work.

**Recommendation:** ship jobs first (stage 1), then decide L2 with the
numbers from real use. Three reasons to decide it separately:

1. It moves agent credentials (model accounts, chat keys, repository
   access) into a cloud account's secret store. That is a change of
   security boundary and needs explicit approval (section 15, question 2).
2. A worker's compute is cheap either way. A 2 vCPU, 4 GiB task is about
   0.10 per hour at list price (section 5.2). For most agents the model
   usage costs far more than the compute, and this design does not touch
   that. The saving from moving workers to a pool is real only when the
   alternative is buying or renting a machine to hold them.
3. Idle workers should be stopped, not moved. A pool bills a waiting
   worker by the second just as it bills a busy one. The saving comes from
   workers that exit when their work is done.

## 5. Cloud Pool or Remote Nexus Node

`docs/vm-mobility-design.md` lets a Nexus node at another site, including a
rented cloud machine, join the cluster as a learner in its own zone. That
and a cloud pool are different models and both stay.

### 5.1 The two models

| | Remote Nexus node (mobility design) | Cloud pool (this design) |
|---|---|---|
| What it is | A machine running the Nexus daemon, a cluster member | A provider's batch API, called by a node |
| Runs | Everything a node runs: VMs, drives, shares, jobs, services | Run-to-completion jobs only |
| Billing | Per machine, for as long as it is on | Per task, per second, while it runs |
| Idle cost | The whole machine | None for serverless. None for scale-to-zero instances after they stop |
| Start latency | None once on. Minutes to boot, join and sync if started on demand | About half a minute plus image pull (serverless). A few minutes from zero (instances) |
| Warm state | Kept: images, caches, workspaces, drives | None. Every task starts cold |
| Capacity limit | The machine's size | The pool's caps and the account's quotas |
| Isolation | runc; Kata where the machine offers KVM | The provider's. No Kata, no choice |
| Network | Inside the cluster's network (VPN, mTLS member) | Outside it. Calls out only |
| Secrets | Node-local drives and shares, never leave the node | Provider-side secret store |
| Who operates it | The operator: OS, daemon, certificates, upgrades | The provider |
| Placement | Taints and tolerations, `placement.zone` | Profile `runtime: cloud:<pool>` |

### 5.2 Cost in these terms

Figures are **list prices for one provider region at the time of writing,
in that provider's currency, for illustration**. Serverless rates are from
the provider's price page (2026-12-21); instance rates are from memory and
must be checked before anyone relies on them. The comparison, not the
digits, is the point.

Rates used:

- Serverless container, x86: 0.0405 per vCPU-hour and 0.00445 per
  GiB-hour. ARM is about 20% lower. Spot is up to 70% lower. Billed per
  second from the start of the image pull, one-minute minimum. 20 GiB of
  disk included.
- General-purpose instance, 16 vCPU and 64 GiB: about 0.81 per hour, about
  590 per month if left on.
- Single-GPU instance: about 0.80 to 1.00 per hour, about 580 to 730 per
  month if left on.

| Case | Always-on cloud machine as a remote node | Cloud pool |
|---|---|---|
| 40 test shards, 4 vCPU and 8 GiB, 10 minutes each, once a day | 590 per month, and the shards queue behind 16 vCPU | 40 × (4 × 0.0405 + 8 × 0.00445) × 1/6 h = 1.32 per day, about 40 per month, all 40 at once |
| One GPU job of 30 minutes, 20 times a month | 580 to 730 per month | 20 × 0.5 h × about 1.00 = about 10 per month, plus a few minutes' wait per start |
| Ten agent workers, 2 vCPU and 4 GiB, each working 4 hours a day | 590 per month (fits on one machine) | 10 × 4 h × 30 × 0.099 = about 119 per month |
| The same ten workers left running all day | 590 per month | 10 × 730 h × 0.099 = about 720 per month |
| A node's worth of work that is busy around the clock | 590 per month | About 15% more than the machine, for the same vCPU and memory |

Rules that follow:

- **Capacity the cluster already owns is the cheapest.** Its marginal cost
  is power. Jobs go to a pool because the profile says so, never by
  default.
- **A pool wins when the work is bursty.** Per vCPU with 4 GiB, serverless
  costs about 15% more than a fully packed instance. An always-on machine
  is cheaper only if it is more than about 85% used around the clock.
- **A remote node wins when state must stay warm or the workload is not a
  job:** agent VMs, drives, incremental builds, services.
- **A pool never has an idle bill; a forgotten remote node does.** The
  mobility design's "empty, power off, bring back" is the manual version of
  what a pool does per task.
- **Leaving the cloud is not free.** Downloading outputs is billed by the
  provider, on the order of 0.09 per GiB. A job that returns 4 GiB of
  artifacts pays about 0.36 for that, which can exceed the compute cost of
  a small job. Profiles for a pool should return small artifacts.
- **The site's uplink is part of start latency.** The node uploads the
  source for every job. The mobility design assumes tens of Mbit/s
  upstream; a 50 MB checkout takes seconds, a multi-gigabyte one takes
  minutes.

## 6. Options

### 6.1 How a cloud pool attaches to the scheduler

| Option | For | Against |
|---|---|---|
| A. **Profile runtime on a brokering node.** `runtime: cloud:<pool>` on a build profile. A new `StepRunner` drives a provider adapter. | Smallest change. Uses the job path that exists. Credentials live only on nodes the operator chooses. One daemon and one database own the job, as for every job today. | No automatic overflow in version 1. Each node that brokers needs the pool's config. |
| B. **The pool as a virtual cluster member.** The head ranks it in `RankPlacement` with a taint; overflow falls out of placement. | Placement and overflow reuse cluster machinery. | The head expects a member daemon behind every candidate (`clusterAsk`, `peers.Admit`, mirroring, log and artifact redirects). A virtual member means emulating that protocol in-process. Only cluster-placed jobs pass through it; directly submitted jobs do not. Much more code for a feature (overflow) that A can add later with one rule. |
| C. **No cloud runtime; start remote Nexus nodes on demand.** An autoscaler boots cloud machines that join as learners. | Everything Nexus runs works there. No staging. | Boot, join and image sync take minutes. Idle time is billed until scale-down. Needs machine images, certificates and VPN for each instance, which is deployment work outside Nexus. No serverless option. Solves a different problem (section 5). |

**Recommendation: A.** Overflow is added later as a profile rule (L1)
without changing the model.

### 6.2 Which provider API first

| Option | For | Against |
|---|---|---|
| A. **AWS Batch** | One API for serverless CPU and for instances with GPUs. A queue absorbs bursts. Instance pools scale to zero. No charge for the service itself. | A scheduling delay of some seconds on top of task start. Job definitions must be registered per image. |
| B. ECS `RunTask` on Fargate | Maps one to one onto the port. Slightly faster start. | CPU only. No queue: capacity errors come straight back and Nexus would have to retry. |
| C. A Kubernetes Job adapter | Covers every cloud's managed Kubernetes. | Needs a cluster running in the cloud, which has an idle cost and an operator. |

**Recommendation: A**, with B as a small later adapter (L3) if start
latency matters.

### 6.3 How source and outputs travel

| Option | For | Against |
|---|---|---|
| A. **Object store with pre-signed URLs, minted by the node.** | The task holds no storage credentials. Each job can reach only its own objects. The stager needs only HTTPS, so it is provider-free. | A URL lives no longer than the credentials that signed it, which bounds job length with short-lived credentials (section 7.5). One upload is limited to 5 GiB on the first provider. |
| B. Object store with a role on the task | No URL lifetime limit. Multi-part uploads. | Every job in the pool can read every other job's source and outputs. The stager needs a provider SDK. |
| C. The cluster's OCI registry | Reuses an existing client. | The registry is inside the cluster and not reachable from a pool. The client is in-memory, capped and unauthenticated. |
| D. The task clones the repository itself | No upload from the site. | Git credentials would have to go to the cloud. Private repositories on a private network are unreachable. |

**Recommendation: A.** B becomes an opt-in pool setting later (L4) for
long jobs and large outputs. D may be added for public repositories.

## 7. The Design

### 7.1 Pieces

```
caller ── POST /v1/jobs ──▶ node (broker)
                             │  fetch source (git, local credentials)
                             │  upload source + manifest ─────────▶ staging store
                             │  submit task ──▶ provider batch API        ▲  │
                             │  poll status ◀──                           │  │
                             │  pump logs ◀─── provider log service       │  │
                             │                         task: stager ──────┘  │
                             │                           unpack, run steps,  │
                             │                           upload status+outputs
                             │  download outputs ◀───────────────────────────┘
                             │  collect artifacts (existing code)
caller ◀─ status, logs, artifacts (existing routes)
```

New code, by layer:

| Piece | Package | Provider-specific |
|---|---|---|
| Port additions | `internal/domain` | No |
| Staging port | `internal/domain` | No |
| Remote runner (a `StepRunner`) and step-runner mux | `scheduler/internal/infra/steprun` | No |
| Pool registry, caps, budget, reaper | `scheduler/internal/service` | No |
| Stager binary | `cmd/nexus-stager` | No |
| AWS Batch adapter | `internal/infra/cloud/awsbatch` | Yes |
| S3 staging driver | `internal/infra/cloud/s3stage` | Yes |

### 7.2 Port changes (`internal/domain/workload.go`)

All additions; nothing existing changes meaning.

- **Runtime kind.** A pool is addressed as `RuntimeKind("cloud:" + pool)`.
  `RuntimeKind.IsCloud()` and `CloudPool()` are added. `WorkloadSpec.Validate`
  accepts a cloud kind with a valid pool name and, for it, refuses
  `Isolation`, bind and drive mounts, `Devices`, `Network` modes `host`
  and `netns`, `RequiredCapabilities`, and device classes other than `gpu`.
- **`WorkloadSpec` gains:**

  ```go
  Timeout      time.Duration        // enforced by the runtime itself; required for cloud kinds
  CPUMilli     int64                // whole-task CPU request
  GPUs         int
  DiskBytes    int64                // ephemeral disk
  Architecture string               // "amd64" (default) or "arm64"
  SecretRefs   map[string]string    // env name → provider secret reference
  Init         *WorkloadInit        // optional container run to completion first, sharing a volume
  ```

  `WorkloadInit{Image, Command, Env, SharedPath}` is how the stager gets
  into the task (7.4). Local adapters ignore the new fields, except that
  they refuse a non-empty `SecretRefs` and a non-nil `Init`.
- **`ExitRecord` gains `Reason string`** (`json:"reason,omitempty"`), a
  short machine-readable cause beside the free-text `Error`. Values are in
  section 10.
- **`RuntimeRouter.Run` skips host inventory resolution for a cloud kind.**
  The adapter checks device classes against what its pool declares.
- **Optional interface** for runtimes whose logs are remote:

  ```go
  type LogStreamer interface {
      // StreamLogs writes log lines after cursor to w and returns the new cursor.
      StreamLogs(ctx context.Context, id string, cursor string, w io.Writer) (next string, err error)
  }
  ```

- **Optional interface** `StatusDetailer` returning a provider's own job
  ID, state and status reason for display.

The seven existing methods of `WorkloadRuntime` are unchanged. A cloud
adapter implements them like this:

| Method | Cloud meaning |
|---|---|
| `Run` | Find or submit the provider task for `spec.ID` (idempotent, 7.6). Returns at once; `Detached` is implied. |
| `Status` | Provider state mapped to `created` (queued), `running`, `exited`. `Exit` filled when terminal. |
| `Logs` | Tail from the provider's log service. |
| `Stop` | Terminate the task. Works on a queued task too. |
| `Teardown` | Confirm the task is terminal. Staged objects are removed by the remote runner, not the adapter. |
| `List` | The pool's non-terminal tasks that carry this cluster's tag, for the reaper. |
| `Handle.Wait` | Poll until terminal. |

### 7.3 Staging port (`internal/domain`)

```go
type StagingStore interface {
    Kind() string
    Upload(ctx context.Context, key string, r io.Reader, size int64) error
    Download(ctx context.Context, key string, w io.Writer, maxBytes int64) (int64, error)
    Stat(ctx context.Context, key string) (size int64, found bool, err error)
    DeletePrefix(ctx context.Context, prefix string) error
    // SignGet and SignPut return URLs the task can use without credentials.
    // They fail if the store's credentials expire before ttl has passed.
    SignGet(ctx context.Context, key string, ttl time.Duration) (string, error)
    SignPut(ctx context.Context, key string, ttl time.Duration, maxBytes int64) (string, error)
}
```

Keys for one attempt live under
`<pool prefix>/<cluster id>/<job id>/a<attempt>/`:

| Object | Written by | Read by |
|---|---|---|
| `manifest.json` | node | stager |
| `src.tar.zst` | node | stager |
| `steps/<i>.json` (exit code, times, OOM hint) | stager | node |
| `out.tar.zst` and `out.json` (names, sizes, sha256) | stager | node |

The node deletes the prefix after the outputs are collected, or when the
job is deleted. The operator should also set an expiry rule on the bucket
(a week) as a backstop; `nexus cloud check` warns when it cannot see one.

### 7.4 The stager and the task layout

`nexus-stager` is a small static binary built from this repository for
`amd64` and `arm64`, published as an image. The operator mirrors that
image to a registry the pool can pull and names it, by digest, in the pool
config.

A task has two containers sharing one volume at `/nexus`:

1. **Init container** (the stager image): copies the stager binary to
   `/nexus/bin`, fetches the manifest from the one URL in its environment
   (`NEXUS_STAGE_MANIFEST_URL`), downloads and unpacks the source to
   `/nexus/work`, and exits 0.
2. **Main container** (the profile's image, unmodified): its command is
   `/nexus/bin/nexus-stager run`. The stager runs the profile's steps in
   order with the profile's environment and working directory
   `/nexus/work`. For each step it prints a marker line, enforces the
   step's timeout, and uploads `steps/<i>.json`. It stops at the first
   failing step. After the last step it applies the profile's artifact
   globs, packs the matches and the artifacts directory, uploads them, and
   exits with the failing step's exit code or 0.

Why one task for the whole job and not one per step: steps of a profile
share a workspace. Separate tasks would have to upload and download the
workspace between steps.

Why an init container: the profile's image stays unmodified, and the
provider reports a single main container whose exit code is the job's.
Providers without init containers need the stager in the image; the
adapter says so in its pool check.

Paths and placeholders in a cloud task:

| Placeholder | Local value | Cloud value |
|---|---|---|
| `{workspace}` | the tmpfs workspace path | `/nexus/work` |
| `{artifacts}` | `<results_root>/<job>/artifacts` | `/nexus/artifacts` |

Fixed paths also mean a compiler cache in the cloud would hit across tasks.

Only the manifest URL travels in the task's environment. Provider limits on
the size of per-task overrides are small, and pre-signed URLs are long, so
all other URLs are inside the manifest.

The manifest (version 1):

```json
{
  "version": 1,
  "job": "…", "attempt": 1,
  "source": {"url": "…", "sha256": "…"},
  "steps": [{"name": "…", "argv": ["…"], "timeout_s": 3600, "status_url": "…"}],
  "env": {"KEY": "value"},
  "artifacts": {"globs": ["…"], "max_file_bytes": 0, "max_total_bytes": 0,
                "url": "…", "index_url": "…"}
}
```

### 7.5 Lifetimes and limits of pre-signed staging

- A pre-signed URL stops working when the credentials that signed it
  expire. With short-lived credentials that is often 1 to 12 hours.
- So the node refuses to start a cloud job unless its credentials outlive
  `timeout + margin` (default margin 15 minutes), with reason
  `cloud_credentials_ttl`. `nexus config check` warns when a profile's
  `timeout_min` exceeds the pool's `staging.url_ttl_min`.
- One upload is at most 5 GiB on the first provider. A cloud profile's
  `max_job_artifacts_mib` must be at most 4096 (the existing default), and
  the packed source at most 4096 MiB. Larger needs L4.

### 7.6 The remote runner

`steprun.RemoteRunner` implements `domain.StepRunner` on top of any
`WorkloadRuntime` plus a `StagingStore`. `steprun.Mux` implements
`StepRunner` by sending a `StepCommand` whose `Runtime` is a cloud kind to
the remote runner and everything else to the daemon's existing runner. The
daemon wraps its chosen runner in the mux only when pools are configured.

`StepCommand` gains `JobID`, `Attempt`, `StepIndex` and a `Remote
*RemotePlan` (every step's expanded argv and timeout, environment, artifact
globs and limits, resources, secret references). `buildCommand` fills it
for a cloud profile in a new first branch, before the existing ones.

One provider task serves all steps of an attempt, so the runner keeps one
*attempt* per job and hands each step a view of it:

| `StepRunner` call | Remote runner |
|---|---|
| `Start`, step 0 | Stage the source and manifest. Call `Run`. Start the log pump. Return a process that is done when `steps/0.json` appears or the task ends. |
| `Start`, step i > 0 | No submission. Return a process bound to `steps/<i>.json` of the same attempt. |
| `Attach` | Parse `StepHandle.Unit` (`cloud:<pool>/<provider id>#<step>`), re-read the task's status, resume the log pump from its saved cursor. `StepFinished` if the local status file or the step's status object exists; `StepRunning` if the task is live; `StepGone` otherwise. |
| `Detached` | `true`: steps outlive the daemon. |
| `KillOrphan` | No-op. The reaper handles remote orphans (8.4). |
| `Process.Stop` | `Stop` on the adapter, then wait for a terminal state. |
| `Process.ExitCode` | From the step's status object. If the task ended without one, from the task's `ExitRecord`. |
| `OOMReporter` | `ExitRecord.OOMKilled`, so a build reports `claim_exceeded` as it does locally. |

The runner writes the `ExitRecord` to the step's local `StatusPath` when a
step ends, so the existing restart logic finds finished steps without
asking the provider.

**Logs.** The pump calls `StreamLogs` every `poll_seconds` (default 10)
and appends to the current step's `LogPath`. The stager's marker lines
(with a per-attempt nonce, so job output cannot forge one) switch the file.
Because the file is the same one a local step writes, `follow`, `tail`,
stall detection and retention work unchanged. Logs arrive a few seconds
late. The provider's own messages (queue wait, image pull errors, the
status reason) are written to the log by the runner, prefixed, so a user
sees why a job is waiting.

**Outputs.** After the last step, `runBuild` calls `collectArtifacts` as
today. For a cloud job the remote runner has first downloaded
`out.tar.zst` and unpacked it into a staging directory on disk; the
existing `Workspaces.Collect` then applies the same globs, size caps,
symlink refusal and hashing to that directory. Unpacking is done by one
hardened function: it refuses absolute paths, `..`, links, devices and
anything beyond the byte cap, and it counts bytes while streaming.

**Local footprint.** A cloud job does not use the tmpfs build workspace.
Its checkout and its unpacked outputs live under
`<results_root>/<job>/stage` on disk and are removed after collection. It
claims no local memory.

**Idempotent submission.** The first provider has no idempotency token on
submit. So:

1. Before submitting, the runner stores the attempt's intent in the job's
   `run` JSON: pool, attempt key, and the deterministic provider job name
   `nexus-<cluster id, 8 chars>-<job id>-a<attempt>` (characters outside
   the provider's set replaced).
2. `Run` first lists the pool's tasks with that name. If one exists, it is
   adopted. Otherwise the task is submitted, tagged with cluster ID, job ID
   and attempt, and its provider ID is stored.
3. If two tasks with one name are ever seen (a crash between submit and
   store, followed by a list that lagged), the newer is terminated by the
   reaper and the older adopted.

Provider-side retries are always off (one attempt per task). Nexus owns
retries through the profile's `retries`, so attempts and spend are counted
in one place.

### 7.7 Admission, lanes and placement

- Cloud jobs get their own lane, `cloud`, with one set of slots per pool,
  sized by the pool's `max_concurrent`. They do not consume `builds.slots`
  and claim no local memory, so a pool's jobs run beside a full build lane.
- `buildAdmits` and the lane loop treat the lane like the build lane
  without the memory claim. A paused pool or an exhausted budget admits
  nothing; the job stays pending with a visible reason.
- Exemptions for a cloud profile: `Service.inventoryValidate` (device
  classes are checked against the pool, not the host), the `memory_gib`
  bound in `validateBuilds` (checked against the pool's limit), the tmpfs
  workspace requirement, and the `MinMemAvailableGiB` guard in `runStep`.
- The machine-hours ledger does not record the `cloud` lane. Cloud usage
  has its own table (8.5).
- A node with pools gets the labels `cloud=true` and
  `cloud.pool.<name>=true`, and reports its pools in `GET /v1/claims`
  (`cloud_pools: [{name, provider, max_concurrent, running, paused,
  healthy}]`). A caller or a head can then route a job to a brokering node
  with the existing `place.selector`. A member that receives a placed job
  whose profile names a pool it lacks refuses it in `AdmitPlacement`, as
  it refuses an unknown profile today.
- Pool configuration is per node. Credentials exist only on the nodes
  whose operator put them there. A remote-zone node needs none.

### 7.8 The AWS Batch adapter (`internal/infra/cloud/awsbatch`)

The operator provides: a job queue, its compute environment (Fargate, or
managed EC2 with a minimum of zero), an execution role, optionally a job
role, a log group, and the staging bucket. Nexus creates only **job
definitions**, because the image is part of a job definition and cannot be
overridden per submission.

- **Job definition.** One per distinct combination of image digest, stager
  image digest, platform, architecture, roles and secret references, named
  `nexus-<pool>-<hash>`. Found by name, registered if absent. Definitions
  unused for 30 days are deregistered by the reaper. It declares the init
  and main containers, the shared volume, the log configuration, and for
  Fargate the platform settings and ephemeral disk.
- **Submit.** Job name and tags as in 7.6. Per-task overrides carry CPU,
  memory and GPU counts, the manifest URL, and the timeout
  (`attemptDurationSeconds`, minimum 60, set to the job timeout plus the
  margin). Retries 1.
- **Status mapping.**

  | Provider state | `WorkloadState` | Note |
  |---|---|---|
  | `SUBMITTED`, `PENDING`, `RUNNABLE` | `created` | Queued. A long `RUNNABLE` is reported with the provider's reason (no capacity, misconfigured environment). |
  | `STARTING` | `created` | Image pull. |
  | `RUNNING` | `running` | |
  | `SUCCEEDED` | `exited`, code 0 | |
  | `FAILED` | `exited` | Exit code and reason from the main container; cause mapped as in section 10. |

- **OOM.** A container reason beginning `OutOfMemoryError` sets
  `OOMKilled`.
- **Logs.** The main container's log stream is read with a forward token
  as the cursor.
- **Stop.** `TerminateJob`, which also cancels a queued job.
- **List.** Jobs in the queue whose name starts with this cluster's prefix.
- **Limits.** The adapter rounds a Fargate request up to the provider's
  nearest supported CPU and memory combination and records the rounded
  figures for accounting. It hard-codes no maximum; the pool's `limits`
  are the bound.
- **Fargate refuses** `gpus > 0`. A GPU pool is an EC2-backed queue with
  `device_classes: [gpu]`.
- **SDK.** `aws-sdk-go-v2` (Apache-2.0): `config`, `credentials`,
  `service/batch`, `service/cloudwatchlogs`, `service/s3`. Each service is
  used through a narrow interface so tests substitute fakes.

The provider permissions the Nexus identity needs, all limited to the
pool's own resources: submit, describe, list and terminate jobs; register,
describe and deregister job definitions; pass the two named roles; read
the log group; get, put, list and delete under the staging prefix. It needs
no permission to create compute, networks or roles. The operator guide
(W9) carries a paste-ready policy.

### 7.9 Fit of later adapters

| Provider API | Init phase | Queue | GPU | Notes |
|---|---|---|---|---|
| ECS `RunTask` | Container dependency, as Batch | No | No | Shares the task-definition code with Batch. |
| Google Cloud Batch | Sequential runnables | Yes | Yes | Signed URLs work the same. |
| Cloud Run Jobs | No ordered init; stager must be in the image | Yes | Limited | Pool check reports the image requirement. |
| Azure Container Apps Jobs | Init containers | Yes | Limited | |

Each needs one `WorkloadRuntime` adapter and, per object store, one
`StagingStore` driver. Nothing in the scheduler, API or stager changes.

## 8. Configuration, API and CLI

### 8.1 Config

A new section under `scheduler:`. Absent means off.

```yaml
scheduler:
  cloud:
    pools:
      burst:                          # the pool's name: [a-z0-9-], 1 to 32 characters
        provider: aws-batch
        max_concurrent: 4             # required, 1 to 256
        max_job_minutes: 120          # required; a profile's timeout_min may not exceed it
        limits:                       # required; per job
          vcpus: 16
          memory_gib: 64
          gpus: 0
          disk_gib: 100
        device_classes: []            # [gpu] for a GPU pool
        architectures: [amd64]
        image_prefixes:               # required; an image must start with one of these
          - "<registry>/<namespace>/"
        secret_ref_prefixes: []       # empty: profiles for this pool may not use secrets
        stager_image: "<registry>/nexus-stager@sha256:<digest>"
        credentials:
          source: shared_config       # shared_config | ambient
          file: /etc/nexus/cloud/burst.ini
          profile: default
        staging:
          kind: s3
          bucket: "<bucket>"
          prefix: "nexus/"
          url_ttl_min: 240
        poll_seconds: 10
        price:                        # optional; for estimates only
          currency: USD
          vcpu_hour: 0.0405
          gib_hour: 0.00445
          gpu_hour: 0
        daily_budget: 0               # 0: no budget; needs price
        aws_batch:
          region: "<region>"
          job_queue: "<name or ARN>"
          platform: fargate           # fargate | ec2
          execution_role_arn: "<ARN>"
          job_role_arn: ""            # empty: the task has no cloud permissions
          log_group: "<name>"
          assign_public_ip: false
          tags: {}
```

Build profile keys, new and changed:

```yaml
scheduler:
  builds:
    profiles:
      test-shard:
        runtime: cloud:burst          # new accepted form
        image: "<registry>/<namespace>/toolchain@sha256:<digest>"
        cpus: 4                       # new; required for a cloud profile
        memory_gib: 8
        disk_gib: 40                  # new; default 20
        gpus: 0                       # new
        arch: amd64                   # new; default amd64
        secrets:                      # new; env name → provider secret reference
          TOKEN: "<provider reference>"
        timeout_min: 60
        steps: […]
        artifacts: […]
```

Validation (`nexus config check` and daemon start), for a cloud profile:

- the pool exists on this node;
- `image` is set, pinned by digest, and starts with one of the pool's
  `image_prefixes`. A registry of `localhost`, a loopback address or no
  registry host is refused whatever the prefixes say;
- `cpus`, `memory_gib`, `gpus`, `disk_gib` are within the pool's `limits`;
  `arch` is in `architectures`; `gpus > 0` needs `device_classes: [gpu]`;
- `timeout_min ≤ max_job_minutes`;
- every `secrets` value starts with one of `secret_ref_prefixes`;
- refused with a clear message: `volumes`, `wrapper`, `isolation`,
  `allow`, `capabilities`, `network: none` or `host`, `devices` other than
  `gpu`, `preemptible`, `max_job_artifacts_mib > 4096`;
- `env` is allowed and is **not secret** (section 9.3).

For a pool: `daily_budget > 0` needs `price`; `credentials.source:
shared_config` needs `file`, which must not be group- or world-readable;
`stager_image` must be digest-pinned.

Defaults and compatibility:

- The `cloud` section is YAML and environment only. It is **not** added to
  the database-backed sections (`config_store.go`), because
  `GET /v1/config` returns those raw.
- A change to `cloud` needs a daemon restart; `reload` reports it as
  restart-required. Running cloud jobs survive the restart (7.6).
- `PUT /v1/config/builds` runs the same profile validation, so a profile
  naming a missing pool is refused there too.
- No existing key changes meaning. A profile runtime other than the four
  existing values and `cloud:<pool>` is refused, as today.

### 8.2 API

Existing routes keep their shapes. Additions:

| Route | Capability | Returns |
|---|---|---|
| `GET /v1/cloud/pools` | any authenticated principal | Name, provider, limits, caps, running, pending, paused, healthy, today's estimated spend. No account identifiers. |
| `GET /v1/cloud/pools/{name}` | `node:admin` | The above plus queue, region, roles, bucket and the last check result. Never credentials. |
| `POST /v1/cloud/pools/{name}/check` | `node:admin` | Runs the preflight: credentials resolve and their lifetime; queue enabled; staging put, get, sign and delete; log group readable; stager image named; bucket expiry rule seen. |
| `POST /v1/cloud/pools/{name}/pause`, `/resume` | `node:admin` | Stops or allows new submissions to the pool. Running tasks continue. State survives a restart. |
| `GET /v1/cloud/orphans` | `node:admin` | Provider tasks carrying this cluster's tag with no live Nexus job. |
| `POST /v1/cloud/orphans/terminate` | `node:admin` | Terminates them. |
| `GET /v1/usage/cloud?since=&until=&pool=&owner=` | as `GET /v1/usage` | Rows of 8.5 and totals. |

`capabilitiesForHTTP` already maps an unlisted mutating route to
`node:admin`; the routes above are listed explicitly anyway.

Job status (`GET /v1/jobs/{id}`) gains, for a cloud job only:

```json
"run": {"build": {"remote": {
  "pool": "burst", "provider": "aws-batch",
  "provider_job_id": "…", "state": "queued|starting|running|finished",
  "status_reason": "…", "queued_seconds": 0, "running_seconds": 0,
  "estimated_cost": 0.0, "currency": "USD"
}}}
```

It lives in the existing `run` JSON column, so no `jobs` migration.

New error codes on a step or job, alongside the existing ones, are in
section 10.

Job events gain two optional fields, `runtime` and `cloud_pool`, on
`job.started` and `job.finished`. The pool, check and usage bodies and
these event fields are defined in the shared Proto repository first (W0),
and Nexus uses the generated types.

MCP tools mirror the read routes: `cloud_pools`, `cloud_usage`. Pause,
resume and orphan termination are not exposed as MCP tools.

### 8.3 CLI

```sh
nexus cloud pools                       # list, with health and today's estimate
nexus cloud check <pool>                # the preflight, item by item
nexus cloud pause <pool> | resume <pool>
nexus cloud usage [--since 7d] [--pool <pool>] [--owner <name>]
nexus cloud orphans [--terminate]
```

`nexus build`, `status`, `list`, `cancel` and `artifacts` are unchanged.
`nexus status` shows the pool, the provider's state and reason, and the
estimate for a cloud job.

### 8.4 The reaper

Every 10 minutes, and at daemon start, per pool:

- list the provider's non-terminal tasks tagged with this cluster's ID;
- a task whose job this node owns and is running: leave;
- a duplicate of an adopted task: terminate;
- a task whose job this node owns and is finished or cancelled: terminate;
- a task whose job this node does not know: report as an orphan. It is
  **not** terminated automatically, because another node of the same
  cluster may own it. `nexus cloud orphans --terminate` is the operator's
  decision. The provider-side timeout ends it in any case;
- delete staged prefixes of jobs finished more than a day ago;
- deregister job definitions unused for 30 days.

### 8.5 Accounting and guardrails

A new table (scheduler migration `013`), one row per provider task:

```
cloud_usage(job_id, attempt, owner, pool, provider, provider_job_id,
            vcpus_milli, memory_mib, gpus, disk_gib, arch,
            submitted_ms, started_ms, finished_ms, billed_seconds,
            outcome, reason, estimated_cost, currency)
```

`billed_seconds` is the provider's start-to-stop time, with its minimum
applied. `estimated_cost` is `billed_seconds` × the pool's declared prices
for the rounded resources. It is an **estimate**: it ignores spot
discounts, data transfer, storage, log and instance-packing effects. The
provider's bill is the truth. The UI and CLI label it as an estimate.

Guardrails, from hardest to softest:

1. **Provider-side timeout** on every task. Holds with no daemon alive.
2. **`max_concurrent`** per pool, enforced by lane slots.
3. **Per-job `limits`** and `max_job_minutes`, enforced at config check
   and again at submit.
4. **`daily_budget`** on the estimate, per pool, per day in the
   `usage.timezone`. When today's estimate reaches it, new submissions wait
   with reason `cloud_budget_exhausted`. Running tasks are not stopped.
5. **Pause**, by hand.
6. **Who may spend:** `job_scope.build_profiles` already limits a caller
   to named profiles. An operator who wants only some callers to use cloud
   profiles lists the others' profiles. No new policy key is added, because
   an unknown `job_scope` key makes older nodes refuse the whole policy.

The operator should also set the compute environment's own maximum and a
budget alarm in the cloud account. Nexus's caps are a convenience, not the
last line.

### 8.6 Web UI

- Machines: a card per pool with health, running, pending, paused, today's
  estimate; pause and resume for `node:admin`.
- Queue and job view: a pool badge; provider state and reason; queue and
  run time; estimate.
- Usage: a cloud tab with totals by pool, owner and day.
- The submit form needs nothing: the profile carries the choice.

## 9. Security

### 9.1 What changes at the boundary (needs explicit review)

Today, everything a job touches stays on machines the operator runs. With
a pool configured, these cross into the operator's cloud account:

| Crosses | To | Control |
|---|---|---|
| The source checkout of each cloud job | The staging bucket, then the task | Only profiles the operator points at a pool. Bucket is the operator's; encryption and access are its settings. Deleted after the job. |
| Profile `env` values | The staged manifest | Treated as not secret. Documented. |
| Step output | The provider's log service | Retention is the log group's setting. |
| Artifacts | The staging bucket | Deleted after collection. |
| A credential able to submit jobs and read and write the staging prefix | A file on the brokering node | Section 9.2. |

What does **not** cross: git credentials (the node fetches), API keys,
policy, the peer token, node certificates, anything on a drive or host
share, and any other job's data.

Nothing crosses inward: the pool is never a cluster member, holds no Nexus
credential, and cannot call the Nexus API.

### 9.2 Cloud credentials on the node

Options:

| Option | For | Against |
|---|---|---|
| A. Keys in the Nexus config or database | Simple. | `GET /v1/config` returns stored sections raw. The database and Raft would carry them. |
| B. The daemon's environment or instance metadata | Zero config. | Host-launched job steps inherit the daemon's environment and could read them. |
| C. **A provider credentials file named in the pool config**, read by the provider SDK | Keeps secrets out of Nexus's own stores. The file format already supports static keys, role assumption and an external credential helper, so short-lived credentials need no Nexus code. | One file per pool to protect. |

**Recommendation: C.** Specifically:

- `credentials.source: shared_config` loads only the named file and
  profile. Environment variables and instance metadata are **not**
  consulted.
- `credentials.source: ambient` (the SDK's default chain) exists for a
  broker that itself runs on a cloud instance with a role. It must be
  chosen explicitly, and the daemon logs a warning at start if long-lived
  keys are visible in its environment while any pool is configured.
- The recommended setup is a credential helper that exchanges the node's
  existing certificate for short-lived credentials, so no long-lived cloud
  secret is stored on the node at all. Static keys work and are the
  operator's choice.
- The pool section is never stored in the database or Raft, never returned
  by `GET /v1/config`, and the pool API returns no credential material.
- Credentials are per node. A node at another site does not receive them
  by joining the cluster.
- The credentials file is read by the daemon's user. Job steps that run on
  the host as that user could read it, as they can read the peer token
  file today. A node that brokers for a pool should run its local jobs in
  containers (`runner.step_launch: container` or image profiles). The
  operator guide says so. Closing D1 matters more once such a file exists.

### 9.3 Secrets for the job

Nexus has no secret store, and this design does not add one.

- Profile `env` is configuration. For a cloud job it is written into the
  staged manifest. It must not hold secrets, and the docs say so.
- A cloud profile's `secrets` maps an environment name to a **provider
  secret reference**. The adapter writes the reference into the task
  definition; the provider resolves it with the pool's execution role when
  the task starts. Nexus never reads the value, and the value never passes
  through the node.
- `secret_ref_prefixes` on the pool bounds which references a profile may
  name. Profiles are operator configuration (or `PUT /v1/config/builds`,
  which needs `node:admin`), so a job submitter cannot choose a reference.
- The task's job role is empty by default. The task can reach its own
  staged objects through its URLs and nothing else in the account.

### 9.4 Threats

| Threat | Control |
|---|---|
| A job reads another job's source or outputs | Pre-signed URLs are per attempt. The task has no role on the bucket. |
| A job forges step boundaries or results | Marker lines carry a per-attempt nonce. Step results come from status objects and the provider's own exit code, not from the log. |
| A hostile output archive | One hardened unpack: no absolute paths, `..`, links or devices; byte caps while streaming; then the existing `Collect` checks. |
| A leaked manifest URL | It expires. It grants read of one job's source and write of that job's outputs. |
| Runaway spend | Section 8.5: timeout, concurrency, size limits, budget, pause. |
| A caller without rights uses a costly profile | `job_scope`. Pause and check need `node:admin`. |
| Any image run with the pool's roles | `image_prefixes` and digest pinning. Profiles are operator config. |
| Stolen node credentials file | Scope of the pool identity: submit and manage jobs on one queue, one staging prefix, one log group, pass two named roles. No compute, network or role creation. Short-lived credentials shrink the window. |
| Duplicate or lost tasks after a crash | Deterministic names, adopt-before-submit, the reaper. |
| A compromised task attacks the cluster | It has no route in and no Nexus credential. Its outputs are treated as hostile. |

### 9.5 Isolation

A cloud task's isolation is whatever the provider gives: a micro-VM per
task on the serverless platform, containers on shared instances for
instance-backed pools. `isolation` on a cloud profile is refused rather
than silently ignored. Untrusted code that needs a VM boundary belongs on
the serverless platform or on a node with Kata.

## 10. Failure Cases

`ExitRecord.Reason` and the step's error code:

| Situation | Reason | Retried while `retries` remain | Behaviour |
|---|---|---|---|
| Step exits non-zero | (none) | No | As a local failure. |
| Step exceeds its memory | `claim_exceeded` (existing) | No | From the provider's OOM report. |
| Step or job timeout | existing timeout codes | No | Stager enforces step timeouts; the daemon's timer and the provider-side timeout back it up. |
| Image cannot be pulled | `cloud_image_pull` | No | The provider's message is in the log. |
| Secret reference cannot be resolved | `cloud_secret` | No | |
| No capacity; task queued past the profile's `timeout_min` | `cloud_capacity` | Yes | Queue time counts toward the job timeout, so a stuck queue cannot hold a job forever. |
| Spot or host interruption | `cloud_interrupted` | Yes | |
| Provider API refuses the call (permissions, expired credentials) | `cloud_credentials` | No | The pool is marked unhealthy; pending jobs wait, visibly. |
| Credentials expire before the job could finish | `cloud_credentials_ttl` | No | Refused before staging. |
| Budget reached, or pool paused | `cloud_budget_exhausted`, `cloud_pool_paused` | n/a | The job waits pending. It does not fail. |
| Provider API unreachable or throttled | (none) | n/a | Calls back off and retry. A running task is unaffected. The job shows the last known state and its age. |
| Task vanished at the provider | `cloud_lost` | Yes | |
| Staging upload or download fails | `cloud_staging` | Yes | Outputs remain in the bucket until the retry window closes, so a download can be retried without re-running the task. |
| Outputs exceed the caps or the archive is malformed | `artifacts_failed` (existing) | No | |

Daemon and node events:

| Event | Behaviour |
|---|---|
| Daemon restarts while a task runs | The task continues. `Attach` resumes status and logs from the saved cursor. |
| Daemon is down when the task ends | Results wait in the staging store. Collected at restart. |
| Daemon is down longer than the URL lifetime | The task has finished or timed out. Outputs are still in the bucket (the node reads them with its own credentials, not a URL). |
| Node drain or evacuation | A cloud job is a running job on the node. Drain waits for it, as for any job. |
| The brokering node is lost for good | The provider-side timeout ends the task. The bucket's expiry rule removes its objects. Another node lists it as an orphan. The job's record is lost with the node's database, as for any job today. |
| Cancel | `Stop` terminates the task, queued or running. Staged objects are deleted. |
| Pause of a job (`PauseJob`) | Refused for a cloud job with a clear message: a remote task cannot be paused. Cancel and resubmit instead. |
| Profile removed or changed while a job runs | The running attempt finishes with the plan it was submitted with. A later step lookup that fails gives the existing `errBuildProfileGone`. |
| Pool removed from the config while a job runs | At restart the job cannot attach: it fails with `cloud_lost`, and the task is listed as an orphan. `config check` warns when a profile or a stored running job names a missing pool. |

## 11. Every Path the Change Must Cover

Jobs:

| Path | What must hold |
|---|---|
| Submit: `POST /v1/jobs`, MCP `build_submit`, `nexus build` | Accepts a job for a cloud profile on a node without the pool's devices or memory. Applies pool limits. |
| `validate`, `dry_run`, `render` | Same checks as submit, no provider call, no staging. |
| Cluster placement (`AdmitPlacement` on a member) | A member without the pool refuses. A member with it runs the job. |
| Start (lane admission) | `cloud` lane slots, pause and budget; no local memory claim; no tmpfs workspace. |
| Retry (`retry_of`, profile `retries`) | A new attempt number, a new provider job name and a new staging prefix. |
| Resume after a daemon restart (`Attach`) | Section 7.6. |
| Pause and resume of a job | Refused (section 10). |
| Preemption and away mode | Cloud jobs hold no local resources and are never preempted locally. `preemptible` is refused on a cloud profile. |
| Cancel and timeout | Terminate at the provider; verify terminal; clean staging. |
| Artifact collection, serving and sweep | Unchanged code on the unpacked outputs. |
| Job deletion and history retention | Also deletes the staged prefix if it still exists. The `cloud_usage` row is kept. |
| Config change (`PUT /v1/config/builds`, reload, restart) | Section 8.1. |
| Node drain, evacuate, shutdown | Section 10. |
| Events and webhooks | Same events; two optional fields. |

Not jobs, and deliberately untouched:

| Path | What must hold |
|---|---|
| VM create, start, import, clone, export, migrate and move | A VM cannot name a cloud runtime. The VM service never sees the cloud kinds. A test asserts the refusal. |
| RDMA gangs (`RuntimeRouter.Run` from `StartRank`) | A cloud kind is refused for a gang. |
| Engines and model serving | Unchanged. |
| Step tools (`tools.*`) | Cannot name a runtime. Unchanged. |
| OCI artifact routes | Unchanged. |

## 12. Test Plan

Conventions as elsewhere in the repo: limits and timeouts are proven with
tiny limits, fake clocks and injected faults, never by consuming real
memory, CPU, time or money. **No test in CI touches a real cloud account.**

**Unit: domain**

- `WorkloadSpec.Validate` for cloud kinds: each refused field; pool name
  rules; the existing containerd, Podman, runc and Kata cases unchanged.
- `RuntimeRouter.Run` skips host inventory for a cloud kind and still
  resolves it for local kinds.
- Profile validation: one table of accepted and refused cloud profiles
  (image prefix, digest, `localhost`, limits, secrets prefixes, each
  refused key). Existing profile tables unchanged, including Kata's.
- Manifest encode and decode; marker lines with and without the right
  nonce.
- The hardened unpack: absolute path, `..`, symlink, hard link, device,
  oversize file, oversize total, truncated stream.

**Unit: remote runner, with an in-memory fake runtime and fake store**

- One attempt, three steps: per-step logs split at markers; per-step exit
  codes; stop at the first failure; `claim_exceeded` on an OOM record.
- Idempotent submission: crash before the provider ID is stored, then
  `Start` again: exactly one task. Two tasks with one name: the newer is
  terminated.
- `Attach` in each state: finished locally, finished remotely, running,
  gone.
- Log pump: resumes from the saved cursor with no duplicate and no gap;
  survives a failing `StreamLogs`.
- Each row of the failure table in section 10, with the fake clock for
  queue timeouts and credential lifetimes.
- Admission: `max_concurrent`, pause, budget reached, budget rolls over at
  the day boundary; a cloud job starts while the build lane is full.
- The local memory guard and tmpfs check are not applied; a local build
  still gets both.

**Unit: AWS adapter, with fake SDK clients**

- Job definition: found, registered once, reused; content hash changes
  with image digest, roles and secrets.
- Submit request shape: name, tags, overrides, timeout, retries.
- Every provider state and failure reason mapped as in 7.8 and 10.
- Fargate rounding of CPU and memory; GPU refused on Fargate.
- Log stream paging by token.
- Credentials: only the named file is read; a decoy in the environment is
  ignored with `shared_config`; lifetime check refuses a too-short session.
- S3 driver: sign, upload, download with a byte cap, delete prefix,
  against an in-process fake.

**Unit: stager**

- Against a local HTTP server standing in for the store: unpack, run
  steps, step timeout, status uploads, artifact globbing and caps, exit
  code propagation, an expired URL.

**End to end (`scheduler/tests/e2e`), real daemon, fake provider**

The harness gains a fake provider: an in-process HTTP server that speaks
the small subset of the batch, log and object APIs the adapter uses, and
runs each "task" by executing the real stager binary in a temporary
directory.

- Submit a job for a cloud profile; follow its log; fetch its artifacts
  through the unchanged routes; compare with the same profile run locally.
- Restart the daemon mid-task: the job completes once, logs are whole.
- Cancel while queued and while running: the fake shows the task
  terminated and the prefix deleted.
- Timeout, OOM, image pull failure, interruption with a retry.
- Pause and resume a pool; budget reached.
- Two daemons: a placed job goes to the member that has the pool; the
  other member refuses.
- Orphans: a task with the cluster's tag and no job is listed and is
  terminated only on request.
- With no `cloud` section: the daemon starts no pool code, and the cloud
  routes answer 404.

**runc and Kata**

The cloud path uses neither. What needs proving is that local paths did
not move:

- The existing unit suites for containerd (runc and Kata isolation) and
  Podman pass unchanged, with added cases showing that the new
  `WorkloadSpec` fields are ignored and that `SecretRefs` and `Init` are
  refused locally.
- The VM e2e suite (`tests/e2e`) passes unchanged. It runs with runc
  today; no e2e test exercises Kata (`harness.WithRuntime` has no caller).
  That gap exists before this change and is not widened by it. A Kata e2e
  run is worth its own item.
- A VM create that names a cloud runtime is refused, for both runtimes'
  code paths.

**Opt-in, by hand**

- `mise run cloud:smoke -- <pool>` runs one tiny job against a real pool
  from a configured node. It is never part of `ci`. It is the acceptance
  check for W5 and needs a real account (section 15, question 1).

**UI**

- Screenshots of the pool cards, a cloud job view and the cloud usage tab
  at 1440x900 and 390x844, light and dark.

## 13. Dependencies and Compatibility

- New Go dependency: `aws-sdk-go-v2` (Apache-2.0), five modules. It is
  linked into the daemon and initialised only when a pool with
  `provider: aws-batch` exists.
- New binary and image: `nexus-stager`.
- New scheduler migration `013` (`cloud_usage`, pool pause state).
- No existing route, config key, CLI command or event changes shape. Two
  event fields and one job-status object are added, all optional.
- No commit in this work carries a breaking change.
- A cluster may mix nodes with and without the change. A node without it
  refuses a profile with `runtime: cloud:<pool>` at config check, as it
  refuses any unknown runtime today.

## 14. Implementation Items

In order. Each is one work item and one pull request. Estimates are agent
wall-clock time.

**Stage 1: jobs in a pool**

| # | Item | Depends on | Estimate |
|---|---|---|---|
| W0 | Proto types: pool, pool check, cloud usage, the job status `remote` object, the two event fields. | — | 1 h |
| W1 | Port: cloud runtime kinds, `WorkloadSpec` and `ExitRecord` additions, `LogStreamer`, router bypass, `StagingStore`, in-memory fake runtime and store for tests. Local adapters ignore or refuse the new fields. | — | 2 h |
| W2 | Config: `cloud.pools`, the new profile keys, all validation of 8.1, `config check` output, the credentials loader that reads only the named file. No job can run yet. | W1 | 2 h |
| W3 | `nexus-stager`: manifest, source unpack, step loop with markers and timeouts, status and output upload, the hardened unpack function (shared with the node), build tasks for both architectures and the image. | W1 | 3 h |
| W4 | Remote runner and mux; the `buildCommand` branch; source staging; output download and collection; log pump; attach; the `cloud` lane, admission and exemptions; cancel; the failure table. End to end against the fake runtime. | W2, W3 | 4 h |
| W5 | AWS Batch adapter and S3 staging driver, with fake SDK clients; the e2e fake provider; `cloud:smoke`. | W4 | 4 h |
| W6 | Guardrails and operations: `cloud_usage` and estimates, daily budget, pause, the reaper, the pool and usage routes, CLI, MCP tools, claims and labels. | W4 | 3 h |
| W7 | Web UI: pool cards, job view, usage tab, with screenshots. | W6 | 2 h |
| W8 | Operator guide: pool setup, the provider permission policy, credentials options, what leaves the cluster, cost notes; README and embedded agent guides; correct the stale "no login" text. | W5, W6 | 1 h |

W1 to W3 can run in parallel after W1 merges. W5 and W6 can run in
parallel after W4.

**Later, each needing its own go-ahead**

| # | Item |
|---|---|
| L1 | Overflow: a local profile names a pool to fall back to after waiting a set time for local capacity. |
| L2 | Worker-as-job: profiles with no source; guidance for orchestrators. Needs the decision in question 2. |
| L3 | More adapters: ECS `RunTask`, Google Cloud Batch, Cloud Run Jobs, Azure. |
| L4 | Role-based staging with multi-part transfer, for long jobs and outputs over 4 GiB. |
| L5 | Caches in the cloud: compiler-cache settings injected into cloud tasks; image pull speed-ups. |
| L6 | `nexus images push --pool`: copy a local image to the pool's registry. |

**Defects to file separately:** D1 to D4 in section 2.4. D1 should be
fixed before or with W4.

## 15. Open Questions

Each has a recommendation. Questions 1 to 3 change a
security boundary and need the project owner's explicit approval.

1. **A real cloud account for acceptance.** W5 can be built and merged
   with fakes only, but the provider's behaviour (init containers on the
   serverless platform through the batch API, failure reasons, log timing)
   must be confirmed once against a real pool before the feature is
   announced. That needs an account, a queue and credentials on one node.
   *Recommendation:* approve a small dedicated account or sub-account with
   a hard budget, set up by whoever owns infrastructure, used only by
   `cloud:smoke`.
2. **Agent workers in a pool (L2).** It would place agent credentials in a
   cloud secret store and send agent work outside the cluster.
   *Recommendation:* decide after stage 1, with measured numbers. Until
   then workers stay VMs on nodes.
3. **Source leaves the cluster** for every cloud job, into the operator's
   bucket. *Recommendation:* accept, since the operator opts in per
   profile; document it at the top of the operator guide.
4. **Credentials model** (9.2): a named provider credentials file, with a
   credential helper recommended and static keys allowed.
   *Recommendation:* approve as written; do not build a Nexus secret store
   for this.
5. **Pre-signed staging first** (6.3), which limits a cloud job to the
   lifetime of the node's credentials and 4 GiB of outputs, with
   role-based staging later. *Recommendation:* approve; build and test
   jobs fit comfortably.
6. **Opt-in only in version 1**, no automatic overflow.
   *Recommendation:* approve. Overflow spends money on the scheduler's
   judgement and should be its own decision (L1).
7. **The budget is an estimate from operator-declared prices.** Nexus does
   not read the provider's billing. *Recommendation:* approve, labelled as
   an estimate everywhere.
8. **`docs/value-and-moat.md` says open-source Nexus has "no cloud
   connector" and "no provider interface".** That text is about the hosted
   product, and BYOC talks only to the operator's own account, but the
   sentence will read as contradicted. *Recommendation:* reword it in W8
   to "no connection to the hosted service", and confirm that provider
   adapters for the operator's own account belong in the open-source
   repository.
9. **The SDK is always linked.** It grows the binary. *Recommendation:*
   accept for now; put adapters behind a build tag only if size becomes a
   packaging problem.
10. **Kata e2e coverage does not exist today** (section 12). Not caused by
    this work. *Recommendation:* a separate item.

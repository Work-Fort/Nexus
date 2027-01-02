# Cloud Job Runtime: Bring Your Own Compute

Status: **design, approved, rework 2** (2026-12-21). Nothing in this
document is built. Implementation is a separate set of work items
(section 14).

Rework 1 changes: queued tasks expire (7.8, 7.10); restart, attach and
idempotent submission per step kind (7.6); pool settings move to the
database, only bootstrap stays in YAML (8.1); cloud credentials are
unreachable from local workloads (9.2); smaller fixes in 6.3, 7.3, 8.1,
8.2, 8.5, 9.3 and 14. Open questions are marked by who decides (15).

Rework 2 folds in Kaz's answers (15): a credential helper is required and
static keys are refused (8.1, 9.2, W2); the instance metadata service is
blocked from every workload network in version 1, with host-network
workloads refused on a brokering node (8.1, 8.2, 9.2, new item W2b); the
smoke test runs in the existing cloud account under a smoke-only role
(12, W5). Every open question is now decided.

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
- A cloud job that Nexus loses track of stops by itself, **whether it is
  running or still queued**. Every submission carries a provider-side run
  timeout, and a task that has not started by its start deadline dies at
  start (7.10).
- A daemon restart does not lose, duplicate or orphan a cloud job, also
  when it happens between submission and recording the provider's ID.
- Cloud credentials are unreachable from every workload Nexus runs locally
  (9.2).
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
   the policy engine as it is. Two facts about it matter here: auth is
   **off by default** (`Config.Auth` is a nil pointer unless configured),
   and with auth on, every `GET` and `HEAD` route outside a short list is
   readable by any principal (`capabilitiesForHTTP`,
   `internal/infra/auth/policy.go`, the `GET`/`HEAD` branch before the job
   routes). A new `GET` route that must be admin-only needs its own case
   above that branch.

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
| YAML config | `scheduler/internal/config` (koanf; `scheduler:` section; `NEXUS_SCHEDULER__*`) | A new section is a pointer field on `Config`, a `validateX`, and an `initX` in the daemon. A changed section is reported as restart-required by `scheduler/cmd/daemon/reload.go` (`restartRequired`) without extra code. |
| Database config store | `scheduler/internal/service/config_store.go` (`isValidConfigSection`, `PutConfigSection`, `validateProposedSnapshot`); routes `GET`/`PUT /v1/config/<section>` (`scheduler/internal/infra/httpapi/config_store.go`); overlay at start and reload (`scheduler/internal/config/db_reconcile.go`) | Eight sections (`cluster_links`, `baseline`, `gpu_clocks`, `cluster`, `peers`, `listen`, `builds`, `memory`), validated at `PUT`, stored in the node's **own** database. A reload applies only engines, tools, companions and expressions live; a changed `builds` section still needs a restart (`reload.go`). |
| Replicated config | `internal/infra/consensus/cluster_fsm.go` (`OpSetConfig`, table `cluster_config`, `ConfigSection`, `AllConfig`); `ProposeClusterSync` (`scheduler/internal/service/node_control.go`) | Exists, and nothing reads it: no config section is written through Raft today, and `ConfigSection`/`AllConfig` have no caller outside tests. |
| Step restart | `runStep` (`scheduler/internal/service/runner.go`): when `r.steps.Detached()`, sets `cmd.Name = nexus-step-<job>-<i+1>-r<n>` and `cmd.StatusPath`, stores `rec.Unit` and `rec.StatusFile` (the store error is ignored), then calls `Start` and stores `h.Unit`. Takeover in `reattach` (`runner.go`) and `bgAttach` (`background.go`) | `Detached()` is daemon-wide. Takeover only looks at steps with a `StatusFile`, and passes `rec.Unit` to `Attach` **only if it ends in `.service`**; any other unit name is blanked. `leaveSteps` decides for the whole daemon whether a stop leaves the running step. |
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
   that matches a policy rule. (Since changed: every `/v1/config` route,
   reads included, now needs `node:admin`; per-profile routes need
   `build:profile` or `node:admin`.)
10. Host-launched steps inherit the daemon's whole environment
    (`steprun/detached.go`, `steprun/steprun.go`). Cloud credentials in
    the daemon's environment would be readable by local job steps.
11. The restart path decides detachment for the whole daemon and drops any
    step unit name that is not a systemd unit (2.2, "Step restart"), so a
    remote step could not be found again as the code stands.
12. Pool settings that should change without a restart have no home: the
    database store holds only the eight sections above, and nothing
    replicates config between nodes.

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
  `docs/value-and-moat.md` (section 15, question 12).

## 3. Design in One Page

- **A cloud pool is a named target** defined in the database config store
  (replicated through Raft when the cluster runs consensus): provider,
  queue, staging bucket, limits, caps, prices and an optional daily
  budget, all changeable without a restart. Only the **bootstrap** stays in
  YAML on each brokering node: which cloud account, its region and where
  its credentials come from.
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
- **Credentials come from a credential helper** named in a provider
  credentials file the operator names; static keys are refused. A node
  refuses to broker unless every local step runs in a container that
  cannot read that file, and Nexus blocks every workload network on the
  node from the instance metadata service. Secrets a job needs are
  provider-side secret references, resolved by the provider. Nexus never
  holds their values.
- **Spend is bounded five ways:** a provider-side run timeout on every
  task, a start deadline that kills a task left queued too long, a
  per-pool concurrency cap, per-job size limits, and an optional daily
  budget on an estimate. A pool can be paused with one command. With auth
  off, which is the default, these are the only spend controls.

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
   security boundary; Kaz decided to settle it after stage 1 (section 15,
   question 5).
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
| A. **Object store with pre-signed URLs, minted by the node.** | The task holds no storage credentials. Each job can reach only its own objects. The stager needs only HTTPS, so it is provider-free. | A URL lives no longer than the credentials that signed it, which bounds job length with short-lived credentials (section 7.5). One upload is limited to 5 GiB on the first provider. A plain pre-signed `PUT` cannot cap the upload size, so uploads use a signed `POST` policy (7.3). |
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
| `Run` | Find or submit the provider task named by `spec.ID` (the deterministic task name, 7.6). Returns at once. |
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
    // SignGet and SignUpload return what the task needs to read or write one
    // object without credentials. They fail if the store's credentials expire
    // before ttl has passed.
    SignGet(ctx context.Context, key string, ttl time.Duration) (string, error)
    SignUpload(ctx context.Context, key string, ttl time.Duration, maxBytes int64) (SignedUpload, error)
}

// SignedUpload is a pre-signed upload: a URL, the method, and form fields
// to send with it. SizeEnforced says whether the store itself refuses a
// body above maxBytes.
type SignedUpload struct {
    Method       string            // "POST" (form policy) or "PUT"
    URL          string
    Fields       map[string]string // form fields for POST; empty for PUT
    SizeEnforced bool
}
```

**Upload size.** A pre-signed `PUT` on the first provider signs no size
limit: a task could write any amount until the URL expires. The S3 driver
therefore signs a `POST` form policy with a `content-length-range` of 1 to
`maxBytes`, and the store refuses anything larger (`SizeEnforced: true`).
A driver for a store with no such policy returns a `PUT` with
`SizeEnforced: false`; the node then still caps what it downloads (7.6),
and the operator's bucket expiry rule bounds the storage cost. The pool
check reports which of the two a pool has.

Keys for one job live under
`<pool prefix>/<cluster id>/<job id>/` (one task per job, 7.6):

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
`amd64` and `arm64`, published as an image. Every release pushes a
public multi-arch image to `ghcr.io/work-fort/nexus-stager:<tag>` (and
`:latest`); the release notes and the release job's summary print its
manifest digest. The operator names it, by digest, in the pool config, or
mirrors it first to a registry the pool can pull (`mise run
build:stager-image` builds the same image locally).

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

**Image entrypoints.** The main container's command replaces the
image's `CMD` and keeps its `ENTRYPOINT`. AWS Batch jobs on ECS (Fargate
and EC2) cannot override an entrypoint: neither the job definition's
container properties nor a submission's overrides have one (only EKS
jobs do). An image with an `ENTRYPOINT` therefore runs
`/nexus/bin/nexus-stager run` as arguments to it. Profile images must
have no `ENTRYPOINT`, or one that executes its arguments (a script
ending in `exec "$@"`, as most official images' entrypoint scripts do).
The pool check reports this limit as a note.

**Image users.** The init container runs as root; the main container
runs as the profile image's `USER` (or the spec's user). After staging,
the init container hands `/nexus` to the main container's user. When
the user is numeric (`<uid>` or `<uid>:<gid>`) the runner passes it as
`NEXUS_STAGE_OWNER` and every entry is chowned to it, keeping the
manifest 0600. Otherwise (a named `USER`, which the stager image cannot
resolve, or a user Nexus does not know) the volume is opened to every
user: its root, `work`, `artifacts` and the unpacked source become world
writable and the manifest 0644. The volume is private to the task, and
the main container already has the manifest URL in its environment, so
this exposes no pre-signed URL.

**Failures before the first step.** When the task ends without
reporting a step, the provider's error and reason become the step's
error detail and reason. When the main container never ran (no marker
or line of it was read: the init container failed, or the main one never
started), the init container's log (`nexus/init/<task id>` in the pool's
log group) is appended to the step's log.

**Step logs across restarts.** The runner keeps each step's log
progress (the provider cursor, its place in the marker frame and the
log's size) in `<step>.log.cursor.json` beside the log, and removes it
when the step ends. A daemon that attaches to the step after a restart
carries on from there; without that file it reads the stream again from
the start into an emptied log.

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
  "job": "…", "task_name": "nexus-…",
  "start_deadline": "2026-12-21T12:30:00Z",
  "source": {"url": "…", "sha256": "…"},
  "steps": [{"name": "…", "argv": ["…"], "timeout_s": 3600, "status_upload": {"method": "POST", "url": "…", "fields": {}}}],
  "env": {"KEY": "value"},
  "artifacts": {"globs": ["…"], "max_file_bytes": 0, "max_total_bytes": 0,
                "upload": {…}, "index_upload": {…}}
}
```

The stager refuses to run any step when the clock is past
`start_deadline`, and exits 0 at once without uploading anything (7.10).

**Interruption.** When the provider stops the task (a spot reclaim, a drain,
or the node's own terminate) the stager gets SIGTERM. It passes SIGTERM on to
the running step's process group, waits up to 60 seconds (a step's optional
`stop_grace_s`) for the whole group to exit so the step can save its work, then
sends SIGKILL. The step's status and the outputs are then uploaded within one
window of 15 seconds. The status says `interrupted`, never has exit code 0, and
is never read as out of memory; the node maps it to `cloud_interrupted`. A step
past its timeout is stopped the same way, with a grace of 10 seconds. These are
upper bounds: the provider decides how long the task has after SIGTERM and may
kill it sooner, and then the provider's own exit report is all there is. On AWS
Batch the main container's stop timeout is set to 120 seconds, the most Fargate
allows, because the default of 30 seconds is shorter than these windows.

### 7.5 Lifetimes and limits of pre-signed staging

- A pre-signed URL stops working when the credentials that signed it
  expire. With short-lived credentials that is often 1 to 12 hours.
- So the node refuses to start a cloud job unless its credentials outlive
  `timeout + margin` (default margin 15 minutes), with reason
  `cloud_credentials_ttl`. `nexus config check` warns when a profile's
  `timeout_min` exceeds the pool's `staging.url_ttl_min`.
- The **manifest URL** is signed with a short lifetime of its own: the
  pool's `max_queue_minutes` plus 5 minutes. A task that starts later
  cannot read its manifest and stops at init (7.10). The source and output
  URLs inside the manifest are signed for `timeout + margin`.
- One upload is at most 5 GiB on the first provider. A cloud profile's
  `max_artifact_mib` and `max_job_artifacts_mib` must both be at most 4096,
  and the packed source at most 4096 MiB. Both artifact keys are checked
  because `max_job_artifacts_mib` defaults to
  `max(4096, max_artifact_mib)` (`BuildProfileConfig` defaults in
  `scheduler/internal/config/config.go`): a profile that only raises
  `max_artifact_mib` above 4096 also raises the job cap, and the refusal
  names `max_artifact_mib` so the operator knows which key to change.
  Larger needs L4.

### 7.6 The remote runner

`steprun.RemoteRunner` implements `domain.StepRunner` on top of any
`WorkloadRuntime` plus a `StagingStore`. `steprun.Mux` implements
`StepRunner` by sending a `StepCommand` whose `Runtime` is a cloud kind to
the remote runner and everything else to the daemon's existing runner. The
daemon wraps its chosen runner in the mux only when at least one pool is
defined and this node has a cloud account in its bootstrap config.

`StepCommand` gains `Runtime`, `JobID`, `StepIndex` and a `Remote
*RemotePlan` (every step's expanded argv and timeout, environment, artifact
globs and limits, resources, secret references, the task name).
`buildCommand` fills it for a cloud profile in a new first branch, before
the existing ones.

#### One task per job

One provider task serves all steps of a job, and **a job never submits a
second task**. Its name is deterministic and is the idempotency key:

```
nexus-<cluster id, first 8 characters>-<job id>
```

(characters outside the provider's set replaced; the first provider allows
128 characters, which this fits). A retry of a failed job is already a new
job with a new ID (`queue.go`, `Attempt: n + 1, RetryOf: root`), so it gets
a new name. A task is never rerun under its own name: a cloud step that is
lost ends the attempt with `cloud_lost`, and the profile's `retries` decide
whether a fresh attempt runs, under a new task name `<name>-a<n>` (section
10). That is what makes the name safe as a key: the same
name always means the same submission.

#### Step unit names

The runner names a step before starting it (2.2, "Step restart"). For a
cloud step the name is not `nexus-step-…` but:

```
cloud:<pool>/<task name>#<step index>
```

so the name stored before `Start` already says where the step lives and
which task it is. The provider's own job ID, known only after submission,
is **not** needed to find the task again; it is stored afterwards for
display and for faster lookups, and its absence is never an error.

Changes in `runStep`, `reattach` and `bgAttach`:

1. **Per-step detachment.** A new optional interface in
   `scheduler/internal/domain/ports.go`:

   ```go
   // StepDetacher is implemented by runners whose detachment depends on the step.
   type StepDetacher interface {
       DetachedFor(c StepCommand) bool
   }
   ```

   `runStep` asks `detachedFor(r.steps, cmd)` (the interface if present,
   else `Detached()`) where it asks `r.steps.Detached()` today. The mux
   answers `true` for a cloud command and the base runner's answer
   otherwise. `Mux.Detached()` keeps returning the base runner's answer,
   so `StepsDetached` in the queue state and every local-step decision are
   unchanged.
2. **Persist before submit, or do not submit.** For a cloud step the
   `UpdateJob` that stores `rec.Unit` and `rec.StatusFile` before `Start`
   must succeed; today its error is ignored. On error the step ends
   `spawn_failed` and nothing is submitted. For local steps the existing
   behaviour stays.
3. **Takeover passes cloud units through.** `reattach` and `bgAttach`
   pass `rec.Unit` to `Attach` when it ends in `.service` **or starts with
   `cloud:`**; today any other name is blanked. The mux routes `Attach` by
   that prefix.
4. **Stopping the daemon leaves cloud steps.** `leaveSteps` becomes a
   per-step decision: a running cloud step is always left, whatever
   `KeepStepOnStop` says, because stopping the daemon must not cost a
   resubmission; the run timeout and the start deadline bound it.
5. `KillOrphan` is a no-op for a cloud unit; `rec.PID` is 0 for one.

#### Submission and adoption

`Start` for step 0, and `Attach` for any step, both go through one
function, `findOrSubmit(name)`:

1. **Look up by name.** List the pool's tasks with that name, in every
   state including finished ones (the first provider filters `ListJobs` by
   job name across all states; how long finished jobs stay listable is
   confirmed in W5 and must exceed `adopt_wait` by a wide margin). If one
   exists, adopt it. If more than one exists, adopt the oldest and
   terminate the others at once.
2. **Only `Start` submits.** If nothing is found, `Start` stages the
   source and manifest, submits the task with that name and with tags
   (cluster ID, job ID, start deadline), and then looks it up by name once
   more after a short delay, terminating any duplicate (step 1's rule).
   `Attach` never submits.
3. **A lookup that may lag.** If `Attach` finds nothing, it does not
   declare the step gone at once. It returns a process in a "looking"
   state that repeats the lookup every `poll_seconds` for up to
   `adopt_wait` (default 3 minutes, from the step's stored start time).
   Only then is the step `StepGone`, which for a cloud step ends the job
   with `cloud_lost` (not a rerun). Because `Attach` never submits, a lag
   cannot cause a duplicate; at worst it fails a job whose task then runs
   unobserved until its run timeout, and the reaper terminates it as a
   task of a finished job (8.4).

Crash points, all covered:

| Daemon stops | State after restart | Result |
|---|---|---|
| Before the unit name is stored | Step not started in the record | Started normally; nothing was submitted. |
| After storing, before submitting | Unit stored, no task | `Attach` looks up, finds nothing for `adopt_wait`, job fails `cloud_lost`. No task, no spend. (A rerun is a new job.) |
| After submitting, before storing the provider ID | Unit stored, task exists | `Attach` finds it by name and adopts it. |
| Any time later | Unit and provider ID stored | `Attach` adopts by name (provider ID used as a fast path). |

The second row deliberately fails the job rather than resubmitting: a
resubmission from `Attach` is exactly what could double a task when the
lookup lags. A failed job costs nothing; the profile's `retries` rerun it.

#### The remote runner's calls

| `StepRunner` call | Remote runner |
|---|---|
| `Start`, step 0 | `findOrSubmit`. Start the log pump. Return a process that is done when `steps/0.json` appears or the task ends. |
| `Start`, step i > 0 | No submission. Look the task up by name and return a process bound to `steps/<i>.json`. If the task has ended without `steps/<i>.json`, the step fails with the task's exit record. |
| `Attach` | Parse the unit, look the task up by name (lagging lookup as above), resume the log pump from its saved cursor. `StepFinished` if the local status file or the step's status object exists; `StepRunning` if the task is live or still being looked for; `StepGone` after `adopt_wait`. |
| `Detached` | Not consulted for cloud commands (`DetachedFor` is). |
| `KillOrphan` | No-op. The reaper handles remote orphans (8.4). |
| `Process.Stop` | `Stop` on the adapter, then wait for a terminal state. |
| `Process.ExitCode` | From the step's status object. If the task ended without one, from the task's `ExitRecord`. |
| `OOMReporter` | `ExitRecord.OOMKilled`, so a build reports `claim_exceeded` as it does locally. |

The runner writes the `ExitRecord` to the step's local `StatusPath` when a
step ends, so the existing restart logic finds finished steps without
asking the provider. The log cursor and the provider ID live in the job's
`run` JSON under `build.remote` (8.2) and are stored with the step's
record.

**Logs.** The pump calls `StreamLogs` every `poll_seconds` (default 10)
and appends to the current step's `LogPath`. The stager's marker lines
(with a per-task nonce, so job output cannot forge one) switch the file.
Because the file is the same one a local step writes, `follow`, `tail`,
stall detection and retention work unchanged. Logs arrive a few seconds
late. The provider's own messages (queue wait, image pull errors, the
status reason) are written to the log by the runner, prefixed, so a user
sees why a job is waiting.

**Outputs.** After the last step, `runBuild` calls `collectArtifacts` as
today. For a cloud job the remote runner has first downloaded
`out.tar.zst` with a byte cap and unpacked it into a staging directory on
disk; the existing `Workspaces.Collect` then applies the same globs, size
caps, symlink refusal and hashing to that directory. Unpacking is done by
one hardened function: it refuses absolute paths, `..`, links, devices and
anything beyond the byte cap, and it counts bytes while streaming.

**Local footprint.** A cloud job does not use the tmpfs build workspace.
Its checkout and its unpacked outputs live under
`<results_root>/<job>/stage` on disk and are removed after collection. It
claims no local memory.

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
- Pool **definitions** are cluster-wide (8.1). Pool **credentials** exist
  only on the nodes whose operator put a matching account in their
  bootstrap config. A node that sees a pool definition but has no account
  for it does not broker it: it reports the pool as `brokered: false`,
  refuses placed jobs for it, and keeps directly submitted jobs pending
  with reason `cloud_pool_not_brokered`. A remote-zone node needs none.

### 7.8 The AWS Batch adapter (`internal/infra/cloud/awsbatch`)

The operator provides: a job queue, its compute environment (Fargate, or
managed EC2 with a minimum of zero), an execution role, optionally a job
role, a log group, and the staging bucket. Nexus creates only **job
definitions**, because the image is part of a job definition and cannot be
overridden per submission.

- **Job definition.** One per distinct combination of image digest, stager
  image digest, platform, architecture, roles, secret references and the main
  container's stop timeout, named
  `nexus-<pool>-<hash>`. Found by name, registered if absent. Definitions
  unused for 30 days are deregistered by the reaper. It declares the init
  and main containers, the shared volume, the log configuration, and for
  Fargate the platform settings and ephemeral disk.
- **Submit.** Job name and tags as in 7.6. Per-task overrides carry CPU,
  memory and GPU counts, the manifest URL, and the run timeout
  (`attemptDurationSeconds`, minimum 60, set to the job timeout plus the
  margin). Retries 1. The run timeout counts only from `RUNNING`; it does
  **not** bound time spent queued. Queued time is bounded by 7.10.
- **Job queue time limit (required).** The operator's job queue must carry
  `jobStateTimeLimitActions` with action `CANCEL`, state `RUNNABLE` and
  `maxTimeSeconds` at most the pool's `max_queue_minutes` × 60, for each of
  the reasons the provider accepts there (insufficient instance capacity,
  compute environment maximum too small, job resource requirement unmet). The provider accepts 600 to 86 400 seconds, so
  `max_queue_minutes` is 10 to 1440. `cloud check` reads the queue
  (`DescribeJobQueues`) and fails the pool if any reason is missing or any
  limit is longer. A pool that fails the check admits no jobs. These
  actions only cover those reasons; a task queued for another cause (for
  example behind other jobs at the environment's maximum) is covered by
  the other guards in 7.10.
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
  are the bound. Every container in the task carries its own VCPU and
  MEMORY requirement, and on Fargate the provider sizes the task from
  their sum, which must itself be a supported combination. So the init
  container's fixed share (0.25 vCPU, 128 MiB) is added to the request
  before rounding, and the main container gets the rest, never less than
  the request. On EC2 the init share is added on top.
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

| Provider API | Init phase | Queue | GPU | Provider-side queued-task expiry | Notes |
|---|---|---|---|---|---|
| AWS Batch | Container dependency | Yes | Yes | Job queue `jobStateTimeLimitActions` (7.8), for listed reasons only | First adapter. |
| ECS `RunTask` | Container dependency, as Batch | No | No | None known; a task that cannot be placed fails at once rather than queueing | Shares the task-definition code with Batch. |
| Google Cloud Batch | Sequential runnables | Yes | Yes | None known (its run-duration limit counts from running) | Signed URLs and `POST` policies work the same. |
| Cloud Run Jobs | No ordered init; stager must be in the image | Yes | Limited | None known | Pool check reports the image requirement. |
| Azure Container Apps Jobs | Init containers | Yes | Limited | None known | Shared-access signatures cannot cap upload size (`SizeEnforced: false`). |

"None known" is the author's reading at the time of writing and is
re-checked in each adapter's own item. Where there is none, the portable
guards of 7.10 are the bound: the manifest URL lifetime, the stager's
start deadline, and the broker cancelling its own queued tasks. An adapter
must name its provider-side expiry in its pool check, or report
`queue_expiry: portable_only`.

Each needs one `WorkloadRuntime` adapter and, per object store, one
`StagingStore` driver. Nothing in the scheduler, API or stager changes.

### 7.10 Queued tasks expire

A run timeout alone is not enough. On the first provider it counts from
`RUNNING`: a task left `RUNNABLE` after its broker is gone could start
days later, run, and bill, with nobody to collect it. Four guards, from the
provider outward:

1. **Provider queue time limit** where the provider has one (7.8, 7.9),
   checked by `cloud check`.
2. **The manifest URL expires** `max_queue_minutes` + 5 minutes after
   submission (7.5). A task that starts later fails in its init container
   at once, because it cannot read its manifest. On the serverless
   platform it bills the image pull and the one-minute minimum, nothing
   more. This guard needs no live Nexus and no provider feature.
3. **The stager checks `start_deadline`** (the same instant) before the
   first step and exits without running anything if it has passed. This
   covers a clock or caching edge of guard 2.
4. **The broker cancels its own queued tasks**: when a job has waited
   `max_queue_minutes` (reason `cloud_capacity`), when a job is cancelled
   or times out, when the broker gives a job up for any reason, and on
   every reaper pass for any task of this cluster that is still queued past
   the start deadline in its tag (8.4). Cancelling a queued task is always
   safe, because it would die at start anyway, so any node of the cluster
   may do it, not only the owner.

`max_queue_minutes` is a pool setting (default 30, 10 to 1440). Queue time
also counts toward the job's own timeout, as before.

## 8. Configuration, API and CLI

### 8.1 Config

Thin config (Decision 0047): only what a node needs before it can talk to
anything stays in YAML. Everything an operator tunes lives in the database
and changes without a restart.

**Bootstrap, in YAML, per node.** Absent means this node brokers nothing.

```yaml
scheduler:
  cloud:
    accounts:
      main:                           # account name: [a-z0-9-], 1 to 32 characters
        provider: aws
        region: "<region>"
        credentials_file: /etc/nexus/cloud/main.ini   # provider shared-config format
        profile: default              # the profile in that file
```

The named profile must get its credentials from a credential helper
(`credential_process`, or the provider's equivalent), directly or through
a role assumed from a profile that does. **Static keys are refused**: the
loader parses the file before handing it to the provider SDK and rejects
the profile (9.2). Nexus reads nothing else. A change here is
restart-required, as for every YAML section today.

**Pool settings, in the database.** A new config-store section,
`cloud_pools`, the ninth beside the existing eight (`isValidConfigSection`
in `scheduler/internal/service/config_store.go`), read and written with
`GET`/`PUT /v1/config/cloud_pools`, and exported and imported with the
others. Its body (JSON; YAML shown for reading):

```yaml
burst:                                # pool name: [a-z0-9-], 1 to 32 characters
  account: main                       # names a bootstrap account
  provider: aws-batch
  max_concurrent: 4                   # required, 1 to 256
  max_job_minutes: 120                # required; a profile's timeout_min may not exceed it
  max_queue_minutes: 30               # default 30, 10 to 1440 (7.10)
  limits:                             # required; per job
    vcpus: 16
    memory_gib: 64
    gpus: 0
    disk_gib: 100
  device_classes: []                  # [gpu] for a GPU pool
  architectures: [amd64]
  image_prefixes:                     # required; an image must start with one of these
    - "<registry>/<namespace>/"
  secret_ref_prefixes: []             # empty: profiles for this pool may not use secrets
  stager_image: "<registry>/nexus-stager@sha256:<digest>"
  staging:
    kind: s3
    bucket: "<bucket>"
    prefix: "nexus/"
    url_ttl_min: 240
  poll_seconds: 10
  adopt_wait_seconds: 180
  price:                              # optional; for estimates only
    currency: USD
    vcpu_hour: 0.0405
    gib_hour: 0.00445
    gpu_hour: 0
  daily_budget: 0                     # 0: no budget; needs price
  aws_batch:
    job_queue: "<name or ARN>"
    platform: fargate                 # fargate | ec2
    execution_role_arn: "<ARN>"
    job_role_arn: ""                  # empty: the task has no cloud permissions
    log_group: "<name>"
    assign_public_ip: false
    tags: {}
```

The section holds **no credential material**: an account name, resource
names and numbers. Nothing in it lets a reader act on the cloud account.

*Live changes.* `PUT` validates the whole section (rules below) and stores
it; the pool registry is notified and uses the new settings for the next
admission decision. Lowering `max_concurrent` stops new submissions until
the running count is under it; it never stops a running task. A running
task keeps the settings it was submitted with (limits, timeout, queue
expiry are already in the provider's hands). Removing a pool with running
tasks is refused while they run; pause it first.

*Replication.* Without consensus the section lives in the node's own
store, like the other eight. With consensus enabled, `PUT` on any node
proposes it through `ProposeClusterSync` with `OpSetConfig` (section
`cloud_pools`), and every node's pool registry reads it from
`ClusterFSM.ConfigSection`. This is the first config section written
through Raft; nothing reads `cluster_config` today (2.2), so W2 adds the
reader and the change notification. The section is written whole, with
the previous `updated_at` as a precondition so two concurrent edits do not
silently overwrite each other.

*Pause state* is not config: it lives in a small table (migration `013`,
8.5), replicated the same way when consensus is on.

**Build profile keys, new and changed** (the `builds` section, unchanged in
where it lives):

```yaml
test-shard:
  runtime: cloud:burst                # new accepted form
  image: "<registry>/<namespace>/toolchain@sha256:<digest>"
  memory_gib: 8
  cpus: 2                             # new; optional provider sizing hint
  disk_gib: 40                        # new; default 20
  gpus: 0                             # new
  arch: amd64                         # new; default amd64
  secrets:                            # new; env name → provider secret reference
    TOKEN: "<provider reference>"
  timeout_min: 60
  steps: […]
  artifacts: […]
```

`cpus` is a **sizing hint for the provider only**. Nexus never schedules
CPUs for a cloud job, locally or in the pool. When absent it is derived
from `memory_gib` as `ceil(memory_gib / 4)`, at least 1, then clamped to
the pool's `limits.vcpus`; the adapter rounds the pair up to the nearest
combination the platform supports (7.8).

**Which wins: profiles or pools.** Build profiles stay per node; pool
definitions are cluster-wide. The pool is the spend bound, so **the pool
wins**:

- At `PUT /v1/config/builds` (and at `config check` and start), a cloud
  profile is validated against the current pool definition: the pool must
  exist and the profile must fit.
- At `PUT /v1/config/cloud_pools`, the new definition is validated against
  the profiles **of the node handling the request**, and refused if one of
  them would no longer fit. Other nodes' profiles cannot be seen there.
- So at submit, and again at lane admission, every cloud job is checked
  against the pool as it is now. A job whose profile no longer fits is
  refused at submit, or fails at admission, with `cloud_limits`. A running
  job is not affected. `config check` and `GET /v1/cloud/pools` list the
  local profiles that no longer fit.

Validation for a cloud profile:

- the pool exists;
- `image` is set, pinned by digest, and starts with one of the pool's
  `image_prefixes`. A registry of `localhost`, a loopback address or no
  registry host is refused whatever the prefixes say;
- `cpus`, `memory_gib`, `gpus`, `disk_gib` are within the pool's `limits`;
  `arch` is in `architectures`; `gpus > 0` needs `device_classes: [gpu]`;
- `timeout_min ≤ max_job_minutes`;
- every `secrets` value starts with one of `secret_ref_prefixes`;
- `max_artifact_mib ≤ 4096` and `max_job_artifacts_mib ≤ 4096` (7.5);
- refused with a clear message: `volumes`, `wrapper`, `isolation`,
  `allow`, `capabilities`, `network: none` or `host`, `devices` other than
  `gpu`, `preemptible`;
- `env` is allowed and is **not secret** (section 9.3).

Validation for a pool: `account` names an account in this node's
bootstrap, or the pool is accepted as `brokered: false` on this node (it
may be brokered elsewhere); `daily_budget > 0` needs `price`;
`stager_image` must be digest-pinned.

Validation for the bootstrap, at `config check` and start. A daemon with
an account configured refuses to start unless all of these hold:

- `credentials_file` exists, is owned by the daemon's user and is not
  group- or world-readable;
- the named profile, and every profile it reaches through
  `source_profile`, holds no static key (`aws_access_key_id`,
  `aws_secret_access_key`, `aws_session_token` or the provider's
  equivalent), and the chain ends in a `credential_process` helper. SSO
  and web-identity profiles are refused too: they are not a helper the
  operator controls (9.2);
- the metadata block of 9.2 is installed: the privileged nftables helper
  is configured (not the no-op enforcer) and applied the block at start;
- no workload on this node can bypass that block: no RDMA
  (`rdma.enabled`) on the node, no Podman or CNI network of the `macvlan`
  or `ipvlan` type on it (their traffic leaves through the NIC without
  crossing the host's forward hook), and no worker engine pinned to it
  that it can't isolate. Shared engine and build-profile definitions
  (which a cluster's nodes share) are accepted, host-network ones
  included: placement never puts an engine that uses the host network,
  joins another netns, or is on a network other than pasta, slirp4netns
  or none, nor an RDMA gang rank, on the node (the `cloud-broker` taint),
  and the runner and `RuntimeRouter.Run` refuse them at launch there;
- `runner.step_launch` is `container` (9.2): no step of any kind runs as a
  host process on a node that holds cloud credentials;
- no step can mount the credentials file. In container mode a step's
  container gets the step's working directory and its `volumes` as bind
  mounts (`ContainerRunner.buildSpec`,
  `scheduler/internal/infra/steprun/container.go`), so no build profile
  `volumes` entry, no tool `cwd` and no tool volume may contain the file
  or its directory. A `PUT` of tools or builds that would break this is
  refused the same way.

Defaults and compatibility:

- With no `cloud.accounts` and an empty or absent `cloud_pools`, nothing
  changes.
- `PUT /v1/config/builds` runs the same profile validation, so a profile
  naming a missing pool is refused there too. As today, a changed `builds`
  section takes effect at restart (2.2); pools take effect at once.
- No existing key changes meaning. A profile runtime other than the four
  existing values and `cloud:<pool>` is refused, as today.

### 8.2 API

Existing routes keep their shapes. Additions:

| Route | Capability | Returns |
|---|---|---|
| `GET /v1/cloud/pools` | any principal (the `GET` default) | Name, provider, limits, caps, running, pending, paused, healthy, brokered, today's estimated spend, local profiles that no longer fit. No account identifiers. |
| `GET /v1/cloud/pools/{name}` | `node:admin` (**new case** in `capabilitiesForHTTP`) | The above plus queue, region, roles, bucket and the last check result. Never credentials. |
| `GET`/`PUT /v1/config/cloud_pools` | `GET`: `node:admin` (**new case**); `PUT`: `node:admin` (existing mutating default) | The section of 8.1. Holds no credentials, but names roles, buckets and the account behind the ARNs. |
| `POST /v1/cloud/pools/{name}/check` | `node:admin` | Runs the preflight: this node has the pool's account; credentials resolve and their lifetime; queue enabled; **queue time-limit actions present and within `max_queue_minutes`** (7.8), or `queue_expiry: portable_only` for adapters without one; staging put, get, sign (and whether uploads are size-enforced) and delete; log group readable; stager image named; bucket expiry rule seen; the metadata block present in the live `inet nexus` table (required); when the node is a cloud instance, its metadata options: token-only access and a response hop limit of 1 (required when readable; a warning when the pool identity may not read them) (9.2). A failed required item marks the pool unhealthy and it admits nothing. |
| `POST /v1/cloud/pools/{name}/pause`, `/resume` | `node:admin` | Stops or allows new submissions to the pool. Running tasks continue. State survives a restart. |
| `GET /v1/cloud/orphans` | `node:admin` (**new case**) | Provider tasks carrying this cluster's tag with no live Nexus job. |
| `POST /v1/cloud/orphans/terminate` | `node:admin` | Terminates them. |
| `GET /v1/usage/cloud?since=&until=&pool=&owner=` | as `GET /v1/usage` | Rows of 8.5 and totals. |

`capabilitiesForHTTP` already maps an unlisted mutating route to
`node:admin`, but maps **every** unlisted `GET` to any principal (2.1
item 7). The three `GET` routes marked "new case" get explicit cases
**above** the `GET`/`HEAD` branch, with a test that each returns 403 for a
principal without `node:admin`. The rest hold nothing sensitive by design.
`GET /v1/config` (all sections) also gains the rule: the `cloud_pools`
section is left out of its body for a principal without `node:admin`.

With auth off (the default), every route is open to whoever can reach the
API, as for every other route today. That is the product's model (no
authentication by design, a proxy in front if exposed); the consequence for
spend is stated in 8.5.

Job status (`GET /v1/jobs/{id}`) gains, for a cloud job only:

```json
"run": {"build": {"remote": {
  "pool": "burst", "provider": "aws-batch",
  "task_name": "nexus-…", "provider_job_id": "…", "log_cursor": "…",
  "state": "queued|starting|running|finished",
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
- a task still queued past the start deadline in its tag: terminate,
  whoever owns it (7.10, guard 4);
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

1. **Provider-side run timeout** on every task, and the **start
   deadline** (7.10) for queued ones. Both hold with no daemon alive.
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

**With auth off, which is the default, item 6 does not exist**: anyone who
can reach the API can submit to any cloud profile, and change pools and
profiles. Items 1 to 5 are then the real spend controls inside Nexus, and
the operator guide says so first.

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
| B. The daemon's environment or the instance metadata service ("ambient") | Zero config. | Host-launched job steps inherit the daemon's environment. Any local workload whose network can reach the metadata address gets the instance's role. |
| C. **A provider credentials file named in the bootstrap config**, read by the provider SDK | Keeps secrets out of Nexus's own stores. The file format already supports static keys, role assumption and an external credential helper, so short-lived credentials need no Nexus code. | One file per account to protect, and every local workload must be kept away from it. |

**Decision: C, with a credential helper required** (Kaz, #nexus#948).
Specifically:

- Only the named file and profile are loaded. Environment variables and
  the instance metadata service are **not** consulted by the loader.
- **A credential helper is required; static keys are refused.** The
  loader parses the named profile before the provider SDK sees it, and
  follows `source_profile` links. Accepted: a profile with
  `credential_process` (or the provider's equivalent external helper),
  or a profile that assumes a role (`role_arn`) from a source profile
  that has one. Refused: any profile in the chain carrying a static key
  (`aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`, or
  the provider's equivalent), and SSO or web-identity profiles. A refused
  profile fails `config check` and the daemon does not start. The
  recommended helper exchanges the node's existing certificate for
  short-lived credentials, so no long-lived cloud secret is stored on the
  node at all. The daemon also logs a warning at start if long-lived
  provider keys are visible in its own environment, because the SDK of a
  local tool or a later code change could pick them up.
- **There is no `ambient` mode in version 1.** A broker on a cloud
  instance uses a credential helper like any other node. Using the
  instance's own role as the broker's credentials is a later item (L7).
- **The node must not run host-launched steps.** A daemon with a cloud
  account refuses to start unless `runner.step_launch` is `container`
  (8.1). This closes the hole regardless of D1 (2.4), because in container
  mode no profile, tool or image falls through to a host process. Fixing
  D1 is still worth doing, but brokering no longer waits for it.
- **No local container can read the file.** It lives outside every path
  Nexus mounts into a workload; config check refuses a profile volume,
  tool working directory or tool volume covering it (8.1). The helper
  binary and whatever it reads (the node certificate) get the same
  check.

**The instance metadata service is blocked in version 1** (Kaz,
#nexus#949). If the node runs on a cloud instance with a role, a local
workload that reaches the metadata address gets that role, whatever
Nexus does with its own credentials. So on **every node with a cloud
account**, whether or not it is a cloud instance (the rules are cheap and
the check stays simple):

- **nftables rules Nexus installs.** The `inet nexus` table that the
  privileged helper already rewrites whole on every apply
  (`internal/infra/nftables`, `HelperEnforcer`, `BuildPlan`) gains a
  metadata-block chain, compiled into every plan while an account is
  configured:
  - a `forward` hook rule dropping traffic to the IPv4 link-local
    metadata address (`169.254.169.254`) and to each IPv6 metadata
    address the account's provider declares (for the first provider,
    `fd00:ec2::254`), from any interface. This covers every CNI bridge
    (VMs and containerd workloads, runc or Kata) and every rootful
    Podman bridge network, whose traffic is routed through the host;
  - an `output` hook rule dropping the same destinations for sockets in
    the workloads' cgroups (`socket cgroupv2` on `nexus.slice` and the
    Podman engine units' cgroup). Rootless Podman networking (`pasta`,
    `slirp4netns`) sends from a host process, so the forward hook never
    sees it. Where the workloads' cgroup cannot be resolved at start,
    rootless-network workloads are refused on the node instead.
  - Each provider adapter declares its metadata addresses (a
    `MetadataAddresses()` call on the adapter's registration), so a later
    provider adds its own IPv6 address without changing the rule code.
- **Host-network workloads are refused on that node**, because no rule
  can separate them from the daemon: `network: host` build profiles and
  tools, RDMA gang ranks, host-network engines. The same goes for
  `macvlan` and `ipvlan` networks, whose traffic leaves through the NIC
  without crossing the host's hooks. Refused at `config check`, at start,
  at `PUT` of builds, tools and engines, and at placement (a node with an
  account is not a candidate for such a workload; with consensus, the
  node advertises a `cloud-broker` taint that these workloads do not
  tolerate).
- **The daemon is not blocked**: its own traffic is neither forwarded
  nor in a workload cgroup, and its loader never reads the metadata
  service anyway. `cloud check` reads the instance's identity (not its
  credentials) from the metadata service only to look up the metadata
  options below.
- **`cloud check` checks the metadata hop limit.** When the node is a
  cloud instance, it reads the instance's metadata options through the
  provider API: token-only access (no token-less version) and a response
  hop limit of 1 are required, so a workload one network hop away cannot
  get a token even if a rule were missing. If the pool identity may not
  read them, the item is a warning, and the guide gives the one call that
  sets them. It also confirms the live table holds the block (required).
- An instance with no role at all remains the safest setup, and the
  guide says so; the block is the guarantee when that is not possible.

- The bootstrap is YAML only: never stored in the database or Raft, never
  returned by `GET /v1/config`, and the pool API returns no credential
  material.
- Credentials are per node. A node at another site does not receive them
  by joining the cluster; it sees pool definitions only (7.7).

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
  which needs `node:admin` with auth on), so a job submitter cannot choose
  a reference.
- **Whoever can write profiles can read every secret under those
  prefixes.** A profile with `secrets: {X: <ref>}` and a step `echo $X`
  prints the value into the step log, which Nexus then holds and serves.
  With auth off, that is anyone who can reach the API; with auth on, any
  holder of `node:admin`. And because pool settings are now in the
  database, the same writer can widen `secret_ref_prefixes` itself. So the
  **real boundary is the pool's execution role**: the provider resolves
  only what that role may read. The guide tells the operator to give each
  pool's execution role read access to exactly the secrets its jobs need,
  and nothing else. `secret_ref_prefixes` is a second check against
  mistakes, not a security boundary. Kaz accepted this with a tightly
  scoped execution role (15,
  question 4).
- The task's job role is empty by default. The task can reach its own
  staged objects through its URLs and nothing else in the account.

### 9.4 Threats

| Threat | Control |
|---|---|
| A job reads another job's source or outputs | Pre-signed URLs are per attempt. The task has no role on the bucket. |
| A job forges step boundaries or results | Marker lines carry a per-task nonce. Step results come from status objects and the provider's own exit code, not from the log. |
| A hostile output archive | One hardened unpack: no absolute paths, `..`, links or devices; byte caps while streaming; then the existing `Collect` checks. |
| A leaked manifest URL | It expires. It grants read of one job's source and write of that job's outputs. |
| Runaway spend | Section 8.5: run timeout, start deadline, concurrency, size limits, budget, pause. |
| A task queued long after its broker is gone | Provider queue time limit, manifest URL lifetime, stager start deadline, reaper (7.10). |
| A task writes unbounded data to the staging store | Signed `POST` policy with a size range (7.3); where a store cannot cap, URL lifetime and bucket expiry. |
| A local workload reads the cloud credentials | No host-launched steps on a brokering node; file and helper outside every workload mount; no static keys to steal, only a helper's short-lived output; no ambient mode (9.2). |
| A local workload uses the instance's role through the metadata service | nftables block on every workload network; host-network, `macvlan` and `ipvlan` workloads refused on the node; hop limit 1 checked by `cloud check` (9.2). |
| A profile writer prints a secret into a log | The execution role's read scope bounds what can leak (9.3). |
| A caller without rights uses a costly profile | `job_scope`. Pause and check need `node:admin`. |
| Any image run with the pool's roles | `image_prefixes` and digest pinning. Profiles are operator config. |
| Stolen node credentials file | It holds no key, only the helper's name; the helper's output is short-lived. Scope of the pool identity: submit and manage jobs on one queue, one staging prefix, one log group, pass two named roles. No compute, network or role creation. |
| Duplicate or lost tasks after a crash | One deterministic task name per job, unit name stored before submission, adopt-before-submit, `Attach` never submits, the reaper (7.6). |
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
| Task queued past the pool's `max_queue_minutes` | `cloud_capacity` | Yes, fresh attempt | The broker cancels the task (7.10). Queue time also counts toward the job timeout. |
| Task started after its start deadline | `cloud_capacity` | Yes, fresh attempt | It stops at init or in the stager without running a step (7.10). |
| The profile no longer fits the pool (pool edited) | `cloud_limits` | No | Refused at submit, or failed at admission (8.1). |
| The pool has no account on this node | `cloud_pool_not_brokered` | n/a | The job waits pending; a placed job is refused by `AdmitPlacement`. |
| Spot or host interruption | `cloud_interrupted` | Yes, fresh attempt | From the stager's step status (7.4), or the provider's report when the task was killed first. A cancelled job stays cancelled. |
| Provider API refuses the call (permissions, expired credentials) | `cloud_credentials` | No | The pool is marked unhealthy; pending jobs wait, visibly. |
| Credentials expire before the job could finish | `cloud_credentials_ttl` | No | Refused before staging. |
| Budget reached, or pool paused | `cloud_budget_exhausted`, `cloud_pool_paused` | n/a | The job waits pending. It does not fail. |
| Provider API unreachable or throttled | (none) | n/a | Calls back off and retry. A running task is unaffected. The job shows the last known state and its age. |
| Task vanished at the provider, or not found by name within `adopt_wait` after a restart | `cloud_lost` | Yes, fresh attempt | Never resubmitted under the same task name (7.6): the attempt has a new task name and staging prefix. |
| Staging upload or download fails | `cloud_staging` | Yes | At submit (upload): a fresh attempt. At collection (download): the outputs stay staged and only the download is tried again, without re-running the task. |
| Outputs exceed the caps or the archive is malformed | `artifacts_failed` (existing) | No | |

**What is implemented** (`domain.RetryableCloud`, `Runner.cloudRetry`). A *fresh
attempt* terminates the ended task, deletes its staged objects, waits a
30 s backoff and runs the steps after the fetch again in the same job as a
new task named `<first task>-a<n>`, so under a new staging prefix; the old
task can never be adopted. Each retried attempt is kept in
`run.build.cloud_attempts` (task, code, detail, end time) and shown by
`nexus status`. A build gets at most `retries` more attempts; then it fails
with the last code. A cancel (also during the backoff), a non-zero step
exit and every code marked No above are never retried. On a node without a
cluster head the node retries; a job a head placed is never retried by its
member, which reports the code, and the head places it again as a new member
job (`RetryableOnMember` includes the four codes), against the same
`retries`, so a build is never retried twice over.

Daemon and node events:

| Event | Behaviour |
|---|---|
| Daemon restarts while a task runs | The task continues; the daemon leaves cloud steps on stop (7.6). `Attach` adopts it by name and resumes logs from the saved cursor. |
| Daemon stops between submission and storing the provider ID | `Attach` finds the task by name (7.6, crash table). |
| Pool settings edited while jobs run | Running tasks keep their submitted settings; new admissions use the new ones (8.1). |
| Daemon is down when the task ends | Results wait in the staging store. Collected at restart. |
| Daemon is down longer than the URL lifetime | The task has finished or timed out. Outputs are still in the bucket (the node reads them with its own credentials, not a URL). |
| Node drain or evacuation | A cloud job is a running job on the node. Drain waits for it, as for any job. |
| The brokering node is lost for good | The provider-side timeout ends the task. The bucket's expiry rule removes its objects. Another node lists it as an orphan. The job's record is lost with the node's database, as for any job today. |
| Cancel | `Stop` terminates the task, queued or running. Staged objects are deleted. |
| Pause of a job (`PauseJob`) | Refused for a cloud job with a clear message: a remote task cannot be paused. Cancel and resubmit instead. |
| Profile removed or changed while a job runs | The running attempt finishes with the plan it was submitted with. A later step lookup that fails gives the existing `errBuildProfileGone`. |
| Pool removed while a job runs | Refused while it has running tasks (8.1). If the bootstrap account is removed from a node instead, at restart its jobs cannot attach: they fail with `cloud_lost`, and the tasks are listed as orphans by another brokering node, or end at their run timeout. `config check` warns when a stored running job names a pool this node cannot broker. |

## 11. Every Path the Change Must Cover

Jobs:

| Path | What must hold |
|---|---|
| Submit: `POST /v1/jobs`, MCP `build_submit`, `nexus build` | Accepts a job for a cloud profile on a node without the pool's devices or memory. Applies pool limits. |
| `validate`, `dry_run`, `render` | Same checks as submit, no provider call, no staging. |
| Cluster placement (`AdmitPlacement` on a member) | A member without the pool refuses. A member with it runs the job. |
| Start (lane admission) | `cloud` lane slots, pause and budget; no local memory claim; no tmpfs workspace. |
| Retry (`retry_of`, profile `retries`) | A retry is a new job with a new ID, so a new task name and a new staging prefix. A lost cloud step is never rerun inside the same job (7.6). |
| Resume after a daemon restart (`Attach`) | Section 7.6. |
| Pause and resume of a job | Refused (section 10). |
| Preemption and memory lending | Cloud jobs hold no local resources and are never preempted locally. `preemptible` is refused on a cloud profile. |
| Cancel and timeout | Terminate at the provider; verify terminal; clean staging. |
| Artifact collection, serving and sweep | Unchanged code on the unpacked outputs. |
| Job deletion and history retention | Also deletes the staged prefix if it still exists. The `cloud_usage` row is kept. |
| Config change (`PUT /v1/config/builds`, `PUT /v1/config/cloud_pools`, config import, reload, restart) | Section 8.1: pools live and validated against local profiles; profiles validated against pools; the pool wins at submit and admission. |
| Raft replication of `cloud_pools` and pause state | Same pools on every node; a node without the account does not broker. |
| Queued tasks of a lost broker | Ended by the guards of 7.10, and terminated by any node's reaper past the deadline. |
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
- Idempotent submission, one test per row of the crash table in 7.6:
  stop before the unit is stored, after storing and before submitting,
  after submitting and before storing the provider ID, and later. Each
  ends with at most one task, and the second row with `cloud_lost` and no
  task. Two tasks with one name: the oldest is adopted, the others
  terminated.
- A failing store write before `Start` submits nothing (`spawn_failed`).
- A lagging lookup: the fake list hides the task for a while; `Attach`
  adopts it within `adopt_wait` and never submits; past `adopt_wait`,
  `cloud_lost`.
- `Attach` in each state: finished locally, finished remotely, running,
  looking, gone.
- Log pump: resumes from the saved cursor with no duplicate and no gap;
  survives a failing `StreamLogs`.
- Each row of the failure table in section 10, with the fake clock for
  queue timeouts and credential lifetimes.
- Admission: `max_concurrent`, pause, budget reached, budget rolls over at
  the day boundary; a cloud job starts while the build lane is full.
- The local memory guard and tmpfs check are not applied; a local build
  still gets both.
- Queued-task expiry, with the fake clock: the broker cancels at
  `max_queue_minutes`; the reaper cancels another node's task queued past
  its tagged deadline and leaves a running one; cancel and give-up cancel
  queued tasks.

**Unit: service and runner wiring**

- `runStep` with the mux: `DetachedFor` is true for a cloud command and
  the base runner's answer otherwise; `Detached()` and `StepsDetached` are
  unchanged for daemons with and without pools.
- `reattach` and `bgAttach` pass `cloud:` units through and still blank
  other non-`.service` names.
- A daemon stop leaves a running cloud step with `KeepStepOnStop` false
  and true; local steps behave as today.

**Unit: config**

- Bootstrap: refused when `runner.step_launch` is not `container`, when
  the file is group- or world-readable, and when a profile's `volumes`
  covers the file.
- `cloud_pools` section: `PUT` validation; refused when it breaks a local
  profile; refused removal with running tasks; live change seen by the
  next admission without a restart; `updated_at` precondition refuses a
  stale write.
- Profiles against pools: refused at `PUT /v1/config/builds`; a job whose
  profile no longer fits is refused at submit and fails at admission with
  `cloud_limits`.
- `max_artifact_mib` 5000 with no job cap is refused, naming
  `max_artifact_mib`.
- `cpus` default from `memory_gib`, clamped to the pool.
- With consensus: the section is proposed through `OpSetConfig` and a
  second node's registry sees it; without consensus it stays local.

**Unit: auth**

- `capabilitiesForHTTP`: `GET /v1/cloud/pools/{name}`,
  `GET /v1/config/cloud_pools` and `GET /v1/cloud/orphans` need
  `node:admin`; `GET /v1/cloud/pools` does not; `GET /v1/config` leaves
  out `cloud_pools` for a non-admin.

**Unit: AWS adapter, with fake SDK clients**

- Job definition: found, registered once, reused; content hash changes
  with image digest, roles and secrets.
- Submit request shape: name, tags, overrides, timeout, retries.
- Every provider state and failure reason mapped as in 7.8 and 10.
- `cloud check` against fake `DescribeJobQueues` answers: passes with all
  reasons set to `CANCEL` within `max_queue_minutes`; fails on a missing
  reason, a longer limit, or a disabled queue.
- The manifest URL is signed for `max_queue_minutes` + 5 minutes; source
  and output uploads for `timeout + margin`.
- Fargate rounding of CPU and memory; GPU refused on Fargate.
- Log stream paging by token.
- Credentials: only the named file is read; a decoy in the environment is
  ignored with `shared_config`; lifetime check refuses a too-short session.
- S3 driver: sign, `POST` policy with `content-length-range` (the fake
  refuses a larger body), upload, download with a byte cap, delete prefix,
  against an in-process fake.
- Credentials: a `credential_process` helper in the file is used; the
  loader never reads the metadata service (the fake metadata endpoint
  records no request).
- Credentials refusals, one table: static keys in the named profile; a
  session token alone; static keys in a `source_profile` reached through
  `role_arn`; an SSO profile; a web-identity profile; a profile with no
  helper; a missing profile. Each fails `config check` and daemon start
  with a message naming the profile and the key, never its value.
- `cloud check` metadata options against fake describe answers: passes
  with token-only and hop limit 1; fails on token-less access allowed or
  hop limit 2; warns on access denied.

**Unit: metadata block (`internal/infra/nftables`)**

- `BuildPlan` with an account configured contains the forward-hook drop
  for the IPv4 address and each declared IPv6 address, and the
  output-hook drop scoped to the workload cgroups; without an account it
  contains neither; existing network and device-forward plans are
  otherwise byte-identical.
- The plan survives `SyncNetworks` and device-forward changes (the table
  is rewritten whole, so the block must be in every plan).
- Config validation with an account: `network: host` profile or tool,
  host-network engine, RDMA gang, `macvlan` and `ipvlan` networks each
  refused at `config check`, at `PUT`, and at placement; the no-op
  enforcer is refused at start.

**Unit: stager**

- Against a local HTTP server standing in for the store: unpack, run
  steps, step timeout, status uploads, artifact globbing and caps, exit
  code propagation, an expired URL, a start deadline in the past (no step
  runs, nothing uploaded).

**End to end (`scheduler/tests/e2e`), real daemon, fake provider**

The harness gains a fake provider: an in-process HTTP server that speaks
the small subset of the batch, log and object APIs the adapter uses, and
runs each "task" by executing the real stager binary in a temporary
directory.

- Submit a job for a cloud profile; follow its log; fetch its artifacts
  through the unchanged routes; compare with the same profile run locally.
- Restart the daemon mid-task: the job completes once, logs are whole.
- Kill the daemon right after the fake provider accepts the submission
  and before the provider ID is stored: after restart the job completes
  once and the fake saw one submission.
- A task held queued by the fake past `max_queue_minutes` (tiny values):
  cancelled; a task started by the fake after its deadline runs no step.
- Change `cloud_pools` over the API while a job runs: the running job is
  unaffected, the next job uses the new limit, no restart.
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
- With an account: a container on a Nexus CNI network and one on a
  Podman network each fail to connect to the metadata addresses (a local
  listener on a dummy interface stands in for the metadata service),
  while the daemon itself still can; the block is still present after a
  network is created and after a restart. Needs the privileged helpers,
  so it lives in the VM e2e suite (`tests/e2e`, `mise run e2e`), which
  already creates CNI networks and bridges; it runs with runc, and with
  Kata once that suite gains a Kata run (see below).
- A daemon whose credentials file holds static keys exits at start with
  the refusal message.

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
  check for W5. It runs in the existing cloud account under a role used
  only by the smoke test (section 15, question 6); W5 lists the exact
  provider actions and resource name prefixes that role needs, and
  whether it needs a bucket and a log group.

**UI**

- Screenshots of the pool cards, a cloud job view and the cloud usage tab
  at 1440x900 and 390x844, light and dark.

## 13. Dependencies and Compatibility

- New Go dependency: `aws-sdk-go-v2` (Apache-2.0), five modules. It is
  linked into the daemon and initialised only when this node has an
  account with `provider: aws` and a pool uses it.
- New binary and image: `nexus-stager`.
- New scheduler migration `013` (`cloud_usage`, pool pause state) in the
  scheduler's SQLite store. The `cloud_pools` config section needs no
  migration: the config store is keyed by section name.
- A new optional interface on the step port (`StepDetacher`) and a changed
  takeover filter in `reattach` and `bgAttach`; local runners and local
  steps behave as before.
- No existing route, config key, CLI command or event changes shape. Two
  event fields and one job-status object are added, all optional.
- No commit in this work carries a breaking change.
- A cluster may mix nodes with and without the change. A node without it
  refuses a profile with `runtime: cloud:<pool>` at config check, as it
  refuses any unknown runtime today. With consensus, an older node ignores
  the replicated `cloud_pools` section, since nothing on it reads
  `cluster_config`.

## 14. Implementation Items

In order. Each is one work item and one pull request. Estimates are agent
wall-clock time.

**Stage 1: jobs in a pool**

| # | Item | Depends on | Estimate |
|---|---|---|---|
| W0 | Proto types (shared Proto repository): pool, pool check, cloud usage, the job status `remote` object, the two event fields. | — | 1 h |
| W1 | Port: cloud runtime kinds, `WorkloadSpec` and `ExitRecord` additions, `LogStreamer`, router bypass, `StagingStore` with `SignUpload`, in-memory fake runtime and store for tests. Local adapters ignore or refuse the new fields. | — | 2 h |
| W2 | Config: YAML bootstrap (`cloud.accounts`) and its start refusals; the `cloud_pools` config-store section with live change notification and, with consensus, the `OpSetConfig` writer and `ClusterFSM` reader; the new profile keys; all validation of 8.1 in both directions; `config check` output; the credentials loader that reads only the named file, requires a credential helper and refuses static keys (9.2), with the daemon refusing to start on a refused profile. No job can run yet. | W1 | 3 h |
| W2b | Metadata block (9.2): the metadata-block chain in every `inet nexus` plan while an account is configured (forward hook for all workload networks, output hook for workload cgroups, provider-declared IPv6 addresses); refusal of the no-op enforcer; refusal of host-network profiles, tools and engines, RDMA gangs, and `macvlan`/`ipvlan` networks on the node at check, start, `PUT` and placement (`cloud-broker` taint); the `cloud check` items for the live block and the instance's token-only access and hop limit. **Required before W5 merges.** | W1 | 3 h |
| W3 | `nexus-stager`: manifest, start deadline, source unpack, step loop with markers and timeouts, status and output upload by `POST` policy or `PUT`, the hardened unpack function (shared with the node), build tasks for both architectures and the image. | W1 | 3 h |
| W4 | Remote runner and mux; `StepDetacher`, persist-before-submit, takeover of `cloud:` units, per-step leave on stop; `findOrSubmit` and the lagging lookup; the `buildCommand` branch; source staging; output download and collection; log pump; the `cloud` lane, admission and exemptions; cancel and queued-task cancel; the failure table. End to end against the fake runtime. | W2, W3 | 5 h |
| W5 | AWS Batch adapter and S3 staging driver, with fake SDK clients; the queue time-limit check; the adapter's metadata addresses; the e2e fake provider; `cloud:smoke`. Posts to infrastructure the exact provider actions and resource name prefixes the smoke-only role needs, and whether it needs a bucket and a log group, so the role is built to that list (question 6). The daemon builds each `aws-batch` pool's runtime and S3 store from the node's `cloud.accounts` entry (`scheduler/internal/infra/cloudbackend`); a pool that fails to build stays unbrokered and `config check` prints why. The cluster ID is `cluster.consensus.node_id`, else `machine.name`, cut to 8 characters of `[a-z0-9-]` (hashed when longer). | W4, W2b | 4 h |
| W6 | Guardrails and operations: `cloud_usage` and estimates, daily budget, pause (replicated), the reaper with the start-deadline rule, the pool and usage routes with the new `capabilitiesForHTTP` cases, CLI, MCP tools, claims and labels. | W0, W4 | 3 h |
| W7 | Web UI: pool cards, job view, usage tab, with screenshots. | W6 | 2 h |
| W8 | Operator guide: account and pool setup, the queue time limit, the provider permission policy and execution-role scoping for secrets, the credential helper setup (and why static keys are refused), the metadata block and the hop-limit setting, and the host-network refusal on brokering nodes, what leaves the cluster, spend controls with auth off, cost notes; README and embedded agent guides; correct the stale "no login" text. | W5, W6 | 1 h |

W0 and W1 can start at once. W2, W2b and W3 can run in parallel after
W1 merges. W5 and W6 can run in parallel after W4 (W5 also needs W2b, W6
also needs W0).

**Later, each needing its own go-ahead**

| # | Item |
|---|---|
| L1 | Overflow: a local profile names a pool to fall back to after waiting a set time for local capacity. |
| L2 | Worker-as-job: profiles with no source; guidance for orchestrators. Needs the decision in question 5. |
| L3 | More adapters: ECS `RunTask`, Google Cloud Batch, Cloud Run Jobs, Azure. |
| L4 | Role-based staging with multi-part transfer, for long jobs and outputs over 4 GiB. |
| L5 | Caches in the cloud: compiler-cache settings injected into cloud tasks; image pull speed-ups. |
| L6 | `nexus images push --pool`: copy a local image to the pool's registry. |
| L7 | Ambient credentials: the instance's own role as the broker's credentials, on a cloud instance. The metadata block it depends on already ships in W2b. |

**Defects to file separately:** D1 to D4 in section 2.4. D1 should be
fixed before or with W4.

## 15. Open Questions

All answered. **[Kaz]** marks a question that changes a security
boundary (cloud credentials, where secrets or source go) and needed Kaz's
explicit approval. **[@workfort]** marks a product or engineering
question for the Lead review. Message references are to the project
channel.

1. **[Kaz] Source leaves the cluster** for every cloud job, into the
   operator's bucket, and step output into the provider's log service.
   **Decided: accepted**, only for profiles the operator points at a pool
   (#nexus#945). Documented at the top of the operator guide (W8).
2. **[Kaz] Credentials model** (9.2). **Decided: a credential helper is
   required; static keys are refused** (#nexus#948). The loader and
   `config check` reject a profile carrying static keys, and the daemon
   does not start with one (8.1, 9.2, W2). The file is named in per-node
   YAML bootstrap; no ambient instance-role mode in version 1 (L7); a
   node with an account refuses to start unless every step runs in a
   container. No Nexus secret store.
3. **[Kaz] The instance metadata service on a cloud-hosted node** (9.2).
   **Decided: block it in version 1** (#nexus#949). On every node with a
   cloud account, nftables rules Nexus installs block the IPv4 and IPv6
   metadata addresses from every workload network; host-network workloads
   are refused on that node; `cloud check` checks the hop limit. New item
   W2b, required before W5 merges. Only the ambient credential mode stays
   in L7.
4. **[Kaz] Secrets are only as safe as the execution role** (9.3). Anyone
   who can write profiles or pool settings (anyone who reaches the API
   with auth off; `node:admin` with auth on) can print any secret the
   pool's execution role can read into a step log. **Decided: accepted,
   with a tightly scoped execution role** (#nexus#951): the role reads
   exactly the secrets its jobs need, stated in the guide;
   `secret_ref_prefixes` stays a mistake check, not a boundary.
5. **[Kaz] Agent workers in a pool (L2).** It would place agent
   credentials in a cloud secret store and send agent work outside the
   cluster. **Decided: decide after stage 1**, with measured numbers
   (#nexus#952). Until then workers stay VMs on nodes.
6. **[Kaz] A real cloud account for acceptance.** W5 is built and merged
   with fakes, but the provider's behaviour (init containers on the
   serverless platform through the batch API, queue time-limit actions,
   failure reasons, how long finished jobs stay listable, log timing) is
   confirmed once against a real pool before the feature is announced.
   **Decided: `cloud:smoke` runs in the existing cloud account under a
   role used only by the smoke test** (#nexus#943, #nexus#947). W5 posts
   the exact provider actions and resource name prefixes the role needs;
   infrastructure builds the role to that list and nothing more.
7. **[@workfort] Pre-signed staging first** (6.3), which limits a cloud
   job to the lifetime of the node's credentials and 4 GiB of outputs,
   with role-based staging later. **Decided: approved** (#nexus#933).
8. **[@workfort] Opt-in only in version 1**, no automatic overflow.
   **Decided: approved** (#nexus#933). Overflow is its own decision (L1).
9. **[@workfort] The budget is an estimate from operator-declared
   prices.** Nexus does not read the provider's billing. **Decided:
   approved**, labelled as an estimate everywhere (#nexus#933).
10. **[@workfort] `cloud_pools` is the first config section written
    through Raft** (8.1). **Decided: approved** (#nexus#933): the writer
    and reader are built generically in W2, but only `cloud_pools` and
    pause state move in this work.
11. **[@workfort] A lost cloud step fails the job instead of resubmitting
    in place** (7.6). It trades a rare extra job retry for never doubling
    a task. **Decided: approved** (#nexus#933).
12. **[@workfort] `docs/value-and-moat.md` says open-source Nexus has "no
    cloud connector" and "no provider interface".** **Decided: approved**
    (#nexus#933): W8 rewords it to "no connection to the hosted service";
    provider adapters for the operator's own account belong in the
    open-source repository.
13. **[@workfort] The SDK is always linked.** **Decided: accepted**
    (#nexus#933); adapters go behind a build tag only if size becomes a
    packaging problem.
14. **[@workfort] Kata e2e coverage does not exist today** (section 12).
    Not caused by this work. **Decided: a separate item** (#nexus#933).

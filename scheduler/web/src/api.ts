// Calls to the daemon's REST API. The page holds no rules of its own.
import { apiHref, at } from "./machine";

export type ServerSpec = "baseline" | "stopped" | { engine?: string; memory_gib?: number; env?: Record<string, string | number>; config?: Record<string, unknown>; models_dir?: string; image_name?: string; image_tag?: string; flags?: Record<string, string | true | null>; worker?: { image_tag?: string; flags?: Record<string, string | true | null> }; volumes?: Record<string, string>; service?: Record<string, string>; companions?: Record<string, string> };

// The lease a job holds on a peer's main lane for its worker, in short: where it stands and how it ended.
export interface WorkerBrief {
  peer: string;
  lease?: string; // the id of the lease job on the peer
  state: string; // "waiting", "granted", "released" or "failed"
  position?: string; // while it waits: "after its current job", "starting its worker"
  error?: string;
}

// The peer's account of a lease that ended.
export interface WorkerFinal {
  state: string;
  error?: string;
  engine_stop?: string; // how the worker's container ended: "clean", "stopped", "forced" or "failed"
  container?: string;
  journal_lines?: number;
  journal_saved?: boolean;
  held_seconds?: number;
  energy_wh?: number;
  energy_note?: string;
}

// The record of a job's lease on the peer's lane (the run record's worker).
export interface WorkerRun extends WorkerBrief {
  holder: string;
  address?: string; // where the engine reached the worker, on the link
  requested_at?: string;
  acquired_at?: string; // when the lease was granted
  released_at?: string;
  renewed_at?: string; // the last heartbeat the peer answered
  duration_s?: number; // the seconds without a heartbeat after which the peer ends the lease
  transitions?: number; // leases the job held before this one (a pause that yielded released one)
  unreachable?: string; // since when the peer's daemon has not answered
  detail?: string;
  final?: WorkerFinal;
}

// The lease that holds this machine's main lane now: a peer's worker runs here.
export interface LeaseNow {
  job: string;
  holder: string; // machine/job of the head
  state: string;
  up: boolean; // the worker answered at the last look
  since?: string;
}

// An engine (a server other than Gufo) that runs for a job; healthy: it answered its health path at the last look.
export interface EngineStatus {
  name: string;
  job: string;
  image_tag?: string;
  healthy: boolean;
}

export interface JobSummary {
  engine_state?: string; // the engine state the job's server block was made from
  id: string;
  owner: string;
  priority: number;
  attempt: number;
  retry_of?: string;
  state: string;
  error?: string;
  error_detail?: string; // why the job ended with its error code, when the code alone does not say
  engine_stop?: string; // how an engine container ended: "clean", "stopped", "forced" or "failed"
  server: string;
  server_spec: ServerSpec;
  steps: number;
  steps_done: number;
  exits?: number[];
  lane?: string; // "background" for a background job; absent for a main job
  kind?: string; // the job's own kind, when it set one: all its machine time counts under it in the Usage report
  seconds?: number;
  submitted_at: string;
  started_at?: string;
  finished_at?: string;
  waiting_for?: string; // the resource the job waits for now
  waiting_since?: string;
  start_when?: string; // the job's CEL start_when
  start_wait?: StartWait; // set while the pending job waits for it
  start_after?: string[]; // ids of the jobs it waits for
  dependencies?: Dependency[]; // those jobs and where each stands
  dependency_wait?: string; // while pending and one is not done: "waiting for job X"
  lease?: string; // a peer's lease on this machine's lane: its holder (machine/job)
  worker?: WorkerBrief; // the job's lease on a peer's lane, for its worker
  hold?: string; // why the pending job waits for memory, a quiet job or the builds
}

// A GPU clock setting: "auto", or a performance level and the clocks to pin (MHz). The clock
// names are the device's own (an AMD GPU has sclk, mclk, fclk, socclk).
export type GpuClocks = "auto" | { performance_level?: string; [clock: string]: string | number | number[] | undefined };

// The GPU clocks of the queue state, present when gpu_clocks.driver is set.
export interface GpuQueue {
  available: boolean;
  reason?: string; // why not, as an id: no_device, helper_missing, ...
  domains?: string[]; // the device's clock names, in the order to show them
  level?: string;
  clocks?: Record<string, number>; // MHz per clock in use
  fixed?: string[]; // clocks this machine's driver does not allow setting: a job cannot pin them
  pinned: boolean; // nexus has a clock setting applied
  sampling?: boolean; // a step is being sampled now
  requested?: GpuClocks; // the running step's setting
}

export interface GpuStat {
  min: number;
  mean: number;
  max: number;
}

// What a step records about the GPU clocks: numbers and ids only.
export interface GpuRecord {
  requested?: GpuClocks;
  applied?: { level: string; clocks?: Record<string, number[]> };
  summary?: { clocks?: Record<string, GpuStat> };
  samples: number;
}

export interface QueueEntry extends JobSummary {
  index: number;
  restart_before: boolean;
  image_absent?: boolean; // its locally built image is not in the store yet
  resumes?: boolean; // a paused job that yielded the server and waits for its turn to resume
  starts_in_seconds?: number; // only when there is a basis for it
}

// What a step's tool reported in its progress file.
export interface StepProgress {
  done: number;
  total: number;
  unit?: string; // what done and total count: "items" (default), "bytes", "MiB", "tasks" or another short word such as "spans"
  current?: string;
}

// How far the running job is. fraction and report are set only when the tool reports.
export interface JobProgress {
  step: number;
  step_name?: string;
  steps: number;
  steps_done: number;
  fraction?: number;
  report?: StepProgress;
  step_eta_seconds?: number;
  eta_seconds?: number;
  stalled_since?: string; // the step's progress has not moved since then (limits.stall_minutes)
}

// How far the queue is through its current run.
export interface RunProgress {
  since: string;
  finished: number;
  running: number;
  pending: number;
  total: number;
  fraction: number;
  eta_seconds?: number;
}

export interface StateView {
  name: string;
  description: string;
  server: ServerSpec;
  updated_at: string;
  default: boolean;
  installed: boolean;
  from_seed: boolean;
  sha256?: string;
  slots?: number;
  context?: number;
  image?: string;
  render_error?: string;
  failed_code?: string;
}

export interface StateDetail extends StateView {
  unit?: string;
  diff?: string;
}

export interface StateList {
  states: StateView[];
  total: number;
  default?: string;
  installed?: string;
  wanted?: string;
  when_idle?: string;
}

export interface StateChange {
  at: string;
  kind: string;
  from?: string;
  to?: string;
  by?: string;
  job?: string;
  code?: string;
}

export interface PausedJob {
  id: string;
  server: string; // "hold" or "yield"
  at: string;
  step?: string;
  lane?: string; // "main" or "background"
  resume_requested: boolean;
  // set when the job's tool exited with a status of its yield_exits (a temporary failure)
  yield_reason?: string;
  yield_exit?: number;
  yields?: number;
  // set while the job is parked until a resource is back (it goes on by itself); wait_failed is "timeout" once it was not back in time
  waiting_for?: string;
  waiting_since?: string;
  wait_failed?: string;
}

// The last run of a resource's command: when, how it ended (ok, exit or error) and the exit status. Never its output.
export interface ResourceRun {
  at: string;
  result: "ok" | "exit" | "error";
  exit?: number;
}

// A job that waits for a resource: "starting" (before a step), "yielded" (its tool said the resource went away) or "paused" (a paused queue stopped the wait).
export interface ResourceWaiter {
  job: string;
  since: string;
  why: "starting" | "yielded" | "paused";
}

// A resource tools may require (an external host that sleeps when idle); state is ready, not_ready, waking or unknown.
export interface ResourceStatus {
  name: string;
  state: "ready" | "not_ready" | "waking" | "unknown";
  last_check?: ResourceRun;
  last_wake?: ResourceRun;
  has_wake: boolean; // false: no wake command is configured, the queue only polls ready
  last_keepalive?: ResourceRun;
  keepalive: boolean;
  keepalive_active: boolean;
  wakes: number;
  keepalives: number;
  ready_timeouts: number;
  ready_timeout_min: number;
  poll_seconds: number;
  tools?: string[];
  waiting: ResourceWaiter[];
}

// One wait of a job for a resource, as the job's record keeps it. A wait is install time, not running time.
export interface ResourceWait {
  resource: string;
  since: string;
  seconds: number;
  outcome: "ready" | "timeout" | "cancelled" | "paused" | "stopped";
  why: "start" | "yield";
  checks: number;
  wakes: number;
  wake_exit?: number;
}

export interface PauseResult {
  job: string;
  step: string;
  server?: string; // absent for a background job
  lane?: string;
  message: string; // what the pause does to the server and the other jobs, in words
  wait?: string;
  loses_unit: boolean;
  restarts_step: boolean;
  release?: boolean; // the job was paused holding its server and is asked to release it
  already?: boolean; // the job was paused without a held server: nothing was done
}

export interface ResumeResult {
  job: string;
  withdrawn: boolean;
  queue_paused: boolean;
  step?: string;
  restarts_step: boolean;
  in_turn?: boolean; // it yielded the server: it waits in the order by its priority
  ahead?: number;
}

// What is claimed of the machine's memory now, in GiB.
export interface MemoryClaims {
  capacity_gib: number;
  reserved_gib: number;
  usable_gib: number;
  main: string; // the job that holds the main lane's claim, or "baseline"
  main_gib: number;
  builds: number;
  builds_gib: number;
  kept_gib: number; // the kept build workspaces, removed oldest first when a job needs the memory
  workspaces: number;
  free_gib: number;
  models_pool_gib?: number;
  builds_pool_gib?: number;
}

// A machine's room for one more job, as GET /v1/claims answers (a head shows its members').
export interface PoolRoom {
  limit_gib: number;
  claimed_gib: number;
  free_gib: number;
}
export interface ClaimsView {
  machine: string;
  memory?: MemoryClaims;
  models?: PoolRoom;
  builds?: PoolRoom;
  builds_running: number;
  build_slots: number;
  builds_held?: string;
  pending: Record<string, number>;
  main_busy?: string;
  held?: string; // a cluster job's hold holds or drains it
  paused: boolean;
  halted?: string;
}

// A cluster head's members and its jobs to place (QueueState.cluster).
export interface MemberStatus {
  name: string;
  up: boolean;
  error?: string;
  claims?: ClaimsView;
  at?: string;
}
export interface ClusterEntry {
  id: string;
  owner: string;
  priority: number;
  lane: string; // the lane it runs in on a member
  member?: string;
  member_job?: string;
  member_state?: string; // "unknown" while the member does not answer
  member_step?: string;
  waiting?: string; // why it is not placed yet
  placements?: number;
}
export interface ClusterState {
  members: MemberStatus[];
  unplaced: ClusterEntry[];
  placed: ClusterEntry[];
  job?: { id: string; owner: string; state: string; hold?: ClusterHold }; // the cluster job that drains or holds the members
  links?: ClusterPair[]; // the head's link graph (cluster.links)
}

// Two machines of a cluster and the links between them (cluster.links).
export interface ClusterPair {
  machines: [string, string];
  links: ClusterLink[];
  total?: { gbps: number; kind?: string; links: number; measured: number }; // the sum of its measured links (RDMA stripes over every link to the same host)
}
export interface ClusterLink {
  name?: string;
  addresses: [string, string]; // each machine's address on the link, in the order of machines
  rails: number;
  rdma_gbps?: number;
  ip_gbps?: number;
  measured_at?: string;
}

// A cluster job's holds on the members (run.hold).
export interface MemberHold {
  member: string;
  lease?: string;
  state: string; // waiting, granted, released, failed
  waiting?: string; // what the member still runs while it drains
  evicted?: string; // the workspaces the member evicted when it took the hold
  address?: string;
  link?: string; // the link of cluster.links its worker is reached on ("link back, 40 Gb/s rdma")
  error?: string;
  detail?: string;
}
export interface ClusterHold {
  phase: string; // waiting (for a set of members with links to the head), draining, held, released, failed
  reason?: string; // why these members (place.machines): "member m2: bottleneck 40 Gb/s rdma"
  waiting?: string; // phase waiting: why no set of members is chosen
  requested_at?: string;
  acquired_at?: string;
  released_at?: string;
  error?: string;
  detail?: string;
  members: MemberHold[];
}

// A head's record of a placed job (run.cluster).
export interface ClusterRun {
  member?: string;
  member_job?: string;
  member_state?: string;
  member_error?: string;
  member_step?: string;
  steps_done?: number;
  steps?: number;
  reason?: string;
  placed_at?: string;
  unknown?: boolean;
  waiting?: string;
  placements?: number;
  retries?: number;
  history?: { member: string; member_job: string; state: string; error?: string }[];
}
export interface PlaceSpec {
  selector?: string;
  lane: string;
}
export interface PlacedBy {
  head: string;
  job: string;
}

// A build job's build block, as stored.
export interface BuildSpec {
  profile: string;
  repo?: string;
  url: string;
  ref: string;
  params?: Record<string, string>;
  memory_gib: number;
  timeout_min: number;
}

// One file a build kept.
export interface Artifact {
  name: string;
  bytes: number;
  sha256: string;
}

// What a build job's run did.
export interface BuildRun {
  workspace?: string;
  reused?: boolean;
  commit?: string;
  artifacts?: Artifact[];
  artifact_bytes?: number;
  artifacts_removed?: boolean;
}

// A background job that works now, beside the main job, with its own progress.
export interface BackgroundRun {
  id: string;
  owner: string;
  state: string;
  step?: string;
  since?: string; // when the job began
  step_since?: string; // when its current step began
  pausing?: string;
  progress?: JobProgress;
}

// A background job waiting for a slot, in run order.
export interface BackgroundWait {
  id: string;
  owner: string;
  priority: number;
  index: number;
  steps: number;
  hold?: string; // why it waits for memory or a quiet job
}

// A reservation of the main lane: other owners' main-lane jobs wait while it is in force.
export interface Reservation {
  owner: string;
  created: string;
  ends_at: string; // the deadline set by the minutes
  grace_minutes: number;
  first_job_started: boolean; // the owner's first main-lane job has started: the grace period applies
  grace_ends_at?: string; // set while the grace period runs (the owner has no main-lane job now)
  hold_background: boolean;
  note?: string;
}

export interface ReserveRequest {
  owner: string;
  minutes: number;
  grace_minutes: number;
  hold_background: boolean;
  note?: string;
}

// The free space of one watched volume, as the queue state carries it (see DiskStatus).
export interface DiskLine {
  name: string;
  free_bytes: number;
  min_free_bytes: number;
  status: "ok" | "low" | "unknown" | "not_mounted";
}

// GET /v1/disk: every size is in bytes.
export interface DiskVolume {
  name: string;
  path: string;
  size_bytes: number;
  used_bytes: number;
  free_bytes: number;
  min_free_bytes: number;
  min_free_gib: number;
  status: "ok" | "low" | "unknown" | "not_mounted";
  error?: string;
}
export interface DiskVariant {
  name: string;
  bytes: number;
  newest?: string;
}
export interface DiskModel extends DiskVariant {
  variants: DiskVariant[];
}
export interface DiskPartial {
  path: string; // relative to the model root
  bytes: number;
  mtime: string;
}
export interface DiskRoot {
  name: string;
  path: string;
  volume?: string; // the volume it lives on, when the configuration says so
  not_mounted?: boolean; // that volume is not mounted: the root is not scanned
  total_bytes: number;
  models: DiskModel[];
  partials: { count: number; bytes: number; cache_bytes: number; largest: DiskPartial[] };
  error?: string;
}
// One move of a model between the fast disk and cold storage (disk.tiering).
export interface ModelMove {
  unit: string; // the model's name under its root
  direction: "retire" | "stage" | "intake"; // retire: fast disk to cold storage; stage: back; intake: a peer's unit taken into cold storage here
  bytes: number;
  seconds: number;
  at: string;
  why?: string;
  skipped?: string; // why a retire did not go through: the unit stayed where it was
  peer?: string; // the peer of a retire to its cold storage, or of an intake from it
  copied_bytes?: number; // bytes copied: 0 when cold storage held the unit already (only its sums were compared); absent when not known or skipped
}
// A unit a peer asked this daemon to take into its cold storage (the peer's retire).
export interface TierIntake {
  id: string;
  peer: string;
  unit: string;
  state: "checking" | "copying" | "done" | "refused" | "failed" | "cancelled";
  done_bytes: number;
  total_bytes: number;
  code?: string;
  detail?: string;
  since: string;
}
// What a job shows while its models are prepared before its server starts.
export interface Staging {
  phase: string; // "preparing"
  text: string;
  unit?: string;
  step?: "copying" | "verifying" | "placing"; // the phase of the move under way; done/total are of it
  since: string;
  done_bytes?: number;
  total_bytes?: number;
}
export interface TierHold {
  id: string;
  unit: string;
  root: string; // cold or fast
  peer: string; // the address that asked
  since: string;
  ttl_s: number;
}
export interface TierPreviewUnit {
  rel: string;
  bytes: number;
  last_use: string;
  last_use_from: "job" | "files";
  pin: string; // why it is kept, empty when it may be retired
  retire_order: number; // 1 is retired first, 0 is not a candidate
  on_cold: boolean | null; // cold storage already holds all of it; null: unknown (cold storage could not be read)
}
export interface DiskTiering {
  warnings: string[]; // for example a keep entry that matches no unit
  preview?: boolean; // tiering is off: nothing moves, units shows what it would do
  units?: TierPreviewUnit[];
  preview_error?: string;
  serves: string[]; // roots a peer may read here
  sources: string[]; // peers' roots a model may be staged from
  holds: TierHold[]; // units a peer holds while it copies them

  fast_root: string;
  cold_root: string;
  cold_peer?: string; // set instead of cold_root when cold storage is on that peer
  intakes?: TierIntake[]; // units peers asked this daemon to take into its cold storage
  settle_min: number; // minutes a unit must be unchanged before it is retired
  mount_command: boolean; // a command mounts cold storage when it is not mounted
  recent_moves: ModelMove[]; // the last 20, oldest first
}
export interface DiskStatus {
  tiering?: DiskTiering; // set when the daemon moves models between the roots itself
  enabled: boolean;
  volumes: DiskVolume[];
  model_roots: DiskRoot[];
  read_at?: string;
  scan: { at?: string; seconds?: number; scanning: boolean; error?: string };
  scan_minutes: number;
}

// A graceful pause that was asked for and has not happened yet: since when, and what it waits for.
export interface PausePending {
  mode: string; // "graceful"
  server: string; // "hold" or "yield": what the pause does to the server once it lands
  pause_requested_at: string;
  wait: "unit" | "step" | "tasks" | "install";
  step?: string;
  current_task?: string; // the unit id the tool reported, or the step's name when it reports no progress
  current_task_started_at?: string; // when the runner saw the last unit finish or the unit id change
  done?: number;
  total?: number;
  unit?: string;
  task_seconds_estimate?: number; // an estimate: the mean time of the units finished so far
  force_after_seconds?: number; // wait "tasks": the step is stopped by signal after this long
}

export interface QueueState {
  disk?: DiskLine[]; // the watched volumes' free space; absent when none is watched
  paused: boolean;
  reservation?: Reservation;
  halted?: string;
  halted_detail?: string; // what the code does not say: for engine_stop_failed, the container that could not be removed
  held_lanes?: string[]; // the lanes the halt holds: ["main"] for a halt of the model server's baseline or an engine, every lane otherwise
  engine_sweeps?: ContainerSweep[]; // containers of an engine no job owned that the queue removed lately, newest first
  stale_reads?: { name: string; age_seconds: number }[]; // readings of the machine shown from an earlier look because it is slow to answer
  outputs_enabled?: boolean; // the daemon serves job logs and result files (outputs.serve)
  machine?: string; // machine.name
  labels?: Record<string, string>; // machine.labels
  seq: number;
  installed: string; // "baseline", "variant", "state" or "foreign"
  installed_sha?: string;
  installed_seen?: string;
  progress?: JobProgress;
  run?: RunProgress;
  version?: string;
  steps_detached?: boolean;
  ui_build?: string;
  server_stopped?: boolean;
  engines?: string[]; // the engines the daemon is configured for
  engine?: EngineStatus; // the engine that runs for a job now (the baseline server is then stopped)
  installed_image_id?: string;
  installed_state?: string;
  installed_state_since?: string;
  default_state?: string;
  state_wanted?: string;
  state_when_idle?: string;
  state_failed?: string;
  state_failed_code?: string;
  resuming?: number; // paused jobs that wait in the order for their turn to resume
  pausing_since?: string;
  pausing_limit_seconds?: number;
  pause_pending?: PausePending; // what that pause waits for, since when
  pausing?: string; // a pause of the running job waits for "unit", "step" or "tasks"
  paused_jobs?: PausedJob[];
  held_by?: string;
  notifications_waiting?: number;
  notifications_cause?: string;
  installed_job?: string;
  installed_server?: ServerSpec;
  installed_image?: string;
  current_job?: string;
  lease?: LeaseNow; // the current job is a peer's lease: its worker runs on this machine
  current_worker?: WorkerBrief; // the current job has its worker on a peer
  current_state?: string;
  current_step?: string;
  current_since?: string;
  mem_available_gib?: number;
  min_mem_available_gib?: number;
  background?: BackgroundRun[];
  background_pending?: number;
  background_slots?: number;
  background_waiting?: BackgroundWait[];
  builds?: BackgroundRun[]; // the builds that run now (with a builds block)
  builds_pending?: number;
  build_slots?: number;
  builds_waiting?: BackgroundWait[];
  builds_held?: string; // why the build lane holds its pending builds: "quiet job X", "memory", "main job X waits for memory"
  memory?: MemoryClaims; // what is claimed of the machine's memory (with a memory block)
  cluster?: ClusterState; // on a cluster head: its members and its jobs to place
  held_for?: string;
  no_model_server?: boolean; // no baseline to manage and no engine: builds, leases and tiering only // on a cluster member: the cluster job that holds or drains it ("held for cluster job HEAD/X")
  artifacts_enabled?: boolean; // the daemon serves build artifacts (builds.serve_artifacts)
  gpu_clocks?: GpuQueue;
  resources?: ResourceStatus[]; // the resources tools may require; absent when none is configured
  counts: Record<string, number>;
}

export interface StepResult {
  name: string;
  tool: string;
  outcome?: string;
  exit?: number;
  started_at?: string;
  finished_at?: string;
  min_mem_seen_gib?: number;
  spans: number;
  progress?: StepProgress;
  stalled_since?: string;
  error?: string; // gpu_clocks_apply or gpu_clocks_mismatch: the clocks could not be set, the step did not run
  yield_reason?: string; // "tool_exit": the tool's exit status asked to be run again
  yield_exit?: number;
  yield_resource?: string; // the resource whose yield_exits held that status: it is woken and the job goes on by itself
  gpu_clocks?: GpuRecord;
  skip_result?: string; // what the step's skip_when gave: "true", "false" or "error: ..."
  pass_result?: string; // what the step's pass_when gave
}

// The model server's journal saved for a job's window. The file is on the test machine; the record
// holds numbers, times and a path relative to the job's directory. until is empty while the job runs.
export interface ServerJournal {
  path: string;
  since: string;
  until: string;
  load_in_window: boolean;
  bytes: number;
  truncated: boolean;
  error?: string;
}

// Why a pending job with a start_when has not started: its expression was false (no error), or it could not be evaluated.
export interface StartWait {
  since: string;
  error?: string;
}

// A job of a start_after list and its state; latest is the newest attempt when the job was requeued.
export interface Dependency {
  id: string;
  state: string;
  latest?: string;
}

export interface JobDetail {
  warnings?: string[];
  start_wait?: StartWait;
  dependencies?: Dependency[];
  dependency_wait?: string;
  pause_pending?: PausePending;
  hold?: string; // why the pending job waits for memory, a quiet job or the builds
  id: string;
  owner: string;
  priority: number;
  attempt: number;
  retry_of?: string;
  state: string;
  error?: string;
  cancel_requested?: boolean;
  waiting_for?: string;
  waiting_since?: string;
  submitted_at: string;
  started_at?: string;
  finished_at?: string;
  spec: Record<string, unknown>;
  run: {
    server_sha?: string;
    restarted: boolean;
    image_id?: string;
    image_rebuilt?: boolean;
    engine?: string;
    engine_image?: string;
    server_flags?: string;
    engine_mounts?: EngineMount[];
    engine_config?: EngineConfigFile; // for an engine that reads a config file: the file it was given
    engine_container?: string; // the container the engine ran in
    engine_stop?: string; // how it stopped: "clean", "stopped", "forced" or "failed"
    served_models?: string[];
    served_models_note?: string;
    server_stopped?: boolean;
    stopped_companions?: string[];
    configured?: string;
    props?: Record<string, unknown>;
    steps?: StepResult[];
    journal?: { counts: Record<string, number> | null; byte_capacity: number; error?: string };
    server_journal?: ServerJournal;
    results?: string;
    resumes?: number;
    yields?: number;
    error_detail?: string; // why the job ended with its error, where the code alone does not say it
    ran_seconds?: number; // the job's running time: its install and steps, not paused or waiting time
    pause?: { mode: string; server: string; at: string; step: string; yield_reason?: string; yield_exit?: number; waiting_for?: string; waiting_since?: string; wait_failed?: string; wait_failed_at?: string };
    resource_waits?: ResourceWait[];
    worker?: WorkerRun;
    staging?: Staging; // set while the job's models are prepared (retired and staged) before its server starts
    moves?: ModelMove[]; // the models moved for this job
    build?: BuildRun; // a build job's workspace, commit and artifacts
    cluster?: ClusterRun; // on a cluster head: where the placed job runs, or why it waits
    hold?: ClusterHold; // a cluster job: its holds on the members
  };
  spans: { step: string; name: string; data: unknown }[];
}

// A mount of an engine's container: the source is a directory under the models root ("" is the root itself). All of them are read-only.
export interface EngineMount {
  source: string;
  target: string;
  read_only: boolean;
}

// A container of an engine that no job owned and the queue removed.
export interface ContainerSweep {
  container: string;
  engine?: string;
  job?: string;
  how: string; // "stopped" (podman stop ended it) or "forced" (podman rm -f)
  at: string;
}

// An engine the daemon is configured for, as the job format describes it.
export interface EngineInfo {
  name: string;
  image_name: string;
  params: "flags" | "env" | "config_file";
  config_file?: { container_path: string; format: string; allowed_config?: Record<string, string>; config_path_keys?: string[] };
  allowed_flags?: string[];
  model_flags?: string[];
  flag_ranges?: Record<string, [number, number]>;
  allowed_env?: Record<string, string>; // variable -> its rule in words
  forbidden_env?: string[];
  env_path_vars?: string[];
  models_mount: "root" | "job_dir";
  extra_mounts?: EngineMount[]; // the source is relative to the job's models_dir
}

// The last check of an engine state, and an engine state as the daemon lists it.
export interface EngineVerify {
  at: string;
  ok: boolean;
  problems?: string[];
}

export interface EngineStateView {
  name: string;
  description: string;
  server: ServerSpec;
  hash: string;
  created_at: string;
  updated_at: string;
  verify?: EngineVerify; // absent: not checked since it changed
  engine_configured: boolean;
  image?: string;
  pending_jobs: number;
}

// What a job gets from an engine state with some overrides, and what is wrong with it.
export interface EngineStateResolved {
  name: string;
  hash: string;
  overrides?: Record<string, unknown>;
  server?: ServerSpec;
  render?: { image: string; command?: string[] };
  problems?: string[];
  warnings?: string[];
}

// What a job records of the engine state it was made from.
export interface EngineStateRef {
  name: string;
  hash: string;
  overrides?: Record<string, unknown>;
}

// The rendered config file of a job on an engine that reads one: where it is in the container, its
// format, the sha256 of the text, and the text.
export interface EngineConfigFile {
  path: string;
  format: string;
  sha256: string;
  text: string;
}

export interface RenderResult {
  unit: string;
  diff: string;
  sha256: string;
  baseline_sha256: string;
  stopped_companions?: string[];
  // a job on an engine has no unit: these say what runs instead
  engine?: string;
  image?: string;
  command?: string[];
  mounts?: EngineMount[];
  config_file?: EngineConfigFile;
}

export const imageRef = (spec: ServerSpec | undefined) => (spec && typeof spec === "object" && spec.image_tag ? (spec.image_name ? `${spec.image_name}:${spec.image_tag}` : spec.image_tag) : "");

export interface DryRun {
  valid: boolean;
  render?: RenderResult;
  render_error?: string;
  index: number;
  pending: number;
  after?: string;
  before?: string;
  restart_before: boolean;
  id_taken: boolean;
  image_absent?: boolean;
  warnings?: string[];
}

export class ApiError extends Error {
  problems: string[];
  status: number;
  constructor(message: string, problems: string[] = [], status = 0) {
    super(message);
    this.problems = problems;
    this.status = status;
  }
}

async function call<T>(method: string, path: string, body?: string, signal?: AbortSignal, own = false): Promise<T> {
  let resp: Response;
  try {
    resp = await fetch(own ? apiHref(path) : at(path), { method, body, signal, headers: body === undefined ? {} : { "Content-Type": "application/json" } });
  } catch {
    throw new ApiError("The daemon cannot be reached.");
  }
  const text = await resp.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    /* not JSON */
  }
  if (!resp.ok) {
    const problems = Array.isArray(data?.errors) ? data.errors.map((e: any) => String(e.message ?? "")).filter(Boolean) : [];
    throw new ApiError(String(data?.detail ?? data?.title ?? `The daemon answered ${resp.status}.`), problems, resp.status);
  }
  return data as T;
}

// The output endpoints (outputs.serve): text, with where it lies in the headers.
export interface OutputEntry {
  name: string;
  kind: "file" | "dir" | "link" | "other";
  size?: number;
  modified: string;
}

export interface OutputListing {
  path: string;
  kind: "dir" | "file";
  entry?: OutputEntry;
  entries: OutputEntry[];
  truncated: boolean;
}

export interface TextRead {
  text: string;
  size: number;
  offset: number;
  next: number;
  truncated: boolean;
}

async function failure(resp: Response): Promise<ApiError> {
  let data: any = null;
  try {
    data = JSON.parse(await resp.text());
  } catch {
    /* not JSON */
  }
  return new ApiError(String(data?.detail ?? data?.title ?? `The daemon answered ${resp.status}.`), [], resp.status);
}

async function textCall(path: string): Promise<TextRead> {
  let resp: Response;
  try {
    resp = await fetch(at(path));
  } catch {
    throw new ApiError("The daemon cannot be reached.");
  }
  if (!resp.ok) throw await failure(resp);
  const num = (h: string) => Number(resp.headers.get(h) ?? 0);
  return { text: await resp.text(), size: num("X-Output-Size"), offset: num("X-Output-Offset"), next: num("X-Output-Next"), truncated: resp.headers.get("X-Output-Truncated") === "true" };
}

// GET /v1/usage: the machine-hours report. All times are seconds; a lane's wall_s is its
// capacity (the period's length up to now, times its slots).
export interface UsageLaneStat {
  machine: string;
  lane: string; // "main" or "background"
  slots: number;
  wall_s: number;
  busy_s: number;
  paused_hold_s: number;
  wait_resource_s: number;
  idle_s: number;
  idle_by_reason: Record<string, number>;
  down_s: number;
  unrecorded_s: number;
  approx_busy_s: number;
  approx_idle_s: number;
  approx_down_s: number;
  utilization: number | null; // busy over wall_s
  utilization_active: number | null; // busy over busy plus idle
}

export interface UsageEnergy {
  machine: string;
  wh: number | null;
  partial: boolean;
}

export interface UsagePeriod {
  start: string; // local dates, inclusive
  end: string;
  lanes: UsageLaneStat[];
  energy?: UsageEnergy[];
}

export interface UsageGroup {
  name: string;
  busy_s: number;
  main_s: number;
  background_s: number;
  approx_s: number;
  energy_wh: number | null;
  energy_partial: boolean;
  energy_unknown_s: number;
}

export interface UsageSummary {
  timezone: string;
  from: string; // local times
  to: string;
  now: string;
  machines: string[];
  days: UsagePeriod[];
  weeks: UsagePeriod[];
  total: UsageLaneStat[];
  energy?: UsageEnergy[];
  by_owner: UsageGroup[];
  by_kind: UsageGroup[];
}

// One interval of the ledger, as GET /v1/usage/intervals gives it.
export interface UsageInterval {
  id: number;
  machine: string;
  lane: string;
  slot: number;
  class: string; // "busy", "idle" or "down"
  kind: string;
  job_id: string;
  owner: string;
  start_local: string;
  end_local: string;
  seconds: number | null;
  open: boolean;
  source: string;
  approx: boolean;
  approx_reason: string;
}

const job = (id: string) => "/v1/jobs/" + encodeURIComponent(id);

function usageQuery(from: string, to: string, machine: string, extra: Record<string, string> = {}): string {
  const q = new URLSearchParams(extra);
  if (from) q.set("from", from);
  if (to) q.set("to", to);
  if (machine) q.set("machine", machine);
  const s = q.toString();
  return s ? "?" + s : "";
}

// followLog streams a step's log: onText gets each piece as it arrives. It resolves when the
// daemon ends the stream (the step is over and the log read, or the log was idle) or the signal aborts.
async function followLog(id: string, step: string, tail: number, onText: (t: string) => void, signal: AbortSignal): Promise<void> {
  let resp: Response;
  try {
    resp = await fetch(at(`${job(id)}/steps/${encodeURIComponent(step)}/log?follow=1&tail=${tail}`), { signal });
  } catch (e) {
    if (signal.aborted) return;
    throw new ApiError("The daemon cannot be reached.");
  }
  if (!resp.ok) throw await failure(resp);
  const reader = resp.body!.getReader();
  const dec = new TextDecoder();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      onText(dec.decode(value, { stream: true }));
    }
  } catch (e) {
    if (!signal.aborted) throw new ApiError("The stream was cut.");
  }
}

// GET /v1/peers: this daemon's peers with their health. self is this machine's name.
export interface PeerRow {
  name: string;
  health: string; // "up" or "down: reason"
  machine?: string; // machine.name as the peer reports it
  labels?: Record<string, string>; // the peer's machine.labels laid over the ones the peer entry gives
  queue?: string; // idle, running, paused or halted
  version?: string;
  job?: string;
  pending: number;
  reserved_for?: string;
  builds?: number; // builds that run now
  memory?: MemoryClaims; // what is claimed of the peer's memory
}
export interface PeerList {
  self: string;
  allow_write: boolean;
  peers: PeerRow[];
}

export interface NodeTaint {
  key: string;
  value?: string;
  effect: string;
}

export interface NodeScheduleState {
  name: string;
  cordoned?: boolean;
  draining?: boolean;
  ephemeral?: boolean;
  taints?: NodeTaint[];
}

export interface LendStatus {
  mode: string;
  nexus_memory_gib?: number;
  nexus_cores?: number;
  borrowed_preemptible_gib?: number;
  evicted_job_ids?: string[];
}

export interface ConsensusStatus {
  enabled: boolean;
  term?: number;
  leader?: boolean;
  leader_id?: string;
  commit_index?: number;
  holding_vip?: boolean;
  vip_cidr?: string;
}

export interface NodeStatusSnapshot {
  name: string;
  schedule: NodeScheduleState;
  lend?: LendStatus;
  consensus: ConsensusStatus;
  rdma_ports?: { ibdev: string; port: number; state: string; link_layer?: string }[];
  active_gangs?: string[];
}

export interface NFSMountStatus {
  name: string;
  mount_point: string;
  mounted: boolean;
  active_transport?: string;
  source?: string;
  options?: string;
  error?: string;
}

export interface VMItem {
  id: string;
  node_id?: string;
  owner?: string;
  name: string;
  tags: string[];
  state: string;
  image: string;
  runtime: string;
  ip: string;
  gateway: string;
  network_id?: string;
  root_size?: string;
  restart_policy?: string;
  restart_strategy?: string;
  init?: boolean;
  // held: nothing starts or resumes the VM until its hold is released (hold or interrupt).
  held?: boolean;
  // hold_generation: incremented by each hold; a release names it. hold_reason / held_by describe the current hold.
  hold_generation?: number;
  hold_reason?: string;
  held_by?: string;
  // runs_as: the identity that runs inside the VM, empty = not known.
  runs_as?: string;
  created_at: string;
}

export interface CreateVMInput {
  name: string;
  image?: string;
  runtime?: string;
  network_id?: string;
  root_size?: string;
  restart_policy?: string;
  restart_strategy?: string;
  init?: boolean;
  tags?: string[];
}

export interface VMSnapshotItem {
  id: string;
  vm_id: string;
  name: string;
  created_at: string;
}

export interface DriveItem {
  id: string;
  node_id?: string;
  name: string;
  size_bytes: number;
  mount_path: string;
  /** Set only when the drive has exactly one attachment. */
  vm_id?: string;
  read_only?: boolean;
  /** Every VM the drive is attached to: any number read-only plus at most one writable. */
  attachments?: DriveAttachmentItem[];
  created_at: string;
  owner?: string;
  tags?: string[];
  /** Live drive snapshots of this drive. */
  snapshot_count?: number;
  /** How much the drive's snapshots may hold beyond its size. */
  snapshot_space_bytes?: number;
  /** Writes to the drive fail until an admin raises the snapshot space or deletes snapshots. */
  snapshot_space_full?: boolean;
}

/** A read-only snapshot of one drive; it outlives the drive. */
export interface DriveSnapshotItem {
  id: string;
  drive_id: string;
  drive_name: string;
  drive_deleted?: boolean;
  node_id?: string;
  owner?: string;
  tags?: string[];
  size_bytes: number;
  name: string;
  /** manual, scheduled, pre-rollback, pre-offload or pre-delete */
  kind: string;
  schedule_id?: string;
  created_at: string;
  created_by: string;
  /** Absent: never expires. */
  expires_at?: string;
  exclusive_bytes: number;
  deleted_at?: string;
  deleted_by?: string;
  delete_reason?: string;
}

/** A snapshot schedule: fixed UTC run times, retention per drive. */
export interface DriveScheduleItem {
  id: string;
  name: string;
  drive_id?: string;
  owner?: string;
  tags?: string[];
  all?: boolean;
  interval: string;
  offset: string;
  keep: number;
  max_age?: string;
  /** 0 means the drive's size. */
  snapshot_space_bytes: number;
  enabled: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
  last_run_at?: string;
  last_error?: string;
  next_run_at?: string;
}

export interface DriveScheduleRequest {
  name?: string;
  drive?: string;
  owner?: string;
  tags?: string[];
  all?: boolean;
  interval?: string;
  offset?: string;
  keep?: number;
  max_age?: string;
  snapshot_space_bytes?: number;
  enabled?: boolean;
}

/** Whether a schedule's selector covers a drive (by ID, owner, one of its tags, or every drive). */
export function scheduleCoversDrive(sc: DriveScheduleItem, d: Pick<DriveItem, "id" | "owner" | "tags">): boolean {
  if (sc.all) return true;
  if (sc.drive_id) return sc.drive_id === d.id;
  if (sc.owner && sc.owner === d.owner) return true;
  return (sc.tags ?? []).some((t) => (d.tags ?? []).includes(t));
}

export interface DriveAttachmentItem {
  vm_id: string;
  read_only: boolean;
}

/** The drive's attachments, also from a daemon that only sends vm_id. */
export function driveAttachments(d: DriveItem): DriveAttachmentItem[] {
  if (d.attachments) return d.attachments;
  return d.vm_id ? [{ vm_id: d.vm_id, read_only: Boolean(d.read_only) }] : [];
}

export interface FirewallRuleItem {
  id?: string;
  direction: "ingress" | "egress";
  action: "allow" | "deny";
  protocol: "any" | "tcp" | "udp" | "icmp";
  port?: number;
  port_end?: number;
  cidr?: string;
  target_net_id?: string;
  priority?: number;
  description?: string;
}

export interface VirtualNetworkItem {
  id: string;
  node_id?: string;
  name: string;
  cidr: string;
  gateway: string;
  bridge_name: string;
  isolation: "none" | "vpc" | "strict";
  vpn_expose: boolean;
  firewall_rules: FirewallRuleItem[];
  created_at: string;
}

export interface VPNStatusItem {
  provider: string;
  connected: boolean;
  interface?: string;
  node_ip?: string;
  advertised_routes?: string[];
  detail?: string;
}

export interface ClusterNodeRecord {
  id: string;
  raft_id?: number;
  addr?: string;
  role: "voter" | "witness" | "non_voter";
  ephemeral?: boolean;
  labels?: Record<string, string>;
  taints?: string[];
  cordoned?: boolean;
  draining?: boolean;
  updated_at?: number;
}

export interface MemoryTelemetry {
  total_gib: number;
  available_gib: number;
  used_gib: number;
  swap_total_gib: number;
  swap_free_gib: number;
}

export interface FilesystemTelemetry {
  name: string;
  path: string;
  fstype: string;
  total_gib: number;
  free_gib: number;
  avail_gib: number;
  used_pct: number;
}

export interface HostTelemetry {
  node: string;
  timestamp: string;
  uptime_seconds: number;
  load_avg: [number, number, number];
  memory: MemoryTelemetry;
  filesystems: FilesystemTelemetry[];
}

export interface AuthMe {
  authenticated: boolean;
  subject?: string;
  email?: string;
  can_console: boolean;
  is_admin: boolean;
  /** The caller holds drive:snapshot-admin for some drives. */
  can_snapshot_admin?: boolean;
  /** The caller may reassign a stopped VM's owner ("*" or node:admin). */
  can_set_vm_owner?: boolean;
}

/** One share of GET /v1/host-shares. */
export interface HostShareItem {
  name: string;
  container_path: string;
  writable: boolean;
  /** The caller may attach the share, or only its attachable_subpaths when there are any. */
  attachable: boolean;
  attachable_subpaths?: string[];
}

/** GET /v1/storage/usage (workfort.common.v1.StorageUsage): a count of bytes is a string, absent when unknown. */
export interface StorageUsage {
  incomplete?: boolean;
  incomplete_reason?: string;
  buckets?: { kind: string; id: string; name?: string; live_bytes?: string }[];
  next_page_token?: string;
}

export interface ClusterStateSnapshot {
  nodes?: ClusterNodeRecord[];
  vms?: { id: string; node_id: string; name: string; state: string; ip?: string; network_id?: string }[];
  drives?: { id: string; node_id: string; name: string; size_bytes: number; mount_path?: string; vm_id?: string }[];
  networks?: { id: string; node_id: string; name: string; cidr: string; bridge_name: string; isolation: string; vpn_expose?: boolean }[];
}

export const api = {
  peers: () => call<PeerList>("GET", "/v1/peers", undefined, undefined, true),
  ownQueue: () => call<QueueState>("GET", "/v1/queue", undefined, undefined, true),
  ownTelemetry: () => call<HostTelemetry>("GET", "/v1/node/telemetry", undefined, undefined, true),
  ownVMs: () => call<VMItem[]>("GET", "/v1/vms", undefined, undefined, true),
  peerQueue: (name: string) => call<QueueState>("GET", `/v1/peers/${encodeURIComponent(name)}/v1/queue`, undefined, undefined, true),
  peerTelemetry: (name: string) => call<HostTelemetry>("GET", `/v1/peers/${encodeURIComponent(name)}/v1/node/telemetry`, undefined, undefined, true),
  peerVMs: (name: string) => call<VMItem[]>("GET", `/v1/peers/${encodeURIComponent(name)}/v1/vms`, undefined, undefined, true),
  nodeTelemetry: () => call<HostTelemetry>("GET", "/v1/node/telemetry"),
  stepLog: (id: string, step: string, tail: number) => textCall(`${job(id)}/steps/${encodeURIComponent(step)}/log?tail=${tail}`),
  followLog,
  files: (id: string, path: string) => call<OutputListing>("GET", `${job(id)}/files?path=${encodeURIComponent(path)}`),
  fileRead: (id: string, path: string, o: { tail?: number; decompress?: boolean } = {}) =>
    textCall(`${job(id)}/files/content?path=${encodeURIComponent(path)}${o.tail ? "&tail=" + o.tail : ""}${o.decompress ? "&decompress=1" : ""}`),
  artifactUrl: (id: string, name: string) => at(`${job(id)}/artifacts/content?name=${encodeURIComponent(name)}`),
  fileRawUrl: (id: string, path: string) => at(`${job(id)}/files/content?raw=1&path=${encodeURIComponent(path)}`),
  engineLog: (id: string, tail: number) => textCall(`${job(id)}/engine-log?tail=${tail}`),
  queue: () => call<QueueState>("GET", "/v1/queue"),
  order: () => call<{ jobs: QueueEntry[] }>("GET", "/v1/queue/order"),
  active: () => call<{ jobs: JobSummary[] }>("GET", "/v1/jobs?state=installing,running,collecting,restoring,paused&limit=200"),
  finished: (limit: number) => call<{ jobs: JobSummary[]; total: number }>("GET", `/v1/jobs?state=done,failed,cancelled&limit=${limit}`),
  states: (limit: number, offset: number) => call<StateList>("GET", `/v1/states?limit=${limit}&offset=${offset}`),
  state: (name: string) => call<StateDetail>("GET", "/v1/states/" + encodeURIComponent(name)),
  setState: (name: string, doc: string) => call<{ state: StateView; created: boolean; restarts_now: boolean }>("PUT", `/v1/states/${encodeURIComponent(name)}?by=page`, doc),
  removeState: (name: string) => call<{ removed: string }>("DELETE", `/v1/states/${encodeURIComponent(name)}?by=page`),
  applyState: (name: string, whenIdle: boolean) =>
    call<{ state: string; applying: boolean; when_idle: boolean; restarts: boolean }>("POST", `/v1/state/apply?name=${encodeURIComponent(name)}&when_idle=${whenIdle}&by=page`),
  defaultState: (name: string) => call<{ default: string; restarts_now: boolean; applied?: string }>("POST", `/v1/state/default?name=${encodeURIComponent(name)}&by=page`),
  stateChanges: (limit: number) => call<{ changes: StateChange[] }>("GET", `/v1/state/changes?limit=${limit}`),
  changes: (since: number, signal: AbortSignal) => call<{ seq: number; changed: boolean }>("GET", `/v1/changes?since=${since}&wait=25`, undefined, signal),
  job: (id: string) => call<JobDetail>("GET", job(id)),
  format: () => call<{ engines?: EngineInfo[]; tools?: Record<string, unknown>; kinds?: string[]; expressions?: Record<string, { name: string; doc: string }[]> }>("GET", "/v1/job-format"),
  engineStates: (limit: number, offset: number) => call<{ states: EngineStateView[]; total: number }>("GET", `/v1/engine-states?limit=${limit}&offset=${offset}`),
  setEngineState: (name: string, doc: string) => call<{ state: EngineStateView; created: boolean }>("PUT", `/v1/engine-states/${encodeURIComponent(name)}`, doc),
  removeEngineState: (name: string) => call<{ removed: string }>("DELETE", `/v1/engine-states/${encodeURIComponent(name)}`),
  verifyEngineState: (name: string) => call<EngineStateView>("POST", `/v1/engine-states/${encodeURIComponent(name)}/verify`),
  resolveEngineState: (name: string, overrides: Record<string, unknown>) =>
    call<EngineStateResolved>("POST", `/v1/engine-states/${encodeURIComponent(name)}/resolve`, JSON.stringify(overrides)),
  renderJob: (id: string) => call<RenderResult>("GET", job(id) + "/render"),
  cancel: (id: string) => call<JobDetail>("POST", job(id) + "/cancel"),
  requeue: (id: string) => call<JobDetail>("POST", job(id) + "/requeue"),
  move: (id: string, to: string, ref?: string) => call<JobDetail>("POST", job(id) + "/move", JSON.stringify({ to, ref })),
  priority: (id: string, priority: number) => call<JobDetail>("PUT", job(id) + "/priority", JSON.stringify({ priority })),
  pauseJob: (id: string, now: boolean, server: string) => call<PauseResult>("POST", `${job(id)}/pause?now=${now}&server=${server}`),
  resources: () => call<ResourceStatus[]>("GET", "/v1/resources"),
  resumeJob: (id: string) => call<ResumeResult>("POST", job(id) + "/resume"),
  pause: () => call<QueueState>("POST", "/v1/queue/pause"),
  resume: () => call<QueueState>("POST", "/v1/queue/resume"),
  reserve: (req: ReserveRequest) => call<{ reservation: Reservation }>("POST", "/v1/queue/reservation", JSON.stringify(req)),
  unreserve: () => call<{ ended: Reservation }>("DELETE", "/v1/queue/reservation"),
  disk: () => call<DiskStatus>("GET", "/v1/disk"),
  usage: (from: string, to: string, machine: string) => call<UsageSummary>("GET", "/v1/usage" + usageQuery(from, to, machine)),
  usageIdle: (from: string, to: string, machine: string) =>
    call<{ intervals: UsageInterval[] }>("GET", "/v1/usage/intervals" + usageQuery(from, to, machine, { lane: "main" })),
  usageCSV: (from: string, to: string, machine: string) => at("/v1/usage" + usageQuery(from, to, machine, { format: "csv" })),
  usageIntervalsCSV: (from: string, to: string, machine: string) => at("/v1/usage/intervals" + usageQuery(from, to, machine, { format: "csv" })),
  rescanDisk: () => call<DiskStatus>("POST", "/v1/disk/scan"),
  unhalt: () => call<QueueState & { message?: string }>("POST", "/v1/queue/unhalt"),
  validate: (doc: string) => call<{ valid: boolean; warnings?: string[] }>("POST", "/v1/jobs/validate", doc),
  dryRun: (doc: string) => call<DryRun>("POST", "/v1/jobs?dry_run=true", doc),
  submit: (doc: string) => call<JobDetail>("POST", "/v1/jobs", doc),
  nodeStatus: () => call<NodeStatusSnapshot>("GET", "/v1/node/status"),
  nodeLend: () => call<LendStatus>("POST", "/v1/node/lend"),
  nodeReclaim: () => call<LendStatus>("POST", "/v1/node/reclaim"),
  nodeCordon: (cordoned: boolean) => call<NodeScheduleState>("POST", "/v1/node/cordon", JSON.stringify({ cordoned })),
  nodeDrain: () => call<unknown>("POST", "/v1/node/drain", "{}"),
  consensus: () => call<ConsensusStatus>("GET", "/v1/cluster/consensus"),
  clusterState: () => call<ClusterStateSnapshot>("GET", "/v1/cluster/state"),
  addClusterMember: (req: { id: string; addr: string; role: string }) =>
    call<{ members: unknown[] }>("POST", "/v1/cluster/members", JSON.stringify(req)),
  removeClusterMember: (id: string) =>
    call<{ members: unknown[] }>("DELETE", `/v1/cluster/members/${encodeURIComponent(id)}`),
  nfsStatus: () => call<{ mounts: NFSMountStatus[] }>("GET", "/v1/storage/nfs"),
  nfsMount: (name: string) => call<{ mounts: NFSMountStatus[] }>("POST", "/v1/storage/nfs/mount", JSON.stringify({ name })),
  nfsUnmount: (name: string) => call<unknown>("POST", "/v1/storage/nfs/unmount", JSON.stringify({ name })),
  vms: () => call<VMItem[]>("GET", "/v1/vms"),
  createVM: (req: CreateVMInput) => call<VMItem>("POST", "/v1/vms", JSON.stringify(req)),
  startVM: (id: string) => call<unknown>("POST", `/v1/vms/${encodeURIComponent(id)}/start`),
  stopVM: (id: string) => call<unknown>("POST", `/v1/vms/${encodeURIComponent(id)}/stop`),
  // interruptVM holds the VM and pauses it if it is running; resumeVM is refused while it is held.
  interruptVM: (id: string) => call<VMItem>("POST", `/v1/vms/${encodeURIComponent(id)}/interrupt`),
  resumeVM: (id: string) => call<VMItem>("POST", `/v1/vms/${encodeURIComponent(id)}/resume`),
  // releaseVM ends the hold of generation gen: a paused VM is stopped (a fresh launch next time), unless resume,
  // which thaws it and continues the interrupted command.
  releaseVM: (id: string, gen: number, resume = false) =>
    call<VMItem>(
      "DELETE",
      `/v1/vms/${encodeURIComponent(id)}/hold?generation=${gen}${resume ? "&resume=true" : ""}`,
    ),
  deleteVM: (id: string) => call<unknown>("DELETE", `/v1/vms/${encodeURIComponent(id)}`),
  // setVMOwner is refused (409) unless expected is the VM's owner, "" for none.
  setVMOwner: (id: string, owner: string, expected: string) =>
    call<VMItem>("PUT", `/v1/vms/${encodeURIComponent(id)}/owner`, JSON.stringify({ owner, expected_owner: expected })),
  hostShares: () => call<HostShareItem[] | null>("GET", "/v1/host-shares"),
  // storageUsage reads every page of the buckets the caller may see.
  storageUsage: async () => {
    const page = (token: string) =>
      call<StorageUsage>("GET", `/v1/storage/usage?page_size=500${token ? `&page_token=${encodeURIComponent(token)}` : ""}`);
    const all = await page("");
    const buckets = [...(all.buckets ?? [])];
    for (let token = all.next_page_token; token; ) {
      const next = await page(token);
      buckets.push(...(next.buckets ?? []));
      token = next.next_page_token;
    }
    return { ...all, buckets };
  },
  vmSnapshots: (vmId: string) => call<VMSnapshotItem[]>("GET", `/v1/vms/${encodeURIComponent(vmId)}/snapshots`),
  createVMSnapshot: (vmId: string, name: string) =>
    call<VMSnapshotItem>("POST", `/v1/vms/${encodeURIComponent(vmId)}/snapshots`, JSON.stringify({ name })),
  restoreVMSnapshot: (vmId: string, snap: string) =>
    call<unknown>("POST", `/v1/vms/${encodeURIComponent(vmId)}/snapshots/${encodeURIComponent(snap)}/restore`),
  deleteVMSnapshot: (vmId: string, snap: string) =>
    call<unknown>("DELETE", `/v1/vms/${encodeURIComponent(vmId)}/snapshots/${encodeURIComponent(snap)}`),
  drives: () => call<DriveItem[]>("GET", "/v1/drives"),
  createDrive: (req: { name: string; size: string; mount_path: string }) =>
    call<DriveItem>("POST", "/v1/drives", JSON.stringify(req)),
  deleteDrive: (id: string) => call<unknown>("DELETE", `/v1/drives/${encodeURIComponent(id)}`),
  attachDrive: (id: string, vmId: string, readOnly = false) =>
    call<unknown>(
      "POST",
      `/v1/drives/${encodeURIComponent(id)}/attach`,
      JSON.stringify(readOnly ? { vm_id: vmId, read_only: true } : { vm_id: vmId }),
    ),
  resizeDrive: (id: string, newSize: string) =>
    call<DriveItem>("POST", `/v1/drives/${encodeURIComponent(id)}/resize`, JSON.stringify({ size: newSize })),
  detachDrive: (id: string, vmId?: string) =>
    call<unknown>(
      "POST",
      `/v1/drives/${encodeURIComponent(id)}/detach${vmId ? `?vm_id=${encodeURIComponent(vmId)}` : ""}`,
    ),
  cloneDrive: (req: { source_volume_ref: string; name: string; mount_path?: string }) =>
    call<DriveItem>("POST", "/v1/drives/clone", JSON.stringify(req)),
  driveSnapshots: (drive: string, deleted = false) =>
    call<DriveSnapshotItem[]>(
      "GET",
      `/v1/drive-snapshots?drive=${encodeURIComponent(drive)}${deleted ? "&deleted=true" : ""}`,
    ),
  createDriveSnapshot: (req: { drive: string; name?: string; expires_in?: string }) =>
    call<DriveSnapshotItem>("POST", "/v1/drive-snapshots", JSON.stringify(req)),
  restoreDriveSnapshot: (id: string, req: { name: string; mount_path?: string }) =>
    call<DriveItem>("POST", `/v1/drive-snapshots/${encodeURIComponent(id)}/restore`, JSON.stringify(req)),
  rollbackDriveSnapshot: (id: string) =>
    call<{ drive: DriveItem; pre_rollback_snapshot: DriveSnapshotItem }>(
      "POST",
      `/v1/drive-snapshots/${encodeURIComponent(id)}/rollback`,
    ),
  setDriveSnapshotExpiry: (id: string, expiresAt: string) =>
    call<DriveSnapshotItem>("PATCH", `/v1/drive-snapshots/${encodeURIComponent(id)}`, JSON.stringify({ expires_at: expiresAt })),
  deleteDriveSnapshot: (id: string) => call<unknown>("DELETE", `/v1/drive-snapshots/${encodeURIComponent(id)}`),
  driveSchedules: () => call<DriveScheduleItem[]>("GET", "/v1/drive-snapshot-schedules"),
  createDriveSchedule: (req: DriveScheduleRequest) =>
    call<DriveScheduleItem>("POST", "/v1/drive-snapshot-schedules", JSON.stringify(req)),
  updateDriveSchedule: (id: string, req: DriveScheduleRequest) =>
    call<DriveScheduleItem>("PATCH", `/v1/drive-snapshot-schedules/${encodeURIComponent(id)}`, JSON.stringify(req)),
  deleteDriveSchedule: (id: string, deleteSnapshots = false) =>
    call<unknown>(
      "DELETE",
      `/v1/drive-snapshot-schedules/${encodeURIComponent(id)}?snapshots=${deleteSnapshots ? "delete" : "keep"}`,
    ),
  setDriveSnapshotSpace: (drive: string, bytes: number) =>
    call<DriveItem>("PUT", `/v1/drives/${encodeURIComponent(drive)}/snapshot-space`, JSON.stringify({ bytes })),
  networks: () => call<VirtualNetworkItem[]>("GET", "/v1/networks"),
  createNetwork: (req: { name: string; cidr: string; bridge_name?: string; isolation?: string; vpn_expose?: boolean }) =>
    call<VirtualNetworkItem>("POST", "/v1/networks", JSON.stringify(req)),
  updateNetworkPolicy: (id: string, req: { isolation: string; vpn_expose: boolean; firewall_rules: FirewallRuleItem[] }) =>
    call<VirtualNetworkItem>("PUT", `/v1/networks/${encodeURIComponent(id)}/policy`, JSON.stringify(req)),
  deleteNetwork: (id: string) => call<unknown>("DELETE", `/v1/networks/${encodeURIComponent(id)}`),
  resetNetwork: () => call<unknown>("POST", "/v1/network/reset"),
  vpnStatus: () => call<VPNStatusItem>("GET", "/v1/vpn/status"),
  authMe: () => call<AuthMe>("GET", "/v1/auth/me", undefined, undefined, true),
};

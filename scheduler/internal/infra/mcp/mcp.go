// Package mcp is the MCP adapter: the same job service as the REST API, as tools an agent
// can call. Handlers hold no rules of their own.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

const rules = " Rules: steps may only use the allowlisted tools (see job_format); the server variant is a set of edits to the baseline unit (image_tag, flags, volumes), never a whole unit file; results hold numbers, booleans and short ids only, never free text from experiment output (the output tools job_log, job_files and job_file_read are the one exception, and answer only when the daemon's outputs.serve is on)."

// NewHandler builds the MCP server over the job service. The caller mounts it at /mcp and
// calls Shutdown during graceful shutdown.
func NewHandler(svc *service.Service, version string) *server.StreamableHTTPServer {
	return NewHandlerWithExtras(svc, version)
}

// NewHandlerWithExtras builds the MCP server over the job service and invokes any additional
// tool registrars on the same single MCPServer instance.
func NewHandlerWithExtras(svc *service.Service, version string, extras ...func(*server.MCPServer)) *server.StreamableHTTPServer {
	s := server.NewMCPServer("nexus", version, server.WithToolCapabilities(false),
		server.WithInstructions("nexus queues inference experiments for a test machine. Call job_format first to learn the job document, job_validate or job_render to check a job, job_submit to queue it (dry_run true to see where it would land), then queue_wait and job_get to follow it. One job runs at a time, highest priority first."))

	jobArg := mcp.WithObject("job", mcp.Required(), mcp.Description("The job document (a JSON object). job_format describes its fields. A job on an engine may name a stored engine state in its server block, {\"engine_state\": NAME, ...overrides}; job_format lists them (engine_states)."))
	idArg := mcp.WithString("id", mcp.Required(), mcp.Description("The job id"))

	s.AddTool(mcp.NewTool("job_format",
		mcp.WithDescription("Describe the job document so you can write a valid job: every field, the allowlisted tools with their subcommands, the flags the queue adds itself (a job may not pass them), forbidden and restricted flags, the server flags a job may not change, the allowed volume directories, guard defaults, the priority range and the job states. Returns one JSON object. Call this before writing a job."+rules),
	), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return result(svc.Describe(ctx), nil)
	})

	s.AddTool(mcp.NewTool("job_validate",
		mcp.WithDescription("Check a job document without queueing it. Returns {valid:true, job:<the job with defaults filled in>}, or an error listing every problem found."+rules),
		jobArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		spec, err := svc.Validate(ctx, jobBytes(req))
		out := map[string]any{"valid": true, "job": spec}
		if w := svc.Warnings(ctx, spec); len(w) > 0 {
			out["warnings"] = w
		}
		return result(out, err)
	})

	s.AddTool(mcp.NewTool("job_render",
		mcp.WithDescription("Show what a job's server variant would install: returns {unit:<the full unit text>, diff:<changed lines against the baseline, as -N:/+N: lines>, sha256, baseline_sha256}. Nothing is changed on the test machine. For server \"baseline\" the diff is empty. For a job on an engine (server {engine: NAME, ...}) there is no unit: the answer has engine, image, run_command (the whole container command: devices, ports, extra arguments, mounts, variables, the image and the command after it; the host's paths are written <models root> and <job dir>), command (the settings and command the engine runs with, no host path) and mounts (the read-only mounts, the source relative to the models root). An engine that reads its settings from a config file (params config_file, the job's server.config) also has config_file {path (in the container), format, sha256, text}: the merged settings as the file the engine is given; its sha256 is part of the variant's sha256."+rules),
		jobArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return result(svc.Render(ctx, jobBytes(req)))
	})

	s.AddTool(mcp.NewTool("job_submit",
		mcp.WithDescription("Check a job document and put it in the queue. On a cluster head, place: {} or {\"selector\": \"role=builder\"} puts the job in the cluster queue to be placed on a member, and place: {\"cluster\": true} makes it a cluster job that needs every member: the head drains the members (they finish what runs and start nothing new), holds them all, then runs it in its own main lane; place: {\"cluster\": true, \"machines\": N} needs N machines, the head included: the head holds only the N-1 members whose pairs with it carry the most (cluster.links: the sum of each pair's measured links), the others keep working, and the job waits, saying why, while no such set answers. A job may state start_after (a list of job ids that must be done before it runs; if one fails or is cancelled the job ends cancelled with error dependency_failed), start_when (a CEL expression the queue must find true before it takes the job) and, on a step, skip_when and pass_when (see job_format, expressions); each is type-checked here, and a configured validation rule may refuse the job. Returns the stored job (id, state \"pending\", priority, the job as stored). The runner takes the highest priority first (ties: a job moved by hand, then a job whose server configuration is already installed, then submit order), restarts the model server only when the configuration differs, runs the steps under a memory guard, and restores and verifies the baseline when the queue is empty. An id is never reused; leave it out to get one assigned. With dry_run true nothing is queued: the answer is {valid, job, render:{unit, diff, sha256, baseline_sha256} (or render_error), index (1 = it would run next), pending, after, before (its neighbours in the queue), restart_before (the model server would be restarted for it), id_taken}."+rules),
		jobArg,
		mcp.WithBoolean("dry_run", mcp.Description("Check and render only, and say where the job would land in the queue (default false)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if req.GetBool("dry_run", false) {
			return result(svc.DryRun(ctx, jobBytes(req)))
		}
		job, err := svc.Submit(ctx, jobBytes(req))
		if err != nil {
			return result(nil, err)
		}
		d, err := svc.Get(ctx, job.ID)
		if err == nil {
			d.Warnings = svc.Warnings(ctx, &job.Spec)
		}
		return result(d, err)
	})

	s.AddTool(mcp.NewTool("job_list",
		mcp.WithDescription("List jobs, shortest form: {jobs:[{id, owner, priority, state, error, kind (only when the job set its own usage kind), server, steps, steps_done, submitted_at, started_at, finished_at}], total, limit, offset}. Order: the job being worked on, then pending jobs in the order they will run, then finished jobs, newest first. States: pending, installing, running, collecting, restoring, done, failed, cancelled. A pending job that waits for its start_when has start_when and start_wait {since, error}. A job with start_after has start_after (the ids), dependencies [{id, state, latest (the newest attempt, when the job was requeued)}] and, while it is pending and a dependency is not done, dependency_wait (\"waiting for job X\")."),
		mcp.WithString("state", mcp.Description("Only these states, comma-separated (for example \"pending,running\")")),
		mcp.WithString("owner", mcp.Description("Only this owner's jobs")),
		mcp.WithString("lane", mcp.Description("Only one lane's jobs: main, background, build, or cluster (on a cluster head, the jobs it places on members, each with cluster: {lane, member, member_job, member_state (unknown while the member does not answer), waiting (why it is not placed yet), placements})")),
		mcp.WithNumber("limit", mcp.Description("Page size, 1 to 500 (default 100)")),
		mcp.WithNumber("offset", mcp.Description("Jobs to skip (default 0)")),
		mcp.WithArray("labels", mcp.Description("Only the jobs with every one of these labels: each \"k=v\" (the label k has the value v) or \"k\" (the job has the label k)"), mcp.WithStringItems()),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		sels, err := domain.ParseLabelSelectors(req.GetStringSlice("labels", nil))
		if err != nil {
			return result(nil, err)
		}
		states, err := service.ParseStates(strings.Split(req.GetString("state", ""), ","))
		if err != nil {
			return result(nil, err)
		}
		limit, offset := req.GetInt("limit", 100), req.GetInt("offset", 0)
		lane := req.GetString("lane", "")
		switch lane {
		case "", domain.LaneMain, domain.LaneBackground, domain.LaneBuild, domain.LaneCluster:
		default:
			return result(nil, &domain.ValidationError{Problems: []string{"lane: main, background, build or cluster"}})
		}
		jobs, total, err := svc.List(ctx, domain.JobFilter{States: states, Owner: req.GetString("owner", ""), Lane: lane, Labels: sels, Limit: limit, Offset: offset})
		if err != nil {
			return result(nil, err)
		}
		sum := make([]service.JobSummary, 0, len(jobs))
		for _, j := range jobs {
			sum = append(sum, service.Summarize(j))
		}
		return result(map[string]any{"jobs": sum, "total": total, "limit": limit, "offset": offset}, nil)
	})

	s.AddTool(mcp.NewTool("job_get",
		mcp.WithDescription("One job's status and results: state, priority, error code, times, the job as stored (spec), and run: server_sha, whether the server was restarted, the server's event=configured values and /props, each step's outcome and exit code, the journal counts (capture_refused and snapshot events by reason, byte_capacity lines), and the results directory on the queue's host. For a job on an engine, run also has engine, engine_image, server_flags (the engine's settings, no host path), engine_mounts (all read-only), engine_config ({path, format, sha256, text}: the config file the engine was given, for an engine that reads one) and served_models (the model ids the engine said it serves at /v1/models; served_models_note says why they could not be read). spans lists every finished measurement as numbers, booleans and short ids only. Step outcomes: ok, failed, guard (memory), guard_unreadable, timeout, cancelled, skipped, spawn_failed. While the job is active, progress says how far it is (see queue_status), and a step whose tool reports it has progress {done,total,unit}. While a graceful pause_job is pending (asked for, the job not yet paused), pause_pending says what it waits for: {mode, server, pause_requested_at, wait (unit: the unit in flight; step: the step, the tool reports no progress; tasks: the tool was asked to finish its running tasks; install), step, current_task (the unit id the tool reported, or the step name), current_task_started_at, done, total, unit, task_seconds_estimate (an estimate: the mean time of the units finished so far, only with two or more; the unit in flight may take far longer), force_after_seconds (wait tasks)}. It is absent once the job is paused or the pause was taken back; pause_job with now true stops at once. A job on two machines (its engine has a worker on a peer) has run.worker: {peer (a machine of this daemon's peers), lease (the id of the lease job on the peer: job_get it with machine set to the peer), holder (this machine and this job), state (waiting, granted, released, failed), acquired_at, renewed_at, duration_s (the lease's time-to-live), transitions (leases the job held before this one), address, error}. A lease job on this machine (a peer's hold on the main lane for its worker) has spec.lease and lease_for {machine, job}: the head's machine and job, to job_get there. A job with a start_when shows start_wait {since, error} while it is pending and waiting for it (error is empty when the expression was false, else why it could not be evaluated); a step with a skip_when or pass_when records skip_result and pass_result (\"true\", \"false\" or \"error: ...\") in run.steps, and a step that failed its pass_when has error pass_when_false (or pass_when_error) with the expression in run.error_detail; A job with start_after shows dependencies [{id, state, latest}] and, while pending, dependency_wait; one cancelled because a dependency failed has error dependency_failed and run.error_detail naming the job and its state. job_format lists the variables of each expression."),
		idArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return result(svc.Get(ctx, req.GetString("id", "")))
	})

	s.AddTool(mcp.NewTool("job_cancel",
		mcp.WithDescription("Cancel a job. A pending job leaves the queue at once (state cancelled). For a job being worked on, the current step is stopped, the remaining steps are skipped and the baseline server is restored; the returned job may still show its active state with cancel_requested true, so call job_get again. A finished job cannot be cancelled."),
		idArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id := req.GetString("id", "")
		if _, err := svc.Cancel(ctx, id); err != nil {
			return result(nil, err)
		}
		return result(svc.ControlledDetail(ctx, id))
	})

	s.AddTool(mcp.NewTool("job_pause",
		mcp.WithDescription("Pause the job that is running a step. The job keeps its results, gets state paused and stays the runner's job until job_resume or job_cancel. Default (graceful): the tool is stopped when it has finished the unit it is on (seen as done rising in its progress file); the answer has wait unit. A tool that reports no progress is not stopped mid-step: the pause takes effect when the step ends (wait step). now true stops at once: the unit in flight is lost and done again on resume (loses_unit true). A tool that is not resumable can only be paused with now true, and its step then starts from the beginning on resume (restarts_step true). server hold (default): the variant stays installed and no other job runs: the main lane is held; use server yield to let other jobs run. server yield: the baseline is restored, other jobs run, and the variant is installed again on resume. For a job of the background lane the server choice changes nothing: its background slot is freed and the main lane continues. The answer's message says which. A tool whose yield_exits has the exit status it ended with parks its job by itself (a yield, state paused, yield_reason tool_exit): the same as server yield. A job that is installing its server can be paused too: the install is finished, and the job pauses before its first step (wait install; the answer's message says it was paused during install). A job on two machines (its engine has a worker on a peer) can be paused: server hold keeps its lease and the worker, and the head keeps renewing the lease for as long as the pause lasts; server yield stops the head's engine and releases the lease (the peer's lane is free), and job_resume asks for a new lease (the job stays paused, with its worker waiting, until it is granted). server yield also works on a job that is already paused with server hold: it releases the server (the engine or server is stopped and the baseline restored, as when a yield pause lands; other jobs run) and the job stays paused with server yield, so job_resume brings its server back and the job waits for its turn; the answer has release true. On a job already paused with server yield it changes nothing (already true). Refused for a job that is neither running a step, installing, nor paused with its server held (a pending or finished job, or a paused job with server hold asked with hold)."),
		idArg,
		mcp.WithBoolean("now", mcp.Description("Stop at once instead of at the end of the current unit")),
		mcp.WithString("server", mcp.Description("hold (default: the main lane is held, no other job runs) or yield (other jobs run; on a paused job that holds its server it releases the server); no effect on a background job"), mcp.Enum("hold", "yield")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		mode := domain.PauseGraceful
		if req.GetBool("now", false) {
			mode = domain.PauseNow
		}
		return result(svc.PauseJob(ctx, req.GetString("id", ""), mode, req.GetString("server", "")))
	})

	s.AddTool(mcp.NewTool("job_resume",
		mcp.WithDescription("Resume a paused job: its current step runs again with the same output directory (a resumable tool continues from its finished units; restarts_step true means the step starts from the beginning) and the step record counts the resume. If the job was asked to pause but has not paused yet, the pause is taken back (withdrawn true). queue_paused true: the queue itself is paused, so the job resumes when the queue does. A job paused with server hold runs next, ahead of every pending job. A job paused with server yield gave its turn away: in_turn is true, and it waits in the order like a pending job (priority, then position, then submit time; ahead says how many jobs run before it now) and is listed by queue_order with resumes true. Refused for a job that is not paused."),
		idArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return result(svc.ResumeJob(ctx, req.GetString("id", "")))
	})

	s.AddTool(mcp.NewTool("job_reprioritize",
		mcp.WithDescription("Change the priority of a pending job, or of a paused job that waits for its turn to resume (integer -100 to 100; higher runs first; ties run in submit order unless moved with job_move). Refused for a job that is running, finished, or paused without a resume request: priority never pre-empts a running job. Returns the job."),
		idArg,
		mcp.WithNumber("priority", mcp.Required(), mcp.Description("The new priority, -100 to 100")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id := req.GetString("id", "")
		prio, err := req.RequireFloat("priority")
		if err != nil || prio != float64(int(prio)) {
			return mcp.NewToolResultError("priority: an integer from -100 to 100"), nil
		}
		if _, err := svc.Reprioritize(ctx, id, int(prio)); err != nil {
			return result(nil, err)
		}
		return result(svc.ControlledDetail(ctx, id))
	})

	s.AddTool(mcp.NewTool("job_move",
		mcp.WithDescription("Move a pending job, or a paused job that waits for its turn to resume, within its priority level: to \"top\" or \"bottom\", or \"before\" / \"after\" another pending job with the same priority (ref). A move never crosses priority levels (use job_reprioritize for that) and never interrupts a running job. Returns the job; queue_order shows the new order."),
		idArg,
		mcp.WithString("to", mcp.Required(), mcp.Enum("top", "bottom", "before", "after"), mcp.Description("Where to put the job")),
		mcp.WithString("ref", mcp.Description("The other job's id, for before and after")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id := req.GetString("id", "")
		if _, err := svc.Move(ctx, id, req.GetString("to", ""), req.GetString("ref", "")); err != nil {
			return result(nil, err)
		}
		return result(svc.ControlledDetail(ctx, id))
	})

	s.AddTool(mcp.NewTool("job_requeue",
		mcp.WithDescription("Queue a failed or cancelled job again. A new pending job is created with the same document and priority; it records retry_of (the first job's id) and attempt (2, 3, ...), and its id is <first id>.r<attempt>. The old job is kept. Returns the new job."),
		idArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		job, err := svc.Requeue(ctx, req.GetString("id", ""))
		if err != nil {
			return result(nil, err)
		}
		return result(svc.ControlledDetail(ctx, job.ID))
	})

	s.AddTool(mcp.NewTool("queue_order",
		mcp.WithDescription("The pending jobs in the order they will run: {jobs:[{index (1 = next), id, owner, priority, server, steps, restart_before (the model server is restarted before this job)}]}."),
	), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		entries, err := svc.Order(ctx)
		return result(map[string]any{"jobs": entries}, err)
	})

	s.AddTool(mcp.NewTool("queue_wait",
		mcp.WithDescription("Wait until something in the queue changes (a job submitted, started, finished, moved; a step finished; pause, halt), or until the wait runs out. Returns {seq, changed}. Pass the seq from the last answer (or from queue_status) as since; since 0 answers at once with the current seq. Use this instead of polling job_get in a loop: call queue_wait, then job_get."),
		mcp.WithNumber("since", mcp.Description("The seq last seen (default 0: answer at once)")),
		mcp.WithNumber("wait_seconds", mcp.Description("Longest wait, 0 to 50 seconds (default 25)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		wait := min(max(req.GetInt("wait_seconds", 25), 0), 50)
		return result(svc.WaitChange(ctx, int64(req.GetFloat("since", 0)), time.Duration(wait)*time.Second), nil)
	})

	queue := func(do func(context.Context) error) server.ToolHandlerFunc {
		return func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			if do != nil {
				if err := do(ctx); err != nil {
					return result(nil, err)
				}
			}
			return result(svc.Queue(ctx))
		}
	}
	const queueReturns = " Returns the queue state: {held_for (on a cluster member: the cluster job that holds or drains this machine; its own jobs wait meanwhile), cluster (on a cluster head: members, unplaced, placed, links: the link graph of cluster.links, [{machines: [a, b], links: [{name, addresses: [a's, b's address on the link], rails (informational), rdma_gbps, ip_gbps, measured_at}], total: {gbps (the sum of the measured links, each its rdma_gbps else its ip_gbps: RDMA stripes over every link to the same host), kind, links, measured}}] (a cluster job with place.machines holds the members whose pairs with the head carry the most; a worker is reached at its address on its best single link), and job: the cluster job that drains or holds the members, with hold: {phase waiting (place.machines: no set of members with links to the head answers; waiting says why, nothing is drained)|draining|held|released|failed, reason (why these members, as \"member m2: bottleneck 80 Gb/s rdma (2 links)\"), members: [{member, state, waiting, address and link (where its worker is reached), evicted: the kept and paused builds' workspaces it removed when it took the hold}]}), lease (a peer's lease holds this machine's main lane for its worker: job, holder, state, up, since, renewed_at, duration_s, transitions), current_worker (the running job's lease on a peer, as job_get gives it), pause_pending (the running job's pending graceful pause, as job_get gives it), paused, halted (a fatal error code; the runner waits until an operator clears it), held_lanes (the lanes the halt holds: [main] when it concerns only the model server's baseline or an engine, so background jobs and builds go on; every lane otherwise), halted_detail (what the code does not say: for engine_stop_failed the container that could not be removed), engine_sweeps (containers of an engine that no job owned and the queue removed lately: container, engine, job, how, at), installed (baseline, variant, or foreign: someone else changed the unit; then installed_sha is the start of its sha256 and installed_seen when it was first seen), installed_job, installed_server (the variant's edits), current_job, current_state, current_step, elapsed_seconds, mem_available_gib (the memory guard's last reading), seq (the change counter for queue_wait), reservation (the main lane's reservation, when one is in force: see queue_reserve), counts by state, progress (the running job: step, steps, steps_done; fraction and report {done,total,unit} only when the step's tool reports its progress; step_eta_seconds and eta_seconds only when there is a basis), run (the queue's current run: finished, running, pending, total, fraction; eta_seconds only when every job ahead has a basis in history)}."
	s.AddTool(mcp.NewTool("queue_status", mcp.WithDescription("The queue and the runner right now."+queueReturns)), queue(nil))
	s.AddTool(mcp.NewTool("queue_pause", mcp.WithDescription("Pause the queue: the runner finishes the job it is working on, restores and verifies the baseline server, then waits. Jobs can still be submitted."+queueReturns)), queue(svc.Pause))
	s.AddTool(mcp.NewTool("queue_reserve", mcp.WithDescription("Reserve the main lane for one owner, for a while. While the reservation is in force the main-lane jobs of other owners stay pending (they do not start, and a paused job of another owner does not resume); the owner's own jobs start normally, in their usual priority order. A job that is already running is not touched. Use it when you hand the machine to another agent that will run a batch of jobs one after the other (each submitted after reading the last result), so that your own pending jobs do not take the lane in between. Unlike queue_pause, it does not stop the owner's jobs. It ends at the first of: the minutes given; the grace period (once the owner's first main-lane job has started, when the owner has had no main-lane job running, pending or paused for grace_minutes; the grace timer does not run before that first job starts); or queue_unreserve. If the minutes run out and no job of the owner ever started, a notification says the reservation expired unused. A halted or paused queue stays halted or paused. Only one reservation exists at a time: this is refused, naming the active one, while another is in force. Returns {reservation:{owner, created, ends_at, grace_minutes, first_job_started, grace_ends_at (only while the grace period runs), hold_background, note}}."),
		mcp.WithString("owner", mcp.Required(), mcp.Description("The owner whose jobs may run: the owner the jobs are submitted with")),
		mcp.WithNumber("minutes", mcp.Required(), mcp.Description("How long the reservation lasts at most, 1 to 1440")),
		mcp.WithNumber("grace_minutes", mcp.Description("How long the owner may have no main-lane job, once its first one has started, before the reservation ends: 0 to 120 (default 5)")),
		mcp.WithBoolean("hold_background", mcp.Description("Background-lane jobs of other owners do not start either (running ones continue). Default false: the background lane is unaffected")),
		mcp.WithString("note", mcp.Description("A short note shown with the reservation (at most 200 characters)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, err := json.Marshal(req.GetArguments())
		if err != nil {
			return result(nil, err)
		}
		r, err := service.ParseReserve(args)
		if err != nil {
			return result(nil, err)
		}
		res, err := svc.Reserve(ctx, r)
		return result(map[string]any{"reservation": res}, err)
	})
	s.AddTool(mcp.NewTool("queue_unreserve", mcp.WithDescription("Cancel the reservation of the main lane: the main-lane jobs of other owners may start at once. Refused when no reservation is in force. Returns {ended: the reservation that was cancelled}.")),
		func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			res, err := svc.Unreserve(ctx)
			return result(map[string]any{"ended": res}, err)
		})
	s.AddTool(mcp.NewTool("queue_resume", mcp.WithDescription("Resume a paused queue."+queueReturns)), queue(svc.Resume))

	s.AddTool(mcp.NewTool("usage_summary",
		mcp.WithDescription("The machine-hours report of a range, summed from the occupancy ledger. Returns {timezone, from, to, now, machines, days:[period], weeks:[period], total:[lane stat], energy, by_owner:[group], by_kind:[group]}. A period is {start, end (local dates, inclusive), lanes:[{machine, lane (main or background), slots, wall_s (the capacity: the time up to now times the slots), busy_s (paused_hold_s and wait_resource_s are parts of it), idle_s, idle_by_reason, down_s (the daemon was not running), unrecorded_s (in no interval: before the ledger began), approx_busy_s, approx_idle_s, approx_down_s (the part resting on approximate intervals: a crash or a backfill), utilization (busy over wall_s, down time included), utilization_active (busy over busy plus idle)}], energy:[{machine, wh, partial}] (the counter's change over the period; null without readings at both ends; partial when an end was interpolated or readings were far apart)}. Days are cut at midnight in the configured zone. by_owner and by_kind: {name, busy_s, main_s, background_s, approx_s, energy_wh, energy_partial, energy_unknown_s (main-lane time with no energy)}; busy time with no job (a state or the baseline installed, a restore) is named \"overhead\". The background slots share the machine's energy counter, so only main-lane time has energy. All times are seconds. For the raw rows use usage_intervals."),
		mcp.WithString("from", mcp.Description("First day: a date such as 2026-03-01 (midnight in the configured zone) or an RFC 3339 time. Default with to empty: the last seven days")),
		mcp.WithString("to", mcp.Description("Last day (that whole day is included) or an RFC 3339 time (exclusive)")),
		mcp.WithString("machine", mcp.Description("Only this machine")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return result(svc.UsageSummary(ctx, service.UsageSummaryQuery{From: req.GetString("from", ""), To: req.GetString("to", ""), Machine: req.GetString("machine", "")}))
	})

	s.AddTool(mcp.NewTool("usage_intervals",
		mcp.WithDescription("The machine-hours ledger as it was recorded: one row per interval of a lane (the main lane, and each background slot), so every hour can be traced to recorded events. Returns {timezone, intervals:[{id, machine, lane (main or background), slot (0 for main), class (busy, idle or down), kind, job_id, owner, step, tool, job_kind, kind_source (job, tool or default), server_kind (baseline, state, variant, stopped, engine or any), server_detail, start_utc, end_utc, start_local, end_local (in the configured zone), seconds, energy_wh and energy_partial (the machine's energy over the interval, main lane only: null when not known; see the usage.energy_probe setting), open (still running: no end), source (live: written as it happened; recovered: closed after a crash at the last heartbeat; backfill: rebuilt from the job records), approx, approx_reason}], next_offset (when limit cut the list)}. Kinds: busy: install, step, wait_resource, collect, restore, worker (a peer machine's lease holds the lane for its job's worker), paused_hold (a paused job still holds the server), setup (a background job before its first step), state_change (the server is changed with no job); idle: idle_empty, idle_paused, idle_halted, idle_reserved (a reservation holds the lane with no job on it), idle_unknown (the record cannot say why); down: daemon_down (the daemon was not running). The intervals of one lane follow each other with no gap and no overlap. Rows that overlap the range are returned whole, not clipped. For a full export use the CSV of GET /v1/usage/intervals?format=csv."),
		mcp.WithString("from", mcp.Description("Start of the range: a date such as 2026-03-01 (midnight in the configured zone) or an RFC 3339 time. Default: the beginning")),
		mcp.WithString("to", mcp.Description("End of the range: a date (that whole day is included) or an RFC 3339 time (exclusive). Default: now and later")),
		mcp.WithString("machine", mcp.Description("Only this machine's rows")),
		mcp.WithString("lane", mcp.Description("main or background")),
		mcp.WithNumber("slot", mcp.Description("Only this background slot (the main lane is slot 0)")),
		mcp.WithNumber("limit", mcp.Description("Page size, 1 to 5000 (default 1000)")),
		mcp.WithNumber("offset", mcp.Description("Rows to skip (default 0)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		limit := req.GetInt("limit", 1000)
		if limit < 1 || limit > 5000 {
			return result(nil, &domain.ValidationError{Problems: []string{"limit: 1 to 5000"}})
		}
		q := service.UsageQuery{From: req.GetString("from", ""), To: req.GetString("to", ""), Machine: req.GetString("machine", ""),
			Lane: req.GetString("lane", ""), Limit: limit, Offset: req.GetInt("offset", 0)}
		if slot := req.GetInt("slot", -1); slot >= 0 {
			q.Slot = &slot
		}
		return result(svc.UsageIntervals(ctx, q))
	})

	s.AddTool(mcp.NewTool("disk_status", mcp.WithDescription("The disks of the test machine, as the Disk panel shows them. Returns {enabled (false when the daemon watches nothing: disk.volumes and disk.model_roots are empty), volumes:[{name, path, size_bytes, used_bytes, free_bytes, min_free_bytes, min_free_gib, status (ok, low: free is below the minimum, unknown, or not_mounted: the path is not a mount point, no numbers)}], model_roots:[{name, path, volume, not_mounted (its volume is not mounted: not scanned), total_bytes, models:[{name, bytes, newest, variants:[{name, bytes, newest}]}] (largest first), partials:{count, bytes (of *.incomplete files), cache_bytes (of .cache directories), largest:[{path (relative to the root), bytes, mtime}] (at most 10)}, error}], read_at (when the free space was last read), scan:{at, seconds, scanning, error}, scan_minutes, tiering (only when disk.tiering is set: {fast_root, cold_root, cold_peer (set instead of cold_root when cold storage is on that peer), settle_min, mount_command (true when a command mounts cold storage), recent_moves:[{unit, direction (retire, stage, or intake: a peer's unit taken into cold storage here), bytes, seconds, at, why, skipped, peer, copied_bytes (the bytes the move copied: 0 when cold storage held every file of the unit already, so only the sums were compared and seconds is mostly the time of reading them; less than bytes when it held some; absent for a skipped move and when not known)}] (the last 20), intakes:[{id, peer, unit, state (checking, copying, done, refused, failed, cancelled), done_bytes, total_bytes, copied_bytes (once done), code, detail}] (the units peers asked this machine to take into its cold storage), units:[{rel, bytes, last_use, last_use_from (job or files), pin (why it is not retired), retire_order (1 is retired first, 0 is not a candidate), on_cold (true: cold storage holds all of it; null: unknown, cold storage or the cold peer could not be read)}] (the units on the fast root, with tiering on or off; with it off preview is true and nothing moves), warnings:[text]})}. All sizes are bytes. Free space is read on every poll; the model roots are measured by a scan every scan_minutes, so their sizes can be that old. A step that declares {disk:{volume, expect_gib}} is refused (error code disk_low) when the volume's free space minus expect_gib would be below its minimum. This tool only reads. With tiering the daemon itself retires the least recently used models that no job needs to cold storage when such a check would fail, and stages the models a job's engine needs back before it starts (a model on neither disk fails the job with model_missing); a job's run.moves (the same fields as recent_moves) and run.staging show it."),
		mcp.WithBoolean("rescan", mcp.Description("Start a full scan of the model roots now, in the background, and return the status with scan.scanning true; call again later for the result. Refused with \"already scanning\" while one runs")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if v, _ := req.GetArguments()["rescan"].(bool); v {
			if err := svc.DiskRescan(ctx); err != nil {
				return result(nil, err)
			}
		}
		return result(svc.Disk(ctx))
	})

	s.AddTool(mcp.NewTool("resources_status", mcp.WithDescription("The external resources tools may require (a host that stops itself when idle), as the Resources panel shows them. Returns a list of {name, state (ready, not_ready, waking: the wake command was run and the resource is not ready yet, unknown: not looked at yet), last_check, has_wake (false: no wake command is configured, the queue only polls ready and posts once per wait that nothing will wake it), last_wake, last_keepalive ({at, result: ok, exit or error, exit}; never any command output), keepalive (configured), keepalive_active (it runs now), wakes, keepalives, ready_timeouts (counts since the daemon started), ready_timeout_min, poll_seconds, tools (the tools that require it), waiting: [{job, since, why: starting (the job is waiting before a step), yielded (the tool said the resource went away: it is woken and the job goes on by itself) or paused (the paused queue stopped the wait)}]}. The list is empty when no resource is configured. A job that waits has waiting_for and waiting_since in job_get and job_list. The wait is not running time; a resource that is not ready in ready_timeout_min fails the job with resource_unavailable (the queue goes on), or leaves a yielded job paused for a person (resume it with job_resume once the resource is back).")),
		func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return result(svc.Resources(ctx), nil)
		})

	addStateTools(s, svc)
	addEngineStateTools(s, svc)
	addOutputTools(s, svc)
	addBuildTools(s, svc)
	addImageTools(s, svc)
	addConfigStoreTools(s, svc)
	for _, fn := range extras {
		if fn != nil {
			fn(s)
		}
	}

	return server.NewStreamableHTTPServer(s, server.WithStateLess(true))
}

// jobBytes returns the job argument as JSON, whether it came as an object or as a string
// holding JSON.
func jobBytes(req mcp.CallToolRequest) []byte {
	switch v := req.GetArguments()["job"].(type) {
	case string:
		return []byte(v)
	case nil:
		return []byte("null")
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return []byte("null")
		}
		return b
	}
}

// result turns a service answer into a tool result. Errors are mapped to fixed messages:
// the real error is logged, never sent to the client.
func result(v any, err error) (*mcp.CallToolResult, error) {
	if err != nil {
		if problems, ok := service.IsValidation(err); ok {
			return mcp.NewToolResultError(service.ValidationTitle(err) + ": " + strings.Join(problems, "; ")), nil
		}
		var refused *domain.RefusedError
		var forbidden *domain.ForbiddenError
		switch {
		case errors.As(err, &forbidden):
			return mcp.NewToolResultError("forbidden: " + forbidden.Reason), nil
		case errors.As(err, &refused):
			return mcp.NewToolResultError(refused.Reason), nil
		case errors.Is(err, domain.ErrNotFound):
			return mcp.NewToolResultError("no such job"), nil
		case errors.Is(err, domain.ErrAlreadyExists):
			return mcp.NewToolResultError("a job with this id already exists; ids are never reused"), nil
		case errors.Is(err, domain.ErrNotPending):
			return mcp.NewToolResultError("the job is not pending and does not wait to resume; only a pending job, or a paused job that waits for its turn to resume, can be reprioritized or moved"), nil
		case errors.Is(err, domain.ErrNotRequeueable):
			return mcp.NewToolResultError("only a failed or cancelled job can be requeued"), nil
		case errors.Is(err, domain.ErrAlreadyFinished):
			return mcp.NewToolResultError("the job is already finished"), nil
		case errors.Is(err, domain.ErrNotRunning):
			return mcp.NewToolResultError(domain.ErrNotRunning.Error()), nil
		case errors.Is(err, domain.ErrNotPaused):
			return mcp.NewToolResultError(domain.ErrNotPaused.Error()), nil
		case errors.Is(err, domain.ErrPauseNotResumable):
			return mcp.NewToolResultError(domain.ErrPauseNotResumable.Error()), nil
		case errors.Is(err, domain.ErrBadPause):
			return mcp.NewToolResultError(domain.ErrBadPause.Error()), nil
		case errors.Is(err, domain.ErrReservationOwner), errors.Is(err, domain.ErrReservationMinutes), errors.Is(err, domain.ErrReservationGrace),
			errors.Is(err, domain.ErrReservationNote), errors.Is(err, domain.ErrReservationField), errors.Is(err, domain.ErrReservationActive),
			errors.Is(err, domain.ErrNoReservation):
			return mcp.NewToolResultError(err.Error()), nil
		case errors.Is(err, domain.ErrAlreadyScanning), errors.Is(err, domain.ErrDiskOff):
			return mcp.NewToolResultError(err.Error()), nil
		case errors.Is(err, domain.ErrNoBaseline):
			return mcp.NewToolResultError("the baseline unit text is not known: the installed unit is not the baseline, or the test machine cannot be reached"), nil
		}
		slog.Error("mcp tool failed", "error", err)
		return mcp.NewToolResultError("internal error"), nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		slog.Error("mcp result encoding failed", "error", err)
		return mcp.NewToolResultError("internal error"), nil
	}
	return mcp.NewToolResultText(string(b)), nil
}

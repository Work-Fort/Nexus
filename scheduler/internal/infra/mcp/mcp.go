// Package mcp is the MCP adapter: the same job service as the REST API, as tools an agent
// can call. Handlers hold no rules of their own.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"nexus/internal/domain"
	"nexus/internal/service"
)

const rules = " Rules: steps may only use the allowlisted tools (see job_format); the server variant is a set of edits to the baseline unit (image_tag, flags, volumes), never a whole unit file; results hold numbers, booleans and short ids only, never free text from experiment output."

// NewHandler builds the MCP server over the job service. The caller mounts it at /mcp and
// calls Shutdown during graceful shutdown.
func NewHandler(svc *service.Service, version string) *server.StreamableHTTPServer {
	s := server.NewMCPServer("nexus", version, server.WithToolCapabilities(false),
		server.WithInstructions("nexus queues inference experiments for a test machine. Call job_format first to learn the job document, job_validate or job_render to check a job, job_submit to queue it, then job_get to follow it. One job runs at a time, highest priority first."))

	jobArg := mcp.WithObject("job", mcp.Required(), mcp.Description("The job document (a JSON object). job_format describes its fields."))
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
		return result(map[string]any{"valid": true, "job": spec}, err)
	})

	s.AddTool(mcp.NewTool("job_render",
		mcp.WithDescription("Show what a job's server variant would install: returns {unit:<the full unit text>, diff:<changed lines against the baseline, as -N:/+N: lines>, sha256, baseline_sha256}. Nothing is changed on the test machine. For server \"baseline\" the diff is empty."+rules),
		jobArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return result(svc.Render(ctx, jobBytes(req)))
	})

	s.AddTool(mcp.NewTool("job_submit",
		mcp.WithDescription("Check a job document and put it in the queue. Returns the stored job (id, state \"pending\", priority, the job as stored). The runner takes the highest priority first (ties: a job whose server configuration is already installed, then submit order), restarts the model server only when the configuration differs, runs the steps under a memory guard, and restores and verifies the baseline when the queue is empty. An id is never reused; leave it out to get one assigned."+rules),
		jobArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		job, err := svc.Submit(ctx, jobBytes(req))
		if err != nil {
			return result(nil, err)
		}
		return result(svc.Get(ctx, job.ID))
	})

	s.AddTool(mcp.NewTool("job_list",
		mcp.WithDescription("List jobs, shortest form: {jobs:[{id, owner, priority, state, error, server, steps, steps_done, submitted_at, started_at, finished_at}], total, limit, offset}. Order: the job being worked on, then pending jobs in the order they will run, then finished jobs, newest first. States: pending, installing, running, collecting, restoring, done, failed, cancelled."),
		mcp.WithString("state", mcp.Description("Only these states, comma-separated (for example \"pending,running\")")),
		mcp.WithString("owner", mcp.Description("Only this owner's jobs")),
		mcp.WithNumber("limit", mcp.Description("Page size, 1 to 500 (default 100)")),
		mcp.WithNumber("offset", mcp.Description("Jobs to skip (default 0)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		states, err := service.ParseStates(strings.Split(req.GetString("state", ""), ","))
		if err != nil {
			return result(nil, err)
		}
		limit, offset := req.GetInt("limit", 100), req.GetInt("offset", 0)
		jobs, total, err := svc.List(ctx, domain.JobFilter{States: states, Owner: req.GetString("owner", ""), Limit: limit, Offset: offset})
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
		mcp.WithDescription("One job's status and results: state, priority, error code, times, the job as stored (spec), and run: server_sha, whether the server was restarted, the server's event=configured values and /props, each step's outcome and exit code, the journal counts (capture_refused and snapshot events by reason, byte_capacity lines), and the results directory on the queue's host. spans lists every finished measurement as numbers, booleans and short ids only. Step outcomes: ok, failed, guard (memory), guard_unreadable, timeout, cancelled, skipped, spawn_failed."),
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
		return result(svc.Get(ctx, id))
	})

	s.AddTool(mcp.NewTool("job_reprioritize",
		mcp.WithDescription("Change the priority of a pending job (integer -100 to 100; higher runs first; ties run in submit order). Refused for a job that is running or finished: priority never pre-empts a running job. Returns the job."),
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
		return result(svc.Get(ctx, id))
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
	const queueReturns = " Returns the queue state: {paused, halted (a fatal error code; the runner waits until an operator clears it), installed (baseline or variant), installed_job, current_job, current_state, current_step, elapsed_seconds, counts by state}."
	s.AddTool(mcp.NewTool("queue_status", mcp.WithDescription("The queue and the runner right now."+queueReturns)), queue(nil))
	s.AddTool(mcp.NewTool("queue_pause", mcp.WithDescription("Pause the queue: the runner finishes the job it is working on, restores and verifies the baseline server, then waits. Jobs can still be submitted."+queueReturns)), queue(svc.Pause))
	s.AddTool(mcp.NewTool("queue_resume", mcp.WithDescription("Resume a paused queue."+queueReturns)), queue(svc.Resume))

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
			return mcp.NewToolResultError("invalid job: " + strings.Join(problems, "; ")), nil
		}
		switch {
		case errors.Is(err, domain.ErrNotFound):
			return mcp.NewToolResultError("no such job"), nil
		case errors.Is(err, domain.ErrAlreadyExists):
			return mcp.NewToolResultError("a job with this id already exists; ids are never reused"), nil
		case errors.Is(err, domain.ErrNotPending):
			return mcp.NewToolResultError("the job is not pending; only a pending job's priority can be changed"), nil
		case errors.Is(err, domain.ErrAlreadyFinished):
			return mcp.NewToolResultError("the job is already finished"), nil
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

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// stateResult is result with the words for states.
func stateResult(v any, err error) (*mcp.CallToolResult, error) {
	if err != nil {
		if problems, ok := service.IsValidation(err); ok {
			return mcp.NewToolResultError(service.ValidationTitle(err) + ": " + strings.Join(problems, "; ")), nil
		}
		if errors.Is(err, domain.ErrNotFound) {
			return mcp.NewToolResultError("no such state"), nil
		}
	}
	return result(v, err)
}

const stateWhat = " A state is a named, managed configuration of the model server for the time the queue runs no experiment (general serving with a set number of slots, say). States are rows in the database: there may be none or hundreds, and none is built in. A state is not a job: it has no steps and no end, and stays installed until a job takes the machine or another state is applied. Jobs never refer to states; a job's server block always applies to the baseline unit."

// addStateTools registers the tools for named states.
func addStateTools(s *server.MCPServer, svc *service.Service) {
	nameArg := mcp.WithString("name", mcp.Required(), mcp.Description("The state's name"))
	byArg := mcp.WithString("by", mcp.Description("Who asks (a short name), for the log of state changes"))

	s.AddTool(mcp.NewTool("state_list",
		mcp.WithDescription("List the states, one page in name order, with total, default (the state the machine returns to when the queue's work ends; absent means the baseline unit is restored), installed, wanted (applied by hand, until the next job) and when_idle (to be applied once when the queue next empties; \"-\" stands for the baseline unit). Each state has description, server (its edits), sha256, slots and context of the unit it renders to, default, installed, from_seed, and failed_code if it could not be installed. Also returns the newest lines of the log of state changes."+stateWhat),
		mcp.WithNumber("limit", mcp.Description("Page size, 1 to 500 (default 100)")),
		mcp.WithNumber("offset", mcp.Description("How many states to skip (default 0)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		list, err := svc.ListStates(ctx, req.GetInt("limit", 100), req.GetInt("offset", 0))
		if err != nil {
			return stateResult(nil, err)
		}
		changes, _ := svc.StateChanges(ctx, 20)
		return stateResult(map[string]any{"states": list.States, "total": list.Total, "default": list.Default, "installed": list.Installed,
			"wanted": list.Wanted, "when_idle": list.WhenIdle, "changes": changes}, nil)
	})

	s.AddTool(mcp.NewTool("state_get",
		mcp.WithDescription("One state: its edits, the unit it renders to on this machine's baseline, the unit's sha256, the diff against the baseline, the slots and context the unit asks for, and whether it is the default, installed, or came from a seed."+stateWhat),
		nameArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return stateResult(svc.GetState(ctx, req.GetString("name", "")))
	})

	s.AddTool(mcp.NewTool("state_set",
		mcp.WithDescription("Create or replace a state. server takes the same edits as a job's server block (image_tag, flags, volumes) and is checked by the same rules; description is one line. restarts_now true means the state is installed, so the model server restarts with the changed unit now."+stateWhat),
		nameArg,
		mcp.WithString("description", mcp.Description("One line saying what the state is for")),
		mcp.WithObject("server", mcp.Required(), mcp.Description(`The edits to the baseline unit, e.g. {"flags": {"--sessions": 8}}`)),
		byArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args := req.GetArguments()
		server := args["server"]
		if text, ok := server.(string); ok { // an object sent as JSON text
			var v any
			if json.Unmarshal([]byte(text), &v) == nil {
				server = v
			}
		}
		raw, err := json.Marshal(map[string]any{"description": req.GetString("description", ""), "server": server})
		if err != nil {
			return mcp.NewToolResultError("invalid state: server is not JSON"), nil
		}
		return stateResult(svc.SetState(ctx, req.GetString("name", ""), raw, req.GetString("by", "")))
	})

	s.AddTool(mcp.NewTool("state_remove",
		mcp.WithDescription("Remove a state. Refused while it is the default, installed, or about to be applied; the refusal says which. A removed state is not brought back by the seed it came from."+stateWhat),
		nameArg, byArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name := req.GetString("name", "")
		if err := svc.RemoveState(ctx, name, req.GetString("by", "")); err != nil {
			return stateResult(nil, err)
		}
		return stateResult(map[string]any{"removed": name}, nil)
	})

	s.AddTool(mcp.NewTool("state_apply",
		mcp.WithDescription("Switch the model server to a state now, while the queue has no work; leave name out to switch to the baseline unit. Refused while a job runs or jobs are queued, unless when_idle is true: then it is done once, when the queue next empties. What is applied stays until the next job; after the queue's work the machine returns to the default state. Returns applying, when_idle and restarts (the server restarts for it). The switch happens in the background: see queue_status (installed_state)."+stateWhat),
		mcp.WithString("name", mcp.Description("The state's name; omit for the baseline unit")),
		mcp.WithBoolean("when_idle", mcp.Description("Do it when the queue next empties instead of being refused while the queue works")),
		byArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return stateResult(svc.ApplyState(ctx, req.GetString("name", ""), req.GetBool("when_idle", false), req.GetString("by", "")))
	})

	s.AddTool(mcp.NewTool("state_set_default",
		mcp.WithDescription("Designate the default state: the one the machine returns to when the queue's work ends (queue emptied or paused, after a failed or cancelled job, after a halt is cleared). Leave name out to designate none: the baseline unit is then restored, as on a machine without states. Allowed while jobs are queued; it takes effect at the end of the queue's work. restarts_now true means the queue is idle, so the machine goes to the new default now."+stateWhat),
		mcp.WithString("name", mcp.Description("The state's name; omit for no default")),
		byArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return stateResult(svc.SetDefaultState(ctx, req.GetString("name", ""), req.GetString("by", "")))
	})
}

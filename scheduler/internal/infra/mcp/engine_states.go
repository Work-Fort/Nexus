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

func engineStateResult(v any, err error) (*mcp.CallToolResult, error) {
	if err != nil {
		if problems, ok := service.IsValidation(err); ok {
			return mcp.NewToolResultError(service.ValidationTitle(err) + ": " + strings.Join(problems, "; ")), nil
		}
		if errors.Is(err, domain.ErrNotFound) {
			return mcp.NewToolResultError("no such engine state"), nil
		}
	}
	return result(v, err)
}

const engineStateWhat = ` An engine state is a named set of one configured engine's settings: its image tag, flags or env, models_dir and memory_gib. A job refers to it in its server block, {"engine_state": NAME} with optional overrides (image_tag, flags, env, models_dir, memory_gib; in flags and env each key is merged alone and null removes one), and keeps the resolved settings with the state's name and hash. Engine states are for jobs: unlike the states of the model server they are never run while the queue is idle.`

// objectArg reads an object argument sent as an object or as JSON text.
func objectArg(v any) any {
	if text, ok := v.(string); ok {
		var out any
		if json.Unmarshal([]byte(text), &out) == nil {
			return out
		}
	}
	return v
}

// addEngineStateTools registers the tools for engine states.
func addEngineStateTools(s *server.MCPServer, svc *service.Service) {
	nameArg := mcp.WithString("name", mcp.Required(), mcp.Description("The engine state's name"))

	s.AddTool(mcp.NewTool("engine_state_list",
		mcp.WithDescription("List the engine states, one page in name order, with total. Each has description, server (engine, image_tag and its settings), hash (its version), verify (the last check: ok and problems, or absent when it has not been checked since it changed), engine_configured, image and pending_jobs (queued jobs made from it)."+engineStateWhat),
		mcp.WithNumber("limit", mcp.Description("Page size, 1 to 500 (default 100)")),
		mcp.WithNumber("offset", mcp.Description("How many states to skip (default 0)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return engineStateResult(svc.ListEngineStates(ctx, req.GetInt("limit", 100), req.GetInt("offset", 0)))
	})

	s.AddTool(mcp.NewTool("engine_state_get",
		mcp.WithDescription("One engine state with its settings, hash, last check and the number of queued jobs made from it."+engineStateWhat),
		nameArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return engineStateResult(svc.GetEngineState(ctx, req.GetString("name", "")))
	})

	s.AddTool(mcp.NewTool("engine_state_set",
		mcp.WithDescription("Create or replace an engine state. server names a configured engine and its image_tag, with flags or env and models_dir as that engine takes them; it is checked by the rules of a job's engine block (allowed flags and env, forbidden env, ranges, models paths). A check against the test machine (image, directories) then runs in the background: read it with engine_state_get."+engineStateWhat),
		nameArg,
		mcp.WithString("description", mcp.Description("One line saying what the state is for")),
		mcp.WithObject("server", mcp.Required(), mcp.Description(`The engine's settings, e.g. {"engine":"NAME","image_tag":"TAG","env":{...}}`)),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		raw, err := json.Marshal(map[string]any{"description": req.GetString("description", ""), "server": objectArg(req.GetArguments()["server"])})
		if err != nil {
			return mcp.NewToolResultError("invalid engine state: server is not JSON"), nil
		}
		return engineStateResult(svc.SetEngineState(ctx, req.GetString("name", ""), raw))
	})

	s.AddTool(mcp.NewTool("engine_state_remove",
		mcp.WithDescription("Remove an engine state. Jobs already made from it keep the settings they were given and still run; new jobs can no longer name it."+engineStateWhat),
		nameArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name := req.GetString("name", "")
		if err := svc.RemoveEngineState(ctx, name); err != nil {
			return engineStateResult(nil, err)
		}
		return engineStateResult(map[string]any{"removed": name}, nil)
	})

	s.AddTool(mcp.NewTool("engine_state_verify",
		mcp.WithDescription("Check an engine state now: the engine's rules in the configuration, the directories under the models root and the image in the test machine's store. The result (ok, problems, when) is kept with the state and returned."+engineStateWhat),
		nameArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return engineStateResult(svc.VerifyEngineState(ctx, req.GetString("name", "")))
	})

	s.AddTool(mcp.NewTool("engine_state_resolve",
		mcp.WithDescription("Show what a job gets from the engine state with overrides on top, without queueing anything: the resolved server settings, the engine's command line, problems (the job would be refused) and warnings (it would fail later, such as an absent image)."+engineStateWhat),
		nameArg,
		mcp.WithObject("overrides", mcp.Description(`Optional settings to put on top: image_tag, flags, env, models_dir, memory_gib, e.g. {"env":{"NAME":"value"}}`)),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var body []byte
		if v := objectArg(req.GetArguments()["overrides"]); v != nil {
			body, _ = json.Marshal(v)
		}
		return engineStateResult(svc.ResolveEngineState(ctx, req.GetString("name", ""), body))
	})
}

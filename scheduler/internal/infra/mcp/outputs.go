package mcp

import (
	"context"
	"errors"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

const outputsWhat = " This tool is the one exception to the rule that results hold no output text: it answers only when the daemon's outputs.serve is on (otherwise it says it is disabled by config), it only reads, and one answer is capped (the cap is in the answer's truncated and next fields: read on with offset set to next). A file that is not text is refused."

// outputResult is result with the words of the output refusals. A missing job, step or
// file is one answer.
func outputResult(v any, err error) (*mcp.CallToolResult, error) {
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return mcp.NewToolResultError("no such job, step or file"), nil
	case errors.Is(err, domain.ErrOutputsDisabled), errors.Is(err, domain.ErrOutputPath), errors.Is(err, domain.ErrOutputBinary),
		errors.Is(err, domain.ErrOutputQuery), errors.Is(err, domain.ErrEngineNotRunning), errors.Is(err, domain.ErrTooManyFollowers):
		return mcp.NewToolResultError(err.Error()), nil
	}
	return result(v, err)
}

type outputText struct {
	Job       string `json:"job"`
	Path      string `json:"path,omitempty"`
	Text      string `json:"text"`
	Size      int64  `json:"size"`
	Offset    int64  `json:"offset"`
	Next      int64  `json:"next"`
	Truncated bool   `json:"truncated"`
}

// addOutputTools registers the tools that read a job's output. They are always listed; each
// answers that outputs are disabled while outputs.serve is off.
func addOutputTools(s *server.MCPServer, svc *service.Service) {
	idArg := mcp.WithString("id", mcp.Required(), mcp.Description("The job id"))
	tailArg := mcp.WithNumber("tail", mcp.Description("Only the last N lines (cut to the daemon's cap)"))
	offsetArg := mcp.WithNumber("offset", mcp.Description("Start at this byte (ignored with tail); use the previous answer's next to read on"))
	bytesArg := mcp.WithNumber("bytes", mcp.Description("At most this many bytes (cut to the daemon's cap)"))
	request := func(req mcp.CallToolRequest) service.OutputRequest {
		return service.OutputRequest{Tail: req.GetInt("tail", 0), Offset: int64(req.GetInt("offset", 0)), Bytes: int64(req.GetInt("bytes", 0)), Decompress: req.GetBool("decompress", false)}
	}

	s.AddTool(mcp.NewTool("job_log",
		mcp.WithDescription("Read a step's log (what the tool printed): {job, path, text, size, offset, next, truncated}. step is a step's name, its number from 1 (the order in job_get's steps), or \"last\" (the running step, else the latest that started; the default). tail gives the last N lines."+outputsWhat),
		idArg,
		mcp.WithString("step", mcp.Description("A step's name, its number from 1, or \"last\" (default)")),
		tailArg, offsetArg, bytesArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, step := req.GetString("id", ""), req.GetString("step", "last")
		res, err := svc.StepLog(ctx, id, step, request(req))
		if err != nil {
			return outputResult(nil, err)
		}
		return outputResult(outputText{Job: id, Path: step, Text: string(res.Data), Size: res.Size, Offset: res.Offset, Next: res.Next, Truncated: res.Truncated}, nil)
	})

	s.AddTool(mcp.NewTool("job_engine_log",
		mcp.WithDescription("The last lines of the engine container's journal for a job whose engine runs now: {job, engine, tail, text, truncated}. Only for the job the engine runs for (otherwise an error says its engine is not running). tail defaults to 200."+outputsWhat),
		idArg,
		tailArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return outputResult(svc.EngineLog(ctx, req.GetString("id", ""), req.GetInt("tail", 0)))
	})

	s.AddTool(mcp.NewTool("job_files",
		mcp.WithDescription("List a directory of a job's results directory (path empty: the directory itself), or say what one file is: {path, kind (dir or file), entries:[{name, kind (file, dir, link or other), size, modified}], truncated}. Links are listed and never followed. Paths are relative to the job's directory and cannot leave it."+outputsWhat),
		idArg,
		mcp.WithString("path", mcp.Description("A path inside the job's results directory (default: the directory itself)")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return outputResult(svc.JobFiles(ctx, req.GetString("id", ""), req.GetString("path", "")))
	})

	s.AddTool(mcp.NewTool("job_file_read",
		mcp.WithDescription("Read a text file of a job's results directory (progress.json, an aggregate log, a file the tool wrote): {job, path, text, size, offset, next, truncated}. A .zst file (the saved server journal) can be read decompressed with decompress true. Paths are relative to the job's directory and cannot leave it."+outputsWhat),
		idArg,
		mcp.WithString("path", mcp.Required(), mcp.Description("A file inside the job's results directory")),
		mcp.WithBoolean("decompress", mcp.Description("Read a .zst file decompressed (the cap is on the decompressed bytes)")),
		tailArg, offsetArg, bytesArg,
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id, rel := req.GetString("id", ""), req.GetString("path", "")
		res, err := svc.JobFile(ctx, id, rel, request(req))
		if err != nil {
			return outputResult(nil, err)
		}
		return outputResult(outputText{Job: id, Path: rel, Text: string(res.Data), Size: res.Size, Offset: res.Offset, Next: res.Next, Truncated: res.Truncated}, nil)
	})
}

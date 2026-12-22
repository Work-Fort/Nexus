package mcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// addBuildTools registers the build tools: build_submit writes and queues a build job,
// job_artifacts lists what one kept (only with builds.serve_artifacts on).
func addBuildTools(s *server.MCPServer, svc *service.Service) {
	s.AddTool(mcp.NewTool("build_submit",
		mcp.WithDescription("Queue a build job on a daemon with builds (job_format lists the profiles under builds): the daemon fetches the commit into a workspace on its RAM disk, runs the profile's commands there (the operator's, never the job's) within the profile's memory claim, and keeps the files of the profile's artifact globs. Give repo (a repository the profile names) or url (an https:// or ssh:// URL its repo_patterns allow), a ref (a full commit id, or a ref name its refs allow) and only the profile's params. Returns the stored job. The build waits while its claim does not fit in the machine's memory, while a quiet job runs or waits, and for a free build slot; ntfy posts its end with numbers only. Error codes: fetch_failed, claim_exceeded, step_failed, artifacts_failed, workspace_not_ram, build_profile_gone."+rules),
		mcp.WithString("profile", mcp.Required(), mcp.Description("A build profile of the daemon")),
		mcp.WithString("ref", mcp.Required(), mcp.Description("A full commit id, or a ref name the profile allows")),
		mcp.WithString("repo", mcp.Description("A repository the profile names (or give url)")),
		mcp.WithString("url", mcp.Description("An https:// or ssh:// URL the profile's repo_patterns allow (or give repo)")),
		mcp.WithObject("params", mcp.Description("The profile's parameters, name to text value")),
		mcp.WithString("owner", mcp.Description("The job's owner. Required, unless your permission is limited by a job_scope: then it is your identity. With a web-bundle output sink it is \"user:<oidc subject>\" or \"agent:<principal id>\"")),
		mcp.WithString("id", mcp.Description("The job's id (assigned when left out)")),
		mcp.WithNumber("priority", mcp.Description("-100 to 100, default 0")),
		mcp.WithNumber("timeout_min", mcp.Description("Minutes, at most the profile's timeout_min")),
		mcp.WithString("notify_topic", mcp.Description("The ntfy topic of the job's notices")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		blk := map[string]any{"profile": req.GetString("profile", ""), "ref": req.GetString("ref", "")}
		if v := req.GetString("repo", ""); v != "" {
			blk["repo"] = v
		}
		if v := req.GetString("url", ""); v != "" {
			blk["url"] = v
		}
		if p, ok := req.GetArguments()["params"]; ok && p != nil {
			blk["params"] = p
		}
		if n := req.GetInt("timeout_min", 0); n != 0 {
			blk["timeout_min"] = n
		}
		doc := map[string]any{"build": blk}
		if v := req.GetString("owner", ""); v != "" {
			doc["owner"] = v
		}
		if v := req.GetString("id", ""); v != "" {
			doc["id"] = v
		}
		if n := req.GetInt("priority", 0); n != 0 {
			doc["priority"] = n
		}
		if v := req.GetString("notify_topic", ""); v != "" {
			doc["notify"] = map[string]any{"topic": v}
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return result(nil, err)
		}
		job, err := svc.Submit(ctx, raw)
		if err != nil {
			return result(nil, err)
		}
		return result(svc.Get(ctx, job.ID))
	})

	s.AddTool(mcp.NewTool("job_artifacts",
		mcp.WithDescription("List a build job's artifacts: {job, state, commit, artifacts:[{name, bytes, sha256}], bytes, removed (the retention removed the files)}. It answers only when the daemon's builds.serve_artifacts is on; the files themselves are downloaded with nexus artifacts JOB -o DIR or GET /v1/jobs/ID/artifacts/content?name=NAME (MCP never returns binary). The job's record (job_status) always has the count and the bytes."),
		mcp.WithString("id", mcp.Required(), mcp.Description("A build job's id")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		l, err := svc.Artifacts(ctx, req.GetString("id", ""))
		switch {
		case errors.Is(err, domain.ErrArtifactsDisabled), errors.Is(err, domain.ErrNotABuild):
			return mcp.NewToolResultError(err.Error()), nil
		case errors.Is(err, domain.ErrNotFound):
			return mcp.NewToolResultError("no such job"), nil
		}
		return result(l, err)
	})
}

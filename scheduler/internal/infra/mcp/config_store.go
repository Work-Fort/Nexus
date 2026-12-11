// SPDX-License-Identifier: Apache-2.0
package mcp

import (
	"context"
	"encoding/json"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func addConfigStoreTools(s *server.MCPServer, svc *service.Service) {
	s.AddTool(mcp.NewTool("config_get",
		mcp.WithDescription("Read SQLite-backed dynamic scheduler configuration (tools, engines, cluster_links, baseline, gpu_clocks)."),
	), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return controlMCPResult(svc.GetDBConfig(ctx))
	})

	s.AddTool(mcp.NewTool("config_tool_set",
		mcp.WithDescription("Create or update a named allowlisted tool in SQLite config (validated before saving; daemon restart required to reload policy)."),
		mcp.WithString("name", mcp.Required(), mcp.Description("Tool key (lower-case letters, digits, underscores, dashes)")),
		mcp.WithObject("spec", mcp.Required(), mcp.Description("Tool JSON object matching config.yaml scheduler.tools.<name> schema")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name := req.GetString("name", "")
		err := svc.PutConfigTool(ctx, name, json.RawMessage(jsonArgBytes(req, "spec")))
		return controlMCPResult(map[string]any{"name": name, "restart_required": true}, err)
	})

	s.AddTool(mcp.NewTool("config_tool_delete",
		mcp.WithDescription("Delete a named tool from SQLite config (daemon restart required to reload policy)."),
		mcp.WithString("name", mcp.Required(), mcp.Description("Tool key to remove")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name := req.GetString("name", "")
		err := svc.DeleteConfigTool(ctx, name)
		return controlMCPResult(map[string]any{"deleted": name, "restart_required": true}, err)
	})

	s.AddTool(mcp.NewTool("config_engine_set",
		mcp.WithDescription("Create or update a named model-server engine in SQLite config (validated before saving; daemon restart required)."),
		mcp.WithString("name", mcp.Required(), mcp.Description("Engine key (lower-case letters, digits, underscores, dashes)")),
		mcp.WithObject("spec", mcp.Required(), mcp.Description("Engine JSON object matching config.yaml scheduler.engines.<name> schema")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name := req.GetString("name", "")
		err := svc.PutConfigEngine(ctx, name, json.RawMessage(jsonArgBytes(req, "spec")))
		return controlMCPResult(map[string]any{"name": name, "restart_required": true}, err)
	})

	s.AddTool(mcp.NewTool("config_engine_delete",
		mcp.WithDescription("Delete a named engine from SQLite config (daemon restart required)."),
		mcp.WithString("name", mcp.Required(), mcp.Description("Engine key to remove")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name := req.GetString("name", "")
		err := svc.DeleteConfigEngine(ctx, name)
		return controlMCPResult(map[string]any{"deleted": name, "restart_required": true}, err)
	})

	s.AddTool(mcp.NewTool("config_cluster_links_set",
		mcp.WithDescription("Set cluster.links pairs in SQLite config (read live by image_sync; daemon restart updates worker placement links)."),
		mcp.WithArray("links", mcp.Required(), mcp.Description("Array of cluster pair objects ({machines:[a,b], links:[...]})")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		err := svc.PutConfigSection(ctx, domain.ConfigSectionClusterLinks, json.RawMessage(jsonArgBytes(req, "links")))
		return controlMCPResult(map[string]any{"section": domain.ConfigSectionClusterLinks, "restart_required": true}, err)
	})

	s.AddTool(mcp.NewTool("config_baseline_set",
		mcp.WithDescription("Set baseline server config in SQLite config (validated before saving; daemon restart required)."),
		mcp.WithObject("baseline", mcp.Required(), mcp.Description("Baseline JSON object matching scheduler.baseline")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		err := svc.PutConfigSection(ctx, domain.ConfigSectionBaseline, json.RawMessage(jsonArgBytes(req, "baseline")))
		return controlMCPResult(map[string]any{"section": domain.ConfigSectionBaseline, "restart_required": true}, err)
	})

	s.AddTool(mcp.NewTool("config_gpu_clocks_set",
		mcp.WithDescription("Set gpu_clocks external plugin config in SQLite config (validated before saving; daemon restart required)."),
		mcp.WithObject("gpu_clocks", mcp.Required(), mcp.Description("GPU clocks JSON object matching scheduler.gpu_clocks")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		err := svc.PutConfigSection(ctx, domain.ConfigSectionGPUClocks, json.RawMessage(jsonArgBytes(req, "gpu_clocks")))
		return controlMCPResult(map[string]any{"section": domain.ConfigSectionGPUClocks, "restart_required": true}, err)
	})
}

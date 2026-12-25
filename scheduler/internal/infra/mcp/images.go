// SPDX-License-Identifier: Apache-2.0
package mcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func controlMCPResult(v any, err error) (*mcp.CallToolResult, error) {
	if err != nil {
		if errors.Is(err, rootdomain.ErrValidation) || errors.Is(err, domain.ErrNotFound) || errors.Is(err, rootdomain.ErrNotFound) {
			return mcp.NewToolResultError(err.Error()), nil
		}
		return result(v, err)
	}
	return result(v, nil)
}

func jsonArgBytes(req mcp.CallToolRequest, key string) []byte {
	switch v := req.GetArguments()[key].(type) {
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

func addImageTools(s *server.MCPServer, svc *service.Service) {
	s.AddTool(mcp.NewTool("image_list",
		mcp.WithDescription("List container images currently stored in the host runtime."),
	), func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		imgs, err := svc.ListImages(ctx)
		return controlMCPResult(map[string]any{"images": imgs}, err)
	})

	s.AddTool(mcp.NewTool("image_pull",
		mcp.WithDescription("Pull a container image from a registry through Nexus (no direct podman CLI required). Set async=true to run in background and poll with image_task_get."),
		mcp.WithString("ref", mcp.Required(), mcp.Description("Container image reference, e.g. ghcr.io/gufo-org/toolboxes/gufo-runtime:0.41.0")),
		mcp.WithBoolean("async", mcp.Description("Run pull in background and return an image task ID")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ref := req.GetString("ref", "")
		if req.GetBool("async", false) {
			return controlMCPResult(svc.StartPullImage(ctx, ref))
		}
		return controlMCPResult(svc.PullImage(ctx, ref))
	})

	s.AddTool(mcp.NewTool("image_sync",
		mcp.WithDescription("Stream a container image directly from a configured cluster peer (routing over healthy cluster.links when configured) into this host's image store."),
		mcp.WithString("ref", mcp.Required(), mcp.Description("Container image reference to sync from the peer")),
		mcp.WithString("peer", mcp.Required(), mcp.Description("Configured peer name from peers.list")),
		mcp.WithString("link", mcp.Description("Optional named link in cluster.links to route the transfer")),
		mcp.WithBoolean("async", mcp.Description("Run peer sync in background and return an image task ID")),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ref := req.GetString("ref", "")
		peer := req.GetString("peer", "")
		link := req.GetString("link", "")
		if req.GetBool("async", false) {
			return controlMCPResult(svc.StartSyncImageFromPeer(ctx, peer, ref, link))
		}
		return controlMCPResult(svc.SyncImageFromPeer(ctx, peer, ref, link))
	})

	s.AddTool(mcp.NewTool("image_task_get",
		mcp.WithDescription("Inspect the status and result of an asynchronous image_pull or image_sync task."),
		mcp.WithString("id", mcp.Required(), mcp.Description("Image task ID returned by async image_pull or image_sync")),
	), func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		id := req.GetString("id", "")
		task, ok := svc.GetImageTask(id)
		if !ok {
			return mcp.NewToolResultError("image task not found: " + id), nil
		}
		return controlMCPResult(task, nil)
	})
}

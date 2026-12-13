// SPDX-License-Identifier: Apache-2.0
package mcp_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/internal/app"
	nexusmcp "github.com/Work-Fort/Nexus/internal/infra/mcp"
)

func TestDriveToolsDeclareAttachAndCloneFlags(t *testing.T) {
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	nexusmcp.RegisterTools(s, &app.VMService{}, nil)

	resp := s.HandleMessage(context.Background(),
		json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var list struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				InputSchema struct {
					Properties map[string]struct {
						Type string `json:"type"`
					} `json:"properties"`
				} `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := map[string]string{"drive_attach": "read_only", "drive_clone": "allow_live"}
	for _, tool := range list.Result.Tools {
		if prop, ok := want[tool.Name]; ok {
			if tool.InputSchema.Properties[prop].Type != "boolean" {
				t.Errorf("%s: missing boolean %q", tool.Name, prop)
			}
			delete(want, tool.Name)
		}
	}
	if len(want) != 0 {
		t.Errorf("tools not registered: %v", want)
	}
}

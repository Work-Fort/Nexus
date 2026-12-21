// SPDX-License-Identifier: Apache-2.0
package mcp_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/server"

	"github.com/Work-Fort/Nexus/internal/app"
	nexusmcp "github.com/Work-Fort/Nexus/internal/infra/mcp"
)

func TestVMToolsDeclareMemoryMiB(t *testing.T) {
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	nexusmcp.RegisterTools(s, &app.VMService{}, nil)

	raw, err := json.Marshal(s.HandleMessage(context.Background(),
		json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	if err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
	}
	seen := 0
	for _, tool := range list.Result.Tools {
		if tool.Name != "vm_create" && tool.Name != "vm_update_resources" {
			continue
		}
		seen++
		for _, prop := range []string{"memory_mib", "memory_gib", "cores"} {
			if tool.InputSchema.Properties[prop].Type != "number" {
				t.Errorf("%s: missing number %q", tool.Name, prop)
			}
		}
	}
	if seen != 2 {
		t.Errorf("found %d of vm_create and vm_update_resources", seen)
	}
}

// memory_mib and memory_gib that disagree are refused before anything is
// created or changed.
func TestVMToolsRefuseDisagreeingMemory(t *testing.T) {
	s := server.NewMCPServer("test", "1", server.WithToolCapabilities(true))
	nexusmcp.RegisterTools(s, &app.VMService{}, nil)
	for _, call := range []string{
		`{"name":"vm_create","arguments":{"name":"lead","memory_mib":768,"memory_gib":1}}`,
		`{"name":"vm_update_resources","arguments":{"id":"lead","memory_mib":768,"memory_gib":1}}`,
	} {
		raw, err := json.Marshal(s.HandleMessage(context.Background(),
			json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+call+`}`)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"isError":true`) || !strings.Contains(string(raw), "disagree") {
			t.Errorf("%s: %s", call, raw)
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"testing"

	"github.com/Work-Fort/Nexus/internal/cli/vmcli"
)

func TestHandleStreamingNotification_Stdout(t *testing.T) {
	payload := `{"jsonrpc":"2.0","method":"run_command.stdout","params":{"chunk":"hello\n"}}`
	if !vmcli.HandleStreamingNotification(payload) {
		t.Fatal("expected true for run_command.stdout")
	}
}

func TestHandleStreamingNotification_Stderr(t *testing.T) {
	payload := `{"jsonrpc":"2.0","method":"run_command.stderr","params":{"chunk":"warn\n"}}`
	if !vmcli.HandleStreamingNotification(payload) {
		t.Fatal("expected true for run_command.stderr")
	}
}

func TestHandleStreamingNotification_OtherMethod(t *testing.T) {
	payload := `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}`
	if vmcli.HandleStreamingNotification(payload) {
		t.Fatal("expected false for non-streaming notification")
	}
}

func TestHandleStreamingNotification_InvalidJSON(t *testing.T) {
	if vmcli.HandleStreamingNotification("not json") {
		t.Fatal("expected false for invalid JSON")
	}
}

func TestHandleStreamingNotification_ToolResult(t *testing.T) {
	payload := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`
	if vmcli.HandleStreamingNotification(payload) {
		t.Fatal("expected false for tool result (no method field)")
	}
}

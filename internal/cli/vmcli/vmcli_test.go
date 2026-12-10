// SPDX-License-Identifier: Apache-2.0
package vmcli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewCommandsAndListVMs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/vms" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{"id":"vm-1","name":"alpha","state":"running","ip":"172.16.0.2"}]`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	rt := &Runtime{Addr: srv.URL, JSON: true}
	cmds := NewCommands(rt)
	if len(cmds) != 6 {
		t.Fatalf("expected 6 top-level VM CLI commands, got %d", len(cmds))
	}
	vmCmd := cmds[0]
	vmCmd.SetArgs([]string{"list"})
	if err := vmCmd.Execute(); err != nil {
		t.Fatalf("vm list: %v", err)
	}
}

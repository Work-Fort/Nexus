// SPDX-License-Identifier: Apache-2.0
package client_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/cmd/client"
	"github.com/spf13/cobra"
)

func runClientSubcommand(t *testing.T, srv *httptest.Server, args ...string) string {
	t.Helper()
	var buf bytes.Buffer
	root := &cobra.Command{Use: "nexus"}
	root.SetOut(&buf)
	root.SetErr(&buf)
	for _, c := range client.Commands(func() string { return srv.URL }, nil, nil) {
		root.AddCommand(c)
	}
	root.SetArgs(args)
	if err := root.Execute(); err != nil {
		t.Fatalf("nexus %v failed: %v\noutput: %s", args, err, buf.String())
	}
	return buf.String()
}

func TestImageCommands(t *testing.T) {
	var saw []string
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		saw = append(saw, r.Method+" "+r.URL.Path+" "+string(body))
		rw.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/images":
			_, _ = rw.Write([]byte(`{"images":[{"ref":"ghcr.io/example/rt:1","id":"sha256:abc","size_bytes":2048}]}`))
		case "/v1/images/pull":
			var req map[string]any
			_ = json.Unmarshal(body, &req)
			if async, _ := req["async"].(bool); async {
				rw.WriteHeader(http.StatusAccepted)
				_, _ = rw.Write([]byte(`{"id":"img_pull_1","op":"pull","ref":"ghcr.io/example/rt:1","status":"running"}`))
				return
			}
			_, _ = rw.Write([]byte(`{"ref":"ghcr.io/example/rt:1","id":"sha256:abc","source":"registry"}`))
		case "/v1/images/sync":
			_, _ = rw.Write([]byte(`{"ref":"local/img:1","id":"sha256:def","source":"peer:node-b"}`))
		case "/v1/images/tasks":
			_, _ = rw.Write([]byte(`{"tasks":[{"id":"img_pull_1","op":"pull","status":"done","ref":"ghcr.io/example/rt:1"}]}`))
		case "/v1/images/tasks/img_pull_1":
			_, _ = rw.Write([]byte(`{"id":"img_pull_1","op":"pull","status":"done","ref":"ghcr.io/example/rt:1"}`))
		default:
			http.NotFound(rw, r)
		}
	}))
	defer srv.Close()

	if out := runClientSubcommand(t, srv, "image", "list"); !strings.Contains(out, "ghcr.io/example/rt:1") {
		t.Fatalf("image list out = %s", out)
	}
	if out := runClientSubcommand(t, srv, "image", "pull", "ghcr.io/example/rt:1"); !strings.Contains(out, "pulled ghcr.io/example/rt:1") {
		t.Fatalf("image pull out = %s", out)
	}
	if out := runClientSubcommand(t, srv, "image", "pull", "--async", "ghcr.io/example/rt:1"); !strings.Contains(out, "img_pull_1") {
		t.Fatalf("image pull --async out = %s", out)
	}
	if out := runClientSubcommand(t, srv, "image", "sync", "--from", "node-b", "--link", "lan", "local/img:1"); !strings.Contains(out, "synced local/img:1") {
		t.Fatalf("image sync out = %s", out)
	}
	if out := runClientSubcommand(t, srv, "image", "tasks"); !strings.Contains(out, "img_pull_1") {
		t.Fatalf("image tasks out = %s", out)
	}
	if out := runClientSubcommand(t, srv, "image", "task", "img_pull_1"); !strings.Contains(out, "done") {
		t.Fatalf("image task out = %s", out)
	}
	if len(saw) != 6 || !strings.Contains(saw[3], `"peer":"node-b"`) || !strings.Contains(saw[3], `"link":"lan"`) {
		t.Fatalf("unexpected requests: %v", saw)
	}
}

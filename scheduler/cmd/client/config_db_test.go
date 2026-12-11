// SPDX-License-Identifier: Apache-2.0
package client_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/scheduler/cmd/client"
)

func runConfigSubcommand(t *testing.T, srv *httptest.Server, stdin string, args ...string) string {
	t.Helper()
	var buf bytes.Buffer
	conf := &cobra.Command{Use: "config"}
	conf.SetOut(&buf)
	conf.SetErr(&buf)
	if stdin != "" {
		conf.SetIn(strings.NewReader(stdin))
	}
	for _, sc := range client.ConfigCommands(func() string { return srv.URL }) {
		conf.AddCommand(sc)
	}
	conf.SetArgs(args)
	if err := conf.Execute(); err != nil {
		t.Fatalf("config %v failed: %v\noutput: %s", args, err, buf.String())
	}
	return buf.String()
}

func TestConfigDBCommands(t *testing.T) {
	var requests []string
	var lastImport map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, r.Method+" "+r.URL.Path)
		rw.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/config":
			_, _ = rw.Write([]byte(`{"tools":{"bench":{"argv":["/bin/echo"]}},"engines":{}}`))
		case "/v1/config/import":
			_ = json.Unmarshal(body, &lastImport)
			_, _ = rw.Write([]byte(`{"restart_required":true}`))
		case "/v1/config/tools/bench":
			_, _ = rw.Write([]byte(`{"name":"bench","restart_required":true}`))
		case "/v1/config/gpu-clocks":
			if r.Method == http.MethodGet {
				_, _ = rw.Write([]byte(`{"driver":"none"}`))
				return
			}
			_, _ = rw.Write([]byte(`{"section":"gpu_clocks","restart_required":true}`))
		default:
			_, _ = rw.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	if out := runConfigSubcommand(t, srv, "", "show"); !strings.Contains(out, `"bench"`) {
		t.Fatalf("config show = %s", out)
	}
	if out := runConfigSubcommand(t, srv, `{"argv":["/bin/echo"]}`, "tool", "set", "bench", "-"); !strings.Contains(out, `"restart_required":true`) {
		t.Fatalf("config tool set = %s", out)
	}
	if out := runConfigSubcommand(t, srv, `{"driver":"none"}`, "gpu-clocks", "set", "-"); !strings.Contains(out, `"gpu_clocks"`) {
		t.Fatalf("config gpu-clocks set = %s", out)
	}

	// Test importing from YAML config file
	ymlPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(ymlPath, []byte("scheduler:\n  tools:\n    mytool:\n      argv: [\"/bin/true\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runConfigSubcommand(t, srv, "", "import", "--overwrite", ymlPath)
	if ow, _ := lastImport["overwrite"].(bool); !ow {
		t.Fatalf("expected overwrite=true in import payload, got %+v", lastImport)
	}
	toolsMap, _ := lastImport["tools"].(map[string]any)
	if _, ok := toolsMap["mytool"]; !ok {
		t.Fatalf("expected mytool imported from YAML, got %+v", lastImport)
	}
}

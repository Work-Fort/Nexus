// SPDX-License-Identifier: Apache-2.0
package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	vmhttp "github.com/Work-Fort/Nexus/internal/infra/httpapi"
	nexusmcp "github.com/Work-Fort/Nexus/internal/infra/mcp"
	"github.com/Work-Fort/Nexus/internal/infra/remotedev"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
	schedcmd "github.com/Work-Fort/Nexus/scheduler/cmd"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/spf13/cobra"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestUnifiedDaemonListenerAndSingleMCP(t *testing.T) {
	dir := t.TempDir()
	for _, k := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"} {
		t.Setenv(k, filepath.Join(dir, k))
	}
	fakeRoot := filepath.Join(dir, "fake")
	_ = os.MkdirAll(fakeRoot, 0o755)
	unitBytes := []byte("[Container]\nImage=ghcr.io/example/gufo:main\n")
	_ = os.WriteFile(filepath.Join(fakeRoot, "gufo.container"), unitBytes, 0o600)
	unitSum := sha256.Sum256(unitBytes)
	unitSHA := hex.EncodeToString(unitSum[:])

	addr := freeAddr(t)
	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := fmt.Sprintf(`scheduler:
  enabled: true
  listen: [%q]
  server:
    base_url: %q
  baseline:
    unit_sha256: %q
  db: %q
  results_root: %q
  log_level: error
  no_model_server: true
  machine:
    name: unified-node
    kind: fake
    fake_root: %q
  ntfy:
    sink_file: %q
  runner:
    step_launch: detached
  tools:
    echo:
      argv: ["/bin/echo"]
`, addr, "http://"+addr, unitSHA, filepath.Join(dir, "sched.db"), filepath.Join(dir, "results"), fakeRoot, filepath.Join(dir, "ntfy.log"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	tmpRoot := &cobra.Command{Use: "nexus"}
	cli := schedcmd.Mount(tmpRoot, "test")
	tmpRoot.SetArgs([]string{"--config", cfgPath})
	if err := tmpRoot.PersistentFlags().Parse([]string{"--config", cfgPath}); err != nil {
		t.Fatal(err)
	}
	on, err := cli.LoadDaemon("")
	if err != nil || !on {
		t.Fatalf("LoadDaemon: on=%v err=%v", on, err)
	}
	if err := cli.CheckDaemon(); err != nil {
		t.Fatalf("CheckDaemon: %v", err)
	}

	vmStore, err := sqlite.Open(filepath.Join(dir, "vm.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vmStore.Close() })
	vmHealth := app.NewHealthService()
	rdev := remotedev.New(remotedev.Options{})
	t.Cleanup(rdev.Close)
	vmSvc := app.NewVMService(vmStore, nil, nil, app.WithHealth(vmHealth), app.WithRemoteDevices(rdev))

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- cli.RunDaemonWithOptions(ctx, schedcmd.DaemonOptions{
			ExtraRoutes: func(mux *http.ServeMux) {
				vmhttp.RegisterVMRoutes(mux, vmSvc, vmHealth)
				vmhttp.RegisterRemoteDeviceRoutes(mux, rdev, vmSvc.CallerPolicy)
			},
			RemoteDevices:     rdev,
			StorageWarnings:   []string{"drives share a filesystem"},
			BtrfsSharedRoot:   true,
			OnExecLimitsReady: execLimitsHook(vmSvc),
			ExtraMCPTools: []func(*mcpserver.MCPServer){
				func(s *mcpserver.MCPServer) {
					nexusmcp.RegisterTools(s, vmSvc, vmHealth)
				},
			},
		})
	}()

	hc := &http.Client{Timeout: 2 * time.Second}
	base := "http://" + addr
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := hc.Get(base + "/v1/health")
		if err == nil && resp.StatusCode == http.StatusOK {
			_ = resp.Body.Close()
			break
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("timed out waiting for unified listener %s: %v", base, err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	for _, path := range []string{"/v1/health", "/health", "/v1/jobs", "/v1/vms", "/v1/node/status", "/v1/storage/nfs", "/v1/remote-devices"} {
		resp, err := hc.Get(base + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			cancel()
			t.Fatalf("GET %s failed: resp=%v err=%v", path, resp, err)
		}
		_ = resp.Body.Close()
	}

	// The storage warnings found at start reach the node status and the metrics.
	for path, want := range map[string]string{
		"/v1/node/status": `"storage_warnings":["drives share a filesystem"]`,
		"/metrics":        "\nnexus_storage_btrfs_shared_root 1\n",
		"/v1/health":      `{"status":"healthy"}`,
	} {
		resp, err := hc.Get(base + path)
		if err != nil {
			cancel()
			t.Fatalf("GET %s: %v", path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.Contains(string(body), want) {
			cancel()
			t.Fatalf("GET %s = %s, want it to contain %q", path, body, want)
		}
	}

	// The VM service reads the exec limits live from the daemon's config store.
	put, err := http.NewRequest(http.MethodPut, base+"/v1/config/exec", strings.NewReader(`{"max_output_bytes":123}`))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	putResp, err := hc.Do(put)
	if err != nil || putResp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("PUT /v1/config/exec: resp=%v err=%v", putResp, err)
	}
	_ = putResp.Body.Close()
	if l, err := vmSvc.ExecLimits(ctx); err != nil || l.MaxOutputBytes != 123 {
		cancel()
		t.Fatalf("VM service exec limits = %+v, %v; want max_output_bytes 123", l, err)
	}

	// Single /mcp endpoint exposes both scheduler tools (job_list) and VM tools (vm_create).
	listReq := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	resp, err := hc.Post(base+"/mcp", "application/json", strings.NewReader(listReq))
	if err != nil || resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("POST /mcp tools/list: resp=%v err=%v", resp, err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("RunDaemonWithOptions: %v", err)
	}

	var parsed struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		t.Fatalf("unmarshal tools/list (%s): %v", string(bodyBytes), err)
	}
	names := make(map[string]bool, len(parsed.Result.Tools))
	for _, tl := range parsed.Result.Tools {
		names[tl.Name] = true
	}
	if !names["job_list"] || !names["vm_create"] {
		t.Fatalf("unified /mcp missing expected tools; got %d tools (job_list=%v vm_create=%v)",
			len(names), names["job_list"], names["vm_create"])
	}
}

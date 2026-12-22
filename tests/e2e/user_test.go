// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/nexus-e2e/harness"
)

// TestRootRefusedUnderEnforce: under vm-root-check: enforce an image that runs
// as root needs allow_root and a reason. RawRequest sends the body as it is,
// without the harness's opt-in.
func TestRootRefusedUnderEnforce(t *testing.T) {
	_, c := startDaemon(t, harness.WithRootCheck("enforce"))

	for _, body := range []string{
		`{"name":"root","image":"docker.io/library/nginx:alpine"}`,
		`{"name":"root","image":"docker.io/nginxinc/nginx-unprivileged:alpine","user":"0:101"}`,
	} {
		resp, err := c.RawRequest("POST", "/v1/vms", strings.NewReader(body))
		if err != nil {
			t.Fatalf("raw request: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("%s: status %d, want 403", body, resp.StatusCode)
		}
	}
	resp, err := c.RawRequest("POST", "/v1/vms", strings.NewReader(`{"name":"root","allow_root":true}`))
	if err != nil {
		t.Fatalf("raw request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Errorf("allow_root without a reason: status %d, want 400", resp.StatusCode)
	}
	vms, err := c.ListVMs()
	if err != nil {
		t.Fatalf("list VMs: %v", err)
	}
	if len(vms) != 0 {
		t.Errorf("refused VMs were kept: %+v", vms)
	}
	// Nothing was left behind under the name.
	if _, err := c.CreateVMWithImage("root", "agent", "docker.io/library/nginx:alpine"); err != nil {
		t.Fatalf("create with the opt-in: %v", err)
	}
}

// TestRootWarnByDefault: under vm-root-check: warn (the default) a root image
// without the opt-in is created; field checks still answer 400.
func TestRootWarnByDefault(t *testing.T) {
	_, c := startDaemon(t)

	resp, err := c.RawRequest("POST", "/v1/vms", strings.NewReader(`{"name":"root","image":"docker.io/library/nginx:alpine"}`))
	if err != nil {
		t.Fatalf("raw request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Errorf("root image without opt-in: status %d, want 201", resp.StatusCode)
	}
	resp, err = c.RawRequest("POST", "/v1/vms", strings.NewReader(`{"name":"bad","user":"1000"}`))
	if err != nil {
		t.Fatalf("raw request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Errorf("bare uid: status %d, want 400", resp.StatusCode)
	}
}

// TestVMUser: the VM's user and additional groups apply to the container and
// to exec in it.
func TestVMUser(t *testing.T) {
	_, c := startDaemon(t)

	vm, err := c.CreateVMWithBody(`{"name":"unpriv","image":"docker.io/nginxinc/nginx-unprivileged:alpine","user":"101:101","additional_gids":[44,105]}`)
	if err != nil {
		t.Fatalf("create VM: %v", err)
	}
	if err := c.StartVM(vm.ID); err != nil {
		t.Fatalf("start VM: %v", err)
	}
	var result *harness.ExecResult
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if result, err = c.ExecVM(vm.ID, []string{"id"}); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	out := result.Stdout
	if !strings.Contains(out, "uid=101") || !strings.Contains(out, "gid=101") || !strings.Contains(out, "44") || !strings.Contains(out, "105") {
		t.Errorf("id = %q, want uid 101, gid 101 and groups 44 and 105", out)
	}
}

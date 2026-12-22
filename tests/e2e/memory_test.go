// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/nexus-e2e/harness"
)

// A VM created with memory_mib runs with exactly that cgroup memory limit.
func TestCreateVMMemoryMiB(t *testing.T) {
	_, c := startDaemon(t)

	vm, err := c.CreateVMWithBody(`{"name":"test-mem-mib","tags":["agent"],"image":"docker.io/library/nginx:alpine","memory_mib":768}`)
	if err != nil {
		t.Fatalf("create VM: %v", err)
	}
	if vm.MemoryMiB != 768 || vm.MemoryGiB != 1 {
		t.Fatalf("memory_mib = %d, memory_gib = %d; want 768, 1", vm.MemoryMiB, vm.MemoryGiB)
	}
	if err := c.StartVM(vm.ID); err != nil {
		t.Fatalf("start VM: %v", err)
	}

	var result *harness.ExecResult
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		result, err = c.ExecVM(vm.ID, []string{"cat", "/sys/fs/cgroup/memory.max"})
		if err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if got := strings.TrimSpace(result.Stdout); got != "805306368" {
		t.Errorf("memory.max = %q, want 805306368 (768 MiB); stderr: %s", got, result.Stderr)
	}
}

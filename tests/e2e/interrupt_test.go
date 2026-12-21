// SPDX-License-Identifier: Apache-2.0
package e2e

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/Work-Fort/nexus-e2e/harness"
)

func wantConflict(t *testing.T, what string, err error) {
	t.Helper()
	var apiErr *harness.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict {
		t.Fatalf("%s: err = %v, want 409", what, err)
	}
}

func execUntilOK(t *testing.T, c *harness.Client, id string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		res, err := c.ExecVM(id, []string{"true"})
		if err == nil && res.ExitCode == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("exec in vm: %v %+v", err, res)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Interrupt freezes a runc VM through the cgroup freezer and holds it: start
// and resume are refused until the hold is released, and the thawed VM works.
func TestInterruptPauseResumeRunc(t *testing.T) {
	_, c := startDaemon(t)
	vm, err := c.CreateVMWithImageAndRestartPolicy("test-interrupt", "agent", "docker.io/library/nginx:alpine", "always", "immediate")
	if err != nil {
		t.Fatalf("create VM: %v", err)
	}
	if err := c.StartVM(vm.ID); err != nil {
		t.Fatalf("start VM: %v", err)
	}
	execUntilOK(t, c, vm.ID)

	got, err := c.VMAction(vm.ID, "interrupt")
	if err != nil {
		t.Fatalf("interrupt: %v", err)
	}
	if got.State != "paused" || !got.Held {
		t.Fatalf("interrupted vm: state %q held %v, want paused and held", got.State, got.Held)
	}
	if list, err := c.ListVMs(); err != nil {
		t.Fatalf("list: %v", err)
	} else {
		for _, v := range list {
			if v.ID == vm.ID && v.State != "paused" {
				t.Fatalf("list shows state %q, want paused", v.State)
			}
		}
	}
	_, err = c.VMAction(vm.ID, "resume")
	wantConflict(t, "resume held vm", err)
	wantConflict(t, "start held vm", c.StartVM(vm.ID))

	// A stale generation is refused; release with resume thaws the VM.
	_, err = c.VMAction(vm.ID, fmt.Sprintf("release?generation=%d", got.HoldGeneration+1))
	wantConflict(t, "stale release", err)
	if got, err = c.VMAction(vm.ID, fmt.Sprintf("release?generation=%d&resume=true", got.HoldGeneration)); err != nil || got.Held || got.State != "running" {
		t.Fatalf("release with resume: %v, %+v", err, got)
	}
	execUntilOK(t, c, vm.ID)

	// Plain pause and resume, without a hold.
	if got, err = c.VMAction(vm.ID, "pause"); err != nil || got.State != "paused" || got.Held {
		t.Fatalf("pause: %v, %+v", err, got)
	}
	if got, err = c.VMAction(vm.ID, "resume"); err != nil || got.State != "running" {
		t.Fatalf("resume: %v, %+v", err, got)
	}
	execUntilOK(t, c, vm.ID)
}

// Releasing an interrupt stops the frozen VM by default: it is never thawed,
// and the next start is a fresh launch.
func TestInterruptReleaseStopsRunc(t *testing.T) {
	_, c := startDaemon(t)
	vm, err := c.CreateVMWithImageAndRestartPolicy("test-interrupt-release", "agent", "docker.io/library/nginx:alpine", "always", "immediate")
	if err != nil {
		t.Fatalf("create VM: %v", err)
	}
	if err := c.StartVM(vm.ID); err != nil {
		t.Fatalf("start VM: %v", err)
	}
	execUntilOK(t, c, vm.ID)
	got, err := c.VMAction(vm.ID, "interrupt")
	if err != nil {
		t.Fatalf("interrupt: %v", err)
	}
	began := time.Now()
	if got, err = c.VMAction(vm.ID, fmt.Sprintf("release?generation=%d", got.HoldGeneration)); err != nil || got.Held || got.State != "stopped" {
		t.Fatalf("release: %v, %+v; want stopped and not held", err, got)
	}
	if d := time.Since(began); d > 8*time.Second {
		t.Errorf("releasing an interrupted vm took %v; it should be killed at once", d)
	}
	if err := c.StartVM(vm.ID); err != nil {
		t.Fatalf("start after release: %v", err)
	}
	execUntilOK(t, c, vm.ID)
}

// A stop of an interrupted VM kills it at once, and the hold keeps its
// restart policy from bringing it back.
func TestInterruptThenStopRunc(t *testing.T) {
	_, c := startDaemon(t)
	vm, err := c.CreateVMWithImageAndRestartPolicy("test-interrupt-stop", "agent", "docker.io/library/nginx:alpine", "always", "immediate")
	if err != nil {
		t.Fatalf("create VM: %v", err)
	}
	if err := c.StartVM(vm.ID); err != nil {
		t.Fatalf("start VM: %v", err)
	}
	execUntilOK(t, c, vm.ID)
	if _, err := c.VMAction(vm.ID, "interrupt"); err != nil {
		t.Fatalf("interrupt: %v", err)
	}

	began := time.Now()
	if err := c.StopVM(vm.ID); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if d := time.Since(began); d > 8*time.Second {
		t.Errorf("stopping a paused vm took %v; it should be killed at once", d)
	}
	got, err := c.GetVM(vm.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.State != "stopped" || !got.Held {
		t.Fatalf("vm after stop: state %q held %v, want stopped and held", got.State, got.Held)
	}
	wantConflict(t, "start held vm", c.StartVM(vm.ID))
	if _, err := c.VMAction(vm.ID, fmt.Sprintf("release?generation=%d", got.HoldGeneration)); err != nil {
		t.Fatalf("release: %v", err)
	}
	if err := c.StartVM(vm.ID); err != nil {
		t.Fatalf("start after release: %v", err)
	}
}

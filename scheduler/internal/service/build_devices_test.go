// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// containerProfile turns the test profile into a one-step container profile whose step the
// capture runner "runs" (it only writes the artifact).
func containerProfile(be *buildEnv) {
	be.cmds.StepRunner = captureStepRunner{StepRunner: be.cmds.StepRunner}
	be.prof.Wrapper = nil
	be.prof.Image = "localhost/render:1"
	be.prof.Steps = []domain.BuildStep{{Name: "render", Argv: []string{"blender", "-b"}}}
	be.prof.Artifacts = []string{"out.bin"}
}

func runContainerBuild(t *testing.T, be *buildEnv, id string) (domain.StepCommand, *domain.Job) {
	t.Helper()
	be.submit(be.buildDoc(id, "main"))
	be.run(be.is(id, domain.JobDone), nil)
	cmds := be.cmds.all()
	if len(cmds) != 1 {
		t.Fatalf("commands = %d, want 1", len(cmds))
	}
	return cmds[0], be.job(id)
}

func hasSeq(argv []string, seq ...string) bool {
	for i := 0; i+len(seq) <= len(argv); i++ {
		if slices.Equal(argv[i:i+len(seq)], seq) {
			return true
		}
	}
	return false
}

// An AMD GPU profile: the container gets /dev/kfd and the render node with the caller's groups,
// the claim as its own memory limit with no swap, a fixed name that a run again replaces, and
// the job's and the step's labels; the job carries the profile's placement requirements.
func TestBuildProfileGPUDevicesOnPodman(t *testing.T) {
	be := newBuildEnv(t, 4)
	be.inv = fakeInventory{inv: rootdomain.HostInventory{
		Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
			rootdomain.DeviceClassGPU: {{Path: "/dev/kfd", Shared: true}, {Path: "/dev/dri/renderD128", Shared: true}},
		},
		Capabilities: map[string]bool{"gpu.amd": true, "amdgpu": true},
	}}
	be.build()
	containerProfile(be)
	be.prof.Devices = []rootdomain.DeviceClass{rootdomain.DeviceClassGPU}
	be.prof.Capabilities = []string{"gpu.amd"}

	cmd, job := runContainerBuild(t, be, "b-gpu")
	argv := cmd.Argv
	for _, seq := range [][]string{
		{"podman", "run", "--rm", "-i", "--replace", "--name", "nexus-step-b-gpu-1"},
		{"-l", "nexus.job=b-gpu"},
		{"-l", "nexus.step=render"},
		{"--memory", "4g", "--memory-swap", "4g"},
		{"--device", "/dev/kfd:/dev/kfd:rwm"},
		{"--device", "/dev/dri/renderD128:/dev/dri/renderD128:rwm"},
		{"--group-add", "keep-groups"},
		{"localhost/render:1", "blender", "-b"},
	} {
		if !hasSeq(argv, seq...) {
			t.Errorf("argv %q lacks %q", argv, seq)
		}
	}
	if slices.Contains(argv, "--network=none") {
		t.Errorf("argv %q has --network=none without network: none", argv)
	}
	eq(t, "container name", cmd.ContainerName, "nexus-step-b-gpu-1")
	eq(t, "the step's recorded container", job.Run.Steps[1].Container, "nexus-step-b-gpu-1")
	if !slices.Contains(job.Spec.DeviceClasses, rootdomain.DeviceClassGPU) || !slices.Contains(job.Spec.Capabilities, "gpu.amd") {
		t.Errorf("the job's placement requirements: %v %v", job.Spec.DeviceClasses, job.Spec.Capabilities)
	}
	eq(t, "containerd hint: memory", cmd.MemoryBytes, int64(4)<<30)
}

// An NVIDIA profile gets the CDI device by name and no raw-device group handling.
func TestBuildProfileNvidiaCDIOnPodman(t *testing.T) {
	be := newBuildEnv(t, 2)
	be.inv = fakeInventory{inv: rootdomain.HostInventory{
		Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
			rootdomain.DeviceClassGPU: {{Path: "nvidia.com/gpu=all", Shared: true}},
		},
		Capabilities: map[string]bool{"gpu.nvidia": true, "cuda": true},
	}}
	be.build()
	containerProfile(be)
	be.prof.Devices = []rootdomain.DeviceClass{rootdomain.DeviceClassGPU}
	be.prof.Capabilities = []string{"gpu.nvidia"}

	cmd, _ := runContainerBuild(t, be, "b-nv")
	if !hasSeq(cmd.Argv, "--device", "nvidia.com/gpu=all") {
		t.Errorf("argv %q lacks the CDI device", cmd.Argv)
	}
	if slices.Contains(cmd.Argv, "keep-groups") {
		t.Errorf("argv %q keeps groups for a CDI-only device", cmd.Argv)
	}
}

// An offline profile runs with no network but loopback, and needs no inventory.
func TestBuildProfileNetworkNoneOnPodman(t *testing.T) {
	be := newBuildEnv(t, 2)
	containerProfile(be)
	be.prof.Network = "none"

	cmd, _ := runContainerBuild(t, be, "b-off")
	if !slices.Contains(cmd.Argv, "--network=none") {
		t.Errorf("argv %q lacks --network=none", cmd.Argv)
	}
	if slices.Contains(cmd.Argv, "--device") {
		t.Errorf("argv %q has devices the profile did not ask for", cmd.Argv)
	}
	eq(t, "containerd hint: network", cmd.Network, rootdomain.NetworkNone)
}

// A machine without the profile's GPU or vendor refuses the build at submit, so a cluster
// head places it on a member that has them.
func TestBuildProfileDevicesRefusedWithoutHardware(t *testing.T) {
	be := newBuildEnv(t, 2)
	be.inv = fakeInventory{inv: rootdomain.HostInventory{
		Devices:      map[rootdomain.DeviceClass][]rootdomain.HostDevice{rootdomain.DeviceClassGPU: {{Path: "/dev/kfd"}}},
		Capabilities: map[string]bool{"gpu.amd": true},
	}}
	be.build()
	containerProfile(be)
	ctx := context.Background()

	be.prof.Devices = []rootdomain.DeviceClass{rootdomain.DeviceClassGPU}
	be.prof.Capabilities = []string{"gpu.nvidia"}
	if _, err := be.svc.Submit(ctx, []byte(be.buildDoc("b-x", "main"))); err == nil || !strings.Contains(err.Error(), `lacks required capability "gpu.nvidia"`) {
		t.Errorf("a build needing gpu.nvidia on an AMD machine: %v", err)
	}
	be.prof.Devices = []rootdomain.DeviceClass{rootdomain.DeviceClassNPU}
	be.prof.Capabilities = nil
	if _, err := be.svc.Submit(ctx, []byte(be.buildDoc("b-y", "main"))); err == nil || !strings.Contains(err.Error(), "lacks required npu device") {
		t.Errorf("a build needing an npu on a machine without: %v", err)
	}
}

// removerLog is the command log that also records the containers the runner asks it to remove.
type removerLog struct {
	*cmdLog
	mu      sync.Mutex
	removed []string
}

func (r *removerLog) RemoveContainer(_ context.Context, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removed = append(r.removed, name)
}

// A daemon stopped in the middle of a container step: stopping the step removes its container
// (podman rm -f), and the next daemon removes it again before it runs the step once more.
func TestBuildContainerRemovedOnStopAndRestart(t *testing.T) {
	be := newBuildEnv(t, 2)
	bin := filepath.Join(be.dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	hold := filepath.Join(be.dir, "hold")
	rmLog := filepath.Join(be.dir, "podman-rm.log")
	be.write("../hold", "")
	// a stand-in podman: "rm" is logged, "run" holds while the hold file exists, then writes
	// the artifact
	script := "#!/bin/sh\nif [ \"$1\" = rm ]; then echo \"$@\" >> " + rmLog + "; exit 0; fi\n" +
		"while [ -e " + hold + " ]; do sleep 0.05; done\ntouch out.bin\n"
	if err := os.WriteFile(filepath.Join(bin, "podman"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	rl := &removerLog{cmdLog: be.cmds}
	be.steps = rl
	be.build()
	be.prof.Wrapper = nil
	be.prof.Image = "localhost/render:1"
	be.prof.Steps = []domain.BuildStep{{Name: "render", Argv: []string{"blender", "-b"}}}
	be.prof.Artifacts = []string{"out.bin"}

	be.submit(be.buildDoc("b-rs", "main"))
	be.run(func() bool {
		j := be.job("b-rs")
		return len(j.Run.Steps) > 1 && j.Run.Steps[1].PID != 0
	}, nil) // the runner stops mid-step
	if b, _ := os.ReadFile(rmLog); !strings.Contains(string(b), "rm -f --ignore --time 0 nexus-step-b-rs-1") {
		t.Errorf("the stopped step's container was not removed: %q", b)
	}
	eq(t, "recorded container", be.job("b-rs").Run.Steps[1].Container, "nexus-step-b-rs-1")

	_ = os.Remove(hold)
	be.build() // the next daemon start
	be.run(be.is("b-rs", domain.JobDone), nil)
	rl.mu.Lock()
	removed := append([]string(nil), rl.removed...)
	rl.mu.Unlock()
	if !slices.Contains(removed, "nexus-step-b-rs-1") {
		t.Errorf("the next daemon removed %v, want the left-over nexus-step-b-rs-1", removed)
	}
}

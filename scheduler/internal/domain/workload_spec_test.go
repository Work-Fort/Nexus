// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func TestEngineWorkloadSpec(t *testing.T) {
	t.Parallel()
	set := &EngineSettings{
		Name:            "llama-server",
		ContainerModels: "/models",
		Devices:         []string{"/dev/kfd", "/dev/dri/renderD128:/dev/dri/renderD128:rw", "nvidia.com/gpu=all"},
		Publish:         []string{"127.0.0.1:8080:8080"},
		StopTimeoutS:    30,
	}
	spec, err := EngineWorkloadSpec(
		"eng-job-1",
		set,
		"localhost/llama:latest",
		32,
		[]string{"CUDA_VISIBLE_DEVICES=0"},
		[]string{"--port", "8080"},
		"/srv/models/qwen",
		[]ExtraMount{{From: "mmproj.gguf", To: "/extra/mmproj.gguf"}},
	)
	if err != nil {
		t.Fatalf("EngineWorkloadSpec: %v", err)
	}
	if spec.Runtime != rootdomain.RuntimePodman || !spec.Detached {
		t.Errorf("Runtime=%q Detached=%v", spec.Runtime, spec.Detached)
	}
	if spec.Resources.MemoryBytes != 32<<30 {
		t.Errorf("MemoryBytes = %d, want %d", spec.Resources.MemoryBytes, int64(32)<<30)
	}
	if len(spec.Mounts) != 2 || !spec.Mounts[0].ReadOnly || !spec.Mounts[1].ReadOnly {
		t.Fatalf("expected 2 read-only mounts, got %+v", spec.Mounts)
	}
	if spec.Mounts[1].Source != "/srv/models/qwen/mmproj.gguf" || spec.Mounts[1].Target != "/extra/mmproj.gguf" {
		t.Errorf("unexpected extra mount: %+v", spec.Mounts[1])
	}
	if len(spec.Devices) != 3 || spec.Devices[1].Permissions != "rw" || !spec.Devices[0].Shared {
		t.Fatalf("unexpected devices: %+v", spec.Devices)
	}
	if spec.Devices[2].HostPath != "nvidia.com/gpu=all" || spec.Devices[2].ContainerPath != "" || spec.Devices[2].Permissions != "" {
		t.Errorf("CDI device should not be mangled into container/perms: %+v", spec.Devices[2])
	}
}

func TestContainerStepWorkloadSpec(t *testing.T) {
	t.Parallel()
	digestImg := "ghcr.io/example/build@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	spec, err := ContainerStepWorkloadSpec(
		"step-1",
		digestImg,
		true,
		[]string{"mise", "run", "test"},
		[]string{"CI=1"},
		"/work",
		16,
		8<<30,
		"/var/log/step.log",
		"/var/log/step.status.json",
		[]rootdomain.DeviceClass{rootdomain.DeviceClassGPU},
		[]string{"vcan"},
	)
	if err != nil {
		t.Fatalf("ContainerStepWorkloadSpec: %v", err)
	}
	if spec.Runtime != rootdomain.RuntimeContainerd || spec.Isolation != rootdomain.IsolationRunc || !spec.RunToCompletion {
		t.Errorf("unexpected runtime/isolation/mode: %+v", spec)
	}
	if spec.Resources.MemoryBytes != 16<<30 {
		t.Errorf("MemoryBytes = %d", spec.Resources.MemoryBytes)
	}
	if len(spec.Mounts) != 1 || spec.Mounts[0].Type != rootdomain.MountTmpfs || spec.Mounts[0].SizeBytes != 8<<30 {
		t.Errorf("unexpected mounts: %+v", spec.Mounts)
	}

	if _, err := ContainerStepWorkloadSpec("step-2", "unpinned:latest", true, nil, nil, "/work", 4, 0, "", "", nil, nil); !errors.Is(err, rootdomain.ErrValidation) {
		t.Errorf("unpinned image with requireDigest=true = %v, want ErrValidation", err)
	}
}

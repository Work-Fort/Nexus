// SPDX-License-Identifier: Apache-2.0
package cdi

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func writeSpecFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDiscoverResolveAndInject(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	etcDir := filepath.Join(root, "etc", "cdi")
	runDir := filepath.Join(root, "run", "cdi")
	varRunLink := filepath.Join(root, "var", "run")
	if err := os.MkdirAll(varRunLink, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "run"), filepath.Join(root, "var", "run", "host")); err != nil {
		t.Fatal(err)
	}

	// Earlier spec in /etc/cdi (JSON) will be overridden by /run/cdi (YAML) for same kind.
	writeSpecFile(t, filepath.Join(etcDir, "nvidia.json"), `{
  "cdiVersion": "0.6.0",
  "kind": "nvidia.com/gpu",
  "devices": [{"name": "stale"}]
}`)

	writeSpecFile(t, filepath.Join(runDir, "nvidia.yaml"), `
cdiVersion: 0.6.0
kind: nvidia.com/gpu
annotations:
  nvidia.cdi.spec: "1"
containerEdits:
  env:
    - NVIDIA_VISIBLE_DEVICES=void
    - FOO=spec
  deviceNodes:
    - path: /dev/nvidiactl
    - path: /dev/nvidia-uvm
      type: c
      major: 235
      minor: 0
      permissions: rw
  mounts:
    - hostPath: /usr/lib/libcuda.so.1
      containerPath: /usr/lib/libcuda.so.1
      options: [ro, nosuid, nodev, bind]
  hooks:
    - hookName: createContainer
      path: /usr/bin/nvidia-cdi-hook
      args: [nvidia-cdi-hook, create-symlinks]
  additionalGids: [44, 100]
devices:
  - name: "0"
    containerEdits:
      env:
        - NVIDIA_VISIBLE_DEVICES=0
      deviceNodes:
        - path: /dev/nvidia0
  - name: all
    containerEdits:
      env:
        - NVIDIA_VISIBLE_DEVICES=all
      deviceNodes:
        - path: /dev/nvidia0
        - path: /dev/nvidiactl
`)

	dirs := []string{etcDir, runDir, filepath.Join(root, "var", "run", "host", "cdi"), filepath.Join(root, "missing")}

	discovered, err := Discover(dirs)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(discovered) != 2 || discovered[0].QualifiedName != "nvidia.com/gpu=0" || discovered[1].QualifiedName != "nvidia.com/gpu=all" {
		t.Fatalf("unexpected discovered devices: %+v", discovered)
	}

	sp, dev, err := Resolve(dirs, "nvidia.com/gpu=all")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	ociSpec := &specs.Spec{
		Process: &specs.Process{
			Env: []string{"FOO=existing", "PATH=/usr/bin"},
		},
	}
	statFn := func(path string) (string, int64, int64, error) {
		switch path {
		case "/dev/nvidiactl":
			return "c", 195, 255, nil
		case "/dev/nvidia0":
			return "c", 195, 0, nil
		default:
			return "", 0, 0, os.ErrNotExist
		}
	}
	if err := InjectOCI(ociSpec, sp, dev, statFn); err != nil {
		t.Fatalf("InjectOCI: %v", err)
	}

	if ociSpec.Annotations["nvidia.cdi.spec"] != "1" {
		t.Errorf("missing spec annotation: %+v", ociSpec.Annotations)
	}
	if !slices.Contains(ociSpec.Process.Env, "NVIDIA_VISIBLE_DEVICES=all") || slices.Contains(ociSpec.Process.Env, "NVIDIA_VISIBLE_DEVICES=void") {
		t.Errorf("unexpected Env after upsert: %v", ociSpec.Process.Env)
	}
	if !slices.Contains(ociSpec.Process.Env, "FOO=spec") || slices.Contains(ociSpec.Process.Env, "FOO=existing") {
		t.Errorf("FOO not overridden cleanly: %v", ociSpec.Process.Env)
	}
	if len(ociSpec.Linux.Devices) != 3 {
		t.Fatalf("expected 3 deduplicated Linux devices, got %+v", ociSpec.Linux.Devices)
	}
	if len(ociSpec.Mounts) != 1 || ociSpec.Mounts[0].Destination != "/usr/lib/libcuda.so.1" {
		t.Errorf("unexpected mounts: %+v", ociSpec.Mounts)
	}
	if ociSpec.Hooks == nil || len(ociSpec.Hooks.CreateContainer) != 1 || ociSpec.Hooks.CreateContainer[0].Path != "/usr/bin/nvidia-cdi-hook" {
		t.Errorf("unexpected hooks: %+v", ociSpec.Hooks)
	}
	if !slices.Equal(ociSpec.Process.User.AdditionalGids, []uint32{44, 100}) {
		t.Errorf("unexpected additional gids: %v", ociSpec.Process.User.AdditionalGids)
	}

	if _, _, err := Resolve(dirs, "nvidia.com/gpu=99"); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("expected ErrValidation for missing device, got %v", err)
	}
}

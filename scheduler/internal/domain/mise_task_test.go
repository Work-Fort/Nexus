// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func TestParseNexusHeaders(t *testing.T) {
	t.Parallel()
	script := `#!/usr/bin/env bash
#MISE description="Build & test crate"
#NEXUS memory_gib=16
#NEXUS workspace_mib=4096
#NEXUS artifacts=["target/release/app", "target/release/app.sha256"]
#NEXUS cache=sccache,mold
#NEXUS devices=gpu,rdma
#NEXUS capabilities=amdgpu
#NEXUS timeout_min=45
#NEXUS tolerations=ephemeral,build-only
#NEXUS preemptible=true
#NEXUS shards=4
#NEXUS matrix.target=x86_64-unknown-linux-gnu,aarch64-unknown-linux-gnu
cargo build --release
`
	cfg, err := ParseNexusHeaders(script)
	if err != nil {
		t.Fatalf("ParseNexusHeaders: %v", err)
	}
	if cfg.MemoryGiB != 16 || cfg.WorkspaceMiB != 4096 || cfg.TimeoutMin != 45 || !cfg.Preemptible || cfg.Shards != 4 {
		t.Fatalf("unexpected scalars: %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.Artifacts, []string{"target/release/app", "target/release/app.sha256"}) {
		t.Errorf("Artifacts = %v", cfg.Artifacts)
	}
	if !reflect.DeepEqual(cfg.Cache, []string{"sccache", "mold"}) {
		t.Errorf("Cache = %v", cfg.Cache)
	}
	if !reflect.DeepEqual(cfg.Devices, []rootdomain.DeviceClass{rootdomain.DeviceClassGPU, rootdomain.DeviceClassRDMA}) {
		t.Errorf("Devices = %v", cfg.Devices)
	}
	if !slices.Contains(cfg.Capabilities, "amdgpu") || slices.Contains(cfg.Devices, rootdomain.DeviceClassNPU) {
		t.Errorf("unexpected caps/devices: %v / %v", cfg.Capabilities, cfg.Devices)
	}
	if len(cfg.Matrix["target"]) != 2 {
		t.Errorf("Matrix = %v", cfg.Matrix)
	}

	for name, bad := range map[string]string{
		"unknown":           "#NEXUS unknown_key=1\n",
		"oversize_tmpfs":    "#NEXUS memory_gib=2\n#NEXUS workspace_mib=3072\n",
		"invalid_device":    "#NEXUS devices=tpu\n",
		"bad_preemptible":   "#NEXUS preemptible=maybe\n",
	} {
		if _, err := ParseNexusHeaders(bad); !errors.Is(err, rootdomain.ErrValidation) {
			t.Errorf("%s: got %v, want ErrValidation", name, err)
		}
	}
}

func TestBuildTaskGraph_LevelsAndCycleDetection(t *testing.T) {
	t.Parallel()
	g, err := BuildTaskGraph([]MiseTaskNode{
		{Name: "test", Depends: []string{"build"}, DependsPost: []string{"cleanup"}},
		{Name: "lint", Depends: []string{"fmt"}},
		{Name: "build", Depends: []string{"fmt"}},
		{Name: "fmt"},
		{Name: "cleanup"},
	})
	if err != nil {
		t.Fatalf("BuildTaskGraph: %v", err)
	}
	wantLevels := [][]string{
		{"fmt"},
		{"build", "lint"},
		{"test"},
		{"cleanup"},
	}
	if !reflect.DeepEqual(g.Levels(), wantLevels) {
		t.Errorf("Levels = %v, want %v", g.Levels(), wantLevels)
	}

	_, err = BuildTaskGraph([]MiseTaskNode{
		{Name: "a", Depends: []string{"b"}},
		{Name: "b", Depends: []string{"a"}},
	})
	if !errors.Is(err, rootdomain.ErrValidation) {
		t.Errorf("cycle err = %v, want ErrValidation", err)
	}
}

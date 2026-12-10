// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"errors"
	"slices"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

func TestBuildContainerWorkloadSpec_FixedPathsTmpfsAndCaches(t *testing.T) {
	t.Parallel()
	const digest = "registry.local/repo-toolchain@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	spec, err := BuildContainerWorkloadSpec(ContainerBuildSpec{
		JobID:            "grp-1-test-s0",
		ImageRef:         digest,
		SourceHostDir:    "/var/lib/nexus/checkouts/abc",
		ArtifactsHostDir: "/var/lib/nexus/artifacts/grp-1-test-s0",
		ShardIndex:       0,
		ShardTotal:       4,
		MatrixValues:     map[string]string{"target": "linux-amd64"},
		Caches: SharedCacheEndpoints{
			SCCacheWebDAVURL: "http://10.0.0.10:9090/",
			GoCacheProgBin:   "/usr/bin/nexus-gocacheprog",
			GoCacheURL:       "http://10.0.0.10:9091",
		},
		Task: MiseTaskNode{
			Name: "test",
			Nexus: MiseTaskNexusConfig{
				MemoryGiB:    16,
				WorkspaceMiB: 4096,
				Cache:        []string{"sccache", "gocache"},
				Devices:      []rootdomain.DeviceClass{rootdomain.DeviceClassGPU},
				Capabilities: []string{"amdgpu"},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildContainerWorkloadSpec: %v", err)
	}
	if spec.Runtime != rootdomain.RuntimeContainerd || spec.Isolation != rootdomain.IsolationRunc || !spec.RequireDigest || !spec.RunToCompletion {
		t.Fatalf("unexpected runtime metadata: %+v", spec)
	}
	if spec.WorkDir != "/work" || spec.Resources.MemoryBytes != 16<<30 {
		t.Errorf("WorkDir=%q MemoryBytes=%d", spec.WorkDir, spec.Resources.MemoryBytes)
	}
	if len(spec.Mounts) != 3 || !spec.Mounts[0].ReadOnly || spec.Mounts[0].Target != "/src" ||
		spec.Mounts[1].Type != rootdomain.MountTmpfs || spec.Mounts[1].Target != "/work" || spec.Mounts[1].SizeBytes != 4096<<20 ||
		spec.Mounts[2].Target != "/artifacts" || spec.Mounts[2].ReadOnly {
		t.Fatalf("unexpected mounts: %+v", spec.Mounts)
	}
	for _, wantEnv := range []string{
		"GOCACHEPROG=/usr/bin/nexus-gocacheprog",
		"NEXUS_GOCACHE_URL=http://10.0.0.10:9091",
		"NEXUS_MATRIX_TARGET=linux-amd64",
		"NEXUS_SHARD_INDEX=0",
		"NEXUS_SHARD_TOTAL=4",
		"NEXUS_SRC_DIR=/src",
		"NEXUS_WORK_DIR=/work",
		"RUSTC_WRAPPER=sccache",
		"SCCACHE_WEBDAV_ENDPOINT=http://10.0.0.10:9090/",
	} {
		if !slices.Contains(spec.Env, wantEnv) {
			t.Errorf("missing env %q in %v", wantEnv, spec.Env)
		}
	}
	if slices.Contains(spec.DeviceClasses, rootdomain.DeviceClassNPU) {
		t.Fatal("NPU must not be granted implicitly")
	}

	// Oversized tmpfs exceeds declared memory claim.
	_, err = BuildContainerWorkloadSpec(ContainerBuildSpec{
		JobID:            "bad-mem",
		ImageRef:         digest,
		SourceHostDir:    "/src",
		ArtifactsHostDir: "/art",
		Task: MiseTaskNode{
			Name:  "test",
			Nexus: MiseTaskNexusConfig{MemoryGiB: 2, WorkspaceMiB: 3072},
		},
	})
	if !errors.Is(err, rootdomain.ErrValidation) {
		t.Errorf("oversized tmpfs err = %v, want ErrValidation", err)
	}

	// Untagged mutable image fails digest validation.
	_, err = BuildContainerWorkloadSpec(ContainerBuildSpec{
		JobID:            "bad-tag",
		ImageRef:         "registry.local/repo:latest",
		SourceHostDir:    "/src",
		ArtifactsHostDir: "/art",
		Task:             MiseTaskNode{Name: "test", Nexus: MiseTaskNexusConfig{MemoryGiB: 2}},
	})
	if !errors.Is(err, rootdomain.ErrValidation) {
		t.Errorf("non-digest image err = %v, want ErrValidation", err)
	}
}

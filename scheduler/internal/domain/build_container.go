// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

const (
	// FixedContainerSourceDir mounts the immutable read-only commit checkout across all nodes.
	FixedContainerSourceDir = "/src"
	// FixedContainerWorkDir mounts the tmpfs build workspace so compiler caches hit across nodes.
	FixedContainerWorkDir = "/work"
	// FixedContainerArtifactsDir mounts the per-job output directory collected on completion.
	FixedContainerArtifactsDir = "/artifacts"
)

// SharedCacheEndpoints holds cluster cache addresses injected into build containers.
type SharedCacheEndpoints struct {
	SCCacheWebDAVURL string `json:"sccache_webdav_url,omitempty"`
	GoCacheProgBin   string `json:"gocacheprog_bin,omitempty"`
	GoCacheURL       string `json:"gocache_url,omitempty"`
	CCacheDir        string `json:"ccache_dir,omitempty"`
}

// ContainerBuildSpec describes one containerized mise task build execution.
type ContainerBuildSpec struct {
	JobID            string
	Task             MiseTaskNode
	ImageRef         string
	SourceHostDir    string
	ArtifactsHostDir string
	Caches           SharedCacheEndpoints
	ShardIndex       int
	ShardTotal       int
	MatrixValues     map[string]string
	Command          []string
	LogPath          string
	StatusPath       string
}

// BuildContainerWorkloadSpec constructs a digest-pinned containerd runc WorkloadSpec with a
// fixed-path RAM-disk workspace counted inside the hard swap-0 memory claim and shared cache env.
func BuildContainerWorkloadSpec(in ContainerBuildSpec) (rootdomain.WorkloadSpec, error) {
	if strings.TrimSpace(in.JobID) == "" {
		return rootdomain.WorkloadSpec{}, fmt.Errorf("container build job_id is required: %w", rootdomain.ErrValidation)
	}
	if strings.TrimSpace(in.Task.Name) == "" {
		return rootdomain.WorkloadSpec{}, fmt.Errorf("container build task name is required: %w", rootdomain.ErrValidation)
	}
	if in.Task.Nexus.MemoryGiB <= 0 {
		return rootdomain.WorkloadSpec{}, fmt.Errorf("task %q requires positive memory_gib: %w", in.Task.Name, rootdomain.ErrValidation)
	}
	if strings.TrimSpace(in.SourceHostDir) == "" || strings.TrimSpace(in.ArtifactsHostDir) == "" {
		return rootdomain.WorkloadSpec{}, fmt.Errorf("source_host_dir and artifacts_host_dir are required: %w", rootdomain.ErrValidation)
	}

	memBytes := int64(in.Task.Nexus.MemoryGiB) << 30
	wsBytes := in.Task.Nexus.WorkspaceMiB << 20
	if wsBytes <= 0 {
		wsBytes = min(memBytes/4, 256<<20)
		if wsBytes <= 0 {
			wsBytes = memBytes
		}
	}
	if wsBytes > memBytes {
		return rootdomain.WorkloadSpec{}, fmt.Errorf("workspace tmpfs (%d) exceeds memory claim (%d): %w", wsBytes, memBytes, rootdomain.ErrValidation)
	}

	cmd := append([]string(nil), in.Command...)
	if len(cmd) == 0 {
		cmd = []string{"mise", "run", in.Task.Name}
	}

	env := buildContainerEnv(in)

	var timeout time.Duration
	if in.Task.Nexus.TimeoutMin > 0 {
		timeout = time.Duration(in.Task.Nexus.TimeoutMin) * time.Minute
	}

	spec := rootdomain.WorkloadSpec{
		ID:            in.JobID,
		Runtime:       rootdomain.RuntimeContainerd,
		Isolation:     rootdomain.IsolationRunc,
		Image:         in.ImageRef,
		RequireDigest: true,
		Command:       cmd,
		Env:           env,
		WorkDir:       FixedContainerWorkDir,
		Mounts: []rootdomain.WorkloadMount{
			{
				Type:     rootdomain.MountBind,
				Source:   in.SourceHostDir,
				Target:   FixedContainerSourceDir,
				ReadOnly: true,
			},
			{
				Type:      rootdomain.MountTmpfs,
				Target:    FixedContainerWorkDir,
				SizeBytes: wsBytes,
			},
			{
				Type:     rootdomain.MountBind,
				Source:   in.ArtifactsHostDir,
				Target:   FixedContainerArtifactsDir,
				ReadOnly: false,
			},
		},
		Resources: rootdomain.ResourceLimits{
			MemoryBytes: memBytes,
		},
		DeviceClasses:        append([]rootdomain.DeviceClass(nil), in.Task.Nexus.Devices...),
		RequiredCapabilities: append([]string(nil), in.Task.Nexus.Capabilities...),
		LogPath:              in.LogPath,
		StatusPath:           in.StatusPath,
		StopTimeout:          timeout,
		RunToCompletion:      true,
		Labels: map[string]string{
			"nexus.build.task": in.Task.Name,
		},
	}
	if err := spec.Validate(); err != nil {
		return rootdomain.WorkloadSpec{}, err
	}
	return spec, nil
}

func buildContainerEnv(in ContainerBuildSpec) []string {
	env := map[string]string{
		"NEXUS_SRC_DIR":       FixedContainerSourceDir,
		"NEXUS_WORK_DIR":      FixedContainerWorkDir,
		"NEXUS_ARTIFACTS_DIR": FixedContainerArtifactsDir,
		"NEXUS_TASK":          in.Task.Name,
	}
	if in.ShardTotal > 0 {
		env["NEXUS_SHARD_INDEX"] = strconv.Itoa(in.ShardIndex)
		env["NEXUS_SHARD_TOTAL"] = strconv.Itoa(in.ShardTotal)
	}
	for k, v := range in.MatrixValues {
		norm := strings.ToUpper(strings.NewReplacer(".", "_", "-", "_").Replace(k))
		env["NEXUS_MATRIX_"+norm] = v
	}
	for _, c := range in.Task.Nexus.Cache {
		switch strings.ToLower(strings.TrimSpace(c)) {
		case "sccache":
			env["RUSTC_WRAPPER"] = "sccache"
			if in.Caches.SCCacheWebDAVURL != "" {
				env["SCCACHE_WEBDAV_ENDPOINT"] = in.Caches.SCCacheWebDAVURL
			}
		case "gocache":
			if in.Caches.GoCacheProgBin != "" {
				env["GOCACHEPROG"] = in.Caches.GoCacheProgBin
			}
			if in.Caches.GoCacheURL != "" {
				env["NEXUS_GOCACHE_URL"] = in.Caches.GoCacheURL
			}
		case "ccache":
			if in.Caches.CCacheDir != "" {
				env["CCACHE_DIR"] = in.Caches.CCacheDir
			}
		case "mold":
			env["RUSTFLAGS"] = "-C link-arg=-fuse-ld=mold"
		}
	}

	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

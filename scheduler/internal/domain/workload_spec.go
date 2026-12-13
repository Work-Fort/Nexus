// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"fmt"
	"path"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// EngineWorkloadSpec translates scheduler EngineSettings into a Podman WorkloadSpec
// with enforced memory claims, read-only model mounts, and detached lifecycle.
func EngineWorkloadSpec(
	id string,
	set *EngineSettings,
	imageRef string,
	memoryClaimGiB int,
	extraEnv []string,
	command []string,
	modelsHostDir string,
	extraMounts []ExtraMount,
) (rootdomain.WorkloadSpec, error) {
	if set == nil {
		return rootdomain.WorkloadSpec{}, fmt.Errorf("engine settings are required: %w", rootdomain.ErrValidation)
	}
	if memoryClaimGiB < 0 {
		return rootdomain.WorkloadSpec{}, fmt.Errorf("memory claim cannot be negative: %w", rootdomain.ErrValidation)
	}

	var mounts []rootdomain.WorkloadMount
	if modelsHostDir != "" && set.ContainerModels != "" {
		mounts = append(mounts, rootdomain.WorkloadMount{
			Type:     rootdomain.MountBind,
			Source:   modelsHostDir,
			Target:   set.ContainerModels,
			ReadOnly: true,
		})
	}
	for _, em := range extraMounts {
		src := em.From
		if modelsHostDir != "" {
			src = path.Join(modelsHostDir, em.From)
		}
		mounts = append(mounts, rootdomain.WorkloadMount{
			Type:     rootdomain.MountBind,
			Source:   src,
			Target:   em.To,
			ReadOnly: true,
		})
	}

	devices := make([]rootdomain.WorkloadDevice, 0, len(set.Devices))
	for _, raw := range set.Devices {
		dev := parseEngineDevice(raw)
		if dev.HostPath != "" {
			devices = append(devices, dev)
		}
	}

	var stopTimeout time.Duration
	if set.StopTimeoutS > 0 {
		stopTimeout = time.Duration(set.StopTimeoutS) * time.Second
	}

	var netMode rootdomain.NetworkMode
	var publish []string
	if set.UsesHostNetwork() {
		netMode = rootdomain.NetworkHost
	} else {
		publish = append([]string(nil), set.Publish...)
	}

	spec := rootdomain.WorkloadSpec{
		ID:        id,
		Runtime:   rootdomain.RuntimePodman,
		Isolation: rootdomain.IsolationRunc,
		Image:     imageRef,
		Command:   append([]string(nil), command...),
		Env:       append([]string(nil), extraEnv...),
		Mounts:    mounts,
		Devices:   devices,
		Resources: rootdomain.ResourceLimits{
			MemoryBytes: int64(memoryClaimGiB) << 30,
		},
		Network: rootdomain.NetworkSpec{
			Mode:    netMode,
			Publish: publish,
		},
		Labels:      map[string]string{LabelEngine: set.Name},
		StopTimeout: stopTimeout,
		Detached:    true,
	}
	if err := spec.Validate(); err != nil {
		return rootdomain.WorkloadSpec{}, err
	}
	return spec, nil
}

// ContainerStepWorkloadSpec constructs a run-to-completion containerd WorkloadSpec
// with enforced memory claims (swap 0), optional tmpfs workspace, bind mounts, and device/capability requirements.
func ContainerStepWorkloadSpec(
	id, image string,
	requireDigest bool,
	command []string,
	env []string,
	workDir string,
	memoryClaimGiB int,
	workspaceTmpfsBytes int64,
	logPath, statusPath string,
	deviceClasses []rootdomain.DeviceClass,
	capabilities []string,
	volumes ...string,
) (rootdomain.WorkloadSpec, error) {
	if memoryClaimGiB < 0 {
		return rootdomain.WorkloadSpec{}, fmt.Errorf("memory claim cannot be negative: %w", rootdomain.ErrValidation)
	}
	var mounts []rootdomain.WorkloadMount
	if workspaceTmpfsBytes > 0 {
		target := workDir
		if target == "" {
			target = "/work"
		}
		mounts = append(mounts, rootdomain.WorkloadMount{
			Type:      rootdomain.MountTmpfs,
			Target:    target,
			SizeBytes: workspaceTmpfsBytes,
		})
	}
	for _, rawVol := range volumes {
		m, ok := parseBindMount(rawVol)
		if !ok {
			return rootdomain.WorkloadSpec{}, fmt.Errorf("invalid volume mount %q: %w", rawVol, rootdomain.ErrValidation)
		}
		mounts = append(mounts, m)
	}
	spec := rootdomain.WorkloadSpec{
		ID:                   id,
		Runtime:              rootdomain.RuntimeContainerd,
		Isolation:            rootdomain.IsolationRunc,
		Image:                image,
		RequireDigest:        requireDigest,
		Command:              append([]string(nil), command...),
		Env:                  append([]string(nil), env...),
		WorkDir:              workDir,
		Mounts:               mounts,
		Resources:            rootdomain.ResourceLimits{MemoryBytes: int64(memoryClaimGiB) << 30},
		DeviceClasses:        append([]rootdomain.DeviceClass(nil), deviceClasses...),
		RequiredCapabilities: append([]string(nil), capabilities...),
		LogPath:              logPath,
		StatusPath:           statusPath,
		RunToCompletion:      true,
	}
	if err := spec.Validate(); err != nil {
		return rootdomain.WorkloadSpec{}, err
	}
	return spec, nil
}

func parseEngineDevice(raw string) rootdomain.WorkloadDevice {
	trimmed := strings.TrimSpace(raw)
	if rootdomain.IsCDIDevice(trimmed) {
		return rootdomain.WorkloadDevice{
			HostPath: trimmed,
			Shared:   true,
		}
	}
	parts := strings.Split(trimmed, ":")
	host := parts[0]
	container := host
	perms := "rwm"
	if len(parts) >= 2 && parts[1] != "" {
		container = parts[1]
	}
	if len(parts) >= 3 && parts[2] != "" {
		perms = parts[2]
	}
	return rootdomain.WorkloadDevice{
		HostPath:      host,
		ContainerPath: container,
		Permissions:   perms,
		Shared:        true,
	}
}

func parseBindMount(raw string) (rootdomain.WorkloadMount, bool) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
		return rootdomain.WorkloadMount{}, false
	}
	ro := false
	if len(parts) == 3 {
		switch parts[2] {
		case "ro":
			ro = true
		case "rw":
		default:
			return rootdomain.WorkloadMount{}, false
		}
	}
	return rootdomain.WorkloadMount{
		Type:     rootdomain.MountBind,
		Source:   parts[0],
		Target:   parts[1],
		ReadOnly: ro,
	}, true
}

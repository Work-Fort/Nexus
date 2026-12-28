// SPDX-License-Identifier: Apache-2.0

// Package podman implements domain.WorkloadRuntime backed by Podman and transient systemd units.
package podman

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// BuildRunArgs translates a WorkloadSpec into podman run arguments with enforced resource claims.
func BuildRunArgs(spec domain.WorkloadSpec) ([]string, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.Runtime != "" && spec.Runtime != domain.RuntimePodman {
		return nil, fmt.Errorf("podman runtime cannot run %q workload: %w", spec.Runtime, domain.ErrValidation)
	}

	args := []string{"run", "--name", spec.ID, "--rm=false"}

	hostname := spec.Hostname
	if hostname == "" {
		hostname = spec.Name
	}
	if hostname != "" {
		args = append(args, "--hostname", hostname)
	}

	if spec.Resources.MemoryBytes > 0 {
		// Setting --memory-swap equal to --memory sets swap to 0.
		memStr := strconv.FormatInt(spec.Resources.MemoryBytes, 10) + "b"
		args = append(args, "--memory", memStr, "--memory-swap", memStr)
	}
	if spec.Resources.CPUQuota > 0 {
		period := spec.Resources.CPUPeriod
		if period == 0 {
			period = 100000
		}
		args = append(args, "--cpu-period", strconv.FormatUint(period, 10), "--cpu-quota", strconv.FormatInt(spec.Resources.CPUQuota, 10))
	}
	if spec.Resources.CPUWeight > 0 {
		args = append(args, "--cpu-weight", strconv.FormatUint(spec.Resources.CPUWeight, 10))
	}
	if spec.Resources.MemlockUnlimited {
		args = append(args, "--ulimit", "memlock=-1:-1")
	}

	for _, m := range spec.Mounts {
		switch m.Type {
		case domain.MountBind, domain.MountDrive:
			specStr := fmt.Sprintf("type=bind,src=%s,dst=%s", m.Source, m.Target)
			if m.ReadOnly {
				specStr += ",readonly"
			}
			args = append(args, "--mount", specStr)
		case domain.MountTmpfs:
			args = append(args, "--mount", fmt.Sprintf("type=tmpfs,dst=%s,tmpfs-size=%d", m.Target, m.SizeBytes))
		}
	}

	if spec.Network.ResolvConfPath != "" && spec.Network.Mode != domain.NetworkHost {
		args = append(args, "--mount", fmt.Sprintf("type=bind,src=%s,dst=/etc/resolv.conf,readonly", spec.Network.ResolvConfPath))
	}

	if len(spec.Devices) > 0 {
		hasRawDevice := false
		for _, d := range spec.Devices {
			if domain.IsCDIDevice(d.HostPath) {
				args = append(args, "--device", d.HostPath)
				continue
			}
			hasRawDevice = true
			perms := d.Permissions
			if perms == "" {
				perms = "rwm"
			}
			dst := d.ContainerPath
			if dst == "" {
				dst = d.HostPath
			}
			args = append(args, "--device", fmt.Sprintf("%s:%s:%s", d.HostPath, dst, perms))
		}
		if hasRawDevice {
			args = append(args, "--group-add", "keep-groups")
		}
	}

	switch spec.Network.Mode {
	case domain.NetworkHost:
		args = append(args, "--network=host")
	case domain.NetworkNone:
		args = append(args, "--network=none")
	case domain.NetworkNetNS:
		args = append(args, "--network=ns:"+spec.Network.NetNSPath)
	}
	for _, pub := range spec.Network.Publish {
		args = append(args, "-p", pub)
	}

	labels := make(map[string]string, len(spec.Labels)+1)
	for k, v := range spec.Labels {
		labels[k] = v
	}
	labels["nexus.workload.id"] = spec.ID
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "-l", k+"="+labels[k])
	}

	for _, env := range spec.Env {
		args = append(args, "-e", env)
	}
	if spec.WorkDir != "" {
		args = append(args, "-w", spec.WorkDir)
	}
	if spec.User != "" {
		args = append(args, "--user", spec.User)
	}
	if spec.StopSignal != 0 {
		args = append(args, "--stop-signal", strconv.Itoa(spec.StopSignal))
	}
	if spec.StopTimeout > 0 {
		secs := max(1, int(spec.StopTimeout.Seconds()))
		args = append(args, "--stop-timeout", strconv.Itoa(secs))
	}

	args = append(args, spec.Image)
	args = append(args, spec.Command...)
	return args, nil
}

// SystemdRunArgs wraps a Podman command in a transient systemd user unit with
// ExecStopPost container removal so containers never outlive their unit.
func SystemdRunArgs(unit, containerName string, stopTimeout time.Duration, podmanArgv []string) []string {
	stopSec := 120
	if stopTimeout > 0 {
		stopSec = max(1, int(stopTimeout.Seconds()))
	}
	unitBase := strings.TrimSuffix(unit, ".service")
	args := []string{
		"--user",
		"--quiet",
		"--collect",
		"--unit=" + unitBase,
		"--property=TimeoutStopSec=" + strconv.Itoa(stopSec),
		"--property=UMask=0077",
		"--property=ExecStopPost=/usr/bin/env podman rm -f --ignore --time 0 " + containerName,
		"--property=Description=nexus workload",
		"--",
	}
	return append(args, podmanArgv...)
}

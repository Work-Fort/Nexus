// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"math"
	"slices"
	"testing"

	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/oci"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestBuildSpecOpts_EnforcesClaimsAndOverrides(t *testing.T) {
	t.Parallel()
	imgCfg := ocispec.ImageConfig{
		Entrypoint: []string{"/bin/sh"},
		Cmd:        []string{"-c", "sleep infinity"},
		Env:        []string{"BASE=1"},
		WorkingDir: "/app",
	}
	cfg := domain.CreateConfig{
		Hostname:    "job-42",
		Command:     []string{"/usr/bin/make", "-j8"},
		WorkDir:     "/work",
		Env:         []string{"FOO=bar"},
		MemoryBytes: 8 << 30,
		CPUQuota:    400000,
		CPUPeriod:   100000,
		CPUWeight:   250,
		Mounts: []domain.Mount{
			{HostPath: "/host/src", ContainerPath: "/work", ReadOnly: true, NoSuid: true, NoDev: true},
			{HostPath: "/host/out", ContainerPath: "/out", ReadOnly: false},
		},
		TmpfsMounts: []domain.TmpfsMount{
			{ContainerPath: "/build", SizeBytes: 2 << 30},
		},
		Devices: []domain.DeviceInfo{
			{HostPath: "/dev/dri/renderD128", ContainerPath: "/dev/dri/renderD128", Permissions: "rwm", GID: 44},
		},
		MemlockUnlimited: true,
		HostNetwork:      true,
	}

	fakeStat := func(path string) (string, int64, int64, error) {
		return "c", 226, 128, nil
	}

	opts, err := buildSpecOpts(imgCfg, "ghcr.io/example/build@sha256:0123", cfg, fakeStat)
	if err != nil {
		t.Fatalf("buildSpecOpts: %v", err)
	}

	spec := specs.Spec{}
	ctx := namespaces.WithNamespace(context.Background(), "nexus")
	if err := oci.ApplyOpts(ctx, nil, &containers.Container{ID: "job-42"}, &spec, opts...); err != nil {
		t.Fatalf("ApplyOpts: %v", err)
	}

	if spec.Hostname != "job-42" {
		t.Errorf("Hostname = %q, want job-42", spec.Hostname)
	}
	if !slices.Equal(spec.Process.Args, []string{"/usr/bin/make", "-j8"}) {
		t.Errorf("Args = %v", spec.Process.Args)
	}
	if spec.Process.Cwd != "/work" {
		t.Errorf("Cwd = %q, want /work", spec.Process.Cwd)
	}
	if spec.Linux.Resources.Memory == nil || *spec.Linux.Resources.Memory.Limit != 8<<30 || *spec.Linux.Resources.Memory.Swap != 8<<30 {
		t.Fatalf("Memory = %+v, want Limit=Swap=8GiB (swap=0)", spec.Linux.Resources.Memory)
	}
	if spec.Linux.Resources.CPU == nil || *spec.Linux.Resources.CPU.Quota != 400000 || *spec.Linux.Resources.CPU.Period != 100000 {
		t.Fatalf("CPU = %+v", spec.Linux.Resources.CPU)
	}
	if spec.Linux.Resources.Unified["cpu.weight"] != "250" {
		t.Errorf("Unified cpu.weight = %q, want 250", spec.Linux.Resources.Unified["cpu.weight"])
	}

	var foundRO, foundRW, foundTmpfs bool
	for _, m := range spec.Mounts {
		switch m.Destination {
		case "/work":
			foundRO = m.Type == "bind" && slices.Equal(m.Options, []string{"rbind", "ro", "nosuid", "nodev"})
		case "/out":
			foundRW = m.Type == "bind" && slices.Equal(m.Options, []string{"rbind", "rw"})
		case "/build":
			foundTmpfs = m.Type == "tmpfs" && slices.Contains(m.Options, "size=2147483648")
		}
	}
	if !foundRO || !foundRW || !foundTmpfs {
		t.Errorf("mounts missing expected ro/rw/tmpfs: ro=%v rw=%v tmpfs=%v (%+v)", foundRO, foundRW, foundTmpfs, spec.Mounts)
	}

	if len(spec.Linux.Devices) != 1 || spec.Linux.Devices[0].Major != 226 || spec.Linux.Devices[0].Minor != 128 {
		t.Errorf("devices = %+v", spec.Linux.Devices)
	}

	foundMemlock := false
	for _, rl := range spec.Process.Rlimits {
		if rl.Type == "RLIMIT_MEMLOCK" && rl.Hard == math.MaxUint64 && rl.Soft == math.MaxUint64 {
			foundMemlock = true
		}
	}
	if !foundMemlock {
		t.Errorf("RLIMIT_MEMLOCK unlimited missing: %+v", spec.Process.Rlimits)
	}

	for _, ns := range spec.Linux.Namespaces {
		if ns.Type == specs.NetworkNamespace {
			t.Errorf("network namespace was not stripped for HostNetwork")
		}
	}
}

func TestRefreshSpecOnStart(t *testing.T) {
	t.Parallel()

	spec := &specs.Spec{
		Hostname: "old-host",
		Linux: &specs.Linux{
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.PIDNamespace},
				{Type: specs.NetworkNamespace, Path: "/run/netns/old"},
			},
		},
		Mounts: []specs.Mount{
			{Destination: "/etc/resolv.conf", Type: "bind", Source: "/old/resolv.conf", Options: []string{"rbind", "ro"}},
			{Destination: "/nexus-init.sh", Type: "bind", Source: "/old/init.sh", Options: []string{"rbind", "ro"}},
			{Destination: "/mnt/data", Type: "bind", Source: "/srv/drives/data", Options: []string{"rbind", "rw"}},
		},
	}

	refreshSpecOnStart(spec, domain.CreateConfig{
		Hostname:       "new-host",
		NetNSPath:      "/run/netns/new",
		ResolvConfPath: "/new/resolv.conf",
		InitScriptPath: "/new/init.sh",
		Mounts: []domain.Mount{
			{HostPath: "/usr/bin/node_exporter", ContainerPath: "/usr/local/bin/node_exporter", ReadOnly: false},
			{HostPath: "/etc/ssl/ca.crt", ContainerPath: "/etc/ssl/certs/ca.crt", ReadOnly: true, NoSuid: true, NoDev: true},
		},
	})

	if spec.Hostname != "new-host" {
		t.Errorf("Hostname = %q, want new-host", spec.Hostname)
	}
	var gotNetNS string
	for _, ns := range spec.Linux.Namespaces {
		if ns.Type == specs.NetworkNamespace {
			gotNetNS = ns.Path
		}
	}
	if gotNetNS != "/run/netns/new" {
		t.Errorf("NetNS = %q, want /run/netns/new", gotNetNS)
	}

	mountsByDest := make(map[string]specs.Mount, len(spec.Mounts))
	for _, m := range spec.Mounts {
		mountsByDest[m.Destination] = m
	}
	if got := mountsByDest["/etc/resolv.conf"].Source; got != "/new/resolv.conf" {
		t.Errorf("resolv.conf Source = %q, want /new/resolv.conf", got)
	}
	if got := mountsByDest["/nexus-init.sh"].Source; got != "/new/init.sh" {
		t.Errorf("nexus-init.sh Source = %q, want /new/init.sh", got)
	}
	if got := mountsByDest["/mnt/data"].Source; got != "/srv/drives/data" {
		t.Errorf("user drive mount Source = %q, want /srv/drives/data", got)
	}
	if got := mountsByDest["/usr/local/bin/node_exporter"].Source; got != "/usr/bin/node_exporter" {
		t.Errorf("node_exporter Source = %q, want /usr/bin/node_exporter", got)
	}
	if ca := mountsByDest["/etc/ssl/certs/ca.crt"]; ca.Source != "/etc/ssl/ca.crt" || !slices.Equal(ca.Options, []string{"rbind", "ro", "nosuid", "nodev"}) {
		t.Errorf("ca share mount = %+v, want rbind+ro+nosuid+nodev", ca)
	}

	// HostNetwork strips NetworkNamespace.
	refreshSpecOnStart(spec, domain.CreateConfig{HostNetwork: true})
	for _, ns := range spec.Linux.Namespaces {
		if ns.Type == specs.NetworkNamespace {
			t.Errorf("network namespace was not stripped for HostNetwork")
		}
	}

	// Missing entries are appended cleanly.
	bare := &specs.Spec{}
	refreshSpecOnStart(bare, domain.CreateConfig{
		NetNSPath:      "/run/netns/appended",
		ResolvConfPath: "/run/nexus/resolv.conf",
	})
	if bare.Linux == nil || len(bare.Linux.Namespaces) != 1 || bare.Linux.Namespaces[0].Path != "/run/netns/appended" {
		t.Errorf("appended NetNS unexpected: %+v", bare.Linux)
	}
	if len(bare.Mounts) != 1 || bare.Mounts[0].Destination != "/etc/resolv.conf" || bare.Mounts[0].Source != "/run/nexus/resolv.conf" {
		t.Errorf("appended resolv.conf unexpected: %+v", bare.Mounts)
	}
}

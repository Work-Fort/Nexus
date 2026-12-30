// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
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
			{HostPath: "/usr/bin/node_exporter", ContainerPath: "/usr/local/bin/node_exporter", ReadOnly: true, NoSuid: true, NoDev: true},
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
	if ne := mountsByDest["/usr/local/bin/node_exporter"]; ne.Source != "/usr/bin/node_exporter" || !slices.Equal(ne.Options, []string{"rbind", "ro", "nosuid", "nodev"}) {
		t.Errorf("node_exporter mount = %+v, want /usr/bin/node_exporter with rbind+ro+nosuid+nodev", ne)
	}
	if got := mountsByDest["/etc/resolv.conf"].Options; !slices.Equal(got, []string{"rbind", "ro", "nosuid", "nodev", "noexec"}) {
		t.Errorf("resolv.conf Options = %v, want rbind+ro+nosuid+nodev+noexec", got)
	}
	if got := mountsByDest["/nexus-init.sh"].Options; !slices.Equal(got, []string{"rbind", "ro", "nosuid", "nodev"}) {
		t.Errorf("nexus-init.sh Options = %v, want rbind+ro+nosuid+nodev", got)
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

func TestBuildSpecOpts_CDIDeviceInjection(t *testing.T) {
	t.Parallel()
	cdiDir := t.TempDir()
	specContent := `cdiVersion: 0.6.0
kind: nvidia.com/gpu
containerEdits:
  env:
    - NVIDIA_VISIBLE_DEVICES=void
  deviceNodes:
    - path: /dev/nvidiactl
      type: c
      major: 195
      minor: 255
  mounts:
    - hostPath: /usr/lib/libcuda.so.1
      containerPath: /usr/lib/libcuda.so.1
      options: [ro, nosuid, nodev, bind]
  hooks:
    - hookName: createContainer
      path: /usr/bin/nvidia-cdi-hook
devices:
  - name: all
    containerEdits:
      env:
        - NVIDIA_VISIBLE_DEVICES=all
      deviceNodes:
        - path: /dev/nvidia0
`
	if err := os.WriteFile(filepath.Join(cdiDir, "nvidia.yaml"), []byte(specContent), 0o644); err != nil {
		t.Fatal(err)
	}

	fakeStat := func(path string) (string, int64, int64, error) {
		switch path {
		case "/dev/nvidia0":
			return "c", 195, 0, nil
		case "/dev/dri/renderD128":
			return "c", 226, 128, nil
		default:
			return "", 0, 0, os.ErrNotExist
		}
	}

	cfg := domain.CreateConfig{
		Devices: []domain.DeviceInfo{
			{HostPath: "nvidia.com/gpu=all"},
			{HostPath: "/dev/dri/renderD128", ContainerPath: "/dev/dri/renderD128", Permissions: "rwm", GID: 44},
		},
	}
	opts, err := buildSpecOptsWithCDI(ocispec.ImageConfig{}, "img", cfg, fakeStat, []string{cdiDir})
	if err != nil {
		t.Fatalf("buildSpecOptsWithCDI: %v", err)
	}
	var spec specs.Spec
	ctx := namespaces.WithNamespace(context.Background(), "nexus")
	if err := oci.ApplyOpts(ctx, nil, &containers.Container{ID: "gpu-c1"}, &spec, opts...); err != nil {
		t.Fatalf("ApplyOpts: %v", err)
	}
	if !slices.Contains(spec.Process.Env, "NVIDIA_VISIBLE_DEVICES=all") {
		t.Errorf("missing NVIDIA_VISIBLE_DEVICES=all in %v", spec.Process.Env)
	}
	if len(spec.Linux.Devices) != 3 {
		t.Fatalf("expected 3 devices (/dev/nvidiactl, /dev/nvidia0, /dev/dri/renderD128), got %+v", spec.Linux.Devices)
	}
	if !slices.ContainsFunc(spec.Mounts, func(m specs.Mount) bool {
		return m.Destination == "/usr/lib/libcuda.so.1" && m.Source == "/usr/lib/libcuda.so.1"
	}) {
		t.Errorf("missing CDI bind mount /usr/lib/libcuda.so.1 in %+v", spec.Mounts)
	}
	if spec.Hooks == nil || len(spec.Hooks.CreateContainer) != 1 {
		t.Errorf("unexpected hooks: %+v", spec.Hooks)
	}

	badCfg := domain.CreateConfig{
		Devices: []domain.DeviceInfo{{HostPath: "nvidia.com/gpu=missing"}},
	}
	badOpts, err := buildSpecOptsWithCDI(ocispec.ImageConfig{}, "img", badCfg, fakeStat, []string{cdiDir})
	if err != nil {
		t.Fatalf("buildSpecOptsWithCDI badCfg: %v", err)
	}
	var badSpec specs.Spec
	if err := oci.ApplyOpts(ctx, nil, &containers.Container{ID: "gpu-bad"}, &badSpec, badOpts...); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("expected ErrValidation for missing CDI device, got %v", err)
	}
}

// NetworkNone: a private network namespace (no path), where the OCI runtime brings up only
// loopback; no CNI namespace, no host network and no resolv.conf.
func TestNetworkNoneIsAPrivateLoopbackNamespace(t *testing.T) {
	t.Parallel()
	opts, err := createOptsFromWorkload(domain.WorkloadSpec{
		Network: domain.NetworkSpec{Mode: domain.NetworkNone, ResolvConfPath: "/run/nexus/resolv.conf"},
	})
	if err != nil {
		t.Fatalf("createOptsFromWorkload: %v", err)
	}
	var cfg domain.CreateConfig
	for _, o := range opts {
		o(&cfg)
	}
	if !cfg.IsolatedNetwork || cfg.HostNetwork || cfg.NetNSPath != "" || cfg.ResolvConfPath != "" {
		t.Fatalf("create config = %+v, want only an isolated network", cfg)
	}

	specOpts, err := buildSpecOpts(ocispec.ImageConfig{Cmd: []string{"/bin/true"}}, "img", cfg, nil)
	if err != nil {
		t.Fatalf("buildSpecOpts: %v", err)
	}
	spec := specs.Spec{}
	ctx := namespaces.WithNamespace(context.Background(), "nexus")
	if err := oci.ApplyOpts(ctx, nil, &containers.Container{ID: "offline"}, &spec, specOpts...); err != nil {
		t.Fatalf("ApplyOpts: %v", err)
	}
	netns := 0
	for _, ns := range spec.Linux.Namespaces {
		if ns.Type == specs.NetworkNamespace {
			netns++
			if ns.Path != "" {
				t.Errorf("network namespace path = %q, want a new namespace", ns.Path)
			}
		}
	}
	if netns != 1 {
		t.Errorf("network namespaces = %d, want 1", netns)
	}
	for _, m := range spec.Mounts {
		if m.Destination == "/etc/resolv.conf" {
			t.Errorf("an offline container has a resolv.conf mount: %+v", m)
		}
	}

	// a reused spec that joined a namespace gets a new one again
	reused := &specs.Spec{Linux: &specs.Linux{Namespaces: []specs.LinuxNamespace{{Type: specs.NetworkNamespace, Path: "/run/netns/old"}}}}
	refreshSpecOnStart(reused, domain.CreateConfig{IsolatedNetwork: true})
	if p := reused.Linux.Namespaces[0].Path; p != "" {
		t.Errorf("refreshed network namespace path = %q, want a new namespace", p)
	}
}

// A container created before node_exporter was mounted read-only keeps a
// legacy rw bind in its stored spec; the next start replaces it in place with
// the hardened options.
func TestRefreshSpecOnStart_HardensLegacyNodeExporterMount(t *testing.T) {
	t.Parallel()

	spec := &specs.Spec{Mounts: []specs.Mount{
		{Destination: "/usr/local/bin/node_exporter", Type: "bind", Source: "/opt/node_exporter", Options: []string{"rbind", "rw"}},
	}}
	refreshSpecOnStart(spec, domain.CreateConfig{Mounts: []domain.Mount{{
		HostPath: "/opt/node_exporter", ContainerPath: "/usr/local/bin/node_exporter",
		ReadOnly: true, NoSuid: true, NoDev: true,
	}}})
	if len(spec.Mounts) != 1 || spec.Mounts[0].Source != "/opt/node_exporter" ||
		!slices.Equal(spec.Mounts[0].Options, []string{"rbind", "ro", "nosuid", "nodev"}) {
		t.Fatalf("mounts = %+v, want one rbind+ro+nosuid+nodev node_exporter mount", spec.Mounts)
	}
}

func TestRefreshSpecOnStart_SecretsMount(t *testing.T) {
	t.Parallel()

	spec := &specs.Spec{Mounts: []specs.Mount{
		{Destination: "/mnt/data", Type: "bind", Source: "/srv/drives/data", Options: []string{"rbind", "rw"}},
		{Destination: domain.SecretsMountPath, Type: "bind", Source: "/run/user/1000/nexus/secrets/old", Options: []string{"rbind", "ro"}},
	}}
	// A start with secret files replaces the mount.
	refreshSpecOnStart(spec, domain.CreateConfig{Mounts: []domain.Mount{{
		HostPath: "/run/user/1000/nexus/secrets/vm", ContainerPath: domain.SecretsMountPath,
		ReadOnly: true, NoSuid: true, NoDev: true, NoExec: true,
	}}})
	if len(spec.Mounts) != 2 || spec.Mounts[1].Source != "/run/user/1000/nexus/secrets/vm" ||
		!slices.Equal(spec.Mounts[1].Options, []string{"rbind", "ro", "nosuid", "nodev", "noexec"}) {
		t.Fatalf("mounts = %+v", spec.Mounts)
	}
	// A start without drops it, and keeps the rest.
	refreshSpecOnStart(spec, domain.CreateConfig{RemoveMounts: []string{domain.SecretsMountPath}})
	if len(spec.Mounts) != 1 || spec.Mounts[0].Destination != "/mnt/data" {
		t.Fatalf("mounts = %+v", spec.Mounts)
	}
}

// The remote device runtime directory is a read-only directory bind mount
// (never a single file), so atomic replacement of its snapshot reaches the
// guest, and a restart replaces the previous run's mount in place.
func TestRefreshSpecOnStartRemoteDeviceRuntimeDir(t *testing.T) {
	spec := &specs.Spec{Mounts: []specs.Mount{{Destination: domain.RemoteDeviceRuntimeDir, Type: "bind", Source: "/old", Options: []string{"rbind", "ro"}}}}
	refreshSpecOnStart(spec, domain.CreateConfig{Mounts: []domain.Mount{{HostPath: "/state/vm-runtime/vm1/remote-devices",
		ContainerPath: domain.RemoteDeviceRuntimeDir, ReadOnly: true, NoSuid: true, NoDev: true, NoExec: true}}})
	var got []specs.Mount
	for _, m := range spec.Mounts {
		if m.Destination == domain.RemoteDeviceRuntimeDir {
			got = append(got, m)
		}
	}
	if len(got) != 1 || got[0].Source != "/state/vm-runtime/vm1/remote-devices" || got[0].Type != "bind" ||
		!slices.Equal(got[0].Options, []string{"rbind", "ro", "nosuid", "nodev", "noexec"}) {
		t.Fatalf("mounts = %+v", got)
	}
	spec2 := &specs.Spec{Mounts: slices.Clone(spec.Mounts)}
	refreshSpecOnStart(spec2, domain.CreateConfig{RemoveMounts: []string{domain.RemoteDeviceRuntimeDir}})
	for _, m := range spec2.Mounts {
		if m.Destination == domain.RemoteDeviceRuntimeDir {
			t.Fatal("mount kept after removal")
		}
	}
}

// Daemon-managed bind mounts on create are read-only with no setuid or device
// semantics; resolv.conf is also noexec.
func TestBuildSpecOpts_HardensDaemonManagedMounts(t *testing.T) {
	t.Parallel()
	cfg := domain.CreateConfig{
		Hostname:       "vm-1",
		ResolvConfPath: "/run/nexus/resolv.conf",
		InitScriptPath: "/run/nexus/init.sh",
		Mounts: []domain.Mount{{
			HostPath: "/opt/node_exporter", ContainerPath: "/usr/local/bin/node_exporter",
			ReadOnly: true, NoSuid: true, NoDev: true,
		}},
	}
	opts, err := buildSpecOpts(ocispec.ImageConfig{Cmd: []string{"/bin/sh"}}, "alpine:latest", cfg,
		func(string) (string, int64, int64, error) { return "c", 1, 1, nil })
	if err != nil {
		t.Fatalf("buildSpecOpts: %v", err)
	}
	spec := specs.Spec{}
	ctx := namespaces.WithNamespace(context.Background(), "nexus")
	if err := oci.ApplyOpts(ctx, nil, &containers.Container{ID: "vm-1"}, &spec, opts...); err != nil {
		t.Fatalf("ApplyOpts: %v", err)
	}
	want := map[string][]string{
		"/etc/resolv.conf":             {"rbind", "ro", "nosuid", "nodev", "noexec"},
		"/nexus-init.sh":               {"rbind", "ro", "nosuid", "nodev"},
		"/usr/local/bin/node_exporter": {"rbind", "ro", "nosuid", "nodev"},
	}
	for _, m := range spec.Mounts {
		if w, ok := want[m.Destination]; ok {
			if m.Type != "bind" || !slices.Equal(m.Options, w) {
				t.Errorf("%s mount = %+v, want bind with %v", m.Destination, m, w)
			}
			delete(want, m.Destination)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing mounts: %v", want)
	}
}

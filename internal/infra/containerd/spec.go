// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"syscall"

	"github.com/charmbracelet/log"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/oci"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cdi"
)

type deviceStatFunc func(hostPath string) (devType string, major, minor int64, err error)

func statHostDevice(hostPath string) (string, int64, int64, error) {
	fi, err := os.Stat(hostPath)
	if err != nil {
		return "", 0, 0, fmt.Errorf("stat device %s: %w", hostPath, err)
	}
	stat, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", 0, 0, fmt.Errorf("cannot get device info for %s", hostPath)
	}
	devType := "c"
	if fi.Mode()&os.ModeDevice != 0 && fi.Mode()&os.ModeCharDevice == 0 {
		devType = "b"
	}
	return devType, int64(unix.Major(stat.Rdev)), int64(unix.Minor(stat.Rdev)), nil
}

func buildSpecOpts(imgCfg ocispec.ImageConfig, image string, createCfg domain.CreateConfig, statFn deviceStatFunc) ([]oci.SpecOpts, error) {
	return buildSpecOptsWithCDI(imgCfg, image, createCfg, statFn, cdi.DefaultDirs)
}

func buildSpecOptsWithCDI(imgCfg ocispec.ImageConfig, image string, createCfg domain.CreateConfig, statFn deviceStatFunc, cdiDirs []string) ([]oci.SpecOpts, error) {
	if statFn == nil {
		statFn = statHostDevice
	}
	specOpts := []oci.SpecOpts{oci.WithDefaultSpec()}

	var args []string
	if len(createCfg.Command) > 0 {
		args = createCfg.Command
	} else {
		args = append(append([]string(nil), imgCfg.Entrypoint...), imgCfg.Cmd...)
	}
	if len(args) > 0 {
		specOpts = append(specOpts, oci.WithProcessArgs(args...))
	}
	if len(imgCfg.Env) > 0 {
		specOpts = append(specOpts, oci.WithEnv(imgCfg.Env))
	}
	if len(createCfg.Env) > 0 {
		specOpts = append(specOpts, oci.WithEnv(createCfg.Env))
	}

	cwd := createCfg.WorkDir
	if cwd == "" {
		cwd = imgCfg.WorkingDir
	}
	if cwd == "" {
		cwd = "/"
	}
	specOpts = append(specOpts, oci.WithProcessCwd(cwd))

	uid, gid, err := resolveProcessUser(imgCfg, image, createCfg)
	if err != nil {
		return nil, err
	}
	if createCfg.User != "" || imgCfg.User != "" {
		specOpts = append(specOpts, oci.WithUIDGID(uid, gid))
	}
	if len(createCfg.AdditionalGIDs) > 0 {
		specOpts = append(specOpts, withAdditionalGIDs(createCfg.AdditionalGIDs))
	}
	if err := checkRootPolicy(uid, image, createCfg); err != nil {
		return nil, err
	}

	if createCfg.Hostname != "" {
		specOpts = append(specOpts, oci.WithHostname(createCfg.Hostname))
	}

	if createCfg.HostNetwork {
		specOpts = append(specOpts, withHostNetwork())
	} else if createCfg.NetNSPath != "" {
		specOpts = append(specOpts, oci.WithLinuxNamespace(specs.LinuxNamespace{
			Type: specs.NetworkNamespace,
			Path: createCfg.NetNSPath,
		}))
	} else if createCfg.IsolatedNetwork {
		// no path: a new namespace, where the runtime configures only loopback
		specOpts = append(specOpts, oci.WithLinuxNamespace(specs.LinuxNamespace{Type: specs.NetworkNamespace}))
	}

	if len(createCfg.Mounts) > 0 {
		ociMounts := make([]specs.Mount, 0, len(createCfg.Mounts))
		for _, m := range createCfg.Mounts {
			ociMounts = append(ociMounts, specs.Mount{
				Destination: m.ContainerPath,
				Type:        "bind",
				Source:      m.HostPath,
				Options:     bindMountOptions(m),
			})
		}
		specOpts = append(specOpts, oci.WithMounts(ociMounts))
	}

	if len(createCfg.TmpfsMounts) > 0 {
		tmpfsMounts := make([]specs.Mount, 0, len(createCfg.TmpfsMounts))
		for _, tm := range createCfg.TmpfsMounts {
			tmpfsMounts = append(tmpfsMounts, specs.Mount{
				Destination: tm.ContainerPath,
				Type:        "tmpfs",
				Source:      "tmpfs",
				Options:     []string{"nosuid", "nodev", fmt.Sprintf("size=%d", tm.SizeBytes)},
			})
		}
		specOpts = append(specOpts, oci.WithMounts(tmpfsMounts))
	}

	if len(createCfg.Devices) > 0 {
		specOpts = append(specOpts, withDevices(createCfg.Devices, statFn, cdiDirs))
	}

	if createCfg.ResolvConfPath != "" {
		specOpts = append(specOpts, oci.WithMounts([]specs.Mount{{
			Destination: "/etc/resolv.conf",
			Type:        "bind",
			Source:      createCfg.ResolvConfPath,
			Options:     resolvConfMountOptions(),
		}}))
	}

	// systemd requires a writable cgroup2 hierarchy, and so does a container
	// engine. The default spec does not include a cgroup mount.
	cgroupMount := specs.Mount{
		Destination: "/sys/fs/cgroup",
		Type:        "cgroup2",
		Source:      "cgroup2",
		Options:     []string{"rw", "nosuid", "nodev", "noexec"},
	}

	if createCfg.InitScriptPath != "" {
		specOpts = append(specOpts, oci.WithMounts([]specs.Mount{
			{
				Destination: "/nexus-init.sh",
				Type:        "bind",
				Source:      createCfg.InitScriptPath,
				Options:     initScriptMountOptions(),
			},
			cgroupMount,
		}))
		specOpts = append(specOpts, oci.WithProcessArgs("/bin/sh", "/nexus-init.sh"))
		// Init systems need a writable /sys and cgroup filesystem,
		// CAP_SYS_ADMIN (for PrivateTmp, ProtectHome, etc.) and
		// CAP_MKNOD (for PrivateDevices), and shared mount propagation.
		// See https://systemd.io/CONTAINER_INTERFACE/
		specOpts = append(specOpts,
			oci.WithWriteableSysfs,
			oci.WithWriteableCgroupfs,
			oci.WithAddedCapabilities([]string{"CAP_SYS_ADMIN", "CAP_MKNOD"}),
			withSharedPropagation,
		)
	}

	if createCfg.NestedContainers {
		if createCfg.InitScriptPath == "" {
			specOpts = append(specOpts, oci.WithMounts([]specs.Mount{cgroupMount}))
		}
		specOpts = append(specOpts, withNestedContainers())
	}

	if createCfg.MemoryBytes > 0 || createCfg.CPUQuota > 0 || createCfg.CPUWeight > 0 || createCfg.MemlockUnlimited {
		specOpts = append(specOpts, withResourceLimits(createCfg))
	}

	return specOpts, nil
}

// withNestedContainers lets a VM run containers of its own. The caller has made
// sure that the runtime is Kata: on the host's kernel this would give the VM
// rights over the host.
func withNestedContainers() oci.SpecOpts {
	return oci.Compose(
		// newuidmap and newgidmap are setuid or have file capabilities, which
		// no_new_privs would take away.
		oci.WithNewPrivileges,
		// The kernel refuses to mount a fresh /proc in a user namespace while
		// parts of the existing one are covered, and netavark sets sysctls.
		oci.WithMaskedPaths(nil),
		oci.WithReadonlyPaths(nil),
		oci.WithAddedCapabilities([]string{
			"CAP_SYS_ADMIN",    // root's containers: namespaces and mounts
			"CAP_NET_ADMIN",    // root's containers: bridge, veth and nftables
			"CAP_SYS_PTRACE",   // exec into another user's container: open its /proc/<pid>/ns
			"CAP_SYS_RESOURCE", // containers with higher rlimits than the engine's own
		}),
		withNestedDevices,
		withNestedRlimits,
	)
}

// withNestedRlimits raises the open files limit, which the default spec sets to
// 1024, too low for a container engine. Other limits stay as they are.
func withNestedRlimits(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
	if s.Process == nil {
		s.Process = &specs.Process{}
	}
	nofile := specs.POSIXRlimit{Type: "RLIMIT_NOFILE", Soft: 65536, Hard: 1048576}
	if i := slices.IndexFunc(s.Process.Rlimits, func(rl specs.POSIXRlimit) bool { return rl.Type == nofile.Type }); i >= 0 {
		s.Process.Rlimits[i] = nofile
	} else {
		s.Process.Rlimits = append(s.Process.Rlimits, nofile)
	}
	return nil
}

// withNestedDevices adds /dev/fuse, for fuse-overlayfs, and /dev/net/tun, for
// pasta and slirp4netns. The guest creates them from these fixed numbers. The
// host's own devices are neither looked up nor passed through.
func withNestedDevices(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
	if s.Linux == nil {
		s.Linux = &specs.Linux{}
	}
	if s.Linux.Resources == nil {
		s.Linux.Resources = &specs.LinuxResources{}
	}
	for _, dev := range []struct {
		path         string
		major, minor int64
	}{
		{"/dev/fuse", 10, 229},
		{"/dev/net/tun", 10, 200},
	} {
		// An attached device at the same path stays.
		if slices.ContainsFunc(s.Linux.Devices, func(d specs.LinuxDevice) bool { return d.Path == dev.path }) {
			continue
		}
		mode, root := os.FileMode(0o666), uint32(0) // usable by rootless containers
		s.Linux.Devices = append(s.Linux.Devices, specs.LinuxDevice{
			Path: dev.path, Type: "c", Major: dev.major, Minor: dev.minor, FileMode: &mode, UID: &root, GID: &root,
		})
		s.Linux.Resources.Devices = append(s.Linux.Resources.Devices, specs.LinuxDeviceCgroup{
			Allow: true, Type: "c", Major: &dev.major, Minor: &dev.minor, Access: "rwm",
		})
	}
	return nil
}

func withHostNetwork() oci.SpecOpts {
	return func(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
		if s.Linux == nil {
			return nil
		}
		kept := s.Linux.Namespaces[:0]
		for _, ns := range s.Linux.Namespaces {
			if ns.Type != specs.NetworkNamespace {
				kept = append(kept, ns)
			}
		}
		s.Linux.Namespaces = kept
		return nil
	}
}

func withResourceLimits(cfg domain.CreateConfig) oci.SpecOpts {
	return func(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
		if s.Linux == nil {
			s.Linux = &specs.Linux{}
		}
		if s.Linux.Resources == nil {
			s.Linux.Resources = &specs.LinuxResources{}
		}
		if cfg.MemoryBytes > 0 {
			mem := cfg.MemoryBytes
			// Swap == Limit sets memory.swap.max = 0 in OCI/cgroup v2.
			s.Linux.Resources.Memory = &specs.LinuxMemory{
				Limit: &mem,
				Swap:  &mem,
			}
		}
		if cfg.CPUQuota > 0 || cfg.CPUWeight > 0 {
			if s.Linux.Resources.CPU == nil {
				s.Linux.Resources.CPU = &specs.LinuxCPU{}
			}
			if cfg.CPUQuota > 0 {
				quota := cfg.CPUQuota
				period := cfg.CPUPeriod
				if period == 0 {
					period = 100000
				}
				s.Linux.Resources.CPU.Quota = &quota
				s.Linux.Resources.CPU.Period = &period
			}
			if cfg.CPUWeight > 0 {
				if s.Linux.Resources.Unified == nil {
					s.Linux.Resources.Unified = map[string]string{}
				}
				s.Linux.Resources.Unified["cpu.weight"] = strconv.FormatUint(cfg.CPUWeight, 10)
				shares := max(uint64(2), cfg.CPUWeight*1024/100)
				s.Linux.Resources.CPU.Shares = &shares
			}
		}
		if cfg.MemlockUnlimited {
			if s.Process == nil {
				s.Process = &specs.Process{}
			}
			updated := false
			for i, rl := range s.Process.Rlimits {
				if rl.Type == "RLIMIT_MEMLOCK" {
					s.Process.Rlimits[i].Hard = math.MaxUint64
					s.Process.Rlimits[i].Soft = math.MaxUint64
					updated = true
					break
				}
			}
			if !updated {
				s.Process.Rlimits = append(s.Process.Rlimits, specs.POSIXRlimit{
					Type: "RLIMIT_MEMLOCK",
					Hard: math.MaxUint64,
					Soft: math.MaxUint64,
				})
			}
		}
		return nil
	}
}

// withSharedPropagation sets rootfs mount propagation to "shared" so that
// init systems like systemd can manage mounts correctly.
// See https://systemd.io/CONTAINER_INTERFACE/
func withSharedPropagation(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
	if s.Linux == nil {
		s.Linux = &specs.Linux{}
	}
	s.Linux.RootfsPropagation = "shared"
	return nil
}

// resolveProcessUser returns the uid and gid the container process runs as:
// createCfg.User (strict UID:GID) if set, else the image's USER, else root.
func resolveProcessUser(imgCfg ocispec.ImageConfig, image string, createCfg domain.CreateConfig) (uint32, uint32, error) {
	if createCfg.User != "" {
		return domain.ParseUIDGID(createCfg.User)
	}
	if imgCfg.User == "" {
		return 0, 0, nil
	}
	uid, gid, err := domain.ParseImageUser(imgCfg.User)
	if err != nil {
		return 0, 0, fmt.Errorf("non-numeric USER %q in image %s (see README known limitations); set a numeric user (UID:GID) on the VM instead: %w", imgCfg.User, image, err)
	}
	return uid, gid, nil
}

// checkRootPolicy refuses a VM container that would run as uid 0 without an
// explicit opt-in, when the policy is enforced. Containers without a
// RootPolicy are not checked; in warn mode auditRoot logs instead.
func checkRootPolicy(uid uint32, image string, createCfg domain.CreateConfig) error {
	rp := createCfg.RootPolicy
	if rp == nil || uid != 0 || rp.Allow || !rp.Enforce {
		return nil
	}
	return fmt.Errorf("image %s runs as root (uid 0): set a non-root USER in the image or a user (UID:GID) on the VM, "+
		"or opt in with allow_root: true and an allow_root_reason: %w", image, domain.ErrForbidden)
}

// withAdditionalGIDs adds supplementary groups to the process by number, so
// nothing is looked up in the rootfs's /etc/group. The groups already there
// (oci.WithUIDGID adds the primary GID) are kept.
func withAdditionalGIDs(gids []uint32) oci.SpecOpts {
	return func(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
		if s.Process == nil {
			s.Process = &specs.Process{}
		}
		for _, g := range gids {
			if !slices.Contains(s.Process.User.AdditionalGids, g) {
				s.Process.User.AdditionalGids = append(s.Process.User.AdditionalGids, g)
			}
		}
		return nil
	}
}

// Root checks that vm-root-check: warn logs instead of refusing.
const (
	rootCheckNoOptIn      = "no allow_root opt-in"
	rootCheckPolicyDenied = "allow_root not granted by policy limits"
)

// rootWarnMsg is the warning logged where vm-root-check: enforce would have
// refused the container.
const rootWarnMsg = "VM container runs as root without opt-in; refused under vm-root-check: enforce"

// auditRoot logs a VM container that runs as root: an audit entry when it was
// allowed by opt-in, and a warning for each check that vm-root-check: enforce
// would have refused it for.
func auditRoot(id, image string, cfg domain.CreateConfig, spec *oci.Spec) {
	rp := cfg.RootPolicy
	if rp == nil || spec == nil || spec.Process == nil {
		return
	}
	pu := spec.Process.User
	user := fmt.Sprintf("%d:%d", pu.UID, pu.GID)
	if rp.PolicyDenied {
		log.Warn(rootWarnMsg, "vm", id, "name", rp.VMName, "owner", rp.Owner, "image", image,
			"user", user, "check", rootCheckPolicyDenied)
	}
	if pu.UID != 0 {
		return
	}
	if !rp.Allow {
		log.Warn(rootWarnMsg, "vm", id, "name", rp.VMName, "owner", rp.Owner, "image", image,
			"user", user, "check", rootCheckNoOptIn)
		return
	}
	log.Warn("audit: VM container runs as root by opt-in",
		"vm", id, "name", rp.VMName, "owner", rp.Owner, "image", image,
		"user", user, "additional_gids", pu.AdditionalGids,
		"allow_root_reason", rp.Reason)
}

// withDevices returns an OCI spec option that injects CDI specs and raw device nodes/cgroup rules.
func withDevices(devices []domain.DeviceInfo, statFn deviceStatFunc, cdiDirs []string) oci.SpecOpts {
	return func(_ context.Context, _ oci.Client, _ *containers.Container, s *oci.Spec) error {
		if s.Linux == nil {
			s.Linux = &specs.Linux{}
		}
		if s.Linux.Resources == nil {
			s.Linux.Resources = &specs.LinuxResources{}
		}
		for _, dev := range devices {
			if domain.IsCDIDevice(dev.HostPath) {
				sp, cdiDev, err := cdi.Resolve(cdiDirs, dev.HostPath)
				if err != nil {
					return err
				}
				if err := cdi.InjectOCI(s, sp, cdiDev, cdi.DeviceStatFunc(statFn)); err != nil {
					return err
				}
				continue
			}
			devType, major, minor, err := statFn(dev.HostPath)
			if err != nil {
				return err
			}
			gid := dev.GID
			cPath := dev.ContainerPath
			if cPath == "" {
				cPath = dev.HostPath
			}
			perms := dev.Permissions
			if perms == "" {
				perms = "rwm"
			}
			linuxDev := specs.LinuxDevice{
				Path:  cPath,
				Type:  devType,
				Major: major,
				Minor: minor,
				GID:   &gid,
			}
			replaced := false
			for i := range s.Linux.Devices {
				if s.Linux.Devices[i].Path == linuxDev.Path {
					s.Linux.Devices[i] = linuxDev
					replaced = true
					break
				}
			}
			if !replaced {
				s.Linux.Devices = append(s.Linux.Devices, linuxDev)
			}
			s.Linux.Resources.Devices = append(s.Linux.Resources.Devices, specs.LinuxDeviceCgroup{
				Allow:  true,
				Type:   devType,
				Major:  &major,
				Minor:  &minor,
				Access: perms,
			})
		}
		return nil
	}
}

// refreshSpecOnStart updates daemon-managed fields (hostname, network namespace,
// resolv.conf, init script, explicitly configured mounts, and the memory and CPU
// limits if cfg replaces them) on a reused OCI spec while leaving user drive and
// system mounts intact.
func refreshSpecOnStart(spec *specs.Spec, cfg domain.CreateConfig) {
	if spec == nil {
		return
	}
	if cfg.Hostname != "" {
		spec.Hostname = cfg.Hostname
	}
	if cfg.HostNetwork {
		if spec.Linux != nil {
			kept := spec.Linux.Namespaces[:0]
			for _, ns := range spec.Linux.Namespaces {
				if ns.Type != specs.NetworkNamespace {
					kept = append(kept, ns)
				}
			}
			spec.Linux.Namespaces = kept
		}
	} else if cfg.NetNSPath != "" || cfg.IsolatedNetwork {
		if spec.Linux == nil {
			spec.Linux = &specs.Linux{}
		}
		updated := false
		for i, ns := range spec.Linux.Namespaces {
			if ns.Type == specs.NetworkNamespace {
				spec.Linux.Namespaces[i].Path = cfg.NetNSPath
				updated = true
				break
			}
		}
		if !updated {
			spec.Linux.Namespaces = append(spec.Linux.Namespaces, specs.LinuxNamespace{
				Type: specs.NetworkNamespace,
				Path: cfg.NetNSPath,
			})
		}
	}
	if cfg.ReplaceLimits {
		if spec.Linux != nil && spec.Linux.Resources != nil {
			spec.Linux.Resources.Memory, spec.Linux.Resources.CPU = nil, nil
			delete(spec.Linux.Resources.Unified, "cpu.weight")
		}
		withResourceLimits(cfg)(context.Background(), nil, nil, spec) //nolint:errcheck // never fails
	}
	if cfg.ResolvConfPath != "" {
		spec.Mounts = upsertBindMount(spec.Mounts, specs.Mount{
			Destination: "/etc/resolv.conf",
			Type:        "bind",
			Source:      cfg.ResolvConfPath,
			Options:     resolvConfMountOptions(),
		})
	}
	if cfg.InitScriptPath != "" {
		spec.Mounts = upsertBindMount(spec.Mounts, specs.Mount{
			Destination: "/nexus-init.sh",
			Type:        "bind",
			Source:      cfg.InitScriptPath,
			Options:     initScriptMountOptions(),
		})
	}
	if len(cfg.RemoveMounts) > 0 {
		spec.Mounts = slices.DeleteFunc(spec.Mounts, func(m specs.Mount) bool {
			return slices.Contains(cfg.RemoveMounts, m.Destination)
		})
	}
	for _, m := range cfg.Mounts {
		spec.Mounts = upsertBindMount(spec.Mounts, specs.Mount{
			Destination: m.ContainerPath,
			Type:        "bind",
			Source:      m.HostPath,
			Options:     bindMountOptions(m),
		})
	}
}

// resolvConfMountOptions returns the bind options for the daemon-managed
// /etc/resolv.conf: read-only, with no setuid, device or exec semantics.
func resolvConfMountOptions() []string {
	return []string{"rbind", "ro", "nosuid", "nodev", "noexec"}
}

// initScriptMountOptions returns the bind options for the daemon-managed init
// script: read-only, with no setuid or device semantics.
func initScriptMountOptions() []string {
	return []string{"rbind", "ro", "nosuid", "nodev"}
}

func bindMountOptions(m domain.Mount) []string {
	mode := "rw"
	if m.ReadOnly {
		mode = "ro"
	}
	opts := []string{"rbind", mode}
	if m.NoSuid {
		opts = append(opts, "nosuid")
	}
	if m.NoDev {
		opts = append(opts, "nodev")
	}
	if m.NoExec {
		opts = append(opts, "noexec")
	}
	return opts
}

func upsertBindMount(mounts []specs.Mount, m specs.Mount) []specs.Mount {
	for i := range mounts {
		if mounts[i].Destination == m.Destination {
			mounts[i] = m
			return mounts
		}
	}
	return append(mounts, m)
}

// applyDeviceRefresh replaces the device-class devices of a reused spec with
// r's freshly resolved ones: every device of one of r.Classes is dropped with
// its cgroup rule, unless r.Keep names its path or one of cdiDevices provides
// it, and then r.Devices are added.
func applyDeviceRefresh(spec *specs.Spec, r *domain.DeviceRefresh, cdiDevices []domain.DeviceInfo, statFn deviceStatFunc, cdiDirs []string) error {
	if spec == nil || r == nil {
		return nil
	}
	if spec.Linux == nil {
		spec.Linux = &specs.Linux{}
	}
	if spec.Linux.Resources == nil {
		spec.Linux.Resources = &specs.LinuxResources{}
	}
	keep := map[string]bool{}
	for _, p := range r.Keep {
		keep[p] = true
	}
	for _, d := range cdiDevices {
		if !domain.IsCDIDevice(d.HostPath) {
			continue
		}
		sp, dev, err := cdi.Resolve(cdiDirs, d.HostPath)
		if err != nil {
			continue // an unresolvable CDI device keeps nothing extra
		}
		for _, n := range append(append([]cdi.DeviceNode(nil), sp.ContainerEdits.DeviceNodes...), dev.ContainerEdits.DeviceNodes...) {
			keep[n.Path] = true
		}
	}
	type devNum struct {
		typ          string
		major, minor int64
	}
	var dropped []devNum
	kept := spec.Linux.Devices[:0]
	for _, d := range spec.Linux.Devices {
		if !keep[d.Path] && slices.Contains(r.Classes, domain.HardwareClassOfPath(d.Path)) {
			dropped = append(dropped, devNum{d.Type, d.Major, d.Minor})
			continue
		}
		kept = append(kept, d)
	}
	spec.Linux.Devices = kept
	inUse := func(n devNum) bool {
		return slices.ContainsFunc(spec.Linux.Devices, func(d specs.LinuxDevice) bool {
			return d.Type == n.typ && d.Major == n.major && d.Minor == n.minor
		})
	}
	spec.Linux.Resources.Devices = slices.DeleteFunc(spec.Linux.Resources.Devices, func(c specs.LinuxDeviceCgroup) bool {
		if !c.Allow || c.Major == nil || c.Minor == nil {
			return false
		}
		n := devNum{c.Type, *c.Major, *c.Minor}
		return slices.Contains(dropped, n) && !inUse(n)
	})
	if len(r.Devices) == 0 {
		return nil
	}
	if statFn == nil {
		statFn = statHostDevice
	}
	return withDevices(r.Devices, statFn, cdiDirs)(context.Background(), nil, nil, spec)
}

// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// normalizeDevice validates the fields of a device mapping and returns it with
// the CDI defaults filled in. It doesn't look at the host.
func normalizeDevice(p domain.CreateDeviceParams) (domain.CreateDeviceParams, error) {
	invalid := func(format string, args ...any) (domain.CreateDeviceParams, error) {
		return p, fmt.Errorf(format+": %w", append(args, domain.ErrValidation)...)
	}
	if p.Name == "" {
		return invalid("name is required")
	}
	if err := nxid.ValidateName(p.Name); err != nil {
		return invalid("invalid name: %v", err)
	}
	if p.HostPath == "" {
		return invalid("host_path is required")
	}
	if domain.IsCDIDevice(p.HostPath) {
		if p.ContainerPath == "" {
			p.ContainerPath = p.HostPath
		}
		if p.ContainerPath != p.HostPath && !strings.HasPrefix(p.ContainerPath, "/") {
			return invalid("container_path must be absolute or match CDI device")
		}
		if p.Permissions == "" {
			p.Permissions = "rwm"
		}
	} else {
		if !filepath.IsAbs(p.HostPath) {
			return invalid("host_path must be absolute or a CDI device")
		}
		if p.ContainerPath == "" {
			return invalid("container_path is required")
		}
		if !strings.HasPrefix(p.ContainerPath, "/") {
			return invalid("container_path must be absolute")
		}
	}
	if !validatePermissions(p.Permissions) {
		return invalid("permissions must be a combination of r, w, m")
	}
	return p, nil
}

// statDevice reports whether hostPath is present on this host. A path that
// exists but isn't a device file is present and an error.
func statDevice(hostPath string) (present bool, err error) {
	fi, err := os.Stat(hostPath)
	if err != nil {
		return false, fmt.Errorf("host_path %q: %v: %w", hostPath, err, domain.ErrValidation)
	}
	if fi.Mode()&os.ModeDevice == 0 {
		return true, fmt.Errorf("host_path %q is not a device file: %w", hostPath, domain.ErrValidation)
	}
	return true, nil
}

// cdiPresent reports whether a CDI device is defined on this host.
func (s *VMService) cdiPresent(name string) bool {
	return s.cdi != nil && s.cdi.Present(s.config.CDIDirs, name)
}

// evalSymlinks is replaced in tests.
var evalSymlinks = filepath.EvalSymlinks


// dangerousDevicePaths are host device nodes that hand a VM the host's memory,
// I/O ports, firmware or CPU registers. No one may define them unless the
// bootstrap config allowlists them by path (devices-allow-dangerous).
var dangerousDevicePaths = []string{"/dev/mem", "/dev/kmem", "/dev/port", "/dev/nvram", "/dev/snapshot"}

// dangerousDevicePrefixes name raw disks, partitions, device-mapper and loop
// devices, and SCSI or NVMe passthrough nodes, which are refused even when
// they are missing on this host (a later hotplug would make them live).
var dangerousDevicePrefixes = []string{
	"/dev/sd", "/dev/hd", "/dev/vd", "/dev/xvd", "/dev/nvme", "/dev/mmcblk", "/dev/loop",
	"/dev/dm-", "/dev/md", "/dev/nbd", "/dev/zram", "/dev/sr", "/dev/sg", "/dev/rbd",
	"/dev/disk/", "/dev/mapper/", "/dev/block/", "/dev/bsg/", "/dev/cpu/",
}

// memMajor is the character major of /dev/mem (minor 1), /dev/kmem (2) and
// /dev/port (4), so a copy made with mknod elsewhere is caught too.
const memMajor = 1

// devStat is replaced in tests: it reports whether path is a block device and,
// for a character device, its major and minor numbers.
var devStat = func(path string) (block, char bool, major, minor uint32, err error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return false, false, 0, 0, err
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFBLK:
		return true, false, 0, 0, nil
	case unix.S_IFCHR:
		dev := uint64(st.Rdev) //nolint:unconvert // Rdev's width differs by platform
		return false, true, unix.Major(dev), unix.Minor(dev), nil
	}
	return false, false, 0, 0, nil
}

// checkDangerousDevice refuses host paths that expose host memory, I/O ports or
// raw block storage, unless allow names the path (or what it links to). CDI
// devices are defined by the host's CDI specs and are not checked here.
func checkDangerousDevice(hostPath string, allow []string) error {
	if domain.IsCDIDevice(hostPath) {
		return nil
	}
	clean := filepath.Clean(strings.TrimSpace(hostPath))
	paths := []string{clean}
	if target, err := evalSymlinks(clean); err == nil && target != clean {
		paths = append(paths, target)
	}
	for _, a := range allow {
		a = filepath.Clean(strings.TrimSpace(a))
		for _, p := range paths {
			if a == p {
				return nil
			}
		}
	}
	refuse := func(why string) error {
		return fmt.Errorf("host_path %q is %s; only a path named in the bootstrap config's devices-allow-dangerous may be defined: %w",
			hostPath, why, domain.ErrForbidden)
	}
	for _, p := range paths {
		for _, d := range dangerousDevicePaths {
			if p == d {
				return refuse("a host memory, port or firmware device")
			}
		}
		for _, prefix := range dangerousDevicePrefixes {
			if strings.HasPrefix(p, prefix) {
				return refuse("a raw block, storage passthrough or CPU register device")
			}
		}
	}
	block, char, major, minor, err := devStat(clean)
	if err != nil {
		return nil // a missing path is refused or warned about by the caller
	}
	if block {
		return refuse("a block device")
	}
	if char && major == memMajor && (minor == 1 || minor == 2 || minor == 4) {
		return refuse("a host memory or port device")
	}
	return nil
}

// checkDefineDevice checks that the caller may define a host device mapping:
// policy-bound callers need node:admin, because they choose the host path.
func (s *VMService) checkDefineDevice(ctx context.Context) error {
	p, pe := s.CallerPolicy(ctx)
	if pe.Bound() && !isNodeAdmin(pe, p) {
		return fmt.Errorf("defining a host device needs node:admin: %w", domain.ErrForbidden)
	}
	return nil
}

// HardwareClassOf classifies a host device path or CDI name by what it is on
// the host: the path and, for aliases such as /dev/char/<major>:<minor>, the
// node it links to. A caller's label is never trusted. Anything not a GPU, NPU
// or RDMA device is the policy-only class "device".
func HardwareClassOf(hostPath string) domain.DeviceClass {
	clean := strings.TrimSpace(hostPath)
	if _, class, _, ok := domain.ParseCDIDevice(clean); ok {
		switch class {
		case "gpu":
			return domain.DeviceClassGPU
		case "npu", "accel":
			return domain.DeviceClassNPU
		case "rdma", "infiniband":
			return domain.DeviceClassRDMA
		}
		return domain.DeviceClassHost
	}
	paths := []string{filepath.Clean(clean)}
	if target, err := evalSymlinks(paths[0]); err == nil && target != paths[0] {
		paths = append(paths, target)
	}
	for _, p := range paths {
		for _, m := range []struct {
			prefix string
			class  domain.DeviceClass
		}{
			{"/dev/kfd", domain.DeviceClassGPU},
			{"/dev/dri", domain.DeviceClassGPU},
			{"/dev/nvidia", domain.DeviceClassGPU},
			{"/dev/accel", domain.DeviceClassNPU},
			{"/dev/infiniband", domain.DeviceClassRDMA},
		} {
			if strings.HasPrefix(p, m.prefix) {
				return m.class
			}
		}
	}
	return domain.DeviceClassHost
}

// hardwareClassesOf returns the distinct classes of hostPaths, in order.
func hardwareClassesOf(hostPaths ...string) []domain.DeviceClass {
	var out []domain.DeviceClass
	for _, p := range hostPaths {
		if c := HardwareClassOf(p); !domain.HasDeviceClass(out, c) {
			out = append(out, c)
		}
	}
	return out
}

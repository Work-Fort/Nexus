// SPDX-License-Identifier: Apache-2.0
package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cdi"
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
	dirs := s.config.CDIDirs
	if dirs == nil {
		dirs = cdi.DefaultDirs
	}
	_, _, err := cdi.Resolve(dirs, name)
	return err == nil
}

// evalSymlinks is replaced in tests.
var evalSymlinks = filepath.EvalSymlinks

// isGPUDevicePath reports whether hostPath, or what it links to, is a GPU.
func isGPUDevicePath(hostPath string) bool {
	clean := strings.TrimSpace(hostPath)
	if _, class, _, ok := domain.ParseCDIDevice(clean); ok {
		return class == "gpu"
	}
	paths := []string{filepath.Clean(clean)}
	// Aliases such as /dev/char/<major>:<minor> point at the real node.
	if target, err := evalSymlinks(paths[0]); err == nil {
		paths = append(paths, target)
	}
	for _, p := range paths {
		for _, prefix := range []string{"/dev/kfd", "/dev/dri", "/dev/nvidia"} {
			if strings.HasPrefix(p, prefix) {
				return true
			}
		}
	}
	return false
}

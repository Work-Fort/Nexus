// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"path/filepath"
	"strings"
)

// HardwareClassOfPath classifies a cleaned host device path by its name alone.
// Only exact names and whole path components match: /dev/kfd but not
// /dev/kfdx, /dev/dri/renderD128 but not /dev/drivers, /dev/nvidia0 and
// /dev/nvidia-caps/nvidia-cap1 but not /dev/nvidiafoo/x.
func HardwareClassOfPath(p string) DeviceClass {
	under := func(dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }
	switch {
	case p == "/dev/kfd", under("/dev/dri"), under("/dev/nvidia-caps"):
		return DeviceClassGPU
	case strings.HasPrefix(p, "/dev/nvidia") && !strings.Contains(p[len("/dev/nvidia"):], "/"):
		// /dev/nvidia0, /dev/nvidiactl, /dev/nvidia-uvm, /dev/nvidia-modeset
		return DeviceClassGPU
	case under("/dev/accel"):
		return DeviceClassNPU
	case under("/dev/infiniband"):
		return DeviceClassRDMA
	}
	return DeviceClassHost
}

// ClassifyHardware classifies a host device path or CDI name by what it is on
// the host. resolve follows symlinks (aliases such as /dev/char/<maj>:<min>);
// when it succeeds the node the path links to decides, never the name a caller
// chose. Anything not a GPU, NPU or RDMA device is the policy-only class
// "device".
func ClassifyHardware(device string, resolve func(string) (string, error)) DeviceClass {
	device = strings.TrimSpace(device)
	if _, class, _, ok := ParseCDIDevice(device); ok {
		switch class {
		case "gpu":
			return DeviceClassGPU
		case "npu", "accel":
			return DeviceClassNPU
		case "rdma", "infiniband":
			return DeviceClassRDMA
		}
		return DeviceClassHost
	}
	clean := filepath.Clean(device)
	if resolve != nil {
		if target, err := resolve(clean); err == nil && target != "" {
			// The real node decides, whatever its alias is called.
			return HardwareClassOfPath(filepath.Clean(target))
		}
	}
	return HardwareClassOfPath(clean)
}

// DeviceArgHostPath returns the host path of a container --device argument
// ("<host>[:<container>[:<permissions>]]"), keeping the colon inside
// /dev/char/<major>:<minor> and /dev/block/<major>:<minor> aliases.
func DeviceArgHostPath(arg string) string {
	arg = strings.TrimSpace(arg)
	parts := strings.Split(arg, ":")
	host := parts[0]
	if len(parts) > 1 && (strings.HasPrefix(host, "/dev/char/") || strings.HasPrefix(host, "/dev/block/")) && isDigits(parts[1]) {
		host += ":" + parts[1]
	}
	return host
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

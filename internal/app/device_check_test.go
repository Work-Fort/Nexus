// SPDX-License-Identifier: Apache-2.0
package app

import (
	"os"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestHardwareClassOfFollowsLinks(t *testing.T) {
	links := map[string]string{
		"/dev/char/226:128": "/dev/dri/renderD128",
		"/dev/my-gpu":       "/dev/nvidia0",
		"/dev/char/1:3":     "/dev/null",
	}
	real := evalSymlinks
	t.Cleanup(func() { evalSymlinks = real })
	evalSymlinks = func(p string) (string, error) {
		if target, ok := links[p]; ok {
			return target, nil
		}
		return "", os.ErrNotExist
	}
	for path, want := range map[string]domain.DeviceClass{
		"/dev/char/226:128":         domain.DeviceClassGPU,
		"/dev/my-gpu":               domain.DeviceClassGPU,
		"/dev/char/1:3":             domain.DeviceClassHost,
		"/dev/../dev/kfd":           domain.DeviceClassGPU,
		"/dev/null":                 domain.DeviceClassHost,
		"/dev/nvidia0":              domain.DeviceClassGPU,
		"/dev/accel/accel0":         domain.DeviceClassNPU,
		"/dev/infiniband/uverbs0":   domain.DeviceClassRDMA,
		"/dev/ttyUSB0":              domain.DeviceClassHost,
		"vendor.example/gpu=0":      domain.DeviceClassGPU,
		"vendor.example/npu=0":      domain.DeviceClassNPU,
		"vendor.example/fpga=0":     domain.DeviceClassHost,
		" /dev/dri/renderD128 \n ": domain.DeviceClassGPU,
	} {
		if got := HardwareClassOf(path); got != want {
			t.Errorf("HardwareClassOf(%q) = %q, want %q", path, got, want)
		}
	}
}

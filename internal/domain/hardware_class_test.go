// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"os"
	"testing"
)

func TestHardwareClassOfPathBoundaries(t *testing.T) {
	for p, want := range map[string]DeviceClass{
		"/dev/kfd":                     DeviceClassGPU,
		"/dev/kfdx":                    DeviceClassHost,
		"/dev/kfd/x":                   DeviceClassHost,
		"/dev/dri":                     DeviceClassGPU,
		"/dev/dri/renderD128":          DeviceClassGPU,
		"/dev/drivers":                 DeviceClassHost,
		"/dev/nvidia0":                 DeviceClassGPU,
		"/dev/nvidiactl":               DeviceClassGPU,
		"/dev/nvidia-uvm":              DeviceClassGPU,
		"/dev/nvidia-caps/nvidia-cap1": DeviceClassGPU,
		"/dev/nvidiafoo/x":             DeviceClassHost,
		"/dev/accel":                   DeviceClassNPU,
		"/dev/accel/accel0":            DeviceClassNPU,
		"/dev/accelerometer":           DeviceClassHost,
		"/dev/infiniband/uverbs0":      DeviceClassRDMA,
		"/dev/infinibandx":             DeviceClassHost,
		"/dev/ttyUSB0":                 DeviceClassHost,
	} {
		if got := HardwareClassOfPath(p); got != want {
			t.Errorf("HardwareClassOfPath(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestClassifyHardwareTargetDecides(t *testing.T) {
	links := map[string]string{
		"/dev/char/226:128": "/dev/dri/renderD128",
		"/dev/dri/fake":     "/dev/ttyS0",
	}
	resolve := func(p string) (string, error) {
		if t, ok := links[p]; ok {
			return t, nil
		}
		return "", os.ErrNotExist
	}
	for in, want := range map[string]DeviceClass{
		"/dev/char/226:128":     DeviceClassGPU,
		"/dev/dri/fake":         DeviceClassHost, // the real node is no GPU
		"/dev/../dev/kfd":       DeviceClassGPU,
		"vendor.example/gpu=0":  DeviceClassGPU,
		"vendor.example/rdma=0": DeviceClassRDMA,
		"vendor.example/x=0":    DeviceClassHost,
	} {
		if got := ClassifyHardware(in, resolve); got != want {
			t.Errorf("ClassifyHardware(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDeviceArgHostPath(t *testing.T) {
	for in, want := range map[string]string{
		"/dev/kfd":                         "/dev/kfd",
		"/dev/kfd:/dev/kfd:rwm":            "/dev/kfd",
		"/dev/char/226:128":                "/dev/char/226:128",
		"/dev/char/226:128:/dev/dri/card0": "/dev/char/226:128",
		"/dev/char/226:128:/dev/x:rw":      "/dev/char/226:128",
		"/dev/char/x:/dev/x":               "/dev/char/x",
	} {
		if got := DeviceArgHostPath(in); got != want {
			t.Errorf("DeviceArgHostPath(%q) = %q, want %q", in, got, want)
		}
	}
}

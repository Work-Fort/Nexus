// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"testing"

	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Start replaces stale class devices with fresh ones, keeping attached
// devices, other classes and their cgroup rules.
func TestApplyDeviceRefresh(t *testing.T) {
	i := func(v int64) *int64 { return &v }
	spec := &specs.Spec{Linux: &specs.Linux{
		Devices: []specs.LinuxDevice{
			{Path: "/dev/kfd", Type: "c", Major: 235, Minor: 0},
			{Path: "/dev/dri/renderD128", Type: "c", Major: 226, Minor: 128},
			{Path: "/dev/dri/card0", Type: "c", Major: 226, Minor: 0}, // attached
			{Path: "/dev/infiniband/uverbs0", Type: "c", Major: 231, Minor: 192},
			{Path: "/dev/fuse", Type: "c", Major: 10, Minor: 229},
		},
		Resources: &specs.LinuxResources{Devices: []specs.LinuxDeviceCgroup{
			{Allow: false, Access: "rwm"},
			{Allow: true, Type: "c", Major: i(235), Minor: i(0), Access: "rwm"},
			{Allow: true, Type: "c", Major: i(226), Minor: i(128), Access: "rwm"},
			{Allow: true, Type: "c", Major: i(226), Minor: i(0), Access: "rwm"},
			{Allow: true, Type: "c", Major: i(231), Minor: i(192), Access: "rwm"},
		}},
	}}
	stat := func(p string) (string, int64, int64, error) {
		switch p {
		case "/dev/kfd":
			return "c", 235, 0, nil
		case "/dev/dri/renderD129":
			return "c", 226, 129, nil
		}
		t.Fatalf("unexpected stat %q", p)
		return "", 0, 0, nil
	}
	err := applyDeviceRefresh(spec, &domain.DeviceRefresh{
		Classes: []domain.DeviceClass{domain.DeviceClassGPU},
		Keep:    []string{"/dev/dri/card0"},
		Devices: []domain.DeviceInfo{{HostPath: "/dev/kfd"}, {HostPath: "/dev/dri/renderD129"}},
	}, nil, stat, nil)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, d := range spec.Linux.Devices {
		paths = append(paths, d.Path)
	}
	want := []string{"/dev/dri/card0", "/dev/infiniband/uverbs0", "/dev/fuse", "/dev/kfd", "/dev/dri/renderD129"}
	if len(paths) != len(want) {
		t.Fatalf("devices = %v, want %v", paths, want)
	}
	for k := range want {
		if paths[k] != want[k] {
			t.Fatalf("devices = %v, want %v", paths, want)
		}
	}
	for _, c := range spec.Linux.Resources.Devices {
		if c.Allow && c.Major != nil && *c.Major == 226 && *c.Minor == 128 {
			t.Fatal("stale renderD128 cgroup rule kept")
		}
	}
	has := func(maj, min int64) bool {
		for _, c := range spec.Linux.Resources.Devices {
			if c.Allow && c.Major != nil && *c.Major == maj && *c.Minor == min {
				return true
			}
		}
		return false
	}
	if !has(226, 0) || !has(231, 192) || !has(226, 129) || !has(235, 0) {
		t.Fatalf("cgroup rules = %+v", spec.Linux.Resources.Devices)
	}
}

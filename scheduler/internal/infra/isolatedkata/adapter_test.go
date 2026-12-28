// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func TestStepPassesEverySurfaceOn(t *testing.T) {
	st := service.IsolatedOfflineStep{
		Name: "build", Image: "img", Argv: []string{"x"}, Attempt: 2, Profile: 3, Final: true,
		HostShares: []string{"a"}, Volumes: []string{"v"}, Caches: []string{"sccache"},
		DeviceClasses: []string{"gpu"}, RemoteDevices: []string{"r"}, ReuseWorkspace: true, Network: "bridge",
	}
	got := Step(st)
	for _, want := range []string{"host_shares", "volumes", "caches", "device_classes", "remote_devices", "workspace reuse", "network bridge"} {
		if !slices.Contains(got.Surfaces, want) {
			t.Fatalf("surface %q not passed on: %v", want, got.Surfaces)
		}
	}
	if got.Attempt != 2 || got.Profile != 3 || !got.Final {
		t.Fatalf("binding lost: %+v", got)
	}
	clean := Step(service.IsolatedOfflineStep{Name: "b", Image: "i", Argv: []string{"x"}, Network: "none"})
	if len(clean.Surfaces) != 0 {
		t.Fatalf("clean step refused: %v", clean.Surfaces)
	}
}

func TestStepPassesInferenceEndpoint(t *testing.T) {
	got := Step(service.IsolatedOfflineStep{Name: "s", Image: "i", Argv: []string{"x"}, Profile: 2, InferenceEndpoint: "local"})
	if got.InferenceEndpoint != "local" || got.Profile != 2 {
		t.Fatalf("%+v", got)
	}
	if off := Step(service.IsolatedOfflineStep{Name: "s", Image: "i", Argv: []string{"x"}, Profile: 1}); off.InferenceEndpoint != "" {
		t.Fatalf("offline step got an endpoint: %+v", off)
	}
}

// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const testDigest = "ghcr.io/example/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestValidateDigestRef(t *testing.T) {
	t.Parallel()
	if err := ValidateDigestRef(testDigest); err != nil {
		t.Fatalf("valid digest rejected: %v", err)
	}
	for _, bad := range []string{
		"",
		"ghcr.io/example/app:latest",
		"@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"ghcr.io/example/app@sha256:short",
		"ghcr.io/example/app@sha256:zzzz456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	} {
		if err := ValidateDigestRef(bad); !errors.Is(err, ErrValidation) {
			t.Errorf("ValidateDigestRef(%q) = %v, want ErrValidation", bad, err)
		}
	}
}

func TestWorkloadSpecValidate(t *testing.T) {
	t.Parallel()
	base := WorkloadSpec{
		ID:            "job-1.step_1",
		Runtime:       RuntimeContainerd,
		Isolation:     IsolationRunc,
		Image:         testDigest,
		RequireDigest: true,
		Resources: ResourceLimits{
			MemoryBytes: 4 << 30,
			CPUQuota:    200000,
			CPUPeriod:   100000,
			CPUWeight:   500,
		},
		Mounts: []WorkloadMount{
			{Type: MountBind, Source: "/src", Target: "/work", ReadOnly: true},
			{Type: MountTmpfs, Target: "/build", SizeBytes: 1 << 30},
		},
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*WorkloadSpec)
	}{
		{name: "empty id", mutate: func(s *WorkloadSpec) { s.ID = "" }},
		{name: "slash in id", mutate: func(s *WorkloadSpec) { s.ID = "bad/id" }},
		{name: "missing image", mutate: func(s *WorkloadSpec) { s.Image = "  " }},
		{name: "missing digest when required", mutate: func(s *WorkloadSpec) { s.Image = "alpine:latest" }},
		{name: "negative memory", mutate: func(s *WorkloadSpec) { s.Resources.MemoryBytes = -1 }},
		{name: "cpu weight over max", mutate: func(s *WorkloadSpec) { s.Resources.CPUWeight = 10001 }},
		{name: "kata on podman", mutate: func(s *WorkloadSpec) { s.Runtime = RuntimePodman; s.Isolation = IsolationKata }},
		{name: "kata with gpu class", mutate: func(s *WorkloadSpec) { s.Isolation = IsolationKata; s.DeviceClasses = []DeviceClass{DeviceClassGPU} }},
		{name: "kata with npu class", mutate: func(s *WorkloadSpec) { s.Isolation = IsolationKata; s.DeviceClasses = []DeviceClass{DeviceClassNPU} }},
		{name: "kata with rdma class", mutate: func(s *WorkloadSpec) { s.Isolation = IsolationKata; s.DeviceClasses = []DeviceClass{DeviceClassRDMA} }},
		{name: "kata with shared device", mutate: func(s *WorkloadSpec) {
			s.Isolation = IsolationKata
			s.Devices = []WorkloadDevice{{HostPath: "/dev/dri/renderD128", ContainerPath: "/dev/dri/renderD128", Shared: true}}
		}},
		{name: "relative mount target", mutate: func(s *WorkloadSpec) { s.Mounts = []WorkloadMount{{Type: MountBind, Source: "/a", Target: "rel"}} }},
		{name: "tmpfs zero size", mutate: func(s *WorkloadSpec) { s.Mounts = []WorkloadMount{{Type: MountTmpfs, Target: "/tmp", SizeBytes: 0}} }},
		{name: "netns missing path", mutate: func(s *WorkloadSpec) { s.Network.Mode = NetworkNetNS }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := base
			tc.mutate(&spec)
			if err := spec.Validate(); !errors.Is(err, ErrValidation) {
				t.Fatalf("Validate() = %v, want ErrValidation", err)
			}
		})
	}

	// Kata with exclusive VFIO device is valid.
	kataVFIO := base
	kataVFIO.Isolation = IsolationKata
	kataVFIO.Devices = []WorkloadDevice{{HostPath: "/dev/vfio/12", ContainerPath: "/dev/vfio/12", Shared: false}}
	if err := kataVFIO.Validate(); err != nil {
		t.Fatalf("kata exclusive device rejected: %v", err)
	}
}

func TestExitRecordPersistence(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "nested", "status.json")
	now := time.Now().UTC().Truncate(time.Second)
	want := ExitRecord{
		ExitCode:   137,
		OOMKilled:  true,
		StartedAt:  now.Add(-5 * time.Second),
		FinishedAt: now,
		Error:      "killed",
	}
	if err := WriteExitRecord(path, want); err != nil {
		t.Fatalf("WriteExitRecord: %v", err)
	}
	got, err := ReadExitRecord(path)
	if err != nil {
		t.Fatalf("ReadExitRecord: %v", err)
	}
	if got.ExitCode != want.ExitCode || got.OOMKilled != want.OOMKilled || !got.StartedAt.Equal(want.StartedAt) || !got.FinishedAt.Equal(want.FinishedAt) || got.Error != want.Error {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestHostInventoryResolveSpec(t *testing.T) {
	t.Parallel()
	inv := HostInventory{
		Devices: map[DeviceClass][]HostDevice{
			DeviceClassGPU: {
				{Path: "/dev/kfd", Class: DeviceClassGPU, Shared: true},
				{Path: "/dev/dri/renderD128", Class: DeviceClassGPU, Shared: true},
			},
			DeviceClassNPU: {
				{Path: "/dev/accel/accel0", Class: DeviceClassNPU, Shared: true},
			},
		},
		Capabilities: map[string]bool{
			"vcan": true,
		},
	}

	// Requesting GPU and vcan must NOT implicitly include NPU devices.
	spec := WorkloadSpec{
		ID:                   "gpu-job",
		Image:                testDigest,
		Devices:              []WorkloadDevice{{HostPath: "/dev/kfd", ContainerPath: "/dev/kfd", Permissions: "rwm", Shared: true}},
		DeviceClasses:        []DeviceClass{DeviceClassGPU},
		RequiredCapabilities: []string{"vcan"},
	}
	resolved, err := inv.ResolveSpec(spec)
	if err != nil {
		t.Fatalf("ResolveSpec: %v", err)
	}
	if len(resolved.Devices) != 2 {
		t.Fatalf("got %d devices (%+v), want 2 (deduped kfd + renderD128, no npu)", len(resolved.Devices), resolved.Devices)
	}
	for _, d := range resolved.Devices {
		if strings.Contains(d.HostPath, "accel") {
			t.Fatalf("NPU device %s granted implicitly", d.HostPath)
		}
	}

	// Missing device class fails.
	missingRDMA := spec
	missingRDMA.DeviceClasses = []DeviceClass{DeviceClassRDMA}
	if _, err := inv.ResolveSpec(missingRDMA); !errors.Is(err, ErrValidation) {
		t.Errorf("missing RDMA = %v, want ErrValidation", err)
	}

	// Missing capability fails.
	missingCap := spec
	missingCap.RequiredCapabilities = []string{"kvm"}
	if _, err := inv.ResolveSpec(missingCap); !errors.Is(err, ErrValidation) {
		t.Errorf("missing capability = %v, want ErrValidation", err)
	}
}

type fakeRuntime struct {
	kind RuntimeKind
	last WorkloadSpec
	list []WorkloadStatus
}

func (f *fakeRuntime) Kind() RuntimeKind { return f.kind }
func (f *fakeRuntime) Run(_ context.Context, spec WorkloadSpec) (WorkloadHandle, error) {
	f.last = spec
	return fakeHandle{id: spec.ID}, nil
}
func (f *fakeRuntime) Status(context.Context, string) (WorkloadStatus, error) {
	return WorkloadStatus{Runtime: f.kind, State: WorkloadRunning}, nil
}
func (f *fakeRuntime) Logs(context.Context, string, int, int64) ([]byte, error) {
	return []byte("ok"), nil
}
func (f *fakeRuntime) Stop(context.Context, string, time.Duration) error { return nil }
func (f *fakeRuntime) Teardown(context.Context, string) error            { return nil }
func (f *fakeRuntime) List(context.Context, map[string]string) ([]WorkloadStatus, error) {
	return f.list, nil
}

type fakeHandle struct{ id string }

func (h fakeHandle) ID() string { return h.id }
func (h fakeHandle) Wait(context.Context) (ExitRecord, error) {
	return ExitRecord{ExitCode: 0}, nil
}
func (h fakeHandle) Kill(context.Context, syscall.Signal) error { return nil }
func (h fakeHandle) Stop(context.Context, time.Duration) error  { return nil }

type fakeInventory struct{ inv HostInventory }

func (f fakeInventory) Probe(context.Context) (HostInventory, error) { return f.inv, nil }

func TestRuntimeRouterDispatch(t *testing.T) {
	t.Parallel()
	ctrRT := &fakeRuntime{kind: RuntimeContainerd, list: []WorkloadStatus{{ID: "b1", Runtime: RuntimeContainerd}}}
	podRT := &fakeRuntime{kind: RuntimePodman, list: []WorkloadStatus{{ID: "e1", Runtime: RuntimePodman}}}
	inv := fakeInventory{inv: HostInventory{
		Devices: map[DeviceClass][]HostDevice{
			DeviceClassNPU: {{Path: "/dev/accel/accel0", Class: DeviceClassNPU, Shared: true}},
		},
		Capabilities: map[string]bool{"vcan": true},
	}}
	router := NewRuntimeRouter(inv, ctrRT, podRT)

	// Default runtime routes to containerd and expands NPU when explicitly asked.
	_, err := router.Run(context.Background(), WorkloadSpec{
		ID:                   "build-1",
		Image:                "alpine:latest",
		DeviceClasses:        []DeviceClass{DeviceClassNPU},
		RequiredCapabilities: []string{"vcan"},
	})
	if err != nil {
		t.Fatalf("router.Run containerd: %v", err)
	}
	if ctrRT.last.ID != "build-1" || len(ctrRT.last.Devices) != 1 || ctrRT.last.Devices[0].HostPath != "/dev/accel/accel0" {
		t.Fatalf("unexpected containerd spec: %+v", ctrRT.last)
	}

	// Explicit Podman routes to podman.
	_, err = router.Run(context.Background(), WorkloadSpec{
		ID:      "engine-1",
		Runtime: RuntimePodman,
		Image:   "localhost/engine:latest",
	})
	if err != nil {
		t.Fatalf("router.Run podman: %v", err)
	}
	if podRT.last.ID != "engine-1" {
		t.Fatalf("unexpected podman spec: %+v", podRT.last)
	}

	// List with empty runtime aggregates both adapters in sorted order.
	all, err := router.List(context.Background(), "", nil)
	if err != nil {
		t.Fatalf("router.List: %v", err)
	}
	if len(all) != 2 || all[0].ID != "b1" || all[1].ID != "e1" {
		t.Fatalf("router.List = %+v", all)
	}
}

func TestResolveRDMADevice_StableAcrossSwappedUverbsIndices(t *testing.T) {
	t.Parallel()
	// Simulate uverbs index swap (PCI c6:00.5 now at uverbs1 instead of uverbs0).
	inv := HostInventory{
		Devices: map[DeviceClass][]HostDevice{
			DeviceClassRDMA: {
				{Path: "/dev/infiniband/rdma_cm", Class: DeviceClassRDMA, Shared: true},
				{Path: "/dev/infiniband/uverbs0", Class: DeviceClassRDMA, Shared: true, IBDev: "usb4_rdma1", PCIAddr: "0000:c6:00.6", NodeGUID: "1111:2222:3333:4444"},
				{Path: "/dev/infiniband/uverbs1", Class: DeviceClassRDMA, Shared: true, IBDev: "usb4_rdma0", PCIAddr: "0000:c6:00.5", NodeGUID: "aaaa:bbbb:cccc:dddd"},
			},
		},
	}

	byGUID, err := inv.ResolveRDMADevice(RDMADeviceSelector{NodeGUID: "AAAA-BBBB-CCCC-DDDD"})
	if err != nil {
		t.Fatalf("Resolve by GUID: %v", err)
	}
	if byGUID.Path != "/dev/infiniband/uverbs1" || byGUID.IBDev != "usb4_rdma0" {
		t.Errorf("byGUID = %+v, want uverbs1 / usb4_rdma0", byGUID)
	}

	byPCI, err := inv.ResolveRDMADevice(RDMADeviceSelector{PCIAddr: "0000:C6:00.5"})
	if err != nil {
		t.Fatalf("Resolve by PCIAddr: %v", err)
	}
	if byPCI.Path != "/dev/infiniband/uverbs1" {
		t.Errorf("byPCI = %+v, want uverbs1", byPCI)
	}

	// Empty selector when multiple HCAs exist must reject rather than pick an unstable uverbs0.
	if _, err := inv.ResolveRDMADevice(RDMADeviceSelector{}); !errors.Is(err, ErrValidation) {
		t.Errorf("ambiguous empty selector = %v, want ErrValidation", err)
	}
}

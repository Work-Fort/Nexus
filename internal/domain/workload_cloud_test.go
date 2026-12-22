// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRuntimeKindCloud(t *testing.T) {
	t.Parallel()
	k := CloudRuntimeKind("burst")
	if k != "cloud:burst" || !k.IsCloud() || k.CloudPool() != "burst" || k.IsLocal() {
		t.Fatalf("CloudRuntimeKind(burst) = %q IsCloud=%v CloudPool=%q IsLocal=%v", k, k.IsCloud(), k.CloudPool(), k.IsLocal())
	}
	for _, local := range []RuntimeKind{"", RuntimeContainerd, RuntimePodman} {
		if local.IsCloud() || local.CloudPool() != "" || !local.IsLocal() {
			t.Errorf("%q: IsCloud=%v CloudPool=%q IsLocal=%v", local, local.IsCloud(), local.CloudPool(), local.IsLocal())
		}
	}
	if RuntimeKind("kata").IsLocal() || RuntimeKind("kata").IsCloud() {
		t.Error(`"kata" must be neither local nor cloud`)
	}
}

func TestValidateCloudPoolName(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"a", "burst", "gpu-pool-2", strings.Repeat("a", 32)} {
		if err := ValidateCloudPoolName(ok); err != nil {
			t.Errorf("ValidateCloudPoolName(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", strings.Repeat("a", 33), "Burst", "a_b", "a.b", "a/b", "a:b", "a b"} {
		if err := ValidateCloudPoolName(bad); !errors.Is(err, ErrValidation) {
			t.Errorf("ValidateCloudPoolName(%q) = %v, want ErrValidation", bad, err)
		}
	}
}

func validCloudSpec() WorkloadSpec {
	return WorkloadSpec{
		ID:            "job-1",
		Runtime:       CloudRuntimeKind("burst"),
		Image:         testDigest,
		RequireDigest: true,
		Command:       []string{"/nexus/bin/nexus-stager", "run"},
		Resources:     ResourceLimits{MemoryBytes: 8 << 30},
		Mounts:        []WorkloadMount{{Type: MountTmpfs, Target: "/scratch", SizeBytes: 1 << 30}},
		DeviceClasses: []DeviceClass{DeviceClassGPU},
		Network:       NetworkSpec{Mode: NetworkNone},
		Timeout:       30 * time.Minute,
		CPUMilli:      4000,
		GPUs:          1,
		DiskBytes:     20 << 30,
		Architecture:  ArchARM64,
		SecretRefs:    map[string]string{"NPM_TOKEN": "provider:secret/npm"},
		Init: &WorkloadInit{
			Image:      testDigest,
			Command:    []string{"/nexus-stager", "init"},
			Env:        []string{"NEXUS_STAGE_MANIFEST_URL=x"},
			SharedPath: "/nexus",
		},
	}
}

func TestWorkloadSpecValidateCloud(t *testing.T) {
	t.Parallel()
	if err := validCloudSpec().Validate(); err != nil {
		t.Fatalf("valid cloud spec rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*WorkloadSpec)
	}{
		{"bad pool name", func(s *WorkloadSpec) { s.Runtime = "cloud:Bad_Pool" }},
		{"empty pool name", func(s *WorkloadSpec) { s.Runtime = "cloud:" }},
		{"missing timeout", func(s *WorkloadSpec) { s.Timeout = 0 }},
		{"negative timeout", func(s *WorkloadSpec) { s.Timeout = -time.Second }},
		{"isolation runc", func(s *WorkloadSpec) { s.Isolation = IsolationRunc }},
		{"isolation kata", func(s *WorkloadSpec) { s.Isolation = IsolationKata }},
		{"bind mount", func(s *WorkloadSpec) {
			s.Mounts = append(s.Mounts, WorkloadMount{Type: MountBind, Source: "/src", Target: "/src"})
		}},
		{"drive mount", func(s *WorkloadSpec) {
			s.Mounts = append(s.Mounts, WorkloadMount{Type: MountDrive, Source: "data", Target: "/data"})
		}},
		{"devices", func(s *WorkloadSpec) { s.Devices = []WorkloadDevice{{HostPath: "/dev/dri/renderD128"}} }},
		{"host network", func(s *WorkloadSpec) { s.Network = NetworkSpec{Mode: NetworkHost} }},
		{"netns network", func(s *WorkloadSpec) { s.Network = NetworkSpec{Mode: NetworkNetNS, NetNSPath: "/run/netns/x"} }},
		{"required capabilities", func(s *WorkloadSpec) { s.RequiredCapabilities = []string{"vcan"} }},
		{"npu class", func(s *WorkloadSpec) { s.DeviceClasses = []DeviceClass{DeviceClassNPU} }},
		{"rdma class", func(s *WorkloadSpec) { s.DeviceClasses = []DeviceClass{DeviceClassGPU, DeviceClassRDMA} }},
		{"bad architecture", func(s *WorkloadSpec) { s.Architecture = "riscv64" }},
		{"negative cpu", func(s *WorkloadSpec) { s.CPUMilli = -1 }},
		{"negative gpus", func(s *WorkloadSpec) { s.GPUs = -1 }},
		{"negative disk", func(s *WorkloadSpec) { s.DiskBytes = -1 }},
		{"bad secret env name", func(s *WorkloadSpec) { s.SecretRefs = map[string]string{"1BAD": "ref"} }},
		{"secret env name with dash", func(s *WorkloadSpec) { s.SecretRefs = map[string]string{"A-B": "ref"} }},
		{"empty secret ref", func(s *WorkloadSpec) { s.SecretRefs = map[string]string{"TOKEN": " "} }},
		{"init without image", func(s *WorkloadSpec) { s.Init.Image = "" }},
		{"init relative shared path", func(s *WorkloadSpec) { s.Init.SharedPath = "nexus" }},
		{"init root shared path", func(s *WorkloadSpec) { s.Init.SharedPath = "/" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := validCloudSpec()
			init := *s.Init
			s.Init = &init
			tc.mutate(&s)
			if err := s.Validate(); !errors.Is(err, ErrValidation) {
				t.Fatalf("Validate() = %v, want ErrValidation", err)
			}
		})
	}
	// Optional cloud fields may be left empty.
	minimal := WorkloadSpec{ID: "job-2", Runtime: CloudRuntimeKind("p"), Image: "img", Timeout: time.Minute}
	if err := minimal.Validate(); err != nil {
		t.Fatalf("minimal cloud spec rejected: %v", err)
	}
}

func TestWorkloadSpecValidateLocalRefusesCloudOnlyFields(t *testing.T) {
	t.Parallel()
	for _, kind := range []RuntimeKind{"", RuntimeContainerd, RuntimePodman} {
		base := WorkloadSpec{ID: "w", Runtime: kind, Image: "img"}
		// Ignored fields keep a local spec valid.
		ignored := base
		ignored.Timeout = time.Minute
		ignored.CPUMilli = 2000
		ignored.GPUs = 1
		ignored.DiskBytes = 1 << 30
		ignored.Architecture = ArchAMD64
		if err := ignored.Validate(); err != nil {
			t.Errorf("%q: ignored cloud fields rejected: %v", kind, err)
		}
		withSecrets := base
		withSecrets.SecretRefs = map[string]string{"TOKEN": "ref"}
		if err := withSecrets.Validate(); !errors.Is(err, ErrValidation) {
			t.Errorf("%q: SecretRefs accepted: %v", kind, err)
		}
		withInit := base
		withInit.Init = &WorkloadInit{Image: "img", SharedPath: "/nexus"}
		if err := withInit.Validate(); !errors.Is(err, ErrValidation) {
			t.Errorf("%q: Init accepted: %v", kind, err)
		}
	}
	for _, unknown := range []RuntimeKind{"kata", "docker", "cloud"} {
		s := WorkloadSpec{ID: "w", Runtime: unknown, Image: "img"}
		if err := s.Validate(); !errors.Is(err, ErrValidation) {
			t.Errorf("unknown runtime %q accepted: %v", unknown, err)
		}
	}
}

func TestExitRecordReasonPersistence(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "exit.json")
	want := ExitRecord{ExitCode: 1, OOMKilled: true, Error: "queued too long", Reason: ExitReasonCloudCapacity}
	if err := WriteExitRecord(path, want); err != nil {
		t.Fatalf("WriteExitRecord: %v", err)
	}
	got, err := ReadExitRecord(path)
	if err != nil {
		t.Fatalf("ReadExitRecord: %v", err)
	}
	if got.Reason != want.Reason || !got.OOMKilled || got.ExitCode != 1 {
		t.Fatalf("round trip = %+v", got)
	}
	// An ordinary record has no reason key, so existing readers see the same JSON.
	data, err := json.Marshal(ExitRecord{ExitCode: 0})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "reason") || strings.Contains(string(data), "oom_killed") {
		t.Fatalf("empty reason or OOM serialized: %s", data)
	}
}

// panicInventory fails the test if the router probes it.
type panicInventory struct{ t *testing.T }

func (p panicInventory) Probe(context.Context) (HostInventory, error) {
	p.t.Error("host inventory probed for a cloud kind")
	return HostInventory{}, errors.New("unexpected probe")
}

func TestRuntimeRouterCloudSkipsInventory(t *testing.T) {
	t.Parallel()
	cloudRT := &fakeRuntime{kind: CloudRuntimeKind("burst")}
	router := NewRuntimeRouter(panicInventory{t: t}, cloudRT)
	spec := validCloudSpec()
	if _, err := router.Run(context.Background(), spec); err != nil {
		t.Fatalf("router.Run cloud: %v", err)
	}
	if len(cloudRT.last.DeviceClasses) != 1 || len(cloudRT.last.Devices) != 0 {
		t.Fatalf("cloud spec was resolved against host inventory: %+v", cloudRT.last)
	}

	// No inventory at all is fine for a cloud kind.
	router = NewRuntimeRouter(nil, cloudRT)
	if _, err := router.Run(context.Background(), spec); err != nil {
		t.Fatalf("router.Run cloud without inventory: %v", err)
	}

	// An unregistered pool is refused.
	other := spec
	other.Runtime = CloudRuntimeKind("other")
	if _, err := router.Run(context.Background(), other); !errors.Is(err, ErrValidation) {
		t.Fatalf("unregistered pool = %v, want ErrValidation", err)
	}

	// Local kinds still resolve through inventory.
	ctrRT := &fakeRuntime{kind: RuntimeContainerd}
	router = NewRuntimeRouter(nil, ctrRT, cloudRT)
	if _, err := router.Run(context.Background(), WorkloadSpec{ID: "b", Image: "img", DeviceClasses: []DeviceClass{DeviceClassGPU}}); !errors.Is(err, ErrValidation) {
		t.Fatalf("local device class without inventory = %v, want ErrValidation", err)
	}
}

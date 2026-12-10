// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/podman"
)

func TestBuildRDMARankWorkloadSpec_Rank0AndRank1(t *testing.T) {
	t.Parallel()
	const digest = "ghcr.io/example/gufo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Swapped uverbs indices on rank 1 host to prove stable PCI/GUID selection.
	inv0 := rootdomain.HostInventory{
		Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
			rootdomain.DeviceClassGPU: {{Path: "/dev/kfd", Class: rootdomain.DeviceClassGPU, Shared: true}, {Path: "/dev/dri/renderD128", Class: rootdomain.DeviceClassGPU, Shared: true}},
			rootdomain.DeviceClassNPU: {{Path: "/dev/accel/accel0", Class: rootdomain.DeviceClassNPU, Shared: true}},
			rootdomain.DeviceClassRDMA: {
				{Path: "/dev/infiniband/rdma_cm", Class: rootdomain.DeviceClassRDMA, Shared: true},
				{Path: "/dev/infiniband/uverbs0", Class: rootdomain.DeviceClassRDMA, Shared: true, IBDev: "usb4_rdma0", PCIAddr: "0000:c6:00.5", NodeGUID: "aa:bb:cc:dd:ee:ff"},
			},
		},
	}
	inv1 := rootdomain.HostInventory{
		Devices: map[rootdomain.DeviceClass][]rootdomain.HostDevice{
			rootdomain.DeviceClassGPU: {{Path: "/dev/kfd", Class: rootdomain.DeviceClassGPU, Shared: true}, {Path: "/dev/dri/renderD128", Class: rootdomain.DeviceClassGPU, Shared: true}},
			rootdomain.DeviceClassNPU: {{Path: "/dev/accel/accel0", Class: rootdomain.DeviceClassNPU, Shared: true}},
			rootdomain.DeviceClassRDMA: {
				{Path: "/dev/infiniband/rdma_cm", Class: rootdomain.DeviceClassRDMA, Shared: true},
				{Path: "/dev/infiniband/uverbs0", Class: rootdomain.DeviceClassRDMA, Shared: true, IBDev: "usb4_rdma_other", PCIAddr: "0000:c6:00.9", NodeGUID: "00:00:00:00:00:01"},
				{Path: "/dev/infiniband/uverbs1", Class: rootdomain.DeviceClassRDMA, Shared: true, IBDev: "usb4_rdma1", PCIAddr: "0000:c6:00.6", NodeGUID: "11:22:33:44:55:66"},
			},
		},
	}

	gang := RDMAGangSpec{
		ID:              "qwen-tp2",
		Image:           digest,
		RequireDigest:   true,
		WorldSize:       2,
		ControlToken:    "tok-secret",
		ServeHost:       "0.0.0.0",
		ServePort:       8080,
		ServedModelName: "qwen3-next",
		ModelPath:       "qwen3/model.gguf",
		MTPModelPath:    "qwen3/mtp.gguf",
		DraftTokens:     7,
		Sessions:        4,
		MaxPending:      16,
		CacheDiskDir:    "/srv/cache",
		CacheDiskBytes:  68719476736,
		ModelsHostDir:   "/srv/models",
		ExtraEnv:        []string{"RDMAV_DRIVERS=usb4_rdma"},
		Ranks: []RDMARankAssignment{
			{Rank: 0, Machine: "head", MemoryClaimGiB: 48, LinkAddress: "10.0.1.1", RDMANodeGUID: "AA-BB-CC-DD-EE-FF"},
			{Rank: 1, Machine: "member", MemoryClaimGiB: 48, LinkAddress: "10.0.1.2", RDMAPCIAddr: "0000:c6:00.6"},
		},
	}

	s0, err := BuildRDMARankWorkloadSpec(gang, 0, inv0)
	if err != nil {
		t.Fatalf("Build rank 0: %v", err)
	}
	s1, err := BuildRDMARankWorkloadSpec(gang, 1, inv1)
	if err != nil {
		t.Fatalf("Build rank 1: %v", err)
	}

	// Verify Podman args for rank 0: memory+swap=0, memlock unlimited, host network, keep-groups, no NPU.
	args0, err := podman.BuildRunArgs(s0)
	if err != nil {
		t.Fatalf("BuildRunArgs(0): %v", err)
	}
	joined0 := strings.Join(args0, " ")
	memBytes := strconv.FormatInt(48<<30, 10) + "b"
	for _, want := range []string{
		"--memory " + memBytes + " --memory-swap " + memBytes,
		"--ulimit memlock=-1:-1",
		"--network=host",
		"--group-add keep-groups",
		"--device /dev/infiniband/uverbs0:/dev/infiniband/uverbs0:rwm",
		"--tp-world-size 2",
		"--tp-rank 0",
		"--tp-bootstrap-port 18515",
		"--tp-control-port 18516",
		"--tp-rdma-device usb4_rdma0",
		"--tp-control-token tok-secret",
		"--host 0.0.0.0 --port 8080",
		"--served-model-name qwen3-next",
		"--cache-disk /cache --cache-disk-bytes 68719476736",
	} {
		if !strings.Contains(joined0, want) {
			t.Errorf("rank 0 podman args missing %q in:\n%s", want, joined0)
		}
	}
	if strings.Contains(joined0, "--tp-bootstrap-host") {
		t.Errorf("rank 0 must not set --tp-bootstrap-host: %s", joined0)
	}
	if strings.Contains(joined0, "/dev/accel") {
		t.Errorf("NPU must never be granted implicitly: %s", joined0)
	}

	// Verify Rank 1: resolves uverbs1 stably, uses rank 0 bootstrap host, and does NOT serve API or cache disk.
	args1, err := podman.BuildRunArgs(s1)
	if err != nil {
		t.Fatalf("BuildRunArgs(1): %v", err)
	}
	joined1 := strings.Join(args1, " ")
	for _, want := range []string{
		"--device /dev/infiniband/uverbs1:/dev/infiniband/uverbs1:rwm",
		"--tp-rank 1",
		"--tp-rdma-device usb4_rdma1",
		"--tp-bootstrap-host 10.0.1.1",
	} {
		if !strings.Contains(joined1, want) {
			t.Errorf("rank 1 podman args missing %q in:\n%s", want, joined1)
		}
	}
	for _, forbid := range []string{"--host", "--port", "--served-model-name", "--cache-disk"} {
		if slices.Contains(args1, forbid) {
			t.Errorf("rank 1 must not include serving flag %s: %s", forbid, joined1)
		}
	}
}

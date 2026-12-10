// SPDX-License-Identifier: Apache-2.0
package rdma

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type fakeCmdRunner struct {
	outputs map[string]string
	calls   []string
}

func (f *fakeCmdRunner) Run(_ context.Context, name string, _ ...string) ([]byte, error) {
	f.calls = append(f.calls, name)
	return []byte(f.outputs[name]), nil
}

type fakeInv struct{ inv domain.HostInventory }

func (f fakeInv) Probe(context.Context) (domain.HostInventory, error) { return f.inv, nil }

const sampleDevinfo = `hca_id: usb4_rdma0
	transport:			InfiniBand (0)
	fw_ver:				1.0.0
	node_guid:			aaaa:bbbb:cccc:dddd
	vendor_id:			0x1022
		port:	1
			state:			PORT_ACTIVE (4)
			phys_state:		LINK_UP (5)
			active_width:		4X
			active_speed:		10.0 Gbps
			link_layer:		InfiniBand
hca_id: usb4_rdma1
	node_guid:			1111:2222:3333:4444
		port:	1
			state:			PORT_DOWN (1)
			phys_state:		POLLING (2)
			link_layer:		InfiniBand
`

const sampleBWHealthy = `---------------------------------------------------------------------------------------
 #bytes     #iterations    BW peak[Gb/sec]    BW average[Gb/sec]   MsgRate[Mpps]
 65536      1000             24.91              24.82               0.047341
---------------------------------------------------------------------------------------
`

const sampleBWDegradedMB = `---------------------------------------------------------------------------------------
 #bytes     #iterations    BW peak[MB/sec]    BW average[MB/sec]   MsgRate[Mpps]
 65536      1000             1020.0             925.0               0.014800
---------------------------------------------------------------------------------------
`

func TestParseIBVDevinfoAndBW(t *testing.T) {
	t.Parallel()
	ports := ParseIBVDevinfo(sampleDevinfo)
	if len(ports) != 2 {
		t.Fatalf("got %d ports, want 2", len(ports))
	}
	if ports[0].IBDev != "usb4_rdma0" || ports[0].State != "PORT_ACTIVE" || ports[0].NodeGUID != "aaaa:bbbb:cccc:dddd" {
		t.Errorf("unexpected port 0: %+v", ports[0])
	}
	if ports[1].IBDev != "usb4_rdma1" || ports[1].State != "PORT_DOWN" {
		t.Errorf("unexpected port 1: %+v", ports[1])
	}

	gbps, err := ParseIBWriteBW(sampleBWHealthy)
	if err != nil || math.Abs(gbps-24.82) > 0.001 {
		t.Errorf("ParseIBWriteBW(Gb) = %v, %v; want 24.82", gbps, err)
	}

	mbpsConv, err := ParseIBWriteBW(sampleBWDegradedMB)
	if err != nil || math.Abs(mbpsConv-7.4) > 0.001 {
		t.Errorf("ParseIBWriteBW(MB) = %v, %v; want 7.4", mbpsConv, err)
	}
}

func TestMonitorCheckLink_HealthyDegradedDownAndRouterSafety(t *testing.T) {
	t.Parallel()
	inv := fakeInv{inv: domain.HostInventory{
		Devices: map[domain.DeviceClass][]domain.HostDevice{
			domain.DeviceClassRDMA: {
				{Path: "/dev/infiniband/uverbs1", Class: domain.DeviceClassRDMA, Shared: true, IBDev: "usb4_rdma0", PCIAddr: "0000:c6:00.5", NodeGUID: "aaaa:bbbb:cccc:dddd"},
				{Path: "/dev/infiniband/uverbs0", Class: domain.DeviceClassRDMA, Shared: true, IBDev: "usb4_rdma1", PCIAddr: "0000:c6:00.6", NodeGUID: "1111:2222:3333:4444"},
			},
		},
	}}

	debugDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(debugDir, "usb4_rdma0"), []byte("ring_ok credits=64"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := &fakeCmdRunner{outputs: map[string]string{
		"ibv_devinfo": sampleDevinfo,
		"ib_write_bw": sampleBWHealthy,
	}}
	fixedTime := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	mon := &Monitor{
		Cmd:              cmd,
		Inventory:        inv,
		RouterAlive:      func(context.Context) bool { return true },
		DriverDebugfsDir: debugDir,
		Now:              func() time.Time { return fixedTime },
	}

	// Healthy ~24.8 Gb/s link resolved stably to usb4_rdma0 by PCIAddr.
	h, err := mon.CheckLink(context.Background(), domain.RDMADeviceSelector{PCIAddr: "0000:c6:00.5"}, "10.0.1.2", true)
	if err != nil {
		t.Fatalf("CheckLink healthy: %v", err)
	}
	if h.State != domain.RDMALinkHealthy || h.MeasuredGbps == nil || math.Abs(*h.MeasuredGbps-24.82) > 0.001 {
		t.Errorf("healthy = %+v", h)
	}
	if h.DebugfsSummary == "" || h.DebugfsSkipped {
		t.Errorf("expected driver debugfs summary, got summary=%q skipped=%v", h.DebugfsSummary, h.DebugfsSkipped)
	}

	// Degraded < 10 Gb/s link.
	cmd.outputs["ib_write_bw"] = sampleBWDegradedMB
	deg, err := mon.CheckLink(context.Background(), domain.RDMADeviceSelector{NodeGUID: "AAAA:BBBB:CCCC:DDDD"}, "10.0.1.2", true)
	if err != nil {
		t.Fatalf("CheckLink degraded: %v", err)
	}
	if deg.State != domain.RDMALinkDegraded {
		t.Errorf("degraded state = %q, want degraded", deg.State)
	}

	// Down port (PORT_DOWN).
	down, err := mon.CheckLink(context.Background(), domain.RDMADeviceSelector{PCIAddr: "0000:c6:00.6"}, "10.0.2.2", true)
	if err != nil {
		t.Fatalf("CheckLink down: %v", err)
	}
	if down.State != domain.RDMALinkDown {
		t.Errorf("down state = %q, want down", down.State)
	}

	// Unresponsive router: MUST skip debugfs and avoid touching any probes.
	cmd.calls = nil
	mon.RouterAlive = func(context.Context) bool { return false }
	mon.DriverDebugfsDir = "/sys/kernel/debug/thunderbolt/0-0"
	dead, err := mon.CheckLink(context.Background(), domain.RDMADeviceSelector{PCIAddr: "0000:c6:00.5"}, "10.0.1.2", true)
	if err != nil {
		t.Fatalf("CheckLink dead router: %v", err)
	}
	if !dead.DebugfsSkipped || dead.State != domain.RDMALinkDown || len(cmd.calls) != 0 {
		t.Errorf("router dead invariant violated: %+v, calls=%v", dead, cmd.calls)
	}
}

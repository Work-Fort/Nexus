// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"time"
)

const (
	// RDMADegradedThresholdGbps marks USB4 RDMA links below 10 Gb/s as degraded.
	RDMADegradedThresholdGbps = 10.0
	// RDMAHealthyNominalGbps is the expected healthy direct USB4 RDMA throughput.
	RDMAHealthyNominalGbps = 24.8
)

// RDMALinkState summarizes the operational condition of an RDMA link.
type RDMALinkState string

const (
	RDMALinkHealthy  RDMALinkState = "healthy"
	RDMALinkDegraded RDMALinkState = "degraded"
	RDMALinkDown     RDMALinkState = "down"
	RDMALinkUnknown  RDMALinkState = "unknown"
)

// RDMAPortInfo captures parsed ibv_devinfo port state and stable host identifiers.
type RDMAPortInfo struct {
	IBDev       string `json:"ibdev"`
	Port        int    `json:"port"`
	State       string `json:"state"`
	PhysState   string `json:"phys_state,omitempty"`
	LinkLayer   string `json:"link_layer,omitempty"`
	ActiveWidth string `json:"active_width,omitempty"`
	ActiveSpeed string `json:"active_speed,omitempty"`
	NodeGUID    string `json:"node_guid,omitempty"`
	PCIAddr     string `json:"pci_addr,omitempty"`
	UverbsPath  string `json:"uverbs_path,omitempty"`
	Subnet      string `json:"subnet,omitempty"`
	MAC         string `json:"mac,omitempty"`
}

// RDMALinkHealth reports combined port status, optional bandwidth probe, and debugfs safety checks.
type RDMALinkHealth struct {
	IBDev          string        `json:"ibdev"`
	PCIAddr        string        `json:"pci_addr,omitempty"`
	NodeGUID       string        `json:"node_guid,omitempty"`
	PortState      string        `json:"port_state,omitempty"`
	State          RDMALinkState `json:"state"`
	MeasuredGbps   *float64      `json:"measured_gbps,omitempty"`
	MeasuredAt     time.Time     `json:"measured_at,omitempty"`
	RouterAlive    bool          `json:"router_alive"`
	DebugfsSkipped bool          `json:"debugfs_skipped,omitempty"`
	DebugfsSummary string        `json:"debugfs_summary,omitempty"`
	Detail         string        `json:"detail,omitempty"`
}

// RDMAClassify derives the high-level RDMALinkState from router liveness, ibv_devinfo port state,
// and an optional measured throughput in Gb/s.
func RDMAClassify(portState string, measuredGbps *float64, routerAlive bool) RDMALinkState {
	if !routerAlive {
		return RDMALinkDown
	}
	if portState == "" {
		return RDMALinkUnknown
	}
	if portState != "PORT_ACTIVE" {
		return RDMALinkDown
	}
	if measuredGbps != nil && *measuredGbps < RDMADegradedThresholdGbps {
		return RDMALinkDegraded
	}
	return RDMALinkHealthy
}

// RDMAMonitor inspects host RDMA ports and link throughput without touching unsafe debugfs nodes
// or unloading kernel modules.
type RDMAMonitor interface {
	ProbePorts(ctx context.Context) ([]RDMAPortInfo, error)
	ProbeBandwidth(ctx context.Context, ibdev, peerAddr string, duration time.Duration) (float64, error)
	CheckLink(ctx context.Context, sel RDMADeviceSelector, peerAddr string, runBW bool) (RDMALinkHealth, error)
}

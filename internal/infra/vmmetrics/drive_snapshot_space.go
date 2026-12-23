// SPDX-License-Identifier: Apache-2.0
package vmmetrics

import (
	"github.com/prometheus/client_golang/prometheus"

	"github.com/Work-Fort/Nexus/internal/app"
)

// SnapshotSpaceSource reports the last measurement of every local drive's
// snapshot group.
type SnapshotSpaceSource interface {
	DriveSnapshotSpaceStatuses() []app.DriveSnapshotSpaceStatus
}

var snapshotSpaceRatioDesc = prometheus.NewDesc("nexus_drive_snapshot_space_used_ratio",
	"Used bytes of a drive's snapshot group (the drive and its snapshots, shared data counted once) over its limit, "+
		"the drive's size plus its snapshot space. At 1 writes to the drive fail. Only drives with snapshots, on this node.",
	[]string{"drive", "owner", "node"}, nil)

// SnapshotSpaceCollector exports nexus_drive_snapshot_space_used_ratio.
type SnapshotSpaceCollector struct{ src SnapshotSpaceSource }

// NewSnapshotSpace returns a collector that reads from src.
func NewSnapshotSpace(src SnapshotSpaceSource) *SnapshotSpaceCollector {
	return &SnapshotSpaceCollector{src: src}
}

func (c *SnapshotSpaceCollector) Describe(ch chan<- *prometheus.Desc) { ch <- snapshotSpaceRatioDesc }

func (c *SnapshotSpaceCollector) Collect(ch chan<- prometheus.Metric) {
	for _, st := range c.src.DriveSnapshotSpaceStatuses() {
		if st.LimitBytes == 0 {
			continue
		}
		ch <- prometheus.MustNewConstMetric(snapshotSpaceRatioDesc, prometheus.GaugeValue, st.Ratio(), st.Drive, st.Owner, st.NodeID)
	}
}

// SPDX-License-Identifier: Apache-2.0
package vmmetrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/Work-Fort/Nexus/internal/app"
)

type snapSpaceSrc []app.DriveSnapshotSpaceStatus

func (s snapSpaceSrc) DriveSnapshotSpaceStatuses() []app.DriveSnapshotSpaceStatus { return s }

func TestSnapshotSpaceRatio(t *testing.T) {
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(NewSnapshotSpace(snapSpaceSrc{
		{Drive: "state", Owner: "agent-a", NodeID: "n1", UsedBytes: 3 << 30, LimitBytes: 4 << 30},
		{Drive: "nolimit", Owner: "x", NodeID: "n1", UsedBytes: 1},
	}))
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if len(mfs) != 1 || mfs[0].GetName() != "nexus_drive_snapshot_space_used_ratio" {
		t.Fatalf("families = %v", mfs)
	}
	ms := mfs[0].GetMetric()
	if len(ms) != 1 {
		t.Fatalf("got %d series, want 1 (a group without a limit is left out)", len(ms))
	}
	labels := map[string]string{}
	for _, l := range ms[0].GetLabel() {
		labels[l.GetName()] = l.GetValue()
	}
	if labels["drive"] != "state" || labels["owner"] != "agent-a" || labels["node"] != "n1" {
		t.Errorf("labels = %v", labels)
	}
	if v := ms[0].GetGauge().GetValue(); v != 0.75 {
		t.Errorf("ratio = %v, want 0.75", v)
	}
}

// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type streamCall struct {
	snap   string
	parent string
	target string
}

type fakeBtrfsRunner struct {
	snapshots []string
	streams   []streamCall
	deleted   []string
}

func (f *fakeBtrfsRunner) CreateROSnapshot(_ context.Context, _, snapPath string) error {
	f.snapshots = append(f.snapshots, snapPath)
	return nil
}

func (f *fakeBtrfsRunner) SendReceive(_ context.Context, snapPath, parentSnapPath string, target domain.ReplicationTarget) (int64, error) {
	f.streams = append(f.streams, streamCall{snap: snapPath, parent: parentSnapPath, target: target.NodeName})
	if parentSnapPath == "" {
		return 1024, nil
	}
	return 128, nil
}

func (f *fakeBtrfsRunner) DeleteSnapshot(_ context.Context, snapPath string) error {
	f.deleted = append(f.deleted, snapPath)
	return nil
}

func TestBtrfsReplicator_FullIncrementalChainPruneAndEphemeralRejection(t *testing.T) {
	t.Parallel()
	// Ephemeral nodes may never be primary or target replica holders.
	ephemPrimary := domain.ReplicationPolicy{
		DriveID:          "drv-1",
		PrimaryNode:      "laptop1",
		PrimaryEphemeral: true,
		Targets:          []domain.ReplicationTarget{{NodeName: "ts-2", Address: "10.0.1.2", DestRoot: "/srv/replicas"}},
	}
	if err := ephemPrimary.Validate(); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("ephemeral primary err = %v, want ErrValidation", err)
	}
	ephemTarget := domain.ReplicationPolicy{
		DriveID:     "drv-1",
		PrimaryNode: "ts-1",
		Targets:     []domain.ReplicationTarget{{NodeName: "laptop1", Address: "10.0.1.9", DestRoot: "/tmp", Ephemeral: true}},
	}
	if err := ephemTarget.Validate(); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("ephemeral target err = %v, want ErrValidation", err)
	}

	runner := &fakeBtrfsRunner{}
	rep := &BtrfsReplicator{Runner: runner}
	policy := domain.ReplicationPolicy{
		DriveID:         "drv-model-cache",
		PrimaryNode:     "ts-1",
		RetainSnapshots: 2,
		Targets:         []domain.ReplicationTarget{{NodeName: "ts-2", Address: "10.0.1.2", DestRoot: "/srv/replicas"}},
	}

	for i := 1; i <= 3; i++ {
		res, err := rep.SyncDrive(context.Background(), policy, "/srv/drives/drv", "/srv/snaps", fmt.Sprintf("snap-%d", i))
		if err != nil {
			t.Fatalf("SyncDrive(%d): %v", i, err)
		}
		if i == 1 && res.ParentSnapshot != "" {
			t.Errorf("sync 1 should be full send, got parent %q", res.ParentSnapshot)
		}
		if i > 1 && res.ParentSnapshot != fmt.Sprintf("/srv/snaps/snap-%d", i-1) {
			t.Errorf("sync %d parent = %q, want snap-%d", i, res.ParentSnapshot, i-1)
		}
	}

	// RetainSnapshots=2 keeps snap-2 (previous) + snap-3 (active parent) and prunes snap-1.
	if len(runner.streams) != 3 || runner.streams[0].parent != "" || runner.streams[2].parent != "/srv/snaps/snap-2" {
		t.Fatalf("unexpected send/receive stream sequence: %+v", runner.streams)
	}
	if !slices.Equal(runner.deleted, []string{"/srv/snaps/snap-1"}) {
		t.Fatalf("deleted snapshots = %v, want [/srv/snaps/snap-1]", runner.deleted)
	}
}

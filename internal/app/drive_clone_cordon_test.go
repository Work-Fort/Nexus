// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// A cordoned or draining node refuses CloneDrive before touching storage;
// a merely tainted node still clones.
func TestCloneDrive_RefusedOnCordonedOrDrainingNode(t *testing.T) {
	ctx := context.Background()
	svc, fs, _, cleanup := newCloneTestSvc(t)
	defer cleanup()

	if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "seed", Size: "10Mi", MountPath: "/work"}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	var peer domain.EvictionPeer
	svc.SetNodeScheduleProvider(func() domain.EvictionPeer { return peer })

	for _, tc := range []struct {
		name string
		peer domain.EvictionPeer
	}{
		{"cordoned", domain.EvictionPeer{Name: "n1", Cordoned: true}},
		{"draining", domain.EvictionPeer{Name: "n1", Draining: true}},
	} {
		peer = tc.peer
		before := len(fs.calls)
		_, err := svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: "seed", Name: "copy-" + tc.name})
		if !errors.Is(err, domain.ErrNodeUnschedulable) {
			t.Fatalf("%s: err = %v, want ErrNodeUnschedulable", tc.name, err)
		}
		if got := fs.calls[before:]; len(got) != 0 {
			t.Errorf("%s: storage touched: %v", tc.name, got)
		}
		if _, err := svc.GetDrive(ctx, "copy-"+tc.name); err == nil {
			t.Errorf("%s: refused clone left a drive record", tc.name)
		}
	}

	peer = domain.EvictionPeer{Name: "n1", Ephemeral: true,
		Taints: []domain.EvictionTaint{{Key: "inference", Value: "true", Effect: "NoSchedule"}}}
	if _, err := svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: "seed", Name: "copy-tainted"}); err != nil {
		t.Fatalf("clone on tainted, uncordoned node: %v", err)
	}
}

// Snapshots and deletes stay available while cordoned: drain, backup and
// evacuation need them.
func TestCordonedNodeStillSnapshotsAndDeletesDrives(t *testing.T) {
	ctx := context.Background()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer store.Close()
	svc := app.NewVMService(store, nil, nil, app.WithStorage(store, newFakeStorage()), app.WithDriveSnapshotStore(store))

	for _, name := range []string{"data", "scratch"} {
		if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: name, Size: "10Mi", MountPath: "/" + name}); err != nil {
			t.Fatalf("CreateDrive %s: %v", name, err)
		}
	}
	svc.SetNodeScheduleProvider(func() domain.EvictionPeer {
		return domain.EvictionPeer{Name: "n1", Cordoned: true, Draining: true}
	})
	if _, err := svc.CreateDriveSnapshot(ctx, app.CreateDriveSnapshotParams{DriveRef: "data", Name: "s1"}); err != nil {
		t.Fatalf("snapshot on cordoned node: %v", err)
	}
	if err := svc.DeleteDrive(ctx, "scratch"); err != nil {
		t.Fatalf("delete on cordoned node: %v", err)
	}
}

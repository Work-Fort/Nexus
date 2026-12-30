// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// stagingStorage is a fakeStorage that renames volumes atomically
// (domain.VolumeRenamer), with switchable quota and delete failures.
type stagingStorage struct {
	*fakeStorage
	failQuota  bool
	failDelete bool
}

func (s *stagingStorage) RenameVolume(_ context.Context, from, to string) error {
	s.calls = append(s.calls, "RenameVolume:"+from+"->"+to)
	if !s.volumes[from] {
		return os.ErrNotExist
	}
	if s.volumes[to] {
		return os.ErrExist
	}
	delete(s.volumes, from)
	s.volumes[to] = true
	return nil
}

func (s *stagingStorage) SetVolumeQuota(ctx context.Context, name string, size uint64) error {
	if s.failQuota {
		return errors.New("synthetic quota helper failure")
	}
	return s.fakeStorage.SetVolumeQuota(ctx, name, size)
}

func (s *stagingStorage) DeleteVolume(ctx context.Context, name string) error {
	if s.failDelete {
		s.calls = append(s.calls, "DeleteVolume(failed):"+name)
		return errors.New("synthetic btrfs helper failure")
	}
	return s.fakeStorage.DeleteVolume(ctx, name)
}

// A clone whose quota and then rollback delete both fail must not squat on
// the target name: a retry with the same name succeeds.
func TestCloneDrive_FailedRollbackDoesNotPoisonRetry(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	st := &stagingStorage{fakeStorage: newFakeStorage()}
	svc := app.NewVMService(store, nil, nil, app.WithStorage(store, st))
	ctx := context.Background()

	if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "10Mi", MountPath: "/src"}); err != nil {
		t.Fatal(err)
	}

	st.failQuota, st.failDelete = true, true
	if _, err := svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: "src", Name: "wrk-1"}); err == nil {
		t.Fatal("first clone succeeded, want quota failure")
	}
	if st.volumes["wrk-1"] {
		t.Fatalf("failed clone left a volume under its target name; calls=%v", st.calls)
	}
	var leftover []string
	for v := range st.volumes {
		if v != "src" {
			leftover = append(leftover, v)
		}
	}
	if len(leftover) != 1 || !domain.IsCloneStagingName(leftover[0]) {
		t.Fatalf("leftover volumes = %v, want one clone staging volume", leftover)
	}

	st.failQuota, st.failDelete = false, false
	clone, err := svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: "src", Name: "wrk-1"})
	if err != nil {
		t.Fatalf("retry clone: %v", err)
	}
	if clone.Name != "wrk-1" || !st.volumes["wrk-1"] {
		t.Fatalf("retry clone = %+v, volumes = %v", clone, st.volumes)
	}
	// The retry's own staging volume was published, not left behind.
	for v := range st.volumes {
		if domain.IsCloneStagingName(v) && v != leftover[0] {
			t.Errorf("retry left staging volume %s", v)
		}
	}
}

// The clone is limited under the staging name and only then renamed.
func TestCloneDrive_StagesThenPublishes(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	st := &stagingStorage{fakeStorage: newFakeStorage()}
	svc := app.NewVMService(store, nil, nil, app.WithStorage(store, st))
	ctx := context.Background()
	if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "10Mi", MountPath: "/src"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: "src", Name: "dst"}); err != nil {
		t.Fatal(err)
	}
	tail := st.calls[1:]
	if len(tail) != 5 ||
		!strings.HasPrefix(tail[1], "CloneVolume:src@clone-") || !strings.Contains(tail[1], "->"+domain.CloneStagingPrefix) ||
		!strings.HasPrefix(tail[2], "SetVolumeQuota:"+domain.CloneStagingPrefix) ||
		!strings.HasPrefix(tail[3], "RenameVolume:"+domain.CloneStagingPrefix) || !strings.HasSuffix(tail[3], "->dst") ||
		!strings.HasPrefix(tail[4], "DeleteVolumeSnapshot:src@clone-") {
		t.Errorf("clone call sequence wrong: %v", tail)
	}
}

// A volume already under the target name (with no drive record) makes the
// clone fail as already-exists, without replacing that volume.
func TestCloneDrive_PublishRefusesExistingVolume(t *testing.T) {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	st := &stagingStorage{fakeStorage: newFakeStorage()}
	svc := app.NewVMService(store, nil, nil, app.WithStorage(store, st))
	ctx := context.Background()
	if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "10Mi", MountPath: "/src"}); err != nil {
		t.Fatal(err)
	}
	st.volumes["dst"] = true
	_, err = svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: "src", Name: "dst"})
	if !errors.Is(err, domain.ErrAlreadyExists) {
		t.Fatalf("err = %v, want ErrAlreadyExists", err)
	}
	for v := range st.volumes {
		if domain.IsCloneStagingName(v) {
			t.Errorf("staging volume %s left behind", v)
		}
	}
	for snap := range st.snapshots {
		if domain.IsEphemeralCloneSnapshotName(snap) {
			t.Errorf("intermediate snapshot %s left behind", snap)
		}
	}
}

func TestCloneDrive_RefusesReservedSnapshotName(t *testing.T) {
	svc, _, _, cleanup := newCloneTestSvc(t)
	defer cleanup()
	ctx := context.Background()
	if _, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "10Mi", MountPath: "/src"}); err != nil {
		t.Fatal(err)
	}
	_, err := svc.CloneDrive(ctx, app.CloneDriveParams{
		SourceVolumeRef: "src", Name: "dst", SnapshotName: "src@clone-" + domain.CloneStagingName()[len(domain.CloneStagingPrefix):],
	})
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("err = %v, want ErrValidation", err)
	}
}

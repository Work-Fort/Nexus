// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// groupedStorage is fakeStorage on a backend with snapshot groups: volumes
// in grouped are in one.
type groupedStorage struct {
	*fakeStorage
	grouped map[string]bool
	copyErr error // returned by the full copies when set
}

func (s *groupedStorage) VolumeInSnapshotGroup(_ context.Context, name string) (bool, error) {
	return s.grouped[name], nil
}

func (s *groupedStorage) FullCopyVolume(_ context.Context, src, dest string, maxBytes, size uint64) error {
	s.calls = append(s.calls, fmt.Sprintf("FullCopyVolume:%s->%s max=%d size=%d", src, dest, maxBytes, size))
	if s.copyErr != nil {
		return s.copyErr
	}
	s.volumes[dest] = true
	return nil
}

func (s *groupedStorage) FullCopyVolumeSnapshot(_ context.Context, snap, dest string, maxBytes, size uint64) error {
	s.calls = append(s.calls, fmt.Sprintf("FullCopyVolumeSnapshot:%s->%s max=%d size=%d", snap, dest, maxBytes, size))
	if s.copyErr != nil {
		return s.copyErr
	}
	s.volumes[dest] = true
	return nil
}

func (s *groupedStorage) FullCopyFromDriveSnapshot(_ context.Context, driveID, snapID, dest string, maxBytes, size uint64) error {
	s.calls = append(s.calls, fmt.Sprintf("FullCopyFromDriveSnapshot:%s/%s->%s", driveID, snapID, dest))
	if s.copyErr != nil {
		return s.copyErr
	}
	s.volumes[dest] = true
	return nil
}

var _ domain.VolumeFullCopier = (*groupedStorage)(nil)

func newGroupedCloneSvc(t *testing.T) (*app.VMService, *groupedStorage) {
	t.Helper()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	gs := &groupedStorage{fakeStorage: newFakeStorage(), grouped: map[string]bool{}}
	return app.NewVMService(store, nil, nil, app.WithStorage(store, gs)), gs
}

func TestCloneDrive_GroupedSourceFailsClosedWithoutAllowFullCopy(t *testing.T) {
	svc, gs := newGroupedCloneSvc(t)
	ctx := context.Background()
	src, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "100Mi", MountPath: "/work"})
	if err != nil {
		t.Fatal(err)
	}
	gs.grouped["src"] = true
	before := len(gs.calls)
	_, err = svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: src.Name, Name: "dst"})
	if !errors.Is(err, domain.ErrInvalidState) || !strings.Contains(err.Error(), "allow_full_copy") {
		t.Fatalf("err = %v, want ErrInvalidState naming allow_full_copy", err)
	}
	if extra := gs.calls[before:]; len(extra) != 0 {
		t.Fatalf("storage touched before refusing: %v", extra)
	}
	if _, err := svc.GetDrive(ctx, "dst"); err == nil {
		t.Fatal("clone record created")
	}
}

func TestCloneDrive_GroupedSourceFullCopy(t *testing.T) {
	svc, gs := newGroupedCloneSvc(t)
	ctx := context.Background()
	src, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "100Mi", MountPath: "/work"})
	if err != nil {
		t.Fatal(err)
	}
	gs.grouped["src"] = true
	before := len(gs.calls)
	clone, err := svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: src.Name, Name: "dst", AllowFullCopy: true})
	if err != nil {
		t.Fatalf("CloneDrive: %v", err)
	}
	tail := gs.calls[before:]
	want := []string{
		fmt.Sprintf("FullCopyVolume:src->dst max=%d size=%d", src.SizeBytes, src.SizeBytes),
		fmt.Sprintf("SetVolumeQuota:dst=%d", src.SizeBytes),
	}
	if strings.Join(tail, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %v, want %v", tail, want)
	}
	if clone.SizeBytes != src.SizeBytes {
		t.Fatalf("size = %d", clone.SizeBytes)
	}
}

// An ungrouped source is still an instant CoW clone, allow_full_copy or not.
func TestCloneDrive_UngroupedSourceStaysCoW(t *testing.T) {
	svc, gs := newGroupedCloneSvc(t)
	ctx := context.Background()
	src, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "100Mi", MountPath: "/work"})
	if err != nil {
		t.Fatal(err)
	}
	before := len(gs.calls)
	if _, err := svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: src.Name, Name: "dst", AllowFullCopy: true}); err != nil {
		t.Fatal(err)
	}
	tail := gs.calls[before:]
	if len(tail) == 0 || !strings.HasPrefix(tail[0], "SnapshotVolume:src->") || !strings.HasPrefix(tail[1], "CloneVolume:") {
		t.Fatalf("calls = %v", tail)
	}
	for _, c := range tail {
		if strings.HasPrefix(c, "FullCopyVolume") {
			t.Fatalf("full copy of an ungrouped source: %v", tail)
		}
	}
}

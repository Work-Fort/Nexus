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

func (s *groupedStorage) DriveSnapshotInSnapshotGroup(_ context.Context, driveID, snapID string) (bool, error) {
	return s.grouped[".drive-snapshots/"+driveID+"/"+snapID], nil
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

// The six CloneDrive cases of the allow_full_copy contract: ungrouped
// sources are CoW clones whatever the flag; grouped ones fail with 409
// before any mutation unless allow_full_copy is true, when they are full
// copies, and a refused copy (no space) never falls back to CoW.
func TestCloneDrive_AllowFullCopyContract(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name     string
		grouped  bool
		allow    *bool
		copyErr  error
		wantErr  bool
		wantFull bool
	}{
		{name: "ungrouped/omitted"},
		{name: "ungrouped/false", allow: &no},
		{name: "ungrouped/true", allow: &yes},
		{name: "grouped/omitted", grouped: true, wantErr: true},
		{name: "grouped/false", grouped: true, allow: &no, wantErr: true},
		{name: "grouped/true", grouped: true, allow: &yes, wantFull: true},
		{name: "grouped/true/no-space", grouped: true, allow: &yes, wantFull: true, wantErr: true,
			copyErr: fmt.Errorf("full copy needs more space: %w", domain.ErrInvalidState)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, gs := newGroupedCloneSvc(t)
			ctx := context.Background()
			src, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "100Mi", MountPath: "/work"})
			if err != nil {
				t.Fatal(err)
			}
			gs.grouped["src"] = tc.grouped
			gs.copyErr = tc.copyErr
			p := app.CloneDriveParams{SourceVolumeRef: src.Name, Name: "dst"}
			if tc.allow != nil {
				p.AllowFullCopy = *tc.allow
			}
			before := len(gs.calls)
			_, err = svc.CloneDrive(ctx, p)
			tail := gs.calls[before:]
			var full, cow bool
			for _, c := range tail {
				full = full || strings.HasPrefix(c, "FullCopyVolume")
				cow = cow || strings.HasPrefix(c, "CloneVolume:") || strings.HasPrefix(c, "SnapshotVolume:")
			}
			if tc.wantErr {
				if !errors.Is(err, domain.ErrInvalidState) {
					t.Fatalf("err = %v, want ErrInvalidState", err)
				}
				if _, gerr := svc.GetDrive(ctx, "dst"); gerr == nil {
					t.Fatal("clone record created")
				}
				if !tc.wantFull && len(tail) != 0 {
					t.Fatalf("storage touched before refusing: %v", tail)
				}
			} else if err != nil {
				t.Fatalf("CloneDrive: %v", err)
			}
			wantCoW := !tc.grouped
			if full != tc.wantFull || cow != wantCoW {
				t.Fatalf("full=%v cow=%v, calls = %v", full, cow, tail)
			}
		})
	}
}

// A clone that retains its snapshot copies from that snapshot, not from a
// second snapshot of the live drive.
func TestCloneDrive_GroupedFullCopyFromRetainedSnapshot(t *testing.T) {
	svc, gs := newGroupedCloneSvc(t)
	ctx := context.Background()
	src, err := svc.CreateDrive(ctx, domain.CreateDriveParams{Name: "src", Size: "100Mi", MountPath: "/work"})
	if err != nil {
		t.Fatal(err)
	}
	gs.grouped["src"] = true
	before := len(gs.calls)
	if _, err := svc.CloneDrive(ctx, app.CloneDriveParams{
		SourceVolumeRef: src.Name, Name: "dst", SnapshotName: "keep", AllowFullCopy: true,
	}); err != nil {
		t.Fatal(err)
	}
	tail := gs.calls[before:]
	want := []string{
		"SnapshotVolume:src->keep",
		fmt.Sprintf("FullCopyVolumeSnapshot:keep->dst max=%d size=%d", src.SizeBytes, src.SizeBytes),
		fmt.Sprintf("SetVolumeQuota:dst=%d", src.SizeBytes),
	}
	if strings.Join(tail, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %v, want %v", tail, want)
	}
}

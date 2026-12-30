// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// stubFirstJoin replaces the qgroup consistency check (consistent: its
// error) and the volume's own qgroup reading for the test.
func stubFirstJoin(t *testing.T, consistent error, u btrfs.QuotaUsage) {
	t.Helper()
	origC, origU, origS := requireQgroupsConsistentFn, volumeQgroupUsage, syncFSFn
	t.Cleanup(func() { requireQgroupsConsistentFn, volumeQgroupUsage, syncFSFn = origC, origU, origS })
	syncFSFn = func(string) error { return nil }
	requireQgroupsConsistentFn = func(string) error { return consistent }
	volumeQgroupUsage = func(string) (btrfs.QuotaUsage, error) { return u, nil }
}

func hasCall(calls []string, prefix string) bool {
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func TestEnsureSnapshotGroupFirstJoinFailsClosed(t *testing.T) {
	ungrouped := `{"qgroup":"0/256","parents":[]}`
	cases := []struct {
		name       string
		consistent error
		usage      btrfs.QuotaUsage
		wantMsg    string
	}{
		{"missing inconsistent flag", fmt.Errorf("%w: no qgroups/inconsistent flag", btrfs.ErrQgroupsUnverified),
			btrfs.QuotaUsage{Referenced: 1, Exclusive: 1}, "can't be trusted"},
		{"marked inconsistent", fmt.Errorf("%w: qgroups/inconsistent = \"1\"", btrfs.ErrQgroupsUnverified),
			btrfs.QuotaUsage{Referenced: 1, Exclusive: 1}, "can't be trusted"},
		{"shares data", nil, btrfs.QuotaUsage{Referenced: 8 << 20, Exclusive: 4 << 20},
			"shares data with another volume or snapshot"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubFirstJoin(t, tc.consistent, tc.usage)
			helper, calls := membershipHelper(t, ungrouped, "none")
			s := &BtrfsStorage{basePath: "/drives", quotaHelper: helper}
			q, err := s.EnsureSnapshotGroup(context.Background(), "data", "drv", 3<<30)
			if !errors.Is(err, domain.ErrInvalidState) || !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("err = %v, want ErrInvalidState with %q", err, tc.wantMsg)
			}
			if q != "" {
				t.Fatalf("qgroup = %q, want none", q)
			}
			got := readCalls(t, calls)
			if hasCall(got, "group-ensure") || hasCall(got, "group-assign") {
				t.Fatalf("a group was made or joined: %q", got)
			}
		})
	}
}

// A drive already in its group (re-joining after a rollback) shares data
// with its own snapshots inside the group; that is no reason to refuse.
func TestEnsureSnapshotGroupRejoinAllowsIntraGroupSharing(t *testing.T) {
	g := btrfs.FormatQgroupID(snapshotGroupID("drv"))
	stubFirstJoin(t, errors.New("must not be consulted"), btrfs.QuotaUsage{Referenced: 8 << 20, Exclusive: 0})
	helper, calls := membershipHelper(t, `{"qgroup":"0/256","parents":["`+g+`"]}`, "none")
	s := &BtrfsStorage{basePath: "/drives", quotaHelper: helper}
	q, err := s.EnsureSnapshotGroup(context.Background(), "data", "drv", 3<<30)
	if err != nil || q != g {
		t.Fatalf("re-join: q=%q err=%v", q, err)
	}
	if !hasCall(readCalls(t, calls), "group-assign /drives/data "+g) {
		t.Fatalf("calls = %q", readCalls(t, calls))
	}
}

func TestCloneVolumeRefusesGroupedSource(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, ".snapshots", "snap"), 0o755); err != nil {
		t.Fatal(err)
	}
	n := noDirectSnapshots(t)
	helper, _ := membershipHelper(t, `{"qgroup":"0/300","parents":["1/77"]}`, "none")
	s := &BtrfsStorage{basePath: base, quotaHelper: helper}
	if err := s.CloneVolume(context.Background(), "snap", "copy"); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("err = %v, want ErrInvalidState", err)
	}
	if *n != 0 {
		t.Fatal("a CoW clone was made")
	}
	if in, err := s.VolumeInSnapshotGroup(context.Background(), "data"); err != nil || !in {
		t.Fatalf("VolumeInSnapshotGroup = %v, %v", in, err)
	}
}

// A drive snapshot is judged by its own subvolume's group membership, which
// needs no live drive volume.
func TestDriveSnapshotInSnapshotGroupReadsTheSnapshot(t *testing.T) {
	helper, calls := membershipHelper(t, `{"qgroup":"0/301","parents":["1/77"]}`, "none")
	s := &BtrfsStorage{basePath: "/drives", quotaHelper: helper}
	in, err := s.DriveSnapshotInSnapshotGroup(context.Background(), "drv", "snap1")
	if err != nil || !in {
		t.Fatalf("DriveSnapshotInSnapshotGroup = %v, %v", in, err)
	}
	if got := readCalls(t, calls); !hasCallContaining(got, "/drives/"+DriveSnapshotsDir+"/drv/snap1") {
		t.Fatalf("calls = %q, want the snapshot path", got)
	}
	if _, err := s.DriveSnapshotInSnapshotGroup(context.Background(), "../x", "snap1"); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("bad drive id: err = %v", err)
	}
}

func hasCallContaining(calls []string, sub string) bool {
	for _, c := range calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func stubSpace(t *testing.T, avail, total uint64) {
	t.Helper()
	orig := filesystemSpace
	t.Cleanup(func() { filesystemSpace = orig })
	filesystemSpace = func(string) (uint64, uint64, error) { return avail, total, nil }
}

// Two copies from different owners and drives on one filesystem that each
// fit, but not together: the second fails closed until the first releases.
func TestReserveCopySharedAcrossFilesystem(t *testing.T) {
	const gib = uint64(1) << 30
	stubSpace(t, 20*gib, 40*gib) // floor: max(5 GiB, 6 GiB) = 6 GiB
	a := &BtrfsStorage{basePath: "/fs-shared"}
	b := &BtrfsStorage{basePath: "/fs-shared"}
	other := &BtrfsStorage{basePath: "/fs-other"}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	rels := make([]func(), 2)
	for i, s := range []*BtrfsStorage{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rels[i], errs[i] = s.reserveCopy(8 * gib)
		}()
	}
	wg.Wait()
	ok := 0
	for i, err := range errs {
		if err == nil {
			ok++
			continue
		}
		if !errors.Is(err, domain.ErrInvalidState) {
			t.Fatalf("copy %d: err = %v, want ErrInvalidState", i, err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d copies reserved, want 1: %v", ok, errs)
	}
	if rel, err := other.reserveCopy(8 * gib); err != nil {
		t.Fatalf("another filesystem: %v", err)
	} else {
		rel()
	}
	for _, r := range rels {
		if r != nil {
			r()
			r() // idempotent
		}
	}
	rel, err := b.reserveCopy(8 * gib)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	rel()
	if _, err := a.reserveCopy(15 * gib); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("over the floor: err = %v", err)
	}
}

func TestMinFreeBytes(t *testing.T) {
	if got := minFreeBytes(10 << 30); got != 5<<30 {
		t.Errorf("small fs: %d", got)
	}
	if got := minFreeBytes(100 << 30); got != 15<<30 {
		t.Errorf("large fs: %d", got)
	}
}

func TestFullCopyVolumeFailsClosedWithoutConsistency(t *testing.T) {
	base := t.TempDir()
	stubFirstJoin(t, fmt.Errorf("%w: no qgroups/inconsistent flag", btrfs.ErrQgroupsUnverified), btrfs.QuotaUsage{})
	helper, calls := membershipHelper(t, `{"qgroup":"0/256","parents":["1/9"]}`, "none")
	s := &BtrfsStorage{basePath: base, quotaHelper: helper}
	if err := s.FullCopyVolume(context.Background(), "data", "copy", 1<<20, 1<<20); !errors.Is(err, domain.ErrInvalidState) {
		t.Fatalf("err = %v, want ErrInvalidState", err)
	}
	if len(readCalls(t, calls)) != 0 {
		t.Fatalf("calls = %q", readCalls(t, calls))
	}
	if _, err := os.Lstat(filepath.Join(base, "copy")); err == nil {
		t.Fatal("copy published")
	}
}

func TestDetachSnapshotGroupRunsHelper(t *testing.T) {
	if err := (&BtrfsStorage{basePath: "/drives"}).DetachSnapshotGroup(context.Background(), "data", "drv"); err != nil {
		t.Fatalf("without helper: %v", err)
	}
	helper, calls := membershipHelper(t, "", "none")
	s := &BtrfsStorage{basePath: "/drives", quotaHelper: helper}
	if err := s.DetachSnapshotGroup(context.Background(), "data", "drv"); err != nil {
		t.Fatal(err)
	}
	want := "group-detach /drives/data " + btrfs.FormatQgroupID(snapshotGroupID("drv"))
	if got := readCalls(t, calls); len(got) != 1 || got[0] != want {
		t.Fatalf("calls = %q, want %q", got, want)
	}
}

// recordQgroupReads records, in order, the filesystem syncs and the qgroup
// reads of the guard. The volume's and the group's qgroups both report u.
func recordQgroupReads(t *testing.T, u btrfs.QuotaUsage) *[]string {
	t.Helper()
	origS, origC, origV, origG := syncFSFn, requireQgroupsConsistentFn, volumeQgroupUsage, groupQgroupUsage
	t.Cleanup(func() {
		syncFSFn, requireQgroupsConsistentFn, volumeQgroupUsage, groupQgroupUsage = origS, origC, origV, origG
	})
	var order []string
	syncFSFn = func(string) error { order = append(order, "sync"); return nil }
	requireQgroupsConsistentFn = func(string) error { order = append(order, "consistent"); return nil }
	volumeQgroupUsage = func(string) (btrfs.QuotaUsage, error) {
		order = append(order, "volume usage")
		return u, nil
	}
	groupQgroupUsage = func(string, uint64) (btrfs.QuotaUsage, error) {
		order = append(order, "group usage")
		return u, nil
	}
	return &order
}

// The first join reads the qgroup numbers only after committing them.
func TestEnsureSnapshotGroupFirstJoinSyncsBeforeReading(t *testing.T) {
	order := recordQgroupReads(t, btrfs.QuotaUsage{Referenced: 4096, Exclusive: 4096})
	helper, _ := membershipHelper(t, membershipJSON(), "none")
	s := &BtrfsStorage{basePath: "/drives", quotaHelper: helper}
	if _, err := s.EnsureSnapshotGroup(context.Background(), "data", "drv", 3<<30); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(*order, ","), "sync,consistent,volume usage"; got != want {
		t.Fatalf("order = %q, want %q", got, want)
	}
}

// A snapshot joins an existing group only while the group shares nothing
// outside itself; sharing among its members (a rollback) is fine.
func TestSnapshotInGroupGuardsExternalSharing(t *testing.T) {
	g := snapshotGroupID("drv")
	for _, tc := range []struct {
		name   string
		usage  btrfs.QuotaUsage
		refuse bool
	}{
		{"shared outside the group", btrfs.QuotaUsage{Referenced: 8 << 20, Exclusive: 4 << 20}, true},
		{"intra-group sharing only", btrfs.QuotaUsage{Referenced: 8 << 20, Exclusive: 8 << 20}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			order := recordQgroupReads(t, tc.usage)
			direct := noDirectSnapshots(t)
			helper, calls := membershipHelper(t, "", "none")
			s := &BtrfsStorage{basePath: "/drives", quotaHelper: helper}
			err := s.snapshotInGroup(context.Background(), "/drives/data", "/drives/.snapshots/snap", true, g, true)
			if got, want := strings.Join(*order, ","), "sync,consistent,group usage"; got != want {
				t.Fatalf("order = %q, want %q", got, want)
			}
			if *direct != 0 {
				t.Fatal("a snapshot was made outside the helper")
			}
			got := readCalls(t, calls)
			if tc.refuse {
				if !errors.Is(err, domain.ErrInvalidState) || !strings.Contains(err.Error(), "shares data with another volume or snapshot") {
					t.Fatalf("err = %v, want ErrInvalidState for shared data", err)
				}
				if hasCall(got, "snapshot-inherit") {
					t.Fatalf("snapshot-inherit ran: %q", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := "snapshot-inherit /drives/data /drives/.snapshots snap " + btrfs.FormatQgroupID(g) + " ro"
			if len(got) != 1 || got[0] != want {
				t.Fatalf("calls = %q, want %q", got, want)
			}
		})
	}
}

// A failed or cancelled copy removes its staging directory and syncs before
// it gives its space reservation back.
func TestCopyPinnedReleasesReservationAfterSync(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{"stream fails", context.Background()},
		{"context cancelled", cancelled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, snap := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(snap, "data"), make([]byte, 64<<10), 0o600); err != nil {
				t.Fatal(err)
			}
			helper := filepath.Join(t.TempDir(), "nexus-btrfs")
			if err := os.WriteFile(helper, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			stubSpace(t, 1<<60, 1<<60)
			reserved := func() uint64 {
				copyReservations.mu.Lock()
				defer copyReservations.mu.Unlock()
				return copyReservations.inFlight[base]
			}
			orig := syncFSFn
			t.Cleanup(func() { syncFSFn = orig })
			var atSync []uint64
			syncFSFn = func(string) error { atSync = append(atSync, reserved()); return nil }

			s := &BtrfsStorage{basePath: base, btrfsHelper: helper}
			if err := s.copyPinned(tc.ctx, snap, "volume data", "copy", 0, 0); err == nil {
				t.Fatal("copy succeeded")
			}
			// Before measuring, nothing is reserved; after the failed
			// stream, the sync still holds the reservation.
			if len(atSync) != 2 || atSync[0] != 0 || atSync[1] == 0 {
				t.Fatalf("reserved at each sync = %v, want [0 >0]", atSync)
			}
			if n := reserved(); n != 0 {
				t.Fatalf("still reserved: %d", n)
			}
			if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
				t.Fatalf("left behind: %v, %v", entries, err)
			}
		})
	}
}

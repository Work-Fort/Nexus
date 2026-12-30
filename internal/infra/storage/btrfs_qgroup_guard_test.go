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
	origC, origU := requireQgroupsConsistentFn, volumeQgroupUsage
	t.Cleanup(func() { requireQgroupsConsistentFn, volumeQgroupUsage = origC, origU })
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

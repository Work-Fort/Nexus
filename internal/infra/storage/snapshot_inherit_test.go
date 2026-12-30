// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// membershipHelper writes a fake quota helper. group-membership prints
// membership (or fails when membership is "FAIL"); every call is logged; the
// subcommand named fail exits non-zero with "Operation not permitted". It
// also stands in for nexus-btrfs (send, delete succeed).
func membershipHelper(t *testing.T, membership, fail string) (helper, logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	out := filepath.Join(dir, "membership")
	if err := os.WriteFile(out, []byte(membership+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	helper = filepath.Join(dir, "nexus-quota")
	script := "#!/bin/sh\necho \"$@\" >> " + logPath + "\n" +
		"[ \"$1\" = \"" + fail + "\" ] && { echo 'Operation not permitted' >&2; exit 1; }\n" +
		"if [ \"$1\" = group-membership ]; then\n" +
		"  grep -qx FAIL " + out + " && { echo 'read relations: permission denied' >&2; exit 1; }\n" +
		"  cat " + out + "\nfi\nexit 0\n"
	if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return helper, logPath
}

// noDirectSnapshots fails the test if a snapshot is made outside the helper.
func noDirectSnapshots(t *testing.T) *int {
	t.Helper()
	orig := createSnapshot
	t.Cleanup(func() { createSnapshot = orig })
	n := 0
	createSnapshot = func(string, string, bool) error { n++; return nil }
	return &n
}

func membershipJSON(parents ...string) string {
	if len(parents) == 0 {
		return `{"qgroup":"0/300","parents":[]}`
	}
	return `{"qgroup":"0/300","parents":["` + strings.Join(parents, `","`) + `"]}`
}

func TestSnapshotGroupMembershipStates(t *testing.T) {
	g := snapshotGroupID("drv")
	gs := btrfs.FormatQgroupID(g)
	for _, tc := range []struct {
		name, out string
		in        bool
		wantErr   bool
	}{
		{"none", membershipJSON(), false, false},
		{"level-2 only", membershipJSON("2/7"), false, false},
		{"expected", membershipJSON(gs), true, false},
		{"expected plus level-2", membershipJSON(gs, "2/7"), true, false},
		{"mismatched", membershipJSON("1/12345"), false, true},
		{"multiple", membershipJSON(gs, "1/12345"), false, true},
		{"helper error", "FAIL", false, true},
		{"garbage", "not json", false, true},
		{"missing parents", `{"qgroup":"0/300"}`, false, true},
		{"unknown field", `{"qgroup":"0/300","parents":[],"x":1}`, false, true},
		{"bad id", membershipJSON("1/x"), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			helper, _ := membershipHelper(t, tc.out, "none")
			s := &BtrfsStorage{basePath: "/drives", quotaHelper: helper}
			got, in, err := s.snapshotGroupMembership(context.Background(), "/drives/data", g)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if in != tc.in {
				t.Fatalf("in = %v, want %v", in, tc.in)
			}
			if in && got != g {
				t.Fatalf("group = %s, want %s", btrfs.FormatQgroupID(got), gs)
			}
			if tc.wantErr && (tc.name == "mismatched" || tc.name == "multiple") && !errors.Is(err, btrfs.ErrQgroupMembership) {
				t.Fatalf("err = %v, want ErrQgroupMembership", err)
			}
		})
	}
}

func TestSnapshotDriveInGroupUsesInherit(t *testing.T) {
	recordQgroupReads(t, btrfs.QuotaUsage{Referenced: 4096, Exclusive: 4096})
	base := t.TempDir()
	g := btrfs.FormatQgroupID(snapshotGroupID("drv"))
	helper, calls := membershipHelper(t, membershipJSON(g), "none")
	direct := noDirectSnapshots(t)
	s := &BtrfsStorage{basePath: base, quotaHelper: helper}
	if err := s.SnapshotDrive(context.Background(), "data", "drv", "s1"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"group-membership " + filepath.Join(base, "data"),
		"snapshot-inherit " + filepath.Join(base, "data") + " " + filepath.Join(base, DriveSnapshotsDir, "drv") + " s1 " + g + " ro",
	}
	if got := readCalls(t, calls); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %q, want %q", got, want)
	}
	if *direct != 0 {
		t.Fatalf("%d snapshots made outside the group", *direct)
	}
}

func TestSnapshotDriveNotInGroupSnapshotsDirectly(t *testing.T) {
	helper, calls := membershipHelper(t, membershipJSON(), "none")
	direct := noDirectSnapshots(t)
	s := &BtrfsStorage{basePath: t.TempDir(), quotaHelper: helper}
	if err := s.SnapshotDrive(context.Background(), "data", "drv", "s1"); err != nil {
		t.Fatal(err)
	}
	if *direct != 1 || len(readCalls(t, calls)) != 1 {
		t.Fatalf("direct=%d calls=%q", *direct, readCalls(t, calls))
	}
}

// A denied inherit fails the snapshot: there is no fallback to a snapshot
// outside the group and no group-assign rescan.
func TestSnapshotDriveNoFallbackOnDenied(t *testing.T) {
	recordQgroupReads(t, btrfs.QuotaUsage{Referenced: 4096, Exclusive: 4096})
	g := btrfs.FormatQgroupID(snapshotGroupID("drv"))
	helper, calls := membershipHelper(t, membershipJSON(g), "snapshot-inherit")
	direct := noDirectSnapshots(t)
	s := &BtrfsStorage{basePath: t.TempDir(), quotaHelper: helper}
	err := s.SnapshotDrive(context.Background(), "data", "drv", "s1")
	if err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("err = %v, want the denial", err)
	}
	if *direct != 0 {
		t.Fatal("fell back to a snapshot outside the group")
	}
	for _, c := range readCalls(t, calls) {
		if strings.HasPrefix(c, "group-assign") {
			t.Fatalf("fell back to group-assign: %q", c)
		}
	}
}

// A membership that can't be read, or is wrong, fails closed.
func TestSnapshotPathsFailClosedOnMembership(t *testing.T) {
	for _, out := range []string{"FAIL", membershipJSON("1/12345")} {
		helper, _ := membershipHelper(t, out, "none")
		direct := noDirectSnapshots(t)
		base := t.TempDir()
		if err := os.Mkdir(filepath.Join(base, "data"), 0o700); err != nil {
			t.Fatal(err)
		}
		s := &BtrfsStorage{basePath: base, quotaHelper: helper, btrfsHelper: helper}
		ctx := context.Background()
		if err := s.SnapshotDrive(ctx, "data", "drv", "s1"); err == nil {
			t.Errorf("%s: SnapshotDrive succeeded", out)
		}
		if err := s.RollbackFromDriveSnapshot(ctx, "drv", "s1", "data"); err == nil {
			t.Errorf("%s: RollbackFromDriveSnapshot succeeded", out)
		}
		if out == "FAIL" { // SendVolume accepts any single group
			if err := s.SendVolume(ctx, "data", &strings.Builder{}); err == nil {
				t.Errorf("%s: SendVolume succeeded", out)
			}
		}
		if *direct != 0 {
			t.Errorf("%s: %d snapshots made", out, *direct)
		}
	}
}

func TestRollbackInGroupUsesInherit(t *testing.T) {
	recordQgroupReads(t, btrfs.QuotaUsage{Referenced: 4096, Exclusive: 4096})
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	g := btrfs.FormatQgroupID(snapshotGroupID("drv"))
	helper, calls := membershipHelper(t, membershipJSON(g), "none")
	direct := noDirectSnapshots(t)
	origDel := deleteSubvolume
	t.Cleanup(func() { deleteSubvolume = origDel })
	deleteSubvolume = func(p string) error { return os.Remove(p) }
	s := &BtrfsStorage{basePath: base, quotaHelper: helper}
	snap := filepath.Join(base, DriveSnapshotsDir, "drv", "s1")
	// The fake helper makes no copy; wrap it so snapshot-inherit makes a
	// directory standing in for the copy and the rename succeeds.
	wrapped := filepath.Join(t.TempDir(), "nexus-quota")
	script := "#!/bin/sh\n\"" + helper + "\" \"$@\" || exit $?\n[ \"$1\" = snapshot-inherit ] && mkdir \"$3/$4\"\nexit 0\n"
	if err := os.WriteFile(wrapped, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	s.quotaHelper = wrapped
	if err := s.RollbackFromDriveSnapshot(context.Background(), "drv", "s1", "data"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"group-membership " + snap,
		"snapshot-inherit " + snap + " " + base + " " + rollbackPrefix + "data " + g + " rw",
	}
	if got := readCalls(t, calls); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %q, want %q", got, want)
	}
	if *direct != 0 {
		t.Fatal("rollback copy made outside the group")
	}
	if _, err := os.Stat(filepath.Join(base, "data")); err != nil {
		t.Fatalf("rolled back volume missing: %v", err)
	}
}

func TestSendVolumeInGroupUsesInherit(t *testing.T) {
	recordQgroupReads(t, btrfs.QuotaUsage{Referenced: 4096, Exclusive: 4096})
	base := t.TempDir()
	helper, calls := membershipHelper(t, membershipJSON("1/77"), "none")
	direct := noDirectSnapshots(t)
	s := &BtrfsStorage{basePath: base, quotaHelper: helper, btrfsHelper: helper}
	if err := s.SendVolume(context.Background(), "data", &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	got := readCalls(t, calls)
	want := []string{
		"group-membership " + filepath.Join(base, "data"),
		"snapshot-inherit " + filepath.Join(base, "data") + " " + base + " data.export-snap 1/77 ro",
		"send " + filepath.Join(base, "data.export-snap"),
	}
	if len(got) < 3 || strings.Join(got[:3], "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %q, want prefix %q", got, want)
	}
	if *direct != 0 {
		t.Fatal("export snapshot made outside the group")
	}
}

func TestSnapshotVolumeInGroupUsesInherit(t *testing.T) {
	recordQgroupReads(t, btrfs.QuotaUsage{Referenced: 4096, Exclusive: 4096})
	base := t.TempDir()
	helper, calls := membershipHelper(t, membershipJSON("1/77"), "none")
	direct := noDirectSnapshots(t)
	s := &BtrfsStorage{basePath: base, quotaHelper: helper}
	if err := s.SnapshotVolume(context.Background(), "data", "data@s1"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"group-membership " + filepath.Join(base, "data"),
		"snapshot-inherit " + filepath.Join(base, "data") + " " + filepath.Join(base, ".snapshots") + " data@s1 1/77 ro",
	}
	if got := readCalls(t, calls); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %q, want %q", got, want)
	}
	if *direct != 0 {
		t.Fatal("volume snapshot made outside the group")
	}
}

func TestSnapshotVolumeNotInGroupSnapshotsDirectly(t *testing.T) {
	helper, _ := membershipHelper(t, membershipJSON(), "none")
	direct := noDirectSnapshots(t)
	s := &BtrfsStorage{basePath: t.TempDir(), quotaHelper: helper}
	if err := s.SnapshotVolume(context.Background(), "data", "data@s1"); err != nil {
		t.Fatal(err)
	}
	if *direct != 1 {
		t.Fatalf("direct snapshots = %d, want 1", *direct)
	}
}

func TestRestoreVolumeInGroupUsesInherit(t *testing.T) {
	recordQgroupReads(t, btrfs.QuotaUsage{Referenced: 4096, Exclusive: 4096})
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	helper, calls := membershipHelper(t, membershipJSON("1/77"), "none")
	direct := noDirectSnapshots(t)
	origDel := deleteSubvolume
	t.Cleanup(func() { deleteSubvolume = origDel })
	deleteSubvolume = func(p string) error { return os.Remove(p) }
	s := &BtrfsStorage{basePath: base, quotaHelper: helper}
	snap := filepath.Join(base, ".snapshots", "data@s1")
	if err := s.RestoreVolume(context.Background(), "data@s1", "data"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"group-membership " + snap,
		"snapshot-inherit " + snap + " " + base + " data 1/77 rw",
	}
	if got := readCalls(t, calls); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %q, want %q", got, want)
	}
	if *direct != 0 {
		t.Fatal("restore copy made outside the group")
	}
}

// A membership that can't be read, or lists several groups, fails the
// volume snapshot and restore closed — and restore keeps the volume.
func TestVolumeSnapshotPathsFailClosedOnMembership(t *testing.T) {
	for _, out := range []string{"FAIL", membershipJSON("1/77", "1/78")} {
		helper, calls := membershipHelper(t, out, "none")
		direct := noDirectSnapshots(t)
		base := t.TempDir()
		vol := filepath.Join(base, "data")
		if err := os.Mkdir(vol, 0o700); err != nil {
			t.Fatal(err)
		}
		s := &BtrfsStorage{basePath: base, quotaHelper: helper, btrfsHelper: helper}
		ctx := context.Background()
		if err := s.SnapshotVolume(ctx, "data", "data@s1"); err == nil {
			t.Errorf("%s: SnapshotVolume succeeded", out)
		}
		if err := s.RestoreVolume(ctx, "data@s1", "data"); err == nil {
			t.Errorf("%s: RestoreVolume succeeded", out)
		}
		if _, err := os.Stat(vol); err != nil {
			t.Errorf("%s: volume removed by a failed restore: %v", out, err)
		}
		for _, c := range readCalls(t, calls) {
			if !strings.HasPrefix(c, "group-membership ") {
				t.Errorf("%s: unexpected helper call %q", out, c)
			}
		}
		if *direct != 0 {
			t.Errorf("%s: %d snapshots made", out, *direct)
		}
	}
}

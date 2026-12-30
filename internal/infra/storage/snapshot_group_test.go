// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

func TestSnapshotGroupIDStableAndLevelOne(t *testing.T) {
	a, b := snapshotGroupID("drive-a"), snapshotGroupID("drive-b")
	if a != snapshotGroupID("drive-a") {
		t.Fatal("snapshotGroupID is not stable")
	}
	if a == b {
		t.Fatal("two drives share a snapshot group")
	}
	for _, q := range []uint64{a, b} {
		if _, err := btrfs.ParseGroupQgroupID(btrfs.FormatQgroupID(q)); err != nil || !strings.HasPrefix(btrfs.FormatQgroupID(q), "1/") {
			t.Errorf("group %s is not a level-1 qgroup: %v", btrfs.FormatQgroupID(q), err)
		}
	}
}

// fakeQuotaHelper writes a helper that logs its arguments, one call per line,
// and fails when its first argument is fail.
func fakeQuotaHelper(t *testing.T, fail string) (helper, logPath string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "calls")
	helper = filepath.Join(dir, "nexus-quota")
	script := "#!/bin/sh\necho \"$@\" >> " + logPath + "\n[ \"$1\" = \"" + fail + "\" ] && { echo boom >&2; exit 1; }\nexit 0\n"
	if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return helper, logPath
}

func readCalls(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func TestEnsureSnapshotGroupRunsHelper(t *testing.T) {
	stubFirstJoin(t, nil, btrfs.QuotaUsage{Referenced: 4096, Exclusive: 4096})
	helper, calls := membershipHelper(t, `{"qgroup":"0/256","parents":[]}`, "none")
	s := &BtrfsStorage{basePath: "/drives", quotaHelper: helper}
	q, err := s.EnsureSnapshotGroup(context.Background(), "data", "drv", 3<<30)
	if err != nil {
		t.Fatal(err)
	}
	want := btrfs.FormatQgroupID(snapshotGroupID("drv"))
	if q != want {
		t.Fatalf("qgroup = %q, want %q", q, want)
	}
	got := readCalls(t, calls)
	wantCalls := []string{
		"group-membership /drives/data",
		"group-ensure /drives " + want + " 3221225472",
		"group-assign /drives/data " + want,
	}
	if strings.Join(got, "|") != strings.Join(wantCalls, "|") {
		t.Fatalf("helper calls = %q, want %q", got, wantCalls)
	}

	if err := s.LimitSnapshotGroup(context.Background(), q, 5<<30); err != nil {
		t.Fatal(err)
	}
	if got := readCalls(t, calls); got[len(got)-1] != "group-ensure /drives "+want+" 5368709120" {
		t.Fatalf("limit call = %q", got[len(got)-1])
	}
}

func TestEnsureSnapshotGroupErrors(t *testing.T) {
	ctx := context.Background()
	// Quotas off: nothing to enforce, no group.
	off := &BtrfsStorage{basePath: "/drives"}
	if q, err := off.EnsureSnapshotGroup(ctx, "data", "drv", 1); err != nil || q != "" {
		t.Fatalf("quotas off: %q, %v", q, err)
	}
	if err := off.LimitSnapshotGroup(ctx, "1/5", 1); err != nil {
		t.Fatalf("quotas off: limit: %v", err)
	}

	stubFirstJoin(t, nil, btrfs.QuotaUsage{})
	helper, calls := membershipHelper(t, `{"qgroup":"0/256","parents":[]}`, "group-assign")
	s := &BtrfsStorage{basePath: "/drives", quotaHelper: helper}
	if _, err := s.EnsureSnapshotGroup(ctx, "data", "drv", 0); !errors.Is(err, domain.ErrValidation) {
		t.Errorf("zero limit: err = %v, want ErrValidation", err)
	}
	if _, err := s.EnsureSnapshotGroup(ctx, "data", "drv", 1); err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Errorf("failing assign: err = %v", err)
	}
	if len(readCalls(t, calls)) != 3 { // the zero limit fails before any call
		t.Errorf("calls = %q", readCalls(t, calls))
	}
	for _, q := range []string{"", "0/256", "1/0", "x"} {
		if err := s.LimitSnapshotGroup(ctx, q, 1); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("limit %q: err = %v, want ErrValidation", q, err)
		}
		if _, err := s.SnapshotUsage(ctx, q); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("usage %q: err = %v, want ErrValidation", q, err)
		}
	}
}

// Without the quota helper a drive snapshot joins no group.
func TestSnapshotGroupMembershipNeedsHelper(t *testing.T) {
	s := &BtrfsStorage{basePath: t.TempDir()}
	if _, in, err := s.snapshotGroupMembership(context.Background(), "/drives/data", snapshotGroupID("drv")); err != nil || in {
		t.Fatalf("without the quota helper: in=%v err=%v", in, err)
	}
}

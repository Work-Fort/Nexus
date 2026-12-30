// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/helperroots"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

const (
	testSubvolID = 777
	testGroup    = uint64(1<<48 | 300)
)

// fakeOps replaces the btrfs operations for the test and records them as
// "<operation> <directory it ran on> <arguments>".
func fakeOps(t *testing.T) *[]string {
	t.Helper()
	var calls []string
	record := func(op, dir string, args ...any) {
		// Resolve /proc/self/fd/<n>/. to the directory behind it.
		real, err := os.Readlink(strings.TrimSuffix(dir, "/."))
		if err != nil {
			t.Errorf("%s: %v", op, err)
		}
		calls = append(calls, strings.TrimSpace(op+" "+real+" "+fmt.Sprintln(args...)))
	}
	fd := helperroots.FdDirPath
	old := ops
	t.Cleanup(func() { ops = old })
	ops = quotaOps{
		subvolumeIDAt: func(parentFd int, name string) (uint64, error) {
			if fl, err := unix.FcntlInt(uintptr(parentFd), unix.F_GETFL, 0); err != nil || fl&unix.O_PATH != 0 {
				t.Errorf("parent fd flags %#x, %v: ioctls need a descriptor that is not O_PATH", fl, err)
			}
			record("resolve", fd(parentFd), name)
			return testSubvolID, nil
		},
		enableQuota:  func(dir string) error { record("enable", dir); return nil },
		setQuotaByID: func(dir string, id, n uint64) error { record("limit", dir, id, n); return nil },
		assignQgroup: func(dir string, src, dst uint64) (bool, error) {
			record("assign", dir, btrfs.FormatQgroupID(src), btrfs.FormatQgroupID(dst))
			return true, nil
		},
		rescanWait: func(dir string) error { record("rescan", dir); return nil },
		qgroupParents: func(f int, q uint64) ([]uint64, error) {
			record("parents", fd(f), btrfs.FormatQgroupID(q))
			return []uint64{testGroup}, nil
		},
		qgroupMembers: func(f int, g uint64) ([]uint64, error) {
			record("members", fd(f), btrfs.FormatQgroupID(g))
			return []uint64{testSubvolID}, nil
		},
		removeRelation: func(dir string, src, dst uint64) (bool, error) {
			record("remove", dir, btrfs.FormatQgroupID(src), btrfs.FormatQgroupID(dst))
			return false, nil
		},
		destroyQgroup: func(dir string, q uint64) error { record("destroy", dir, btrfs.FormatQgroupID(q)); return nil },
		qgroupUsage: func(dir string, q uint64) (btrfs.QuotaUsage, error) {
			record("usage", dir, btrfs.FormatQgroupID(q))
			return btrfs.QuotaUsage{}, nil
		},
	}
	return &calls
}

// testDrives makes an allowed root holding drives/ and points roots at it.
func testDrives(t *testing.T) (root, drives string) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "nexus")
	drives = filepath.Join(root, "drives")
	if err := os.MkdirAll(drives, 0o700); err != nil {
		t.Fatal(err)
	}
	var err error
	roots, err = helperroots.LoadWith(helperroots.Options{UID: uint32(os.Getuid()), Getenv: func(string) string { return "" }, System: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { roots = nil })
	return root, drives
}

// Every subvolume command works on the parent directory and the subvolume's
// ID. The drive has mode 0000 here, which closes it to its own owner like
// 0700 closes it to another user.
func TestSubvolumeCommandsUseTheParentDirectory(t *testing.T) {
	_, drives := testDrives(t)
	drive := filepath.Join(drives, "agent-run")
	if err := os.Mkdir(drive, 0); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		run  func([]string) error
		args []string
		want []string // after "resolve"; %s is the parent directory
	}{
		"set-limit":        {setLimit, []string{drive, "4096"}, []string{"enable %s", "limit %s 777 4096"}},
		"clear-limit":      {clearLimit, []string{drive}, []string{"limit %s 777 0"}},
		"group-assign":     {groupAssign, []string{drive, "1/300"}, []string{"enable %s", "assign %s 0/777 1/300", "rescan %s"}},
		"group-membership": {groupMembership, []string{drive}, []string{"parents %s 0/777"}},
		"group-detach":     {groupDetach, []string{drive, "1/300"}, []string{"members %s 1/300", "remove %s 0/777 1/300", "destroy %s 1/300"}},
		"usage":            {usage, []string{drive}, []string{"usage %s 0/777"}},
	} {
		t.Run(name, func(t *testing.T) {
			calls := fakeOps(t)
			if err := c.run(c.args); err != nil {
				t.Fatal(err)
			}
			want := []string{"resolve " + drives + " agent-run"}
			for _, w := range c.want {
				want = append(want, strings.Replace(w, "%s", drives, 1))
			}
			if !reflect.DeepEqual(*calls, want) {
				t.Errorf("calls = %q\nwant %q", *calls, want)
			}
		})
	}
}

// Naming a qgroup, usage takes any directory of the filesystem and falls back
// to the parent directory only when that one is closed to the caller.
func TestUsageOfANamedQgroup(t *testing.T) {
	_, drives := testDrives(t)
	calls := fakeOps(t)
	if err := usage([]string{drives, "1/300"}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"usage " + drives + " 1/300"}; !reflect.DeepEqual(*calls, want) {
		t.Errorf("calls = %q, want %q", *calls, want)
	}

	drive := filepath.Join(drives, "agent-run")
	if err := os.Mkdir(drive, 0); err != nil {
		t.Fatal(err)
	}
	*calls = nil
	record := ops.qgroupUsage
	ops.qgroupUsage = func(dir string, q uint64) (btrfs.QuotaUsage, error) {
		if real, _ := os.Readlink(strings.TrimSuffix(dir, "/.")); real == drive {
			return btrfs.QuotaUsage{}, fmt.Errorf("open: %w", unix.EACCES)
		}
		return record(dir, q)
	}
	if err := usage([]string{drive, "1/300"}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"resolve " + drives + " agent-run", "usage " + drives + " 1/300"}; !reflect.DeepEqual(*calls, want) {
		t.Errorf("closed subvolume: calls = %q, want %q", *calls, want)
	}
}

func TestGroupDetachRefusesOtherMembers(t *testing.T) {
	_, drives := testDrives(t)
	drive := filepath.Join(drives, "d")
	if err := os.Mkdir(drive, 0); err != nil {
		t.Fatal(err)
	}
	calls := fakeOps(t)
	ops.qgroupMembers = func(int, uint64) ([]uint64, error) { return []uint64{testSubvolID, 778}, nil }
	if err := groupDetach([]string{drive, "1/300"}); err == nil || !strings.Contains(err.Error(), "0/778") {
		t.Errorf("err = %v", err)
	}
	if len(*calls) != 1 {
		t.Errorf("calls = %q, want only the resolve", *calls)
	}
}

// With the real resolver, every subvolume command refuses anything that is
// not a subvolume beneath an allowed root, before any quota operation.
func TestSubvolumeCommandsRefuse(t *testing.T) {
	root, drives := testDrives(t)
	outside := filepath.Join(filepath.Dir(root), "home")
	for _, d := range []string{filepath.Join(drives, "plain"), filepath.Join(outside, "d")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"link": "plain", "escape": outside} {
		if err := os.Symlink(target, filepath.Join(drives, link)); err != nil {
			t.Fatal(err)
		}
	}
	calls := fakeOps(t)
	ops.subvolumeIDAt = btrfs.SubvolumeIDAt
	for name, c := range map[string]struct {
		path string
		want error // nil: any error
	}{
		"plain directory":      {filepath.Join(drives, "plain"), btrfs.ErrNotSubvolume},
		"symlink":              {filepath.Join(drives, "link"), btrfs.ErrNotSubvolume},
		"escaping symlink":     {filepath.Join(drives, "escape"), btrfs.ErrNotSubvolume},
		"through a symlink":    {filepath.Join(drives, "escape", "d"), unix.ELOOP},
		"outside":              {filepath.Join(outside, "d"), helperroots.ErrOutside},
		"parent of the root":   {filepath.Dir(root), helperroots.ErrOutside},
		"dotdot":               {drives + "/../../home/d", nil},
		"relative":             {"drives/plain", nil},
		"missing":              {filepath.Join(drives, "missing"), unix.ENOENT},
		"root, no subvolume":   {root, btrfs.ErrNotSubvolume},
		"filesystem root path": {"/", nil},
	} {
		for cmd, run := range map[string]func() error{
			"set-limit":        func() error { return setLimit([]string{c.path, "4096"}) },
			"clear-limit":      func() error { return clearLimit([]string{c.path}) },
			"group-assign":     func() error { return groupAssign([]string{c.path, "1/300"}) },
			"group-membership": func() error { return groupMembership([]string{c.path}) },
			"group-detach":     func() error { return groupDetach([]string{c.path, "1/300"}) },
			"usage":            func() error { return usage([]string{c.path}) },
		} {
			if err := run(); err == nil || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("%s %s: err = %v, want %v", cmd, name, err, c.want)
			}
		}
	}
	if len(*calls) != 0 {
		t.Errorf("quota operations ran: %q", *calls)
	}
}

func TestLimitArgs(t *testing.T) {
	for name, err := range map[string]error{
		"set-limit too few":    setLimit([]string{"/d"}),
		"set-limit zero":       setLimit([]string{"/d", "0"}),
		"set-limit not number": setLimit([]string{"/d", "1G"}),
		"clear-limit no path":  clearLimit(nil),
	} {
		if err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReadInput(t *testing.T) {
	files, err := readInput(strings.NewReader(`{"files":[{"name":"token","content":"c2VjcmV0","uid":1000,"gid":1000},{"name":"b","content":"","mode":416}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || string(files[0].Content) != "secret" || files[0].Mode != 0o400 || files[0].UID != 1000 || files[1].Mode != 0o640 {
		t.Fatalf("files = %+v", files)
	}
	for name, in := range map[string]string{
		"not json":       `nope`,
		"bad name":       `{"files":[{"name":"../x","content":""}]}`,
		"dot":            `{"files":[{"name":".","content":""}]}`,
		"duplicate":      `{"files":[{"name":"a"},{"name":"a"}]}`,
		"setuid mode":    `{"files":[{"name":"a","mode":2304}]}`,
		"too large":      `{"files":[{"name":"a","content":"` + strings.Repeat("A", 90000) + `"}]}`,
		"oversized json": strings.Repeat(" ", maxInputBytes+1),
	} {
		if _, err := readInput(strings.NewReader(in)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestCheckPath(t *testing.T) {
	for _, dir := range []string{"relative/x", "/a/../b", "/", "/a/b/"} {
		if err := checkPath(dir); err == nil {
			t.Errorf("%q: want an error", dir)
		}
	}
}

func TestCheckParent(t *testing.T) {
	dir := unix.Stat_t{Mode: unix.S_IFDIR | 0o700, Uid: 1000}
	if err := checkParent("/p", &dir, 1000); err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]unix.Stat_t{
		"other owner":    {Mode: unix.S_IFDIR | 0o700, Uid: 0},
		"group writable": {Mode: unix.S_IFDIR | 0o770, Uid: 1000},
		"world writable": {Mode: unix.S_IFDIR | 0o707, Uid: 1000},
		"not a dir":      {Mode: unix.S_IFLNK | 0o777, Uid: 1000},
	} {
		if err := checkParent("/p", &st, 1000); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestCheckTarget(t *testing.T) {
	parent := unix.Stat_t{Dev: 1}
	ok := unix.Stat_t{Mode: unix.S_IFDIR | 0o700, Uid: 1000, Dev: 1}
	if err := checkTarget(&ok, &parent, 1000, true); err != nil {
		t.Fatal(err)
	}
	if err := checkTarget(&ok, &parent, 1000, false); err == nil {
		t.Error("not empty: want an error")
	}
	for name, st := range map[string]unix.Stat_t{
		"other owner": {Mode: unix.S_IFDIR | 0o700, Uid: 0, Dev: 1},
		"mount point": {Mode: unix.S_IFDIR | 0o700, Uid: 1000, Dev: 2},
		"not a dir":   {Mode: unix.S_IFREG | 0o600, Uid: 1000, Dev: 1},
	} {
		if err := checkTarget(&st, &parent, 1000, true); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestCheckMounted(t *testing.T) {
	parent := unix.Stat_t{Dev: 1}
	for name, st := range map[string]unix.Stat_t{
		"set up":      {Mode: unix.S_IFDIR | 0o755, Uid: 0, Gid: 0, Dev: 2},
		"in progress": {Mode: unix.S_IFDIR | 0o700, Uid: 1000, Gid: 1000, Dev: 2},
	} {
		if err := checkMounted(&st, &parent, unix.TMPFS_MAGIC, 1000); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	setUp := unix.Stat_t{Mode: unix.S_IFDIR | 0o755, Dev: 2}
	if err := checkMounted(&setUp, &parent, 0x9123683e, 1000); err == nil {
		t.Error("btrfs: want an error")
	}
	for name, st := range map[string]unix.Stat_t{
		"not a mount":  {Mode: unix.S_IFDIR | 0o755, Dev: 1},
		"other tmpfs":  {Mode: unix.S_IFDIR | 0o1777, Dev: 2},
		"other owner":  {Mode: unix.S_IFDIR | 0o700, Uid: 1001, Gid: 1001, Dev: 2},
		"root but 700": {Mode: unix.S_IFDIR | 0o700, Dev: 2},
	} {
		if err := checkMounted(&st, &parent, unix.TMPFS_MAGIC, 1000); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestMountNoSwap(t *testing.T) {
	for name, tc := range map[string]struct {
		first     error
		allowSwap bool
		want      []string
		wantErr   error
		warns     bool
	}{
		"noswap":                {want: []string{"o,noswap"}},
		"noswap, allow swap":    {allowSwap: true, want: []string{"o,noswap"}},
		"unsupported":           {first: unix.EINVAL, want: []string{"o,noswap"}, wantErr: unix.EINVAL},
		"unsupported, allowed":  {first: unix.EINVAL, allowSwap: true, want: []string{"o,noswap", "o"}, warns: true},
		"other error, no retry": {first: unix.EPERM, allowSwap: true, want: []string{"o,noswap"}, wantErr: unix.EPERM},
	} {
		var got []string
		var warn bytes.Buffer
		err := mountNoSwap(func(opts string) error {
			got = append(got, opts)
			if len(got) == 1 {
				return tc.first
			}
			return nil
		}, "o", tc.allowSwap, &warn)
		if !errors.Is(err, tc.wantErr) || !slices.Equal(got, tc.want) || (warn.Len() > 0) != tc.warns {
			t.Errorf("%s: err = %v, mounts = %q, warning = %q", name, err, got, warn.String())
		}
	}
}

func TestParseArgs(t *testing.T) {
	for args, want := range map[string]command{
		"mount /d":              {name: "mount", dir: "/d"},
		"mount --allow-swap /d": {name: "mount", dir: "/d", allowSwap: true},
		"unmount /d":            {name: "unmount", dir: "/d"},
	} {
		if got, err := parseArgs(strings.Fields(args)); err != nil || got != want {
			t.Errorf("%q: %+v, %v", args, got, err)
		}
	}
	for _, args := range []string{"", "mount", "mount --allow-swap", "mount /d --allow-swap", "unmount --allow-swap /d", "other /d"} {
		if _, err := parseArgs(strings.Fields(args)); err == nil {
			t.Errorf("%q: want an error", args)
		}
	}
}

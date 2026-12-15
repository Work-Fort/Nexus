// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/moby/sys/mountinfo"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/btrfs"
)

// btrfsSnapshotMount is what containerd's btrfs snapshotter returns for an
// active snapshot: a block device and a subvolume ID, but no path.
func btrfsSnapshotMount(options ...string) mount.Mount {
	return mount.Mount{Type: "btrfs", Source: "/dev/disk0", Options: options}
}

func TestQuotaArgs(t *testing.T) {
	r := &Runtime{findMount: func(source string) (string, error) {
		if source != "/dev/disk0" {
			t.Errorf("source = %q", source)
		}
		return "/data", nil
	}}
	got, err := r.quotaArgs(btrfsSnapshotMount("subvolid=512"), 4096)
	if want := []string{"set-limit-subvol", "/data", "512", "4096"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("btrfs = %q, %v; want %q", got, err, want)
	}
	got, err = r.quotaArgs(mount.Mount{Type: "bind", Source: "/subvol"}, 4096)
	if want := []string{"set-limit", "/subvol", "4096"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("direct path = %q, %v; want %q", got, err, want)
	}

	for name, m := range map[string]mount.Mount{
		"no subvolid":    btrfsSnapshotMount("ro"),
		"not a number":   btrfsSnapshotMount("subvolid=x"),
		"top level":      btrfsSnapshotMount("subvolid=5"),
		"upper qgroup":   btrfsSnapshotMount("subvolid=281474976710656"),
		"negative value": btrfsSnapshotMount("subvolid=-1"),
	} {
		if got, err := r.quotaArgs(m, 4096); err == nil {
			t.Errorf("%s: args = %q, want an error", name, got)
		}
	}
	for name, m := range map[string]mount.Mount{
		"overlay":       {Type: "overlay", Source: "overlay"},
		"overlay path":  {Type: "overlay", Source: "/subvol"},
		"block device":  {Type: "ext4", Source: "/dev/disk0"},
		"relative bind": {Type: "bind", Source: "subvol"},
		"no type":       {Source: "/subvol"},
	} {
		if got, err := r.quotaArgs(m, 4096); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: args = %q, err = %v; want ErrValidation", name, got, err)
		}
	}
	if _, err := r.quotaArgs(btrfsSnapshotMount("subvolid=5"), 1); !errors.Is(err, btrfs.ErrInvalidSubvolumeID) {
		t.Errorf("err = %v, want ErrInvalidSubvolumeID", err)
	}
}

func TestSelectBtrfsMount(t *testing.T) {
	entry := func(mountpoint, fstype, source, options string) *mountinfo.Info {
		return &mountinfo.Info{Mountpoint: mountpoint, FSType: fstype, Source: source, Options: options, Major: 0, Minor: 42}
	}
	// /dev/mapper/root and /dev/dm-0 are the same block device.
	devices := map[string]uint64{"/dev/dm-0": 7, "/dev/mapper/root": 7, "/dev/other": 8}
	device := func(p string) (uint64, bool) { n, ok := devices[p]; return n, ok }
	all := func(string) bool { return true }

	tests := []struct {
		name   string
		infos  []*mountinfo.Info
		source string
		usable func(string) bool
		want   string // empty: no mount
	}{
		{"by device number", []*mountinfo.Info{
			entry("/other", "btrfs", "/dev/other", "rw"),
			entry("/data", "btrfs", "/dev/mapper/root", "rw,relatime"),
		}, "/dev/dm-0", all, "/data"},
		{"by path when the node can't be read", []*mountinfo.Info{
			entry("/", "btrfs", "/dev/root", "rw"),
		}, "/dev/root", all, "/"},
		{"skips read-only, other types and unopenable", []*mountinfo.Info{
			entry("/ro", "btrfs", "/dev/dm-0", "ro,relatime"),
			entry("/ext", "ext4", "/dev/dm-0", "rw"),
			entry("/private", "btrfs", "/dev/dm-0", "rw"),
			entry("/open", "btrfs", "/dev/dm-0", "rw"),
		}, "/dev/dm-0", func(p string) bool { return p != "/private" }, "/open"},
		{"hidden by a later mount", []*mountinfo.Info{
			entry("/data", "btrfs", "/dev/dm-0", "rw"),
			entry("/data", "btrfs", "/dev/other", "rw"),
		}, "/dev/dm-0", all, ""},
		{"other device", []*mountinfo.Info{entry("/data", "btrfs", "/dev/other", "rw")}, "/dev/dm-0", all, ""},
	}
	for _, tt := range tests {
		got, err := selectBtrfsMount(tt.infos, tt.source, device, tt.usable)
		if got != tt.want || (err == nil) != (tt.want != "") {
			t.Errorf("%s: got %q, %v; want %q", tt.name, got, err, tt.want)
		}
	}
}

// The whole path, from a snapshotter mount to the helper.
func TestStartLimitsBtrfsSnapshotByID(t *testing.T) {
	e := newRecreateEnv(t)
	e.snapshots.mounts = []mount.Mount{btrfsSnapshotMount("subvolid=512")}
	e.runtime.findMount = func(string) (string, error) { return "/data", nil }
	args := filepath.Join(t.TempDir(), "args")
	e.runtime.quotaHelper = fakeQuotaHelper(t, `echo "$@" >> `+args)

	if err := e.runtime.Start(context.Background(), "vm1", domain.WithRootSize(1<<20)); err != nil {
		t.Fatalf("Start: %v", err)
	}
	got, err := os.ReadFile(args)
	if err != nil || string(got) != "set-limit-subvol /data 512 1048576\n" {
		t.Errorf("helper args = %q, %v", got, err)
	}
}

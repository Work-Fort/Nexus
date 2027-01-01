// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/moby/sys/mountinfo"
)

func TestCheckBtrfsSharedRoot(t *testing.T) {
	const dir = "/srv/nexus/drives"
	tests := []struct {
		name      string
		quotaOff  bool
		fsids     map[string]string // Btrfs paths and their filesystem IDs
		missing   string            // path that doesn't exist yet
		mountRoot string
		dirs      []string
		want      *BtrfsSharedRootWarning
		inMessage string
	}{
		{
			name:  "dedicated filesystem",
			fsids: map[string]string{"/": "root", dir: "data"}, mountRoot: "/srv/nexus",
			dirs: []string{"/.snapshots"}, // the root filesystem's own, not the drives'
		},
		{
			name:  "dedicated filesystem, root not btrfs",
			fsids: map[string]string{dir: "data"}, mountRoot: "/srv/nexus",
			dirs: []string{"/.snapshots"},
		},
		{
			name:  "directory on the root filesystem",
			fsids: map[string]string{"/": "root", dir: "root"}, mountRoot: "/",
			want:      &BtrfsSharedRootWarning{DrivesDir: dir, FSID: "root", SharedRoot: true},
			inMessage: "the root filesystem (/):",
		},
		{
			name:  "sibling subvolume mount with system snapshots",
			fsids: map[string]string{"/": "root", dir: "root"}, mountRoot: "/srv/nexus",
			dirs:      []string{"/.snapshots"},
			want:      &BtrfsSharedRootWarning{DrivesDir: dir, FSID: "root", SharedRoot: true, HasSnapshots: true},
			inMessage: "the root filesystem (/) and system snapshots (.snapshots):",
		},
		{
			name:  "sibling subvolume mount with its own snapshots",
			fsids: map[string]string{"/": "root", dir: "root"}, mountRoot: "/srv/nexus",
			dirs:      []string{"/srv/nexus/.snapshots"},
			want:      &BtrfsSharedRootWarning{DrivesDir: dir, FSID: "root", SharedRoot: true, HasSnapshots: true},
			inMessage: "system snapshots",
		},
		{
			name:  "other filesystem with snapshots",
			fsids: map[string]string{"/": "root", dir: "data"}, mountRoot: "/srv/nexus",
			dirs:      []string{"/srv/nexus/.snapshots"},
			want:      &BtrfsSharedRootWarning{DrivesDir: dir, FSID: "data", HasSnapshots: true},
			inMessage: "filesystem with system snapshots (.snapshots):",
		},
		{
			name:    "drives dir not created yet",
			fsids:   map[string]string{"/": "root", "/srv/nexus": "root"},
			missing: dir, mountRoot: "/",
			want:      &BtrfsSharedRootWarning{DrivesDir: dir, FSID: "root", SharedRoot: true},
			inMessage: "the root filesystem (/):",
		},
		{
			name: "quota disabled", quotaOff: true,
			fsids: map[string]string{"/": "root", dir: "root"}, mountRoot: "/",
			dirs: []string{"/.snapshots"},
		},
		{
			name:  "drives dir not btrfs",
			fsids: map[string]string{"/": "root"}, mountRoot: "/srv/nexus",
			dirs: []string{"/.snapshots", "/srv/nexus/.snapshots"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkBtrfsSharedRoot(dir, !tt.quotaOff, btrfsRootProbe{
				isBtrfs: func(p string) (bool, error) {
					if p == tt.missing {
						return false, fmt.Errorf("statfs %s: %w", p, fs.ErrNotExist)
					}
					_, ok := tt.fsids[p]
					return ok, nil
				},
				getFSID: func(p string) (string, error) {
					if id, ok := tt.fsids[p]; ok {
						return id, nil
					}
					return "", fmt.Errorf("%s is not on btrfs", p)
				},
				mountRootFor: func(string) (string, error) { return tt.mountRoot, nil },
				hasDir: func(p string) bool {
					for _, d := range tt.dirs {
						if d == p {
							return true
						}
					}
					return false
				},
			})
			if (got == nil) != (tt.want == nil) || (got != nil && *got != *tt.want) {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
			if got != nil && (!strings.Contains(got.Message(), tt.inMessage) || !strings.Contains(got.Message(), "dedicated Btrfs filesystem") || strings.Contains(got.Message(), dir)) {
				t.Fatalf("message %q, want it to contain %q and no host path", got.Message(), tt.inMessage)
			}
		})
	}
}

func TestLongestMountpoint(t *testing.T) {
	mounts := []*mountinfo.Info{{Mountpoint: "/"}, {Mountpoint: "/srv"}, {Mountpoint: "/srv/nexus"}, {Mountpoint: "/srv/nex"}}
	for path, want := range map[string]string{
		"/srv/nexus/drives": "/srv/nexus",
		"/srv/nexus":        "/srv/nexus",
		"/srv/nexus2":       "/srv", // a name prefix is not a parent
		"/var/lib":          "/",
		"/":                 "/",
	} {
		if got := longestMountpoint(path, mounts); got != want {
			t.Errorf("longestMountpoint(%s) = %q, want %q", path, got, want)
		}
	}
}

func TestMountRootForReadsTheHost(t *testing.T) {
	root, err := mountRootFor(t.TempDir())
	if err != nil || !strings.HasPrefix(root, "/") {
		t.Fatalf("mountRootFor = %q, %v", root, err)
	}
}

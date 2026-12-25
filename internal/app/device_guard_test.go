// SPDX-License-Identifier: Apache-2.0
package app

import (
	"errors"
	"os"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestCheckDangerousDevice(t *testing.T) {
	type node struct {
		block, char  bool
		major, minor uint32
	}
	nodes := map[string]node{
		"/dev/null":           {char: true, major: 1, minor: 3},
		"/dev/dri/renderD128": {char: true, major: 226, minor: 128},
		"/opt/mem-copy":       {char: true, major: 1, minor: 1},
		"/opt/port-copy":      {char: true, major: 1, minor: 4},
		"/opt/disk":           {block: true},
		"/dev/vg0-lv":         {block: true},
	}
	links := map[string]string{"/dev/char/1:1": "/dev/mem", "/dev/by-label/data": "/dev/vg0-lv"}
	realStat, realLinks := devStat, evalSymlinks
	t.Cleanup(func() { devStat, evalSymlinks = realStat, realLinks })
	devStat = func(p string) (bool, bool, uint32, uint32, error) {
		if n, ok := nodes[p]; ok {
			return n.block, n.char, n.major, n.minor, nil
		}
		if target, ok := links[p]; ok {
			if n, ok := nodes[target]; ok {
				return n.block, n.char, n.major, n.minor, nil
			}
		}
		return false, false, 0, 0, os.ErrNotExist
	}
	evalSymlinks = func(p string) (string, error) {
		if target, ok := links[p]; ok {
			return target, nil
		}
		return p, nil
	}

	refused := []string{
		"/dev/mem", "/dev/kmem", "/dev/port", "/dev/nvram", "/dev//mem", " /dev/mem",
		"/dev/char/1:1", "/opt/mem-copy", "/opt/port-copy",
		"/dev/sda", "/dev/sda1", "/dev/nvme0n1", "/dev/nvme0", "/dev/mmcblk0", "/dev/loop0",
		"/dev/dm-0", "/dev/mapper/root", "/dev/disk/by-id/x", "/dev/sg0", "/dev/cpu/0/msr",
		"/opt/disk", "/dev/by-label/data",
	}
	for _, p := range refused {
		if err := checkDangerousDevice(p, nil); !errors.Is(err, domain.ErrForbidden) {
			t.Errorf("checkDangerousDevice(%q) = %v, want ErrForbidden", p, err)
		}
	}
	allowed := []string{"/dev/null", "/dev/dri/renderD128", "/dev/kfd", "/dev/missing", "vendor.example/gpu=0"}
	for _, p := range allowed {
		if err := checkDangerousDevice(p, nil); err != nil {
			t.Errorf("checkDangerousDevice(%q) = %v, want nil", p, err)
		}
	}
	// The bootstrap allowlist names a path, or the target it links to.
	allow := []string{"/dev/mem", "/opt/disk", "/dev/vg0-lv"}
	for _, p := range []string{"/dev/mem", "/dev/char/1:1", "/opt/disk", "/dev/by-label/data"} {
		if err := checkDangerousDevice(p, allow); err != nil {
			t.Errorf("allowlisted checkDangerousDevice(%q) = %v, want nil", p, err)
		}
	}
	if err := checkDangerousDevice("/dev/kmem", allow); !errors.Is(err, domain.ErrForbidden) {
		t.Errorf("unlisted /dev/kmem = %v, want ErrForbidden", err)
	}
}

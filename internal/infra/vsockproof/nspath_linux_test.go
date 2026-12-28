// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestVerifyNetNSPath(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "ns")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "c")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	var sfs unix.Statfs_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	if err := unix.Statfs(p, &sfs); err != nil {
		t.Fatal(err)
	}
	fsType, uid := int64(sfs.Type), uint32(os.Getuid())
	if got, err := verifyNetNSPath(p, st.Ino, fsType, uid); err != nil || got != p {
		t.Fatalf("good path refused: %q %v", got, err)
	}
	if _, err := VerifyNetNSPath(p, st.Ino); !errors.Is(err, ErrRefused) {
		t.Errorf("non-nsfs file accepted: %v", err)
	}
	if _, err := verifyNetNSPath(p, st.Ino+1, fsType, uid); !errors.Is(err, ErrRefused) {
		t.Errorf("wrong inode accepted: %v", err)
	}
	if _, err := verifyNetNSPath(p, st.Ino, fsType, uid+1); !errors.Is(err, ErrRefused) {
		t.Errorf("wrong owner accepted: %v", err)
	}
	if _, err := verifyNetNSPath(dir+"/../ns/c", st.Ino, fsType, uid); !errors.Is(err, ErrRefused) {
		t.Errorf("unclean path accepted: %v", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyNetNSPath(filepath.Join(link, "c"), st.Ino, fsType, uid); !errors.Is(err, ErrRefused) {
		t.Errorf("path through symlink accepted: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyNetNSPath(p, st.Ino, fsType, uid); !errors.Is(err, ErrRefused) {
		t.Errorf("group/other-readable dir accepted: %v", err)
	}
}

// SPDX-License-Identifier: Apache-2.0

//go:build linux

package vsockproof

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/helperroots"
)

// confinedRoots returns Roots whose NetNS root is base/vsockproof beneath a
// test helperroots.NetNS root base.
func confinedRoots(t *testing.T) (Roots, string) {
	t.Helper()
	base := t.TempDir()
	hr, err := helperroots.LoadWith(helperroots.Options{
		Kind:           helperroots.NetNS,
		AllowlistPath:  filepath.Join(base, "no-allowlist"),
		AllowlistOwner: uint32(os.Getuid()),
		UID:            uint32(os.Getuid()),
		Getenv:         func(string) string { return "" },
		System:         []string{base},
	})
	if err != nil {
		t.Fatal(err)
	}
	return Roots{NetNS: filepath.Join(base, "vsockproof"), Confine: hr}, base
}

func TestConfinedMountPointLifecycle(t *testing.T) {
	r, _ := confinedRoots(t)
	p, err := r.NSPath("gen-1")
	if err != nil {
		t.Fatal(err)
	}
	dirFd, name, err := r.createMountPoint(p)
	if err != nil {
		t.Fatal(err)
	}
	closeFd(dirFd)
	if name != "gen-1" {
		t.Fatalf("name %q", name)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("mount point missing: %v", err)
	}
	orph, err := r.Orphans(map[string]bool{})
	if err != nil || len(orph) != 1 || orph[0] != "gen-1" {
		t.Fatalf("orphans %v %v", orph, err)
	}
	if err := r.Teardown("gen-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("mount point not removed: %v", err)
	}
	// Teardown of a missing generation is idempotent.
	if err := r.Teardown("gen-1"); err != nil {
		t.Fatal(err)
	}
}

func TestConfinedRefusesOutsideRoot(t *testing.T) {
	r, _ := confinedRoots(t)
	r.NetNS = t.TempDir() // not beneath any helperroots root
	p, _ := r.NSPath("gen-1")
	if _, _, err := r.createMountPoint(p); !errors.Is(err, helperroots.ErrOutside) {
		t.Fatalf("want ErrOutside, got %v", err)
	}
}

func TestConfinedRefusesSymlinkedRoot(t *testing.T) {
	r, base := confinedRoots(t)
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(base, "vsockproof")); err != nil {
		t.Fatal(err)
	}
	p, _ := r.NSPath("gen-1")
	if _, _, err := r.createMountPoint(p); err == nil {
		t.Fatal("symlinked netns root was followed")
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Fatalf("created outside root: %v", ents)
	}
}

func TestOrphansMissingRoot(t *testing.T) {
	r, _ := confinedRoots(t)
	orph, err := r.Orphans(nil)
	if err != nil || orph != nil {
		t.Fatalf("orphans %v %v", orph, err)
	}
}

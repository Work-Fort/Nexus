// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

func TestRemoveCloneArtifactsOnlyRemovesCloneLeftovers(t *testing.T) {
	base := t.TempDir()
	s := &BtrfsStorage{basePath: base}
	id := nxid.New()
	staging := domain.CloneStagingPrefix + id
	ephemeral := "wrk-wi-1" + domain.EphemeralCloneSnapshotMarker + id
	keep := []string{
		"wrk-wi-1",                   // a drive
		".clone-tmp-notanid",         // not a generated staging name
		".receive-123",               // receive staging, not ours
		".snapshots/user-snap",       // user-named snapshot
		".snapshots/x@clone-notanid", // not a generated snapshot name
		".snapshots/@clone-" + id,    // no source part
		".drive-snapshots/d1/s1",
		".drive-snapshots/d1/" + ephemeral[len("wrk-wi-1"):],
	}
	gone := []string{staging, ".snapshots/" + ephemeral}
	for _, p := range append(append([]string{}, keep...), gone...) {
		if err := os.MkdirAll(filepath.Join(base, p, "data"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	n, err := s.RemoveCloneArtifacts(context.Background())
	if err != nil {
		t.Fatalf("RemoveCloneArtifacts: %v", err)
	}
	if n != len(gone) {
		t.Errorf("removed %d, want %d", n, len(gone))
	}
	for _, p := range gone {
		if _, err := os.Lstat(filepath.Join(base, p)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still there (err %v)", p, err)
		}
	}
	for _, p := range keep {
		if _, err := os.Lstat(filepath.Join(base, p, "data")); err != nil {
			t.Errorf("%s was touched: %v", p, err)
		}
	}
}

func TestRemoveCloneArtifactsNoSnapshotsDir(t *testing.T) {
	s := &BtrfsStorage{basePath: t.TempDir()}
	if n, err := s.RemoveCloneArtifacts(context.Background()); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestRenameVolumeRefusesExistingTarget(t *testing.T) {
	base := t.TempDir()
	s := &BtrfsStorage{basePath: base}
	id := nxid.New()
	staging := domain.CloneStagingPrefix + id
	for _, p := range []string{staging, "dst"} {
		if err := os.MkdirAll(filepath.Join(base, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "dst", "keep"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameVolume(context.Background(), staging, "dst"); !errors.Is(err, os.ErrExist) {
		t.Fatalf("err = %v, want os.ErrExist", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "dst", "keep")); err != nil {
		t.Fatalf("existing target replaced: %v", err)
	}
	if err := s.RenameVolume(context.Background(), staging, "dst2"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "dst2")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][2]string{{".x", "y"}, {staging, "../y"}, {staging, ".snapshots"}} {
		if err := s.RenameVolume(context.Background(), bad[0], bad[1]); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("RenameVolume(%q, %q) = %v, want ErrValidation", bad[0], bad[1], err)
		}
	}
}

// SPDX-License-Identifier: Apache-2.0
package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/charmbracelet/log"
	"golang.org/x/sys/unix"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// renameNoReplace renames oldPath to newPath, failing with os.ErrExist when
// newPath exists; replaceable in tests.
var renameNoReplace = func(oldPath, newPath string) error {
	err := unix.Renameat2(unix.AT_FDCWD, oldPath, unix.AT_FDCWD, newPath, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EEXIST) {
		return os.ErrExist
	}
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) {
		// No RENAME_NOREPLACE here: check, then rename.
		if _, serr := os.Lstat(newPath); serr == nil {
			return os.ErrExist
		}
		return os.Rename(oldPath, newPath)
	}
	return err
}

// validRenameName reports whether name is a plain volume name or a clone
// staging name, directly in the drives directory.
func validRenameName(name string) bool {
	if name == "" || filepath.Base(name) != name {
		return false
	}
	return name[0] != '.' || domain.IsCloneStagingName(name)
}

// RenameVolume renames volume from to to atomically, refusing to replace an
// existing to, and syncs the filesystem. Clones use it to publish a volume
// made and limited under a hidden staging name.
func (s *BtrfsStorage) RenameVolume(_ context.Context, from, to string) error {
	for _, n := range []string{from, to} {
		if !validRenameName(n) {
			return fmt.Errorf("rename volume: name %q: %w", n, domain.ErrValidation)
		}
	}
	if err := renameNoReplace(filepath.Join(s.basePath, from), filepath.Join(s.basePath, to)); err != nil {
		return fmt.Errorf("rename volume %s to %s: %w", from, to, err)
	}
	if err := syncFS(s.basePath); err != nil {
		return fmt.Errorf("rename volume %s to %s: %w", from, to, err)
	}
	return nil
}

// RemoveCloneArtifacts removes what failed or interrupted clones left:
// clone staging volumes (".clone-tmp-<id>") in the drives directory and
// intermediate clone snapshots ("<src>@clone-<id>") in ".snapshots". Drives,
// other snapshots and ".drive-snapshots" are never touched. It goes on past
// failures, logging each, and returns how many it removed with the first
// error.
func (s *BtrfsStorage) RemoveCloneArtifacts(ctx context.Context) (int, error) {
	removed := 0
	var firstErr error
	fail := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}
	entries, err := os.ReadDir(s.basePath)
	if err != nil {
		return 0, fmt.Errorf("list drives dir: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() || !domain.IsCloneStagingName(e.Name()) {
			continue
		}
		if err := s.DeleteVolume(ctx, e.Name()); err != nil {
			log.Warn("clone sweep: remove staging volume", "volume", e.Name(), "err", err)
			fail(err)
			continue
		}
		removed++
	}
	snaps, err := os.ReadDir(filepath.Join(s.basePath, ".snapshots"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Warn("clone sweep: list volume snapshots", "err", err)
		fail(err)
	}
	for _, e := range snaps {
		if !e.IsDir() || !domain.IsEphemeralCloneSnapshotName(e.Name()) {
			continue
		}
		if err := s.DeleteVolumeSnapshot(ctx, e.Name()); err != nil {
			log.Warn("clone sweep: remove intermediate snapshot", "snapshot", e.Name(), "err", err)
			fail(err)
			continue
		}
		removed++
	}
	return removed, firstErr
}

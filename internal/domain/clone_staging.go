// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"strings"

	"github.com/Work-Fort/Nexus/pkg/nxid"
)

// CloneStagingPrefix starts the hidden volume names a drive clone is made
// under before it is published under its real name. A failed or interrupted
// clone leaves at most such a volume behind, never one under the real name,
// and the startup sweep removes it.
const CloneStagingPrefix = ".clone-tmp-"

// EphemeralCloneSnapshotMarker separates a source volume name from the
// random suffix in an intermediate clone snapshot name ("<src>@clone-<id>").
const EphemeralCloneSnapshotMarker = "@clone-"

// CloneStagingName returns a fresh, unique staging volume name.
func CloneStagingName() string { return CloneStagingPrefix + nxid.New() }

// IsCloneStagingName reports whether name is a clone staging volume name
// as CloneStagingName makes them.
func IsCloneStagingName(name string) bool {
	id, ok := strings.CutPrefix(name, CloneStagingPrefix)
	return ok && nxid.IsNxID(id)
}

// IsEphemeralCloneSnapshotName reports whether name has the exact form of
// an intermediate clone snapshot: "<src>@clone-<id>" with a non-empty <src>
// and <id> a generated ID.
func IsEphemeralCloneSnapshotName(name string) bool {
	i := strings.LastIndex(name, EphemeralCloneSnapshotMarker)
	if i <= 0 {
		return false
	}
	return nxid.IsNxID(name[i+len(EphemeralCloneSnapshotMarker):])
}

// VolumeRenamer is a Storage that can rename a volume atomically.
type VolumeRenamer interface {
	// RenameVolume renames volume from to to in one step. It fails, leaving
	// both names as they were, when to already exists.
	RenameVolume(ctx context.Context, from, to string) error
}

// CloneArtifactSweeper is a Storage that can remove what interrupted or
// failed clones left behind.
type CloneArtifactSweeper interface {
	// RemoveCloneArtifacts removes clone staging volumes (CloneStagingPrefix)
	// and intermediate clone snapshots (IsEphemeralCloneSnapshotName), and
	// nothing else. It returns how many it removed. Call it only while no
	// clone can be running, such as at daemon start.
	RemoveCloneArtifacts(ctx context.Context) (int, error)
}

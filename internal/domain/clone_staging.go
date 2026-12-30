// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"encoding/base32"
	"strings"
)

// CloneStagingPrefix starts the hidden volume names a drive clone is made
// under before it is published under its real name. A failed or interrupted
// clone leaves at most such a volume behind, never one under the real name,
// and the startup sweep removes it.
const CloneStagingPrefix = ".clone-tmp-"

// EphemeralCloneSnapshotMarker separates a source volume name from the
// random suffix in an intermediate clone snapshot name ("<src>@clone-<id>").
const EphemeralCloneSnapshotMarker = "@clone-"

// generatedID is the encoding of generated IDs (pkg/nxid).
var generatedID = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// isGeneratedID reports whether s is a generated ID (pkg/nxid.New).
func isGeneratedID(s string) bool {
	b, err := generatedID.DecodeString(s)
	return err == nil && len(b) == 8
}

// IsCloneStagingName reports whether name is a clone staging volume name
// CloneStagingPrefix followed by a generated ID.
func IsCloneStagingName(name string) bool {
	id, ok := strings.CutPrefix(name, CloneStagingPrefix)
	return ok && isGeneratedID(id)
}

// IsEphemeralCloneSnapshotName reports whether name has the exact form of
// an intermediate clone snapshot: "<src>@clone-<id>" with a non-empty <src>
// and <id> a generated ID.
func IsEphemeralCloneSnapshotName(name string) bool {
	i := strings.LastIndex(name, EphemeralCloneSnapshotMarker)
	if i <= 0 {
		return false
	}
	return isGeneratedID(name[i+len(EphemeralCloneSnapshotMarker):])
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

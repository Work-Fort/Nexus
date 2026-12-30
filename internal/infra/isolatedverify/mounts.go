// SPDX-License-Identifier: Apache-2.0

package isolatedverify

import (
	"path/filepath"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
	"github.com/Work-Fort/Nexus/internal/infra/vsockproof"
)

// MountProofs are the only mounts a sandbox may have beneath its read-only virtiofs export:
//   - rootfs: the overlay of exactly the snapshot layers containerd made for the container;
//   - gate: a read-only bind of the pinned gate at gatePath, with no writable alias;
//   - out: a writable bind of the generation's own output directory outDir.
//
// The caller derives every argument itself, never from an observed mountinfo.
func MountProofs(containerID string, l isolatedproto.RootfsLayers, gatePath, outDir string) vsockproof.VirtiofsOptions {
	return vsockproof.VirtiofsOptions{
		Nested: []vsockproof.ExpectedNestedMount{{
			Point: filepath.Join(vsockproof.KataPassthroughDir, containerID, "rootfs"), FSType: "overlay",
			SnapshotDir: isolatedproto.SnapshotDir, Upper: l.Upper, Lowers: l.Lowers,
		}},
		Binds: []vsockproof.ExpectedBindMount{{Source: gatePath, ReadOnly: true}, {Source: outDir}},
	}
}

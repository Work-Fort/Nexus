// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/containerd/containerd/v2/core/mount"
	"github.com/containerd/containerd/v2/pkg/namespaces"

	"github.com/Work-Fort/Nexus/internal/infra/isolatedproto"
)

// RootfsLayers asks containerd's snapshotter, not the running sandbox, which layers the rootfs of
// container id has.
func (c Containerd) RootfsLayers(ctx context.Context, id string) (isolatedproto.RootfsLayers, error) {
	ms, err := c.Client.SnapshotService(c.Snap).Mounts(namespaces.WithNamespace(ctx, c.NS), id)
	if err != nil {
		return isolatedproto.RootfsLayers{}, fmt.Errorf("isolated kata: snapshot of %s: %w", id, err)
	}
	return overlayLayers(ms)
}

// overlayLayers returns the snapshot ids of the one overlay mount ms. Any other layout, and any
// layer outside isolatedproto.SnapshotDir, is refused: it could not be verified.
func overlayLayers(ms []mount.Mount) (isolatedproto.RootfsLayers, error) {
	var none, l isolatedproto.RootfsLayers
	if len(ms) != 1 || ms[0].Type != "overlay" {
		return none, fmt.Errorf("isolated kata: the rootfs snapshot is not one overlay mount (%d mounts)", len(ms))
	}
	layer := func(path, leaf string) (string, error) {
		id := filepath.Base(filepath.Dir(path))
		if path != filepath.Join(isolatedproto.SnapshotDir, id, leaf) {
			return "", fmt.Errorf("isolated kata: rootfs layer %q is not a snapshot in %s", path, isolatedproto.SnapshotDir)
		}
		return id, nil
	}
	var uppers, works []string
	for _, o := range ms[0].Options {
		key, val, _ := strings.Cut(o, "=")
		var err error
		var id string
		switch key {
		case "upperdir":
			id, err = layer(val, "fs")
			uppers = append(uppers, id)
		case "workdir":
			id, err = layer(val, "work")
			works = append(works, id)
		case "lowerdir", "lowerdir+":
			for _, p := range strings.Split(val, ":") {
				if id, err = layer(p, "fs"); err != nil {
					break
				}
				l.Lowers = append(l.Lowers, id)
			}
		}
		if err != nil {
			return none, err
		}
	}
	if len(uppers) != 1 || len(works) != 1 || uppers[0] != works[0] || len(l.Lowers) == 0 {
		return none, fmt.Errorf("isolated kata: the rootfs snapshot needs one upper, its work and at least one lower layer")
	}
	l.Upper = uppers[0]
	return l, nil
}

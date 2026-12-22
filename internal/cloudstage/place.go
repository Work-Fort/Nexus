// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// PlaceOutputs readies outputs unpacked from out.tar.zst into out for the node's
// collect step. The archive keeps the files the artifact globs matched under
// OutWorkspace and the task's artifacts directory under OutArtifacts (see the
// package doc). The OutArtifacts files move into artifactsDir, where a local
// step's artifacts-directory files are written; the returned directory,
// out/workspace, stands in for the workspace the globs are matched against.
// out must hold what the hardened unpacker wrote (no links).
func PlaceOutputs(out, artifactsDir string) (workspace string, err error) {
	workspace = filepath.Join(out, OutWorkspace)
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		return "", err
	}
	arts := filepath.Join(out, OutArtifacts)
	err = filepath.WalkDir(arts, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && p == arts {
				return nil
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil // directories are made as needed below
		}
		rel, err := filepath.Rel(arts, p)
		if err != nil || !filepath.IsLocal(rel) {
			return fmt.Errorf("output %s is outside the artifacts directory", p)
		}
		dst := filepath.Join(artifactsDir, rel)
		if err := mkdirNoLinks(artifactsDir, filepath.Dir(dst)); err != nil {
			return err
		}
		return os.Rename(p, dst)
	})
	if err != nil {
		return "", fmt.Errorf("place artifacts: %w", err)
	}
	return workspace, nil
}

// mkdirNoLinks makes dir and every missing parent below root, refusing a symlink
// on the way.
func mkdirNoLinks(root, dir string) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return fmt.Errorf("%s is outside %s", dir, root)
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "." || part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if err := os.Mkdir(cur, 0o700); err != nil {
				return err
			}
		case err != nil:
			return err
		case fi.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("%s is a link", cur)
		case !fi.IsDir():
			return fmt.Errorf("%s is not a directory", cur)
		}
	}
	return nil
}

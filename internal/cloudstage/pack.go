// SPDX-License-Identifier: Apache-2.0
package cloudstage

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// Top-level directories of out.tar.zst (see the package doc).
const (
	OutWorkspace = "workspace" // files the artifact globs matched, by workspace-relative path
	OutArtifacts = "artifacts" // every regular file of the task's artifacts directory
)

// PackFile is one file to pack: Name is its path in the archive, Path its
// path on disk.
type PackFile struct {
	Name string
	Path string
}

// PackTarZst writes files as a zstd-compressed tar to w and returns their
// index entries. Only regular files are packed; anything else is refused
// by the caller's selection (see SelectOutputs).
func PackTarZst(w io.Writer, files []PackFile) ([]OutFile, error) {
	zw, err := zstd.NewWriter(w, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(zw)
	out := make([]OutFile, 0, len(files))
	for _, pf := range files {
		entry, err := packOne(tw, pf)
		if err != nil {
			_ = tw.Close()
			_ = zw.Close()
			return nil, err
		}
		out = append(out, entry)
	}
	if err := tw.Close(); err != nil {
		_ = zw.Close()
		return nil, err
	}
	return out, zw.Close()
}

func packOne(tw *tar.Writer, pf PackFile) (OutFile, error) {
	f, err := os.Open(pf.Path)
	if err != nil {
		return OutFile{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return OutFile{}, err
	}
	hdr := &tar.Header{Name: pf.Name, Mode: int64(st.Mode().Perm()), Size: st.Size(), ModTime: st.ModTime(), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
	if err := tw.WriteHeader(hdr); err != nil {
		return OutFile{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tw, h), io.LimitReader(f, st.Size()))
	if err != nil {
		return OutFile{}, err
	}
	return OutFile{Name: pf.Name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// SelectOutputs picks the files to pack: regular files under workDir that
// match a glob (named "workspace/<rel>") and every regular file under
// artifactsDir (named "artifacts/<rel>"). Symlinks and other non-regular
// files are skipped, as are files past maxFile or the running maxTotal
// (0 means no cap). Skipped names are returned for the index.
func SelectOutputs(workDir, artifactsDir string, globs []string, maxFile, maxTotal int64) (files []PackFile, skipped []string, err error) {
	var total int64
	seen := map[string]bool{}
	realWork, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		return nil, nil, err
	}
	add := func(name, p string) {
		if seen[name] {
			return
		}
		seen[name] = true
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			skipped = append(skipped, name)
			return
		}
		if (maxFile > 0 && st.Size() > maxFile) || (maxTotal > 0 && total+st.Size() > maxTotal) {
			skipped = append(skipped, name)
			return
		}
		total += st.Size()
		files = append(files, PackFile{Name: name, Path: p})
	}
	for _, g := range globs {
		if err := checkGlob(g); err != nil {
			return nil, nil, err
		}
		matches, err := filepath.Glob(filepath.Join(workDir, filepath.FromSlash(g)))
		if err != nil {
			return nil, nil, err
		}
		sort.Strings(matches)
		for _, m := range matches {
			rel, err := filepath.Rel(workDir, m)
			if err != nil {
				continue
			}
			name := path.Join(OutWorkspace, filepath.ToSlash(rel))
			// filepath.Glob follows symlinked directories; refuse matches
			// whose parent resolves outside the workspace.
			if d, err := filepath.EvalSymlinks(filepath.Dir(m)); err != nil ||
				(d != realWork && !strings.HasPrefix(d, realWork+string(filepath.Separator))) {
				if !seen[name] {
					seen[name] = true
					skipped = append(skipped, name)
				}
				continue
			}
			add(name, m)
		}
	}
	if artifactsDir != "" {
		walkErr := filepath.WalkDir(artifactsDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) && p == artifactsDir {
					return filepath.SkipDir
				}
				return err
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(artifactsDir, p)
			if err != nil {
				return err
			}
			add(path.Join(OutArtifacts, filepath.ToSlash(rel)), p)
			return nil
		})
		if walkErr != nil {
			return nil, nil, walkErr
		}
	}
	return files, skipped, nil
}

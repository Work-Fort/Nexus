// Package workspace keeps the build workspaces under builds.workspace_root, a RAM disk, and
// copies a build's artifacts out of its workspace.
package workspace

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Root is the workspace root. IsRAMFunc decides whether a directory is on a tmpfs (the tests
// give their own); BytesFunc, when set, says what a workspace holds in place of its files'
// blocks (the tests give sizes without filling memory).
type Root struct {
	Dir       string
	IsRAMFunc func(dir string) (bool, error)
	BytesFunc func(dir string) int64
}

var _ domain.BuildWorkspaces = (*Root)(nil)

// IsRAM reports whether the root is on a tmpfs.
func (r *Root) IsRAM() (bool, error) { return r.IsRAMFunc(r.Dir) }

// validName: a workspace's name is one path component made of safe characters.
func validName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 120 || strings.HasPrefix(name, ".") {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// Path is the directory of a workspace.
func (r *Root) Path(name string) string { return filepath.Join(r.Dir, name) }

// Make creates a workspace (and the root).
func (r *Root) Make(name string) error {
	if !validName(name) {
		return fmt.Errorf("workspace: %q is not a name", name)
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return err
	}
	return os.Mkdir(r.Path(name), 0o700)
}

// Touch marks a workspace used now (its directory's modification time).
func (r *Root) Touch(name string) error {
	if !validName(name) {
		return fmt.Errorf("workspace: %q is not a name", name)
	}
	now := time.Now()
	return os.Chtimes(r.Path(name), now, now)
}

// Remove removes a workspace with everything in it.
func (r *Root) Remove(name string) error {
	if !validName(name) {
		return fmt.Errorf("workspace: %q is not a name", name)
	}
	return os.RemoveAll(r.Path(name))
}

// List lists the workspaces (the root's directories; hidden ones are not workspaces) with
// what their files hold, from the blocks each file has (a tmpfs file's memory).
func (r *Root) List() ([]domain.Workspace, error) {
	entries, err := os.ReadDir(r.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []domain.Workspace
	for _, e := range entries {
		if !e.IsDir() || !validName(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		size := dirBytes
		if r.BytesFunc != nil {
			size = r.BytesFunc
		}
		out = append(out, domain.Workspace{Name: e.Name(), Bytes: size(r.Path(e.Name())), Used: info.ModTime().UTC()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// dirBytes sums the blocks of every file and directory under dir (never following a link).
func dirBytes(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			n += st.Blocks * 512
		} else {
			n += info.Size()
		}
		return nil
	})
	return n
}

// Collect copies the files the globs match out of the workspace. Each glob must match at
// least one regular file; a link anywhere on a matched path, a directory match, a file over
// MaxFile or a total over MaxTotal fails the whole collection, and what was copied is removed.
func (r *Root) Collect(req domain.ArtifactRequest) ([]domain.Artifact, error) {
	ws, err := filepath.EvalSymlinks(req.Workspace)
	if err != nil {
		return nil, err
	}
	var out []domain.Artifact
	var total int64
	fail := func(err error) ([]domain.Artifact, error) {
		for _, a := range out {
			_ = os.Remove(filepath.Join(req.Dest, a.Name))
		}
		return nil, err
	}
	seen := map[string]bool{}
	for _, g := range req.Globs {
		matches, err := filepath.Glob(filepath.Join(ws, g))
		if err != nil {
			return fail(fmt.Errorf("artifact glob %s: %w", g, err))
		}
		if len(matches) == 0 {
			return fail(fmt.Errorf("artifact glob %s matched no file", g))
		}
		sort.Strings(matches)
		for _, m := range matches {
			rel, err := filepath.Rel(ws, m)
			if err != nil || rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
				return fail(fmt.Errorf("artifact %s is outside the workspace", m))
			}
			if seen[rel] {
				continue
			}
			seen[rel] = true
			if err := noLinks(ws, rel); err != nil {
				return fail(err)
			}
			info, err := os.Lstat(m)
			if err != nil {
				return fail(err)
			}
			if !info.Mode().IsRegular() {
				return fail(fmt.Errorf("artifact %s is not a regular file", rel))
			}
			if info.Size() > req.MaxFile {
				return fail(fmt.Errorf("artifact %s is %d bytes, over the cap of %d", rel, info.Size(), req.MaxFile))
			}
			if total += info.Size(); total > req.MaxTotal {
				return fail(fmt.Errorf("the artifacts are over the job's cap of %d bytes", req.MaxTotal))
			}
			a, err := copyFile(m, req.Dest, rel)
			if err != nil {
				return fail(err)
			}
			out = append(out, a)
		}
	}
	return out, nil
}

// noLinks refuses a symbolic link in any component of rel under root.
func noLinks(root, rel string) error {
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("artifact %s: %s is a symbolic link", rel, part)
		}
	}
	return nil
}

// copyFile copies src to dest/rel (opened without following links) and returns its record.
func copyFile(src, dest, rel string) (domain.Artifact, error) {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return domain.Artifact{}, err
	}
	defer func() { _ = in.Close() }()
	if st, err := in.Stat(); err != nil || !st.Mode().IsRegular() {
		return domain.Artifact{}, fmt.Errorf("artifact %s is not a regular file", rel)
	}
	to := filepath.Join(dest, rel)
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return domain.Artifact{}, err
	}
	tmp := to + ".part"
	outf, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return domain.Artifact{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(outf, h), in)
	if cerr := outf.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, to)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return domain.Artifact{}, err
	}
	return domain.Artifact{Name: filepath.ToSlash(rel), Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

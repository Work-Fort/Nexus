// SPDX-License-Identifier: Apache-2.0

// Package secretfs keeps VMs' secret files on per-VM read-only tmpfs mounts,
// made by the nexus-secrets helper, under a directory of the daemon's.
package secretfs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Runner runs the helper with args and stdin, returning its stderr on failure.
type Runner func(ctx context.Context, args []string, stdin []byte) (stderr string, err error)

// FS implements domain.SecretFS.
type FS struct {
	root      string
	run       Runner
	allowSwap bool
}

// Option configures an FS.
type Option func(*FS)

// WithAllowSwap lets the helper mount on a kernel whose tmpfs has no noswap,
// where secret files may be swapped out.
func WithAllowSwap() Option {
	return func(s *FS) { s.allowSwap = true }
}

var _ domain.SecretFS = (*FS)(nil)

// New returns an FS under root (created 0700) that runs helper.
func New(root, helper string, opts ...Option) (*FS, error) {
	return NewWithRunner(root, func(ctx context.Context, args []string, stdin []byte) (string, error) {
		cmd := exec.CommandContext(ctx, helper, args...)
		cmd.Stdin = bytes.NewReader(stdin)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		return strings.TrimSpace(stderr.String()), err
	}, opts...)
}

// NewWithRunner is New with the helper run by run.
func NewWithRunner(root string, run Runner, opts ...Option) (*FS, error) {
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("secret files dir %q must be absolute", root)
	}
	root = filepath.Clean(root)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("secret files dir: %w", err)
	}
	// The helper refuses a parent that others may write.
	if err := os.Chmod(root, 0o700); err != nil {
		return nil, fmt.Errorf("secret files dir: %w", err)
	}
	s := &FS{root: root, run: run}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

func (s *FS) dir(vmID string) (string, error) {
	if vmID == "" || vmID == "." || vmID == ".." || strings.ContainsAny(vmID, `/\`) {
		return "", fmt.Errorf("invalid vm id %q", vmID)
	}
	return filepath.Join(s.root, vmID), nil
}

type helperFile struct {
	Name    string `json:"name"`
	Content []byte `json:"content"`
	Mode    uint32 `json:"mode"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
}

// Setup replaces VM vmID's secret files with files.
func (s *FS) Setup(ctx context.Context, vmID string, files []domain.SecretFile) (string, error) {
	dir, err := s.dir(vmID)
	if err != nil {
		return "", err
	}
	if err := s.Teardown(ctx, vmID); err != nil {
		return "", err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", fmt.Errorf("secret files dir: %w", err)
	}
	in := struct {
		Files []helperFile `json:"files"`
	}{Files: make([]helperFile, len(files))}
	for i, f := range files {
		in.Files[i] = helperFile{Name: f.Name, Content: f.Content.Bytes(), Mode: f.Mode, UID: f.UID, GID: f.GID}
	}
	stdin, err := json.Marshal(in)
	if err != nil {
		_ = os.Remove(dir)
		return "", err
	}
	defer clear(stdin)
	args := []string{"mount", dir}
	if s.allowSwap {
		args = []string{"mount", "--allow-swap", dir}
	}
	stderr, err := s.run(ctx, args, stdin)
	if err != nil {
		if tErr := s.Teardown(context.WithoutCancel(ctx), vmID); tErr != nil {
			log.Warn("secret files: clean up after a failed setup", "vm", vmID, "err", tErr)
		}
		return "", fmt.Errorf("secret files helper: %w: %s", err, stderr)
	}
	if stderr != "" {
		log.Warn("secret files helper", "vm", vmID, "msg", stderr)
	}
	return dir, nil
}

// mounted reports whether dir is a mount point.
func (s *FS) mounted(dir string) (bool, error) {
	var st, rst syscall.Stat_t
	if err := syscall.Lstat(dir, &st); err != nil {
		return false, err
	}
	if err := syscall.Lstat(s.root, &rst); err != nil {
		return false, err
	}
	return st.Dev != rst.Dev, nil
}

// Teardown removes VM vmID's secret files.
func (s *FS) Teardown(ctx context.Context, vmID string) error {
	dir, err := s.dir(vmID)
	if err != nil {
		return err
	}
	mounted, err := s.mounted(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("secret files dir: %w", err)
	}
	if mounted {
		if stderr, err := s.run(ctx, []string{"unmount", dir}, nil); err != nil {
			return fmt.Errorf("secret files helper: %w: %s", err, stderr)
		}
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("secret files dir: %w", err)
	}
	return nil
}

// Inspect returns what VM vmID's secret files are on the host.
func (s *FS) Inspect(vmID string) ([]domain.SecretInfo, bool) {
	dir, err := s.dir(vmID)
	if err != nil {
		return nil, false
	}
	if mounted, err := s.mounted(dir); err != nil || !mounted {
		return nil, false
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	infos := make([]domain.SecretInfo, 0, len(entries))
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || !fi.Mode().IsRegular() {
			continue
		}
		infos = append(infos, domain.SecretInfo{Name: e.Name(), Mode: uint32(fi.Mode().Perm()), UID: st.Uid, GID: st.Gid})
	}
	return infos, true
}

// List returns the VMs with a secret files directory.
func (s *FS) List() ([]string, error) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() {
			ids = append(ids, e.Name())
		}
	}
	return ids, nil
}

// SPDX-License-Identifier: Apache-2.0

// Package bundles stores and serves remote tool scripts, wrappers, and input bundles
// safely under a local daemon state directory so cluster workflows need no SSH/scp.
package bundles

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const defaultMaxBundleBytes = 256 << 20 // 256 MiB

var bundleNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// BundleInfo describes a staged bundle directory on the host.
type BundleInfo = domain.BundleInfo

// Store manages validated bundle directories under rootDir.
type Store struct {
	mu       sync.RWMutex
	rootDir  string
	maxBytes int64
}

// New constructs a Store under rootDir with an optional max byte budget (0 = 256 MiB).
func New(rootDir string, maxBytes int64) *Store {
	if maxBytes <= 0 {
		maxBytes = defaultMaxBundleBytes
	}
	return &Store{
		rootDir:  filepath.Clean(rootDir),
		maxBytes: maxBytes,
	}
}

// Root returns the configured bundles base directory.
func (s *Store) Root() string {
	return s.rootDir
}

func validateName(name string) error {
	if !bundleNameRE.MatchString(name) || name == "." || name == ".." {
		return fmt.Errorf("invalid bundle name %q: lowercase alphanumeric, '.', '_', '-' (1-64 chars): %w", name, rootdomain.ErrValidation)
	}
	return nil
}

func cleanRelPath(rel string) (string, error) {
	p := strings.TrimSpace(rel)
	p = strings.TrimPrefix(p, "./")
	if p == "" || p == "." {
		return "", fmt.Errorf("bundle file path is required: %w", rootdomain.ErrValidation)
	}
	if strings.HasPrefix(p, "/") || strings.Contains(p, "\\") || strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("invalid relative path %q: %w", rel, rootdomain.ErrValidation)
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("path traversal rejected in %q: %w", rel, rootdomain.ErrValidation)
	}
	return cleaned, nil
}

func (s *Store) bundleDir(name string) (string, error) {
	if err := validateName(name); err != nil {
		return "", err
	}
	return filepath.Join(s.rootDir, name), nil
}

// List returns metadata for all staged bundles sorted by name.
func (s *Store) List() ([]BundleInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entries, err := os.ReadDir(s.rootDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []BundleInfo{}, nil
		}
		return nil, err
	}
	var out []BundleInfo
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if validateName(e.Name()) != nil {
			continue
		}
		info, err := inspectDir(e.Name(), filepath.Join(s.rootDir, e.Name()))
		if err != nil {
			continue
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Get returns metadata for one named bundle.
func (s *Store) Get(name string) (*BundleInfo, error) {
	dir, err := s.bundleDir(name)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	st, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("bundle %q: %w", name, rootdomain.ErrNotFound)
		}
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("bundle %q: %w", name, rootdomain.ErrNotFound)
	}
	info, err := inspectDir(name, dir)
	if err != nil {
		return nil, err
	}
	return &info, nil
}

// PutFile writes or replaces a single file inside bundle name atomically.
func (s *Store) PutFile(name, relPath string, mode os.FileMode, r io.Reader) (*BundleInfo, error) {
	dir, err := s.bundleDir(name)
	if err != nil {
		return nil, err
	}
	if relPath == "" {
		relPath = name
	}
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	mode = fileMode(rel, mode)

	data, err := readBounded(r, s.maxBytes)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.rootDir, 0o755); err != nil {
		return nil, err
	}
	dest := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".nexus-bundle-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanupTmp()
		return nil, err
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanupTmp()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		cleanupTmp()
		return nil, err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		_ = os.Remove(tmpName)
		return nil, err
	}
	info, err := inspectDir(name, dir)
	if err != nil {
		return nil, err
	}
	return &info, nil
}

// PutArchive extracts a .tar.gz or .tar archive safely into bundle name, replacing previous contents.
func (s *Store) PutArchive(name string, r io.Reader) (*BundleInfo, error) {
	dir, err := s.bundleDir(name)
	if err != nil {
		return nil, err
	}
	raw, err := readBounded(r, s.maxBytes)
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(s.rootDir, 0o755); err != nil {
		return nil, err
	}
	staging, err := os.MkdirTemp(s.rootDir, ".stage-"+name+"-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(staging) }()

	err = walkArchive(raw, s.maxBytes, func(rel string, hdr *tar.Header, content io.Reader) error {
		target := filepath.Join(staging, filepath.FromSlash(rel))
		if hdr.Typeflag == tar.TypeDir {
			return os.MkdirAll(target, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, archiveMode(hdr))
		if err != nil {
			return err
		}
		if _, err := io.CopyN(f, content, hdr.Size); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	})
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	backup := filepath.Join(s.rootDir, ".old-"+name+"-"+fmt.Sprintf("%d", time.Now().UnixNano()))
	hasOld := false
	if _, err := os.Stat(dir); err == nil {
		if err := os.Rename(dir, backup); err != nil {
			return nil, err
		}
		hasOld = true
	}
	if err := os.Rename(staging, dir); err != nil {
		if hasOld {
			_ = os.Rename(backup, dir)
		}
		return nil, err
	}
	if hasOld {
		_ = os.RemoveAll(backup)
	}
	info, err := inspectDir(name, dir)
	if err != nil {
		return nil, err
	}
	return &info, nil
}

// ExportArchive packs bundle name into a deterministic tar.gz stream written to w.
func (s *Store) ExportArchive(name string, w io.Writer) error {
	dir, err := s.bundleDir(name)
	if err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	st, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("bundle %q: %w", name, rootdomain.ErrNotFound)
		}
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("bundle %q: %w", name, rootdomain.ErrNotFound)
	}

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)

	var files []string
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return err
	}
	sort.Strings(files)

	for _, rel := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		fi, err := os.Stat(full)
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return err
		}
		hdr := &tar.Header{
			Name:    rel,
			Mode:    int64(fi.Mode() & 0o777),
			Size:    fi.Size(),
			ModTime: fi.ModTime().UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return err
		}
		f, err := os.Open(full)
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return err
		}
		_, copyErr := io.Copy(tw, f)
		_ = f.Close()
		if copyErr != nil {
			_ = tw.Close()
			_ = gz.Close()
			return copyErr
		}
	}

	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return err
	}
	return gz.Close()
}

// Delete removes bundle name from disk.
func (s *Store) Delete(name string) error {
	dir, err := s.bundleDir(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return fmt.Errorf("bundle %q: %w", name, rootdomain.ErrNotFound)
	}
	return os.RemoveAll(dir)
}

// fileMode is mode, or for 0 what the name suggests.
func fileMode(rel string, mode os.FileMode) os.FileMode {
	if mode != 0 {
		return mode
	}
	lower := strings.ToLower(rel)
	if strings.HasSuffix(lower, ".sh") || strings.HasSuffix(lower, ".py") || !strings.Contains(path.Base(rel), ".") {
		return 0o755
	}
	return 0o644
}

// archiveMode is the permission bits of an archive's file.
func archiveMode(hdr *tar.Header) os.FileMode {
	if mode := os.FileMode(hdr.Mode) & 0o777; mode != 0 {
		return mode
	}
	return 0o644
}

// walkArchive calls fn for each directory and regular file of a .tar.gz or .tar archive, by
// its checked relative path. Anything else, and more than maxBytes of files, is refused.
func walkArchive(raw []byte, maxBytes int64, fn func(rel string, hdr *tar.Header, content io.Reader) error) error {
	tr, gz, err := openTarReader(raw)
	if err != nil {
		return err
	}
	if gz != nil {
		defer func() { _ = gz.Close() }()
	}
	var total int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w: %w", err, rootdomain.ErrValidation)
		}
		trimmed := strings.TrimPrefix(hdr.Name, "./")
		if trimmed == "" || trimmed == "." {
			continue
		}
		rel, err := cleanRelPath(trimmed)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg, tar.TypeRegA:
			if total += hdr.Size; total > maxBytes {
				return fmt.Errorf("extracted bundle exceeds max size (%d bytes): %w", maxBytes, rootdomain.ErrValidation)
			}
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("symlinks/hardlinks not permitted in bundle (%s): %w", rel, rootdomain.ErrValidation)
		default:
			return fmt.Errorf("unsupported tar entry type %d for %s: %w", hdr.Typeflag, rel, rootdomain.ErrValidation)
		}
		if err := fn(rel, hdr, tr); err != nil {
			return err
		}
	}
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("bundle payload exceeds %d bytes: %w", maxBytes, rootdomain.ErrValidation)
	}
	return data, nil
}

func openTarReader(raw []byte) (*tar.Reader, *gzip.Reader, error) {
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid gzip bundle archive: %w: %w", err, rootdomain.ErrValidation)
		}
		return tar.NewReader(gz), gz, nil
	}
	return tar.NewReader(bytes.NewReader(raw)), nil, nil
}

func inspectDir(name, dir string) (BundleInfo, error) {
	var files []string
	var total int64
	var latest time.Time
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		total += fi.Size()
		if fi.ModTime().After(latest) {
			latest = fi.ModTime()
		}
		return nil
	})
	if err != nil {
		return BundleInfo{}, err
	}
	sort.Strings(files)

	h := sha256.New()
	for _, rel := range files {
		_, _ = fmt.Fprintf(h, "%s\x00", rel)
		f, err := os.Open(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return BundleInfo{}, err
		}
		_, _ = io.Copy(h, f)
		_ = f.Close()
	}
	if latest.IsZero() {
		latest = time.Now().UTC()
	}
	return BundleInfo{
		Name:      name,
		Path:      dir,
		Files:     files,
		SizeBytes: total,
		SHA256:    hex.EncodeToString(h.Sum(nil)),
		UpdatedAt: latest.UTC(),
	}, nil
}

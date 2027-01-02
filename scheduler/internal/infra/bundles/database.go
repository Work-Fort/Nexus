// SPDX-License-Identifier: Apache-2.0
package bundles

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sync"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/results"
)

// Database keeps bundles in the scheduler's database. They have no directory on the host.
type Database struct {
	mu       sync.RWMutex // a reader sees one version of a bundle from its list to its last byte
	blobs    domain.BlobStore
	maxBytes int64
}

var (
	_ domain.BundleStore = (*Store)(nil)
	_ domain.BundleStore = (*Database)(nil)
)

// NewDatabase returns a store over blobs with the byte budget of New (0 = 256 MiB).
func NewDatabase(blobs domain.BlobStore, maxBytes int64) *Database {
	if maxBytes <= 0 {
		maxBytes = defaultMaxBundleBytes
	}
	return &Database{blobs: blobs, maxBytes: maxBytes}
}

// Root implements domain.BundleStore: there is no directory.
func (*Database) Root() string { return "" }

// noBundle turns a missing tree into the store's own error.
func noBundle(name string, err error) error {
	if errors.Is(err, domain.ErrNotFound) {
		return fmt.Errorf("bundle %q: %w", name, rootdomain.ErrNotFound)
	}
	return err
}

// files lists the files of a bundle, and when it changed last.
func (d *Database) files(ctx context.Context, name string) ([]domain.BlobFile, time.Time, error) {
	all, err := d.blobs.BlobFiles(ctx, domain.BlobBundles, name)
	if err != nil {
		return nil, time.Time{}, noBundle(name, err)
	}
	var files []domain.BlobFile
	var latest time.Time
	for _, f := range all {
		if f.Kind == domain.OutputFile {
			files = append(files, f)
		}
		if f.Modified.After(latest) {
			latest = f.Modified
		}
	}
	return files, latest, nil
}

// inspect describes a bundle as inspectDir does for a directory.
func (d *Database) inspect(ctx context.Context, name string) (*BundleInfo, error) {
	files, latest, err := d.files(ctx, name)
	if err != nil {
		return nil, err
	}
	info := &BundleInfo{Name: name, UpdatedAt: latest}
	h := sha256.New()
	for _, f := range files {
		info.Files = append(info.Files, f.Path)
		info.SizeBytes += f.Blob.Size
		_, _ = fmt.Fprintf(h, "%s\x00", f.Path)
		if _, err := io.Copy(h, results.OpenBlob(ctx, d.blobs, f.Blob)); err != nil {
			return nil, fmt.Errorf("bundle %q: %s: %w", name, f.Path, err)
		}
	}
	info.SHA256 = hex.EncodeToString(h.Sum(nil))
	return info, nil
}

// List implements domain.BundleStore.
func (d *Database) List() ([]BundleInfo, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	ctx := context.Background()
	names, err := d.blobs.BlobOwners(ctx, domain.BlobBundles)
	if err != nil {
		return nil, err
	}
	out := make([]BundleInfo, 0, len(names))
	for _, name := range names {
		info, err := d.inspect(ctx, name)
		if err != nil {
			return nil, err
		}
		out = append(out, *info)
	}
	return out, nil
}

// Get implements domain.BundleStore.
func (d *Database) Get(name string) (*BundleInfo, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.inspect(context.Background(), name)
}

// clash refuses a path that is a file and a directory at once, as a file system does.
func clash(files map[string]domain.BlobFile, rel string) error {
	for p := range files {
		if p != rel && (domain.InDir(p, rel) || domain.InDir(rel, p)) {
			return fmt.Errorf("%q and %q cannot both be files of a bundle: %w", p, rel, rootdomain.ErrValidation)
		}
	}
	return nil
}

// PutFile implements domain.BundleStore.
func (d *Database) PutFile(name, relPath string, mode os.FileMode, r io.Reader) (*BundleInfo, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	if relPath == "" {
		relPath = name
	}
	rel, err := cleanRelPath(relPath)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	blob, err := d.blobs.WriteBlob(ctx, r, d.maxBytes)
	if errors.Is(err, domain.ErrBlobTooLarge) {
		return nil, fmt.Errorf("bundle payload exceeds %d bytes: %w", d.maxBytes, rootdomain.ErrValidation)
	}
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	old, _, err := d.files(ctx, name)
	if errors.Is(err, rootdomain.ErrNotFound) {
		err = nil
	}
	if err == nil {
		byPath := make(map[string]domain.BlobFile, len(old))
		for _, f := range old {
			byPath[f.Path] = f
		}
		err = clash(byPath, rel)
	}
	if err == nil {
		err = d.blobs.PutBlobFile(ctx, domain.BlobBundles, name, domain.BlobFile{Path: rel, Kind: domain.OutputFile,
			Mode: uint32(fileMode(rel, mode).Perm()), Blob: blob, Modified: time.Now()})
	}
	if err != nil {
		return nil, errors.Join(err, d.blobs.DropBlobs(ctx, blob.ID))
	}
	return d.inspect(ctx, name)
}

// PutArchive implements domain.BundleStore.
func (d *Database) PutArchive(name string, r io.Reader) (_ *BundleInfo, err error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	raw, err := readBounded(r, d.maxBytes)
	if err != nil {
		return nil, err
	}
	ctx, now := context.Background(), time.Now()
	files := map[string]domain.BlobFile{}
	var written []string
	defer func() {
		if err != nil {
			err = errors.Join(err, d.blobs.DropBlobs(ctx, written...))
		}
	}()
	err = walkArchive(raw, d.maxBytes, func(rel string, hdr *tar.Header, content io.Reader) error {
		if hdr.Typeflag == tar.TypeDir {
			return nil
		}
		blob, err := d.blobs.WriteBlob(ctx, content, hdr.Size)
		if err != nil {
			return err
		}
		written = append(written, blob.ID)
		files[rel] = domain.BlobFile{Path: rel, Kind: domain.OutputFile, Mode: uint32(archiveMode(hdr)), Blob: blob, Modified: now}
		return nil
	})
	if err != nil {
		return nil, err
	}
	tree := []domain.BlobFile{{Path: ".", Kind: domain.OutputDir, Mode: 0o755, Modified: now}}
	named := map[string]bool{}
	for rel, f := range files {
		for dir := path.Dir(rel); dir != "."; dir = path.Dir(dir) {
			if _, ok := files[dir]; ok {
				return nil, fmt.Errorf("%q and %q cannot both be files of a bundle: %w", dir, rel, rootdomain.ErrValidation)
			}
		}
		tree = append(tree, f)
		named[f.Blob.ID] = true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.blobs.ReplaceBlobFiles(ctx, domain.BlobBundles, name, tree); err != nil {
		return nil, err
	}
	for _, id := range written { // of a path the archive had twice
		if !named[id] {
			_ = d.blobs.DropBlobs(ctx, id)
		}
	}
	written = nil
	return d.inspect(ctx, name)
}

// ExportArchive implements domain.BundleStore.
func (d *Database) ExportArchive(name string, w io.Writer) error {
	if err := validateName(name); err != nil {
		return err
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	ctx := context.Background()
	files, _, err := d.files(ctx, name)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.Path, Mode: int64(f.Mode), Size: f.Blob.Size, ModTime: f.Modified}); err != nil {
			return err
		}
		if _, err := io.Copy(tw, results.OpenBlob(ctx, d.blobs, f.Blob)); err != nil {
			return err
		}
	}
	return errors.Join(tw.Close(), gz.Close())
}

// Delete implements domain.BundleStore.
func (d *Database) Delete(name string) error {
	if err := validateName(name); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	found, err := d.blobs.RemoveBlobFiles(context.Background(), domain.BlobBundles, name, ".")
	if err == nil && !found {
		err = fmt.Errorf("bundle %q: %w", name, rootdomain.ErrNotFound)
	}
	return err
}

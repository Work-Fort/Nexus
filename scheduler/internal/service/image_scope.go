// SPDX-License-Identifier: Apache-2.0
package service

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// What a caller whose image:import permission has an image_scope may do
// (README, "Limiting image imports"). The checks are here, so REST and MCP
// share them.

// imageAccess is the caller's access to image repositories. A call without a
// caller is the daemon's own, or comes from a daemon without authentication:
// nothing limits it.
func (s *Service) imageAccess(ctx context.Context) domain.ImageAccess {
	p, ok := rootdomain.PrincipalFromContext(ctx)
	if !ok || s.authPolicy == nil {
		return domain.Unlimited{}
	}
	return s.authPolicy().ImageAccess(p)
}

// mayLoadImage refuses a limited caller an image reference outside its repositories.
func (s *Service) mayLoadImage(ctx context.Context, ref string) error {
	a := s.imageAccess(ctx)
	if a.AllowsRef(ref) {
		return nil
	}
	return forbidden("your image:import permission is limited by an image_scope to these repositories: %s; %q is not one of them", a.Repositories(), ref)
}

// maxImageIndexBytes caps the size of index.json and manifest.json read from an archive.
const maxImageIndexBytes = 4 << 20

// spoolScopedImport copies a limited caller's archive to a temporary file,
// checks that every image it names is in an allowed repository, and returns
// the file rewound for the import. The caller closes and removes it.
func spoolScopedImport(a domain.ImageAccess, r io.Reader) (*os.File, error) {
	f, err := os.CreateTemp("", "nexus-image-import-*.tar")
	if err != nil {
		return nil, fmt.Errorf("spool image archive: %w", err)
	}
	fail := func(err error) (*os.File, error) {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	if _, err := io.Copy(f, r); err != nil {
		return fail(fmt.Errorf("read image archive: %w", err))
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	names, err := ArchiveImageNames(f)
	if err != nil {
		return fail(forbidden("your image:import permission is limited by an image_scope, and the archive's image names can't be checked: %v", err))
	}
	if len(names) == 0 {
		return fail(forbidden("your image:import permission is limited by an image_scope, and the archive names no image: give every image a full name (repository and tag)"))
	}
	for _, n := range names {
		if !a.AllowsRef(n) {
			return fail(forbidden("your image:import permission is limited by an image_scope to these repositories: %s; the archive names %q", a.Repositories(), n))
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	return f, nil
}

// ArchiveImageNames returns every image name an uncompressed OCI or Docker
// image archive gives: the io.containerd.image.name and
// org.opencontainers.image.ref.name annotations of index.json, and the
// RepoTags of manifest.json. An image without a name, or named only by a tag,
// is returned as its bare annotation so that a scope check refuses it.
func ArchiveImageNames(r io.Reader) ([]string, error) {
	tr := tar.NewReader(r)
	var names []string
	sawIndex := false
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar: %w", err)
		}
		name := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if name != "index.json" && name != "manifest.json" {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("%s is not a regular file", name)
		}
		raw, err := io.ReadAll(io.LimitReader(tr, maxImageIndexBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		if len(raw) > maxImageIndexBytes {
			return nil, fmt.Errorf("%s is too large", name)
		}
		sawIndex = true
		got, err := parseArchiveIndex(name, raw)
		if err != nil {
			return nil, err
		}
		names = append(names, got...)
	}
	if !sawIndex {
		return nil, errors.New("no index.json or manifest.json: not an uncompressed OCI or Docker image archive")
	}
	return names, nil
}

func parseArchiveIndex(name string, raw []byte) ([]string, error) {
	var names []string
	if name == "manifest.json" {
		var doc []struct {
			RepoTags []string `json:"RepoTags"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("decode manifest.json: %w", err)
		}
		for _, m := range doc {
			if len(m.RepoTags) == 0 {
				names = append(names, "") // an unnamed image: refused by a scope
			}
			names = append(names, m.RepoTags...)
		}
		return names, nil
	}
	var doc struct {
		Manifests []struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode index.json: %w", err)
	}
	for _, m := range doc.Manifests {
		img := m.Annotations["io.containerd.image.name"]
		ref := m.Annotations["org.opencontainers.image.ref.name"]
		if img == "" && ref == "" {
			names = append(names, "") // an unnamed image: refused by a scope
			continue
		}
		for _, n := range []string{img, ref} {
			if n != "" {
				names = append(names, n)
			}
		}
	}
	return names, nil
}

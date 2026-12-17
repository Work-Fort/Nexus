// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/charmbracelet/log"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/containerd/v2/core/images"
	"github.com/containerd/containerd/v2/pkg/archive/compression"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const (
	etcOSRelease    = "etc/os-release"
	usrLibOSRelease = "usr/lib/os-release"
	// maxOSReleaseSize bounds how much of an os-release file is read.
	maxOSReleaseSize = 64 << 10
)

// distroFallbacks maps package-manager paths to a distro ID, used when no
// layer carries a usable os-release. Order is precedence.
var distroFallbacks = []struct {
	path   string
	distro string
}{
	{"sbin/apk", "alpine"},
	{"usr/bin/apt", "ubuntu"},
	{"usr/bin/pacman", "arch"},
}

// DetectDistro returns the distro ID of an image. It pulls the image if
// needed and reads layer content directly from containerd's content store
// (no mounts). Each layer is decompressed at most once, and results are
// cached by the image's target digest.
func (r *Runtime) DetectDistro(ctx context.Context, image string) (string, error) {
	ctx = r.nsCtx(ctx)

	img, err := r.pullImage(ctx, image)
	if err != nil {
		return "", fmt.Errorf("pull image %s: %w", image, err)
	}

	target := img.Target()
	if distro, ok := r.cachedDistro(target.Digest); ok {
		return distro, nil
	}

	store := img.ContentStore()
	manifest, err := images.Manifest(ctx, store, target, platforms.Default())
	if err != nil {
		return "", fmt.Errorf("manifest: %w", err)
	}

	distro, err := detectDistroFromLayers(ctx, store, manifest.Layers)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		return "", fmt.Errorf("detect distro of image %s: %w", image, err)
	}
	r.storeDistro(target.Digest, distro)
	return distro, nil
}

func (r *Runtime) cachedDistro(d digest.Digest) (string, bool) {
	r.distroMu.RLock()
	defer r.distroMu.RUnlock()
	distro, ok := r.distroCache[d]
	return distro, ok
}

func (r *Runtime) storeDistro(d digest.Digest, distro string) {
	if d == "" || distro == "" {
		return
	}
	r.distroMu.Lock()
	defer r.distroMu.Unlock()
	if r.distroCache == nil {
		r.distroCache = make(map[digest.Digest]string)
	}
	r.distroCache[d] = distro
}

// errNoDistro is returned when no layer identifies the distro.
var errNoDistro = errors.New("unable to detect distro")

// detectDistroFromLayers scans layers bottom-up (base layer first), opening
// and decompressing each at most once. The first layer that yields an
// os-release ID wins. Package-manager hits are collected in the same pass
// and used only when no layer carries a usable os-release.
func detectDistroFromLayers(ctx context.Context, store content.Provider, layers []ocispec.Descriptor) (string, error) {
	hits := make(map[string]bool, len(distroFallbacks))
	for _, desc := range layers {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		distro, err := scanLayerBlob(ctx, store, desc, hits)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return "", ctxErr
			}
			// An unreadable layer shouldn't hide the distro in the others.
			log.Debug("distro detection: skip unreadable layer", "digest", desc.Digest, "err", err)
			continue
		}
		if distro != "" {
			return distro, nil
		}
	}
	for _, fb := range distroFallbacks {
		if hits[fb.path] {
			return fb.distro, nil
		}
	}
	return "", errNoDistro
}

func scanLayerBlob(ctx context.Context, store content.Provider, desc ocispec.Descriptor, hits map[string]bool) (string, error) {
	ra, err := store.ReaderAt(ctx, desc)
	if err != nil {
		return "", err
	}
	defer ra.Close()

	dr, err := compression.DecompressStream(content.NewReader(ra))
	if err != nil {
		return "", err
	}
	defer dr.Close()

	return scanLayerForDistro(ctx, dr, hits)
}

// scanLayerForDistro reads one uncompressed layer tar stream in a single
// pass. It returns the distro ID from the layer's os-release, following an
// etc/os-release symlink within the layer whichever order the link and its
// target appear in. Package-manager paths seen are recorded in hits.
func scanLayerForDistro(ctx context.Context, r io.Reader, hits map[string]bool) (string, error) {
	var (
		etcLink string            // normalized target of an etc/os-release symlink
		files   map[string]string // os-release candidates read in this layer
	)
	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		name := normalizeTarPath(hdr.Name)
		for _, fb := range distroFallbacks {
			if name == fb.path {
				hits[fb.path] = true
			}
		}
		switch hdr.Typeflag {
		case tar.TypeSymlink:
			if name == etcOSRelease {
				etcLink = resolveLink(name, hdr.Linkname)
			}
		case tar.TypeReg, tar.TypeRegA: //nolint:staticcheck // TypeRegA still appears in old layers.
			if name != etcOSRelease && name != usrLibOSRelease && path.Base(name) != "os-release" {
				continue
			}
			data, err := io.ReadAll(io.LimitReader(tr, maxOSReleaseSize))
			if err != nil {
				return "", err
			}
			if name == etcOSRelease {
				// A regular etc/os-release overrides everything else.
				if id := parseOSReleaseID(string(data)); id != "" {
					return id, nil
				}
				continue
			}
			if files == nil {
				files = make(map[string]string)
			}
			files[name] = string(data)
		}
	}
	if etcLink != "" {
		if id := parseOSReleaseID(files[etcLink]); id != "" {
			return id, nil
		}
	}
	return parseOSReleaseID(files[usrLibOSRelease]), nil
}

// normalizeTarPath strips the leading "./" or "/" tar paths may carry.
func normalizeTarPath(name string) string {
	name = strings.TrimPrefix(name, "./")
	return strings.TrimPrefix(name, "/")
}

// resolveLink resolves a symlink target relative to the link's directory,
// as a path within the image root.
func resolveLink(name, target string) string {
	if !path.IsAbs(target) {
		target = path.Join("/", path.Dir(name), target)
	}
	// Cleaning a rooted path clamps ".." at the image root.
	return strings.TrimPrefix(path.Clean(target), "/")
}

// parseOSReleaseID extracts the ID= field from os-release content.
func parseOSReleaseID(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ID=") {
			val := strings.TrimPrefix(line, "ID=")
			return strings.Trim(val, "\"'")
		}
	}
	return ""
}

// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/platforms"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// pinnedDigest is the digest an image reference pins ("name@sha256:..."), or "" for a tag.
func pinnedDigest(ref string) string {
	if _, d, ok := strings.Cut(ref, "@"); ok {
		return d
	}
	return ""
}

// resolveImageDigest returns the host-verified platform-specific manifest digest that the
// runtime starts for target: a manifest is itself; an index (read from the local content
// store, whose digests containerd verifies on write) yields the best manifest for the
// platform, which must be listed by that very index. ref's pin, when given, must be target.
func resolveImageDigest(ctx context.Context, cs content.Provider, ref string, target ocispec.Descriptor, match platforms.MatchComparer, config string) (string, error) {
	r := domain.ResolvedImage{PinnedDigest: pinnedDigest(ref), PinnedMediaType: target.MediaType, ConfigDigest: config}
	if r.PinnedDigest != "" && r.PinnedDigest != target.Digest.String() {
		return "", fmt.Errorf("%w: image %s resolved to %s", domain.ErrImageDigestUnverified, ref, target.Digest)
	}
	if r.PinnedDigest == "" {
		// A tag pins nothing; verify the index membership against the target the tag named.
		r.PinnedDigest = target.Digest.String()
	}
	switch {
	case domain.IsOCIManifestMediaType(target.MediaType):
		r.Started = domain.OCIDescriptor{Digest: target.Digest.String(), MediaType: target.MediaType}
	case domain.IsOCIIndexMediaType(target.MediaType):
		b, err := content.ReadBlob(ctx, cs, target)
		if err != nil {
			return "", fmt.Errorf("%w: read index %s: %v", domain.ErrImageDigestUnverified, target.Digest, err)
		}
		var idx ocispec.Index
		if err := json.Unmarshal(b, &idx); err != nil {
			return "", fmt.Errorf("%w: parse index %s: %v", domain.ErrImageDigestUnverified, target.Digest, err)
		}
		var best *ocispec.Descriptor
		for i := range idx.Manifests {
			m := idx.Manifests[i]
			r.IndexManifests = append(r.IndexManifests, domain.OCIDescriptor{Digest: m.Digest.String(), MediaType: m.MediaType})
			if m.Platform == nil || !match.Match(*m.Platform) {
				continue
			}
			if best == nil || match.Less(*m.Platform, *best.Platform) {
				best = &idx.Manifests[i]
			}
		}
		if best == nil {
			return "", fmt.Errorf("%w: index %s lists no manifest for this platform", domain.ErrImageDigestUnverified, target.Digest)
		}
		r.Started = domain.OCIDescriptor{Digest: best.Digest.String(), MediaType: best.MediaType}
	default:
		return "", fmt.Errorf("%w: image %s has media type %q", domain.ErrImageDigestUnverified, ref, target.MediaType)
	}
	return domain.VerifyResolvedImageDigest(r)
}

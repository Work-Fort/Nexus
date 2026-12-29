// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"fmt"
	"strings"
)

// ErrImageDigestUnverified: the platform-specific OCI manifest digest a sandbox was started from
// could not be verified, so the attempt cannot qualify.
var ErrImageDigestUnverified = errors.New("isolated sandbox: image digest not verified")

// ValidOCIDigest reports whether d is "sha256:" followed by 64 lowercase hex digits.
func ValidOCIDigest(d string) bool {
	h, ok := strings.CutPrefix(d, "sha256:")
	return ok && len(h) == 64 && strings.Trim(h, "0123456789abcdef") == ""
}

// OCI media types that are a platform-specific image manifest or a multi-platform index.
const (
	OCIMediaTypeImageManifest  = "application/vnd.oci.image.manifest.v1+json"
	OCIMediaTypeImageIndex     = "application/vnd.oci.image.index.v1+json"
	DockerMediaTypeManifest    = "application/vnd.docker.distribution.manifest.v2+json"
	DockerMediaTypeManifestLst = "application/vnd.docker.distribution.manifest.list.v2+json"
)

// IsOCIIndexMediaType reports whether a media type is a multi-platform index.
func IsOCIIndexMediaType(mt string) bool {
	return mt == OCIMediaTypeImageIndex || mt == DockerMediaTypeManifestLst
}

// IsOCIManifestMediaType reports whether a media type is a platform-specific image manifest.
func IsOCIManifestMediaType(mt string) bool {
	return mt == OCIMediaTypeImageManifest || mt == DockerMediaTypeManifest
}

// OCIDescriptor is one manifest the host resolved: its content digest (computed by the host
// over the bytes it fetched) and media type.
type OCIDescriptor struct {
	Digest    string
	MediaType string
}

// ResolvedImage is what the host observed when it started a sandbox: the digest the request
// pinned (empty when only a tag was given), the pinned object's media type, the platform
// manifest the runtime actually started, and, for an index pin, the manifests the pinned index
// lists.
type ResolvedImage struct {
	PinnedDigest    string
	PinnedMediaType string
	Started         OCIDescriptor
	IndexManifests  []OCIDescriptor
	// ConfigDigest is the started image's config (image ID); never a manifest digest.
	ConfigDigest string
}

// VerifyResolvedImageDigest returns the platform-specific OCI manifest digest that may be
// recorded as IsolationEvidence.resolved_image_digest, or ErrImageDigestUnverified. It never
// returns a mutable tag, the parent index digest or the config ID: the started object must be a
// platform manifest with a valid sha256 digest; a manifest pin must be exactly it; an index pin
// must list it.
func VerifyResolvedImageDigest(r ResolvedImage) (string, error) {
	fail := func(format string, args ...any) (string, error) {
		return "", fmt.Errorf("%w: %s", ErrImageDigestUnverified, fmt.Sprintf(format, args...))
	}
	d := r.Started.Digest
	switch {
	case d == "":
		return fail("no started manifest digest")
	case !ValidOCIDigest(d):
		return fail("started digest %q is not sha256:<64 lowercase hex>", d)
	case !IsOCIManifestMediaType(r.Started.MediaType):
		return fail("started object %s is a %q, not a platform-specific image manifest", d, r.Started.MediaType)
	case r.ConfigDigest != "" && d == r.ConfigDigest:
		return fail("started digest %s is the image config ID", d)
	}
	if r.PinnedDigest == "" {
		return d, nil
	}
	if !ValidOCIDigest(r.PinnedDigest) {
		return fail("pinned digest %q is not sha256:<64 lowercase hex>", r.PinnedDigest)
	}
	switch {
	case IsOCIIndexMediaType(r.PinnedMediaType):
		if d == r.PinnedDigest {
			return fail("started digest %s is the parent index", d)
		}
		for _, m := range r.IndexManifests {
			if m.Digest == d && IsOCIManifestMediaType(m.MediaType) {
				return d, nil
			}
		}
		return fail("started manifest %s is not listed by the pinned index %s", d, r.PinnedDigest)
	case IsOCIManifestMediaType(r.PinnedMediaType):
		if d != r.PinnedDigest {
			return fail("started manifest %s is not the pinned manifest %s", d, r.PinnedDigest)
		}
		return d, nil
	default:
		return fail("pinned object %s has unknown media type %q", r.PinnedDigest, r.PinnedMediaType)
	}
}

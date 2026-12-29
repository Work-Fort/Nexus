// SPDX-License-Identifier: Apache-2.0

package isolatedkata

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/platforms"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

type blobs map[digest.Digest][]byte

type blobReader struct{ *bytes.Reader }

func (blobReader) Close() error { return nil }

func (b blobs) ReaderAt(_ context.Context, d ocispec.Descriptor) (content.ReaderAt, error) {
	v, ok := b[d.Digest]
	if !ok {
		return nil, errors.New("not found")
	}
	return blobReader{bytes.NewReader(v)}, nil
}

func TestResolveImageDigest(t *testing.T) {
	ctx := context.Background()
	amd := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.Digest("sha256:" + strings.Repeat("a", 64)),
		Platform: &ocispec.Platform{OS: "linux", Architecture: "amd64"}}
	arm := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.Digest("sha256:" + strings.Repeat("b", 64)),
		Platform: &ocispec.Platform{OS: "linux", Architecture: "arm64"}}
	raw, _ := json.Marshal(ocispec.Index{MediaType: ocispec.MediaTypeImageIndex, Manifests: []ocispec.Descriptor{amd, arm}})
	idx := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageIndex, Digest: digest.FromBytes(raw), Size: int64(len(raw))}
	cs := blobs{idx.Digest: raw}
	amd64 := platforms.Only(platforms.MustParse("linux/amd64"))
	cfg := "sha256:" + strings.Repeat("e", 64)

	// Index pin: the platform manifest that the index lists, never the index digest itself.
	got, err := resolveImageDigest(ctx, cs, "registry.example/app@"+idx.Digest.String(), idx, amd64, cfg)
	if err != nil || got != amd.Digest.String() {
		t.Fatalf("index pin: %q %v", got, err)
	}
	if got, err := resolveImageDigest(ctx, cs, "registry.example/app@"+idx.Digest.String(), idx,
		platforms.Only(platforms.MustParse("linux/arm64")), cfg); err != nil || got != arm.Digest.String() {
		t.Fatalf("arm64: %q %v", got, err)
	}
	// Manifest pin: itself.
	if got, err := resolveImageDigest(ctx, cs, "registry.example/app@"+amd.Digest.String(), amd, amd64, cfg); err != nil || got != amd.Digest.String() {
		t.Fatalf("manifest pin: %q %v", got, err)
	}
	// A mutable tag records the platform manifest it resolved to, never the tag.
	if got, err := resolveImageDigest(ctx, cs, "registry.example/app:latest", idx, amd64, cfg); err != nil || got != amd.Digest.String() {
		t.Fatalf("tag: %q %v", got, err)
	}
	for name, c := range map[string]struct {
		ref    string
		target ocispec.Descriptor
		cs     blobs
		match  platforms.MatchComparer
		config string
	}{
		"pin is not the target": {"registry.example/app@" + arm.Digest.String(), amd, cs, amd64, cfg},
		"index unreadable":      {"registry.example/app@" + idx.Digest.String(), idx, blobs{}, amd64, cfg},
		"no manifest for arch":  {"registry.example/app@" + idx.Digest.String(), idx, cs, platforms.Only(platforms.MustParse("linux/riscv64")), cfg},
		"config ID as manifest": {"registry.example/app@" + amd.Digest.String(), amd, cs, amd64, amd.Digest.String()},
		"unknown media type":    {"registry.example/app", ocispec.Descriptor{MediaType: "text/plain", Digest: amd.Digest}, cs, amd64, cfg},
		"missing target digest": {"registry.example/app", ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest}, cs, amd64, cfg},
	} {
		if got, err := resolveImageDigest(ctx, c.cs, c.ref, c.target, c.match, c.config); err == nil || !errors.Is(err, domain.ErrImageDigestUnverified) || got != "" {
			t.Errorf("%s: want refusal, got %q %v", name, got, err)
		}
	}
}

// A sandbox whose runtime can't name the verified manifest digest never passes verification.
func TestVerifyFailsWithoutImageDigest(t *testing.T) {
	for _, d := range []string{"", "registry.example/app:latest", "sha256:" + strings.Repeat("A", 64)} {
		l, rt, _ := newTest(t, "qemu", passVerify)
		rt.digest = d
		sb, err := l.Launch(context.Background(), "job-1", "g-1", step, "tok123")
		if err != nil {
			t.Fatal(err)
		}
		ev, hv, err := sb.Verify(context.Background())
		if err == nil || hv != "" || !strings.Contains(ev, resultFailed) || strings.Contains(ev, "resolved_image_digest") {
			t.Errorf("digest %q: %q %q %v", d, ev, hv, err)
		}
		_ = sb.Kill(context.Background())
	}
	l, _, _ := newTest(t, "qemu", passVerify)
	sb, err := l.Launch(context.Background(), "job-1", "g-1", step, "tok123")
	if err != nil {
		t.Fatal(err)
	}
	ev, _, err := sb.Verify(context.Background())
	if err != nil || !strings.Contains(ev, `"resolved_image_digest":"`+testImageDigest+`"`) {
		t.Errorf("verified evidence lacks the digest: %s %v", ev, err)
	}
}

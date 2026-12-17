// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type tarEntry struct {
	name, link, body string
}

func file(name, body string) tarEntry    { return tarEntry{name: name, body: body} }
func symlink(name, link string) tarEntry { return tarEntry{name: name, link: link} }

// layerBlob builds a gzip-compressed tar layer.
func layerBlob(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: 0o644}
		if e.link != "" {
			hdr.Typeflag, hdr.Linkname = tar.TypeSymlink, e.link
		} else {
			hdr.Typeflag, hdr.Size = tar.TypeReg, int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type nopReaderAt struct{ *bytes.Reader }

func (nopReaderAt) Close() error { return nil }

// countingProvider is an in-memory content.Provider that counts how often
// each blob is opened.
type countingProvider struct {
	mu    sync.Mutex
	blobs map[digest.Digest][]byte
	opens map[digest.Digest]int
}

func newProvider(t *testing.T, layers ...[]byte) (*countingProvider, []ocispec.Descriptor) {
	t.Helper()
	p := &countingProvider{blobs: map[digest.Digest][]byte{}, opens: map[digest.Digest]int{}}
	var descs []ocispec.Descriptor
	for i, b := range layers {
		// Salt the digest with the index so identical layers stay distinct.
		d := digest.FromString(fmt.Sprintf("%d:%x", i, b))
		p.blobs[d] = b
		descs = append(descs, ocispec.Descriptor{
			MediaType: ocispec.MediaTypeImageLayerGzip,
			Digest:    d,
			Size:      int64(len(b)),
		})
	}
	return p, descs
}

func (p *countingProvider) ReaderAt(_ context.Context, desc ocispec.Descriptor) (content.ReaderAt, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.blobs[desc.Digest]
	if !ok {
		return nil, errors.New("not found")
	}
	p.opens[desc.Digest]++
	return nopReaderAt{bytes.NewReader(b)}, nil
}

func (p *countingProvider) openCount(d ocispec.Descriptor) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.opens[d.Digest]
}

const archRelease = "NAME=\"Arch Linux\"\nID=arch\n"

func TestDetectDistroSymlinkResolvedOnBaseLayer(t *testing.T) {
	for name, entries := range map[string][]tarEntry{
		"symlink before target": {
			symlink("etc/os-release", "../usr/lib/os-release"),
			file("usr/lib/os-release", "ID=debian\n"),
		},
		"target before symlink": {
			file("./usr/lib/os-release", "ID=debian\n"),
			symlink("./etc/os-release", "../usr/lib/os-release"),
		},
		"absolute symlink": {
			symlink("etc/os-release", "/usr/lib/os-release"),
			file("usr/lib/os-release", "ID=debian\n"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, layers := newProvider(t,
				layerBlob(t, entries...),
				layerBlob(t, file("etc/os-release", archRelease)),
			)
			got, err := detectDistroFromLayers(context.Background(), p, layers)
			if err != nil || got != "debian" {
				t.Fatalf("got %q, %v; want debian", got, err)
			}
			if n := p.openCount(layers[1]); n != 0 {
				t.Errorf("layer 1 opened %d times, want 0", n)
			}
		})
	}
}

func TestDetectDistroRegularFileOnBaseLayer(t *testing.T) {
	p, layers := newProvider(t,
		layerBlob(t, file("etc/os-release", "ID=\"fedora\"\n"), file("usr/lib/os-release", "ID=other\n")),
		layerBlob(t, file("etc/os-release", archRelease)),
	)
	got, err := detectDistroFromLayers(context.Background(), p, layers)
	if err != nil || got != "fedora" {
		t.Fatalf("got %q, %v; want fedora", got, err)
	}
	if n := p.openCount(layers[0]); n != 1 {
		t.Errorf("layer 0 opened %d times, want 1", n)
	}
	if n := p.openCount(layers[1]); n != 0 {
		t.Errorf("layer 1 opened %d times, want 0", n)
	}
}

func TestDetectDistroFallbackSinglePass(t *testing.T) {
	for _, tc := range []struct {
		name   string
		layers [][]tarEntry
		want   string
	}{
		{"pacman only", [][]tarEntry{{file("bin/sh", "")}, {file("usr/bin/pacman", "")}}, "arch"},
		{"apt only", [][]tarEntry{{file("usr/bin/apt", "")}, {file("bin/sh", "")}}, "ubuntu"},
		{"apk beats apt and pacman", [][]tarEntry{
			{file("usr/bin/pacman", "")},
			{file("usr/bin/apt", "")},
			{file("sbin/apk", "")},
		}, "alpine"},
		{"apt beats pacman", [][]tarEntry{{file("usr/bin/pacman", ""), file("usr/bin/apt", "")}}, "ubuntu"},
		{"os-release without ID", [][]tarEntry{{file("etc/os-release", "NAME=x\n"), file("sbin/apk", "")}}, "alpine"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var blobs [][]byte
			for _, l := range tc.layers {
				blobs = append(blobs, layerBlob(t, l...))
			}
			p, layers := newProvider(t, blobs...)
			got, err := detectDistroFromLayers(context.Background(), p, layers)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
			for i, l := range layers {
				if n := p.openCount(l); n != 1 {
					t.Errorf("layer %d opened %d times, want 1", i, n)
				}
			}
		})
	}
}

func TestDetectDistroNothingFound(t *testing.T) {
	p, layers := newProvider(t, layerBlob(t, file("bin/sh", "")))
	if _, err := detectDistroFromLayers(context.Background(), p, layers); !errors.Is(err, errNoDistro) {
		t.Fatalf("err = %v, want errNoDistro", err)
	}
}

func TestDetectDistroContextCancelled(t *testing.T) {
	p, layers := newProvider(t, layerBlob(t, file("etc/os-release", archRelease)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := detectDistroFromLayers(ctx, p, layers); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if n := p.openCount(layers[0]); n != 0 {
		t.Errorf("layer opened %d times after cancel, want 0", n)
	}
	if _, err := scanLayerForDistro(ctx, bytes.NewReader(nil), map[string]bool{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("scanLayerForDistro err = %v, want context.Canceled", err)
	}
}

func TestDetectDistroBoundedRead(t *testing.T) {
	big := "ID=arch\n" + string(bytes.Repeat([]byte("x"), maxOSReleaseSize*2))
	got, err := scanLayerForDistro(context.Background(),
		gunzip(t, layerBlob(t, file("etc/os-release", big))), map[string]bool{})
	if err != nil || got != "arch" {
		t.Fatalf("got %q, %v; want arch", got, err)
	}
}

func gunzip(t *testing.T, b []byte) io.Reader {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

func TestDistroCacheByDigest(t *testing.T) {
	p, layers := newProvider(t, layerBlob(t, file("etc/os-release", archRelease)))
	r := &Runtime{}
	img := digest.FromString("image")

	detect := func() string {
		if d, ok := r.cachedDistro(img); ok {
			return d
		}
		d, err := detectDistroFromLayers(context.Background(), p, layers)
		if err != nil {
			t.Fatal(err)
		}
		r.storeDistro(img, d)
		return d
	}
	for i := 0; i < 3; i++ {
		if got := detect(); got != "arch" {
			t.Fatalf("call %d: got %q", i, got)
		}
	}
	if n := p.openCount(layers[0]); n != 1 {
		t.Errorf("layer opened %d times over 3 calls, want 1", n)
	}

	r.storeDistro(digest.FromString("empty"), "")
	if _, ok := r.cachedDistro(digest.FromString("empty")); ok {
		t.Error("empty detection was cached")
	}
}

func TestResolveLink(t *testing.T) {
	for _, tc := range []struct{ target, want string }{
		{"../usr/lib/os-release", "usr/lib/os-release"},
		{"/usr/lib/os-release", "usr/lib/os-release"},
		{"os-release.d/x", "etc/os-release.d/x"},
		{"../../../usr/lib/os-release", "usr/lib/os-release"},
	} {
		if got := resolveLink("etc/os-release", tc.target); got != tc.want {
			t.Errorf("resolveLink(%q) = %q, want %q", tc.target, got, tc.want)
		}
	}
}

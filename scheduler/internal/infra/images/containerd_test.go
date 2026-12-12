// SPDX-License-Identifier: Apache-2.0

package images

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	ctrd "github.com/Work-Fort/Nexus/internal/infra/containerd"
)

type fakeContainerdRuntime struct {
	records map[string]ctrd.ImageRecord
	export  []byte
}

func (f *fakeContainerdRuntime) ListImages(context.Context) ([]ctrd.ImageRecord, error) {
	var out []ctrd.ImageRecord
	for _, r := range f.records {
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeContainerdRuntime) InspectImage(_ context.Context, ref string) (ctrd.ImageRecord, bool, error) {
	rec, ok := f.records[ref]
	return rec, ok, nil
}

func (f *fakeContainerdRuntime) PullImage(_ context.Context, ref string) (ctrd.ImageRecord, error) {
	if ref == "localhost/missing:v1" {
		return ctrd.ImageRecord{}, rootdomain.ErrValidation
	}
	rec := ctrd.ImageRecord{
		Ref:       ref,
		ID:        "sha256:pulled123",
		SizeBytes: 1234,
		CreatedAt: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
	}
	f.records[ref] = rec
	return rec, nil
}

func (f *fakeContainerdRuntime) ExportImage(_ context.Context, ref string, w io.Writer) error {
	if _, ok := f.records[ref]; !ok {
		return rootdomain.ErrNotFound
	}
	_, err := w.Write(f.export)
	return err
}

func (f *fakeContainerdRuntime) ImportImage(_ context.Context, r io.Reader) (string, error) {
	b, _ := io.ReadAll(r)
	ref := string(b)
	f.records[ref] = ctrd.ImageRecord{
		Ref:       ref,
		ID:        "sha256:imported456",
		SizeBytes: 456,
		CreatedAt: time.Date(2026, 12, 12, 10, 1, 0, 0, time.UTC),
	}
	return ref, nil
}

func TestContainerdImageManager(t *testing.T) {
	ctx := context.Background()
	rt := &fakeContainerdRuntime{
		records: map[string]ctrd.ImageRecord{},
		export:  []byte("oci-tar-bytes"),
	}
	mgr := NewContainerd(rt)

	// Empty store returns empty non-nil slice.
	empty, err := mgr.ListImages(ctx)
	if err != nil {
		t.Fatalf("ListImages empty: %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("ListImages empty = %#v, want empty non-nil slice", empty)
	}

	// Validation errors are enforced.
	if _, err := mgr.PullImage(ctx, "--bad"); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("PullImage invalid = %v, want ErrValidation", err)
	}
	if _, err := mgr.PullImage(ctx, "localhost/missing:v1"); !errors.Is(err, rootdomain.ErrValidation) {
		t.Fatalf("PullImage localhost missing = %v, want ErrValidation", err)
	}

	// Pull -> Inspect -> List -> Export -> Import.
	pulled, err := mgr.PullImage(ctx, "ghcr.io/example/runtime:1.0")
	if err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	if pulled.Ref != "ghcr.io/example/runtime:1.0" || pulled.ID != "sha256:pulled123" || pulled.Source != "registry" {
		t.Fatalf("PullImage unexpected: %+v", pulled)
	}

	info, ok, err := mgr.InspectImage(ctx, "ghcr.io/example/runtime:1.0")
	if err != nil || !ok || info.ID != "sha256:pulled123" || info.SizeBytes != 1234 {
		t.Fatalf("InspectImage = (%+v, %v, %v)", info, ok, err)
	}

	list, err := mgr.ListImages(ctx)
	if err != nil || len(list) != 1 || list[0].Ref != "ghcr.io/example/runtime:1.0" {
		t.Fatalf("ListImages = (%+v, %v)", list, err)
	}

	var buf bytes.Buffer
	if err := mgr.ExportImage(ctx, "ghcr.io/example/runtime:1.0", &buf); err != nil {
		t.Fatalf("ExportImage: %v", err)
	}
	if buf.String() != "oci-tar-bytes" {
		t.Fatalf("ExportImage wrote %q", buf.String())
	}
	if err := mgr.ExportImage(ctx, "ghcr.io/example/absent:1.0", &buf); !errors.Is(err, rootdomain.ErrNotFound) {
		t.Fatalf("ExportImage absent = %v, want ErrNotFound", err)
	}

	imported, err := mgr.ImportImage(ctx, bytes.NewBufferString("localhost/imported:v2"))
	if err != nil {
		t.Fatalf("ImportImage: %v", err)
	}
	if imported.Ref != "localhost/imported:v2" || imported.ID != "sha256:imported456" || imported.Source != "import" {
		t.Fatalf("ImportImage unexpected: %+v", imported)
	}
}

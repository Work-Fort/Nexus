// SPDX-License-Identifier: Apache-2.0

package images

import (
	"context"
	"io"
	"time"

	ctrd "github.com/Work-Fort/Nexus/internal/infra/containerd"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

type containerdImageRuntime interface {
	ListImages(ctx context.Context) ([]ctrd.ImageRecord, error)
	InspectImage(ctx context.Context, ref string) (ctrd.ImageRecord, bool, error)
	PullImage(ctx context.Context, ref string) (ctrd.ImageRecord, error)
	ExportImage(ctx context.Context, imageRef string, w io.Writer) error
	ImportImage(ctx context.Context, reader io.Reader) (string, error)
}

var _ containerdImageRuntime = (*ctrd.Runtime)(nil)

// Containerd implements domain.ImageManager against the daemon's containerd namespace.
type Containerd struct {
	rt containerdImageRuntime
}

var _ domain.ImageManager = (*Containerd)(nil)

// NewContainerd returns a containerd-backed image manager sharing rt's namespace.
func NewContainerd(rt containerdImageRuntime) *Containerd {
	return &Containerd{rt: rt}
}

func toDomainImageInfo(rec ctrd.ImageRecord) domain.ImageInfo {
	var createdAt string
	if !rec.CreatedAt.IsZero() {
		createdAt = rec.CreatedAt.UTC().Format(time.RFC3339)
	}
	return domain.ImageInfo{
		Ref:       rec.Ref,
		ID:        rec.ID,
		SizeBytes: rec.SizeBytes,
		CreatedAt: createdAt,
	}
}

// ListImages lists container images present in containerd's configured namespace.
func (c *Containerd) ListImages(ctx context.Context) ([]domain.ImageInfo, error) {
	recs, err := c.rt.ListImages(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.ImageInfo, 0, len(recs))
	for _, rec := range recs {
		out = append(out, toDomainImageInfo(rec))
	}
	return out, nil
}

// InspectImage checks whether ref exists in containerd's configured namespace.
func (c *Containerd) InspectImage(ctx context.Context, ref string) (domain.ImageInfo, bool, error) {
	if err := domain.ValidateImageRef(ref); err != nil {
		return domain.ImageInfo{}, false, err
	}
	rec, ok, err := c.rt.InspectImage(ctx, ref)
	if err != nil || !ok {
		return domain.ImageInfo{}, ok, err
	}
	return toDomainImageInfo(rec), true, nil
}

// PullImage pulls ref into containerd's configured namespace.
func (c *Containerd) PullImage(ctx context.Context, ref string) (domain.ImagePullResult, error) {
	if err := domain.ValidateImageRef(ref); err != nil {
		return domain.ImagePullResult{}, err
	}
	rec, err := c.rt.PullImage(ctx, ref)
	if err != nil {
		return domain.ImagePullResult{}, err
	}
	return domain.ImagePullResult{
		Ref:      rec.Ref,
		ID:       rec.ID,
		Source:   "registry",
		PulledAt: time.Now().UTC(),
	}, nil
}

// ExportImage writes ref as an OCI tar archive stream from containerd.
func (c *Containerd) ExportImage(ctx context.Context, ref string, w io.Writer) error {
	if err := domain.ValidateImageRef(ref); err != nil {
		return err
	}
	return c.rt.ExportImage(ctx, ref, w)
}

// ImportImage loads an OCI/Docker archive stream into containerd's namespace.
func (c *Containerd) ImportImage(ctx context.Context, r io.Reader) (domain.ImagePullResult, error) {
	ref, err := c.rt.ImportImage(ctx, r)
	if err != nil {
		return domain.ImagePullResult{}, err
	}
	var id string
	if rec, ok, err := c.rt.InspectImage(ctx, ref); err == nil && ok {
		id = rec.ID
	}
	return domain.ImagePullResult{
		Ref:      ref,
		ID:       id,
		Source:   "import",
		PulledAt: time.Now().UTC(),
	}, nil
}

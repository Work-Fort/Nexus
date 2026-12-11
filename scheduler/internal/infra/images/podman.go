// SPDX-License-Identifier: Apache-2.0

// Package images manages container images in the host's Podman store for Nexus
// without exposing raw container CLI access to unprivileged callers.
package images

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Podman implements domain.ImageManager by invoking the podman CLI directly.
type Podman struct {
	Binary string
}

var _ domain.ImageManager = (*Podman)(nil)

// NewPodman returns a Podman-backed image manager. When binary is empty, "podman" is used.
func NewPodman(binary string) *Podman {
	if binary == "" {
		binary = "podman"
	}
	return &Podman{Binary: binary}
}

func (p *Podman) bin() string {
	if p.Binary == "" {
		return "podman"
	}
	return p.Binary
}

type podmanImageRow struct {
	ID        string   `json:"Id"`
	Names     []string `json:"Names"`
	RepoTags  []string `json:"RepoTags"`
	Size      int64    `json:"Size"`
	CreatedAt string   `json:"CreatedAt"`
}

// ListImages returns images present in the local Podman image store.
func (p *Podman) ListImages(ctx context.Context) ([]domain.ImageInfo, error) {
	cmd := exec.CommandContext(ctx, p.bin(), "images", "--format", "json")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("podman images: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	trimmed := bytes.TrimSpace(stdout.Bytes())
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []domain.ImageInfo{}, nil
	}
	var rows []podmanImageRow
	if err := json.Unmarshal(trimmed, &rows); err != nil {
		return nil, fmt.Errorf("parse podman images output: %w", err)
	}
	out := make([]domain.ImageInfo, 0, len(rows))
	for _, r := range rows {
		ref := firstNonEmpty(r.Names, r.RepoTags)
		if ref == "" {
			ref = r.ID
		}
		out = append(out, domain.ImageInfo{
			Ref:       ref,
			ID:        r.ID,
			SizeBytes: r.Size,
			CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

func firstNonEmpty(lists ...[]string) string {
	for _, list := range lists {
		for _, item := range list {
			if item != "" && item != "<none>:<none>" {
				return item
			}
		}
	}
	return ""
}

// InspectImage checks whether ref exists locally and returns its metadata.
func (p *Podman) InspectImage(ctx context.Context, ref string) (domain.ImageInfo, bool, error) {
	if err := domain.ValidateImageRef(ref); err != nil {
		return domain.ImageInfo{}, false, err
	}
	cmd := exec.CommandContext(ctx, p.bin(), "image", "inspect", "--format", "json", ref)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.ToLower(stderr.String() + " " + stdout.String())
		if strings.Contains(msg, "no such image") || strings.Contains(msg, "image not known") || strings.Contains(msg, "not found") {
			return domain.ImageInfo{}, false, nil
		}
		return domain.ImageInfo{}, false, fmt.Errorf("podman image inspect %s: %w (%s)", ref, err, strings.TrimSpace(stderr.String()))
	}
	var rows []struct {
		ID       string   `json:"Id"`
		RepoTags []string `json:"RepoTags"`
		Size     int64    `json:"Size"`
		Created  string   `json:"Created"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &rows); err != nil {
		return domain.ImageInfo{}, false, fmt.Errorf("parse podman inspect output: %w", err)
	}
	if len(rows) == 0 {
		return domain.ImageInfo{}, false, nil
	}
	resolved := ref
	if tag := firstNonEmpty(rows[0].RepoTags); tag != "" {
		resolved = tag
	}
	return domain.ImageInfo{
		Ref:       resolved,
		ID:        rows[0].ID,
		SizeBytes: rows[0].Size,
		CreatedAt: rows[0].Created,
	}, true, nil
}

// PullImage fetches ref from its registry via `podman pull --quiet`.
func (p *Podman) PullImage(ctx context.Context, ref string) (domain.ImagePullResult, error) {
	if err := domain.ValidateImageRef(ref); err != nil {
		return domain.ImagePullResult{}, err
	}
	cmd := exec.CommandContext(ctx, p.bin(), "pull", "--quiet", ref)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return domain.ImagePullResult{}, fmt.Errorf("podman pull %s: %w (%s)", ref, err, strings.TrimSpace(stderr.String()))
	}
	id := strings.TrimSpace(stdout.String())
	if info, ok, err := p.InspectImage(ctx, ref); err == nil && ok && info.ID != "" {
		id = info.ID
	}
	return domain.ImagePullResult{
		Ref:      ref,
		ID:       id,
		Source:   "registry",
		PulledAt: time.Now().UTC(),
	}, nil
}

// ExportImage streams an oci-archive tarball of ref to w without intermediate temp files.
func (p *Podman) ExportImage(ctx context.Context, ref string, w io.Writer) error {
	info, ok, err := p.InspectImage(ctx, ref)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("image %q not present locally: %w", ref, domain.ErrNotFound)
	}
	_ = info
	cmd := exec.CommandContext(ctx, p.bin(), "save", "--format", "oci-archive", ref)
	cmd.Stdout = w
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("podman save %s: %w (%s)", ref, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ImportImage loads an OCI/Docker archive stream from r into the local Podman store.
func (p *Podman) ImportImage(ctx context.Context, r io.Reader) (domain.ImagePullResult, error) {
	cmd := exec.CommandContext(ctx, p.bin(), "load")
	cmd.Stdin = r
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return domain.ImagePullResult{}, fmt.Errorf("podman load: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	ref, loadedID := parsePodmanLoadOutput(stdout.String())
	if loadedID == "" && ref != "" {
		if info, ok, err := p.InspectImage(ctx, ref); err == nil && ok {
			loadedID = info.ID
		}
	}
	if ref == "" && loadedID == "" {
		return domain.ImagePullResult{}, errors.New("podman load succeeded without returning an image reference or ID")
	}
	return domain.ImagePullResult{
		Ref:      ref,
		ID:       loadedID,
		Source:   "import",
		PulledAt: time.Now().UTC(),
	}, nil
}

func parsePodmanLoadOutput(out string) (ref, id string) {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Loaded image: "):
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "Loaded image: "))
			if ref == "" {
				ref = val
			}
		case strings.HasPrefix(trimmed, "Loaded image(s): "):
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "Loaded image(s): "))
			parts := strings.Split(val, ",")
			if len(parts) > 0 && ref == "" {
				ref = strings.TrimSpace(parts[0])
			}
		case strings.HasPrefix(trimmed, "Loaded image ID: "):
			id = strings.TrimSpace(strings.TrimPrefix(trimmed, "Loaded image ID: "))
		}
	}
	return ref, id
}

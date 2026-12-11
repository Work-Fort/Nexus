// SPDX-License-Identifier: Apache-2.0
package domain

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

// ImageInfo describes a container image present in the host runtime's image store.
type ImageInfo struct {
	Ref       string `json:"ref"`
	ID        string `json:"id"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
}

// ImagePullResult summarizes a completed registry pull, peer sync, or tarball import.
type ImagePullResult struct {
	Ref      string    `json:"ref"`
	ID       string    `json:"id,omitempty"`
	Source   string    `json:"source"`
	PulledAt time.Time `json:"pulled_at"`
}

// ImageTask tracks an asynchronous image pull or peer-to-peer image sync operation.
type ImageTask struct {
	ID         string           `json:"id"`
	Op         string           `json:"op"` // "pull" or "sync"
	Ref        string           `json:"ref"`
	Peer       string           `json:"peer,omitempty"`
	Link       string           `json:"link,omitempty"`
	Status     string           `json:"status"` // "running", "done", "failed"
	Result     *ImagePullResult `json:"result,omitempty"`
	Error      string           `json:"error,omitempty"`
	StartedAt  time.Time        `json:"started_at"`
	FinishedAt *time.Time       `json:"finished_at,omitempty"`
}

var containerImageRefRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$`)

// ValidateImageRef checks that a container image reference is a safe, well-formed
// registry/repository reference with no shell metacharacters, flag prefixes, or traversal.
func ValidateImageRef(ref string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return fmt.Errorf("image reference is required: %w", rootdomain.ErrValidation)
	}
	if len(trimmed) > 256 || trimmed != ref {
		return fmt.Errorf("image reference %q has invalid length or surrounding whitespace: %w", ref, rootdomain.ErrValidation)
	}
	if strings.HasPrefix(ref, "-") || strings.Contains(ref, "..") || !containerImageRefRE.MatchString(ref) {
		return fmt.Errorf("invalid image reference %q: %w", ref, rootdomain.ErrValidation)
	}
	return nil
}

// ImageManager lists, pulls, exports, and imports container images on the host runtime.
type ImageManager interface {
	ListImages(ctx context.Context) ([]ImageInfo, error)
	InspectImage(ctx context.Context, ref string) (ImageInfo, bool, error)
	PullImage(ctx context.Context, ref string) (ImagePullResult, error)
	ExportImage(ctx context.Context, ref string, w io.Writer) error
	ImportImage(ctx context.Context, r io.Reader) (ImagePullResult, error)
}

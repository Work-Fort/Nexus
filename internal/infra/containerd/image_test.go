// SPDX-License-Identifier: Apache-2.0

package containerd

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/containerd/errdefs"

	"github.com/Work-Fort/Nexus/internal/domain"
)

func TestClassifyPullError(t *testing.T) {
	if err := classifyPullError("nexus", "docker.io/library/alpine:latest", nil); err != nil {
		t.Fatalf("nil err returned %v", err)
	}

	validationCases := []struct {
		name  string
		image string
		err   error
	}{
		{
			name:  "localhost ref with connection refused",
			image: "localhost/ubuntu-24.04:pinned",
			err:   errors.New(`Head "http://localhost/v2/ubuntu-24.04/manifests/pinned": dial tcp 127.0.0.1:80: connect: connection refused`),
		},
		{
			name:  "errdefs not found",
			image: "ghcr.io/example/missing:v1",
			err:   fmt.Errorf("resolve: %w", errdefs.ErrNotFound),
		},
		{
			name:  "manifest unknown",
			image: "ghcr.io/example/app:badtag",
			err:   errors.New("manifest unknown"),
		},
		{
			name:  "unauthorized 401",
			image: "ghcr.io/private/image:v1",
			err:   errors.New("unexpected status from HEAD request: 401 Unauthorized"),
		},
	}

	for _, tc := range validationCases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyPullError("nexus", tc.image, tc.err)
			if !errors.Is(got, domain.ErrValidation) {
				t.Fatalf("classifyPullError(%q) = %v, want ErrValidation", tc.image, got)
			}
			if !strings.Contains(got.Error(), `"nexus"`) {
				t.Errorf("error missing containerd namespace context: %v", got)
			}
		})
	}

	transient := classifyPullError("nexus", "ghcr.io/example/app:v1", errors.New("dial tcp: i/o timeout"))
	if !errors.Is(transient, domain.ErrUnavailable) {
		t.Fatalf("transient pull err = %v, want ErrUnavailable", transient)
	}
}

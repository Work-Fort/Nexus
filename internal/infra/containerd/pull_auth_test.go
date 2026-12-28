// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"testing"

	"github.com/containerd/containerd/v2/client"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/registryauth"
)

type cachedImage struct {
	client.Image
	target digest.Digest
}

func (c cachedImage) Target() ocispec.Descriptor { return ocispec.Descriptor{Digest: c.target} }

func TestAuthorizeCachedImage(t *testing.T) {
	a, err := registryauth.New(registryauth.Config{TrustedOrigins: []string{"factory.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	cached := digest.FromString("v1")
	img := cachedImage{target: cached}

	t.Run("public registry is not re-checked", func(t *testing.T) {
		r := &Runtime{registry: a, authorizePull: func(context.Context, string) (digest.Digest, error) {
			t.Fatal("public image re-authorized")
			return "", nil
		}}
		ok, err := r.authorizeCached(context.Background(), "docker.io/library/valkey:8", img)
		if err != nil || !ok {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
	})

	t.Run("no registry auth keeps the fast path", func(t *testing.T) {
		r := &Runtime{}
		ok, err := r.authorizeCached(context.Background(), "factory.example.com/p/app:1", img)
		if err != nil || !ok {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
	})

	t.Run("denied caller cannot reuse a warm private image", func(t *testing.T) {
		r := &Runtime{registry: a, authorizePull: func(context.Context, string) (digest.Digest, error) {
			return "", errors.New("unexpected status: 403 Forbidden")
		}}
		ok, err := r.authorizeCached(context.Background(), "factory.example.com/p/app:1", img)
		if ok || !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
	})

	t.Run("authorized same digest reuses cache", func(t *testing.T) {
		calls := 0
		r := &Runtime{registry: a, authorizePull: func(_ context.Context, ref string) (digest.Digest, error) {
			calls++
			return cached, nil
		}}
		ok, err := r.authorizeCached(context.Background(), "factory.example.com/p/app:1", img)
		if err != nil || !ok || calls != 1 {
			t.Fatalf("ok=%v err=%v calls=%d", ok, err, calls)
		}
	})

	t.Run("moved tag falls through to a pull", func(t *testing.T) {
		r := &Runtime{registry: a, authorizePull: func(context.Context, string) (digest.Digest, error) {
			return digest.FromString("v2"), nil
		}}
		ok, err := r.authorizeCached(context.Background(), "factory.example.com/p/app:1", img)
		if err != nil || ok {
			t.Fatalf("ok=%v err=%v", ok, err)
		}
	})
}

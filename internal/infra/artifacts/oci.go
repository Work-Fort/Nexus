// SPDX-License-Identifier: Apache-2.0

// Package artifacts pushes and pulls build output artifacts via oras.land/oras-go/v2.
package artifacts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content/memory"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"

	"github.com/Work-Fort/Nexus/internal/infra/registryauth"
)

const defaultArtifactType = "application/vnd.nexus.artifact.v1"

// ArtifactFile represents a named build output stored in or pulled from an OCI artifact manifest.
type ArtifactFile = rootdomain.ArtifactFile

// OCIArtifactClient pushes and pulls OCI artifacts using oras.land/oras-go/v2.
type OCIArtifactClient struct {
	BaseURL   string
	HTTP      *http.Client
	PlainHTTP *bool
	// Auth, when set, supplies the CA trust bundle, the origin-pinned
	// credential/mTLS transport (signed blob redirects go through a
	// credential-free storage transport) and the registry credentials.
	// It replaces HTTP.
	Auth *registryauth.Auth
}

func (c *OCIArtifactClient) remoteRepo(repo string) (*remote.Repository, error) {
	u, err := url.Parse(strings.TrimSuffix(c.BaseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("parse registry base url %q: %w", c.BaseURL, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("registry base url %q missing host", c.BaseURL)
	}
	ref := u.Host + "/" + strings.TrimPrefix(repo, "/")
	r, err := remote.NewRepository(ref)
	if err != nil {
		return nil, err
	}
	if c.PlainHTTP != nil {
		r.PlainHTTP = *c.PlainHTTP
	} else {
		r.PlainHTTP = u.Scheme == "http"
	}
	httpClient := c.HTTP
	ac := &auth.Client{}
	if c.Auth != nil && !c.Auth.TrustedHost(u.Host) {
		// A registry not trusted with credentials (a public registry) is
		// reached anonymously: no credentials, no client certificate, and
		// only an anonymous Bearer token from its token realm.
		httpClient = c.Auth.AnonymousHTTPClient()
	} else if c.Auth != nil {
		httpClient = c.Auth.HTTPClient()
		a := c.Auth
		ac.Credential = func(_ context.Context, hostport string) (auth.Credential, error) {
			user, pass, err := a.Credentials(hostport)
			if err != nil {
				return auth.EmptyCredential, err
			}
			if user == "" {
				return auth.Credential{RefreshToken: pass}, nil
			}
			return auth.Credential{Username: user, Password: pass}, nil
		}
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	ac.Client = httpClient
	r.Client = ac
	return r, nil
}

// Push uploads artifact blobs and publishes an OCI 1.1 artifact manifest at tag via ORAS,
// returning the manifest digest (`sha256:...`).
func (c *OCIArtifactClient) Push(ctx context.Context, repoName, tag string, files []ArtifactFile) (string, error) {
	remoteRepo, err := c.remoteRepo(repoName)
	if err != nil {
		return "", err
	}
	mem := memory.New()

	layers := make([]ocispec.Descriptor, 0, len(files))
	for _, f := range files {
		mt := f.MediaType
		if mt == "" {
			mt = "application/octet-stream"
		}
		desc := ocispec.Descriptor{
			MediaType: mt,
			Digest:    digest.FromBytes(f.Data),
			Size:      int64(len(f.Data)),
			Annotations: map[string]string{
				ocispec.AnnotationTitle: f.Name,
			},
		}
		if err := mem.Push(ctx, desc, bytes.NewReader(f.Data)); err != nil {
			return "", fmt.Errorf("stage blob %s: %w", f.Name, err)
		}
		layers = append(layers, desc)
	}

	manifestDesc, err := oras.PackManifest(ctx, mem, oras.PackManifestVersion1_1, defaultArtifactType, oras.PackManifestOptions{
		Layers: layers,
	})
	if err != nil {
		return "", fmt.Errorf("pack oci manifest: %w", err)
	}
	if err := mem.Tag(ctx, manifestDesc, tag); err != nil {
		return "", fmt.Errorf("tag local manifest %s: %w", tag, err)
	}

	if _, err := oras.Copy(ctx, mem, tag, remoteRepo, tag, oras.DefaultCopyOptions); err != nil {
		return "", fmt.Errorf("push artifact %s:%s: %w", repoName, tag, err)
	}
	return manifestDesc.Digest.String(), nil
}

// Pull copies an OCI artifact manifest (by tag or digest) and all layer blobs through ORAS
// (verifying digests while streaming) and returns the extracted ArtifactFiles.
func (c *OCIArtifactClient) Pull(ctx context.Context, repoName, ref string) ([]ArtifactFile, error) {
	remoteRepo, err := c.remoteRepo(repoName)
	if err != nil {
		return nil, err
	}
	mem := memory.New()
	rootDesc, err := oras.Copy(ctx, remoteRepo, ref, mem, ref, oras.DefaultCopyOptions)
	if err != nil {
		return nil, fmt.Errorf("pull artifact %s@%s: %w", repoName, ref, err)
	}

	rc, err := mem.Fetch(ctx, rootDesc)
	if err != nil {
		return nil, fmt.Errorf("read pulled manifest %s: %w", ref, err)
	}
	mBytes, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		return nil, err
	}

	var manifest ocispec.Manifest
	if err := json.Unmarshal(mBytes, &manifest); err != nil {
		return nil, fmt.Errorf("decode pulled manifest: %w", err)
	}

	out := make([]ArtifactFile, 0, len(manifest.Layers))
	for _, layer := range manifest.Layers {
		lrc, err := mem.Fetch(ctx, layer)
		if err != nil {
			return nil, fmt.Errorf("read layer %s: %w", layer.Digest, err)
		}
		data, err := io.ReadAll(lrc)
		_ = lrc.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, ArtifactFile{
			Name:      layer.Annotations[ocispec.AnnotationTitle],
			MediaType: layer.MediaType,
			Data:      data,
		})
	}
	return out, nil
}

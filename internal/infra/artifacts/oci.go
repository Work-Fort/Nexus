// SPDX-License-Identifier: Apache-2.0

// Package artifacts pushes and pulls build output artifacts against an OCI Distribution v2 registry.
package artifacts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	mediaTypeOCIManifest = "application/vnd.oci.image.manifest.v1+json"
	mediaTypeOCIEmpty    = "application/vnd.oci.empty.v1+json"
	annotationTitle      = "org.opencontainers.image.title"
)

// ArtifactFile represents a named build output stored in or pulled from an OCI artifact manifest.
type ArtifactFile struct {
	Name      string
	MediaType string
	Data      []byte
}

type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type ociManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Config        ociDescriptor   `json:"config"`
	Layers        []ociDescriptor `json:"layers"`
}

// OCIArtifactClient pushes and pulls OCI artifacts over the OCI Distribution v2 API.
type OCIArtifactClient struct {
	BaseURL string
	HTTP    *http.Client
}

func (c *OCIArtifactClient) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *OCIArtifactClient) resolveURL(pathOrURL string) (string, error) {
	base, err := url.Parse(strings.TrimSuffix(c.BaseURL, "/") + "/")
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(pathOrURL)
	if err != nil {
		return "", err
	}
	return base.ResolveReference(ref).String(), nil
}

func sha256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (c *OCIArtifactClient) uploadBlob(ctx context.Context, repo string, data []byte) (string, error) {
	digest := sha256Digest(data)
	initURL := fmt.Sprintf("%s/v2/%s/blobs/uploads/", strings.TrimSuffix(c.BaseURL, "/"), repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, initURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("initiate blob upload %s: status %d", repo, resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("blob upload initiation missing Location header")
	}
	fullLoc, err := c.resolveURL(loc)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(fullLoc)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("digest", digest)
	u.RawQuery = q.Encode()

	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	putReq.Header.Set("Content-Type", "application/octet-stream")
	putResp, err := c.httpClient().Do(putReq)
	if err != nil {
		return "", err
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated && putResp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("upload blob %s: status %d", digest, putResp.StatusCode)
	}
	return digest, nil
}

// Push uploads artifact blobs and publishes an OCI manifest at tag, returning the manifest digest.
func (c *OCIArtifactClient) Push(ctx context.Context, repo, tag string, files []ArtifactFile) (string, error) {
	emptyCfg := []byte("{}")
	cfgDigest, err := c.uploadBlob(ctx, repo, emptyCfg)
	if err != nil {
		return "", err
	}

	layers := make([]ociDescriptor, 0, len(files))
	for _, f := range files {
		mt := f.MediaType
		if mt == "" {
			mt = "application/octet-stream"
		}
		digest, err := c.uploadBlob(ctx, repo, f.Data)
		if err != nil {
			return "", err
		}
		layers = append(layers, ociDescriptor{
			MediaType:   mt,
			Digest:      digest,
			Size:        int64(len(f.Data)),
			Annotations: map[string]string{annotationTitle: f.Name},
		})
	}

	manifest := ociManifest{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIManifest,
		Config: ociDescriptor{
			MediaType: mediaTypeOCIEmpty,
			Digest:    cfgDigest,
			Size:      int64(len(emptyCfg)),
		},
		Layers: layers,
	}
	mBytes, err := json.Marshal(manifest)
	if err != nil {
		return "", err
	}
	mDigest := sha256Digest(mBytes)

	mURL := fmt.Sprintf("%s/v2/%s/manifests/%s", strings.TrimSuffix(c.BaseURL, "/"), repo, tag)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, mURL, bytes.NewReader(mBytes))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", mediaTypeOCIManifest)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("push manifest %s:%s: status %d", repo, tag, resp.StatusCode)
	}
	return mDigest, nil
}

// Pull fetches manifest ref (tag or digest), verifies digests of the manifest and all layer blobs,
// and returns the extracted ArtifactFiles.
func (c *OCIArtifactClient) Pull(ctx context.Context, repo, ref string) ([]ArtifactFile, error) {
	mURL := fmt.Sprintf("%s/v2/%s/manifests/%s", strings.TrimSuffix(c.BaseURL, "/"), repo, ref)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", mediaTypeOCIManifest)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	mBytes, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pull manifest %s@%s: status %d", repo, ref, resp.StatusCode)
	}
	if strings.HasPrefix(ref, "sha256:") && sha256Digest(mBytes) != ref {
		return nil, fmt.Errorf("manifest digest mismatch for %s", ref)
	}

	var manifest ociManifest
	if err := json.Unmarshal(mBytes, &manifest); err != nil {
		return nil, err
	}

	out := make([]ArtifactFile, 0, len(manifest.Layers))
	for _, layer := range manifest.Layers {
		bURL := fmt.Sprintf("%s/v2/%s/blobs/%s", strings.TrimSuffix(c.BaseURL, "/"), repo, layer.Digest)
		bReq, err := http.NewRequestWithContext(ctx, http.MethodGet, bURL, nil)
		if err != nil {
			return nil, err
		}
		bResp, err := c.httpClient().Do(bReq)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(bResp.Body)
		_ = bResp.Body.Close()
		if err != nil {
			return nil, err
		}
		if bResp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("pull blob %s: status %d", layer.Digest, bResp.StatusCode)
		}
		if got := sha256Digest(data); got != layer.Digest {
			return nil, fmt.Errorf("blob digest mismatch: got %s, want %s", got, layer.Digest)
		}
		if int64(len(data)) != layer.Size {
			return nil, fmt.Errorf("blob size mismatch for %s: got %d, want %d", layer.Digest, len(data), layer.Size)
		}
		out = append(out, ArtifactFile{
			Name:      layer.Annotations[annotationTitle],
			MediaType: layer.MediaType,
			Data:      data,
		})
	}
	return out, nil
}

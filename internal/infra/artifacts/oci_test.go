// SPDX-License-Identifier: Apache-2.0
package artifacts

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type memOCI struct {
	mu        sync.Mutex
	blobs     map[string][]byte
	manifests map[string][]byte
}

func newMemOCI() *memOCI {
	return &memOCI{
		blobs:     make(map[string][]byte),
		manifests: make(map[string][]byte),
	}
}

func (m *memOCI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/v2/" && r.Method == http.MethodGet:
		w.WriteHeader(http.StatusOK)

	case strings.HasSuffix(path, "/blobs/uploads/") && r.Method == http.MethodPost:
		if dg := r.URL.Query().Get("digest"); dg != "" {
			body, _ := io.ReadAll(r.Body)
			m.mu.Lock()
			m.blobs[dg] = body
			m.mu.Unlock()
			w.Header().Set("Docker-Content-Digest", dg)
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.Header().Set("Location", strings.TrimSuffix(path, "/")+"/sess1")
		w.WriteHeader(http.StatusAccepted)

	case strings.Contains(path, "/blobs/uploads/") && (r.Method == http.MethodPut || r.Method == http.MethodPatch):
		dg := r.URL.Query().Get("digest")
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPatch {
			m.mu.Lock()
			m.blobs["__upload_tmp"] = body
			m.mu.Unlock()
			w.Header().Set("Location", path)
			w.Header().Set("Range", "0-"+strconv.Itoa(max(len(body)-1, 0)))
			w.WriteHeader(http.StatusAccepted)
			return
		}
		m.mu.Lock()
		if len(body) == 0 {
			body = m.blobs["__upload_tmp"]
			delete(m.blobs, "__upload_tmp")
		}
		m.blobs[dg] = body
		m.mu.Unlock()
		w.Header().Set("Docker-Content-Digest", dg)
		w.WriteHeader(http.StatusCreated)

	case strings.Contains(path, "/manifests/") && r.Method == http.MethodPut:
		_, ref, _ := strings.Cut(path, "/manifests/")
		body, _ := io.ReadAll(r.Body)
		dg := digest.FromBytes(body).String()
		m.mu.Lock()
		m.manifests[ref] = body
		m.manifests[dg] = body
		m.mu.Unlock()
		w.Header().Set("Docker-Content-Digest", dg)
		w.WriteHeader(http.StatusCreated)

	case strings.Contains(path, "/manifests/") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		_, ref, _ := strings.Cut(path, "/manifests/")
		m.mu.Lock()
		data, ok := m.manifests[ref]
		m.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Docker-Content-Digest", digest.FromBytes(data).String())
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}

	case strings.Contains(path, "/blobs/") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		_, dg, _ := strings.Cut(path, "/blobs/")
		m.mu.Lock()
		data, ok := m.blobs[dg]
		m.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Docker-Content-Digest", dg)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}

	default:
		http.NotFound(w, r)
	}
}

func TestOCIArtifactClient_PushPullAndDigestCheck(t *testing.T) {
	t.Parallel()
	reg := newMemOCI()
	srv := httptest.NewServer(reg)
	defer srv.Close()

	client := &OCIArtifactClient{BaseURL: srv.URL, HTTP: srv.Client()}
	wantFiles := []ArtifactFile{
		{Name: "bin/nexus", Data: []byte("binary-contents")},
		{Name: "report.json", MediaType: "application/json", Data: []byte(`{"ok":true}`)},
	}

	manifestDigest, err := client.Push(context.Background(), "builds/app", "grp1", wantFiles)
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	if !strings.HasPrefix(manifestDigest, "sha256:") {
		t.Fatalf("unexpected manifest digest %q", manifestDigest)
	}

	got, err := client.Pull(context.Background(), "builds/app", manifestDigest)
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if len(got) != 2 || got[0].Name != "bin/nexus" || !bytes.Equal(got[1].Data, wantFiles[1].Data) {
		t.Fatalf("unexpected pulled artifacts: %+v", got)
	}

	// Corrupt a stored blob and assert ORAS digest verification fails on pull.
	blobDigest := digest.FromBytes(wantFiles[0].Data).String()
	reg.mu.Lock()
	reg.blobs[blobDigest] = []byte("corrupted-bytes")
	reg.mu.Unlock()

	if _, err := client.Pull(context.Background(), "builds/app", "grp1"); err == nil {
		t.Fatal("expected ORAS pull failure on corrupted blob")
	}
}

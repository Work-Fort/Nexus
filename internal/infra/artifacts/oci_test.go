// SPDX-License-Identifier: Apache-2.0
package artifacts

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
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
	case strings.HasSuffix(path, "/blobs/uploads/") && r.Method == http.MethodPost:
		w.Header().Set("Location", strings.TrimSuffix(path, "/")+"/sess1")
		w.WriteHeader(http.StatusAccepted)
	case strings.Contains(path, "/blobs/uploads/") && r.Method == http.MethodPut:
		digest := r.URL.Query().Get("digest")
		body, _ := io.ReadAll(r.Body)
		m.mu.Lock()
		m.blobs[digest] = body
		m.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	case strings.Contains(path, "/manifests/") && r.Method == http.MethodPut:
		_, tag, _ := strings.Cut(path, "/manifests/")
		body, _ := io.ReadAll(r.Body)
		digest := sha256Digest(body)
		m.mu.Lock()
		m.manifests[tag] = body
		m.manifests[digest] = body
		m.mu.Unlock()
		w.Header().Set("Docker-Content-Digest", digest)
		w.WriteHeader(http.StatusCreated)
	case strings.Contains(path, "/manifests/") && r.Method == http.MethodGet:
		_, ref, _ := strings.Cut(path, "/manifests/")
		m.mu.Lock()
		data, ok := m.manifests[ref]
		m.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", mediaTypeOCIManifest)
		_, _ = w.Write(data)
	case strings.Contains(path, "/blobs/") && r.Method == http.MethodGet:
		_, digest, _ := strings.Cut(path, "/blobs/")
		m.mu.Lock()
		data, ok := m.blobs[digest]
		m.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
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

	// Corrupt a stored blob and assert digest verification fails.
	blobDigest := sha256Digest(wantFiles[0].Data)
	reg.mu.Lock()
	reg.blobs[blobDigest] = []byte("corrupted-bytes")
	reg.mu.Unlock()

	if _, err := client.Pull(context.Background(), "builds/app", "grp1"); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected digest mismatch on corrupted blob, got %v", err)
	}
}

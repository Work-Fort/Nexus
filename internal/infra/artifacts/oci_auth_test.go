// SPDX-License-Identifier: Apache-2.0
package artifacts

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/registryauth"
)

// TestOCIArtifactClient_AuthAndCredentialFreeBlobRedirect pulls from a
// CA-trusted registry that requires credentials and redirects blob GETs
// (307) to object storage on another origin, which must never see them.
func TestOCIArtifactClient_AuthAndCredentialFreeBlobRedirect(t *testing.T) {
	t.Parallel()
	reg := newMemOCI()
	var storageAuth, storageHits atomic.Int32
	storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		storageHits.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			storageAuth.Add(1)
		}
		dg := r.URL.Query().Get("d")
		reg.mu.Lock()
		data, ok := reg.blobs[dg]
		reg.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer storage.Close()

	var redirect atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "robot" || p != "pw" {
			w.Header().Set("WWW-Authenticate", `Basic realm="factory"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if redirect.Load() && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/sha256:") {
			dg := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			http.Redirect(w, r, storage.URL+"/bucket?d="+url.QueryEscape(dg)+"&X-Amz-Signature=s", http.StatusTemporaryRedirect)
			return
		}
		reg.ServeHTTP(w, r)
	}))
	defer srv.Close()

	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL)
	a, err := registryauth.New(registryauth.Config{
		CAFile:      ca,
		Credentials: map[string]registryauth.UserPass{u.Host: {Username: "robot", Password: "pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	anon := &OCIArtifactClient{BaseURL: srv.URL, HTTP: srv.Client()}
	if _, err := anon.Push(context.Background(), "builds/app", "v1", []ArtifactFile{{Name: "a", Data: []byte("x")}}); err == nil {
		t.Fatal("anonymous push should be refused")
	}

	client := &OCIArtifactClient{BaseURL: srv.URL, Auth: a}
	want := []byte("artifact-bytes")
	dgst, err := client.Push(context.Background(), "builds/app", "v1", []ArtifactFile{{Name: "bin/app", Data: want}})
	if err != nil {
		t.Fatalf("Push: %v", err)
	}
	redirect.Store(true)
	got, err := client.Pull(context.Background(), "builds/app", dgst)
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0].Data, want) {
		t.Fatalf("pulled %+v", got)
	}
	if storageHits.Load() == 0 {
		t.Fatal("blob redirect was not followed")
	}
	if storageAuth.Load() != 0 {
		t.Fatal("registry credentials leaked to object storage")
	}
}

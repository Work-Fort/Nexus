// SPDX-License-Identifier: Apache-2.0
package artifacts

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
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

// TestOCIArtifactClient_AnonymousBearerPullFromPublicRegistry pulls from a
// registry that is not trusted with credentials and serves public content
// only after an anonymous Bearer token exchange, redirecting blob GETs to
// object storage on another origin.
func TestOCIArtifactClient_AnonymousBearerPullFromPublicRegistry(t *testing.T) {
	t.Parallel()
	const token = "anon-token"
	reg := newMemOCI()
	var leaks, storageHits, realmHits, bearerHits atomic.Int32
	credentialed := func(r *http.Request) bool {
		return r.Header.Get("Cookie") != "" || r.Header.Get("Proxy-Authorization") != ""
	}
	storage := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		storageHits.Add(1)
		if credentialed(r) || r.Header.Get("Authorization") != "" {
			leaks.Add(1)
		}
		reg.mu.Lock()
		data, ok := reg.blobs[r.URL.Query().Get("d")]
		reg.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	realm := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		realmHits.Add(1)
		if credentialed(r) || r.Header.Get("Authorization") != "" {
			leaks.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"token":%q}`, token)
	}))
	var gated atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !gated.Load() {
			reg.ServeHTTP(w, r)
			return
		}
		if a := r.Header.Get("Authorization"); credentialed(r) || (a != "" && a != "Bearer "+token) {
			leaks.Add(1)
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q,service="registry"`, realm.URL+"/token"))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		bearerHits.Add(1)
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/sha256:") {
			dg := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			http.Redirect(w, r, storage.URL+"/bucket?d="+url.QueryEscape(dg)+"&X-Amz-Signature=s", http.StatusFound)
			return
		}
		reg.ServeHTTP(w, r)
	}))
	for _, s := range []*httptest.Server{storage, realm, srv} {
		s.StartTLS()
		defer s.Close()
	}

	// Seed the registry before it requires the anonymous token.
	seed := &OCIArtifactClient{BaseURL: srv.URL, HTTP: srv.Client()}
	want := []byte("public-bytes")
	dgst, err := seed.Push(context.Background(), "library/app", "v1", []ArtifactFile{{Name: "bin/app", Data: want}})
	if err != nil {
		t.Fatalf("seed Push: %v", err)
	}
	gated.Store(true)

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := registryauth.New(registryauth.Config{
		CAFile:      ca,
		Credentials: map[string]registryauth.UserPass{"private.example.com": {Username: "robot", Password: "pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(srv.URL)
	if a.TrustedHost(u.Host) || a.PrivateImage(u.Host+"/library/app:v1") {
		t.Fatal("public registry must not be trusted")
	}

	client := &OCIArtifactClient{BaseURL: srv.URL, Auth: a}
	got, err := client.Pull(context.Background(), "library/app", dgst)
	if err != nil {
		t.Fatalf("Pull: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0].Data, want) {
		t.Fatalf("pulled %+v", got)
	}
	if realmHits.Load() == 0 || bearerHits.Load() == 0 {
		t.Fatalf("anonymous Bearer exchange not used (realm %d, bearer %d)", realmHits.Load(), bearerHits.Load())
	}
	if storageHits.Load() == 0 {
		t.Fatal("blob redirect was not followed")
	}
	if leaks.Load() != 0 {
		t.Fatalf("credentials leaked on %d requests", leaks.Load())
	}
}

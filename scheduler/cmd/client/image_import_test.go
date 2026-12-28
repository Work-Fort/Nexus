// SPDX-License-Identifier: Apache-2.0
package client_test

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/infra/authz"
	"github.com/spf13/cobra"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/cmd/client"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/httpapi"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

// importStore records the archives it is given.
type importStore struct {
	mu   sync.Mutex
	got  [][]byte
	name string
}

func (s *importStore) ListImages(context.Context) ([]domain.ImageInfo, error) { return nil, nil }
func (s *importStore) InspectImage(context.Context, string) (domain.ImageInfo, bool, error) {
	return domain.ImageInfo{}, false, nil
}
func (s *importStore) PullImage(context.Context, string) (domain.ImagePullResult, error) {
	return domain.ImagePullResult{}, nil
}
func (s *importStore) ExportImage(context.Context, string, io.Writer) error { return nil }
func (s *importStore) ImportImage(_ context.Context, r io.Reader) (domain.ImagePullResult, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return domain.ImagePullResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, b)
	return domain.ImagePullResult{Ref: s.name, ID: "sha256:abc", Source: "import", PulledAt: time.Now().UTC()}, nil
}

func imageArchive(t *testing.T, names ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	var ms []string
	for _, n := range names {
		ms = append(ms, `{"annotations":{"io.containerd.image.name":"`+n+`"}}`)
	}
	idx := []byte(`{"manifests":[` + strings.Join(ms, ",") + `]}`)
	_ = tw.WriteHeader(&tar.Header{Name: "index.json", Mode: 0o644, Size: int64(len(idx)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(idx)
	_ = tw.Close()
	return buf.Bytes()
}

// nexus image import sends the archive to the daemon, which loads it when the caller's
// image_scope covers its images and answers 403 when it does not.
func TestImageImportRoundTrip(t *testing.T) {
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["builder"], "capabilities": ["image:import"], "image_scope": {"repositories": ["ghcr.io/example/adjutant"]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	store := &importStore{name: "ghcr.io/example/adjutant:1"}
	svc, _ := service.New(service.Config{Policy: &domain.Policy{}}, service.Deps{
		Store: st, Images: store, AuthPolicy: authz.Provider(func() *auth.PolicyEngine { return pe }),
	})
	mux := http.NewServeMux()
	httpapi.RegisterImages(mux, svc)
	var sawType string
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		sawType = r.Header.Get("Content-Type")
		ctx := auth.WithPrincipal(r.Context(), auth.Principal{Subject: "builder", AuthMethod: "apikey"})
		mux.ServeHTTP(rw, r.WithContext(ctx))
	}))
	defer srv.Close()

	dir := t.TempDir()
	good := filepath.Join(dir, "adjutant.tar")
	archive := imageArchive(t, "ghcr.io/example/adjutant:1")
	if err := os.WriteFile(good, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := runClientSubcommand(t, srv, "image", "import", good); !strings.Contains(out, "imported ghcr.io/example/adjutant:1") {
		t.Fatalf("image import out = %s", out)
	}
	if sawType != "application/x-tar" {
		t.Fatalf("content type %q", sawType)
	}
	if len(store.got) != 1 || !bytes.Equal(store.got[0], archive) {
		t.Fatalf("the daemon did not load the archive unchanged")
	}

	// From standard input, an archive with an allowed and a forbidden image: refused, nothing loaded.
	var buf bytes.Buffer
	root := &cobra.Command{Use: "nexus"}
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetIn(bytes.NewReader(imageArchive(t, "ghcr.io/example/adjutant:2", "ghcr.io/example/nexus:1")))
	for _, c := range client.Commands(func() string { return srv.URL }, nil, nil) {
		root.AddCommand(c)
	}
	root.SetArgs([]string{"image", "import", "-"})
	err = root.Execute()
	if err == nil || !strings.Contains(err.Error(), "image_scope") {
		t.Fatalf("import outside scope: %v, want a 403 naming the image_scope", err)
	}
	if len(store.got) != 1 {
		t.Fatalf("a refused archive was loaded")
	}
}

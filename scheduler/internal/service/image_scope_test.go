// SPDX-License-Identifier: Apache-2.0
package service_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/authz"
	"github.com/Work-Fort/Nexus/scheduler/internal/infra/sqlite"
	"github.com/Work-Fort/Nexus/scheduler/internal/service"
)

func ociArchive(t *testing.T, names ...string) []byte {
	t.Helper()
	type desc struct {
		Annotations map[string]string `json:"annotations,omitempty"`
	}
	var idx struct {
		Manifests []desc `json:"manifests"`
	}
	for _, n := range names {
		d := desc{}
		if n != "" {
			d.Annotations = map[string]string{"io.containerd.image.name": n}
		}
		idx.Manifests = append(idx.Manifests, d)
	}
	raw, _ := json.Marshal(idx)
	return tarOf(t, map[string][]byte{"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`), "index.json": raw})
}

func tarOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, b := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(b)
	}
	_ = tw.Close()
	return buf.Bytes()
}

func newScopedImageService(t *testing.T) (*service.Service, *fakeImageMgr, func(string) context.Context) {
	t.Helper()
	st, err := sqlite.Open("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["builder"], "capabilities": ["image:import"], "image_scope": {"repositories": ["ghcr.io/example/adjutant", "ghcr.io/example/tools/*"]}},
		{"principals": ["importer"], "capabilities": ["image:import"]},
		{"principals": ["admin"], "capabilities": ["node:admin"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	mgr := newFakeImageMgr()
	svc, _ := service.New(service.Config{Policy: &domain.Policy{}}, service.Deps{
		Store:      st,
		Images:     mgr,
		AuthPolicy: authz.Provider(func() *auth.PolicyEngine { return pe }),
	})
	as := func(who string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: who, AuthMethod: "apikey"})
	}
	return svc, mgr, as
}

func TestImageScopeImport(t *testing.T) {
	t.Parallel()
	svc, mgr, as := newScopedImageService(t)
	isForbidden := func(err error) bool {
		var f *domain.ForbiddenError
		return errors.As(err, &f)
	}
	allowed := map[string][]byte{
		"exact":      ociArchive(t, "ghcr.io/example/adjutant:1.2.3"),
		"prefix":     ociArchive(t, "ghcr.io/example/tools/go:1.27"),
		"docker tag": tarOf(t, map[string][]byte{"manifest.json": []byte(`[{"RepoTags":["ghcr.io/example/adjutant:dev"]}]`)}),
	}
	for name, archive := range allowed {
		if _, err := svc.ImportImage(as("builder"), bytes.NewReader(archive)); err != nil {
			t.Errorf("%s: %v, want allowed", name, err)
		}
	}
	denied := map[string][]byte{
		"other repo":          ociArchive(t, "ghcr.io/example/nexus:1"),
		"allowed + forbidden": ociArchive(t, "ghcr.io/example/adjutant:1", "ghcr.io/example/other:1"),
		"allowed + unnamed":   ociArchive(t, "ghcr.io/example/adjutant:1", ""),
		"other registry":      ociArchive(t, "evil.example/example/adjutant:v1"),
		"prefix itself":       ociArchive(t, "ghcr.io/example/tools:1"),
		"similar prefix":      ociArchive(t, "ghcr.io/example/toolsx/go:1"),
		"unnamed":             ociArchive(t, ""),
		"tag only":            tarOf(t, map[string][]byte{"index.json": []byte(`{"manifests":[{"annotations":{"org.opencontainers.image.ref.name":"latest"}}]}`)}),
		"docker no tags":      tarOf(t, map[string][]byte{"manifest.json": []byte(`[{"RepoTags":[]}]`)}),
		"docker other":        tarOf(t, map[string][]byte{"manifest.json": []byte(`[{"RepoTags":["ghcr.io/example/adjutant:1","busybox:latest"]}]`)}),
		"index and manifest":  tarOf(t, map[string][]byte{"index.json": ociIndex("ghcr.io/example/adjutant:1"), "manifest.json": []byte(`[{"RepoTags":["evil/app:1"]}]`)}),
		"not an archive":      []byte("OCI:ghcr.io/example/adjutant:1"),
	}
	mgr.mu.Lock()
	stored := len(mgr.images)
	mgr.mu.Unlock()
	for name, archive := range denied {
		if _, err := svc.ImportImage(as("builder"), bytes.NewReader(archive)); !isForbidden(err) {
			t.Errorf("%s: %v, want 403", name, err)
		}
	}
	// A refused archive, also one with an allowed and a forbidden (or unnamed) image, stores nothing.
	mgr.mu.Lock()
	if len(mgr.images) != stored {
		t.Errorf("refused archives stored images: %d before, %d after", stored, len(mgr.images))
	}
	mgr.mu.Unlock()
	// image:import without a scope, and node:admin, import anything, streamed unchanged.
	for _, who := range []string{"importer", "admin"} {
		if _, err := svc.ImportImage(as(who), bytes.NewReader([]byte("OCI:ghcr.io/example/nexus:1"))); err != nil {
			t.Errorf("%s: %v, want allowed", who, err)
		}
	}
}

func ociIndex(name string) []byte {
	return []byte(`{"manifests":[{"annotations":{"io.containerd.image.name":"` + name + `"}}]}`)
}

func TestImageScopePull(t *testing.T) {
	t.Parallel()
	svc, mgr, as := newScopedImageService(t)
	if _, err := svc.PullImage(as("builder"), "ghcr.io/example/adjutant:1"); err != nil {
		t.Fatal(err)
	}
	var f *domain.ForbiddenError
	if _, err := svc.PullImage(as("builder"), "ghcr.io/example/nexus:1"); !errors.As(err, &f) {
		t.Fatalf("pull outside scope: %v, want 403", err)
	}
	if _, err := svc.StartPullImage(as("builder"), "docker.io/library/busybox:1"); !errors.As(err, &f) {
		t.Fatalf("async pull outside scope: %v, want 403", err)
	}
	// The same repository path on another registry host is another repository.
	if _, err := svc.PullImage(as("builder"), "evil.example/example/adjutant:v1"); !errors.As(err, &f) {
		t.Fatalf("pull from another registry: %v, want 403", err)
	}
	for _, sync := range []func() error{
		func() error {
			_, err := svc.SyncImageFromPeer(as("builder"), "peer-a", "evil.example/example/adjutant:v1", "")
			return err
		},
		func() error {
			_, err := svc.StartSyncImageFromPeer(as("builder"), "peer-a", "ghcr.io/example/nexus:1", "")
			return err
		},
	} {
		if err := sync(); !errors.As(err, &f) {
			t.Fatalf("sync outside scope: %v, want 403", err)
		}
	}
	if _, err := svc.PullImage(as("admin"), "ghcr.io/example/nexus:1"); err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if len(mgr.pulled) != 2 {
		t.Fatalf("pulled %v, want the two allowed pulls", mgr.pulled)
	}
}

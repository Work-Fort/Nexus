// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

// sharesArchive is an export archive of a VM called name with these shares.
func sharesArchive(t *testing.T, name string, shares ...string) []byte {
	t.Helper()
	manifest, err := json.Marshal(map[string]any{"version": 1, "vm": map[string]any{
		"name": name, "image": "alpine", "runtime": "runc", "shares": shares}})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, f := range []struct {
		name string
		data []byte
	}{{"manifest.json", manifest}, {"image.tar", []byte("image")}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o600, Size: int64(len(f.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A restricted share that the caller may not attach is refused with 403 and
// the share_not_permitted code on create, PUT and PATCH shares and import. The
// detail names the share, never its host path.
func TestRestrictedShareNotPermitted(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"team-a", "team-b"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "runc", SpoolDir: t.TempDir(),
			HostShares: []domain.HostShare{{Name: "accounts", HostPath: dir, ContainerPath: "/run/accounts",
				SubpathsOnly: true, Writable: true, Restricted: true}}}))
	pe, err := auth.ParsePolicy([]byte(`{"nexus": [
		{"principals": ["svc"], "capabilities": ["vm:launch", "host-share:attach"], "limits": {},
		 "share_scope": {"shares": ["accounts/team-a"]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutes(mux, svc, health)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Subject: "svc", AuthMethod: "apikey"}))
		mux.ServeHTTP(w, r)
	})
	refused := func(rec *httptest.ResponseRecorder) {
		t.Helper()
		wantProblem(t, rec, http.StatusForbidden, "share_not_permitted", `host share "accounts/team-b" is restricted`)
		if strings.Contains(rec.Body.String(), dir) {
			t.Errorf("answer names the host path: %s", rec.Body)
		}
	}

	refused(doRequest(h, "POST", "/v1/vms", map[string]any{"name": "b", "shares": []string{"accounts/team-b"}}))
	if rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "a", "shares": []string{"accounts/team-a"}}); rec.Code != http.StatusCreated {
		t.Fatalf("create a = %d %s", rec.Code, rec.Body)
	}
	refused(doRequest(h, "PATCH", "/v1/vms/a/shares", map[string]any{"add": []string{"accounts/team-b"}}))
	refused(doRequest(h, "PUT", "/v1/vms/a/shares", map[string]any{"shares": []string{"accounts/team-a", "accounts/team-b"}}))
	if rec := doRequest(h, "PUT", "/v1/vms/a/shares", map[string]any{"shares": []string{"accounts/team-a"}}); rec.Code != http.StatusOK {
		t.Fatalf("put keeping the attached share = %d %s", rec.Code, rec.Body)
	}

	for _, path := range []string{"/v1/vms/import", "/v1/vms/import?start=true"} {
		req := httptest.NewRequest("POST", path, bytes.NewReader(sharesArchive(t, "imp", "accounts/team-b")))
		req.Header.Set("Content-Type", "application/zstd")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		refused(rec)
	}
}

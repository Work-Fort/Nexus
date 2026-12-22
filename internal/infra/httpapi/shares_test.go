// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

func TestVMShares(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		DefaultImage: "alpine", DefaultRuntime: "runc",
		HostShares: []domain.HostShare{{Name: "acc", HostPath: dir, ContainerPath: "/acc", SubpathsOnly: true}},
	}))
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	h := httpapi.NewHandler(svc, health)

	if rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "box", "shares": []string{"acc/a"}}); rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body)
	}
	list := func(s ...string) []string { return s }
	for _, tc := range []struct {
		name, method, path string
		body               map[string]any
		code               int
		want               []string
	}{
		{"add", "PATCH", "/v1/vms/box/shares", map[string]any{"add": list("acc/b")}, 200, list("acc/a", "acc/b")},
		{"remove", "PATCH", "/v1/vms/box/shares", map[string]any{"remove": list("acc/a")}, 200, list("acc/b")},
		{"replace", "PUT", "/v1/vms/box/shares", map[string]any{"shares": list("acc/a")}, 200, list("acc/a")},
		{"clear", "PUT", "/v1/vms/box/shares", map[string]any{"shares": list()}, 200, nil},
		{"root", "PUT", "/v1/vms/box/shares", map[string]any{"shares": list("acc")}, 400, nil},
		{"missing directory", "PATCH", "/v1/vms/box/shares", map[string]any{"add": list("acc/c")}, 400, nil},
		{"no change given", "PATCH", "/v1/vms/box/shares", map[string]any{}, 400, nil},
		{"shares left out", "PUT", "/v1/vms/box/shares", map[string]any{}, 422, nil},
		{"unknown VM", "PUT", "/v1/vms/none/shares", map[string]any{"shares": list()}, 404, nil},
		{"start", "POST", "/v1/vms/box/start", nil, 204, nil},
		{"put while running", "PUT", "/v1/vms/box/shares", map[string]any{"shares": list("acc/a")}, 409, nil},
		{"patch while running", "PATCH", "/v1/vms/box/shares", map[string]any{"add": list("acc/a")}, 409, nil},
	} {
		rec := doRequest(h, tc.method, tc.path, tc.body)
		if rec.Code != tc.code {
			t.Errorf("%s = %d, want %d: %s", tc.name, rec.Code, tc.code, rec.Body)
		}
		if rec.Code != http.StatusOK {
			continue
		}
		var vm struct{ Shares []string }
		decodeJSON(t, rec, &vm)
		if !slices.Equal(vm.Shares, tc.want) {
			t.Errorf("%s: shares = %v, want %v", tc.name, vm.Shares, tc.want)
		}
	}
}

func TestVMShareMounts(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{}, app.WithConfig(app.VMServiceConfig{
		DefaultImage: "alpine", DefaultRuntime: "runc",
		HostShares: []domain.HostShare{
			{Name: "acc", HostPath: dir, ContainerPath: "/acc", SubpathsOnly: true},
			{Name: "cache", HostPath: cache, ContainerPath: "/cache", Writable: true},
		},
	}))
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	h := httpapi.NewHandler(svc, health)

	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "box", "shares": []string{"acc/a", "cache"}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d: %s", rec.Code, rec.Body)
	}
	want := []domain.ShareMount{
		{Entry: "acc/a", ContainerPath: "/acc/a", Writable: false},
		{Entry: "cache", ContainerPath: "/cache", Writable: true},
	}
	for _, path := range []string{"", "/box"} {
		if path != "" {
			rec = doRequest(h, "GET", "/v1/vms"+path, nil)
		}
		if strings.Contains(rec.Body.String(), dir) || strings.Contains(rec.Body.String(), cache) {
			t.Errorf("GET %q: body shows a host path: %s", path, rec.Body)
		}
		var vm struct {
			ShareMounts []domain.ShareMount `json:"share_mounts"`
		}
		decodeJSON(t, rec, &vm)
		if !slices.Equal(vm.ShareMounts, want) {
			t.Errorf("GET %q: share_mounts = %+v, want %+v", path, vm.ShareMounts, want)
		}
	}

	// The list shows them too.
	rec = doRequest(h, "GET", "/v1/vms", nil)
	var list []struct {
		ShareMounts []domain.ShareMount `json:"share_mounts"`
	}
	decodeJSON(t, rec, &list)
	if len(list) != 1 || !slices.Equal(list[0].ShareMounts, want) {
		t.Errorf("list share_mounts = %+v, want %+v", list, want)
	}
}

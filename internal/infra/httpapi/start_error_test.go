// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

const roFS = "agent create container: Read-only file system (os error 30)"

// failingStart can't start any container.
type failingStart struct{ *mockRuntime }

func (failingStart) Start(context.Context, string, ...domain.CreateOpt) error {
	return errors.New(roFS)
}

func TestStartRuntimeErrorReachesCaller(t *testing.T) {
	ctx := context.Background()
	svc := app.NewVMService(newMockStore(), failingStart{newMockRuntime()}, &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "runc"}))
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "box"}); err != nil {
		t.Fatal(err)
	}
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	h := httpapi.NewHandler(svc, health)

	rec := doRequest(h, "POST", "/v1/vms/box/start", nil)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), roFS) {
		t.Fatalf("start = %d %q, want 500 with the runtime's message", rec.Code, rec.Body.String())
	}
}

func TestStartMissingHostShareIsBadRequest(t *testing.T) {
	ctx := context.Background()
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{},
		app.WithHostPathStat(func(string) (os.FileInfo, error) { return nil, fs.ErrNotExist }),
		app.WithConfig(app.VMServiceConfig{
			DefaultImage: "alpine", DefaultRuntime: "runc",
			HostShares: []domain.HostShare{{Name: "data", HostPath: "/srv/data", ContainerPath: "/data"}},
		}))
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Shares: []string{"data"}}); err != nil {
		t.Fatal(err)
	}
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	h := httpapi.NewHandler(svc, health)

	rec := doRequest(h, "POST", "/v1/vms/box/start", nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "/srv/data") {
		t.Fatalf("start = %d %q, want 400 naming the host_path", rec.Code, rec.Body.String())
	}
}

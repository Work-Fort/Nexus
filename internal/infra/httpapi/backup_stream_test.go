// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

// backupRuntime makes image export and import take longer than the test
// server's timeouts, and can fail starts.
type backupRuntime struct {
	*mockRuntime
	delay    time.Duration
	startErr error
}

func (r *backupRuntime) ExportImage(ctx context.Context, ref string, w io.Writer) error {
	time.Sleep(r.delay)
	return r.mockRuntime.ExportImage(ctx, ref, w)
}

func (r *backupRuntime) ImportImage(ctx context.Context, rd io.Reader) (string, error) {
	time.Sleep(r.delay)
	return r.mockRuntime.ImportImage(ctx, rd)
}

func (r *backupRuntime) Start(ctx context.Context, id string, opts ...domain.CreateOpt) error {
	if r.startErr != nil {
		return r.startErr
	}
	return r.mockRuntime.Start(ctx, id, opts...)
}

// backupServer serves the VM routes with the given server timeouts.
func backupServer(t *testing.T, timeout time.Duration, cfg app.VMServiceConfig, rt *backupRuntime) (*httptest.Server, *app.VMService) {
	t.Helper()
	cfg.DefaultImage, cfg.DefaultRuntime, cfg.SpoolDir = "alpine", "runc", t.TempDir()
	svc := app.NewVMService(newMockStore(), rt, &cni.NoopNetwork{}, app.WithConfig(cfg))
	health := app.NewHealthService()
	mux := http.NewServeMux()
	httpapi.RegisterVMRoutes(mux, svc, health)
	srv := httptest.NewUnstartedServer(mux)
	if timeout > 0 {
		srv.Config.ReadTimeout, srv.Config.WriteTimeout = timeout, timeout
	}
	srv.Start()
	t.Cleanup(func() { srv.Close(); health.Stop() })
	return srv, svc
}

func post(t *testing.T, url, contentType string, body io.Reader) (int, []byte) {
	t.Helper()
	resp, err := http.Post(url, contentType, body)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("POST %s: reading the answer: %v", url, err)
	}
	return resp.StatusCode, out
}

// Export and import run past the server's read and write timeouts.
func TestExportImportOutliveServerTimeouts(t *testing.T) {
	const timeout = 20 * time.Millisecond
	rt := &backupRuntime{mockRuntime: newMockRuntime(), delay: 3 * timeout}
	srv, svc := backupServer(t, timeout, app.VMServiceConfig{}, rt)
	if _, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "web"}); err != nil {
		t.Fatal(err)
	}

	code, archive := post(t, srv.URL+"/v1/vms/web/export", "", nil)
	if code != http.StatusOK || len(archive) == 0 {
		t.Fatalf("export: %d %s", code, archive)
	}
	if err := svc.DeleteVM(context.Background(), "web"); err != nil {
		t.Fatal(err)
	}
	if code, out := post(t, srv.URL+"/v1/vms/import", "application/zstd", bytes.NewReader(archive)); code != http.StatusCreated {
		t.Fatalf("import: %d %s", code, out)
	}
}

// An export that fails before the archive starts answers with its status.
func TestExportErrorBeforeArchive(t *testing.T) {
	srv, svc := backupServer(t, 0, app.VMServiceConfig{}, &backupRuntime{mockRuntime: newMockRuntime()})
	vm, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(context.Background(), vm.ID); err != nil {
		t.Fatal(err)
	}
	if code, out := post(t, srv.URL+"/v1/vms/web/export", "", nil); code != http.StatusConflict || !strings.Contains(string(out), "stop VM before export") {
		t.Fatalf("export of a running VM: %d %s", code, out)
	}
}

// Import refuses a body over its limit, with or without a declared length.
func TestImportBodyLimit(t *testing.T) {
	srv, svc := backupServer(t, 0, app.VMServiceConfig{ImportMaxBytes: 64}, &backupRuntime{mockRuntime: newMockRuntime()})
	archive := runsAsArchive(t, "big", "")
	if len(archive) <= 64 {
		t.Fatalf("test archive is only %d bytes", len(archive))
	}
	if code, out := post(t, srv.URL+"/v1/vms/import", "application/zstd", bytes.NewReader(archive)); code != http.StatusRequestEntityTooLarge {
		t.Errorf("import with a declared length: %d %s", code, out)
	}
	// io.MultiReader hides the length, so the body is sent chunked.
	if code, out := post(t, srv.URL+"/v1/vms/import", "application/zstd", io.MultiReader(bytes.NewReader(archive))); code != http.StatusRequestEntityTooLarge {
		t.Errorf("import of a chunked body: %d %s", code, out)
	}
	if vms, _ := svc.ListVMs(context.Background(), domain.VMFilter{}); len(vms) != 0 {
		t.Errorf("refused imports left %d VMs", len(vms))
	}
}

// With start=true, an import whose start fails leaves no VM behind.
func TestImportStartFailureRemovesVM(t *testing.T) {
	rt := &backupRuntime{mockRuntime: newMockRuntime(), startErr: errors.New("injected start failure")}
	srv, svc := backupServer(t, 0, app.VMServiceConfig{}, rt)
	code, out := post(t, srv.URL+"/v1/vms/import?start=true", "application/zstd", bytes.NewReader(runsAsArchive(t, "web", "")))
	if code < 400 {
		t.Fatalf("import with a failing start: %d %s", code, out)
	}
	if vms, _ := svc.ListVMs(context.Background(), domain.VMFilter{}); len(vms) != 0 {
		t.Fatalf("the failed import left %d VMs", len(vms))
	}
}

// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/httpapi"
)

type memProbe struct {
	shm domain.ShmInfo
	mem domain.HostMemInfo
}

func (p *memProbe) Shm(context.Context) (domain.ShmInfo, error)         { return p.shm, nil }
func (p *memProbe) HostMem(context.Context) (domain.HostMemInfo, error) { return p.mem, nil }

// wantProblem checks a problem response; code "" means it must have none.
func wantProblem(t *testing.T, rec *httptest.ResponseRecorder, status int, code, detail string) {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("%d %s: %v", rec.Code, rec.Body, err)
	}
	got, hasCode := body["code"]
	if rec.Code != status || body["status"] != float64(status) || body["title"] != http.StatusText(status) ||
		hasCode != (code != "") || (hasCode && got != code) {
		t.Fatalf("got %d %s, want status %d and code %q", rec.Code, rec.Body, status, code)
	}
	if d, _ := body["detail"].(string); !strings.Contains(d, detail) {
		t.Fatalf("detail = %q, want it to contain %q", d, detail)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Fatalf("Content-Type = %q", ct)
	}
}

func TestInsufficientCapacityIs503(t *testing.T) {
	const gib = uint64(1) << 30
	probe := &memProbe{
		shm: domain.ShmInfo{TotalBytes: 16 * gib, AvailableBytes: 16 * gib},
		mem: domain.HostMemInfo{MemTotalBytes: 32 * gib, MemAvailableBytes: 24 * gib},
	}
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "io.containerd.runc.v2"}),
		app.WithHostMemory(probe, app.DefaultHeadroomConfig()))
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	h := httpapi.NewHandler(svc, health)

	// A Kata VM larger than /dev/shm can't be created.
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "big", "runtime": "io.containerd.kata.v2", "memory_gib": 17})
	wantProblem(t, rec, http.StatusServiceUnavailable, "insufficient_capacity", "/dev/shm")
	// One that fits can.
	rec = doRequest(h, "POST", "/v1/vms", map[string]any{"name": "kata", "runtime": "io.containerd.kata.v2", "memory_gib": 4})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create kata = %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "POST", "/v1/vms", map[string]any{"name": "plain"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plain = %d %s", rec.Code, rec.Body)
	}

	// /dev/shm nearly full: the Kata VM may not start, the runc one may.
	probe.shm.AvailableBytes = gib / 2
	rec = doRequest(h, "POST", "/v1/vms/kata/start", nil)
	wantProblem(t, rec, http.StatusServiceUnavailable, "insufficient_capacity", "/dev/shm")
	rec = doRequest(h, "POST", "/v1/vms/plain/start", nil)
	if rec.Code >= 300 {
		t.Fatalf("start plain = %d %s", rec.Code, rec.Body)
	}
	rec = doRequest(h, "POST", "/v1/vms/plain/stop", nil)
	if rec.Code >= 300 {
		t.Fatalf("stop plain = %d %s", rec.Code, rec.Body)
	}

	// Host RAM nearly gone: no VM may start.
	probe.mem.MemAvailableBytes = gib
	rec = doRequest(h, "POST", "/v1/vms/plain/start", nil)
	wantProblem(t, rec, http.StatusServiceUnavailable, "insufficient_capacity", "RAM")
}

// unavailableRuntime fails to create and start VMs with ErrUnavailable.
type unavailableRuntime struct{ domain.Runtime }

func (unavailableRuntime) Create(context.Context, string, string, string, ...domain.CreateOpt) error {
	return fmt.Errorf("containerd: %w", domain.ErrUnavailable)
}

func (unavailableRuntime) Start(context.Context, string, ...domain.CreateOpt) error {
	return fmt.Errorf("containerd: %w", domain.ErrUnavailable)
}

// Only a lack of capacity has the code, not every 503.
func TestUnavailableRuntimeHasNoCode(t *testing.T) {
	store := newMockStore()
	newHandler := func(rt domain.Runtime) http.Handler {
		svc := app.NewVMService(store, rt, &cni.NoopNetwork{},
			app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "io.containerd.runc.v2"}))
		health := app.NewHealthService()
		t.Cleanup(health.Stop)
		return httpapi.NewHandler(svc, health)
	}
	rt := newMockRuntime()
	if rec := doRequest(newHandler(rt), "POST", "/v1/vms", map[string]any{"name": "plain"}); rec.Code != http.StatusCreated {
		t.Fatalf("create plain = %d %s", rec.Code, rec.Body)
	}

	h := newHandler(unavailableRuntime{rt})
	rec := doRequest(h, "POST", "/v1/vms", map[string]any{"name": "other"})
	wantProblem(t, rec, http.StatusServiceUnavailable, "", "containerd")
	rec = doRequest(h, "POST", "/v1/vms/plain/start", nil)
	wantProblem(t, rec, http.StatusServiceUnavailable, "", "containerd")
}

func TestMissingShareSubpathHasCode(t *testing.T) {
	dir := t.TempDir()
	team := filepath.Join(dir, "team-a")
	if err := os.Mkdir(team, 0o755); err != nil {
		t.Fatal(err)
	}
	svc := app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: "io.containerd.runc.v2",
			HostShares: []domain.HostShare{{Name: "accounts", HostPath: dir, ContainerPath: "/run/accounts", AllowSubpaths: true}}}))
	health := app.NewHealthService()
	t.Cleanup(health.Stop)
	h := httpapi.NewHandler(svc, health)

	create := func(name, share string) *httptest.ResponseRecorder {
		return doRequest(h, "POST", "/v1/vms", map[string]any{"name": name, "shares": []string{share}})
	}
	wantProblem(t, create("b", "accounts/team-b"), http.StatusBadRequest, "share_subpath_not_found",
		`host share "accounts/team-b": directory "`+filepath.Join(dir, "team-b")+`" does not exist: validation error`)
	// Other invalid shares have no code.
	wantProblem(t, create("c", "nope"), http.StatusBadRequest, "", "nope")

	if rec := create("a", "accounts/team-a"); rec.Code != http.StatusCreated {
		t.Fatalf("create a = %d %s", rec.Code, rec.Body)
	}
	if err := os.Remove(team); err != nil {
		t.Fatal(err)
	}
	wantProblem(t, doRequest(h, "POST", "/v1/vms/a/start", nil), http.StatusBadRequest, "share_subpath_not_found", "does not exist")
}

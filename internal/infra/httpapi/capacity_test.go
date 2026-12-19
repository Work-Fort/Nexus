// SPDX-License-Identifier: Apache-2.0
package httpapi_test

import (
	"context"
	"net/http"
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
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "/dev/shm") {
		t.Fatalf("create big = %d %s, want 503 naming /dev/shm", rec.Code, rec.Body)
	}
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
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "/dev/shm") {
		t.Fatalf("start kata = %d %s, want 503", rec.Code, rec.Body)
	}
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
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "RAM") {
		t.Fatalf("start plain = %d %s, want 503 naming RAM", rec.Code, rec.Body)
	}
}

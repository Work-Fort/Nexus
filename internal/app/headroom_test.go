// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
)

const (
	gib     = uint64(1) << 30
	kataRT  = "io.containerd.kata.v2"
	runcRT  = "io.containerd.runc.v2"
	shmSize = 32 * gib
)

type memProbe struct {
	shm    domain.ShmInfo
	shmErr error
	mem    domain.HostMemInfo
	memErr error
}

func (p *memProbe) Shm(context.Context) (domain.ShmInfo, error)         { return p.shm, p.shmErr }
func (p *memProbe) HostMem(context.Context) (domain.HostMemInfo, error) { return p.mem, p.memErr }

func roomyProbe() *memProbe {
	return &memProbe{
		shm: domain.ShmInfo{TotalBytes: shmSize, AvailableBytes: shmSize},
		mem: domain.HostMemInfo{MemTotalBytes: 64 * gib, MemAvailableBytes: 48 * gib},
	}
}

func newHeadroomSvc(p domain.HostMemoryProbe, cfg app.HeadroomConfig) (*app.VMService, *mockStore) {
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: runcRT}),
		app.WithHostMemory(p, cfg))
	return svc, store
}

func TestCreateKataHeadroom(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name    string
		runtime string
		memGiB  int
		probe   func(*memProbe)
		cfg     app.HeadroomConfig
		reject  bool
	}{
		{name: "fits", runtime: kataRT, memGiB: 8, cfg: app.DefaultHeadroomConfig()},
		{name: "bigger than shm", runtime: kataRT, memGiB: 33, cfg: app.DefaultHeadroomConfig(), reject: true},
		{name: "runc bigger than shm", runtime: runcRT, memGiB: 33, cfg: app.DefaultHeadroomConfig()},
		{name: "shm nearly full", runtime: kataRT, memGiB: 1, cfg: app.DefaultHeadroomConfig(), reject: true,
			probe: func(p *memProbe) { p.shm.AvailableBytes = gib }},
		{name: "shm nearly full, check off", runtime: kataRT, memGiB: 1, cfg: app.HeadroomConfig{},
			probe: func(p *memProbe) { p.shm.AvailableBytes = gib }},
		{name: "shm full, no memory declared", runtime: kataRT, cfg: app.DefaultHeadroomConfig(),
			probe: func(p *memProbe) { p.shm.AvailableBytes = 0 }},
		{name: "shm unreadable", runtime: kataRT, memGiB: 64, cfg: app.DefaultHeadroomConfig(),
			probe: func(p *memProbe) { p.shmErr = errors.New("missing") }},
		{name: "low host ram doesn't block create", runtime: kataRT, memGiB: 1, cfg: app.DefaultHeadroomConfig(),
			probe: func(p *memProbe) { p.mem.MemAvailableBytes = 0 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := roomyProbe()
			if tt.probe != nil {
				tt.probe(p)
			}
			svc, _ := newHeadroomSvc(p, tt.cfg)
			_, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Runtime: tt.runtime, MemoryGiB: tt.memGiB})
			if tt.reject != errors.Is(err, domain.ErrInsufficientCapacity) || (!tt.reject && err != nil) {
				t.Fatalf("err = %v, reject = %v", err, tt.reject)
			}
		})
	}
}

func TestStartHeadroom(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name    string
		runtime string
		memGiB  int
		probe   func(*memProbe)
		cfg     app.HeadroomConfig
		reject  bool
	}{
		{name: "fits", runtime: kataRT, memGiB: 8, cfg: app.DefaultHeadroomConfig()},
		{name: "low host ram, runc", runtime: runcRT, cfg: app.DefaultHeadroomConfig(), reject: true,
			probe: func(p *memProbe) { p.mem.MemAvailableBytes = gib }},
		{name: "low host ram, check off", runtime: runcRT, cfg: app.HeadroomConfig{MinShmFreeBytes: app.HeadroomAuto},
			probe: func(p *memProbe) { p.mem.MemAvailableBytes = gib }},
		{name: "host ram unreadable", runtime: runcRT, cfg: app.DefaultHeadroomConfig(),
			probe: func(p *memProbe) { p.memErr = errors.New("missing") }},
		{name: "shm nearly full, kata", runtime: kataRT, memGiB: 1, cfg: app.DefaultHeadroomConfig(), reject: true,
			probe: func(p *memProbe) { p.shm.AvailableBytes = gib }},
		{name: "shm nearly full, kata without memory", runtime: kataRT, cfg: app.DefaultHeadroomConfig(), reject: true,
			probe: func(p *memProbe) { p.shm.AvailableBytes = gib }},
		{name: "shm nearly full, runc", runtime: runcRT, memGiB: 8, cfg: app.DefaultHeadroomConfig(),
			probe: func(p *memProbe) { p.shm.AvailableBytes = gib }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := roomyProbe()
			svc, _ := newHeadroomSvc(p, tt.cfg)
			if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Runtime: tt.runtime, MemoryGiB: tt.memGiB}); err != nil {
				t.Fatal(err)
			}
			if tt.probe != nil {
				tt.probe(p)
			}
			err := svc.StartVM(ctx, "box")
			if tt.reject != errors.Is(err, domain.ErrInsufficientCapacity) || (!tt.reject && err != nil) {
				t.Fatalf("err = %v, reject = %v", err, tt.reject)
			}
		})
	}
}

func TestKataShmOvercommitRatio(t *testing.T) {
	ctx := context.Background()
	p := roomyProbe()
	cfg := app.DefaultHeadroomConfig()
	cfg.MaxKataShmRatio = 1.0
	svc, _ := newHeadroomSvc(p, cfg)
	for _, vm := range []struct {
		name, runtime string
		memGiB        int
	}{{"a", kataRT, 16}, {"b", kataRT, 12}, {"c", runcRT, 30}, {"d", kataRT, 8}} {
		if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: vm.name, Runtime: vm.runtime, MemoryGiB: vm.memGiB}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a", "b", "c"} {
		if err := svc.StartVM(ctx, name); err != nil {
			t.Fatalf("start %s: %v", name, err)
		}
	}
	got, err := svc.RunningKataMemory(ctx)
	if err != nil || got != 28*gib {
		t.Fatalf("RunningKataMemory = %d, %v; want 28 GiB", got, err)
	}
	// 28 GiB of Kata VMs running (runc doesn't count) + 8 GiB > 1.0 x 32 GiB.
	if err := svc.StartVM(ctx, "d"); !errors.Is(err, domain.ErrInsufficientCapacity) {
		t.Fatalf("start d = %v, want ErrInsufficientCapacity", err)
	}
	if err := svc.StopVM(ctx, "b"); err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, "d"); err != nil {
		t.Fatalf("start d after stopping b: %v", err)
	}
}

func TestNilHostMemoryProbe(t *testing.T) {
	ctx := context.Background()
	svc, _ := newHeadroomSvc(nil, app.DefaultHeadroomConfig())
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Runtime: kataRT, MemoryGiB: 1024}); err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, "box"); err != nil {
		t.Fatal(err)
	}
}

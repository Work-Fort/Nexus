// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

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
			_, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Runtime: tt.runtime, MemoryMiB: tt.memGiB << 10})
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
			if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Runtime: tt.runtime, MemoryMiB: tt.memGiB << 10}); err != nil {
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
		if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: vm.name, Runtime: vm.runtime, MemoryMiB: vm.memGiB << 10}); err != nil {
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
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", Runtime: kataRT, MemoryMiB: 1024 << 10}); err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, "box"); err != nil {
		t.Fatal(err)
	}
}

// newRatioSvc returns a service with /dev/shm of 32 GiB and a ratio of 1.
func newRatioSvc(t *testing.T) (*app.VMService, *memProbe) {
	t.Helper()
	p := roomyProbe()
	cfg := app.DefaultHeadroomConfig()
	cfg.MaxKataShmRatio = 1
	svc, _ := newHeadroomSvc(p, cfg)
	return svc, p
}

func createKata(svc *app.VMService, name string, memGiB int, tags ...string) error {
	_, err := svc.CreateVM(context.Background(), domain.CreateVMParams{Name: name, Runtime: kataRT, MemoryMiB: memGiB << 10, Tags: tags})
	return err
}

func wantNoErr(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func wantNoCapacity(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, domain.ErrInsufficientCapacity) {
		t.Fatalf("%s = %v, want ErrInsufficientCapacity", what, err)
	}
}

func TestReserveMemoryKataMemoryIsReserved(t *testing.T) {
	ctx := context.Background()
	svc, _ := newRatioSvc(t)
	wantNoErr(t, "create waiting", createKata(svc, "waiting", 16))
	wantNoErr(t, "create small", createKata(svc, "small", 8))
	wantNoErr(t, "create keep", createKata(svc, "keep", 20, domain.TagReserveMemory))

	// Reserved before its first start, while running, and once stopped.
	check := func(state string) {
		t.Helper()
		wantNoCapacity(t, state+": create ephemeral", createKata(svc, "eph", 16))
		wantNoCapacity(t, state+": start ephemeral", svc.StartVM(ctx, "waiting"))
	}
	check("created")
	wantNoErr(t, "start keep", svc.StartVM(ctx, "keep"))
	check("running")
	wantNoErr(t, "stop keep", svc.StopVM(ctx, "keep"))
	check("stopped")

	// The health check's figure has only what is running.
	if got, err := svc.RunningKataMemory(ctx); err != nil || got != 0 {
		t.Fatalf("RunningKataMemory = %d, %v; want 0", got, err)
	}
	// What the reservation leaves can be used, and keep still fits.
	wantNoErr(t, "start small", svc.StartVM(ctx, "small"))
	wantNoErr(t, "restart keep", svc.StartVM(ctx, "keep"))
}

func TestReserveMemoryKataStartIgnoresRatio(t *testing.T) {
	ctx := context.Background()
	svc, p := newRatioSvc(t)
	// Fill the cap with ephemeral VMs, then have one more VM become
	// persistent, so that the declared memory is over the cap.
	wantNoErr(t, "create keep", createKata(svc, "keep", 16))
	wantNoErr(t, "create eph", createKata(svc, "eph", 32))
	wantNoErr(t, "start eph", svc.StartVM(ctx, "eph"))
	wantNoCapacity(t, "start keep untagged", svc.StartVM(ctx, "keep"))
	if _, err := svc.SetTags(ctx, "keep", []string{domain.TagReserveMemory}); err != nil {
		t.Fatal(err)
	}

	p.shm.AvailableBytes = gib
	wantNoCapacity(t, "start keep with /dev/shm low", svc.StartVM(ctx, "keep"))
	p.shm.AvailableBytes = shmSize
	p.mem.MemAvailableBytes = gib
	wantNoCapacity(t, "start keep with host RAM low", svc.StartVM(ctx, "keep"))
	p.mem.MemAvailableBytes = 48 * gib
	p.shm = domain.ShmInfo{TotalBytes: 8 * gib, AvailableBytes: 8 * gib}
	wantNoCapacity(t, "start keep bigger than /dev/shm", svc.StartVM(ctx, "keep"))
	p.shm = domain.ShmInfo{TotalBytes: shmSize, AvailableBytes: shmSize}

	for range 2 {
		wantNoErr(t, "start keep", svc.StartVM(ctx, "keep"))
		wantNoErr(t, "stop keep", svc.StopVM(ctx, "keep"))
	}
}

func TestCreateReserveMemoryKataRespectsRatio(t *testing.T) {
	ctx := context.Background()
	svc, _ := newRatioSvc(t)
	wantNoErr(t, "create eph", createKata(svc, "eph", 8))
	wantNoErr(t, "start eph", svc.StartVM(ctx, "eph"))
	wantNoErr(t, "create keep", createKata(svc, "keep", 16, domain.TagReserveMemory))
	// 8 GiB running + 16 GiB reserved leave 8 GiB.
	wantNoCapacity(t, "create second", createKata(svc, "second", 9, domain.TagReserveMemory))
	wantNoErr(t, "create second", createKata(svc, "second", 8, domain.TagReserveMemory))
	wantNoCapacity(t, "create third", createKata(svc, "third", 1, domain.TagReserveMemory))
}

// A crash restart follows the same rules when the ratio is turned on while
// the declared memory is already over it.
func TestCrashRestartReserveMemoryIgnoresRatio(t *testing.T) {
	e := newCrashEnv(t)
	run := func(name string, memGiB int, tags ...string) string {
		return e.run(domain.CreateVMParams{Name: name, Runtime: kataRT, MemoryMiB: memGiB << 10, Tags: tags,
			RestartPolicy: domain.RestartPolicyAlways, RestartStrategy: domain.RestartStrategyFixed})
	}
	run("big", 32)
	keep := run("keep", 16, domain.TagReserveMemory)
	eph := run("eph", 16)
	cfg := app.DefaultHeadroomConfig()
	cfg.MaxKataShmRatio = 1
	app.WithHostMemory(roomyProbe(), cfg)(e.svc)

	e.crash(keep)
	e.wantRestartAfter(keep, 5*time.Second)
	e.crash(eph)
	e.wantNoRestart(eph)
}

func TestDoNotReapAloneReservesNothing(t *testing.T) {
	ctx := context.Background()
	svc, _ := newRatioSvc(t)
	wantNoErr(t, "create sleeper", createKata(svc, "sleeper", 20, domain.TagDoNotReap))
	wantNoErr(t, "start sleeper", svc.StartVM(ctx, "sleeper"))
	wantNoErr(t, "stop sleeper", svc.StopVM(ctx, "sleeper"))
	// A stopped do-not-reap VM is not counted: the whole cap stays free.
	wantNoErr(t, "create big", createKata(svc, "big", 32))
}

// A start with secret files also needs room for their tmpfs.
func TestStartHeadroomCountsSecretsTmpfs(t *testing.T) {
	ctx := context.Background()
	p := roomyProbe()
	store := newMockStore()
	svc := app.NewVMService(store, newMockRuntime(), &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "alpine", DefaultRuntime: runcRT}),
		app.WithHostMemory(p, app.HeadroomConfig{MinShmFreeBytes: app.HeadroomAuto, MinHostMemFreeBytes: gib}),
		app.WithSecretFS(newFakeSecretFS()))
	p.mem.MemAvailableBytes = gib + domain.SecretsTmpfsBytes/2
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "plain"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, "plain"); err != nil {
		t.Fatalf("start without secret files: %v", err)
	}
	if _, err := svc.CreateVM(ctx, domain.CreateVMParams{Name: "box", SecretFiles: []domain.SecretFile{{Name: "t", Content: domain.SecretContent("x")}}}); err != nil {
		t.Fatal(err)
	}
	if err := svc.StartVM(ctx, "box"); !errors.Is(err, domain.ErrInsufficientCapacity) {
		t.Fatalf("start with secret files: err = %v, want insufficient capacity", err)
	}
}

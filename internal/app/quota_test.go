// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"testing"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// gate holds the first caller of block until open is called.
type gate struct {
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func newGate() *gate {
	return &gate{entered: make(chan struct{}), release: make(chan struct{})}
}

func (g *gate) block() {
	first := false
	g.once.Do(func() { first = true })
	if first {
		close(g.entered)
		<-g.release
	}
}

// slowStorage and slowRuntime stand in for the slow work done between a quota
// check and the store write. They keep no state, so they are race-free.
type slowStorage struct {
	domain.Storage
	gate *gate
	log  *volumeLog
}

// volumeLog records how volumes were materialised and limited.
type volumeLog struct {
	mu       sync.Mutex
	calls    []string
	quotaErr error
	restored func() // runs as a volume is restored
	// receiveErr, if set, fails ReceiveVolume for the named volume.
	receiveErr map[string]error
	// cloneErr, if set, fails the cloneFailAt-th CloneVolume (1-based).
	cloneErr    error
	cloneFailAt int
	clones      int
}

func (l *volumeLog) add(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls = append(l.calls, fmt.Sprintf(format, args...))
}

func (s slowStorage) SetVolumeQuota(ctx context.Context, name string, size uint64) error {
	s.log.add("quota %s=%d", name, size)
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.log.quotaErr
}

func (s slowStorage) CreateVolume(_ context.Context, name string, _ uint64) (string, error) {
	s.gate.block()
	return "/drives/" + name, nil
}
func (s slowStorage) DeleteVolume(_ context.Context, name string) error {
	s.log.add("delete %s", name)
	return nil
}
func (s slowStorage) SnapshotVolume(context.Context, string, string) error {
	s.gate.block()
	return nil
}
func (s slowStorage) CloneVolume(_ context.Context, _, name string) error {
	s.log.add("clone %s", name)
	s.log.mu.Lock()
	defer s.log.mu.Unlock()
	s.log.clones++
	if s.log.cloneErr != nil && s.log.clones == s.log.cloneFailAt {
		return s.log.cloneErr
	}
	return nil
}
func (s slowStorage) DeleteVolumeSnapshot(context.Context, string) error { return nil }

type slowRuntime struct {
	*mockRuntime
	gate *gate
}

func (r slowRuntime) Create(ctx context.Context, id, image, handler string, opts ...domain.CreateOpt) error {
	r.gate.block()
	return r.mockRuntime.Create(ctx, id, image, handler, opts...)
}

func (r slowRuntime) ImportImage(ctx context.Context, src io.Reader) (string, error) {
	r.gate.block()
	return r.mockRuntime.ImportImage(ctx, src)
}

func (r slowRuntime) SetSnapshotQuota(ctx context.Context, name string, size int64) error {
	r.gate.block()
	return r.mockRuntime.SetSnapshotQuota(ctx, name, size)
}

const quotaPolicy = `{
	"nexus": [
		{"principals": ["agent-a"], "capabilities": ["vm:launch", "drive:create"], "limits": {
			"max_vms": %d, "max_storage_gib": 2, "max_cores": 4, "max_idle_minutes": 30,
			"allow_do_not_reap": true, "max_persistent_vms": 1
		}},
		{"principals": ["agent-admin"], "capabilities": ["node:admin"], "limits": {"allow_do_not_reap": true}}
	]
}`

type quotaEnv struct {
	svc          *app.VMService
	store        infra.Store
	gate         *gate
	runtime      *mockRuntime
	volumes      *volumeLog
	agent, admin context.Context
	loopback     context.Context
}

func newQuotaEnv(t *testing.T, maxVMs int) quotaEnv {
	t.Helper()
	return newPolicyEnv(t, fmt.Sprintf(quotaPolicy, maxVMs))
}

// newPolicyEnv is newQuotaEnv with policy as the node's policy.
func newPolicyEnv(t *testing.T, policy string, opts ...func(*app.VMService)) quotaEnv {
	t.Helper()
	pe, err := auth.ParsePolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	var store infra.Store
	store, err = sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	g := newGate()
	rt := newMockRuntime()
	volumes := &volumeLog{}
	svc := app.NewVMService(store, slowRuntime{rt, g}, &cni.NoopNetwork{},
		append([]func(*app.VMService){app.WithStorage(store, slowStorage{gate: g, log: volumes}),
			app.WithSnapshotStore(store), app.WithDeviceStore(store)}, opts...)...)
	svc.SetPolicyProvider(auth.AppPolicyProvider(func() *auth.PolicyEngine { return pe }))
	as := func(subject, method string) context.Context {
		return auth.WithPrincipal(context.Background(), auth.Principal{Subject: subject, AuthMethod: method})
	}
	return quotaEnv{
		svc: svc, store: store, gate: g, runtime: rt, volumes: volumes,
		agent: as("agent-a", "apikey"), admin: as("agent-admin", "apikey"), loopback: as("loopback", "loopback"),
	}
}

// openGate skips the blocking, for tests with no concurrency.
func (e quotaEnv) openGate() {
	close(e.gate.release)
}

func wantForbidden(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("%s: err = %v, want ErrForbidden", what, err)
	}
}

func TestCreateOwnerCannotBeSpoofed(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()

	_, err := e.svc.CreateVM(e.agent, domain.CreateVMParams{Name: "spoof", Owner: "someone-else", Cores: 1})
	wantForbidden(t, "CreateVM", err)
	_, err = e.svc.CreateDrive(e.agent, domain.CreateDriveParams{Name: "spoof", Size: "1Mi", MountPath: "/d", Owner: "someone-else"})
	wantForbidden(t, "CreateDrive", err)

	check := func(what, got, want string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got != want {
			t.Fatalf("%s: owner = %q, want %q", what, got, want)
		}
	}
	for i, tc := range []struct {
		ctx              context.Context
		requested, owner string
	}{
		{e.agent, "", "agent-a"},
		{e.agent, "agent-a", "agent-a"},
		{e.admin, "someone-else", "someone-else"},
		{e.admin, "", "agent-admin"},
		{e.loopback, "someone-else", "someone-else"},
	} {
		name := fmt.Sprintf("ok-%d", i)
		vm, err := e.svc.CreateVM(tc.ctx, domain.CreateVMParams{Name: name, Owner: tc.requested, Cores: 1})
		if err != nil {
			t.Fatalf("CreateVM %s: %v", name, err)
		}
		check("CreateVM "+name, vm.Owner, tc.owner, nil)
		d, err := e.svc.CreateDrive(tc.ctx, domain.CreateDriveParams{Name: name, Size: "1Mi", MountPath: "/d", Owner: tc.requested})
		if err != nil {
			t.Fatalf("CreateDrive %s: %v", name, err)
		}
		check("CreateDrive "+name, d.Owner, tc.owner, nil)
	}
}

func TestSetTagsDoNotReapNeedsOwnership(t *testing.T) {
	e := newQuotaEnv(t, 5)
	e.openGate()
	tag := []string{domain.TagDoNotReap}
	for name, owner := range map[string]string{"other": "someone-else", "unowned": ""} {
		vm, err := e.svc.CreateVM(e.loopback, domain.CreateVMParams{Name: name, Owner: owner})
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.svc.SetTags(e.agent, vm.ID, tag)
		wantForbidden(t, "SetTags "+name, err)
		if _, err := e.svc.SetTags(e.agent, vm.ID, []string{"plain"}); err != nil {
			t.Fatalf("SetTags plain on %s: %v", name, err)
		}
		if _, err := e.svc.SetTags(e.admin, vm.ID, tag); err != nil {
			t.Fatalf("admin SetTags on %s: %v", name, err)
		}
	}
}

// Each case starts one request, holds it between its quota check and its store
// write, and then makes a second request that only fits if the first is ignored.
func TestQuotaCountsInFlightRequests(t *testing.T) {
	createVM := func(name string, tags ...string) func(quotaEnv) error {
		return func(e quotaEnv) error {
			_, err := e.svc.CreateVM(e.agent, domain.CreateVMParams{Name: name, Tags: tags, Cores: 1})
			return err
		}
	}
	createDrive := func(name, size string) func(quotaEnv) error {
		return func(e quotaEnv) error {
			_, err := e.svc.CreateDrive(e.agent, domain.CreateDriveParams{Name: name, Size: size, MountPath: "/d"})
			return err
		}
	}
	setPersistent := func(e quotaEnv) error {
		_, err := e.svc.SetTags(e.agent, "existing", []string{domain.TagDoNotReap})
		return err
	}
	cloneSeed := func(e quotaEnv) error {
		_, err := e.svc.CloneDrive(e.agent, app.CloneDriveParams{SourceVolumeRef: "seed", Name: "copy"})
		return err
	}
	tests := []struct {
		name          string
		maxVMs        int
		first, second func(quotaEnv) error
	}{
		{"max_vms", 2, createVM("first"), createVM("second")},
		{"max_persistent_vms across create", 9, createVM("first", domain.TagDoNotReap), createVM("second", domain.TagDoNotReap)},
		{"max_persistent_vms across create and SetTags", 9, createVM("first", domain.TagDoNotReap), setPersistent},
		{"max_storage_gib across drives", 9, createDrive("first", "1Gi"), createDrive("second", "1Gi")},
		{"max_storage_gib across clone and create", 9, cloneSeed, createDrive("second", "1025Mi")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newQuotaEnv(t, tt.maxVMs)
			// Seed past the gate: a VM for SetTags and a 512 MiB drive to clone.
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(e.store.Create(e.agent, &domain.VM{
				ID: "vm-existing", Name: "existing", Owner: "agent-a", State: domain.VMStateStopped,
				RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
			}))
			must(e.store.CreateDrive(e.agent, &domain.Drive{
				ID: "drv-seed", Name: "seed", Owner: "agent-a", SizeBytes: 1 << 29, MountPath: "/s",
			}))

			done := make(chan error, 1)
			go func() { done <- tt.first(e) }()
			<-e.gate.entered
			err := tt.second(e)
			close(e.gate.release)
			wantForbidden(t, "second request", err)
			must(<-done)
		})
	}
}

// A failed request must give its reservation back.
func TestQuotaReservationReleasedOnFailure(t *testing.T) {
	e := newQuotaEnv(t, 1)
	e.openGate()
	if _, err := e.svc.CreateVM(e.agent, domain.CreateVMParams{Name: "bad", RestartPolicy: "nope", Cores: 1}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("invalid create: %v", err)
	}
	if _, err := e.svc.CreateVM(e.agent, domain.CreateVMParams{Name: "bad", NetworkID: "missing", Cores: 1}); err == nil {
		t.Fatal("create with a missing network succeeded")
	}
	if _, err := e.svc.CreateVM(e.agent, domain.CreateVMParams{Name: "good", Cores: 1}); err != nil {
		t.Fatalf("create after failures: %v", err)
	}
}

func TestQuotaParallelRequests(t *testing.T) {
	e := newQuotaEnv(t, 3)
	e.openGate()
	for _, id := range []string{"a", "b", "c"} {
		if err := e.store.Create(e.agent, &domain.VM{
			ID: "vm-" + id, Name: id, Owner: "agent-a", State: domain.VMStateStopped,
			RestartPolicy: domain.RestartPolicyNone, RestartStrategy: domain.RestartStrategyBackoff,
		}); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for _, id := range []string{"a", "b", "c"} {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, err := e.svc.SetTags(e.agent, id, []string{domain.TagDoNotReap})
			if err != nil && !errors.Is(err, domain.ErrForbidden) {
				t.Errorf("SetTags: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			_, err := e.svc.CreateDrive(e.agent, domain.CreateDriveParams{Name: "d-" + id, Size: "1Gi", MountPath: "/d"})
			if err != nil && !errors.Is(err, domain.ErrForbidden) {
				t.Errorf("CreateDrive: %v", err)
			}
		}()
	}
	wg.Wait()

	vms, err := e.store.List(e.agent, domain.VMFilter{Tags: []string{domain.TagDoNotReap}})
	if err != nil || len(vms) != 1 {
		t.Fatalf("persistent VMs = %d, %v; want 1", len(vms), err)
	}
	drives, err := e.store.ListDrives(e.agent)
	if err != nil || len(drives) != 2 {
		t.Fatalf("drives = %d, %v; want 2", len(drives), err)
	}
}

func (s slowStorage) ReceiveVolume(_ context.Context, name string, _ io.Reader, maxBytes uint64) error {
	s.log.add("receive %s max=%d", name, maxBytes)
	return s.log.receiveErr[name]
}
func (s slowStorage) RestoreVolume(_ context.Context, _, name string) error {
	s.log.add("restore %s", name)
	if s.log.restored != nil {
		s.log.restored()
	}
	return nil
}
func (s slowStorage) VolumePath(name string) string { return "/drives/" + name }

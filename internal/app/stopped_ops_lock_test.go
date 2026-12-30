// SPDX-License-Identifier: Apache-2.0
package app_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Work-Fort/Nexus/internal/app"
	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/cni"
	"github.com/Work-Fort/Nexus/internal/infra/sqlite"
)

// opPause holds up the next call of one runtime or storage operation until
// released.
type opPause struct {
	mu      sync.Mutex
	op      string
	entered chan struct{}
	release chan struct{}
}

// arm makes the next call of op wait. It returns a channel closed once the call
// waits, and a function that lets it go on.
func (p *opPause) arm(op string) (entered <-chan struct{}, release func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.op, p.entered, p.release = op, make(chan struct{}), make(chan struct{})
	rel := p.release
	var once sync.Once
	return p.entered, func() { once.Do(func() { close(rel) }) }
}

func (p *opPause) hit(op string) {
	p.mu.Lock()
	if p.op != op {
		p.mu.Unlock()
		return
	}
	p.op = ""
	entered, release := p.entered, p.release
	p.mu.Unlock()
	close(entered)
	<-release
}

// lockOpsRuntime is a crashRuntime whose operations on a stopped VM can be
// held up.
type lockOpsRuntime struct {
	*crashRuntime
	pause *opPause
}

func (r *lockOpsRuntime) Recreate(ctx context.Context, id, image, runtime string, opts ...domain.CreateOpt) error {
	r.pause.hit("recreate")
	return r.crashRuntime.Recreate(ctx, id, image, runtime, opts...)
}

func (r *lockOpsRuntime) SnapshotRootfs(ctx context.Context, id, name string) error {
	r.pause.hit("snapshot-rootfs")
	return r.crashRuntime.SnapshotRootfs(ctx, id, name)
}

func (r *lockOpsRuntime) RestoreRootfs(ctx context.Context, snap, id string) error {
	r.pause.hit("restore-rootfs")
	return r.crashRuntime.RestoreRootfs(ctx, snap, id)
}

func (r *lockOpsRuntime) ExportImage(ctx context.Context, image string, w io.Writer) error {
	r.pause.hit("export-image")
	return r.crashRuntime.ExportImage(ctx, image, w)
}

type lockOpsStorage struct {
	*mockStorage
	pause *opPause
}

func (s lockOpsStorage) SnapshotVolume(ctx context.Context, src, name string) error {
	s.pause.hit("snapshot-volume")
	return s.mockStorage.SnapshotVolume(ctx, src, name)
}

type lockOpsEnv struct {
	*crashEnv
	pause *opPause
}

func newLockOpsEnv(t *testing.T) *lockOpsEnv {
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	e := newStopEnv(t) // shuts the service down before the store closes
	cr := &crashRuntime{
		crashingRuntime: &crashingRuntime{stopRuntime: e.rt, events: make(chan string), seen: make(chan struct{})},
		starts:          map[string]int{},
	}
	p := &opPause{}
	e.svc = app.NewVMService(store, &lockOpsRuntime{crashRuntime: cr, pause: p}, &cni.NoopNetwork{},
		app.WithConfig(e.cfg), app.WithStopClock(e.clock.now, e.clock.after),
		app.WithStorage(store, lockOpsStorage{mockStorage: newMockStorage(), pause: p}),
		app.WithDeviceStore(store), app.WithSnapshotStore(store))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e.svc.StartCrashMonitor(ctx)
	return &lockOpsEnv{crashEnv: &crashEnv{stopEnv: e, cr: cr, stopMonitor: cancel}, pause: p}
}

func (e *lockOpsEnv) drive(name string) *domain.Drive {
	e.t.Helper()
	d, err := e.svc.CreateDrive(context.Background(), domain.CreateDriveParams{Name: name, Size: "1M", MountPath: "/" + name})
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

func (e *lockOpsEnv) device(name string) *domain.Device {
	e.t.Helper()
	d, err := e.svc.CreateDevice(context.Background(), domain.CreateDeviceParams{
		Name: name, HostPath: "/dev/null", ContainerPath: "/dev/" + name, Permissions: "rw",
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return d
}

func (e *lockOpsEnv) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// stoppedOp is an operation that needs VM id to be stopped. setup prepares it,
// pause names the step at which it holds the VM's lock.
type stoppedOp struct {
	name  string
	pause string
	setup func(e *lockOpsEnv, id string) func() error
}

func stoppedOps() []stoppedOp {
	ctx := context.Background()
	return []stoppedOp{
		{"attach drive", "recreate", func(e *lockOpsEnv, id string) func() error {
			d := e.drive("data")
			return func() error { return e.svc.AttachDrive(ctx, d.ID, id) }
		}},
		{"detach drive", "recreate", func(e *lockOpsEnv, id string) func() error {
			d := e.drive("data")
			e.must(e.svc.AttachDrive(ctx, d.ID, id))
			return func() error { return e.svc.DetachDriveFromVM(ctx, d.ID, id) }
		}},
		{"detach only drive", "recreate", func(e *lockOpsEnv, id string) func() error {
			d := e.drive("data")
			e.must(e.svc.AttachDrive(ctx, d.ID, id))
			return func() error { return e.svc.DetachDrive(ctx, d.ID) }
		}},
		{"attach device", "recreate", func(e *lockOpsEnv, id string) func() error {
			d := e.device("dev")
			return func() error { return e.svc.AttachDevice(ctx, d.ID, id) }
		}},
		{"detach device", "recreate", func(e *lockOpsEnv, id string) func() error {
			d := e.device("dev")
			e.must(e.svc.AttachDevice(ctx, d.ID, id))
			return func() error { return e.svc.DetachDevice(ctx, d.ID) }
		}},
		{"create snapshot", "snapshot-rootfs", func(e *lockOpsEnv, id string) func() error {
			return func() error { _, err := e.svc.CreateSnapshot(ctx, id, "s1"); return err }
		}},
		{"restore snapshot", "restore-rootfs", func(e *lockOpsEnv, id string) func() error {
			_, err := e.svc.CreateSnapshot(ctx, id, "s1")
			e.must(err)
			return func() error { return e.svc.RestoreSnapshot(ctx, id, "s1") }
		}},
		{"export", "export-image", func(e *lockOpsEnv, id string) func() error {
			return func() error { return e.svc.ExportVM(ctx, id, false, io.Discard) }
		}},
		{"clone drive", "snapshot-volume", func(e *lockOpsEnv, id string) func() error {
			d := e.drive("data")
			e.must(e.svc.AttachDrive(ctx, d.ID, id))
			return func() error {
				_, err := e.svc.CloneDrive(ctx, app.CloneDriveParams{SourceVolumeRef: d.ID, Name: "copy"})
				return err
			}
		}},
	}
}

// goErr runs f and returns a channel that gets its result.
func goErr(f func() error) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- f() }()
	return ch
}

func waitErr(t *testing.T, what string, ch <-chan error) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return", what)
		return nil
	}
}

func waitCh(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// A start waits for an operation on the stopped VM, and goes ahead after it.
func TestStoppedOps_StartWaits(t *testing.T) {
	for _, op := range stoppedOps() {
		t.Run(op.name, func(t *testing.T) {
			e := newLockOpsEnv(t)
			id := e.run(domain.CreateVMParams{MemoryMiB: 512})
			e.stopNow(id)
			run := op.setup(e, id)

			entered, release := e.pause.arm(op.pause)
			defer release()
			opDone := goErr(run)
			waitCh(t, op.name+" to hold up", entered)
			if !e.svc.VMLocked(id) {
				t.Fatalf("%s runs without the vm's lock", op.name)
			}
			startDone := goErr(func() error { return e.svc.StartVM(context.Background(), id) })
			eventually(t, "start to wait for the lock", func() bool { return e.svc.VMLockWaiters(id) == 1 })
			select {
			case err := <-startDone:
				t.Fatalf("start returned during %s: %v", op.name, err)
			default:
			}
			if st := e.get(id).State; st == domain.VMStateRunning {
				t.Fatalf("vm started during %s", op.name)
			}

			release()
			if err := waitErr(t, op.name, opDone); err != nil {
				t.Fatalf("%s: %v", op.name, err)
			}
			if err := waitErr(t, "start", startDone); err != nil {
				t.Fatalf("start after %s: %v", op.name, err)
			}
			if st := e.get(id).State; st != domain.VMStateRunning {
				t.Fatalf("state = %s, want running", st)
			}
		})
	}
}

// A pending crash restart waits for an operation on the stopped VM, and then
// runs.
func TestStoppedOps_PendingRestartWaits(t *testing.T) {
	for _, op := range stoppedOps() {
		t.Run(op.name, func(t *testing.T) {
			e := newLockOpsEnv(t)
			id := e.runAlways("vm", domain.RestartStrategyFixed)
			e.crash(id)
			run := op.setup(e, id) // the restart is pending until the clock moves
			before := e.starts(id)

			entered, release := e.pause.arm(op.pause)
			defer release()
			opDone := goErr(run)
			waitCh(t, op.name+" to hold up", entered)
			// The restart is due: it runs on the clock's goroutine, here.
			advanced := goErr(func() error { e.clock.advance(5 * time.Second); return nil })
			eventually(t, "restart to wait for the lock", func() bool { return e.svc.VMLockWaiters(id) == 1 })
			if n := e.starts(id); n != before {
				t.Fatalf("vm restarted during %s", op.name)
			}

			release()
			if err := waitErr(t, op.name, opDone); err != nil {
				t.Fatalf("%s: %v", op.name, err)
			}
			waitErr(t, "restart", advanced) //nolint:errcheck // always nil
			if n := e.starts(id); n != before+1 || e.get(id).State != domain.VMStateRunning {
				t.Fatalf("vm not restarted after %s: starts %d -> %d, %+v", op.name, before, n, e.get(id))
			}
		})
	}
}

// A slow export of one VM holds up nothing on another.
func TestStoppedOps_SlowExportDoesNotHoldUpOtherVMs(t *testing.T) {
	ctx := context.Background()
	e := newLockOpsEnv(t)
	a := e.run(domain.CreateVMParams{Name: "a"})
	e.stopNow(a)
	b := e.run(domain.CreateVMParams{Name: "b"})
	e.stopNow(b)

	entered, release := e.pause.arm("export-image")
	defer release()
	exportDone := goErr(func() error { return e.svc.ExportVM(ctx, a, false, io.Discard) })
	waitCh(t, "export to hold up", entered)

	d := e.drive("data")
	e.must(e.svc.AttachDrive(ctx, d.ID, b))
	_, err := e.svc.CreateSnapshot(ctx, b, "s1")
	e.must(err)
	e.must(e.svc.ExportVM(ctx, b, false, io.Discard))
	e.must(e.svc.StartVM(ctx, b))
	e.stopNow(b)
	e.must(e.svc.StartVM(ctx, b))
	if st := e.get(a).State; st == domain.VMStateRunning {
		t.Fatal("vm a started during its export")
	}

	release()
	if err := waitErr(t, "export", exportDone); err != nil {
		t.Fatal(err)
	}
}

// migrateTarget is a destination node whose import can fail or be held up.
type migrateTarget struct {
	svc  *app.VMService
	srv  *httptest.Server
	fail bool
	hold chan struct{} // if set, an import waits for it to close
	in   chan struct{} // gets a value when an import arrives
}

func newMigrateTarget(t *testing.T, fail bool) *migrateTarget {
	tg := &migrateTarget{fail: fail, in: make(chan struct{}, 1)}
	tg.svc = app.NewVMService(newMockStore(), newMockRuntime(), &cni.NoopNetwork{},
		app.WithConfig(app.VMServiceConfig{DefaultImage: "img", DefaultRuntime: "runc"}))
	h := importHandler(tg.svc)
	tg.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case tg.in <- struct{}{}:
		default:
		}
		if tg.hold != nil {
			<-tg.hold
		}
		if tg.fail {
			_, _ = io.Copy(io.Discard, r.Body)
			http.Error(w, "no room", http.StatusInsufficientStorage)
			return
		}
		h(w, r)
	}))
	t.Cleanup(tg.srv.Close)
	return tg
}

func (tg *migrateTarget) vms(t *testing.T) []*domain.VM {
	t.Helper()
	vms, err := tg.svc.ListVMs(context.Background(), domain.VMFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return vms
}

func TestMigrateVM_Lock(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		running bool
		fail    bool
	}{
		{"stopped", false, false},
		{"running", true, false},
		{"stopped, destination fails", false, true},
		{"running, destination fails", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newLockOpsEnv(t)
			id := e.run(domain.CreateVMParams{})
			e.rt.signalFn = func() error { e.rt.exit(id); return nil }
			if !tc.running {
				e.stopNow(id)
			}
			tg := newMigrateTarget(t, tc.fail)
			tg.hold = make(chan struct{})
			released := false
			release := func() {
				if !released {
					released = true
					close(tg.hold)
				}
			}
			defer release()

			migDone := goErr(func() error {
				_, err := e.svc.MigrateVM(ctx, id, "", tg.srv.URL, true)
				return err
			})
			waitCh(t, "the upload", tg.in)
			if !e.svc.VMLocked(id) {
				t.Fatal("upload runs without the vm's lock")
			}
			if st := e.get(id).State; st == domain.VMStateRunning {
				t.Fatal("vm runs during its upload")
			}
			startDone := goErr(func() error { return e.svc.StartVM(ctx, id) })
			eventually(t, "start to wait for the lock", func() bool { return e.svc.VMLockWaiters(id) == 1 })

			release()
			err := waitErr(t, "migrate", migDone)
			startErr := waitErr(t, "start", startDone)
			if tc.fail {
				if err == nil {
					t.Fatal("migrate succeeded, want the destination's error")
				}
				if len(tg.vms(t)) != 0 {
					t.Fatal("destination has the vm")
				}
				vm := e.get(id)
				if tc.running {
					// Started again by the rollback, before the waiting start.
					if vm.State != domain.VMStateRunning || !errors.Is(startErr, domain.ErrInvalidState) {
						t.Fatalf("state %s, start = %v; want running and already running", vm.State, startErr)
					}
				} else if vm.State != domain.VMStateRunning || startErr != nil {
					t.Fatalf("state %s, start = %v; want the waiting start to go ahead", vm.State, startErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("migrate: %v", err)
			}
			if !errors.Is(startErr, domain.ErrNotFound) {
				t.Fatalf("start after migrate = %v, want ErrNotFound", startErr)
			}
			if _, err := e.svc.GetVM(ctx, id); !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("source vm still there: %v", err)
			}
			vms := tg.vms(t)
			if len(vms) != 1 {
				t.Fatalf("destination has %d vms", len(vms))
			}
			want := domain.VMStateCreated
			if tc.running {
				want = domain.VMStateRunning
			}
			if vms[0].State != want {
				t.Fatalf("destination state = %s, want %s", vms[0].State, want)
			}
		})
	}
}

// Migrating cancels a pending crash restart, also when it fails.
func TestMigrateVM_CancelsPendingRestart(t *testing.T) {
	e := newLockOpsEnv(t)
	id := e.runAlways("vm", domain.RestartStrategyFixed)
	e.crash(id)
	tg := newMigrateTarget(t, true)
	if _, err := e.svc.MigrateVM(context.Background(), id, "", tg.srv.URL, true); err == nil {
		t.Fatal("migrate succeeded, want the destination's error")
	}
	e.wantNoRestart(id)
	if st := e.get(id).State; st != domain.VMStateStopped {
		t.Fatalf("state = %s, want stopped", st)
	}
}

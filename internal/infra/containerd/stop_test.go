// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// fakeStopTask exits on SIGKILL, or when told to.
type fakeStopTask struct {
	mu        sync.Mutex
	signals   []syscall.Signal
	signalErr error
	exited    chan struct{}
	waitErrs  []error // delivered by the first waits instead of an exit
	onSignal  func(*fakeStopTask)
	hang      map[syscall.Signal]bool // Kill blocks until its ctx ends
	waitErr   error                   // returned by Wait itself
}

func (f *fakeStopTask) exit() { close(f.exited) }

func (f *fakeStopTask) Wait(ctx context.Context) (<-chan client.ExitStatus, error) {
	ch := make(chan client.ExitStatus, 1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.waitErr != nil {
		return nil, f.waitErr
	}
	if len(f.waitErrs) > 0 {
		ch <- *client.NewExitStatus(client.UnknownExitStatus, time.Time{}, f.waitErrs[0])
		f.waitErrs = f.waitErrs[1:]
		return ch, nil
	}
	go func() {
		select {
		case <-f.exited:
			ch <- *client.NewExitStatus(0, time.Now(), nil)
		case <-ctx.Done():
			ch <- *client.NewExitStatus(client.UnknownExitStatus, time.Time{}, ctx.Err())
		}
	}()
	return ch, nil
}

func (f *fakeStopTask) Kill(ctx context.Context, sig syscall.Signal, _ ...client.KillOpts) error {
	f.mu.Lock()
	f.signals = append(f.signals, sig)
	err := f.signalErr
	hang := f.hang[sig]
	f.mu.Unlock()
	if hang {
		<-ctx.Done()
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if sig == syscall.SIGKILL {
		f.exit()
	} else if f.onSignal != nil {
		f.onSignal(f)
	}
	return nil
}

// errAny stands for any error in test tables.
var errAny = errors.New("any error")

func TestSignalAndWait(t *testing.T) {
	shortStopTimeouts(t)
	retry := stopWaitRetry
	stopWaitRetry = time.Millisecond
	t.Cleanup(func() { stopWaitRetry = retry })

	closed := make(chan struct{})
	close(closed)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	exitLate := func(f *fakeStopTask) { time.AfterFunc(20*time.Millisecond, f.exit) }
	const usr2, term, kill = syscall.SIGUSR2, syscall.SIGTERM, syscall.SIGKILL

	for _, tc := range []struct {
		name         string
		ctx          context.Context
		sig          syscall.Signal
		cfg          domain.StopConfig
		task         *fakeStopTask
		want         []syscall.Signal
		wantErr      error
		wantSignaled bool
	}{
		{name: "exits within its grace", sig: usr2, cfg: domain.StopConfig{Grace: time.Minute}, task: &fakeStopTask{onSignal: exitLate}, want: []syscall.Signal{usr2}},
		{name: "overruns its grace", cfg: domain.StopConfig{Grace: time.Millisecond}, want: []syscall.Signal{term, kill}},
		{name: "caller gives up", ctx: canceled, want: []syscall.Signal{term, kill}},
		{name: "already exited", task: &fakeStopTask{signalErr: errdefs.ErrNotFound}, want: []syscall.Signal{term}},
		{name: "controlled, exits", cfg: domain.StopConfig{Control: &domain.StopControl{}}, task: &fakeStopTask{onSignal: exitLate}, want: []syscall.Signal{term}, wantSignaled: true},
		{name: "controlled, killed", cfg: domain.StopConfig{Control: &domain.StopControl{Kill: closed}}, want: []syscall.Signal{term, kill}, wantSignaled: true},
		{name: "controlled, abandoned", ctx: canceled, cfg: domain.StopConfig{Control: &domain.StopControl{}}, want: []syscall.Signal{term}, wantErr: context.Canceled, wantSignaled: true},
		{name: "resumed, killed without a new signal", cfg: domain.StopConfig{Control: &domain.StopControl{Kill: closed, SkipSignal: true}}, want: []syscall.Signal{kill}},
		{name: "lost connection is not an exit", cfg: domain.StopConfig{Control: &domain.StopControl{}}, task: &fakeStopTask{waitErrs: []error{errors.New("unavailable"), errors.New("unavailable")}, onSignal: exitLate}, want: []syscall.Signal{term}, wantSignaled: true},
		{name: "broken stream on the stop signal: killed", cfg: domain.StopConfig{Grace: time.Hour}, task: &fakeStopTask{signalErr: errors.New("ttrpc: closed")}, want: []syscall.Signal{term, kill}},
		{name: "shim unavailable on the stop signal: killed", cfg: domain.StopConfig{Control: &domain.StopControl{}}, task: &fakeStopTask{signalErr: errgrpc.ToGRPC(errdefs.ErrUnavailable)}, want: []syscall.Signal{term, kill}},
		{name: "other signal error is reported", task: &fakeStopTask{signalErr: errors.New("permission denied")}, want: []syscall.Signal{term}, wantErr: errAny},
		{name: "broken stream on wait: killed", task: &fakeStopTask{waitErr: errors.New("stream error: closed")}, want: []syscall.Signal{kill}},
		{name: "other wait error is reported", task: &fakeStopTask{waitErr: errors.New("permission denied")}, wantErr: errAny},
		{name: "task removed while waiting", cfg: domain.StopConfig{Control: &domain.StopControl{}}, task: &fakeStopTask{waitErrs: []error{errgrpc.ToGRPC(errdefs.ErrNotFound)}}, want: []syscall.Signal{term}, wantSignaled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := tc.task
			if task == nil {
				task = &fakeStopTask{}
			}
			task.exited = make(chan struct{})
			ctx, sig := tc.ctx, tc.sig
			if ctx == nil {
				ctx = context.Background()
			}
			if sig == 0 {
				sig = term
			}
			signaled := 0
			if tc.cfg.Control != nil {
				tc.cfg.Control.Signaled = func() { signaled++ }
			}
			var err error
			within(t, func() { err = signalAndWait(ctx, context.Background(), task, sig, tc.cfg) })
			if tc.wantErr == errAny {
				if err == nil {
					t.Fatal("err = nil, want an error")
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			task.mu.Lock()
			defer task.mu.Unlock()
			if len(task.signals) != len(tc.want) {
				t.Fatalf("signals = %v, want %v", task.signals, tc.want)
			}
			for i := range tc.want {
				if task.signals[i] != tc.want[i] {
					t.Fatalf("signals = %v, want %v", task.signals, tc.want)
				}
			}
			if (signaled == 1) != tc.wantSignaled || signaled > 1 {
				t.Fatalf("Signaled called %d times, want called = %v", signaled, tc.wantSignaled)
			}
		})
	}
}

// shortStopTimeouts makes the bounded RPC timeouts small for one test.
func shortStopTimeouts(t *testing.T) {
	kt, dt, kw := killTimeout, deleteTimeout, killWait
	killTimeout, deleteTimeout, killWait = 20*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { killTimeout, deleteTimeout, killWait = kt, dt, kw })
}

// within fails t unless f returns within a second.
func within(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("did not return in bounded time")
	}
}

func TestSignalAndWait_WedgedGuest(t *testing.T) {
	shortStopTimeouts(t)
	const term, kill = syscall.SIGTERM, syscall.SIGKILL
	for _, tc := range []struct {
		name string
		hang map[syscall.Signal]bool
		cfg  domain.StopConfig
		want []syscall.Signal
	}{
		{name: "SIGKILL hangs after the grace", hang: map[syscall.Signal]bool{kill: true}, cfg: domain.StopConfig{Grace: time.Millisecond}, want: []syscall.Signal{term, kill}},
		{name: "SIGKILL hangs when killed", hang: map[syscall.Signal]bool{kill: true}, cfg: domain.StopConfig{Control: &domain.StopControl{Kill: closedCh()}}, want: []syscall.Signal{term, kill}},
		{name: "stop signal hangs, then SIGKILL", hang: map[syscall.Signal]bool{term: true}, cfg: domain.StopConfig{Control: &domain.StopControl{}}, want: []syscall.Signal{term, kill}},
		{name: "every signal hangs", hang: map[syscall.Signal]bool{term: true, kill: true}, cfg: domain.StopConfig{Grace: time.Hour}, want: []syscall.Signal{term, kill}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := &fakeStopTask{exited: make(chan struct{}), hang: tc.hang}
			within(t, func() {
				if err := signalAndWait(context.Background(), context.Background(), task, term, tc.cfg); err != nil {
					t.Errorf("err = %v", err)
				}
			})
			task.mu.Lock()
			defer task.mu.Unlock()
			if len(task.signals) != len(tc.want) || task.signals[0] != tc.want[0] || task.signals[len(tc.want)-1] != tc.want[len(tc.want)-1] {
				t.Fatalf("signals = %v, want %v", task.signals, tc.want)
			}
		})
	}
}

func closedCh() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

// fakeDeleteTask is a task whose Delete hangs until its host process is killed.
type fakeDeleteTask struct {
	mu      sync.Mutex
	pid     uint32
	deletes int
	hang    int   // number of Deletes that block until their ctx ends
	err     error // returned by Deletes that don't hang
	errs    int   // if set, only the first errs Deletes that don't hang fail
}

func (f *fakeDeleteTask) Pid() uint32 { return f.pid }

func (f *fakeDeleteTask) Delete(ctx context.Context, _ ...client.ProcessDeleteOpts) (*client.ExitStatus, error) {
	f.mu.Lock()
	f.deletes++
	hang := f.deletes <= f.hang
	err := f.err
	if f.errs > 0 && f.deletes-f.hang > f.errs {
		err = nil
	}
	f.mu.Unlock()
	if hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return nil, err
}

func TestDeleteTask(t *testing.T) {
	shortStopTimeouts(t)
	for _, tc := range []struct {
		name        string
		task        *fakeDeleteTask
		killErr     error
		wantErr     bool
		wantKilled  bool
		wantPid     int
		wantDeletes int
	}{
		{name: "deletes", task: &fakeDeleteTask{pid: 42}, wantDeletes: 1},
		{name: "already gone", task: &fakeDeleteTask{pid: 42, err: errdefs.ErrNotFound}, wantDeletes: 1},
		{name: "already gone (gRPC)", task: &fakeDeleteTask{pid: 42, err: errgrpc.ToGRPC(errdefs.ErrNotFound)}, wantDeletes: 1},
		{name: "broken stream: VMM killed, still failing", task: &fakeDeleteTask{pid: 42, err: errors.New("ttrpc: closed")}, wantErr: true, wantKilled: true, wantDeletes: 2},
		{name: "broken stream, reaped after killing the VMM", task: &fakeDeleteTask{pid: 42, errs: 1, err: errors.New("stream error")}, wantKilled: true, wantDeletes: 2},
		{name: "wedged guest, reaped after killing the VMM", task: &fakeDeleteTask{pid: 42, hang: 1}, wantKilled: true, wantDeletes: 2},
		{name: "VMM already gone", task: &fakeDeleteTask{pid: 42, hang: 1}, killErr: syscall.ESRCH, wantKilled: true, wantDeletes: 2},
		{name: "still wedged after killing the VMM", task: &fakeDeleteTask{pid: 42, hang: 2}, wantErr: true, wantKilled: true, wantDeletes: 2},
		{name: "kill fails", task: &fakeDeleteTask{pid: 42, hang: 1}, killErr: syscall.EPERM, wantErr: true, wantKilled: true, wantDeletes: 1},
		{name: "no host PID: the killer finds the VMM", task: &fakeDeleteTask{hang: 1}, wantPid: 0, wantKilled: true, wantDeletes: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var killed []int
			kill := func(pid int) error { killed = append(killed, pid); return tc.killErr }

			var err error
			within(t, func() { err = deleteTask(context.Background(), tc.task, kill) })
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error = %v", err, tc.wantErr)
			}
			if tc.wantErr && tc.task.hang > 0 && !errors.Is(err, context.DeadlineExceeded) && tc.killErr == nil {
				t.Fatalf("err = %v, want a deadline error", err)
			}
			wantPid := tc.wantPid
			if tc.task.pid != 0 {
				wantPid = 42
			}
			if (len(killed) == 1 && killed[0] == wantPid) != tc.wantKilled || len(killed) > 1 {
				t.Fatalf("killed = %v, want killed = %v", killed, tc.wantKilled)
			}
			if tc.task.deletes != tc.wantDeletes {
				t.Fatalf("deletes = %d, want %d", tc.task.deletes, tc.wantDeletes)
			}
		})
	}
}

func TestHostKiller(t *testing.T) {
	for _, tc := range []struct {
		name       string
		pid        int
		shim       bool
		direct     error
		helper     string
		helperErr  error
		wantErr    bool
		wantHelper bool
	}{
		{name: "direct kill works", direct: nil, helper: "sh"},
		{name: "process gone", direct: syscall.ESRCH, helper: "sh", wantErr: true},
		{name: "root-owned VMM goes to the helper", direct: syscall.EPERM, helper: "sh", wantHelper: true},
		{name: "helper refuses", direct: syscall.EPERM, helper: "sh", helperErr: errors.New("exit status 1"), wantErr: true, wantHelper: true},
		{name: "no helper configured", direct: syscall.EPERM, helper: "", wantErr: true},
		{name: "helper missing", direct: syscall.EPERM, helper: "/nonexistent/nexus-vmm-kill", wantErr: true},
		{name: "shim PID is not killed, the helper finds the VMM", shim: true, helper: "sh", wantHelper: true},
		{name: "shim PID, no helper", shim: true, helper: "", wantErr: true},
		{name: "no PID: the helper scans", pid: -1, helper: "sh", wantHelper: true},
		{name: "no PID, no helper", pid: -1, helper: "", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origKill, origRun, origShim := killHostProcess, runVMMKiller, isShim
			t.Cleanup(func() { killHostProcess, runVMMKiller, isShim = origKill, origRun, origShim })
			direct := 0
			killHostProcess = func(int) error { direct++; return tc.direct }
			isShim = func(int) bool { return tc.shim }
			pid, wantPid := 42, 42
			if tc.pid < 0 {
				pid, wantPid = 0, 0
			}
			var calls [][]any
			runVMMKiller = func(_ context.Context, helper string, pid int, id string) ([]byte, error) {
				calls = append(calls, []any{helper, pid, id})
				return []byte("refused"), tc.helperErr
			}
			r := &Runtime{vmmKiller: tc.helper}
			err := r.hostKiller("vm-1")(pid)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error = %v", err, tc.wantErr)
			}
			if (len(calls) == 1) != tc.wantHelper || len(calls) > 1 {
				t.Fatalf("helper calls = %v, want called = %v", calls, tc.wantHelper)
			}
			if (tc.shim || pid == 0) && direct != 0 {
				t.Fatalf("direct kill of pid %d (shim = %v)", pid, tc.shim)
			}
			if tc.wantHelper && (calls[0][1] != wantPid || calls[0][2] != "vm-1") {
				t.Fatalf("helper called with %v", calls[0])
			}
		})
	}
}

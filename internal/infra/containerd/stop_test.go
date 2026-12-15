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
}

func (f *fakeStopTask) exit() { close(f.exited) }

func (f *fakeStopTask) Wait(ctx context.Context) (<-chan client.ExitStatus, error) {
	ch := make(chan client.ExitStatus, 1)
	f.mu.Lock()
	defer f.mu.Unlock()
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

func (f *fakeStopTask) Kill(_ context.Context, sig syscall.Signal, _ ...client.KillOpts) error {
	f.mu.Lock()
	f.signals = append(f.signals, sig)
	err := f.signalErr
	f.mu.Unlock()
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

func TestSignalAndWait(t *testing.T) {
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
			if err := signalAndWait(ctx, context.Background(), task, sig, tc.cfg); !errors.Is(err, tc.wantErr) {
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

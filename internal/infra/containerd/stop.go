// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"fmt"
	"strconv"
	"syscall"
	"time"

	"github.com/charmbracelet/log"
	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// killWait is how long a task has to disappear after SIGKILL.
const killWait = 5 * time.Second

// stopWaitRetry is the pause before waiting again after the connection to
// containerd was lost during a grace period. Tests shorten it.
var stopWaitRetry = time.Second

// stopTask is the part of client.Task that stopping needs.
type stopTask interface {
	Wait(ctx context.Context) (<-chan client.ExitStatus, error)
	Kill(ctx context.Context, sig syscall.Signal, opts ...client.KillOpts) error
}

// Stop sends the task its stop signal (SIGTERM unless the container says
// otherwise), waits for it to exit, falls back to SIGKILL, and deletes the
// task. Without options it allows domain.DefaultStopGrace, or less if ctx ends
// first. If the process has already exited, Stop only deletes the task.
func (r *Runtime) Stop(ctx context.Context, id string, opts ...domain.StopOpt) error {
	var cfg domain.StopConfig
	for _, o := range opts {
		o(&cfg)
	}
	ctx = r.nsCtx(ctx)

	container, err := r.client.LoadContainer(ctx, id)
	if err != nil {
		return fmt.Errorf("load container %s: %w", id, err)
	}

	task, err := container.Task(ctx, nil)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return nil // no task means nothing to stop
		}
		return fmt.Errorf("get task %s: %w", id, err)
	}

	// Init containers run a full init system as PID 1 which ignores
	// SIGTERM. The stop signal label stores the correct signal number.
	sig := syscall.SIGTERM
	labels, _ := container.Labels(ctx)
	if s := labels[labelStopSignal]; s != "" {
		if n, err := strconv.Atoi(s); err == nil {
			sig = syscall.Signal(n)
		}
	}

	cleanupCtx := namespaces.WithNamespace(context.Background(), r.namespace)
	if err := signalAndWait(ctx, cleanupCtx, task, sig, cfg); err != nil {
		return fmt.Errorf("stop task %s: %w", id, err)
	}

	if _, err := task.Delete(cleanupCtx, client.WithProcessKill); err != nil {
		if errdefs.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("delete task %s: %w", id, err)
	}
	return nil
}

// signalAndWait signals t and waits until it has exited or was killed. ctx is
// the caller's; cleanupCtx outlives it. An error means t was left running.
func signalAndWait(ctx, cleanupCtx context.Context, t stopTask, sig syscall.Signal, cfg domain.StopConfig) error {
	// The wait must survive the caller giving up: the exit channel also
	// yields when its context ends, which is not an exit.
	waitCtx, cancel := context.WithCancel(cleanupCtx)
	defer cancel()
	exit, err := t.Wait(waitCtx)
	if err != nil {
		return fmt.Errorf("wait: %w", err)
	}

	ctl := cfg.Control
	if ctl == nil || !ctl.SkipSignal {
		if err := t.Kill(ctx, sig); err != nil {
			if errdefs.IsNotFound(err) {
				return nil // already exited
			}
			return fmt.Errorf("signal: %w", err)
		}
		if ctl != nil && ctl.Signaled != nil {
			ctl.Signaled()
		}
	}

	var kill <-chan struct{}
	var expired <-chan time.Time
	if ctl != nil {
		kill = ctl.Kill
	} else {
		grace := cfg.Grace
		if grace <= 0 {
			grace = domain.DefaultStopGrace
		}
		timer := time.NewTimer(grace)
		defer timer.Stop()
		expired = timer.C
	}

	var retry <-chan time.Time
wait:
	for {
		select {
		case st := <-exit:
			err := st.Error() // a raw gRPC error, unlike those of other Task methods
			if err == nil || errdefs.IsNotFound(err) || errdefs.IsNotFound(errgrpc.ToNative(err)) {
				return nil
			}
			log.Warn("waiting for a stopping task was interrupted, retrying", "err", err)
			exit, retry = nil, time.After(stopWaitRetry)
		case <-retry:
			retry = nil
			if exit, err = t.Wait(waitCtx); err != nil {
				if errdefs.IsNotFound(err) {
					return nil
				}
				exit, retry = nil, time.After(stopWaitRetry)
			}
		case <-kill:
			break wait
		case <-expired:
			break wait
		case <-ctx.Done():
			if ctl != nil {
				return ctx.Err()
			}
			break wait
		}
	}

	t.Kill(cleanupCtx, syscall.SIGKILL) //nolint:errcheck // best-effort force kill
	select {
	case <-exit:
	case <-time.After(killWait):
	}
	return nil
}

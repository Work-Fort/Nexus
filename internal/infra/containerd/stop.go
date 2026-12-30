// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/charmbracelet/log"
	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/errdefs"
	"github.com/containerd/errdefs/pkg/errgrpc"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// killWait is how long a task has to disappear after SIGKILL. Tests shorten it.
var killWait = 5 * time.Second

// killTimeout bounds each Kill RPC. A Kata guest that ran out of memory or
// whose agent stopped answering can block a Kill forever. Tests shorten it.
var killTimeout = 10 * time.Second

// deleteTimeout bounds each task Delete RPC, for the same reason. Tests
// shorten it.
var deleteTimeout = 15 * time.Second

// killHostProcess force-kills a process on the host. Tests replace it.
var killHostProcess = func(pid int) error { return syscall.Kill(pid, syscall.SIGKILL) }

// DefaultVMMKiller is the helper that force-kills a wedged Kata guest's VMM.
const DefaultVMMKiller = "nexus-vmm-kill"

// vmmKillTimeout bounds one run of the VMM kill helper.
const vmmKillTimeout = 10 * time.Second

// stopWaitRetry is the pause before waiting again after the connection to
// containerd was lost during a grace period. Tests shorten it.
var stopWaitRetry = time.Second

// stopTask is the part of client.Task that stopping needs.
type stopTask interface {
	Wait(ctx context.Context) (<-chan client.ExitStatus, error)
	Kill(ctx context.Context, sig syscall.Signal, opts ...client.KillOpts) error
}

// deletableTask is the part of client.Task that deleting needs.
type deletableTask interface {
	Pid() uint32
	Delete(ctx context.Context, opts ...client.ProcessDeleteOpts) (*client.ExitStatus, error)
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
	// A frozen task can't act on its stop signal, and thawing it for a grace
	// period would let it run again: kill it, then thaw it so the kill lands.
	if st, err := task.Status(ctx); err == nil && (st.Status == client.Paused || st.Status == client.Pausing) {
		sig = syscall.SIGKILL
		if err := killTask(ctx, task, syscall.SIGKILL); err != nil && !errdefs.IsNotFound(err) {
			log.Warn("SIGKILL of paused task failed", "id", id, "err", err)
		}
		resumeCtx, cancel := context.WithTimeout(cleanupCtx, killTimeout)
		if err := task.Resume(resumeCtx); err != nil && !errdefs.IsNotFound(err) {
			log.Debug("resume killed paused task", "id", id, "err", err)
		}
		cancel()
	}
	if err := signalAndWait(ctx, cleanupCtx, task, sig, cfg); err != nil {
		return fmt.Errorf("stop task %s: %w", id, err)
	}

	if err := deleteTask(cleanupCtx, task, r.hostKiller(id)); err != nil {
		return fmt.Errorf("delete task %s: %w", id, err)
	}
	return nil
}

// hostKiller returns how to force-kill the host process of container id's
// task. It kills directly when the daemon may; a Kata VMM runs as root, so on
// EPERM it asks the VMM kill helper (cap_kill), which kills only a hypervisor
// whose arguments name this sandbox.
func (r *Runtime) hostKiller(id string) func(pid int) error {
	return func(pid int) error {
		err := killHostProcess(pid)
		if !errors.Is(err, syscall.EPERM) || r.vmmKiller == "" {
			return err
		}
		helper, lerr := exec.LookPath(r.vmmKiller)
		if lerr != nil {
			return fmt.Errorf("%w; VMM kill helper unavailable: %v", err, lerr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), vmmKillTimeout)
		defer cancel()
		out, herr := runVMMKiller(ctx, helper, pid, id)
		if herr != nil {
			return fmt.Errorf("%s %d %s: %w: %s", helper, pid, id, herr, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

// runVMMKiller runs the VMM kill helper. Tests replace it.
var runVMMKiller = func(ctx context.Context, helper string, pid int, id string) ([]byte, error) {
	return exec.CommandContext(ctx, helper, strconv.Itoa(pid), id).CombinedOutput()
}

// deleteTask deletes t, killing what is left of it, within deleteTimeout. When
// the shim fails to (a wedged Kata guest: the RPC times out or its stream
// breaks), it kills the task's host process with kill, which for Kata is the
// VMM, so the shim can reap the sandbox, and tries once more. It returns an
// error if the task may still exist.
func deleteTask(cleanupCtx context.Context, t deletableTask, kill func(pid int) error) error {
	try := func() error {
		ctx, cancel := context.WithTimeout(cleanupCtx, deleteTimeout)
		defer cancel()
		_, err := t.Delete(ctx, client.WithProcessKill)
		if err != nil && (errdefs.IsNotFound(err) || errdefs.IsNotFound(errgrpc.ToNative(err))) {
			return nil
		}
		return err
	}
	err := try()
	if err == nil {
		return nil
	}
	pid := int(t.Pid())
	if pid <= 1 {
		return fmt.Errorf("no host process to kill: %w", err)
	}
	log.Warn("task delete failed, killing its host process", "pid", pid, "err", err)
	if kerr := kill(pid); kerr != nil && !errors.Is(kerr, syscall.ESRCH) {
		return fmt.Errorf("%w, and killing host process %d failed: %v", err, pid, kerr)
	}
	if err2 := try(); err2 != nil {
		return fmt.Errorf("delete failed even after killing host process %d: %w", pid, err2)
	}
	return nil
}

// timedOut reports whether err comes from an RPC that ran out of time.
func timedOut(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) ||
		errdefs.IsDeadlineExceeded(err) ||
		errdefs.IsDeadlineExceeded(errgrpc.ToNative(err))
}

// killTask sends sig to t, giving up after killTimeout.
func killTask(ctx context.Context, t stopTask, sig syscall.Signal) error {
	ctx, cancel := context.WithTimeout(ctx, killTimeout)
	defer cancel()
	return t.Kill(ctx, sig)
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
		switch err := killTask(ctx, t, sig); {
		case err == nil:
			if ctl != nil && ctl.Signaled != nil {
				ctl.Signaled()
			}
		case errdefs.IsNotFound(err):
			return nil // already exited
		case timedOut(err) && ctx.Err() == nil:
			// The guest does not answer: waiting out a grace period it
			// never heard of is pointless, so force it down.
			log.Warn("stop signal timed out, killing", "err", err)
			return forceKill(cleanupCtx, t, exit)
		default:
			return fmt.Errorf("signal: %w", err)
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

	return forceKill(cleanupCtx, t, exit)
}

// forceKill sends t SIGKILL and waits up to killWait for exit. Neither step
// can hang: the task's Delete, which follows, reaps what is left.
func forceKill(cleanupCtx context.Context, t stopTask, exit <-chan client.ExitStatus) error {
	if err := killTask(cleanupCtx, t, syscall.SIGKILL); err != nil && !errdefs.IsNotFound(err) {
		log.Warn("SIGKILL failed, deleting the task anyway", "err", err)
	}
	select {
	case <-exit:
	case <-time.After(killWait):
	}
	return nil
}

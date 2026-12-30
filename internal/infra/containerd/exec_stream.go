// SPDX-License-Identifier: Apache-2.0

package containerd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/opencontainers/runtime-spec/specs-go"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

const (
	// execCleanupTimeout bounds killing and deleting an exec process.
	execCleanupTimeout = 10 * time.Second
	// execDrainGrace is how long the output of a killed command may still
	// flow. Children that outlive it can hold its pipes open forever.
	execDrainGrace = 2 * time.Second
	// execCloseStdinGrace is how long a command whose stdin could not be
	// closed gets to exit: closing fails when it is already exiting.
	execCloseStdinGrace = 2 * time.Second
)

// errExecTimeout is the context cause when an exec's own timeout passed.
var errExecTimeout = errors.New("exec timed out")

// execProcess is the part of client.Process a streamed exec uses.
type execProcess interface {
	Start(context.Context) error
	Wait(context.Context) (<-chan client.ExitStatus, error)
	Kill(context.Context, syscall.Signal, ...client.KillOpts) error
	CloseIO(context.Context, ...client.IOCloserOpts) error
	IO() cio.IO
	Delete(context.Context, ...client.ProcessDeleteOpts) (*client.ExitStatus, error)
}

// ExecStream runs a command inside the running container's task and streams
// output to the provided writers. Returns the exit code when the process exits.
func (r *Runtime) ExecStream(ctx context.Context, id string, cmd []string, stdout, stderr io.Writer) (int, error) {
	res, err := r.ExecStreamWithOptions(ctx, id, domain.ExecStreamOptions{Cmd: cmd}, stdout, stderr)
	return res.ExitCode, err
}

// ExecStreamWithOptions runs a command inside the running container's task;
// see domain.Runtime.
func (r *Runtime) ExecStreamWithOptions(ctx context.Context, id string, opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
	failed := domain.ExecStreamResult{ExitCode: -1}
	if err := opts.Validate(); err != nil {
		return failed, err
	}
	ctx = r.nsCtx(ctx)

	container, err := r.client.LoadContainer(ctx, id)
	if err != nil {
		return failed, fmt.Errorf("load container %s: %w", id, err)
	}
	task, err := container.Task(ctx, nil)
	if err != nil {
		return failed, fmt.Errorf("get task %s: %w", id, err)
	}
	spec, err := container.Spec(ctx)
	if err != nil {
		return failed, fmt.Errorf("get spec %s: %w", id, err)
	}

	execID := fmt.Sprintf("%s-exec-%s", id, nxid.New())
	res, err := streamExec(ctx, func(ctx context.Context, creator cio.Creator) (execProcess, error) {
		return task.Exec(ctx, execID, execProcessSpec(spec.Process, opts), creator)
	}, opts, stdout, stderr)
	if err != nil && ctx.Err() == nil && !errors.Is(err, domain.ErrExecInputLimitExceeded) {
		err = fmt.Errorf("exec in %s: %w", id, err)
	}
	return res, err
}

// execProcessSpec returns the container's process spec changed for opts. base
// is shared, so it is left alone.
func execProcessSpec(base *specs.Process, opts domain.ExecStreamOptions) *specs.Process {
	p := *base
	p.Args = opts.Cmd
	if opts.Cwd != "" {
		p.Cwd = opts.Cwd
	}
	if len(opts.Env) > 0 {
		env := make([]string, 0, len(base.Env)+len(opts.Env))
		for _, kv := range base.Env {
			k, _, _ := strings.Cut(kv, "=")
			if _, replaced := opts.Env[k]; !replaced {
				env = append(env, kv)
			}
		}
		inherited := len(env)
		for k, v := range opts.Env {
			env = append(env, k+"="+v)
		}
		slices.Sort(env[inherited:])
		p.Env = env
	}
	return &p
}

// streamExec runs the process create makes under opts' timeout and caps.
func streamExec(parent context.Context, create func(context.Context, cio.Creator) (execProcess, error),
	opts domain.ExecStreamOptions, stdout, stderr io.Writer) (domain.ExecStreamResult, error) {
	ctx, abort := context.WithCancelCause(parent)
	defer abort(nil)
	if opts.Timeout > 0 {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeoutCause(ctx, opts.Timeout, errExecTimeout)
		defer stop()
	}

	stdin := opts.Stdin
	if stdin != nil && opts.MaxInputBytes > 0 {
		stdin = domain.LimitExecInput(stdin, opts.MaxInputBytes)
	}
	truncated := func() bool { return false }
	if opts.MaxOutputBytes > 0 {
		out := domain.LimitExecOutput(opts.MaxOutputBytes)
		stdout, stderr, truncated = out.Writer(stdout), out.Writer(stderr), out.Truncated
	}

	code, err := runExec(ctx, abort, create, stdin, stdout, stderr)
	res := domain.ExecStreamResult{ExitCode: code, Truncated: truncated()}
	cause := context.Cause(ctx)
	switch {
	case errors.Is(cause, domain.ErrExecInputLimitExceeded):
		// also when the command exited by itself meanwhile
		res.ExitCode = -1
		return res, domain.ErrExecInputLimitExceeded
	case err == nil:
		return res, nil
	case errors.Is(cause, errExecTimeout):
		res.TimedOut = true
		return res, nil
	case parent.Err() != nil:
		return res, parent.Err()
	case cause != nil: // stdin failed
		return res, cause
	}
	return res, err
}

// runExec runs one exec process until it has exited and its output is drained.
// When ctx ends first, it kills the process and returns ctx's error. The
// process and its IO are gone when it returns, and stdout and stderr are no
// longer written to. abort ends ctx when stdin fails.
func runExec(ctx context.Context, abort context.CancelCauseFunc, create func(context.Context, cio.Creator) (execProcess, error),
	stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	streams := cio.WithStreams(nil, stdout, stderr)
	var stdinW *io.PipeWriter
	if stdin != nil {
		// The pipe lets this function end containerd's stdin copy, which would
		// otherwise stay blocked in the caller's reader.
		stdinR, w := io.Pipe()
		defer stdinR.Close() //nolint:errcheck // never fails
		stdinW = w
		streams = cio.WithStreams(stdinR, stdout, stderr)
	}
	proc, err := create(ctx, cio.NewCreator(cio.WithFIFODir(os.TempDir()), streams))
	if err != nil {
		return -1, fmt.Errorf("create process: %w", err)
	}

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		if h := proc.IO(); h != nil {
			h.Wait()
		}
	}()
	// remove deletes the process. With kill set it may still run, even if Start
	// failed, because ctx can end while it is being started.
	remove := func(kill bool) {
		cleanupCtx, cancel := context.WithTimeout(namespacedBackground(ctx), execCleanupTimeout)
		defer cancel()
		if kill {
			proc.Kill(cleanupCtx, syscall.SIGKILL) //nolint:errcheck // best-effort kill
			select {
			case <-drained:
			case <-time.After(execDrainGrace):
			}
		}
		if _, err := proc.Delete(cleanupCtx, client.WithProcessKill); err != nil {
			// A failed Delete leaves the IO open.
			if h := proc.IO(); h != nil {
				h.Cancel()
				h.Close() //nolint:errcheck // best-effort cleanup
			}
		}
		<-drained
	}

	if err := proc.Start(ctx); err != nil {
		remove(true)
		return -1, fmt.Errorf("start process: %w", err)
	}
	ch, err := proc.Wait(ctx)
	if err != nil {
		remove(true)
		return -1, fmt.Errorf("wait for process: %w", err)
	}

	exited := make(chan struct{})
	if stdin != nil {
		// Not before Start: the shim only then has a stdin to close.
		go pumpExecStdin(ctx, abort, proc, stdinW, stdin, exited)
	}

	select {
	case status := <-ch:
		code, _, err := status.Result()
		if err != nil { // the wait failed, also when ctx ended: there is no exit code
			remove(true)
			if ctx.Err() != nil {
				return -1, ctx.Err()
			}
			return -1, fmt.Errorf("wait for process: %w", err)
		}
		close(exited)
		// A child left in the background may hold the output open.
		select {
		case <-drained:
		case <-ctx.Done():
			remove(true)
			return -1, ctx.Err()
		}
		remove(false)
		return int(code), nil
	case <-ctx.Done():
		remove(true)
		return -1, ctx.Err()
	}
}

// pumpExecStdin copies stdin to the process and closes the process's stdin at
// EOF. On a read error it aborts the exec without closing stdin, so the
// process never sees cut-off input as complete.
func pumpExecStdin(ctx context.Context, abort context.CancelCauseFunc, proc execProcess, w *io.PipeWriter, stdin io.Reader, exited <-chan struct{}) {
	if _, err := io.Copy(w, stdin); err != nil {
		abort(fmt.Errorf("copy stdin: %w", err)) // no effect once the exec is over
		return
	}
	w.Close() //nolint:errcheck // never fails
	// The shim holds the stdin FIFO open too, so closing our end is not enough.
	err := proc.CloseIO(ctx, client.WithStdinCloser)
	if err == nil {
		return
	}
	select {
	case <-exited:
	case <-ctx.Done():
	case <-time.After(execCloseStdinGrace):
		abort(fmt.Errorf("close stdin: %w", err))
	}
}

// namespacedBackground is a context that outlives ctx, in ctx's containerd
// namespace.
func namespacedBackground(ctx context.Context) context.Context {
	bg := context.Background()
	if ns, ok := namespaces.Namespace(ctx); ok {
		bg = namespaces.WithNamespace(bg, ns)
	}
	return bg
}

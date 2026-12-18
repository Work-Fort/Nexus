// Package steprun starts experiment tools as subprocesses with an argument list, never
// through a shell.
package steprun

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Runner implements domain.StepRunner.
type Runner struct{}

var (
	_ domain.StepRunner       = Runner{}
	_ domain.ContainerRemover = Runner{}
	_ domain.ContainerRemover = (*Detached)(nil)
)

type process struct {
	cmd       *exec.Cmd
	done      chan struct{}
	code      int
	container string // the step's named Podman container, removed when the step is stopped
}

// Start runs the command in its own process group, with its output going straight to the
// step's log file (no pipes, so a left-over child can never block the runner).
func (Runner) Start(_ context.Context, c domain.StepCommand) (domain.StepProcess, error) {
	if len(c.Argv) == 0 {
		return nil, errors.New("empty command")
	}
	if err := os.MkdirAll(filepath.Dir(c.LogPath), 0o700); err != nil {
		return nil, err
	}
	logf, err := os.OpenFile(c.LogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() { _ = logf.Close() }()
	cmd := exec.Command(c.Argv[0], c.Argv[1:]...)
	cmd.Dir = c.Dir
	if len(c.Env) > 0 {
		cmd.Env = os.Environ()
		for k, v := range c.Env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 10 * time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &process{cmd: cmd, done: make(chan struct{}), container: c.ContainerName}
	go func() {
		err := cmd.Wait()
		p.code = cmd.ProcessState.ExitCode()
		if err != nil && p.code == 0 {
			p.code = -1
		}
		close(p.done)
	}()
	return p, nil
}

func (p *process) PID() int                  { return p.cmd.Process.Pid }
func (p *process) Handle() domain.StepHandle { return domain.StepHandle{PID: p.cmd.Process.Pid} }
func (p *process) Done() <-chan struct{}     { return p.done }
func (p *process) ExitCode() int             { return p.code }

// Stop sends SIGTERM to the process group, then SIGKILL after ten seconds, and removes the
// step's container.
func (p *process) Stop(ctx context.Context) {
	if p.container != "" {
		defer RemoveContainer(ctx, p.container)
	}
	pgid := p.cmd.Process.Pid
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	t := time.NewTimer(10 * time.Second)
	defer t.Stop()
	select {
	case <-p.done:
	case <-t.C:
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		<-p.done
	}
	_ = syscall.Kill(-pgid, syscall.SIGKILL) // children that ignored SIGTERM
}

// RemoveContainer removes a step's Podman container left by an earlier runner.
func (Runner) RemoveContainer(ctx context.Context, name string) { RemoveContainer(ctx, name) }

// podmanRm is the command RemoveContainer runs (a variable for the tests).
var podmanRm = func(ctx context.Context, name string) error {
	return exec.CommandContext(ctx, "podman", "rm", "-f", "--ignore", "--time", "0", name).Run()
}

// RemoveContainer force-removes the named Podman container, best effort: a container that is
// not there, or no podman at all, is no error.
func RemoveContainer(ctx context.Context, name string) {
	if name == "" || strings.HasPrefix(name, "-") {
		return
	}
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	_ = podmanRm(c, name)
}

// Attach never finds anything: a child process does not outlive the daemon's stop.
func (Runner) Attach(context.Context, domain.StepHandle) (domain.StepProcess, domain.AttachState) {
	return nil, domain.StepGone
}

// Detached is false: the steps are children of this process.
func (Runner) Detached() bool { return false }

// KillOrphan kills the process group of a step left by an earlier runner, but only if the
// process still carries marker (the step's result directory) on its command line.
func (Runner) KillOrphan(_ context.Context, pid int, marker string) bool {
	if pid <= 1 || marker == "" {
		return false
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil || !strings.Contains(string(b), marker) {
		return false
	}
	return syscall.Kill(-pid, syscall.SIGKILL) == nil
}

// SPDX-License-Identifier: Apache-2.0
package podman

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Process represents a running OS command started by CmdRunner.
type Process interface {
	PID() int
	Wait() (int, error)
	Kill() error
}

// CmdRunner abstracts subprocess execution for Podman and systemd-run.
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	Start(ctx context.Context, name string, args []string, stdout, stderr io.Writer) (Process, error)
}

// ExecRunner is the default CmdRunner backed by os/exec.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (ExecRunner) Start(_ context.Context, name string, args []string, stdout, stderr io.Writer) (Process, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &execProcess{cmd: cmd}, nil
}

type execProcess struct {
	cmd *exec.Cmd
}

func (p *execProcess) PID() int {
	if p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *execProcess) Wait() (int, error) {
	err := p.cmd.Wait()
	if p.cmd.ProcessState != nil {
		return p.cmd.ProcessState.ExitCode(), err
	}
	return -1, err
}

func (p *execProcess) Kill() error {
	if p.cmd.Process == nil {
		return nil
	}
	return p.cmd.Process.Kill()
}

// Runtime implements domain.WorkloadRuntime using Podman (and transient systemd units when detached).
type Runtime struct {
	runner CmdRunner
	mu     sync.Mutex
	units  map[string]string
	status map[string]string
	logs   map[string]string
}

var _ domain.WorkloadRuntime = (*Runtime)(nil)

// New constructs a Podman Runtime with the default OS command runner.
func New() *Runtime {
	return NewWithRunner(ExecRunner{})
}

// NewWithRunner constructs a Podman Runtime with a custom CmdRunner (for testing).
func NewWithRunner(runner CmdRunner) *Runtime {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Runtime{
		runner: runner,
		units:  map[string]string{},
		status: map[string]string{},
		logs:   map[string]string{},
	}
}

// Kind implements domain.WorkloadRuntime.
func (*Runtime) Kind() domain.RuntimeKind { return domain.RuntimePodman }

// Run launches a Podman workload, capturing logs, enforcing resource limits, and persisting ExitRecord.
func (r *Runtime) Run(ctx context.Context, spec domain.WorkloadSpec) (domain.WorkloadHandle, error) {
	runArgs, err := BuildRunArgs(spec)
	if err != nil {
		return nil, err
	}

	// Remove any leftover container with the same name before launching.
	_, _ = r.runner.Run(ctx, "podman", "rm", "-f", "--ignore", spec.ID)

	r.mu.Lock()
	if spec.StatusPath != "" {
		r.status[spec.ID] = spec.StatusPath
	}
	if spec.LogPath != "" {
		r.logs[spec.ID] = spec.LogPath
	}
	r.mu.Unlock()

	if spec.Detached {
		unit := "nexus-workload-" + spec.ID + ".service"
		_, _ = r.runner.Run(ctx, "systemctl", "--user", "reset-failed", unit)
		podmanArgv := append([]string{"podman"}, runArgs...)
		sdArgs := SystemdRunArgs(unit, spec.ID, spec.StopTimeout, podmanArgv)
		if out, err := r.runner.Run(ctx, "systemd-run", sdArgs...); err != nil {
			return nil, fmt.Errorf("systemd-run podman %s: %w: %s", spec.ID, err, strings.TrimSpace(string(out)))
		}
		r.mu.Lock()
		r.units[spec.ID] = unit
		r.mu.Unlock()
		return &detachedHandle{
			id:         spec.ID,
			rt:         r,
			startedAt:  time.Now().UTC(),
			statusPath: spec.StatusPath,
			stopWait:   spec.StopTimeout,
		}, nil
	}

	var logFile *os.File
	if spec.LogPath != "" {
		if err := os.MkdirAll(filepath.Dir(spec.LogPath), 0o700); err != nil {
			return nil, fmt.Errorf("create log dir: %w", err)
		}
		f, err := os.OpenFile(spec.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open log file: %w", err)
		}
		logFile = f
	}

	stdout := combineWriters(logFile, spec.Stdout)
	stderr := combineWriters(logFile, spec.Stderr)

	proc, err := r.runner.Start(ctx, "podman", runArgs, stdout, stderr)
	if err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return nil, fmt.Errorf("start podman %s: %w", spec.ID, err)
	}

	h := &fgHandle{
		id:         spec.ID,
		rt:         r,
		proc:       proc,
		startedAt:  time.Now().UTC(),
		statusPath: spec.StatusPath,
		stopWait:   spec.StopTimeout,
		logFile:    logFile,
		done:       make(chan struct{}),
	}
	go h.monitor()
	return h, nil
}

// Status queries Podman container state (falling back to persisted StatusPath when available).
func (r *Runtime) Status(ctx context.Context, id string) (domain.WorkloadStatus, error) {
	r.mu.Lock()
	statusPath := r.status[id]
	r.mu.Unlock()

	var exitRec *domain.ExitRecord
	if statusPath != "" {
		if rec, err := domain.ReadExitRecord(statusPath); err == nil {
			exitRec = &rec
		}
	}

	out, err := r.runner.Run(ctx, "podman", "inspect", "--format", "{{.State.Status}}\t{{.State.Pid}}\t{{.State.ExitCode}}\t{{.State.OOMKilled}}\t{{json .Config.Labels}}", id)
	if err != nil {
		if exitRec != nil {
			return domain.WorkloadStatus{
				ID:      id,
				Runtime: domain.RuntimePodman,
				State:   domain.WorkloadExited,
				Exit:    exitRec,
			}, nil
		}
		return domain.WorkloadStatus{}, fmt.Errorf("%s: %w", id, domain.ErrWorkloadNotFound)
	}

	fields := strings.Split(strings.TrimSpace(string(out)), "\t")
	if len(fields) < 4 {
		return domain.WorkloadStatus{}, fmt.Errorf("unexpected podman inspect output %q", string(out))
	}
	st := parsePodmanState(fields[0])
	pid, _ := strconv.Atoi(fields[1])
	code, _ := strconv.Atoi(fields[2])
	oom := fields[3] == "true"
	var labels map[string]string
	if len(fields) >= 5 && fields[4] != "" && fields[4] != "null" {
		_ = json.Unmarshal([]byte(fields[4]), &labels)
	}
	if st == domain.WorkloadExited && exitRec == nil {
		exitRec = &domain.ExitRecord{ExitCode: code, OOMKilled: oom}
	}
	return domain.WorkloadStatus{
		ID:      id,
		Runtime: domain.RuntimePodman,
		State:   st,
		PID:     pid,
		Exit:    exitRec,
		Labels:  labels,
	}, nil
}

// Logs reads captured container logs from Podman (or the recorded log file if the container was removed).
func (r *Runtime) Logs(ctx context.Context, id string, tail int, maxBytes int64) ([]byte, error) {
	args := []string{"logs"}
	if tail > 0 {
		args = append(args, "--tail", strconv.Itoa(tail))
	}
	args = append(args, id)
	out, err := r.runner.Run(ctx, "podman", args...)
	if err == nil {
		if maxBytes > 0 && int64(len(out)) > maxBytes {
			out = out[int64(len(out))-maxBytes:]
		}
		return out, nil
	}

	r.mu.Lock()
	logPath := r.logs[id]
	r.mu.Unlock()
	if logPath != "" {
		if data, rerr := os.ReadFile(logPath); rerr == nil {
			if maxBytes > 0 && int64(len(data)) > maxBytes {
				data = data[int64(len(data))-maxBytes:]
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("podman logs %s: %w", id, err)
}

// Stop stops any tracked systemd unit and sends podman stop to the container.
func (r *Runtime) Stop(ctx context.Context, id string, timeout time.Duration) error {
	r.stopUnit(ctx, id)
	secs := 10
	if timeout > 0 {
		secs = max(1, int(timeout.Seconds()))
	}
	if out, err := r.runner.Run(ctx, "podman", "stop", "--ignore", "-t", strconv.Itoa(secs), id); err != nil {
		return fmt.Errorf("podman stop %s: %w: %s", id, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Teardown stops any systemd unit, force-removes the Podman container, and verifies it is gone.
func (r *Runtime) Teardown(ctx context.Context, id string) error {
	r.stopUnit(ctx, id)
	if out, err := r.runner.Run(ctx, "podman", "stop", "--ignore", "-t", "5", id); err != nil {
		return fmt.Errorf("teardown stop %s: %w: %s", id, err, strings.TrimSpace(string(out)))
	}
	if out, err := r.runner.Run(ctx, "podman", "rm", "-f", "--ignore", id); err != nil {
		return fmt.Errorf("teardown rm %s: %w: %s", id, err, strings.TrimSpace(string(out)))
	}
	psOut, err := r.runner.Run(ctx, "podman", "ps", "-a", "--filter", "name=^/"+id+"$", "--format", "{{.Names}}")
	if err != nil {
		return fmt.Errorf("verify podman teardown %s: %w: %s", id, err, strings.TrimSpace(string(psOut)))
	}
	for _, line := range strings.Split(string(psOut), "\n") {
		if strings.TrimSpace(line) == id {
			return fmt.Errorf("teardown verification failed: podman container %q still exists", id)
		}
	}
	return nil
}

// List lists Podman containers matching labelFilter.
func (r *Runtime) List(ctx context.Context, labelFilter map[string]string) ([]domain.WorkloadStatus, error) {
	args := []string{"ps", "-a", "--format", "{{.Names}}\t{{.State}}\t{{.Pid}}\t{{json .Labels}}"}
	for k, v := range labelFilter {
		args = append(args, "--filter", fmt.Sprintf("label=%s=%s", k, v))
	}
	out, err := r.runner.Run(ctx, "podman", args...)
	if err != nil {
		return nil, fmt.Errorf("podman ps: %w: %s", err, strings.TrimSpace(string(out)))
	}
	var res []domain.WorkloadStatus
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 3 {
			continue
		}
		name := strings.Split(fields[0], ",")[0]
		pid, _ := strconv.Atoi(fields[2])
		var labels map[string]string
		if len(fields) >= 4 && fields[3] != "" && fields[3] != "null" {
			_ = json.Unmarshal([]byte(fields[3]), &labels)
		}
		res = append(res, domain.WorkloadStatus{
			ID:      name,
			Runtime: domain.RuntimePodman,
			State:   parsePodmanState(fields[1]),
			PID:     pid,
			Labels:  labels,
		})
	}
	return res, nil
}

func (r *Runtime) stopUnit(ctx context.Context, id string) {
	r.mu.Lock()
	unit := r.units[id]
	delete(r.units, id)
	r.mu.Unlock()
	if unit == "" {
		return
	}
	_, _ = r.runner.Run(ctx, "systemctl", "--user", "stop", unit)
	_, _ = r.runner.Run(ctx, "systemctl", "--user", "reset-failed", unit)
}

func (r *Runtime) inspectExit(ctx context.Context, id string, fallbackCode int) (int, bool) {
	out, err := r.runner.Run(ctx, "podman", "inspect", "--format", "{{.State.ExitCode}}\t{{.State.OOMKilled}}", id)
	if err != nil {
		return fallbackCode, false
	}
	fields := strings.Split(strings.TrimSpace(string(out)), "\t")
	if len(fields) < 2 {
		return fallbackCode, false
	}
	code, convErr := strconv.Atoi(fields[0])
	if convErr != nil {
		code = fallbackCode
	}
	return code, fields[1] == "true"
}

type fgHandle struct {
	id         string
	rt         *Runtime
	proc       Process
	startedAt  time.Time
	statusPath string
	stopWait   time.Duration
	logFile    *os.File
	done       chan struct{}
	mu         sync.Mutex
	exitRec    domain.ExitRecord
	waitErr    error
}

func (h *fgHandle) ID() string { return h.id }

func (h *fgHandle) monitor() {
	defer close(h.done)
	code, waitErr := h.proc.Wait()
	if h.logFile != nil {
		_ = h.logFile.Close()
	}
	finishedAt := time.Now().UTC()
	inspectedCode, oomKilled := h.rt.inspectExit(context.Background(), h.id, code)
	rec := domain.ExitRecord{
		ExitCode:   inspectedCode,
		OOMKilled:  oomKilled,
		StartedAt:  h.startedAt,
		FinishedAt: finishedAt,
	}
	var retErr error
	if waitErr != nil && inspectedCode == 0 {
		rec.Error = waitErr.Error()
		retErr = waitErr
	}
	if h.statusPath != "" {
		if werr := domain.WriteExitRecord(h.statusPath, rec); werr != nil && retErr == nil {
			retErr = werr
		}
	}
	h.mu.Lock()
	h.exitRec = rec
	h.waitErr = retErr
	h.mu.Unlock()
}

func (h *fgHandle) Wait(ctx context.Context) (domain.ExitRecord, error) {
	select {
	case <-h.done:
		h.mu.Lock()
		rec, err := h.exitRec, h.waitErr
		h.mu.Unlock()
		return rec, err
	case <-ctx.Done():
		stopTimeout := h.stopWait
		if stopTimeout <= 0 {
			stopTimeout = 2 * time.Second
		}
		_ = h.rt.Stop(context.Background(), h.id, stopTimeout)
		_ = h.proc.Kill()
		<-h.done
		return domain.ExitRecord{}, ctx.Err()
	}
}

func (h *fgHandle) Kill(ctx context.Context, sig syscall.Signal) error {
	_, err := h.rt.runner.Run(ctx, "podman", "kill", "--signal", strconv.Itoa(int(sig)), h.id)
	return err
}

func (h *fgHandle) Stop(ctx context.Context, timeout time.Duration) error {
	return h.rt.Stop(ctx, h.id, timeout)
}

type detachedHandle struct {
	id         string
	rt         *Runtime
	startedAt  time.Time
	statusPath string
	stopWait   time.Duration
}

func (h *detachedHandle) ID() string { return h.id }

func (h *detachedHandle) Wait(ctx context.Context) (domain.ExitRecord, error) {
	out, err := h.rt.runner.Run(ctx, "podman", "wait", h.id)
	if ctx.Err() != nil {
		_ = h.rt.Stop(context.Background(), h.id, h.stopWait)
		return domain.ExitRecord{}, ctx.Err()
	}
	if err != nil {
		return domain.ExitRecord{}, fmt.Errorf("podman wait %s: %w", h.id, err)
	}
	code, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	inspectedCode, oomKilled := h.rt.inspectExit(ctx, h.id, code)
	rec := domain.ExitRecord{
		ExitCode:   inspectedCode,
		OOMKilled:  oomKilled,
		StartedAt:  h.startedAt,
		FinishedAt: time.Now().UTC(),
	}
	if h.statusPath != "" {
		_ = domain.WriteExitRecord(h.statusPath, rec)
	}
	return rec, nil
}

func (h *detachedHandle) Kill(ctx context.Context, sig syscall.Signal) error {
	_, err := h.rt.runner.Run(ctx, "podman", "kill", "--signal", strconv.Itoa(int(sig)), h.id)
	return err
}

func (h *detachedHandle) Stop(ctx context.Context, timeout time.Duration) error {
	return h.rt.Stop(ctx, h.id, timeout)
}

func parsePodmanState(s string) domain.WorkloadState {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "created", "configured":
		return domain.WorkloadCreated
	case "running":
		return domain.WorkloadRunning
	case "exited":
		return domain.WorkloadExited
	case "stopped":
		return domain.WorkloadStopped
	default:
		return domain.WorkloadUnknown
	}
}

func combineWriters(a *os.File, b io.Writer) io.Writer {
	switch {
	case a != nil && b != nil:
		return io.MultiWriter(a, b)
	case a != nil:
		return a
	default:
		return b
	}
}

// Keep unused bytes/errors import guards clean if needed.
var (
	_ = bytes.TrimSpace
	_ = errors.Is
)

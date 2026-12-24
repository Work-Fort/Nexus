// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/log"
	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/errdefs"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// DefaultVMLogger is the program that logs a VM's output.
const DefaultVMLogger = "nexus-vm-logger"

const (
	notCapturedNoLogger = "the VM logger program was not found"
	notCapturedOldShim  = "the installed Kata Containers version cannot hand over output; Kata 4.0.0 or later is needed"
	notCapturedNoMarker = "the VM logger did not start; Kata Containers older than 4.0.0 is a likely cause"
	notCapturedNoStart  = "the VM logger did not start"
	notCapturedSetup    = "the log file could not be prepared"
)

// The shim waits for the logger to be ready, and the logger creates its marker
// before that, so this only allows for a slow file system. Shortened by tests.
var loggerMarkerWait = 2 * time.Second

const shimVersionTimeout = 2 * time.Second

// taskLog is how a VM's main-process output is logged.
type taskLog struct {
	io cio.Creator
	// marker is the file that shows that the output is captured, or "" if that
	// needs no check.
	marker string
	// noMarker is why the output is not captured if the marker does not
	// appear.
	noMarker string
	// notCaptured is why the output is discarded, or "".
	notCaptured string
}

// taskLog decides how the output of VM id's main process is logged.
//
// In every case the daemon holds no pipe the task writes into, so a daemon
// restart with running VMs left detached never closes the task's output (no
// EPIPE or SIGPIPE). The log is always written with O_APPEND, so truncating it
// to rotate it leaves no sparse hole.
//
// The shim runs the VM logger (containerd's binary:// scheme), which records
// each line's stream and time. The runc shim and both of Kata's shims support
// that. Without the logger, the runc shim writes the file itself (file://
// scheme), so the output is still captured, only without stream and time;
// Kata's Rust shim has no support for that, so a Kata VM's output is then
// discarded. Discarding the output is decided before the start: a failed start
// is never repeated with another IO, because the main process may already have
// run.
func (r *Runtime) taskLog(ctx context.Context, id, logPath, runtimeName string) (taskLog, error) {
	if logPath == "" {
		return taskLog{io: cio.NullIO}, nil
	}
	kata := strings.Contains(strings.ToLower(runtimeName), "kata")

	discard := func(reason string, keyvals ...any) (taskLog, error) {
		log.Warn("vm output is not captured", append([]any{"id", id, "reason", reason}, keyvals...)...)
		return taskLog{io: cio.NullIO, notCaptured: reason}, nil
	}
	logger, err := findLogger(r.vmLogger)
	if err != nil {
		if kata {
			return discard(notCapturedNoLogger, "err", err)
		}
		log.Debug("vm output is captured without stream and time", "id", id, "reason", notCapturedNoLogger, "err", err)
		if err := prepareLogFile(logPath); err != nil {
			return taskLog{}, err
		}
		return taskLog{io: cio.LogFile(logPath)}, nil
	}
	if kata {
		if version, ok := shimRunsLogger(ctx, runtimeName); !ok {
			return discard(notCapturedOldShim, "shim", version)
		}
	}
	marker := logPath + domain.LogMarkerSuffix
	err = prepareLogFile(logPath)
	if err == nil {
		// One left by an earlier start would hide that this one is not captured.
		if err = os.Remove(marker); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	}
	if err != nil {
		if !kata {
			return taskLog{}, err
		}
		return discard(notCapturedSetup, "err", err)
	}
	tl := taskLog{
		io:       cio.BinaryIO(logger, map[string]string{"log": logPath, "marker": marker}),
		marker:   marker,
		noMarker: notCapturedNoStart,
	}
	if kata {
		tl.noMarker = notCapturedNoMarker
	}
	return tl, nil
}

// findLogger returns the absolute path of the VM logger: the shim has another
// PATH and working directory.
func findLogger(name string) (string, error) {
	if name == "" {
		return "", errors.New("no VM logger configured")
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

var shimVersionRe = regexp.MustCompile(`containerd shim(?: \((\w+)\))?: .*version: v?(\d+)\.(\d+)`)

// shimRunsLogger reports whether the Kata shim can run the VM logger, and the
// version it gave. Kata's Rust shim can since 4.0.0: from 3.5.0 until then it
// takes the binary:// URI for the path of a FIFO and fails the start, and
// before that it ignores it. Kata's Go shim can since 2.5.0, and also fails the
// start before that. A shim that cannot be asked is assumed to support it.
func shimRunsLogger(ctx context.Context, runtimeName string) (version string, ok bool) {
	version, err := shimVersion(ctx, runtimeName)
	if err != nil {
		log.Debug("cannot ask the kata shim for its version", "runtime", runtimeName, "err", err)
		return "", true
	}
	m := shimVersionRe.FindStringSubmatch(version)
	if m == nil {
		return "", true
	}
	major, _ := strconv.Atoi(m[2])
	minor, _ := strconv.Atoi(m[3])
	if m[1] == "Rust" {
		ok = major >= 4
	} else {
		ok = major > 2 || (major == 2 && minor >= 5)
	}
	return version, ok
}

// runShimVersion runs "<shim> --version" and returns its output. Tests
// replace it, so they don't depend on the timeout.
var runShimVersion = func(ctx context.Context, shim string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, shimVersionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, shim, "--version")
	cmd.WaitDelay = time.Second
	return cmd.Output()
}

// shimVersion returns what the shim of runtimeName prints for --version. It is
// looked up in the daemon's PATH, not containerd's.
func shimVersion(ctx context.Context, runtimeName string) (string, error) {
	shim := runtimeName
	if !filepath.IsAbs(shim) {
		// As containerd does: io.containerd.kata.v2 is containerd-shim-kata-v2.
		parts := strings.Split(runtimeName, ".")
		if len(parts) < 2 {
			return "", fmt.Errorf("runtime %q names no shim", runtimeName)
		}
		shim = "containerd-shim-" + strings.Join(parts[len(parts)-2:], "-")
	}
	out, err := runShimVersion(ctx, shim)
	if err != nil {
		return "", fmt.Errorf("%s --version: %w", shim, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// prepareLogFile makes sure the log exists and belongs to the daemon. The
// shims run as root, and a log created by root could not be truncated by an
// unprivileged daemon. A log the daemon cannot write to, left by an earlier
// version, becomes the rotated backup.
func prepareLogFile(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	open := func() error {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		return f.Close()
	}
	err := open()
	if !errors.Is(err, fs.ErrPermission) {
		return err
	}
	if rerr := os.Rename(path, path+".1"); rerr != nil {
		return errors.Join(err, rerr)
	}
	return open()
}

// startTask creates and starts the main process of container c, logging to
// logPath if set. It returns why the output is not being captured, or "".
func (r *Runtime) startTask(ctx context.Context, c client.Container, logPath, runtimeName string) (notCaptured string, err error) {
	tl, err := r.taskLog(ctx, c.ID(), logPath, runtimeName)
	if err != nil {
		return "", fmt.Errorf("task log %s: %w", c.ID(), err)
	}
	task, err := c.NewTask(ctx, tl.io)
	if err != nil {
		return "", fmt.Errorf("create task %s: %w", c.ID(), err)
	}
	if err := task.Start(ctx); err != nil {
		r.removeFailedTask(ctx, task)
		return "", fmt.Errorf("start task %s: %w", c.ID(), err)
	}
	if tl.marker != "" && !waitForFile(ctx, tl.marker, loggerMarkerWait) {
		log.Warn("vm output is not captured", "id", c.ID(), "reason", tl.noMarker)
		return tl.noMarker, nil
	}
	return tl.notCaptured, nil
}

// waitForFile reports whether path exists, waiting up to limit for it.
func waitForFile(ctx context.Context, path string, limit time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Lstat(path); err == nil {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
}

// removeFailedTask removes a task whose start failed.
func (r *Runtime) removeFailedTask(ctx context.Context, task client.Task) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recreateTimeout)
	defer cancel()
	_, err := task.Delete(ctx, client.WithProcessKill)
	if errdefs.IsFailedPrecondition(err) {
		// Kata's Go shim sets up the output after it started the guest process.
		// If that fails it reports the task as running for good, even once
		// killed, and the client refuses to delete a running task. The shim
		// itself does not.
		_, err = r.client.TaskService().Delete(ctx, &tasks.DeleteTaskRequest{ContainerID: task.ID()})
	}
	if err != nil && !errdefs.IsNotFound(err) {
		log.Warn("remove task that failed to start", "id", task.ID(), "err", err)
	}
}

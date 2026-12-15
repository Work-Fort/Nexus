// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/log"
	tasks "github.com/containerd/containerd/api/services/tasks/v1"
	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/cio"
	"github.com/containerd/errdefs"
	"golang.org/x/sys/unix"
)

const (
	notCapturedRejected = "the container runtime does not support logging to a file"
	notCapturedIgnored  = "the container runtime did not open the log file"
)

// taskLogIO returns the IO for a VM's main process, and the log URI handed to
// the shim ("" without a log path). With a log path, the shim itself writes
// stdout and stderr to that one file (containerd's file:// scheme), opened
// O_WRONLY|O_APPEND and kept open for the task's life. So the daemon holds no
// pipe the task writes into: a daemon restart with running VMs left detached
// never closes the task's output (no EPIPE or SIGPIPE), and truncating the
// file to rotate it leaves no sparse hole, because each write lands at the
// file's current end.
//
// This holds for the runc shim (containerd-shim-runc-v2, process/io.go) and
// for Kata's Go shim since 2.5.0 (containerd-shim-v2, stream.go selects the
// backend by the scheme of the stdout URI, shim_io_file.go is the backend).
// Older Kata releases, and Kata's Rust shim (runtime-rs), do not support it:
// see startTask.
func taskLogIO(logPath string) (cio.Creator, string, error) {
	if logPath == "" {
		return cio.NullIO, "", nil
	}
	if err := prepareLogFile(logPath); err != nil {
		return nil, "", err
	}
	uri, err := cio.LogURIGenerator("file", logPath, nil)
	if err != nil {
		return nil, "", err
	}
	return cio.LogFile(logPath), uri.String(), nil
}

// prepareLogFile makes sure the log exists and belongs to the daemon. The
// shims run as root and create a missing log as root, 0644 (runc) or 0640
// (Kata), which an unprivileged daemon cannot truncate, or even read. A log
// the daemon cannot write to, left by an earlier version, becomes the rotated
// backup.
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
//
// A shim without file:// support must not keep the VM from starting. Some
// reject the URI, and the task is then started again with its output
// discarded; early runtime-rs releases ignore it without an error, which shows
// as a log file nobody opened. Any other error is returned.
func (r *Runtime) startTask(ctx context.Context, c client.Container, logPath string) (notCaptured string, err error) {
	ioCreator, uri, err := taskLogIO(logPath)
	if err != nil {
		return "", fmt.Errorf("task log %s: %w", c.ID(), err)
	}
	if uri == "" {
		return "", r.runTask(ctx, c, ioCreator)
	}

	watch, err := watchOpens(logPath)
	if err != nil {
		log.Warn("cannot check that the runtime captures vm output", "id", c.ID(), "err", err)
	} else {
		defer watch.close()
	}

	err = r.runTask(ctx, c, ioCreator)
	switch {
	case err != nil && isLogURIRejected(err, uri):
		log.Warn("runtime cannot log to a file, discarding vm output", "id", c.ID(), "err", err)
		if retryErr := r.runTask(ctx, c, cio.NullIO); retryErr != nil {
			return "", fmt.Errorf("%w (without log capture, after: %v)", retryErr, err)
		}
		return notCapturedRejected, nil
	case err != nil:
		return "", err
	case watch != nil && !watch.opened():
		log.Warn("runtime ignored the log file, vm output is lost", "id", c.ID())
		return notCapturedIgnored, nil
	}
	return "", nil
}

// runTask creates and starts c's task, and removes it again if it does not
// start.
func (r *Runtime) runTask(ctx context.Context, c client.Container, ioCreator cio.Creator) error {
	task, err := c.NewTask(ctx, ioCreator)
	if err != nil {
		return fmt.Errorf("create task %s: %w", c.ID(), err)
	}
	if err := task.Start(ctx); err != nil {
		r.removeFailedTask(ctx, task)
		return fmt.Errorf("start task %s: %w", c.ID(), err)
	}
	return nil
}

// removeFailedTask removes a task whose start failed.
func (r *Runtime) removeFailedTask(ctx context.Context, task client.Task) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recreateTimeout)
	defer cancel()
	_, err := task.Delete(ctx, client.WithProcessKill)
	if errdefs.IsFailedPrecondition(err) {
		// Kata's Go shim opens the log after it started the guest process. If
		// that fails it reports the task as running for good, even once
		// killed, and the client refuses to delete a running task. The shim
		// itself does not.
		_, err = r.client.TaskService().Delete(ctx, &tasks.DeleteTaskRequest{ContainerID: task.ID()})
	}
	if err != nil && !errdefs.IsNotFound(err) {
		log.Warn("remove task that failed to start", "id", task.ID(), "err", err)
	}
}

// isLogURIRejected reports whether a task failed to start because its shim
// does not support the file:// log uri. Shims return plain text, so this
// matches what each one says:
//   - a shim that parses the scheme but lacks this one: "unknown STDIO scheme"
//   - Kata's Go shim before 2.5.0, which takes the URI for the path of a FIFO:
//     "stat file:///...: no such file or directory"
//   - Kata's runtime-rs since 3.5.0, which does the same: "open stdout",
//     caused by "No such file or directory"
//
// A shim that supports the scheme but cannot open the file names its path, not
// the URI, and is not matched.
func isLogURIRejected(err error, uri string) bool {
	msg := err.Error()
	return strings.Contains(msg, "unknown STDIO scheme") ||
		strings.Contains(msg, "stat "+uri+": no such file or directory") ||
		(strings.Contains(msg, "open stdout") && strings.Contains(msg, "No such file or directory"))
}

// openWatch tells whether a file was opened since the watch began.
type openWatch struct{ fd int }

func watchOpens(path string) (*openWatch, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify init: %w", err)
	}
	if _, err := unix.InotifyAddWatch(fd, path, unix.IN_OPEN); err != nil {
		unix.Close(fd) //nolint:errcheck
		return nil, fmt.Errorf("inotify watch %s: %w", path, err)
	}
	return &openWatch{fd: fd}, nil
}

// opened reports whether anything opened the file. The shims open it before
// they answer the start request. A log read by the daemon at that very moment
// counts too, which can only hide that the output is not captured.
func (w *openWatch) opened() bool {
	buf := make([]byte, unix.SizeofInotifyEvent+unix.NAME_MAX+1)
	for {
		n, err := unix.Read(w.fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		// Only "nothing to read" means it was not opened.
		return n > 0 || !errors.Is(err, unix.EAGAIN)
	}
}

func (w *openWatch) close() { unix.Close(w.fd) } //nolint:errcheck

// SPDX-License-Identifier: Apache-2.0
package stager

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// InterruptError is the cancel cause of Run's context when a signal told the
// task to stop; it names the signal in the step's status.
type InterruptError struct{ Signal syscall.Signal }

func (e *InterruptError) Error() string { return "interrupted by " + unix.SignalName(e.Signal) }

// interruptSignal is the name of the signal that cancelled ctx, "" if it was
// not cancelled by one.
func interruptSignal(ctx context.Context) string {
	var ie *InterruptError
	if errors.As(context.Cause(ctx), &ie) {
		return unix.SignalName(ie.Signal)
	}
	return ""
}

// groupPoll is how often a stopping step's process group is looked at once its
// first process has exited.
const groupPoll = 20 * time.Millisecond

// endedBy says what ended a step.
type endedBy int

const (
	endedItself endedBy = iota
	endedByTimeout
	endedByInterrupt
)

// commandEnd is how a command ended.
type commandEnd struct {
	err     error // of Start or Wait
	why     endedBy
	started bool
	killed  bool // its process group got SIGKILL after the grace
}

// runCommand runs cmd, which must have its own process group, until it exits,
// runs past timeout, or ctx is cancelled (the task is interrupted). In the last
// two cases the group gets SIGTERM, and SIGKILL if any of it is left after the
// grace.
func runCommand(ctx context.Context, cmd *exec.Cmd, timeout, stopGrace, timeoutGrace time.Duration) commandEnd {
	if ctx.Err() != nil {
		return commandEnd{why: endedByInterrupt}
	}
	if err := cmd.Start(); err != nil {
		return commandEnd{err: err}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	limit := time.NewTimer(timeout)
	defer limit.Stop()
	select {
	case err := <-done:
		return commandEnd{err: err, started: true}
	case <-ctx.Done():
	case <-limit.C:
	}
	// Both can be ready at once: a step that has ended was not stopped.
	select {
	case err := <-done:
		return commandEnd{err: err, started: true}
	default:
	}
	end := commandEnd{why: endedByTimeout, started: true}
	grace := timeoutGrace
	if ctx.Err() != nil {
		end.why, grace = endedByInterrupt, stopGrace
	}
	end.err, end.killed = stopGroup(cmd.Process.Pid, done, grace)
	return end
}

// stopGroup ends the process group pgid, whose leader's Wait result arrives on
// done. It waits for the whole group, not only the leader: a shell dies of the
// SIGTERM at once while the program it started may still be saving its work.
func stopGroup(pgid int, done <-chan error, grace time.Duration) (err error, killed bool) {
	_ = syscall.Kill(-pgid, syscall.SIGTERM)
	expired := time.NewTimer(grace)
	defer expired.Stop()
	select {
	case err = <-done:
	case <-expired.C:
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		return <-done, true
	}
	poll := time.NewTicker(groupPoll)
	defer poll.Stop()
	for groupAlive(pgid) {
		select {
		case <-poll.C:
		case <-expired.C:
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			return err, true
		}
	}
	return err, false
}

// groupAlive reports whether the group still has a process, after its leader
// was waited for. As a container's first process the stager inherits the
// leader's orphans; they are reaped here, since a zombie still counts.
func groupAlive(pgid int) bool {
	for {
		pid, err := syscall.Wait4(-pgid, nil, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil || pid <= 0 {
			break
		}
	}
	return !errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH)
}

// orDefault is d, or def when d is not set.
func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

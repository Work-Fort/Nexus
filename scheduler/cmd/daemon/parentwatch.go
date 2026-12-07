package daemon

import (
	"context"
	"os"
	"strconv"
	"time"
)

// ParentEnv is a test-only setting: when it holds the process id of the daemon's parent, the
// daemon stops (as on SIGTERM) soon after that process is gone, so a test run that is killed
// leaves no daemon behind. It is not set in production and is not documented for users.
const ParentEnv = "NEXUS_EXIT_WITH_PARENT"

// parentWatch calls stop when this process is no longer the child of parent (a parent that
// died hands its children to init or a subreaper), checking every interval until ctx ends.
// ppid reads the current parent. A parent that is already gone stops it at once.
func parentWatch(ctx context.Context, parent int, interval time.Duration, ppid func() int, stop func()) {
	if ppid() != parent {
		stop()
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if ppid() != parent {
				stop()
				return
			}
		}
	}
}

// WatchParentFromEnv starts the watch when ParentEnv names a process; the returned context is
// cancelled when that process is gone. A value that is not a process id is ignored.
func WatchParentFromEnv(ctx context.Context) context.Context {
	pid, err := strconv.Atoi(os.Getenv(ParentEnv))
	if err != nil || pid <= 1 {
		return ctx
	}
	ctx, cancel := context.WithCancel(ctx)
	go parentWatch(ctx, pid, 500*time.Millisecond, os.Getppid, cancel)
	return ctx
}

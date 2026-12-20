// SPDX-License-Identifier: Apache-2.0
package containerd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	apievents "github.com/containerd/containerd/api/events"
	"github.com/containerd/containerd/v2/client"
	"github.com/containerd/errdefs"
	"github.com/containerd/typeurl/v2"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const (
	// exitInspectTimeout bounds looking into one exit. The shim asked about it
	// may be wedged.
	exitInspectTimeout = 2 * time.Second
	// oomSettle is how long after a SIGKILL exit its OOM event may still come:
	// the two are sent independently of each other.
	oomSettle = 250 * time.Millisecond

	cgroupRoot = "/sys/fs/cgroup"
)

// exitInfo is what the host still knows about a task that exited.
type exitInfo struct {
	oomKill bool   // the task's cgroup counted an OOM kill
	lost    string // why the shim can't tell about the task, "" if it can
}

// exitWatcher turns containerd task events into domain.ExitEvents.
type exitWatcher struct {
	inspect func(ctx context.Context, id string) exitInfo
	onExit  func(domain.ExitEvent)
	settle  time.Duration

	wg  sync.WaitGroup // exits being looked into
	mu  sync.Mutex
	oom map[string]struct{} // containers with an OOM event in their current task
}

// WatchExits subscribes to the task events of this runtime's namespace and
// calls onExit for each container init process that exits. Blocks until ctx
// is canceled. Exec process exits (e.ID != e.ContainerID) are filtered out.
func (r *Runtime) WatchExits(ctx context.Context, onExit func(domain.ExitEvent)) error {
	ctx, cancel := context.WithCancel(r.nsCtx(ctx))
	w := &exitWatcher{inspect: r.inspectExit, onExit: onExit, settle: oomSettle, oom: map[string]struct{}{}}
	defer w.wg.Wait()
	defer cancel()
	ch, errs := r.client.Subscribe(ctx,
		`topic=="/tasks/exit"`, `topic=="/tasks/oom"`, `topic=="/tasks/start"`, `topic=="/tasks/delete"`)

	for {
		select {
		case env := <-ch:
			if env == nil {
				return nil
			}
			// A subscription covers all namespaces.
			if env.Namespace != r.namespace {
				continue
			}
			v, err := typeurl.UnmarshalAny(env.Event)
			if err != nil {
				continue
			}
			w.handle(ctx, v)

		case err := <-errs:
			if err == nil {
				return nil // clean shutdown
			}
			return fmt.Errorf("event stream: %w", err)
		}
	}
}

func (w *exitWatcher) handle(ctx context.Context, event any) {
	switch e := event.(type) {
	case *apievents.TaskOOM:
		w.mu.Lock()
		w.oom[e.ContainerID] = struct{}{}
		w.mu.Unlock()
	case *apievents.TaskStart:
		w.takeOOM(e.ContainerID)
	case *apievents.TaskDelete:
		if e.ID == "" || e.ID == e.ContainerID { // not an exec's
			w.takeOOM(e.ContainerID)
		}
	case *apievents.TaskExit:
		if e.ID != e.ContainerID {
			return
		}
		ev := domain.ExitEvent{ContainerID: e.ContainerID, ExitCode: e.ExitStatus}
		oom := w.takeOOM(e.ContainerID)
		if e.ExitStatus != client.UnknownExitStatus && e.ExitStatus != domain.ExitCodeKilled {
			w.onExit(ev)
			return
		}
		// Looking into it can take a while; don't hold up other exits.
		w.wg.Go(func() { w.onExit(w.explain(ctx, ev, oom)) })
	}
}

// takeOOM forgets the OOM event of container id and reports whether there was
// one.
func (w *exitWatcher) takeOOM(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.oom[id]
	delete(w.oom, id)
	return ok
}

// explain adds to ev what can be found out about an exit whose code is
// ambiguous. oom says that an OOM event came before it.
func (w *exitWatcher) explain(ctx context.Context, ev domain.ExitEvent, oom bool) domain.ExitEvent {
	var info exitInfo
	if !oom {
		info = w.inspect(ctx, ev.ContainerID)
		if !info.oomKill && info.lost == "" && ev.ExitCode == domain.ExitCodeKilled {
			select {
			case <-time.After(w.settle):
			case <-ctx.Done():
			}
		}
		oom = w.takeOOM(ev.ContainerID)
	}
	ev.OOMKilled = oom || info.oomKill
	ev.RuntimeLost = info.lost != ""
	switch {
	case info.oomKill:
		ev.Detail = "host cgroup oom_kill"
	case oom:
		ev.Detail = "containerd task OOM event"
	default:
		ev.Detail = info.lost
	}
	return ev
}

// inspectExit looks up what is left of the exited task of container id. It has
// to run before the task is deleted, which removes its cgroup.
func (r *Runtime) inspectExit(ctx context.Context, id string) exitInfo {
	ctx, cancel := context.WithTimeout(ctx, exitInspectTimeout)
	defer cancel()
	var info exitInfo
	container, err := r.client.LoadContainer(ctx, id)
	if err != nil {
		return info
	}
	if spec, err := container.Spec(ctx); err == nil && spec.Linux != nil {
		info.oomKill = cgroupOOMKilled(cgroupRoot, spec.Linux.CgroupsPath, id)
	}
	task, err := container.Task(ctx, nil)
	if err == nil {
		var st client.Status
		if st, err = task.Status(ctx); err == nil && st.Status == client.Unknown {
			info.lost = "containerd shim did not report the task's state"
		}
	}
	switch {
	case err == nil || errors.Is(ctx.Err(), context.Canceled): // shutting down
	case errdefs.IsNotFound(err):
		info.lost = "containerd shim is gone"
	default:
		info.lost = fmt.Sprintf("containerd shim does not answer: %v", err)
	}
	return info
}

// cgroupOOMKilled reports whether the OOM killer killed a process in the
// cgroup of container id, whose spec has the given cgroups path. A Kata
// sandbox may use a cgroup of its own for the VMM, derived from that path.
func cgroupOOMKilled(root, path, id string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	path = filepath.Clean(path)
	if path == "/" {
		return false // the whole host
	}
	dir, base := filepath.Split(path)
	for _, p := range []string{path, dir + "kata_" + base, "/kata_overhead/" + id} {
		if oomKills(filepath.Join(root, p, "memory.events")) > 0 {
			return true
		}
	}
	return false
}

// oomKills returns the oom_kill count of a cgroup v2 memory.events file, 0 if
// it can't be read.
func oomKills(file string) uint64 {
	f, err := os.Open(file) //nolint:gosec // below the cgroup root
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "oom_kill "); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			return n
		}
	}
	return 0
}

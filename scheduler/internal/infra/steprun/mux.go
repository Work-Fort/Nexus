package steprun

import (
	"context"
	"fmt"
	"reflect"
	"sync"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Mux is a domain.StepRunner that sends steps whose runtime is a cloud kind
// ("cloud:<pool>") to that pool's RemoteRunner and every other step to Base
// (design 7.6). Detached keeps Base's answer; DetachedFor answers per step.
type Mux struct {
	Base domain.StepRunner
	// NoLocal refuses every local step (scheduler.local_workloads: false): only cloud
	// steps start.
	NoLocal bool
	// Remote holds the remote runner of every brokered pool, by pool name. Set it before
	// the Mux is used; afterwards change it only through UpdatePools.
	Remote map[string]*RemoteRunner
	// Stored is given to every runner UpdatePools builds; nil: they keep files.
	Stored *Stored

	mu sync.RWMutex
	// pools is the definition each runner in Remote was built from (UpdatePools only).
	pools map[string]domain.CloudPool
	// retired holds runners replaced or removed by UpdatePools. They keep serving the
	// steps already holding them and are closed with the Mux.
	retired []*RemoteRunner
}

// UpdatePools rebuilds the remote runners from a new cloud_pools section: a pool whose
// definition is unchanged keeps its runner, a changed or new pool gets a fresh runner
// from factory, and a pool that is gone (or no longer builds) is dropped. Replaced
// runners are not closed until the Mux closes, so steps already running on them finish
// undisturbed; new steps use the new runner at once. It returns the brokered pool names.
func (m *Mux) UpdatePools(pools domain.CloudPools, factory CloudBackendFactory, clusterID string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := map[string]*RemoteRunner{}
	nextDefs := map[string]domain.CloudPool{}
	var names []string
	for _, name := range pools.Names() {
		p := pools[name]
		if p == nil {
			continue
		}
		if old := m.Remote[name]; old != nil {
			if def, ok := m.pools[name]; ok && reflect.DeepEqual(def, *p) {
				next[name], nextDefs[name] = old, def
				names = append(names, name)
				continue
			}
		}
		if factory == nil {
			continue
		}
		b, ok := factory(name, p)
		if !ok || b.Runtime == nil || b.Store == nil {
			continue
		}
		next[name], nextDefs[name] = NewRemoteRunner(name, p, b, clusterID), *p
		next[name].Stored = m.Stored
		names = append(names, name)
	}
	for name, r := range m.Remote {
		if r != nil && next[name] != r {
			m.retired = append(m.retired, r)
		}
	}
	m.Remote, m.pools = next, nextDefs
	return names
}

// runner returns the remote runner of a pool, nil when it is not brokered here.
func (m *Mux) runner(pool string) *RemoteRunner {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.Remote[pool]
}

var (
	_ domain.StepRunner       = (*Mux)(nil)
	_ domain.StepDetacher     = (*Mux)(nil)
	_ domain.ContainerRemover = (*Mux)(nil)
)

// RunsStepInContainer forwards Base's answer, so wrapping a container runner in a Mux
// keeps every local-step decision unchanged.
func (m *Mux) RunsStepInContainer() bool {
	c, ok := m.Base.(interface{ RunsStepInContainer() bool })
	return ok && c.RunsStepInContainer()
}

// RemoveContainer forwards to Base when it can remove left-over step containers.
func (m *Mux) RemoveContainer(ctx context.Context, name string) {
	if c, ok := m.Base.(domain.ContainerRemover); ok {
		c.RemoveContainer(ctx, name)
	}
}

// Close stops the watches of every remote runner (on daemon stop).
func (m *Mux) Close() {
	m.mu.Lock()
	all := append([]*RemoteRunner{}, m.retired...)
	for _, r := range m.Remote {
		all = append(all, r)
	}
	m.Remote, m.pools, m.retired = nil, nil, nil
	m.mu.Unlock()
	for _, r := range all {
		if c, ok := any(r).(interface{ Close() }); ok && r != nil {
			c.Close()
		}
	}
}

func (m *Mux) remoteFor(runtime string) (*RemoteRunner, bool, error) {
	k := rootdomain.RuntimeKind(runtime)
	if !k.IsCloud() {
		return nil, false, nil
	}
	r := m.runner(k.CloudPool())
	if r == nil {
		return nil, true, reasonErr(domain.CodeCloudPoolNotBrokered, fmt.Errorf("cloud pool %q is not brokered by this node", k.CloudPool()))
	}
	return r, true, nil
}

// Start implements domain.StepRunner.
func (m *Mux) Start(ctx context.Context, c domain.StepCommand) (domain.StepProcess, error) {
	r, cloud, err := m.remoteFor(c.Runtime)
	if err != nil {
		return nil, err
	}
	if cloud {
		return r.Start(ctx, c)
	}
	if m.NoLocal {
		return nil, fmt.Errorf("step %d (runtime %q): %w", c.StepIndex, c.Runtime, rootdomain.ErrLocalWorkloadsDisabled)
	}
	return m.Base.Start(ctx, c)
}

// Attach implements domain.StepRunner, routing by the unit's "cloud:" prefix.
func (m *Mux) Attach(ctx context.Context, h domain.StepHandle) (domain.StepProcess, domain.AttachState) {
	if IsCloudUnit(h.Unit) {
		pool, _, _, err := ParseCloudUnit(h.Unit)
		r := m.runner(pool)
		if err != nil || r == nil {
			return nil, domain.StepGone
		}
		return r.Attach(ctx, h)
	}
	return m.Base.Attach(ctx, h)
}

// Detached implements domain.StepRunner with Base's answer, so every local-step
// decision is unchanged.
func (m *Mux) Detached() bool { return m.Base.Detached() }

// DetachedFor implements domain.StepDetacher: true for a cloud step.
func (m *Mux) DetachedFor(c domain.StepCommand) bool {
	if rootdomain.RuntimeKind(c.Runtime).IsCloud() {
		return true
	}
	return domain.DetachedFor(m.Base, c)
}

// KillOrphan implements domain.StepRunner. A cloud step has no PID, so this
// only ever reaches Base.
func (m *Mux) KillOrphan(ctx context.Context, pid int, marker string) bool {
	if pid <= 0 {
		return false
	}
	return m.Base.KillOrphan(ctx, pid, marker)
}

// RemoteFor returns the remote runner of a cloud runtime kind, if brokered here.
func (m *Mux) RemoteFor(runtime string) *RemoteRunner {
	r, _, _ := m.remoteFor(runtime)
	return r
}

// CloudProvider returns the provider of the pool of a cloud runtime kind, "" when
// this node does not broker the pool.
func (m *Mux) CloudProvider(runtime string) string {
	if r := m.RemoteFor(runtime); r != nil {
		return r.Provider
	}
	return ""
}

// CloudTaskName returns the deterministic task name of jobID in the pool of a
// cloud runtime kind, and false when this node does not broker the pool.
func (m *Mux) CloudTaskName(runtime, jobID string) (string, bool) {
	r := m.RemoteFor(runtime)
	if r == nil {
		return "", false
	}
	return CloudTaskName(r.ClusterID, jobID), true
}

// CollectCloudOutputs downloads the outputs of a task in the pool of a cloud
// runtime kind and unpacks them into dir.
func (m *Mux) CollectCloudOutputs(ctx context.Context, runtime, task, dir string) error {
	r, _, err := m.remoteFor(runtime)
	if err != nil {
		return err
	}
	if r == nil {
		return fmt.Errorf("runtime %q is not a cloud pool", runtime)
	}
	return r.CollectOutputs(ctx, task, dir)
}

// CleanupCloud removes the staged objects of a task in a cloud pool.
func (m *Mux) CleanupCloud(ctx context.Context, runtime, task string) error {
	r, _, err := m.remoteFor(runtime)
	if err != nil {
		return err
	}
	if r == nil {
		return fmt.Errorf("runtime %q is not a cloud pool", runtime)
	}
	return r.Cleanup(ctx, task)
}

// CancelQueuedCloud terminates a task in a cloud pool if it is still queued.
func (m *Mux) CancelQueuedCloud(ctx context.Context, runtime, task string) (bool, error) {
	r, _, err := m.remoteFor(runtime)
	if err != nil || r == nil {
		return false, err
	}
	return r.CancelQueued(ctx, task)
}

// StopCloudTask terminates a task in a cloud pool, queued or running.
func (m *Mux) StopCloudTask(ctx context.Context, runtime, task string) error {
	r, _, err := m.remoteFor(runtime)
	if err != nil || r == nil {
		return err
	}
	return r.stopProvider(ctx, task, 0)
}

// CloudMaxConcurrent is how many jobs the pool of a cloud runtime may run at once
// (0: no cap), and false when the pool is not brokered here.
func (m *Mux) CloudMaxConcurrent(runtime string) (int, bool) {
	r := m.RemoteFor(runtime)
	if r == nil {
		return 0, false
	}
	return r.MaxConcurrent, true
}

// TerminateCloud stops a cloud job's tasks in any state: the job's own task name and the
// tasks named in units (the units its steps stored, or plain task names), each at most once.
func (m *Mux) TerminateCloud(ctx context.Context, runtime, jobID string, units []string) error {
	r, _, err := m.remoteFor(runtime)
	if err != nil || r == nil {
		return err
	}
	seen := map[string]bool{}
	tasks := []string{CloudTaskName(r.ClusterID, jobID)}
	for _, u := range units {
		if !IsCloudUnit(u) {
			tasks = append(tasks, u) // a task name
		} else if _, task, _, perr := ParseCloudUnit(u); perr == nil {
			tasks = append(tasks, task)
		}
	}
	var first error
	for _, t := range tasks {
		if seen[t] {
			continue
		}
		seen[t] = true
		if err := r.Terminate(ctx, t); err != nil && first == nil {
			first = err
		}
	}
	return first
}

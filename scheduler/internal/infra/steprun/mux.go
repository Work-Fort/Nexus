package steprun

import (
	"context"
	"fmt"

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
	Remote  map[string]*RemoteRunner // by pool name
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
	for _, r := range m.Remote {
		if c, ok := any(r).(interface{ Close() }); ok {
			c.Close()
		}
	}
}

func (m *Mux) remoteFor(runtime string) (*RemoteRunner, bool, error) {
	k := rootdomain.RuntimeKind(runtime)
	if !k.IsCloud() {
		return nil, false, nil
	}
	r := m.Remote[k.CloudPool()]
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
		if err != nil || m.Remote[pool] == nil {
			return nil, domain.StepGone
		}
		return m.Remote[pool].Attach(ctx, h)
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
	return r.Runtime.Stop(ctx, task, 0)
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

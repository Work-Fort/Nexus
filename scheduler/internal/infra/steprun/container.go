// SPDX-License-Identifier: Apache-2.0
package steprun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const (
	defaultContainerPoll        = 200 * time.Millisecond
	defaultContainerStopTimeout = 15 * time.Second
)

// ContainerRunner runs scheduler steps inside detached containerd workloads via WorkloadRuntime.
type ContainerRunner struct {
	Runtime       rootdomain.WorkloadRuntime
	Inventory     rootdomain.InventoryProvider
	DefaultImage  string
	RequireDigest bool
	Poll          time.Duration
	StopTimeout   time.Duration
	// Now and After are the clock a step's time limit is kept with (time.Now and
	// time.After when nil); tests replace them.
	Now   func() time.Time
	After func(time.Duration) <-chan time.Time
}

var _ domain.StepRunner = (*ContainerRunner)(nil)

// NewContainerRunner returns a detached container-backed StepRunner using runtime rt.
func NewContainerRunner(rt rootdomain.WorkloadRuntime, defaultImage string) *ContainerRunner {
	return &ContainerRunner{
		Runtime:      rt,
		DefaultImage: defaultImage,
		Poll:         defaultContainerPoll,
		StopTimeout:  defaultContainerStopTimeout,
	}
}

// Detached is true: workload containers outlive a daemon restart.
func (*ContainerRunner) Detached() bool { return true }

// RunsStepInContainer reports true so buildCommand keeps raw step argv and delegates
// container image execution, bind mounts, and runtime selection to ContainerRunner.
func (*ContainerRunner) RunsStepInContainer() bool { return true }

// Start launches a container workload for step command c and watches for its completion.
func (r *ContainerRunner) Start(ctx context.Context, c domain.StepCommand) (domain.StepProcess, error) {
	if r.Runtime == nil {
		return nil, errors.New("container step runner requires a WorkloadRuntime")
	}
	if len(c.Argv) == 0 || c.Name == "" || c.StatusPath == "" {
		return nil, errors.New("a container step needs a command, a name and a status path")
	}
	image := strings.TrimSpace(c.Image)
	if image == "" {
		image = strings.TrimSpace(r.DefaultImage)
	}
	if err := os.MkdirAll(filepath.Dir(c.StatusPath), 0o700); err != nil {
		return nil, fmt.Errorf("create status dir: %w", err)
	}
	_ = os.Remove(c.StatusPath)

	var deadline time.Time
	if c.MaxSeconds > 0 {
		deadline = r.now().Add(time.Duration(c.MaxSeconds) * time.Second)
	}
	spec, err := r.buildSpec(ctx, c, image, deadline)
	if err != nil {
		return nil, err
	}
	handle, err := r.Runtime.Run(ctx, spec)
	if err != nil {
		return nil, err
	}

	var pid int
	if st, err := r.Runtime.Status(ctx, c.Name); err == nil {
		pid = st.PID
	}

	proc := &containerProcess{
		r: r,
		h: domain.StepHandle{
			Unit:   c.Name,
			PID:    pid,
			Status: c.StatusPath,
		},
		handle: handle,
		done:   make(chan struct{}),
	}
	go proc.waitHandle()
	if !deadline.IsZero() {
		go proc.enforce(deadline)
	}
	return proc, nil
}

// Attach reconnects to a container step previously launched under handle h.
func (r *ContainerRunner) Attach(ctx context.Context, h domain.StepHandle) (domain.StepProcess, domain.AttachState) {
	if r.Runtime == nil || h.Unit == "" || h.Status == "" {
		return nil, domain.StepGone
	}
	if rec, err := rootdomain.ReadExitRecord(h.Status); err == nil {
		proc := newFinishedContainerProcess(r, h, rec)
		return proc, domain.StepFinished
	}
	st, err := r.Runtime.Status(ctx, h.Unit)
	if err != nil {
		if rec, rerr := rootdomain.ReadExitRecord(h.Status); rerr == nil {
			return newFinishedContainerProcess(r, h, rec), domain.StepFinished
		}
		return nil, domain.StepGone
	}
	if st.Exit != nil {
		return newFinishedContainerProcess(r, h, *st.Exit), domain.StepFinished
	}
	if st.State == rootdomain.WorkloadRunning || st.State == rootdomain.WorkloadCreated {
		if st.PID > 0 {
			h.PID = st.PID
		}
		proc := &containerProcess{
			r:    r,
			h:    h,
			done: make(chan struct{}),
		}
		go proc.pollAttach()
		// the step's own ceiling holds also across a daemon restart
		if d, err := time.Parse(time.RFC3339Nano, st.Labels[domain.LabelStepDeadline]); err == nil {
			go proc.enforce(d)
		}
		return proc, domain.StepRunning
	}
	if rec, rerr := rootdomain.ReadExitRecord(h.Status); rerr == nil {
		return newFinishedContainerProcess(r, h, rec), domain.StepFinished
	}
	return nil, domain.StepGone
}

// KillOrphan kills an unattached orphan process whose command line contains marker.
func (*ContainerRunner) KillOrphan(ctx context.Context, pid int, marker string) bool {
	return Runner{}.KillOrphan(ctx, pid, marker)
}

func (r *ContainerRunner) buildSpec(ctx context.Context, c domain.StepCommand, image string, deadline time.Time) (rootdomain.WorkloadSpec, error) {
	requireDigest := c.RequireDigest || r.RequireDigest
	vols := append([]string(nil), c.Volumes...)
	if c.Dir != "" && c.WorkspaceTmpfsBytes <= 0 {
		vols = append([]string{c.Dir + ":" + c.Dir}, vols...)
	}
	spec, err := domain.ContainerStepWorkloadSpec(
		c.Name,
		image,
		requireDigest,
		c.Argv,
		formatEnvSlice(c.Env),
		c.Dir,
		0,
		c.WorkspaceTmpfsBytes,
		c.LogPath,
		c.StatusPath,
		c.DeviceClasses,
		c.Capabilities,
		vols...,
	)
	if err != nil {
		return rootdomain.WorkloadSpec{}, err
	}
	if strings.EqualFold(c.Runtime, "kata") {
		spec.Isolation = rootdomain.IsolationKata
	}
	switch c.Network {
	case rootdomain.NetworkDefault:
	case rootdomain.NetworkNone:
		if spec.Isolation == rootdomain.IsolationKata {
			return rootdomain.WorkloadSpec{}, fmt.Errorf("network none is not supported with kata: %w", rootdomain.ErrValidation)
		}
		spec.Network.Mode = rootdomain.NetworkNone
	case rootdomain.NetworkNetNS:
		// A job attempt's own namespace: never the host's, which would put
		// the step beside every other workload on this node.
		if rootdomain.IsHostNetNSPath(c.NetNSPath) {
			return rootdomain.WorkloadSpec{}, fmt.Errorf("step netns must be the job attempt's own namespace: %w", rootdomain.ErrValidation)
		}
		spec.Network.Mode = rootdomain.NetworkNetNS
		spec.Network.NetNSPath = c.NetNSPath
	default:
		return rootdomain.WorkloadSpec{}, fmt.Errorf("step network mode %q is not supported: %w", c.Network, rootdomain.ErrValidation)
	}

	memBytes, cpuWeight := parseContainerProperties(c.Properties)
	if c.MemoryBytes > 0 {
		memBytes = c.MemoryBytes
	}
	if memBytes > 0 {
		spec.Resources.MemoryBytes = memBytes
	}
	if cpuWeight > 0 {
		spec.Resources.CPUWeight = cpuWeight
	}
	spec.StopTimeout = r.stopTimeout()
	labels := map[string]string{}
	if c.JobID != "" {
		labels[domain.LabelJob] = c.JobID
	}
	if c.Step != "" {
		labels[domain.LabelStep] = c.Step
	}
	if !deadline.IsZero() {
		labels[domain.LabelStepDeadline] = deadline.UTC().Format(time.RFC3339Nano)
	}
	if len(labels) > 0 {
		if spec.Labels == nil {
			spec.Labels = make(map[string]string, len(labels))
		}
		for k, v := range labels {
			spec.Labels[k] = v
		}
	}
	if err := spec.Validate(); err != nil {
		return rootdomain.WorkloadSpec{}, err
	}

	if len(spec.DeviceClasses) > 0 || len(spec.RequiredCapabilities) > 0 {
		var inv rootdomain.HostInventory
		if r.Inventory != nil {
			inv, err = r.Inventory.Probe(ctx)
			if err != nil {
				return rootdomain.WorkloadSpec{}, fmt.Errorf("probe host inventory: %w", err)
			}
		}
		spec, err = inv.ResolveSpec(spec)
		if err != nil {
			return rootdomain.WorkloadSpec{}, err
		}
	}
	return spec, nil
}

func (r *ContainerRunner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *ContainerRunner) after(d time.Duration) <-chan time.Time {
	if r.After != nil {
		return r.After(d)
	}
	return time.After(d)
}

func (r *ContainerRunner) pollInterval() time.Duration {
	if r.Poll > 0 {
		return r.Poll
	}
	return defaultContainerPoll
}

func (r *ContainerRunner) stopTimeout() time.Duration {
	if r.StopTimeout > 0 {
		return r.StopTimeout
	}
	return defaultContainerStopTimeout
}

type containerProcess struct {
	r      *ContainerRunner
	h      domain.StepHandle
	handle rootdomain.WorkloadHandle
	done   chan struct{}
	once   sync.Once
	code   int
	oom    bool
	// timedOut: the step's own time limit stopped it
	timedOut atomic.Bool
	// exited: when the workload ended by its exit record, for a step found ended by Attach
	exited time.Time
}

// ExitedAt is when a step that was found ended did end.
func (p *containerProcess) ExitedAt() (time.Time, bool) { return p.exited, !p.exited.IsZero() }

var (
	_ domain.StepProcess = (*containerProcess)(nil)
	_ domain.OOMReporter = (*containerProcess)(nil)
)

func newFinishedContainerProcess(r *ContainerRunner, h domain.StepHandle, rec rootdomain.ExitRecord) *containerProcess {
	p := &containerProcess{r: r, h: h, done: make(chan struct{}), exited: rec.FinishedAt}
	p.finish(rec.ExitCode, rec.OOMKilled)
	return p
}

func (p *containerProcess) finish(code int, oom bool) {
	p.once.Do(func() {
		if p.timedOut.Load() {
			if code == 0 {
				code = -1 // stopped before it was done: never a success
			}
			p.recordTimeLimit(code, oom)
		}
		p.code = code
		p.oom = oom
		close(p.done)
	})
}

// enforce stops the step at deadline unless it is done by then, as the host step
// supervisor does with its --max-seconds: the step gets the stop signal, then is killed
// after the stop timeout. The exit is reported as usual, with its record marked
// ExitReasonTimeLimit.
func (p *containerProcess) enforce(deadline time.Time) {
	select {
	case <-p.done:
		return
	case <-p.r.after(max(deadline.Sub(p.r.now()), 0)):
	}
	select {
	case <-p.done:
		return
	default:
	}
	p.timedOut.Store(true)
	ctx := context.Background()
	if p.handle != nil {
		_ = p.handle.Stop(ctx, p.r.stopTimeout())
	} else {
		_ = p.r.Runtime.Stop(ctx, p.h.Unit, p.r.stopTimeout())
	}
}

// recordTimeLimit marks the step's exit record as ended by its time limit.
func (p *containerProcess) recordTimeLimit(code int, oom bool) {
	rec, err := rootdomain.ReadExitRecord(p.h.Status)
	if err != nil {
		rec = rootdomain.ExitRecord{FinishedAt: p.r.now().UTC(), OOMKilled: oom}
	}
	rec.ExitCode = code
	rec.Reason = rootdomain.ExitReasonTimeLimit
	if rec.Error == "" {
		rec.Error = "step time limit reached"
	}
	_ = rootdomain.WriteExitRecord(p.h.Status, rec)
}

func (p *containerProcess) waitHandle() {
	rec, err := p.handle.Wait(context.Background())
	if err != nil {
		if diskRec, rerr := rootdomain.ReadExitRecord(p.h.Status); rerr == nil {
			p.finish(diskRec.ExitCode, diskRec.OOMKilled)
			return
		}
		code := rec.ExitCode
		if code == 0 {
			code = -1
		}
		p.finish(code, rec.OOMKilled)
		return
	}
	p.finish(rec.ExitCode, rec.OOMKilled)
}

func (p *containerProcess) pollAttach() {
	ticker := time.NewTicker(p.r.pollInterval())
	defer ticker.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-ticker.C:
		}
		if rec, err := rootdomain.ReadExitRecord(p.h.Status); err == nil {
			p.finish(rec.ExitCode, rec.OOMKilled)
			return
		}
		st, err := p.r.Runtime.Status(context.Background(), p.h.Unit)
		if err != nil {
			if rec, rerr := rootdomain.ReadExitRecord(p.h.Status); rerr == nil {
				p.finish(rec.ExitCode, rec.OOMKilled)
			} else {
				p.finish(-1, false)
			}
			return
		}
		if st.Exit != nil {
			p.finish(st.Exit.ExitCode, st.Exit.OOMKilled)
			return
		}
		if st.State != rootdomain.WorkloadRunning && st.State != rootdomain.WorkloadCreated {
			p.finish(-1, false)
			return
		}
	}
}

func (p *containerProcess) PID() int                  { return p.h.PID }
func (p *containerProcess) Handle() domain.StepHandle { return p.h }
func (p *containerProcess) Done() <-chan struct{}     { return p.done }
func (p *containerProcess) ExitCode() int             { return p.code }
func (p *containerProcess) OOMKilled() bool           { return p.oom }

// Stop stops and tears down the container workload and waits briefly for wait/poll completion.
func (p *containerProcess) Stop(ctx context.Context) {
	if p.handle != nil {
		_ = p.handle.Stop(ctx, p.r.stopTimeout())
	} else {
		_ = p.r.Runtime.Stop(ctx, p.h.Unit, p.r.stopTimeout())
	}
	_ = p.r.Runtime.Teardown(ctx, p.h.Unit)

	timer := time.NewTimer(p.r.pollInterval() * 5)
	defer timer.Stop()
	select {
	case <-p.done:
	case <-ctx.Done():
		p.finish(-1, false)
	case <-timer.C:
		p.finish(-1, false)
	}
}

func formatEnvSlice(env map[string]string) []string {
	if len(env) == 0 {
		return nil
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

func parseContainerProperties(props []string) (memBytes int64, cpuWeight uint64) {
	for _, p := range props {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok {
			continue
		}
		switch k {
		case "MemoryMax":
			if n, err := parseMemoryBytes(v); err == nil && n > 0 {
				memBytes = n
			}
		case "CPUWeight":
			if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
				cpuWeight = n
			}
		}
	}
	return memBytes, cpuWeight
}

func parseMemoryBytes(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty size")
	}
	mult := int64(1)
	last := s[len(s)-1]
	switch last {
	case 'K', 'k':
		mult = 1 << 10
		s = s[:len(s)-1]
	case 'M', 'm':
		mult = 1 << 20
		s = s[:len(s)-1]
	case 'G', 'g':
		mult = 1 << 30
		s = s[:len(s)-1]
	case 'T', 't':
		mult = 1 << 40
		s = s[:len(s)-1]
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, err
	}
	return n * mult, nil
}

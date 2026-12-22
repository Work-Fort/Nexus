// SPDX-License-Identifier: Apache-2.0
package cloudfake

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Provider states used by the fake runtime, reported by StatusDetail.
const (
	StateSubmitted = "SUBMITTED"
	StateRunning   = "RUNNING"
	StateSucceeded = "SUCCEEDED"
	StateFailed    = "FAILED"
)

// Runtime operation names, for FailNext.
const (
	OpRun          = "run"
	OpStatus       = "status"
	OpLogs         = "logs"
	OpStop         = "stop"
	OpTeardown     = "teardown"
	OpList         = "list"
	OpStreamLogs   = "stream_logs"
	OpStatusDetail = "status_detail"
)

// StopExitCode is the exit code recorded for a task ended by Stop.
const StopExitCode = 143

// Task is a snapshot of one fake provider task.
type Task struct {
	ProviderID  string
	Name        string // the workload ID (spec.ID), the deterministic task name
	Spec        domain.WorkloadSpec
	State       string
	Reason      string
	SubmittedAt time.Time
	Exit        *domain.ExitRecord
	Stopped     bool
	Logs        []string
	InitLogs    []string // the init container's log (WorkloadSpec.Init)
}

type task struct {
	Task
	hiddenUntil time.Time
	done        chan struct{}
}

func (t *task) terminal() bool {
	return t.State == StateSucceeded || t.State == StateFailed
}

// Runtime is an in-memory cloud workload runtime for one pool. Workload IDs
// are task names: Run finds the oldest visible task with spec.ID as its name,
// or submits one. It is safe for concurrent use.
type Runtime struct {
	mu      sync.Mutex
	kind    domain.RuntimeKind
	clock   Clock
	classes map[domain.DeviceClass]bool
	tasks   map[string]*task // by provider ID
	order   []string         // provider IDs in submission order
	seq     int
	fail    map[string][]error
	submits []domain.WorkloadSpec
}

var (
	_ domain.WorkloadRuntime = (*Runtime)(nil)
	_ domain.LogStreamer     = (*Runtime)(nil)
	_ domain.StatusDetailer  = (*Runtime)(nil)
	_ domain.InitLogReader   = (*Runtime)(nil)
)

// RuntimeOption configures a fake Runtime.
type RuntimeOption func(*Runtime)

// WithClock sets the clock; the default is time.Now.
func WithClock(c Clock) RuntimeOption { return func(r *Runtime) { r.clock = c } }

// WithDeviceClasses declares the device classes the pool offers. A spec asking
// for any other class is refused by Run, as a real adapter checks its pool.
func WithDeviceClasses(classes ...domain.DeviceClass) RuntimeOption {
	return func(r *Runtime) {
		for _, c := range classes {
			r.classes[c] = true
		}
	}
}

// NewRuntime returns a fake runtime for the cloud pool named pool.
func NewRuntime(pool string, opts ...RuntimeOption) *Runtime {
	r := &Runtime{
		kind:    domain.CloudRuntimeKind(pool),
		clock:   time.Now,
		classes: map[domain.DeviceClass]bool{},
		tasks:   map[string]*task{},
		fail:    map[string][]error{},
	}
	for _, o := range opts {
		o(r)
	}
	return r
}

// Kind implements domain.WorkloadRuntime.
func (r *Runtime) Kind() domain.RuntimeKind { return r.kind }

// FailNext makes the next call of op (OpRun, OpStatus, ...) return err. Calls
// queue: FailNext twice fails the next two calls.
func (r *Runtime) FailNext(op string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fail[op] = append(r.fail[op], err)
}

func (r *Runtime) injected(op string) error {
	q := r.fail[op]
	if len(q) == 0 {
		return nil
	}
	r.fail[op] = q[1:]
	return q[0]
}

// visible returns the oldest task named name that lookups can see now.
func (r *Runtime) visible(name string) *task {
	now := r.clock()
	for _, pid := range r.order {
		t := r.tasks[pid]
		if t == nil || t.Name != name {
			continue
		}
		if !t.hiddenUntil.IsZero() && now.Before(t.hiddenUntil) {
			continue
		}
		return t
	}
	return nil
}

func (r *Runtime) submit(spec domain.WorkloadSpec) *task {
	r.seq++
	t := &task{
		Task: Task{
			ProviderID:  "fake-" + strconv.Itoa(r.seq),
			Name:        spec.ID,
			Spec:        spec,
			State:       StateSubmitted,
			SubmittedAt: r.clock(),
		},
		done: make(chan struct{}),
	}
	r.tasks[t.ProviderID] = t
	r.order = append(r.order, t.ProviderID)
	r.submits = append(r.submits, spec)
	return t
}

// Run implements domain.WorkloadRuntime: it finds the task named spec.ID or
// submits one, and returns at once.
func (r *Runtime) Run(_ context.Context, spec domain.WorkloadSpec) (domain.WorkloadHandle, error) {
	if spec.Runtime != r.kind {
		return nil, fmt.Errorf("runtime %q cannot run %q workload: %w", r.kind, spec.Runtime, domain.ErrValidation)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	for _, c := range spec.DeviceClasses {
		if !r.classes[c] {
			return nil, fmt.Errorf("pool %q does not offer device class %q: %w", r.kind.CloudPool(), c, domain.ErrValidation)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.injected(OpRun); err != nil {
		return nil, err
	}
	if r.visible(spec.ID) == nil {
		r.submit(spec)
	}
	return &handle{r: r, id: spec.ID}, nil
}

// InjectTask submits a task named spec.ID even if one exists, as a duplicate
// submission would. It returns the provider ID.
func (r *Runtime) InjectTask(spec domain.WorkloadSpec) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.submit(spec).ProviderID
}

// HideUntil hides the tasks named name from Run, Status, List and the other
// lookups until the clock reaches t, as a provider's lagging list does.
func (r *Runtime) HideUntil(name string, t time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, tk := range r.tasks {
		if tk.Name == name {
			tk.hiddenUntil = t
		}
	}
}

// Vanish removes every task named name, as if the provider forgot it.
func (r *Runtime) Vanish(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for pid, tk := range r.tasks {
		if tk.Name == name {
			delete(r.tasks, pid)
		}
	}
}

func (r *Runtime) byName(name string) (*task, error) {
	t := r.visible(name)
	if t == nil {
		return nil, fmt.Errorf("task %q: %w", name, domain.ErrWorkloadNotFound)
	}
	return t, nil
}

// Start moves the oldest visible task named name to running.
func (r *Runtime) Start(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, err := r.byName(name)
	if err != nil {
		return err
	}
	if t.terminal() {
		return fmt.Errorf("task %q already finished", name)
	}
	t.State = StateRunning
	return nil
}

// SetReason sets the provider's status reason shown by StatusDetail
// (for example why a task is still queued).
func (r *Runtime) SetReason(name, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, err := r.byName(name)
	if err != nil {
		return err
	}
	t.Reason = reason
	return nil
}

// AppendLog appends log lines to the oldest visible task named name.
func (r *Runtime) AppendLog(name string, lines ...string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, err := r.byName(name)
	if err != nil {
		return err
	}
	t.Logs = append(t.Logs, lines...)
	return nil
}

// AppendInitLog appends lines to the init container log of the oldest
// visible task named name.
func (r *Runtime) AppendInitLog(name string, lines ...string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, err := r.byName(name)
	if err != nil {
		return err
	}
	t.InitLogs = append(t.InitLogs, lines...)
	return nil
}

// Finish ends the oldest visible task named name with rec. A zero FinishedAt
// is set from the clock; the state is SUCCEEDED for exit code 0 with no
// reason, otherwise FAILED.
func (r *Runtime) Finish(name string, rec domain.ExitRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, err := r.byName(name)
	if err != nil {
		return err
	}
	if t.terminal() {
		return fmt.Errorf("task %q already finished", name)
	}
	r.finish(t, rec)
	return nil
}

func (r *Runtime) finish(t *task, rec domain.ExitRecord) {
	if rec.FinishedAt.IsZero() {
		rec.FinishedAt = r.clock()
	}
	t.State = StateSucceeded
	if rec.ExitCode != 0 || rec.Reason != "" || rec.OOMKilled {
		t.State = StateFailed
	}
	if rec.Reason != "" && t.Reason == "" {
		t.Reason = rec.Reason
	}
	t.Exit = &rec
	close(t.done)
}

func (r *Runtime) status(t *task) domain.WorkloadStatus {
	st := domain.WorkloadStatus{ID: t.Name, Runtime: r.kind, Labels: copyLabels(t.Spec.Labels)}
	switch t.State {
	case StateSubmitted:
		st.State = domain.WorkloadCreated
	case StateRunning:
		st.State = domain.WorkloadRunning
	default:
		st.State = domain.WorkloadExited
		rec := *t.Exit
		st.Exit = &rec
	}
	return st
}

// Status implements domain.WorkloadRuntime.
func (r *Runtime) Status(_ context.Context, id string) (domain.WorkloadStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.injected(OpStatus); err != nil {
		return domain.WorkloadStatus{}, err
	}
	t, err := r.byName(id)
	if err != nil {
		return domain.WorkloadStatus{}, err
	}
	return r.status(t), nil
}

// StatusDetail implements domain.StatusDetailer.
func (r *Runtime) StatusDetail(_ context.Context, id string) (domain.WorkloadStatusDetail, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.injected(OpStatusDetail); err != nil {
		return domain.WorkloadStatusDetail{}, err
	}
	t, err := r.byName(id)
	if err != nil {
		return domain.WorkloadStatusDetail{}, err
	}
	return domain.WorkloadStatusDetail{ProviderID: t.ProviderID, State: t.State, Reason: t.Reason}, nil
}

// Logs implements domain.WorkloadRuntime: the last tail lines (all when
// tail <= 0), cut to the last maxBytes bytes when maxBytes > 0.
func (r *Runtime) Logs(_ context.Context, id string, tail int, maxBytes int64) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.injected(OpLogs); err != nil {
		return nil, err
	}
	t, err := r.byName(id)
	if err != nil {
		return nil, err
	}
	return tailLines(t.Logs, tail, maxBytes), nil
}

// InitLogs implements domain.InitLogReader like Logs, for the init
// container's log. A task without an init container has none (nil).
func (r *Runtime) InitLogs(_ context.Context, id string, tail int, maxBytes int64) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.injected(OpLogs); err != nil {
		return nil, err
	}
	t, err := r.byName(id)
	if err != nil {
		return nil, err
	}
	if t.Spec.Init == nil || len(t.InitLogs) == 0 {
		return nil, nil
	}
	return tailLines(t.InitLogs, tail, maxBytes), nil
}

func tailLines(lines []string, tail int, maxBytes int64) []byte {
	if tail > 0 && len(lines) > tail {
		lines = lines[len(lines)-tail:]
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	out := []byte(b.String())
	if maxBytes > 0 && int64(len(out)) > maxBytes {
		out = out[int64(len(out))-maxBytes:]
	}
	return out
}

// StreamLogs implements domain.LogStreamer. The cursor is the number of lines
// already written; a read that finds no new lines returns the cursor it got.
func (r *Runtime) StreamLogs(_ context.Context, id string, cursor string, w io.Writer) (string, error) {
	r.mu.Lock()
	if err := r.injected(OpStreamLogs); err != nil {
		r.mu.Unlock()
		return cursor, err
	}
	t, err := r.byName(id)
	if err != nil {
		r.mu.Unlock()
		return cursor, err
	}
	from := 0
	if cursor != "" {
		n, err := strconv.Atoi(cursor)
		if err != nil || n < 0 {
			r.mu.Unlock()
			return cursor, fmt.Errorf("invalid log cursor %q: %w", cursor, domain.ErrValidation)
		}
		from = n
	}
	if from > len(t.Logs) {
		from = len(t.Logs)
	}
	lines := append([]string(nil), t.Logs[from:]...)
	r.mu.Unlock()
	if len(lines) == 0 {
		return cursor, nil // like a real provider's: an empty read moves nothing
	}
	next := from
	for _, l := range lines {
		if _, err := io.WriteString(w, l+"\n"); err != nil {
			return strconv.Itoa(next), err
		}
		next++
	}
	return strconv.Itoa(next), nil
}

// Stop implements domain.WorkloadRuntime: it terminates every visible
// non-terminal task named id, queued or running.
func (r *Runtime) Stop(_ context.Context, id string, _ time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.injected(OpStop); err != nil {
		return err
	}
	if _, err := r.byName(id); err != nil {
		return err
	}
	r.stopAll(id)
	return nil
}

func (r *Runtime) stopAll(name string) {
	now := r.clock()
	for _, pid := range r.order {
		t := r.tasks[pid]
		if t == nil || t.Name != name || t.terminal() {
			continue
		}
		if !t.hiddenUntil.IsZero() && now.Before(t.hiddenUntil) {
			continue
		}
		t.Stopped = true
		r.finish(t, domain.ExitRecord{ExitCode: StopExitCode, Error: "terminated"})
	}
}

// TerminateProviderID terminates one task by its provider ID, as an adapter
// terminates a duplicate it did not adopt.
func (r *Runtime) TerminateProviderID(pid string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.tasks[pid]
	if t == nil {
		return fmt.Errorf("task %q: %w", pid, domain.ErrWorkloadNotFound)
	}
	if !t.terminal() {
		t.Stopped = true
		r.finish(t, domain.ExitRecord{ExitCode: StopExitCode, Error: "terminated"})
	}
	return nil
}

// Teardown implements domain.WorkloadRuntime: it confirms that every task
// named id is terminal. A missing task counts as torn down.
func (r *Runtime) Teardown(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.injected(OpTeardown); err != nil {
		return err
	}
	for _, t := range r.tasks {
		if t.Name == id && !t.terminal() {
			return fmt.Errorf("task %q (%s) is not terminal: %s", id, t.ProviderID, t.State)
		}
	}
	return nil
}

// List implements domain.WorkloadRuntime: the visible non-terminal tasks
// whose labels include every pair of labelFilter, oldest first.
func (r *Runtime) List(_ context.Context, labelFilter map[string]string) ([]domain.WorkloadStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.injected(OpList); err != nil {
		return nil, err
	}
	now := r.clock()
	var out []domain.WorkloadStatus
	for _, pid := range r.order {
		t := r.tasks[pid]
		if t == nil || t.terminal() {
			continue
		}
		if !t.hiddenUntil.IsZero() && now.Before(t.hiddenUntil) {
			continue
		}
		if !matchLabels(t.Spec.Labels, labelFilter) {
			continue
		}
		out = append(out, r.status(t))
	}
	return out, nil
}

// Tasks returns a snapshot of every task, hidden ones included, in
// submission order.
func (r *Runtime) Tasks() []Task {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Task, 0, len(r.tasks))
	for _, pid := range r.order {
		t := r.tasks[pid]
		if t == nil {
			continue
		}
		snap := t.Task
		snap.Logs = append([]string(nil), t.Logs...)
		snap.InitLogs = append([]string(nil), t.InitLogs...)
		snap.Spec.Labels = copyLabels(t.Spec.Labels)
		if t.Exit != nil {
			rec := *t.Exit
			snap.Exit = &rec
		}
		out = append(out, snap)
	}
	return out
}

// Submissions returns every spec submitted as a new task, in order.
func (r *Runtime) Submissions() []domain.WorkloadSpec {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]domain.WorkloadSpec(nil), r.submits...)
}

func (r *Runtime) doneChan(name string) (<-chan struct{}, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, err := r.byName(name)
	if err != nil {
		return nil, err
	}
	return t.done, nil
}

type handle struct {
	r  *Runtime
	id string
}

func (h *handle) ID() string { return h.id }

// Wait blocks until the task is terminal or ctx ends. It uses no timer.
func (h *handle) Wait(ctx context.Context) (domain.ExitRecord, error) {
	done, err := h.r.doneChan(h.id)
	if err != nil {
		return domain.ExitRecord{}, err
	}
	select {
	case <-done:
	case <-ctx.Done():
		return domain.ExitRecord{}, ctx.Err()
	}
	h.r.mu.Lock()
	defer h.r.mu.Unlock()
	t, err := h.r.byName(h.id)
	if err != nil {
		return domain.ExitRecord{}, err
	}
	if t.Exit == nil {
		return domain.ExitRecord{}, fmt.Errorf("task %q: no exit record", h.id)
	}
	return *t.Exit, nil
}

func (h *handle) Kill(ctx context.Context, _ syscall.Signal) error {
	return h.r.Stop(ctx, h.id, 0)
}

func (h *handle) Stop(ctx context.Context, timeout time.Duration) error {
	return h.r.Stop(ctx, h.id, timeout)
}

func matchLabels(have, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func copyLabels(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

package service

import (
	"context"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// start_when: a pending job may state one CEL expression that must give true before the queue
// takes it. The queue looks at it each time it chooses the next job (its normal cadence) and
// passes a job over while it is false or cannot be evaluated; the reason is shown on the job
// (domain.StartWait). The expression sees only readings that are made in the background and
// kept (the machine's memory and the peers' state): the queue never waits for a machine to
// answer.

// peerTick is how often the peers are read; memTick how often the machine's memory is.
const (
	peerTick = 5 * time.Second
	memTick  = 5 * time.Second
)

type peerReading struct {
	up     bool
	labels map[string]string
}

// startState is what start_when expressions are given and what they have said.
type startState struct {
	mu    sync.Mutex
	mem   *float64
	peers map[string]peerReading
	wait  map[string]*domain.StartWait
}

// readMemory keeps the machine's available memory (a background reading).
func (r *Runner) readMemory(ctx context.Context) {
	gib, err := r.mach.MemAvailableGiB(ctx)
	r.start.mu.Lock()
	defer r.start.mu.Unlock()
	if err != nil {
		r.start.mem = nil // an unknown value is not given: an expression that uses it waits with the error
		return
	}
	r.start.mem = &gib
}

// readPeers keeps each configured peer's state: up (it answered) and its labels, the labels
// of peers.list under the peer's own.
func (r *Runner) readPeers(ctx context.Context) {
	if r.peerLine == nil {
		return
	}
	seen := map[string]peerReading{}
	for _, name := range r.cfg.Workers.PeerNames {
		own, err := r.peerLine.Labels(ctx, name)
		seen[name] = peerReading{up: err == nil, labels: labels.Merge(r.cfg.Workers.PeerLabels[name], own)}
	}
	r.start.mu.Lock()
	r.start.peers = seen
	r.start.mu.Unlock()
}

func stringMap(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (r *Runner) queueWord() string {
	q := r.snapshot()
	switch {
	case q.Halted != "":
		return "halted"
	case q.Paused:
		return "paused"
	case q.CurrentJob != "":
		return "running"
	}
	return "idle"
}

// startVars builds the variables of start_when from the kept readings.
func (r *Runner) startVars(j *domain.Job) map[string]any {
	machine := r.machineVars()
	machine["queue"] = r.queueWord()
	peers := map[string]any{}
	r.start.mu.Lock()
	if r.start.mem != nil {
		machine["memory_available_gib"] = *r.start.mem
	}
	for _, name := range r.cfg.Workers.PeerNames {
		p, ok := r.start.peers[name]
		if !ok {
			p = peerReading{labels: r.cfg.Workers.PeerLabels[name]} // not read yet: not up
		}
		peers[name] = map[string]any{"up": p.up, "labels": stringMap(p.labels)}
	}
	r.start.mu.Unlock()
	return map[string]any{
		"machine": machine,
		"peers":   peers,
		"job":     map[string]any{"id": j.ID, "owner": j.Owner, "priority": int64(j.Priority), "kind": j.Spec.Kind},
	}
}

// startBlocked reports whether a pending job's start_when keeps it waiting now, and records
// why. A job without start_when is never blocked; one whose expression cannot be evaluated
// waits, with the problem as its reason.
func (r *Runner) startBlocked(ctx context.Context, j *domain.Job) bool {
	if r.dependencyBlocked(ctx, j) {
		return true
	}
	if j.Spec.StartWhen == "" {
		return false
	}
	ok, problem := r.evalGate(ctx, domain.ExprStartWhen, j.Spec.StartWhen, r.startVars(j))
	r.start.mu.Lock()
	defer r.start.mu.Unlock()
	if ok && problem == "" {
		delete(r.start.wait, j.ID)
		return false
	}
	if r.start.wait == nil {
		r.start.wait = map[string]*domain.StartWait{}
	}
	w := r.start.wait[j.ID]
	if w == nil {
		w = &domain.StartWait{Since: r.now().UTC()}
		r.start.wait[j.ID] = w
	}
	if w.Error != problem {
		w.Error = problem
		if r.changes != nil {
			r.changes.bump()
		}
	}
	return true
}

// annotateStart sets StartWait on the pending jobs that wait for their start_when.
func (r *Runner) annotateStart(jobs ...*domain.Job) {
	r.start.mu.Lock()
	defer r.start.mu.Unlock()
	for _, j := range jobs {
		if j == nil || j.Spec.StartWhen == "" || j.State != domain.JobPending {
			continue
		}
		if w := r.start.wait[j.ID]; w != nil {
			c := *w
			j.StartWait = &c
		}
	}
}

// startWaitOf returns why the pending job waits for its start_when, or nil.
func (r *Runner) startWaitOf(id string) *domain.StartWait {
	r.start.mu.Lock()
	defer r.start.mu.Unlock()
	if w := r.start.wait[id]; w != nil {
		c := *w
		return &c
	}
	return nil
}

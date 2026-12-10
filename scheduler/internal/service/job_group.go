// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// CheckoutFetcher fetches a single immutable commit into destDir.
type CheckoutFetcher interface {
	FetchCommit(ctx context.Context, repoURL, commit, destDir string) error
}

type checkoutFlight struct {
	done chan struct{}
	dir  string
	err  error
}

// SharedCheckoutManager deduplicates concurrent source fetches per (repoURL, commit) on a node,
// keeping one read-only shared checkout for fanned-out job group containers.
type SharedCheckoutManager struct {
	RootDir string
	Fetcher CheckoutFetcher

	mu      sync.Mutex
	flights map[string]*checkoutFlight
}

// CheckoutKey returns the deterministic content key for (repoURL, commit).
func CheckoutKey(repoURL, commit string) string {
	sum := sha256.Sum256([]byte(repoURL + "\x00" + commit))
	return hex.EncodeToString(sum[:])[:16]
}

// EnsureCheckout guarantees commit of repoURL exists on disk under RootDir, fetching at most
// once across concurrent callers on the same node.
func (m *SharedCheckoutManager) EnsureCheckout(ctx context.Context, repoURL, commit string) (string, error) {
	if m.Fetcher == nil {
		return "", errors.New("checkout fetcher is required")
	}
	if m.RootDir == "" {
		return "", errors.New("shared checkout root_dir is required")
	}
	key := CheckoutKey(repoURL, commit)
	dest := filepath.Join(m.RootDir, key)
	readyMarker := filepath.Join(dest, ".nexus-ready")

	m.mu.Lock()
	if _, err := os.Stat(readyMarker); err == nil {
		m.mu.Unlock()
		return dest, nil
	}
	if m.flights == nil {
		m.flights = make(map[string]*checkoutFlight)
	}
	if f, ok := m.flights[key]; ok {
		m.mu.Unlock()
		select {
		case <-f.done:
			return f.dir, f.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	f := &checkoutFlight{done: make(chan struct{})}
	m.flights[key] = f
	m.mu.Unlock()

	err := m.populateCheckout(ctx, repoURL, commit, dest, readyMarker)
	f.dir = dest
	f.err = err
	close(f.done)

	m.mu.Lock()
	delete(m.flights, key)
	m.mu.Unlock()
	if err != nil {
		return "", err
	}
	return dest, nil
}

func (m *SharedCheckoutManager) populateCheckout(ctx context.Context, repoURL, commit, dest, readyMarker string) error {
	if _, err := os.Stat(readyMarker); err == nil {
		return nil
	}
	if err := os.MkdirAll(m.RootDir, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(m.RootDir, ".tmp-"+filepath.Base(dest)+"-")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmp)
		}
	}()

	if err := m.Fetcher.FetchCommit(ctx, repoURL, commit, tmp); err != nil {
		return fmt.Errorf("fetch %s@%s: %w", repoURL, commit, err)
	}
	if err := os.WriteFile(filepath.Join(tmp, ".nexus-ready"), []byte(commit+"\n"), 0o444); err != nil {
		return err
	}
	_ = os.RemoveAll(dest)
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// GroupSummary summarizes the live status of all expanded jobs inside a job group.
type GroupSummary struct {
	GroupID   string `json:"group_id"`
	State     string `json:"state"`
	Total     int    `json:"total"`
	Done      int    `json:"done"`
	Failed    int    `json:"failed"`
	Cancelled int    `json:"cancelled"`
	Running   int    `json:"running"`
	Pending   int    `json:"pending"`
}

// JobGroupTracker manages dependency gating and cascading failure cancellation across a JobGroupPlan.
type JobGroupTracker struct {
	mu         sync.Mutex
	plan       *domain.JobGroupPlan
	states     map[string]domain.JobState
	reasons    map[string]string
	downstream map[string][]string
}

// NewJobGroupTracker initializes all expanded jobs in plan as pending.
func NewJobGroupTracker(plan *domain.JobGroupPlan) *JobGroupTracker {
	states := make(map[string]domain.JobState, len(plan.Jobs))
	downstream := make(map[string][]string, len(plan.Jobs))
	for _, j := range plan.Jobs {
		states[j.ID] = domain.JobPending
		for _, dep := range j.DependsOn {
			downstream[dep] = append(downstream[dep], j.ID)
		}
	}
	return &JobGroupTracker{
		plan:       plan,
		states:     states,
		reasons:    make(map[string]string),
		downstream: downstream,
	}
}

// ReadyJobs returns all pending jobs whose upstream dependencies have all completed as JobDone.
func (t *JobGroupTracker) ReadyJobs() []domain.ExpandedJob {
	t.mu.Lock()
	defer t.mu.Unlock()
	var ready []domain.ExpandedJob
	for _, j := range t.plan.Jobs {
		if t.states[j.ID] != domain.JobPending {
			continue
		}
		allDone := true
		for _, dep := range j.DependsOn {
			if t.states[dep] != domain.JobDone {
				allDone = false
				break
			}
		}
		if allDone {
			ready = append(ready, j)
		}
	}
	return ready
}

// MarkRunning transitions jobID from pending to running.
func (t *JobGroupTracker) MarkRunning(jobID string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.states[jobID]
	if !ok {
		return domain.ErrNotFound
	}
	if st != domain.JobPending {
		return fmt.Errorf("cannot start job %s from state %s", jobID, st)
	}
	t.states[jobID] = domain.JobRunning
	return nil
}

// MarkDone transitions jobID to done.
func (t *JobGroupTracker) MarkDone(jobID string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.states[jobID]; !ok {
		return domain.ErrNotFound
	}
	t.states[jobID] = domain.JobDone
	return nil
}

// MarkFailed records jobID as failed and cancels all non-terminal downstream dependents.
func (t *JobGroupTracker) MarkFailed(jobID, reason string) ([]string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.states[jobID]; !ok {
		return nil, domain.ErrNotFound
	}
	t.states[jobID] = domain.JobFailed
	t.reasons[jobID] = reason

	var cancelled []string
	queue := append([]string(nil), t.downstream[jobID]...)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if st := t.states[cur]; st == domain.JobPending || st == domain.JobRunning {
			t.states[cur] = domain.JobCancelled
			t.reasons[cur] = "dependency_failed: " + jobID
			cancelled = append(cancelled, cur)
			queue = append(queue, t.downstream[cur]...)
		}
	}
	sort.Strings(cancelled)
	return cancelled, nil
}

// State returns the current state and failure/cancel reason for jobID.
func (t *JobGroupTracker) State(jobID string) (domain.JobState, string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st, ok := t.states[jobID]
	return st, t.reasons[jobID], ok
}

// Summary returns aggregate progress and terminal status for the group.
func (t *JobGroupTracker) Summary() GroupSummary {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := GroupSummary{
		GroupID: t.plan.GroupID,
		Total:   len(t.plan.Jobs),
	}
	for _, st := range t.states {
		switch st {
		case domain.JobPending:
			s.Pending++
		case domain.JobRunning:
			s.Running++
		case domain.JobDone:
			s.Done++
		case domain.JobFailed:
			s.Failed++
		case domain.JobCancelled:
			s.Cancelled++
		}
	}
	switch {
	case s.Running > 0:
		s.State = "running"
	case s.Pending > 0:
		s.State = "pending"
	case s.Failed > 0:
		s.State = "failed"
	case s.Cancelled > 0 && s.Done == 0:
		s.State = "cancelled"
	default:
		s.State = "done"
	}
	return s
}

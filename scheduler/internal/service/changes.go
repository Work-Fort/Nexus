package service

import (
	"context"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Changes counts the changes to the queue and wakes whoever waits for the next one. The
// counter starts at the clock, so a value from before a restart of the daemon never equals
// a value after it.
type Changes struct {
	mu     sync.Mutex
	seq    int64
	ch     chan struct{}
	closed chan struct{}
	once   sync.Once
}

func newChanges() *Changes {
	return &Changes{seq: time.Now().UnixMilli(), ch: make(chan struct{}), closed: make(chan struct{})}
}

// Close ends every Wait now and makes later ones return at once: the daemon is shutting
// down and must not be held by callers that wait for a change.
func (c *Changes) Close() {
	c.once.Do(func() { close(c.closed) })
}

func (c *Changes) bump() {
	c.mu.Lock()
	c.seq++
	close(c.ch)
	c.ch = make(chan struct{})
	c.mu.Unlock()
}

// Seq returns the counter.
func (c *Changes) Seq() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seq
}

// Wait returns as soon as the counter differs from since, or after limit, or when ctx ends
// or Close is called.
// It reports the counter and whether it differs from since.
func (c *Changes) Wait(ctx context.Context, since int64, limit time.Duration) (int64, bool) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	for {
		c.mu.Lock()
		seq, ch := c.seq, c.ch
		c.mu.Unlock()
		if seq != since {
			return seq, true
		}
		select {
		case <-ch:
		case <-timer.C:
			return seq, false
		case <-ctx.Done():
			return seq, false
		case <-c.closed:
			return seq, false
		}
	}
}

// watchedStore counts every write to the store as a change.
type watchedStore struct {
	domain.Store
	changes *Changes
}

func (w watchedStore) done(err error) error {
	if err == nil {
		w.changes.bump()
	}
	return err
}

func (w watchedStore) CreateJob(ctx context.Context, j *domain.Job) error {
	return w.done(w.Store.CreateJob(ctx, j))
}

func (w watchedStore) UpdateJob(ctx context.Context, j *domain.Job) error {
	return w.done(w.Store.UpdateJob(ctx, j))
}

func (w watchedStore) SetPriority(ctx context.Context, id string, priority int) error {
	return w.done(w.Store.SetPriority(ctx, id, priority))
}

func (w watchedStore) SetPositions(ctx context.Context, positions map[string]int) error {
	return w.done(w.Store.SetPositions(ctx, positions))
}

func (w watchedStore) SetJobState(ctx context.Context, id string, s domain.JobState) error {
	return w.done(w.Store.SetJobState(ctx, id, s))
}

func (w watchedStore) RequestCancel(ctx context.Context, id string) error {
	return w.done(w.Store.RequestCancel(ctx, id))
}

func (w watchedStore) SetSetting(ctx context.Context, key, value string) error {
	return w.done(w.Store.SetSetting(ctx, key, value))
}

func (w watchedStore) DeleteSetting(ctx context.Context, key string) error {
	return w.done(w.Store.DeleteSetting(ctx, key))
}

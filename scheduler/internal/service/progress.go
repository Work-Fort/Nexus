package service

import (
	"context"
	"time"

	"nexus/internal/domain"
)

const keyRunSince = "run_since"

// historyJobs is how many finished jobs the estimates look back over.
const historyJobs = 300

// markRun notes the start of a run of the queue: called before a job is added, it sets
// the start when the queue is empty and idle at that moment.
func (s *Service) markRun(ctx context.Context) {
	counts, err := s.store.CountJobs(ctx)
	if err != nil {
		return
	}
	for st, n := range counts {
		if n > 0 && !st.Terminal() {
			return
		}
	}
	_ = s.store.SetSetting(ctx, keyRunSince, time.Now().UTC().Format(time.RFC3339Nano))
}

// history returns the durations seen in finished jobs. It is worked out again only when
// another job has finished.
func (s *Service) history(ctx context.Context, finished int) domain.History {
	s.histMu.Lock()
	defer s.histMu.Unlock()
	if s.hist.Steps != nil && s.histN == finished {
		return s.hist
	}
	jobs, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobDone, domain.JobFailed, domain.JobCancelled}, Limit: historyJobs})
	if err != nil {
		return domain.History{Steps: map[string][]float64{}}
	}
	s.hist, s.histN = domain.BuildHistory(jobs), finished
	return s.hist
}

// forecast is the progress of the running job and of the queue's run, and the pending
// jobs in run order with the time until each starts where that can be estimated.
type forecast struct {
	job     *domain.JobProgress
	run     *domain.RunProgress
	entries []QueueEntry
}

func (s *Service) forecast(ctx context.Context) (*forecast, error) {
	now := time.Now()
	counts, err := s.store.CountJobs(ctx)
	if err != nil {
		return nil, err
	}
	finishedAll := counts[domain.JobDone] + counts[domain.JobFailed] + counts[domain.JobCancelled]
	hist := s.history(ctx, finishedAll)

	active, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobRestoring}, Limit: 1})
	if err != nil {
		return nil, err
	}
	key, err := s.runningKey(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := s.store.PendingInOrder(ctx, key)
	if err != nil {
		return nil, err
	}
	f := &forecast{entries: order(pending, key)}
	if len(active) > 0 {
		f.job = domain.ProgressOf(active[0], hist, now)
	}
	if len(active)+len(pending) == 0 {
		return f, nil // nothing to do: no run
	}

	run := &domain.RunProgress{Running: len(active), Pending: len(pending)}
	if text, ok, _ := s.store.GetSetting(ctx, keyRunSince); ok {
		run.Since, _ = time.Parse(time.RFC3339Nano, text)
	}
	if run.Since.IsZero() { // work that was queued before this was recorded
		run.Since = now.UTC()
		_ = s.store.SetSetting(ctx, keyRunSince, run.Since.Format(time.RFC3339Nano))
	}
	done, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobDone, domain.JobFailed, domain.JobCancelled}, Limit: 500})
	if err != nil {
		return nil, err
	}
	for _, j := range done {
		if j.FinishedAt != nil && !j.FinishedAt.Before(run.Since) {
			run.Finished++
		}
	}
	run.Total = run.Finished + run.Running + run.Pending
	part := 0.0
	if f.job != nil && f.job.Fraction != nil {
		part = *f.job.Fraction
	}
	run.Fraction = (float64(run.Finished) + part) / float64(run.Total)
	f.run = run

	// Time: only when the queue is moving and everything ahead has a basis.
	_, paused, _ := s.store.GetSetting(ctx, keyPaused)
	_, halted, _ := s.store.GetSetting(ctx, keyHalted)
	if paused || halted {
		return f, nil
	}
	ahead := 0.0
	if f.job != nil {
		if f.job.EtaSeconds == nil {
			return f, nil
		}
		ahead = *f.job.EtaSeconds
	}
	restart, restartOK := hist.Restart()
	for i := range f.entries {
		e := &f.entries[i]
		if e.RestartBefore {
			if !restartOK {
				return f, nil
			}
			ahead += restart
		}
		d, ok := hist.Job(pending[indexOf(pending, e.ID)].Spec)
		if !ok {
			return f, nil
		}
		starts := ahead
		e.StartsInSeconds = &starts
		ahead += d
	}
	run.EtaSeconds = &ahead
	return f, nil
}

func indexOf(jobs []*domain.Job, id string) int {
	for i, j := range jobs {
		if j.ID == id {
			return i
		}
	}
	return 0
}

// NotifyTest posts a test message to the default topic now, past the outbox, and says
// what happened. cause maps a delivery error to a class that is safe to show.
func (s *Service) NotifyTest(ctx context.Context, cause func(error) string) domain.NotifyTest {
	out := domain.NotifyTest{Topic: s.cfg.Policy.DefaultTopic}
	n := domain.Notification{Topic: out.Topic, Title: "nexus test", Priority: 3, Body: map[string]any{"test": true}}
	var err error
	if t, ok := s.note.(interface {
		Test(context.Context, domain.Notification) error
	}); ok {
		err = t.Test(ctx, n)
	} else {
		err = s.note.Notify(ctx, n)
	}
	out.Delivered, out.Cause = err == nil, cause(err)
	if w, ok := s.note.(interface {
		Waiting(context.Context) (int, string)
	}); ok {
		out.Waiting, _ = w.Waiting(ctx)
	}
	s.log.Info("test notification", "delivered", out.Delivered, "cause", out.Cause)
	return out
}

// SetStopHook sets what StopDaemon calls to make the daemon shut down.
func (s *Service) SetStopHook(stop func()) { s.stop = stop }

// StopDaemon asks the daemon to shut down. Without withJob a running step is left alone
// and the next daemon takes it over; with it the step is stopped and the baseline restored,
// as a stop always did before steps ran outside the daemon.
func (s *Service) StopDaemon(withJob bool) {
	if withJob {
		s.runner.stopJob.Store(true)
	}
	s.log.Info("stop requested", "with_job", withJob)
	if s.stop != nil {
		go s.stop()
	}
}

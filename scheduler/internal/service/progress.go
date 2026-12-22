package service

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

const keyRunSince = "run_since"

// historyJobs is how many finished jobs the estimates look back over.
const historyJobs = 300

// markRun notes the start of a run of the queue: called before a job is added, it sets
// the start when the queue is empty and idle at that moment.
func (s *Service) markRun(ctx context.Context) {
	counts, err := s.store.CountJobsIn(ctx, domain.LaneMain)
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

	active, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobRestoring}, Lane: domain.LaneMain, Limit: 1})
	if err != nil {
		return nil, err
	}
	key, err := s.runningKey(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := s.waiting(ctx, key)
	if err != nil {
		return nil, err
	}
	f := &forecast{entries: order(pending, key, domain.LaneMain)}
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
	done, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobDone, domain.JobFailed, domain.JobCancelled}, Lane: domain.LaneMain, Limit: 500})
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
	if held, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Lane: domain.LaneMain, Limit: 50}); err == nil {
		for _, j := range held {
			if j.Run.Pause == nil || j.Run.Pause.Server != domain.ServerYield {
				return f, nil // a paused job holds the server: nothing moves, so no times
			}
		}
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
	out := domain.NotifyTest{Topic: s.policy().DefaultTopic}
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

// SetRestartHook sets what RestartDaemon calls to initiate a clean in-place restart.
func (s *Service) SetRestartHook(restart func()) { s.restart = restart }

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

// RestartDaemon asks the daemon to gracefully shut down and re-exec itself in place so
// SQLite-backed config, listeners, engines, tools, and consensus settings take effect.
func (s *Service) RestartDaemon(withJob bool) {
	if withJob {
		s.runner.stopJob.Store(true)
	}
	s.log.Info("restart requested", "with_job", withJob)
	if s.restart != nil {
		go s.restart()
		return
	}
	if s.stop != nil {
		go s.stop()
	}
}

// jobPause is the stored form of a pause request.
type jobPause struct {
	Job string `json:"job"`
	domain.PauseRequest
}

// PauseResult says what a pause request will do.
type PauseResult struct {
	Job  string `json:"job"`
	Mode string `json:"mode"`
	// Server: the choice asked for, hold or yield. It changes nothing for a background job,
	// which holds and yields no server (Lane says which lane the job is in).
	Server string `json:"server"`
	Lane   string `json:"lane"`
	Step   string `json:"step"`
	// Message says what the pause does to the server and the other jobs, in words. The
	// command line, the page and the MCP tool give it back as it is.
	Message string `json:"message"`
	// Wait: what the pause waits for. "install": the job is installing its server, and it
	// pauses once that is done, before its first step. "unit": the tool finishes the unit it is on.
	// "unit-or-step": the tool has reported nothing yet; at the next unit boundary if it
	// reports progress, otherwise when the step ends. "tasks": the tool is asked by file
	// and exits by itself. "": nothing.
	Wait string `json:"wait,omitempty"`
	// LosesUnit: the unit in flight is thrown away and done again on resume.
	// RestartsStep: the tool cannot resume, so the whole step starts again on resume.
	LosesUnit    bool `json:"loses_unit"`
	RestartsStep bool `json:"restarts_step"`
	// Release: the job was already paused holding its server and is asked to give it up (the
	// runner stops the engine or server and restores what the queue restores when it yields;
	// the job stays paused with server yield). Already: it was paused with server yield (or
	// is a background job, which holds none), so nothing was done.
	Release bool `json:"release,omitempty"`
	Already bool `json:"already,omitempty"`
}

// PauseJob asks the runner to pause the job it is running. mode is graceful (the
// default) or now; server is hold (the default) or yield.
func (s *Service) PauseJob(ctx context.Context, id, mode, server string) (*PauseResult, error) {
	if mode == "" {
		mode = domain.PauseGraceful
	}
	if server == "" {
		server = domain.ServerHold
	}
	if (mode != domain.PauseGraceful && mode != domain.PauseNow) || (server != domain.ServerHold && server != domain.ServerYield) {
		return nil, domain.ErrBadPause
	}
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.mayControl(ctx, job); err != nil {
		return nil, err
	}
	if job.State.Terminal() {
		return nil, domain.ErrAlreadyFinished
	}
	if job.Spec.Lease != nil {
		return nil, &domain.ValidationError{Problems: []string{"a lease cannot be paused: its head releases it (cancel it instead)"}}
	}
	if job.Spec.ClusterJob {
		return nil, &domain.ValidationError{Problems: []string{"a cluster job cannot be paused: it holds every member (cancel it instead)"}}
	}
	if s.runner != nil && s.runner.cloudPoolOf(job) != "" {
		return nil, &domain.ValidationError{Problems: []string{"a cloud job cannot be paused: its task runs every step at once in the pool (cancel it instead)"}}
	}
	if job.State == domain.JobPaused && server == domain.ServerYield {
		return s.releasePaused(ctx, job, mode)
	}
	cur := -1
	for i, rec := range job.Run.Steps {
		if rec.Outcome == domain.OutcomeRunning {
			cur = i
		}
	}
	// A job that is installing its server (before its first step) is paused too: the install
	// is not stopped, it is finished, and the job pauses before its first step (see runJob).
	installing := job.State == domain.JobInstalling && s.runner.holdsJob(id)
	if !installing && (job.State != domain.JobRunning || cur < 0 || cur >= len(job.Spec.Steps) || !s.runner.holdsJob(id)) {
		return nil, domain.ErrNotRunning
	}
	res := &PauseResult{Job: id, Mode: mode, Server: server, Lane: job.Spec.LaneName()}
	if installing {
		res.Wait = "install"
		res.Message = "paused during install: the job stops before its first step, once its server is installed; " + domain.PauseMessage(res.Lane, server)
	} else {
		res.Step = job.Run.Steps[cur].Name
		res.Message = domain.PauseMessage(res.Lane, server)
		resumable := s.policy().Tools[job.Spec.Steps[cur].Tool].Resumable
		switch {
		case mode == domain.PauseNow:
			res.LosesUnit, res.RestartsStep = true, !resumable
		case !resumable:
			return nil, domain.ErrPauseNotResumable
		case s.policy().Tools[job.Spec.Steps[cur].Tool].Pause == domain.PauseByFile:
			res.Wait = "tasks" // the tool is asked by file and exits by itself
		case job.Run.Steps[cur].Progress != nil || job.Run.Steps[cur].ProgressSeen:
			res.Wait = "unit" // it reports progress (now, or in an earlier attempt of this step)
		default:
			// nothing reported yet: at the next unit if the tool turns out to report, else
			// when the step ends
			res.Wait = "unit-or-step"
		}
	}
	b, err := json.Marshal(jobPause{Job: id, PauseRequest: domain.PauseRequest{Mode: mode, Server: server, At: time.Now().UTC()}})
	if err != nil {
		return nil, err
	}
	if err := s.store.SetSetting(ctx, pauseKey(job), string(b)); err != nil {
		return nil, err
	}
	s.log.Info("job pause requested", "job", id, "mode", mode, "server", server)
	s.runner.pauseWakeJob(job)
	s.changes.bump()
	return res, nil
}

// releasePaused lets a job that is paused and holds its server give it up: pause-job --yield on
// a paused job. The runner does it (see releaseHeld), through the same steps as a pause that
// yields when it lands; the job stays paused, now with server yield, so a resume brings its
// server back as the resume of a yield-paused job does.
func (s *Service) releasePaused(ctx context.Context, job *domain.Job, mode string) (*PauseResult, error) {
	lane := job.Spec.LaneName()
	res := &PauseResult{Job: job.ID, Mode: mode, Server: domain.ServerYield, Lane: lane}
	if p := job.Run.Pause; p != nil {
		res.Step = p.Step
	}
	switch {
	case lane != domain.LaneMain:
		res.Already = true
		res.Message = "the job is already paused and a " + lane + " job holds no server: nothing to release; " + domain.PauseMessage(lane, domain.ServerYield)
		return res, nil
	case job.Run.Pause != nil && job.Run.Pause.Server == domain.ServerYield:
		res.Already = true
		res.Message = "the job is already paused with server yield: the server is not held, nothing to release; " + domain.PauseMessage(lane, domain.ServerYield)
		return res, nil
	case job.CancelRequested:
		return nil, &domain.ValidationError{Problems: []string{"the job is being cancelled: its server is released with it"}}
	}
	if _, want, _ := s.store.GetSetting(ctx, keyJobResume+job.ID); want {
		return nil, &domain.ValidationError{Problems: []string{"the job is asked to resume and runs next: take the server away from it by pausing it again once it runs"}}
	}
	if err := s.store.SetSetting(ctx, keyJobRelease+job.ID, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return nil, err
	}
	res.Release = true
	res.Message = "the server is released: " + domain.PauseMessage(lane, domain.ServerYield) + "; the job stays paused until resume-job"
	s.log.Info("job server release requested", "job", job.ID)
	s.runner.wake()
	s.changes.bump()
	return res, nil
}

// pausePending says what a graceful pause of a running job waits for; nil when none is
// asked for, or when the job is not running or installing (a paused job has no pending pause).
func (s *Service) pausePending(ctx context.Context, job *domain.Job) *domain.PausePending {
	if job.State != domain.JobRunning && job.State != domain.JobInstalling {
		return nil
	}
	req := s.runner.pauseRequest(ctx, job)
	if req == nil {
		return nil
	}
	if job.State == domain.JobInstalling {
		return domain.PendingPause(*req, nil, false, 0)
	}
	for i := len(job.Run.Steps) - 1; i >= 0; i-- {
		rec := &job.Run.Steps[i]
		if rec.Outcome != domain.OutcomeRunning || i >= len(job.Spec.Steps) {
			continue
		}
		tool := s.policy().Tools[job.Spec.Steps[i].Tool]
		wait := time.Duration(tool.PauseWaitSeconds) * time.Second
		if wait <= 0 {
			wait = 30 * time.Minute // as the runner waits
		}
		return domain.PendingPause(*req, rec, tool.Pause == domain.PauseByFile, wait)
	}
	return nil
}

// ResumeResult says what a resume request did.
type ResumeResult struct {
	Job string `json:"job"`
	// Withdrawn: the job was not paused yet; the pending pause was taken back.
	Withdrawn bool `json:"withdrawn"`
	// QueuePaused: the queue itself is paused, so the job resumes when the queue does.
	QueuePaused bool `json:"queue_paused"`
	// Step is the step that runs again; RestartsStep: from its beginning (the tool cannot resume).
	Step         string `json:"step,omitempty"`
	RestartsStep bool   `json:"restarts_step"`
	// InTurn: the job yielded the server when it was paused, so it does not run next: it
	// waits in the order by its priority, like a pending job. Ahead: jobs before it now.
	InTurn bool `json:"in_turn"`
	Ahead  int  `json:"ahead"`
}

// ResumeJob lets a paused job run again, or takes back a pause that has not happened yet.
func (s *Service) ResumeJob(ctx context.Context, id string) (*ResumeResult, error) {
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.mayControl(ctx, job); err != nil {
		return nil, err
	}
	res := &ResumeResult{Job: id}
	if job.State != domain.JobPaused {
		if s.runner.pauseRequest(ctx, job) == nil {
			return nil, domain.ErrNotPaused
		}
		if err := s.store.DeleteSetting(ctx, pauseKey(job)); err != nil {
			return nil, err
		}
		res.Withdrawn = true
		s.log.Info("job pause withdrawn", "job", id)
		s.runner.pauseWakeJob(job)
		s.changes.bump()
		return res, nil
	}
	for i, rec := range job.Run.Steps {
		if rec.Parked() && i < len(job.Spec.Steps) {
			res.Step, res.RestartsStep = rec.Name, !s.policy().Tools[job.Spec.Steps[i].Tool].Resumable
		}
	}
	if err := s.store.SetSetting(ctx, keyJobResume+id, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return nil, err
	}
	_, res.QueuePaused, _ = s.store.GetSetting(ctx, keyPaused)
	if job.Run.Pause != nil && job.Run.Pause.Server == domain.ServerYield && job.Spec.LaneName() == domain.LaneMain {
		res.InTurn = true
		if entries, err := s.Order(ctx); err == nil {
			for _, e := range entries {
				if e.ID == id {
					res.Ahead = e.Index - 1
				}
			}
		}
	}
	s.log.Info("job resume requested", "job", id, "in_turn", res.InTurn)
	s.runner.wake()
	s.changes.bump()
	return res, nil
}

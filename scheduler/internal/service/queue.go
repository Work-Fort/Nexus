package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// QueueEntry is a pending job at its place in the run order.
type QueueEntry struct {
	JobSummary
	Index int `json:"index"` // 1 is next
	// RestartBefore: the model server is restarted before this job, because its server
	// configuration differs from the one before it (or, for the first, from the installed one).
	RestartBefore bool `json:"restart_before"`
	// StartsInSeconds: the estimated time until this job starts. It is set only when the
	// running job, every job before this one and every restart on the way have a basis.
	StartsInSeconds *float64 `json:"starts_in_seconds,omitempty"`
	// ImageAbsent: the job names a locally built image that is not in the machine's store
	// now (not built yet). It fails with image_absent unless the image is there when its
	// turn comes.
	ImageAbsent bool `json:"image_absent,omitempty"`
	// Resumes: not a pending job but a paused one that yielded the server and was asked
	// to resume: it waits for its turn here and continues with the results it has.
	Resumes bool `json:"resumes,omitempty"`
}

// waiting returns the jobs that wait for their turn: the pending ones, and the paused
// ones that yielded the server and were asked to resume.
func (s *Service) waiting(ctx context.Context, key string) ([]*domain.Job, error) {
	return s.waitingIn(ctx, domain.LaneMain, key)
}

// waitingIn is waiting for one lane: the main lane's order is the one that needs the server.
func (s *Service) waitingIn(ctx context.Context, lane, key string) ([]*domain.Job, error) {
	pending, err := s.store.PendingInOrder(ctx, lane, key)
	if err != nil {
		return nil, err
	}
	paused, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Lane: lane, Limit: 50})
	if err != nil {
		return nil, err
	}
	for _, j := range paused {
		if _, want, _ := s.store.GetSetting(ctx, keyJobResume+j.ID); want && j.Run.Pause != nil && j.Run.Pause.Server == domain.ServerYield && !j.CancelRequested {
			pending = append(pending, j)
		}
	}
	return pending, nil
}

// DryRun is what a submit would do, without doing it.
type DryRun struct {
	Valid bool            `json:"valid"`
	Job   *domain.JobSpec `json:"job"`
	// Render is the unit the job would install; nil with RenderError set when the baseline
	// unit is not known right now.
	Render      *RenderResult `json:"render,omitempty"`
	RenderError string        `json:"render_error,omitempty"`
	// Where the job would land: Index 1 is next; After and Before are its neighbours.
	Index         int    `json:"index"`
	Pending       int    `json:"pending"` // pending jobs now, without this one
	After         string `json:"after,omitempty"`
	Before        string `json:"before,omitempty"`
	RestartBefore bool   `json:"restart_before"`
	IDTaken       bool   `json:"id_taken"` // a job with this id exists: a real submit would be refused
	// Warnings: what will make the job fail unless something changes before it runs.
	// ImageAbsent: its locally built image is not in the machine's store yet.
	Warnings    []string `json:"warnings,omitempty"`
	ImageAbsent bool     `json:"image_absent,omitempty"`
}

// ChangeResult answers a wait for change.
type ChangeResult struct {
	Seq     int64 `json:"seq"`
	Changed bool  `json:"changed"`
}

// MaxWait bounds a wait for change.
const MaxWait = 60 * time.Second

func (s *Service) installedKey(ctx context.Context) (string, error) {
	ms, err := loadMachineState(ctx, s.store)
	return installedKey(ms), err
}

// installedKey is the server configuration the runner takes as installed: the variant it
// installed, else the baseline.
func installedKey(ms domain.MachineState) string {
	if !ms.Dirty || ms.InstalledKey == "" {
		return domain.ServerSpec{Baseline: true}.Key()
	}
	return ms.InstalledKey
}

// runningKey is the server configuration in place when the next pending job starts: the
// active job's, else the installed one.
func (s *Service) runningKey(ctx context.Context) (string, error) {
	active, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting}, Lane: domain.LaneMain, Limit: 1})
	if err != nil {
		return "", err
	}
	if len(active) > 0 {
		return active[0].ServerKey, nil
	}
	return s.installedKey(ctx)
}

// Order returns the pending jobs in the order the runner will take them, with a mark on
// each job that needs a server restart first. The runner picks one job at a time, each time
// preferring (within a priority level and position) the configuration then installed, so
// the order is worked out the same way here.
func (s *Service) Order(ctx context.Context) ([]QueueEntry, error) {
	f, err := s.forecast(ctx)
	if err != nil {
		return nil, err
	}
	out := append([]QueueEntry{}, f.entries...)
	for i := range out {
		if len(out[i].StartAfter) > 0 {
			j := &domain.Job{State: domain.JobPending, Spec: domain.JobSpec{StartAfter: out[i].StartAfter}}
			s.annotateDeps(ctx, j)
			out[i].Dependencies, out[i].DependencyWait = j.Dependencies, j.DependencyWait
		}
		out[i].ImageAbsent = s.localImageAbsent(ctx, out[i].ServerSpec)
		if out[i].StartWhen != "" && !out[i].Resumes {
			out[i].StartWait = s.runner.startWaitOf(out[i].ID)
		}
		if !out[i].Resumes {
			out[i].Hold = s.runner.holds.of(out[i].ID)
			if h := s.runner.held.get(); h != "" && out[i].Lease == "" {
				out[i].Hold = h
			}
		}
	}
	return out, nil
}

// order works out the run order of one lane's pending jobs. Only the main lane restarts the
// server, so only its entries can say RestartBefore, and only it prefers the installed
// configuration (background jobs run in priority and submit order).
func order(pending []*domain.Job, key, lane string) []QueueEntry {
	rest := append([]*domain.Job{}, pending...)
	out := make([]QueueEntry, 0, len(rest))
	for len(rest) > 0 {
		best := 0
		for i := range rest {
			if domain.RunsBefore(rest[i], rest[best], key) {
				best = i
			}
		}
		j := rest[best]
		rest = append(rest[:best], rest[best+1:]...)
		out = append(out, QueueEntry{JobSummary: Summarize(j), Index: len(out) + 1, RestartBefore: lane == domain.LaneMain && j.ServerKey != key, Resumes: j.State == domain.JobPaused})
		if lane == domain.LaneMain {
			key = j.ServerKey
		}
	}
	return out
}

// DryRun checks a job document, renders its variant and says where it would land in the
// queue. Nothing is stored or changed.
func (s *Service) DryRun(ctx context.Context, raw []byte) (*DryRun, error) {
	spec, err := s.parse(ctx, raw)
	if err != nil {
		return nil, err
	}
	out := &DryRun{Valid: true, Job: spec, Warnings: s.Warnings(ctx, spec), ImageAbsent: s.localImageAbsent(ctx, spec.Server)}
	if spec.ID != "" {
		if _, err := s.store.GetJob(ctx, spec.ID); err == nil {
			out.IDTaken = true
		} else if !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
	}
	switch res, err := s.Render(ctx, raw); {
	case err == nil:
		out.Render = res
	case errors.Is(err, domain.ErrNoBaseline):
		out.RenderError = "baseline_unknown"
	default:
		if _, ok := IsValidation(err); !ok {
			return nil, err
		}
		out.RenderError = "not_renderable"
	}
	lane, key := spec.LaneName(), ""
	if lane == domain.LaneMain {
		if key, err = s.runningKey(ctx); err != nil {
			return nil, err
		}
	}
	pending, err := s.waitingIn(ctx, lane, key)
	if err != nil {
		return nil, err
	}
	const probe = "\x00dry-run"
	ghost := &domain.Job{ID: probe, Owner: spec.Owner, Priority: spec.Priority, ServerKey: spec.Server.Key(), SubmittedAt: time.Now().UTC(), Spec: *spec}
	entries := order(append(pending, ghost), key, lane)
	out.Pending = len(pending)
	for i, e := range entries {
		if e.ID != probe {
			continue
		}
		out.Index, out.RestartBefore = e.Index, e.RestartBefore
		if i > 0 {
			out.After = entries[i-1].ID
		}
		if i+1 < len(entries) {
			out.Before = entries[i+1].ID
		}
	}
	return out, nil
}

// Move changes a pending job's place within its priority level: to "top", "bottom", or
// "before" / "after" the pending job ref of the same priority.
func (s *Service) Move(ctx context.Context, id, to, ref string) (*domain.Job, error) {
	if err := s.requireAllJobs(ctx, "move a job in the queue"); err != nil {
		return nil, err
	}
	if err := s.mayReorder(ctx, id); err != nil {
		return nil, err
	}
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	key, err := s.installedKey(ctx)
	if err != nil {
		return nil, err
	}
	if job.Spec.LaneName() != domain.LaneMain {
		key = "" // a background or build job's order ignores the server's configuration
	}
	pending, err := s.waitingIn(ctx, job.Spec.LaneName(), key)
	if err != nil {
		return nil, err
	}
	plan, err := domain.PlanMove(pending, id, to, ref)
	if err != nil {
		return nil, err
	}
	if err := s.store.SetPositions(ctx, plan); err != nil {
		return nil, err
	}
	s.log.Info("job moved", "job", id, "to", to, "ref", ref)
	return s.store.GetJob(ctx, id)
}

// Requeue queues a failed or cancelled job again as a new job with the same document. The
// new job records which job it retries and which attempt it is; the old job is kept.
func (s *Service) Requeue(ctx context.Context, id string) (*domain.Job, error) {
	old, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.mayControl(ctx, old); err != nil {
		return nil, err
	}
	if old.State != domain.JobFailed && old.State != domain.JobCancelled {
		return nil, domain.ErrNotRequeueable
	}
	root := old.RetryOf
	if root == "" {
		root = old.ID
	}
	n, err := s.store.CountAttempts(ctx, root)
	if err != nil {
		return nil, err
	}
	spec := old.Spec
	spec.ID = fmt.Sprintf("%s.r%d", root, n+1)
	if !domain.ValidID(spec.ID) {
		spec.ID = "" // too long: the store assigns one
	}
	priority := old.Priority
	if !s.jobAccess(ctx).All() {
		// someone else may have raised it; a limited caller's new job does not jump the queue
		priority = min(priority, 0)
		spec = spec.WithPriorityAtMost(0)
	}
	job := &domain.Job{ID: spec.ID, Owner: spec.Owner, Priority: priority, Attempt: n + 1, RetryOf: root,
		SubmittedBy: old.SubmittedBy, HiveProjectID: old.HiveProjectID, State: domain.JobPending, ServerKey: old.ServerKey, Spec: spec}
	s.markRun(ctx)
	if err := s.store.CreateJob(ctx, job); err != nil {
		return nil, err
	}
	s.log.Info("job requeued", "job", job.ID, "retry_of", root, "attempt", job.Attempt)
	s.events.submitted(ctx, job)
	s.runner.wake()
	return job, nil
}

// WaitChange returns when the queue has changed since the counter value since, or after
// wait (at most MaxWait). Pass 0 to get the current counter at once.
// StopWaiting ends every WaitChange in progress and makes later ones return at once. The
// daemon calls it first when it shuts down, so an open long poll does not hold the shutdown.
func (s *Service) StopWaiting() {
	s.changes.Close()
}

func (s *Service) WaitChange(ctx context.Context, since int64, wait time.Duration) ChangeResult {
	if wait > MaxWait {
		wait = MaxWait
	}
	if wait < 0 {
		wait = 0
	}
	seq, changed := s.changes.Wait(ctx, since, wait)
	return ChangeResult{Seq: seq, Changed: changed}
}

// localImageAbsent reports whether a server block names a locally built image that the
// machine's store does not have. The answer is kept for a few seconds: the order view is
// asked for often, and each question to the machine is a command there.
func (s *Service) localImageAbsent(ctx context.Context, spec domain.ServerSpec) bool {
	if spec.ImageName == "" || spec.ImageTag == "" {
		return false
	}
	ref := spec.ImageName + ":" + spec.ImageTag
	s.imgMu.Lock()
	seen, ok := s.imgSeen[ref]
	s.imgMu.Unlock()
	if ok && time.Since(seen.at) < 5*time.Second {
		return seen.absent
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	id, err := s.runner.mach.ImageID(c, ref)
	if err != nil {
		return false // not known: say nothing
	}
	s.imgMu.Lock()
	if s.imgSeen == nil {
		s.imgSeen = map[string]imageSeen{}
	}
	s.imgSeen[ref] = imageSeen{at: time.Now(), absent: id == ""}
	s.imgMu.Unlock()
	return id == ""
}

type imageSeen struct {
	at     time.Time
	absent bool
}

// mayReorder says whether a job's priority and position may be changed: a pending job, or
// a paused one that waits in the order for its turn to resume.
func (s *Service) mayReorder(ctx context.Context, id string) error {
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return err
	}
	if job.State == domain.JobPending {
		return nil
	}
	if job.State == domain.JobPaused && !job.CancelRequested && job.Run.Pause != nil && job.Run.Pause.Server == domain.ServerYield {
		if _, want, _ := s.store.GetSetting(ctx, keyJobResume+id); want {
			return nil
		}
	}
	return domain.ErrNotPending
}

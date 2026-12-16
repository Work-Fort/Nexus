package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// start_after: see domain/dependency.go. The queue passes a pending job over while a job it
// waits for is not done (startBlocked), and a sweep, run each time the queue chooses a job and
// when a pending job is cancelled, ends the jobs whose dependency failed or was cancelled.

// checkStartAfter refuses a job document whose start_after names a job that does not exist, or
// closes a cycle.
func (s *Service) checkStartAfter(ctx context.Context, spec *domain.JobSpec) error {
	var problems []string
	afters := map[string][]string{}
	for _, id := range spec.StartAfter {
		dep, err := s.store.GetJob(ctx, id)
		if errors.Is(err, domain.ErrNotFound) {
			problems = append(problems, "start_after: there is no job "+id)
			continue
		}
		if err != nil {
			return err
		}
		afters[id] = dep.Spec.StartAfter
	}
	if len(problems) > 0 {
		return &domain.ValidationError{Problems: problems}
	}
	if spec.ID == "" {
		return nil // a job without an id yet cannot be waited for
	}
	var lookupErr error
	afterOf := func(id string) []string {
		if a, ok := afters[id]; ok {
			return a
		}
		dep, err := s.store.GetJob(ctx, id)
		if err != nil {
			if !errors.Is(err, domain.ErrNotFound) {
				lookupErr = err
			}
			return nil
		}
		afters[id] = dep.Spec.StartAfter
		return dep.Spec.StartAfter
	}
	path := domain.StartAfterCycle(spec.ID, spec.StartAfter, afterOf)
	if lookupErr != nil {
		return lookupErr
	}
	if path != nil {
		return &domain.ValidationError{Problems: []string{"start_after: the jobs wait for each other in a cycle: " + domain.CycleText(path)}}
	}
	return nil
}

// dependencies reads the state of each job a job waits for. A dependency that failed or was
// cancelled and has been requeued shows its newest attempt instead (Latest).
func dependencies(ctx context.Context, store domain.Store, j *domain.Job) ([]domain.Dependency, error) {
	out := make([]domain.Dependency, 0, len(j.Spec.StartAfter))
	for _, id := range j.Spec.StartAfter {
		dep, err := store.GetJob(ctx, id)
		if errors.Is(err, domain.ErrNotFound) {
			out = append(out, domain.Dependency{ID: id, State: domain.JobCancelled}) // not kept: it will never be done
			continue
		}
		if err != nil {
			return nil, err
		}
		d := domain.Dependency{ID: id, State: dep.State}
		if dep.State == domain.JobFailed || dep.State == domain.JobCancelled {
			root := dep.RetryOf
			if root == "" {
				root = dep.ID
			}
			if latest, err := store.LatestAttempt(ctx, root); err == nil && latest.ID != dep.ID {
				d.State, d.Latest = latest.State, latest.ID
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// depName is how a dependency is called in a sentence: its id, and the attempt that stands for it.
func depName(d domain.Dependency) string {
	if d.Latest != "" {
		return d.ID + " (now " + d.Latest + ")"
	}
	return d.ID
}

// dependencyWait names the jobs of deps that are not done, or "" when all are.
func dependencyWait(deps []domain.Dependency) string {
	var names []string
	for _, d := range deps {
		if d.State != domain.JobDone {
			names = append(names, depName(d))
		}
	}
	switch len(names) {
	case 0:
		return ""
	case 1:
		return "waiting for job " + names[0]
	}
	return "waiting for jobs " + strings.Join(names, ", ")
}

// dependencyBlocked reports whether a job's start_after keeps it waiting now. A dependency
// that cannot be read keeps the job waiting too.
func (r *Runner) dependencyBlocked(ctx context.Context, j *domain.Job) bool {
	if len(j.Spec.StartAfter) == 0 {
		return false
	}
	deps, err := dependencies(ctx, r.store, j)
	return err != nil || dependencyWait(deps) != ""
}

// sweepDependencies ends every pending job one of whose dependencies failed or was cancelled:
// cancelled with dependency_failed, a notice posted. A job that waits for one of those ends
// the same way, so it goes on until nothing more changes.
func (r *Runner) sweepDependencies(ctx context.Context) {
	for round := 0; round < 100 && ctx.Err() == nil; round++ {
		ended := false
		for _, lane := range []string{domain.LaneMain, domain.LaneBackground, domain.LaneBuild} {
			jobs, err := r.store.PendingInOrder(ctx, lane, "")
			if err != nil {
				return
			}
			for _, j := range jobs {
				if j.State == domain.JobPending && len(j.Spec.StartAfter) > 0 && r.endForDependency(ctx, j) {
					ended = true
				}
			}
		}
		if !ended {
			return
		}
	}
}

// endForDependency cancels the pending job j when a dependency ended failed or cancelled.
func (r *Runner) endForDependency(ctx context.Context, j *domain.Job) bool {
	deps, err := dependencies(ctx, r.store, j)
	if err != nil {
		return false
	}
	var bad *domain.Dependency
	for i := range deps {
		if deps[i].State == domain.JobFailed || deps[i].State == domain.JobCancelled {
			bad = &deps[i]
			break
		}
	}
	if bad == nil {
		return false
	}
	if err := r.fsm.fire(ctx, j.ID, domain.TriggerCancel); err != nil {
		return false // the runner took it, or a person cancelled it
	}
	fresh, err := r.store.GetJob(ctx, j.ID)
	if err != nil {
		return false
	}
	id := bad.ID
	if bad.Latest != "" {
		id = bad.Latest
	}
	now := time.Now().UTC()
	fresh.FinishedAt, fresh.Error = &now, domain.CodeDependencyFailed
	fresh.Run.ErrorDetail = fmt.Sprintf("job %s ended %s", id, bad.State)
	fresh.Run.Final = domain.JobCancelled.String()
	if err := r.store.UpdateJob(ctx, fresh); err != nil {
		return false
	}
	r.log.Info("job cancelled: a job it waits for did not finish well", "job", j.ID, "dependency", id, "state", bad.State.String())
	r.events.finishedLate(ctx, fresh)
	body := map[string]any{"job": j.ID, "state": domain.JobCancelled.String(), "error": domain.CodeDependencyFailed, "error_detail": fresh.Run.ErrorDetail}
	r.notify(ctx, j.Spec.Notify.Topic, "job cancelled "+j.ID, laneBody(body, fresh), 4)
	if r.changes != nil {
		r.changes.bump()
	}
	return true
}

// annotateDeps sets Dependencies, and DependencyWait on pending jobs, on the jobs given.
func (s *Service) annotateDeps(ctx context.Context, jobs ...*domain.Job) {
	for _, j := range jobs {
		if j == nil || len(j.Spec.StartAfter) == 0 {
			continue
		}
		deps, err := dependencies(ctx, s.store, j)
		if err != nil {
			continue
		}
		j.Dependencies = deps
		if j.State == domain.JobPending {
			j.DependencyWait = dependencyWait(deps)
		}
	}
}

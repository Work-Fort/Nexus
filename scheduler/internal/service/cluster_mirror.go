package service

import (
	"context"
	"errors"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The head's view of its placed jobs (README, "Cluster: a head and members"): it reads each
// member job's state every poll and mirrors it, passes a cancel on, places a build again that
// failed for its member's sake, and at its start finds the placements a stop interrupted.

// memberLostAfter is how many polls a member may miss before its jobs show unknown.
const memberLostAfter = 3

// clusterMirror reads the state of every placed job on its member and mirrors it.
func (r *Runner) clusterMirror(work context.Context) {
	jobs, _, err := r.store.ListJobs(work, domain.JobFilter{States: []domain.JobState{domain.JobInstalling, domain.JobRunning}, Lane: domain.LaneCluster, Limit: 500})
	if err != nil {
		r.log.Error("list the placed jobs", "error", errText(err))
		return
	}
	for _, j := range jobs {
		if cr := j.Run.Cluster; cr != nil && cr.MemberJob != "" {
			r.clusterCancelOrphans(work, j)
			r.clusterMirrorOne(work, j)
		}
	}
}

func (r *Runner) clusterMirrorOne(work context.Context, j *domain.Job) {
	cr := j.Run.Cluster
	c, cancel := context.WithTimeout(work, 10*time.Second)
	mj, err := r.head.peers.MemberJob(c, cr.Member, cr.MemberJob)
	cancel()
	switch {
	case errors.Is(err, domain.ErrNotFound):
		r.log.Warn("a member no longer has a placed job", "job", j.ID, "member", cr.Member, "member_job", cr.MemberJob)
		r.clusterAttemptEnded(work, j, domain.JobFailed, domain.CodeMemberLost)
		return
	case err != nil:
		cr.Misses++
		if cr.Misses >= memberLostAfter && !cr.Unknown {
			cr.Unknown = true
			r.log.Warn("a member does not answer: its placed job is unknown", "job", j.ID, "member", cr.Member, "misses", cr.Misses)
			r.changes.bump()
		}
		_ = r.store.UpdateJob(work, j)
		return
	}
	if cr.Unknown {
		r.log.Info("a member answers again: its placed job's state is adopted", "job", j.ID, "member", cr.Member, "state", mj.State.String())
	}
	changed := cr.Unknown || cr.Misses > 0 || cr.MemberState != mj.State.String() || cr.MemberError != mj.Error
	cr.Unknown, cr.Misses = false, 0
	cr.MemberState, cr.MemberError = mj.State.String(), mj.Error
	done, step := 0, ""
	for _, s := range mj.Run.Steps {
		if s.Final() {
			done++
		} else if step == "" && s.Outcome == domain.OutcomeRunning {
			step = s.Name
		}
	}
	if cr.StepsDone != done || cr.Steps != len(mj.Run.Steps) || cr.MemberStep != step {
		cr.StepsDone, cr.Steps, cr.MemberStep, changed = done, len(mj.Run.Steps), step, true
	}
	if j.CancelRequested && !mj.State.Terminal() && !mj.CancelRequested {
		r.clusterCancelOnMember(work, j)
	}
	if mj.State.Terminal() {
		if mj.State == domain.JobDone && mj.Run.SinkReceipt != nil {
			j.Run.SinkReceipt = mj.Run.SinkReceipt // the member uploaded the outputs: pass its receipt on
		}
		r.clusterAttemptEnded(work, j, mj.State, mj.Error)
		return
	}
	if changed {
		_ = r.store.UpdateJob(work, j)
		r.changes.bump()
	}
}

// clusterCancelOnMember passes a cancel of a placed job on to its member.
func (r *Runner) clusterCancelOnMember(work context.Context, j *domain.Job) {
	cr := j.Run.Cluster
	c, cancel := context.WithTimeout(work, 10*time.Second)
	defer cancel()
	if err := r.head.peers.CancelPlaced(c, cr.Member, r.cfg.MachineName, cr.MemberJob); err != nil && !errors.Is(err, domain.ErrNotFound) {
		r.log.Warn("the cancel of a placed job did not reach its member; it is passed on again at the next poll", "job", j.ID, "member", cr.Member, "error", errText(err))
	}
}

// clusterAttemptEnded ends the head's job as its member job ended, or places a build again
// that failed for its member's sake while it has retries left (never a model job).
func (r *Runner) clusterAttemptEnded(work context.Context, j *domain.Job, state domain.JobState, code string) {
	cr := j.Run.Cluster
	cr.MemberState, cr.MemberError = state.String(), code
	r.execs.placementEnded(j, state, code == domain.CodeMemberLost)
	if state == domain.JobFailed && j.Spec.Place.Lane == domain.LaneBuild && domain.RetryableOnMember(code) && !j.CancelRequested && cr.Placements-1 < cr.Retries {
		cr.History = append(cr.History, domain.ClusterAttempt{Member: cr.Member, MemberJob: cr.MemberJob, State: state.String(), Error: code})
		r.log.Info("a placed build failed for its member's sake; it is placed again", "job", j.ID, "member", cr.Member, "error", code,
			"placement", cr.Placements, "retries", cr.Retries)
		cr.Member, cr.MemberJob, cr.MemberState, cr.MemberError, cr.MemberStep, cr.PlacedAt = "", "", "", "", "", nil
		cr.Unknown, cr.Misses = false, 0
		now := time.Now().UTC()
		cr.Requeued = &now
		if err := r.store.UpdateJob(work, j); err != nil {
			r.log.Error("record a placement's end", "job", j.ID, "error", errText(err))
			return
		}
		if err := r.fsm.fire(work, j.ID, domain.TriggerResume); err == nil {
			_ = r.fsm.fire(work, j.ID, domain.TriggerRequeue)
		}
		r.notify(work, j.Spec.Notify.Topic, "job placed again "+j.ID, map[string]any{"job": j.ID, "error": code, "placements": cr.Placements}, 3)
		r.changes.bump()
		r.head.poke()
		return
	}
	now := time.Now().UTC()
	j.FinishedAt, j.Error = &now, code
	if state == domain.JobDone {
		j.Error = ""
	}
	if err := r.store.UpdateJob(work, j); err != nil {
		r.log.Error("record a placed job's end", "job", j.ID, "error", errText(err))
		return
	}
	if err := r.fsm.fire(work, j.ID, domain.TriggerFor(state)); err != nil {
		r.log.Error("end a placed job", "job", j.ID, "error", errText(err))
		return
	}
	r.log.Info("placed job ended", "job", j.ID, "member", cr.Member, "member_job", cr.MemberJob, "state", state.String(), "error", code)
	body := map[string]any{"job": j.ID, "member": cr.Member, "member_job": cr.MemberJob, "lane": j.Spec.Place.Lane, "placements": cr.Placements}
	if code != "" && state != domain.JobDone {
		body["error"] = code
	}
	prio := 3
	if state == domain.JobFailed {
		prio = 4
	}
	r.notify(work, j.Spec.Notify.Topic, "job "+state.String()+" "+j.ID, body, prio)
	r.changes.bump()
	r.sweepDependencies(work)
}

// clusterReconcile, at the head's start, asks every member for the jobs this head placed
// there: a job of the cluster queue the head did not see taken (it stopped between the
// member's answer and its record) is adopted as placed.
func (r *Runner) clusterReconcile(work context.Context) {
	for _, m := range r.head.set.Members {
		c, cancel := context.WithTimeout(work, 10*time.Second)
		list, err := r.head.peers.Placed(c, m, r.cfg.MachineName)
		cancel()
		if err != nil {
			r.log.Info("a member could not be asked for its placed jobs at start; its jobs are read at the next polls", "member", m, "error", errText(err))
			continue
		}
		for _, pj := range list {
			j, err := r.store.GetJob(work, pj.PlacedBy.Job)
			if err != nil || j.Spec.Place == nil {
				r.log.Warn("a member holds a job this head placed and does not know", "member", m, "member_job", pj.ID, "head_job", pj.PlacedBy.Job)
				continue
			}
			if j.State != domain.JobPending || pj.State == domain.JobCancelled.String() {
				continue
			}
			if cr := j.Run.Cluster; cr != nil && (cr.MemberJob == pj.ID || historyHas(cr.History, pj.ID)) {
				continue
			}
			r.log.Info("a placement the head did not record is adopted", "job", j.ID, "member", m, "member_job", pj.ID)
			r.clusterPlaced(work, j, m, pj.ID, "found on "+m+" when the head started", nil)
		}
	}
}

func historyHas(h []domain.ClusterAttempt, id string) bool {
	for _, a := range h {
		if a.MemberJob == id {
			return true
		}
	}
	return false
}

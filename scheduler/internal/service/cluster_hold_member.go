package service

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A member's side of a cluster job (README, "Cluster: a head and members"): the head asks each
// member for a hold, a lease whose lease block has hold: true. While a hold waits or runs, the
// member starts nothing of its own: its main lane takes no job (the hold goes first at the next
// boundary), and its build and background lanes start none, each pending job saying "held for
// cluster job HEAD/JOB". The hold is taken only when nothing runs any more (the drain): no main
// job, no build, no background job. With preempt_builds, the running builds of preemptible
// profiles are paused at once when the hold arrives and resumed when it ends; the others are
// waited for. Without a cluster block a machine refuses holds, and none of this is looked at.

// heldFor caches the words of the hold that holds this machine now ("" for none), for the
// listings, which have no store at hand when they annotate jobs.
type heldFor struct {
	mu    sync.Mutex
	words string
}

func (h *heldFor) set(w string) {
	h.mu.Lock()
	h.words = w
	h.mu.Unlock()
}

func (h *heldFor) get() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.words
}

// holdWords is what a job held by a cluster hold says.
func holdWords(lease *domain.Job) string {
	return "held for cluster job " + lease.Spec.Lease.Holder
}

// isHold reports whether a job is a cluster job's hold.
func isHold(j *domain.Job) bool { return j != nil && j.Spec.Lease != nil && j.Spec.Lease.Hold }

// clusterHoldOf returns the hold that holds this machine now: one that runs, else the oldest that
// waits and is still renewed; nil for none (and always without a cluster block).
func (r *Runner) clusterHoldOf(ctx context.Context) *domain.Job {
	if r.cfg.Policy.Cluster == nil {
		return nil
	}
	var hold *domain.Job
	if active, _, err := r.store.ListJobs(ctx, domain.JobFilter{Lane: domain.LaneMain, Limit: 10,
		States: []domain.JobState{domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobRestoring}}); err == nil {
		for _, j := range active {
			if isHold(j) {
				hold = j
				break
			}
		}
	}
	if hold == nil {
		if pending, err := r.store.PendingInOrder(ctx, domain.LaneMain, ""); err == nil {
			for _, j := range pending {
				if isHold(j) && (hold == nil || j.SubmittedAt.Before(hold.SubmittedAt)) {
					hold = j
				}
			}
		}
	}
	words := ""
	if hold != nil {
		words = holdWords(hold)
	}
	if r.held.get() != words {
		r.held.set(words)
		r.changes.bump()
	}
	return hold
}

// drainWaits lists what still runs on this machine that a hold waits for: the main lane's job
// (not the hold itself), the builds and the background jobs.
func (r *Runner) drainWaits(ctx context.Context, hold *domain.Job) []string {
	var out []string
	if cur := r.snapshot().CurrentJob; cur != "" && (hold == nil || cur != hold.ID) {
		out = append(out, "main job "+cur)
	}
	for _, b := range []*backgroundLane{r.bl, r.bg} {
		if b == nil {
			continue
		}
		for _, run := range b.snapshot() {
			what := "background job "
			if b.lane == domain.LaneBuild {
				what = "build "
			}
			out = append(out, what+run.ID)
		}
	}
	return out
}

// holdBlocks reports whether a job of this machine waits for a cluster hold, and says so in its
// hold text. A hold itself, and a lease of an ordinary two-machine job, are not held back.
func (r *Runner) holdBlocks(ctx context.Context, j *domain.Job) bool {
	if r.cfg.Policy.Cluster == nil || j == nil || j.Spec.Lease != nil {
		return false
	}
	hold := r.clusterHoldOf(ctx)
	if hold == nil {
		return false
	}
	r.holds.set(j.ID, holdWords(hold), r.now())
	return true
}

// preemptFor pauses, when a hold that asks for it arrives, the running builds whose profile is
// preemptible; each is resumed when the hold is over (resumePreempted). When container
// eviction is enabled by the hold or cluster policy, running non-pinned workloads are shunted
// to eligible peer nodes once per hold.
func (s *Service) preemptFor(ctx context.Context, hold *domain.Job) {
	if hold.Spec.Lease.EvictContainers || (s.cfg.Policy != nil && s.cfg.Policy.Cluster != nil && s.cfg.Policy.Cluster.EvictContainers) {
		s.evictContainersForHold(ctx, hold)
	}
	r := s.runner
	if !hold.Spec.Lease.PreemptBuilds || r.bl == nil || s.cfg.Policy.Builds == nil {
		return
	}
	for _, run := range r.bl.snapshot() {
		j, err := s.store.GetJob(ctx, run.ID)
		if err != nil || j.Spec.Build == nil {
			continue
		}
		p := s.cfg.Policy.Builds.Profiles[j.Spec.Build.Profile]
		if p == nil || !p.Preemptible {
			continue
		}
		if _, asked, _ := s.store.GetSetting(ctx, keyPreempted+j.ID); asked {
			continue // its pause is on the way
		}
		if _, err := s.PauseJob(ctx, j.ID, "now", ""); err != nil {
			// between two steps: the runner asks again at its next look while the hold drains
			s.log.Debug("a preemptible build cannot be paused yet for a cluster job", "job", j.ID, "hold", hold.ID, "error", errText(err))
			continue
		}
		_ = s.store.SetSetting(ctx, keyPreempted+j.ID, hold.ID)
		s.log.Info("a preemptible build is paused for a cluster job; it resumes after it", "job", j.ID, "holder", hold.Spec.Lease.Holder)
	}
}

// keyPreempted marks a build paused for a hold: the value is the hold's id.
const keyPreempted = "preempted:"

const keyEvictedHoldContainers = "evicted_hold_containers:"

func (s *Service) evictContainersForHold(ctx context.Context, hold *domain.Job) {
	if s.nodeCtrl == nil || s.nodeCtrl.evictor == nil || hold == nil {
		return
	}
	if _, done, _ := s.store.GetSetting(ctx, keyEvictedHoldContainers+hold.ID); done {
		return
	}
	_ = s.store.SetSetting(ctx, keyEvictedHoldContainers+hold.ID, time.Now().UTC().Format(time.RFC3339))

	s.nodeCtrl.mu.RLock()
	evictor := s.nodeCtrl.evictor
	nodeName := s.nodeCtrl.nodeName
	s.nodeCtrl.mu.RUnlock()

	candidates := s.collectEvictionPeers(ctx)
	migrated, err := evictor.EvictWorkloads(ctx, rootdomain.EvictionRequest{
		Reason:       "cluster hold " + hold.Spec.Lease.Holder,
		SourceNode:   nodeName,
		SourceTaints: []rootdomain.EvictionTaint{{Key: "cluster-hold", Value: "true", Effect: "NoExecute"}},
		Candidates:   candidates,
	})
	if err != nil {
		s.log.Warn("container eviction for cluster hold failed", "hold", hold.ID, "error", errText(err))
		return
	}
	if len(migrated) > 0 {
		s.nodeCtrl.recordEvictions(migrated)
		s.log.Info("shunted containers off node for cluster hold", "hold", hold.ID, "holder", hold.Spec.Lease.Holder, "count", len(migrated))
	}
}

// resumePreempted asks the builds that a hold paused to go on, once that hold is over.
func (r *Runner) resumePreempted(ctx context.Context) {
	paused, _, err := r.store.ListJobs(ctx, domain.JobFilter{Lane: domain.LaneBuild, Limit: 100, States: []domain.JobState{domain.JobPaused}})
	if err != nil {
		return
	}
	for _, j := range paused {
		v, ok, _ := r.store.GetSetting(ctx, keyPreempted+j.ID)
		if !ok {
			continue
		}
		if hold, err := r.store.GetJob(ctx, v); err == nil && !hold.State.Terminal() {
			continue // the hold goes on
		}
		_ = r.store.DeleteSetting(ctx, keyPreempted+j.ID)
		_ = r.store.SetSetting(ctx, keyJobResume+j.ID, time.Now().UTC().Format(time.RFC3339))
		r.log.Info("a build paused for a cluster job goes on", "job", j.ID, "hold", v)
	}
}

// holdWaiting says what a pending hold waits for: the jobs that still run here.
func (s *Service) holdWaiting(ctx context.Context, job *domain.Job) string {
	if w := s.runner.drainWaits(ctx, job); len(w) > 0 {
		return "draining: " + strings.Join(w, ", ")
	}
	return ""
}

// evictForHold removes, when a hold takes this machine, every workspace no build uses: the kept
// ones and those of builds paused for the hold (such a build starts again from its fetch when
// it goes on). A cluster job needs the machine's memory, and a RAM-disk workspace holds some.
// It says what it removed on the hold ("evicted 3 workspaces, 41 GiB, for cluster job HEAD/X"),
// which the head shows member by member.
func (r *Runner) evictForHold(work context.Context, hold *domain.Job) {
	if r.builds == nil {
		return
	}
	list, err := r.builds.ws.List()
	if err != nil {
		r.log.Warn("the workspaces could not be listed for a cluster job", "job", hold.ID, "error", errText(err))
		return
	}
	used := r.builds.used()
	sort.Slice(list, func(i, j int) bool { return list[i].Used.Before(list[j].Used) })
	n, gib := 0, 0.0
	for _, w := range list {
		if used[w.Name] != "" || r.builds.inUseBy(w.Name) != "" {
			continue
		}
		if err := r.builds.ws.Remove(w.Name); err != nil {
			r.log.Warn("a workspace could not be evicted for a cluster job", "workspace", w.Name, "error", errText(err))
			continue
		}
		n++
		gib += float64(w.Bytes) / bytesPerGiB
	}
	if n == 0 {
		return
	}
	noun := "workspaces"
	if n == 1 {
		noun = "workspace"
	}
	size := fmt.Sprintf("%.0f", gib)
	if gib < 10 {
		size = fmt.Sprintf("%.1f", gib)
	}
	hold.Run.Evicted = fmt.Sprintf("evicted %d %s, %s GiB, for cluster job %s", n, noun, size, hold.Spec.Lease.Holder)
	_ = r.store.UpdateJob(work, hold)
	r.changes.bump()
	r.log.Info("workspaces evicted for a cluster job", "job", hold.ID, "holder", hold.Spec.Lease.Holder, "workspaces", n, "gib", size)
}

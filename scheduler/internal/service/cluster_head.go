package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/labels"
)

// A cluster head (README, "Cluster: a head and members"): jobs with place (and, with
// cluster.place_builds, every build) wait in its cluster queue, lane "cluster", which none of
// its own lanes runs. A placement loop walks them in the queue's order and offers each to the
// members that can start it now, best first (domain.RankPlacement, as the client's --place
// ranks machines); the first member whose admission takes it runs it. Late binding: a job no
// member can start now stays in the queue, never in a member's. The head then mirrors the
// member job's state by polling it.

// clusterHead is the head's side: its line to the members and its loop's wake-up.
type clusterHead struct {
	peers   domain.ClusterPeers
	set     *domain.ClusterSettings
	active  atomic.Bool
	wake    chan struct{}
	mu      sync.Mutex
	members map[string]domain.MemberStatus // as the last pass read them
}

func newClusterHead(set *domain.ClusterSettings, peers domain.ClusterPeers) *clusterHead {
	if !set.CanLeadHead() || peers == nil {
		return nil
	}
	h := &clusterHead{peers: peers, set: set, wake: make(chan struct{}, 1), members: map[string]domain.MemberStatus{}}
	// Static "head" starts active right away; dynamic "auto" activates only when Raft leader.
	h.active.Store(set.Role == domain.ClusterHead)
	return h
}

func (h *clusterHead) setActive(on bool) {
	if h == nil {
		return
	}
	h.active.Store(on)
	h.poke()
}

func (h *clusterHead) poke() {
	if h == nil {
		return
	}
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// clusterRun is the head's loop: it reconciles once upon activation, then places, mirrors and
// cancels every cluster.poll_s seconds and whenever a job arrives. Standby auto-heads sleep
// until Raft leadership activates them.
func (r *Runner) clusterRun(ctx, work context.Context) {
	h := r.head
	t := time.NewTicker(h.set.Poll)
	defer t.Stop()
	wasActive := false
	for {
		if !h.active.Load() {
			wasActive = false
			r.clusterLook(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				continue
			case <-h.wake:
				continue
			}
		}
		if !wasActive {
			wasActive = true
			r.clusterReconcile(work)
		}
		r.clusterPass(work)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-h.wake:
		}
	}
}

// clusterPass is one turn of the loop: the placed jobs first (their state, a cancel to pass
// on, a build to place again), then the jobs waiting to be placed.
func (r *Runner) clusterPass(work context.Context) {
	r.clusterLook(work)
	r.clusterMirror(work)
	jobs, err := r.store.PendingInOrder(work, domain.LaneCluster, "")
	if err != nil {
		r.log.Error("list the cluster queue", "error", errText(err))
		return
	}
	var gated map[string]string
	if cj := r.clusterHolds(work); cj != nil {
		gated = r.gated(work, cj)
	}
	if words, all := r.allGated(gated); all {
		// the drain gate: nothing is placed while a cluster job drains or holds every member
		for _, j := range jobs {
			if cr := j.Run.Cluster; cr == nil || cr.Waiting != words {
				if cr == nil {
					cr = &domain.ClusterRun{}
				}
				cr.Waiting = words
				j.Run.Cluster = cr
				_ = r.store.UpdateJob(work, j)
			}
			r.holds.set(j.ID, "waiting for a member: "+words, r.now())
		}
		return
	}
	for _, j := range jobs {
		r.clusterPlace(work, j, gated)
	}
}

// allGated reports whether a cluster job gates every member (and says with what words): no job
// is offered then.
func (r *Runner) allGated(gated map[string]string) (string, bool) {
	if len(gated) == 0 {
		return "", false
	}
	words := ""
	for _, m := range r.head.set.Members {
		w, ok := gated[m]
		if !ok {
			return "", false
		}
		words = w
	}
	if words == "" {
		words = gated[r.cfg.MachineName]
	}
	return words, true
}

// clusterCandidate is a member's answer for one job.
type clusterCandidate struct {
	name  string
	view  domain.ClaimsView
	err   error
	gated string // a cluster job holds the member: not asked
}

// clusterAsk asks every member at once what the job doc would claim there; the gated ones (a
// cluster job holds them) are not asked and answer with the gate's words.
func (r *Runner) clusterAsk(ctx context.Context, doc []byte, gated map[string]string) []clusterCandidate {
	out := make([]clusterCandidate, len(r.head.set.Members))
	var wg sync.WaitGroup
	for i, m := range r.head.set.Members {
		if words, ok := gated[m]; ok {
			out[i] = clusterCandidate{name: m, gated: words}
			continue
		}
		wg.Go(func() {
			c, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			v, err := r.head.peers.MemberClaims(c, m, doc)
			out[i] = clusterCandidate{name: m, view: v, err: err}
		})
	}
	wg.Wait()
	return out
}

// clusterCandidates turns the members' answers into the ranking's candidates, leaving out
// those the job's selector does not match (by their labels in peers.list, the member's own
// winning).
func (r *Runner) clusterCandidates(asked []clusterCandidate, selector string) ([]domain.PlaceCandidate, []string) {
	cands, names, _ := r.clusterCandidatesGated(asked, selector)
	return cands, names
}

// clusterCandidatesGated is clusterCandidates that also says which matching members a cluster
// job holds ("m1 (held for cluster job cj)").
func (r *Runner) clusterCandidatesGated(asked []clusterCandidate, selector string) ([]domain.PlaceCandidate, []string, []string) {
	sel, _ := labels.Parse(selector) // checked at submit
	var cands []domain.PlaceCandidate
	var names, gated []string
	for _, a := range asked {
		if selector != "" {
			l := r.cfg.Workers.PeerLabels[a.name]
			if a.err == nil {
				l = labels.Merge(l, a.view.Labels)
			}
			if !sel.Matches(labels.Set(l)) {
				continue
			}
		}
		if a.gated != "" {
			gated = append(gated, a.name+" ("+a.gated+")")
			continue
		}
		c := domain.PlaceCandidate{Name: a.name, Err: a.err}
		if a.err == nil {
			v := a.view
			c.View = &v
		}
		var refusal *domain.PeerRefusal
		c.Refused = errors.As(a.err, &refusal)
		cands = append(cands, c)
		names = append(names, a.name)
	}
	return cands, names, gated
}

// clusterPlace offers one job of the cluster queue to the members that can start it now,
// best first, and records the placement of the first that takes it. When none does, the job
// stays in the queue and says why.
func (r *Runner) clusterPlace(work context.Context, j *domain.Job, gated map[string]string) {
	if j.CancelRequested {
		return
	}
	cr := j.Run.Cluster
	if cr == nil {
		cr = &domain.ClusterRun{}
	}
	if !r.clusterSettle(work, j, cr) {
		return
	}
	if j.Run.Cluster != nil && j.Run.Cluster.MemberJob != "" {
		return // adopted
	}
	n := cr.Placements + cr.Lost + 1
	id := domain.MemberJobID(j.ID, n)
	doc := j.Spec.Place.MemberDoc(id)
	cands, names, held := r.clusterCandidatesGated(r.clusterAsk(work, doc, gated), j.Spec.Place.Selector)
	if r.clusterRefusedByAll(work, j, cands) {
		return
	}
	// a job that has waited long is offered behind a member's pending jobs (no starvation)
	since := j.SubmittedAt
	if cr.Requeued != nil {
		since = *cr.Requeued
	}
	aged := r.head.set.AgedAfter > 0 && r.now().Sub(since) >= r.head.set.AgedAfter
	mode := domain.PlaceNow
	if aged {
		mode = domain.PlaceAged
	}
	ranked, why := domain.RankPlacement(cands, mode)
	why = append(why, held...)
	// a build placed again goes to another member when one can take it
	tried := map[string]bool{}
	for _, a := range cr.History {
		tried[a.Member] = true
	}
	sort.SliceStable(ranked, func(a, b int) bool { return !tried[names[ranked[a].Index]] && tried[names[ranked[b].Index]] })
	for _, c := range ranked {
		name := names[c.Index]
		if !c.FitsNow {
			why = append(why, name+" ("+c.Reason+")")
			continue
		}
		claim := cands[c.Index].View.Job
		a, err := r.head.peers.Admit(work, name, domain.AdmitRequest{Head: r.cfg.MachineName, HeadJob: j.ID, Job: doc, Claim: claim, Aged: aged})
		var refusal *domain.AdmitRefusal
		switch {
		case errors.As(err, &refusal):
			why = append(why, name+" (took another job first: "+refusal.Reason+")")
			continue
		case err != nil:
			// the answer was lost: the member may have taken it, so no other member is asked
			// until it says
			r.log.Warn("an admission's answer was lost; the member is asked whether it took the job before any other", "job", j.ID, "member", name, "error", errText(err))
			cr.Uncertain = &domain.UncertainAdmit{Member: name, MemberJob: id}
			j.Run.Cluster = cr
			if !r.clusterSettle(work, j, cr) || (j.Run.Cluster.MemberJob != "") {
				return
			}
			why = append(why, name+" (did not take it: "+strings.Join(strings.Fields(err.Error()), " ")+")")
			continue
		}
		r.clusterPlaced(work, j, name, a.Job, c.Reason, claim)
		return
	}
	if len(names) == 0 && len(held) == 0 {
		why = append(why, "no member matches "+j.Spec.Place.Selector)
	}
	text := "no member can start it now: " + strings.Join(why, "; ")
	if cr.Waiting != text {
		cr.Waiting = text
		j.Run.Cluster = cr
		_ = r.store.UpdateJob(work, j)
	}
	r.holds.set(j.ID, "waiting for a member: "+strings.Join(why, "; "), r.now())
}

// clusterSettle resolves a job's uncertain admission and its orphans before it is offered:
// it asks the member whether it holds a job this head placed for it (GET /v1/cluster/placed).
// A job found there is adopted. Not found, the job is free to place. With the member not
// answering, the job waits (false) and says so, until memberLostAfter asks went unanswered;
// the admission is then given up as an orphan, which the head cancels where it finds it later,
// and the job is placed with a new member job id. An orphan found on a member that answers
// while the job still waits is adopted too.
func (r *Runner) clusterSettle(work context.Context, j *domain.Job, cr *domain.ClusterRun) bool {
	j.Run.Cluster = cr
	held := func(member string) (*domain.PlacedJob, error) {
		c, cancel := context.WithTimeout(work, 10*time.Second)
		defer cancel()
		list, err := r.head.peers.Placed(c, member, r.cfg.MachineName)
		if err != nil {
			return nil, err
		}
		for _, pj := range list {
			if pj.PlacedBy.Job == j.ID && pj.State != domain.JobCancelled.String() {
				return &pj, nil
			}
		}
		return nil, nil
	}
	for i := 0; i < len(cr.Orphans); i++ {
		o := cr.Orphans[i]
		if pj, err := held(o.Member); err == nil && pj != nil {
			cr.Orphans = append(cr.Orphans[:i], cr.Orphans[i+1:]...)
			r.log.Info("an admission given up is found on its member and adopted", "job", j.ID, "member", o.Member, "member_job", pj.ID)
			r.clusterPlaced(work, j, o.Member, pj.ID, "its admission's answer was lost; found on "+o.Member, nil)
			return true
		}
	}
	u := cr.Uncertain
	if u == nil {
		return true
	}
	pj, err := held(u.Member)
	switch {
	case err == nil && pj != nil:
		cr.Uncertain = nil
		r.log.Info("an admission whose answer was lost is found on its member and adopted", "job", j.ID, "member", u.Member, "member_job", pj.ID)
		r.clusterPlaced(work, j, u.Member, pj.ID, "its admission's answer was lost; found on "+u.Member, nil)
		return true
	case err == nil:
		cr.Uncertain = nil // it did not take it
		_ = r.store.UpdateJob(work, j)
		return true
	}
	u.Misses++
	if u.Misses >= memberLostAfter {
		r.log.Warn("a member does not say whether it took a job; the admission is given up and the job placed again", "job", j.ID, "member", u.Member, "member_job", u.MemberJob)
		cr.Orphans = append(cr.Orphans, *u)
		cr.Uncertain, cr.Lost = nil, cr.Lost+1
		_ = r.store.UpdateJob(work, j)
		return true
	}
	why := fmt.Sprintf("%s may have taken it (its answer was lost) and does not answer (%d of %d asks): %s", u.Member, u.Misses, memberLostAfter, strings.Join(strings.Fields(err.Error()), " "))
	cr.Waiting = "no member is offered it now: " + why
	_ = r.store.UpdateJob(work, j)
	r.holds.set(j.ID, "waiting for a member: "+why, r.now())
	return false
}

// clusterCancelOrphans cancels, on their members, the admissions of a placed job that the head
// gave up (it placed the job elsewhere); an orphan stays listed until its member answers.
func (r *Runner) clusterCancelOrphans(work context.Context, j *domain.Job) {
	cr := j.Run.Cluster
	if cr == nil || len(cr.Orphans) == 0 {
		return
	}
	var left []domain.UncertainAdmit
	for _, o := range cr.Orphans {
		c, cancel := context.WithTimeout(work, 10*time.Second)
		err := r.head.peers.CancelPlaced(c, o.Member, r.cfg.MachineName, o.MemberJob)
		cancel()
		var refusal *domain.PeerRefusal
		if err != nil && !errors.Is(err, domain.ErrNotFound) && !(errors.As(err, &refusal) && refusal.Status == 404) {
			left = append(left, o)
			continue
		}
		r.log.Info("a placement given up is cancelled on its member", "job", j.ID, "member", o.Member, "member_job", o.MemberJob)
	}
	if len(left) != len(cr.Orphans) {
		cr.Orphans = left
		_ = r.store.UpdateJob(work, j)
	}
}

// clusterRefusedByAll fails a job of the cluster queue that every member that answers refuses
// (a member that does not answer has no say; with none answering the job waits): it is not
// valid anywhere now, say after a profile was removed, so it must not wait for ever. The
// members' reasons are its error detail. Until then a refusal is part of its hold text.
func (r *Runner) clusterRefusedByAll(work context.Context, j *domain.Job, cands []domain.PlaceCandidate) bool {
	var reasons []string
	for _, c := range cands {
		var refusal *domain.PeerRefusal
		switch {
		case c.Err == nil:
			return false // a member takes it
		case errors.As(c.Err, &refusal) && refusal.Status < 500:
			reasons = append(reasons, c.Name+": "+refusal.Message)
		}
	}
	if len(reasons) == 0 {
		return false // no member answers
	}
	now := time.Now().UTC()
	j.FinishedAt, j.Error = &now, domain.CodeInvalidJob
	j.Run.ErrorDetail = "every member that answers refuses the job: " + strings.Join(reasons, "; ")
	if err := r.store.UpdateJob(work, j); err != nil {
		r.log.Error("record a refused job", "job", j.ID, "error", errText(err))
		return true
	}
	if err := r.fsm.fire(work, j.ID, domain.TriggerFail); err != nil {
		r.log.Error("fail a refused job", "job", j.ID, "error", errText(err))
		return true
	}
	r.holds.clear(j.ID)
	r.log.Warn("every member that answers refuses a job to place; it fails", "job", j.ID, "members", len(reasons))
	r.notify(work, j.Spec.Notify.Topic, "job failed "+j.ID, map[string]any{"job": j.ID, "error": domain.CodeInvalidJob, "members": len(reasons)}, 4)
	r.changes.bump()
	r.sweepDependencies(work)
	return true
}

// clusterPlaced records that the member took the job.
func (r *Runner) clusterPlaced(work context.Context, j *domain.Job, member, memberJob, reason string, claim *domain.JobClaim) {
	now := time.Now().UTC()
	cr := j.Run.Cluster
	if cr == nil {
		cr = &domain.ClusterRun{}
	}
	if cr.Placements == 0 && claim != nil && j.Spec.Place.Lane == domain.LaneBuild {
		cr.Retries = claim.Retries
	}
	cr.Placements++
	cr.Member, cr.MemberJob, cr.Reason, cr.PlacedAt = member, memberJob, reason, &now
	cr.MemberState, cr.MemberError, cr.MemberStep, cr.StepsDone, cr.Steps = domain.JobPending.String(), "", "", 0, 0
	cr.Waiting, cr.Unknown, cr.Misses = "", false, 0
	j.Run.Cluster = cr
	if j.StartedAt == nil {
		j.StartedAt = &now
	}
	if err := r.store.UpdateJob(work, j); err != nil {
		r.log.Error("record a placement", "job", j.ID, "error", errText(err))
		return
	}
	r.holds.clear(j.ID)
	r.execs.placed(j, member, memberJob, now)
	if err := r.fsm.fire(work, j.ID, domain.TriggerStart); err != nil {
		r.log.Error("start a placed job", "job", j.ID, "error", errText(err))
		return
	}
	_ = r.fsm.fire(work, j.ID, domain.TriggerInstalled)
	r.log.Info("job placed", "job", j.ID, "member", member, "member_job", memberJob, "why", reason)
	r.notify(work, j.Spec.Notify.Topic, "job placed "+j.ID, map[string]any{"job": j.ID, "member": member, "member_job": memberJob,
		"lane": j.Spec.Place.Lane, "placement": cr.Placements}, 3)
	r.changes.bump()
}

// placeCheck is the check of a job a head takes into its cluster queue: the members that
// answer must not all refuse it (each checks it as a submit would). With no member answering
// it is taken; it waits until one can start it.
func (r *Runner) placeCheck(ctx context.Context, spec *domain.JobSpec) error {
	if r.head == nil {
		return &domain.ValidationError{Problems: []string{"place: this head has no line to its members"}}
	}
	cands, names := r.clusterCandidates(r.clusterAsk(ctx, spec.Place.MemberDoc(domain.MemberJobID("check", 1)), nil), spec.Place.Selector)
	if len(names) == 0 {
		return &domain.ValidationError{Problems: []string{"place.selector: no member of cluster.members matches " + spec.Place.Selector}}
	}
	var problems []string
	for _, c := range cands {
		var refusal *domain.PeerRefusal
		if c.Err == nil || !errors.As(c.Err, &refusal) || refusal.Status >= 500 {
			return nil // one member takes it, or cannot be asked now
		}
		problems = append(problems, fmt.Sprintf("%s: %s", c.Name, refusal.Message))
	}
	return &domain.ValidationError{Problems: append([]string{"every member refuses the job"}, problems...)}
}

// PlacedOn says where a head's placed job runs now: its member and the member's job; false for
// any other job, and for one that waits to be placed.
func (s *Service) PlacedOn(ctx context.Context, id string) (member, job string, ok bool) {
	if s.runner.head == nil {
		return "", "", false
	}
	j, err := s.store.GetJob(ctx, id)
	if err != nil || j.Spec.Place == nil || j.Run.Cluster == nil || j.Run.Cluster.MemberJob == "" {
		return "", "", false
	}
	return j.Run.Cluster.Member, j.Run.Cluster.MemberJob, true
}

// clusterLook reads every member's room for the head's page (GET /v1/claims).
func (r *Runner) clusterLook(ctx context.Context) {
	var wg sync.WaitGroup
	for _, m := range r.head.set.Members {
		wg.Go(func() {
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			v, err := r.head.peers.MemberClaims(c, m, nil)
			now := time.Now().UTC()
			st := domain.MemberStatus{Name: m, Up: err == nil, At: &now}
			if err != nil {
				st.Error = strings.Join(strings.Fields(err.Error()), " ")
			} else {
				st.Claims = &v
			}
			r.head.mu.Lock()
			r.head.members[m] = st
			r.head.mu.Unlock()
		})
	}
	wg.Wait()
}

// clusterState is the head's cluster for its queue answer.
func (s *Service) clusterState(ctx context.Context) *domain.ClusterState {
	h := s.runner.head
	if h == nil {
		return nil
	}
	st := &domain.ClusterState{Members: []domain.MemberStatus{}, Unplaced: []domain.ClusterEntry{}, Placed: []domain.ClusterEntry{}}
	h.mu.Lock()
	for _, m := range h.set.Members {
		cm, ok := h.members[m]
		if !ok {
			cm = domain.MemberStatus{Name: m}
		}
		st.Members = append(st.Members, cm)
	}
	h.mu.Unlock()
	entry := func(j *domain.Job) domain.ClusterEntry {
		e := domain.ClusterEntry{ID: j.ID, Owner: j.Owner, Priority: j.Priority, Lane: j.Spec.Place.Lane}
		if c := j.Run.Cluster; c != nil {
			e.Member, e.MemberJob, e.MemberState, e.MemberStep, e.Waiting, e.Placements = c.Member, c.MemberJob, c.MemberState, c.MemberStep, c.Waiting, c.Placements
			if c.Unknown {
				e.MemberState = "unknown"
			}
		}
		return e
	}
	if pending, err := s.store.PendingInOrder(ctx, domain.LaneCluster, ""); err == nil {
		for _, j := range pending {
			st.Unplaced = append(st.Unplaced, entry(j))
		}
	}
	for _, p := range s.EffectiveLinks(h.set.Links) {
		total := domain.PairRateOf(p)
		p.Total = &total
		st.Links = append(st.Links, p)
	}
	if cj := s.runner.clusterJobNow(ctx); cj != nil {
		st.Job = &domain.ClusterJobView{ID: cj.ID, Owner: cj.Owner, State: cj.State.String(), Hold: cj.Run.Hold}
	}
	if placed, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobInstalling, domain.JobRunning}, Lane: domain.LaneCluster, Limit: 100}); err == nil {
		for _, j := range placed {
			st.Placed = append(st.Placed, entry(j))
		}
	}
	return st
}

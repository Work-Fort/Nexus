package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A cluster job on the head (README, "Cluster: a head and members"): a job with
// place: {"cluster": true} needs every member. It waits in the head's main lane while the head
// (1) stops placing jobs on members (the drain gate), (2) asks every member for a hold, which
// each member takes once nothing runs on it any more, for at most cluster.drain_max_min, then
// (3) holds them all, each with the worker of the job's engine when it has one; (4) the job
// runs; (5) every hold is released, and placement goes on. The holds are leases (lease.go),
// renewed by the head's heartbeat; a member lost while the job runs fails the job as a lost
// peripheral fails a two-machine job. The record of the holds (domain.ClusterHold) is kept in
// the settings store under "cluster_hold:<job id>" and shown on the job by workerStore.

const keyHold = "cluster_hold:"

// holdBook keeps the records of the holds, one writer at a time.
type holdBook struct{ mu sync.Mutex }

func (r *Runner) holdOf(ctx context.Context, id string) *domain.ClusterHold {
	raw, ok, err := r.store.GetSetting(ctx, keyHold+id)
	if err != nil || !ok {
		return nil
	}
	var h domain.ClusterHold
	if json.Unmarshal([]byte(raw), &h) != nil {
		return nil
	}
	return &h
}

// modHold changes a cluster job's record of its holds: fn gets the record (a new one when there
// is none) and says whether to save it.
func (r *Runner) modHold(ctx context.Context, id string, fn func(*domain.ClusterHold) bool) *domain.ClusterHold {
	r.holdBook.mu.Lock()
	defer r.holdBook.mu.Unlock()
	h := r.holdOf(ctx, id)
	if h == nil {
		h = &domain.ClusterHold{}
	}
	if fn(h) {
		b, _ := json.Marshal(h)
		if err := r.store.SetSetting(ctx, keyHold+id, string(b)); err != nil {
			r.log.Error("the record of a cluster job's holds could not be saved", "job", id, "error", errText(err))
		}
		r.changes.bump()
	}
	return h
}

// holdMembers are the members a cluster job holds: every member but this machine, which runs
// the job in its own main lane; with place.machines, the members best linked to the head among
// those that answer (domain.ChooseClusterMembers). waiting says why there is no such set now.
func (r *Runner) holdMembers(j *domain.Job) (members []string, reason, waiting string) {
	var all []string
	for _, m := range r.head.set.Members {
		if m != r.cfg.MachineName {
			all = append(all, m)
		}
	}
	links := r.clusterLinks()
	rdmaCoupled := slices.Contains(j.Spec.DeviceClasses, rootdomain.DeviceClassRDMA)
	if j.Spec.ClusterMachines == 0 {
		if rdmaCoupled && len(links) > 0 {
			// every member is needed: wait while any of them has no healthy RDMA link to the head
			var why []string
			for _, m := range all {
				if _, ok := domain.BestRDMALink(links, r.cfg.MachineName, m); !ok {
					why = append(why, m+" has no active RDMA link to "+r.cfg.MachineName)
				}
			}
			if len(why) > 0 {
				return nil, "", strings.Join(why, "; ")
			}
		}
		return all, "", ""
	}
	cands := make([]domain.MemberCandidate, 0, len(all))
	r.head.mu.Lock()
	for _, m := range all {
		st, seen := r.head.members[m]
		c := domain.MemberCandidate{Name: m, Up: st.Up, Why: st.Error}
		if !seen {
			c.Why = "not looked at yet"
		}
		cands = append(cands, c)
	}
	r.head.mu.Unlock()
	choose := domain.ChooseClusterMembers
	if rdmaCoupled {
		choose = domain.ChooseRDMAClusterMembers
	}
	pick, waiting := choose(r.cfg.MachineName, cands, links, j.Spec.ClusterMachines)
	return pick.Members, pick.Reason, waiting
}

// gated is what a cluster job keeps from placement while it drains or holds: the head and the
// members it holds, each with the words its jobs to place say. A job that waits for its set of
// members gates nothing.
func (r *Runner) gated(ctx context.Context, cj *domain.Job) map[string]string {
	h := r.holdOf(ctx, cj.ID)
	if h == nil || h.Phase == domain.HoldWaiting {
		return nil
	}
	words := gateWords(cj)
	out := map[string]string{r.cfg.MachineName: words}
	for _, m := range h.Members {
		out[m.Member] = words
	}
	return out
}

// needsHolds reports whether a pending cluster job waits for its holds.
func needsHolds(j *domain.Job) bool {
	return j.Spec.ClusterJob && (j.Run.Hold == nil || j.Run.Hold.Phase != domain.HoldHeld)
}

// clusterJobNow is the head's cluster job that drains or holds the members now: the active one,
// else the first pending one in the queue's order; nil for none.
//
// It reads the main lane in one query. Two queries (the active jobs, then the pending ones) leave
// a window: a cluster job that starts between them (pending to installing) is in neither, the
// gate lifts for that pass and placement puts a job on a member the cluster job holds. One
// SELECT sees each job in exactly one state; ListJobs puts the active jobs first and the pending
// ones in the queue's order, so a page holds every active job, and a later page is read only
// when the first has no cluster job.
func (r *Runner) clusterJobNow(ctx context.Context) *domain.Job {
	if r.head == nil {
		return nil
	}
	const page = 500
	f := domain.JobFilter{Lane: domain.LaneMain, Limit: page, States: []domain.JobState{domain.JobPending,
		domain.JobInstalling, domain.JobRunning, domain.JobCollecting, domain.JobRestoring}}
	for {
		jobs, _, err := r.store.ListJobs(ctx, f)
		if err != nil {
			return nil
		}
		for _, j := range jobs {
			if j.Spec.ClusterJob && (j.State != domain.JobPending || !j.CancelRequested) {
				return j
			}
		}
		if len(jobs) < page {
			return nil
		}
		f.Offset += page
	}
}

// gateWords is what the jobs to place say while a cluster job drains or holds the members.
func gateWords(j *domain.Job) string {
	if j.State == domain.JobPending && needsHolds(j) {
		return "draining for cluster job " + j.ID
	}
	return "held for cluster job " + j.ID
}

// clusterHolds is the cluster loop's turn for the cluster jobs: the one that drains or runs is
// followed (its holds asked for, renewed, granted, timed out or lost), and the holds of cluster
// jobs that ended are released. It returns the job that gates placement now, if any.
func (r *Runner) clusterHolds(work context.Context) *domain.Job {
	if r.wk == nil {
		return nil // no peers: no cluster job can be held (its submit is refused)
	}
	r.clusterHoldsEnded(work)
	j := r.clusterJobNow(work)
	if j == nil {
		return nil
	}
	if j.State == domain.JobPending {
		r.holdDrain(work, j)
	} else {
		r.holdFollow(work, j, false)
	}
	if fresh, err := r.store.GetJob(work, j.ID); err == nil {
		if fresh.State.Terminal() {
			r.holdRelease(work, fresh)
			return nil
		}
		return fresh
	}
	return j
}

// holdDrain moves a pending cluster job's drain on: the holds are asked for, then followed until
// every member holds for it, or the drain lasts past drain_max_min.
func (r *Runner) holdDrain(work context.Context, j *domain.Job) {
	h := r.holdOf(work, j.ID)
	if h == nil || h.RequestedAt == nil {
		now := time.Now().UTC()
		members, reason, waiting := r.holdMembers(j)
		if waiting != "" {
			// no set of members with links to the head answers: nothing is drained meanwhile
			r.modHold(work, j.ID, func(h *domain.ClusterHold) bool {
				if h.Phase == domain.HoldWaiting && h.Waiting == waiting {
					return false
				}
				if h.Phase != domain.HoldWaiting {
					r.log.Info("a cluster job waits for members with links to the head", "job", j.ID, "why", waiting)
				}
				*h = domain.ClusterHold{Phase: domain.HoldWaiting, Waiting: waiting, Members: []domain.MemberHold{}}
				return true
			})
			r.holds.set(j.ID, "waiting for members: "+waiting, r.now())
			return
		}
		r.holds.clear(j.ID)
		h = r.modHold(work, j.ID, func(h *domain.ClusterHold) bool {
			*h = domain.ClusterHold{Phase: domain.HoldDraining, RequestedAt: &now, Reason: reason, Members: []domain.MemberHold{}}
			for _, m := range members {
				h.Members = append(h.Members, domain.MemberHold{Member: m, State: domain.WorkerWaiting, Waiting: "asking"})
			}
			return true
		})
		r.log.Info("a cluster job drains the members", "job", j.ID, "members", len(members), "why", reason)
		r.notify(work, j.Spec.Notify.Topic, "cluster job draining "+j.ID, map[string]any{"job": j.ID, "members": len(members)}, 3)
	}
	if h.Phase == domain.HoldHeld {
		return
	}
	r.holdFollow(work, j, true)
	h = r.holdOf(work, j.ID)
	if h == nil || h.Phase != domain.HoldDraining {
		return
	}
	if h.AllGranted() || len(h.Members) == 0 {
		now := time.Now().UTC()
		r.modHold(work, j.ID, func(h *domain.ClusterHold) bool { h.Phase, h.AcquiredAt = domain.HoldHeld, &now; return true })
		r.log.Info("every member holds for the cluster job", "job", j.ID)
		r.wake()
		return
	}
	if r.head.set.DrainMax > 0 && r.now().Sub(*h.RequestedAt) > r.head.set.DrainMax {
		var waits []string
		for _, m := range h.Members {
			if m.State != domain.WorkerGranted {
				waits = append(waits, m.Member+" ("+m.Waiting+")")
			}
		}
		r.holdFailPending(work, j, domain.CodeDrainTimeout, "the members did not drain in "+r.head.set.DrainMax.String()+": "+strings.Join(waits, "; "))
	}
}

// holdRequest asks one member for its hold.
func (r *Runner) holdRequest(ctx context.Context, j *domain.Job, member string) (domain.LeaseStatus, string, error) {
	var link *domain.WorkerLink
	if set := r.policy().Engine(j.Spec.Server.Engine); set != nil && set.Worker != nil && j.Spec.Server.Worker != nil {
		link = set.Worker
	}
	ttlS := int(r.cfg.Workers.ttl() / time.Second)
	if ttlS < int(domain.MinLeaseTTL/time.Second) {
		ttlS = 0
	}
	id := domain.HoldLeaseID(j.ID)
	doc, err := domain.HoldDocWithOptions(link, j.Spec.Server.Worker, id, "lease-"+r.wk.machinePart(), r.wk.holder(j.ID), ttlS, r.head.set.PreemptBuilds, r.head.set.EvictContainers, "")
	if err != nil {
		return domain.LeaseStatus{}, id, err
	}
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	st, err := r.wk.peers.RequestLease(c, member, doc)
	return st, id, err
}

// holdFollow looks at each member's hold: it asks for the ones not asked yet (pending), renews
// and reads the others, and settles a hold that ended or a member that stopped answering.
func (r *Runner) holdFollow(work context.Context, j *domain.Job, pending bool) {
	h := r.holdOf(work, j.ID)
	if h == nil || h.Phase == domain.HoldReleased || h.Phase == domain.HoldFailed || h.ReleasedAt != nil {
		return // released (the head's own doing) or over: its end is not news
	}
	type look struct {
		st   domain.LeaseStatus
		id   string
		err  error
		asks bool
	}
	looks := make([]look, len(h.Members))
	var wg sync.WaitGroup
	for i, m := range h.Members {
		wg.Go(func() {
			if m.Lease == "" {
				if !pending {
					return
				}
				st, id, err := r.holdRequest(work, j, m.Member)
				looks[i] = look{st: st, id: id, err: err, asks: true}
				return
			}
			c, cancel := context.WithTimeout(work, 10*time.Second)
			defer cancel()
			st, err := r.wk.peers.Heartbeat(c, m.Member, m.Lease)
			looks[i] = look{st: st, id: m.Lease, err: err}
		})
	}
	wg.Wait()
	now := time.Now().UTC()
	var lostCode, lostDetail string
	r.modHold(work, j.ID, func(h *domain.ClusterHold) bool {
		for i := range h.Members {
			m, l := &h.Members[i], looks[i]
			if l.id == "" {
				continue
			}
			switch {
			case l.asks && l.err == nil:
				m.Lease, m.Unreachable, m.RenewedAt = l.id, nil, &now
				m.Waiting = holdWaitWords(l.st)
			case l.err != nil && (errors.Is(l.err, domain.ErrPeerRefused) || errors.Is(l.err, domain.ErrNotFound)):
				m.State, m.Error, m.Detail = domain.WorkerFailed, domain.CodeWorkerRefused, errText(l.err)
				if errors.Is(l.err, domain.ErrNotFound) {
					m.Error, m.Detail = domain.CodeWorkerFailed, "the member has no hold "+l.id
				}
				lostCode, lostDetail = m.Error, m.Member+": "+m.Detail
			case l.err != nil:
				if m.Unreachable == nil {
					m.Unreachable = &now
				}
				m.Waiting = "the member's daemon does not answer"
				limit := r.cfg.Workers.retryWindow()
				if !pending {
					limit = r.cfg.Workers.ttl()
				}
				if now.Sub(*m.Unreachable) > limit {
					m.State, m.Error, m.Detail = domain.WorkerFailed, domain.CodeWorkerUnavailable, "the member's daemon did not answer for "+now.Sub(*m.Unreachable).Round(time.Second).String()
					lostCode, lostDetail = m.Error, m.Member+": "+m.Detail
				}
			case l.st.Ended():
				code, detail := endedCode(l.st)
				m.State, m.Error, m.Detail, m.Final = domain.WorkerFailed, code, detail, l.st.Final
				lostCode, lostDetail = code, m.Member+": "+detail
			default:
				m.Unreachable, m.RenewedAt = nil, &now
				if l.st.Evicted != "" {
					m.Evicted = l.st.Evicted
				}
				if l.st.State == domain.JobRunning.String() && l.st.WorkerUp {
					if m.State != domain.WorkerGranted {
						r.log.Info("a member holds for the cluster job", "job", j.ID, "member", m.Member)
					}
					m.State, m.Waiting = domain.WorkerGranted, ""
				} else {
					m.Waiting = holdWaitWords(l.st)
				}
			}
		}
		return true
	})
	if lostCode == "" {
		return
	}
	if pending {
		r.holdFailPending(work, j, lostCode, lostDetail)
		return
	}
	r.log.Warn("a member's hold is gone while the cluster job runs", "job", j.ID, "error", lostCode, "detail", lostDetail)
	r.modHold(work, j.ID, func(h *domain.ClusterHold) bool {
		h.Phase, h.Error, h.Detail = domain.HoldFailed, lostCode, lostDetail
		return true
	})
	if err := r.store.RequestCancel(work, j.ID); err == nil {
		r.cancel(j.ID)
		r.wake()
	}
}

// holdWaitWords is where a member's hold stands while it is not granted.
func holdWaitWords(st domain.LeaseStatus) string {
	switch {
	case st.State == domain.JobPending.String() && st.Waiting != "":
		return st.Waiting
	case st.State == domain.JobPending.String():
		return "next"
	}
	return "starting"
}

// holdFailPending ends a cluster job that never started (its drain timed out, or a member
// refused or was lost); every hold is released.
func (r *Runner) holdFailPending(work context.Context, j *domain.Job, code, detail string) {
	fresh, err := r.store.GetJob(work, j.ID)
	if err != nil || fresh.State != domain.JobPending {
		return
	}
	now := time.Now().UTC()
	fresh.FinishedAt, fresh.Error, fresh.Run.ErrorDetail = &now, code, detail
	_ = r.store.UpdateJob(work, fresh)
	if err := r.fsm.fire(work, j.ID, domain.TriggerFail); err != nil {
		return
	}
	r.modHold(work, j.ID, func(h *domain.ClusterHold) bool {
		h.Phase, h.Error, h.Detail = domain.HoldFailed, code, detail
		return true
	})
	r.log.Info("job finished", "job", j.ID, "state", "failed", "error", code)
	r.rec.JobFinished(domain.JobFailed.String())
	r.notify(work, fresh.Spec.Notify.Topic, "job failed "+j.ID, map[string]any{"job": j.ID, "state": "failed", "error": code}, 4)
	r.holdRelease(work, fresh)
	r.sweepDependencies(work)
	r.head.poke()
}

// holdRelease releases every hold of a cluster job that is over and records how each ended.
func (r *Runner) holdRelease(work context.Context, j *domain.Job) {
	h := r.holdOf(work, j.ID)
	if h == nil || h.Over() {
		return
	}
	began := time.Now().UTC()
	r.modHold(work, j.ID, func(h *domain.ClusterHold) bool {
		if h.ReleasedAt == nil {
			h.ReleasedAt = &began // the release begins: a hold's end is no longer news
		}
		return true
	})
	type end struct {
		st    domain.LeaseStatus
		err   error
		tried bool
	}
	ends := make([]end, len(h.Members))
	var wg sync.WaitGroup
	for i, m := range h.Members {
		if m.Lease == "" || m.State == domain.WorkerReleased || m.State == domain.WorkerFailed && m.Final != nil {
			continue
		}
		wg.Go(func() {
			deadline := time.Now().Add(r.cfg.Workers.releaseWait())
			for {
				c, cancel := context.WithTimeout(work, 10*time.Second)
				err := r.wk.peers.Release(c, m.Member, m.Lease)
				var st domain.LeaseStatus
				if err == nil {
					st, err = r.wk.peers.Lease(c, m.Member, m.Lease)
				}
				cancel()
				if errors.Is(err, domain.ErrNotFound) || err == nil && st.Ended() || time.Now().After(deadline) || work.Err() != nil {
					ends[i] = end{st: st, err: err, tried: true}
					return
				}
				select {
				case <-time.After(250 * time.Millisecond):
				case <-work.Done():
				}
			}
		})
	}
	wg.Wait()
	now := time.Now().UTC()
	r.modHold(work, j.ID, func(h *domain.ClusterHold) bool {
		for i := range h.Members {
			m, e := &h.Members[i], ends[i]
			switch {
			case m.Lease == "":
				m.State = domain.WorkerReleased // never asked for: nothing to release
			case errors.Is(e.err, domain.ErrNotFound):
				if m.State != domain.WorkerFailed {
					m.State = domain.WorkerReleased
				}
				if m.Final == nil {
					m.Final = &domain.WorkerFinal{State: "unknown"}
				}
			case e.err == nil && e.st.Ended():
				if m.State != domain.WorkerFailed {
					m.State = domain.WorkerReleased
				}
				m.Final = e.st.Final
			case e.tried && e.err != nil:
				// the member does not answer: it ends the hold itself when no heartbeat comes
				m.State, m.Final = domain.WorkerFailed, &domain.WorkerFinal{State: "unknown"}
				if m.Error == "" {
					m.Error, m.Detail = domain.CodeWorkerUnavailable, "released while the member's daemon did not answer: it ends the hold after its time-to-live"
				}
			}
		}
		if h.Over() && h.Phase != domain.HoldFailed {
			h.Phase, h.ReleasedAt = domain.HoldReleased, &now
		}
		return true
	})
	if h := r.holdOf(work, j.ID); h != nil && h.Over() {
		r.log.Info("the cluster job's holds are released", "job", j.ID)
		r.head.poke()
	}
}

// clusterHoldsEnded releases the holds of cluster jobs that ended and still hold a member (the
// member was away, or the daemon stopped meanwhile).
func (r *Runner) clusterHoldsEnded(work context.Context) {
	jobs, _, err := r.store.ListJobs(work, domain.JobFilter{Lane: domain.LaneMain, Limit: 50,
		States: []domain.JobState{domain.JobDone, domain.JobFailed, domain.JobCancelled}})
	if err != nil {
		return
	}
	for _, j := range jobs {
		if j.Spec.ClusterJob {
			if h := r.holdOf(work, j.ID); h != nil && !h.Over() {
				r.holdRelease(work, j)
			}
		}
	}
}

// heldClusterJob returns the pending cluster job every member holds for: it takes the head's
// main lane at this boundary, ahead of the queue's jobs.
func (r *Runner) heldClusterJob(ctx context.Context, key string, rv *domain.Reservation) *domain.Job {
	if r.head == nil {
		return nil
	}
	jobs, err := r.store.PendingInOrder(ctx, domain.LaneMain, key)
	if err != nil {
		return nil
	}
	for _, j := range jobs {
		if j.Spec.ClusterJob && !needsHolds(j) && (rv == nil || j.Owner == rv.Owner) && !r.startBlocked(ctx, j) {
			return j
		}
	}
	return nil
}

// clusterWorkers is, for a cluster job whose engine has a worker, the workers' addresses for the
// engine's flag, comma-separated: each member's link address with its worker port (peers.list
// worker_port, else the engine's worker.port), each looked at until its port opens.
func (r *Runner) clusterWorkers(ctx, work context.Context, job *domain.Job, set *domain.EngineSettings) (string, error) {
	h := r.holdOf(work, job.ID)
	if h == nil || h.Phase != domain.HoldHeld || r.probe == nil {
		code := domain.CodeWorkerExited
		if h != nil && h.Error != "" {
			code = h.Error
		}
		return "", &domain.JobFailure{Code: code}
	}
	var addrs, vias []string
	links := r.clusterLinks()
	bestLink := domain.BestLink
	rdmaCoupled := slices.Contains(job.Spec.DeviceClasses, rootdomain.DeviceClassRDMA) && len(links) > 0
	if rdmaCoupled {
		bestLink = domain.BestRDMALink
	}
	for _, m := range h.Members {
		// the member's address on its best link to the head (cluster.links), else its
		// peers.list link
		link, via := r.cfg.Workers.Links[m.Member], ""
		if best, ok := bestLink(links, r.cfg.MachineName, m.Member); ok {
			link, via = best.Address, best.Describe()
		} else if rdmaCoupled {
			// RDMA-coupled work never falls back to a LAN or TCP-only address
			job.Run.ErrorDetail = "cluster.links has no active RDMA link from " + r.cfg.MachineName + " to " + m.Member
			return "", &domain.JobFailure{Code: domain.CodeWorkerLink}
		}
		vias = append(vias, via)
		if link == "" {
			job.Run.ErrorDetail = "peers.list " + m.Member + " has no link address, and cluster.links no link from " + r.cfg.MachineName
			return "", &domain.JobFailure{Code: domain.CodeWorkerLink}
		}
		port := set.Worker.Port
		if p := r.cfg.Workers.WorkerPorts[m.Member]; p > 0 {
			port = p
		}
		addr := net.JoinHostPort(link, strconv.Itoa(port))
		deadline := time.Now().Add(r.cfg.Workers.linkTimeout())
		for {
			c, cancel := context.WithTimeout(work, 3*time.Second)
			ok := r.probe.TCPOpen(c, addr)
			cancel()
			if ok {
				break
			}
			if fresh, err := r.store.GetJob(work, job.ID); err == nil && fresh.CancelRequested {
				return "", &domain.JobFailure{Code: domain.CodeCancelled}
			}
			if !time.Now().Before(deadline) {
				job.Run.ErrorDetail = fmt.Sprintf("the worker's port on %s did not open at %s within %s", m.Member, addr, r.cfg.Workers.linkTimeout())
				return "", &domain.JobFailure{Code: domain.CodeWorkerLink}
			}
			select {
			case <-time.After(min(r.cfg.HealthPoll, time.Second)):
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		addrs = append(addrs, addr)
	}
	r.modHold(work, job.ID, func(h *domain.ClusterHold) bool {
		for i := range h.Members {
			if i < len(addrs) {
				h.Members[i].Address, h.Members[i].Link = addrs[i], vias[i]
			}
		}
		return true
	})
	return strings.Join(addrs, ","), nil
}

// holdVerdict makes the cancel the cluster loop asked for (a member's hold is gone) a failure
// with the hold's code.
func (r *Runner) holdVerdict(work context.Context, job *domain.Job, final domain.JobState, code string) (domain.JobState, string) {
	if !job.Spec.ClusterJob || final != domain.JobCancelled {
		return final, code
	}
	if h := r.holdOf(work, job.ID); h != nil && h.Phase == domain.HoldFailed && h.Error != "" {
		if job.Run.ErrorDetail == "" {
			job.Run.ErrorDetail = h.Detail
		}
		return domain.JobFailed, h.Error
	}
	return final, code
}

// releaseHoldsEarly releases a cluster job's holds as soon as its work is over, as
// releaseLeaseEarly does a lease; the function it returns waits for that.
func (r *Runner) releaseHoldsEarly(work context.Context, job *domain.Job) func() {
	if !job.Spec.ClusterJob || r.head == nil || r.wk == nil {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.holdRelease(work, job)
	}()
	return func() { <-done }
}

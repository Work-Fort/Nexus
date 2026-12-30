package service

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The peripheral's side of a job that runs on two machines (README, "A job on two machines").
//
// A lease is a job of this machine's own queue: its server is a worker engine (role worker),
// it has no steps, and it ends when the head releases it, when the head stops renewing it
// (a heartbeat every few seconds; none for the lease's ttl ends it) or when the worker dies.
// Because it is a job, everything a job gets is the lease's: the main lane (a job that
// runs is never joined by another), the ledger interval (kind "worker"), the engine's
// verified stop and sweep, the journal capture, the energy readings, the takeover after a
// restart. What is special: a pending lease is taken at the next job boundary ahead of the
// queue's jobs (a reservation of another owner still goes first), a pending lease nobody
// renews is dropped, and a worker engine is never started for anything else.

// leaseBeats holds the time of the last heartbeat of each lease and whether its worker
// answered at the last look. It is shared between the API's calls and the runner.
type leaseBeats struct {
	mu   sync.Mutex
	beat map[string]time.Time
	up   map[string]bool
}

func (b *leaseBeats) set(id string, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.beat == nil {
		b.beat = map[string]time.Time{}
	}
	b.beat[id] = at
}

func (b *leaseBeats) last(id string) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.beat[id]
}

func (b *leaseBeats) setUp(id string, up bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.up == nil {
		b.up = map[string]bool{}
	}
	b.up[id] = up
}

func (b *leaseBeats) isUp(id string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.up[id]
}

func (b *leaseBeats) forget(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.beat, id)
	delete(b.up, id)
}

// leaseTTL is how long a silence the lease tolerates.
func (r *Runner) leaseTTL(job *domain.Job) time.Duration {
	if l := job.Spec.Lease; l != nil && l.TTLS > 0 {
		return time.Duration(l.TTLS) * time.Second
	}
	if r.cfg.Workers.LeaseTTL > 0 {
		return r.cfg.Workers.LeaseTTL
	}
	return domain.DefaultLeaseTTL
}

// leaseSeen is when the lease last had a sign of its head: the last heartbeat, else since.
func (r *Runner) leaseSeen(job *domain.Job, since time.Time) time.Time {
	if t := r.beats.last(job.ID); t.After(since) {
		return t
	}
	return since
}

// engineUp reports whether an engine answers: TCP-checked engines dial their health port,
// workers and host-networked engines probe 127.0.0.1:<health_port>, and standard bridged
// engines ask the configured server client at HealthPath.
func (r *Runner) engineUp(ctx context.Context, set *domain.EngineSettings) bool {
	if set.UsesTCPHealth() {
		if r.probe == nil {
			return false
		}
		addr := net.JoinHostPort(r.probeHost(), strconv.Itoa(set.EffectiveHealthPort()))
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return r.probe.TCPOpen(c, addr)
	}
	if set.IsWorker() || (set.UsesHostNetwork() && r.probe != nil) {
		if r.probe == nil {
			return false
		}
		addr := net.JoinHostPort(r.probeHost(), strconv.Itoa(set.EffectiveHealthPort()))
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return r.probe.HTTPOK(c, "http://"+addr+set.HealthPath)
	}
	return r.srv.HealthyAt(ctx, set.HealthPath)
}

// probeHost is the host of this machine's engines: the one of the model server's address.
func (r *Runner) probeHost() string {
	if u, err := url.Parse(r.policy().ServerBaseURL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "127.0.0.1"
}

// pendingLease returns the pending lease to take next, or nil: the oldest one that the
// reservation (if any) lets by. A lease whose head has not been heard of for its ttl is
// dropped on the way: nobody waits for it.
func (r *Runner) pendingLease(ctx context.Context, key string, rv *domain.Reservation) *domain.Job {
	jobs, err := r.store.PendingInOrder(ctx, domain.LaneMain, key)
	if err != nil {
		return nil
	}
	var first *domain.Job
	for _, j := range jobs {
		if j.Spec.Lease == nil {
			continue
		}
		if r.leaseSeen(j, j.SubmittedAt).Add(r.leaseTTL(j)).Before(time.Now()) {
			r.dropLease(ctx, j, domain.CodeLeaseExpired)
			continue
		}
		if rv != nil && j.Owner != rv.Owner {
			continue
		}
		if r.leaseDeferred(ctx, j) {
			continue
		}
		if isHold(j) && len(r.drainWaits(ctx, j)) > 0 {
			if r.preempt != nil {
				r.preempt(ctx, j) // a build that was between steps when the hold came is paused now
			}
			continue // a cluster job's hold is taken once nothing runs here (the drain)
		}
		if first == nil || j.SubmittedAt.Before(first.SubmittedAt) {
			first = j
		}
	}
	return first
}

// holderMachine is the machine part of a lease's holder ("machine/job").
func holderMachine(holder string) string {
	m, _, _ := strings.Cut(holder, "/")
	return m
}

// deferralMemo keeps the verdict of leaseDeferred for a second, so that the several looks of one
// pass of the runner (and the status the peer asks for) cost one look at the peer, not many.
type deferralMemo struct {
	mu sync.Mutex
	m  map[string]deferral
}

type deferral struct {
	at time.Time
	v  bool
}

func (d *deferralMemo) get(id string) (v, fresh bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.m[id]
	return e.v, ok && time.Since(e.at) < time.Second
}

func (d *deferralMemo) set(id string, v bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[string]deferral{}
	}
	d.m[id] = deferral{time.Now(), v}
}

// leaseDeferred says whether a pending lease waits for this machine's own two-machine jobs. With
// both roles on both machines, two leases that take the two lanes at the same time would each
// hold the lane that the other machine's job needs, and neither job could start. Two rules, both
// for a machine that has a two-machine job of its own in line:
//
//   - it does not take a lease that arrived after its own job asked for its worker; the request
//     made first goes first, so a stream of jobs of one machine does not keep the other's lease
//     waiting past the job that asked first. When the two requests are within a few seconds of each
//     other, the machine whose name sorts first defers and the other takes the lease at once. The
//     comparison is made on each machine's own clock, and the order of the names is the same on
//     both, so exactly one of them defers;
//   - it does not take any lease while its own job's lease is already taken on the peer: that
//     job is about to run, and its lane must be free for it.
func (r *Runner) leaseDeferred(ctx context.Context, lease *domain.Job) bool {
	if r.wk == nil || lease.Spec.Lease == nil {
		return false
	}
	if v, fresh := r.deferrals.get(lease.ID); fresh {
		return v
	}
	v := r.wk.deferLease(ctx, lease)
	r.deferrals.set(lease.ID, v)
	return v
}

// leaseWasDeferred is the last verdict, for the status the peer reads: no look at the peer.
func (r *Runner) leaseWasDeferred(lease *domain.Job) bool {
	v, _ := r.deferrals.get(lease.ID)
	return v
}

// leaseTieMargin is the time within which two requests count as made at the same moment, so
// that the names of the machines break the tie.
const leaseTieMargin = 3 * time.Second

// leaseTieBound is how long a stall is waited out. Each machine measures the gap between the two
// requests with its own latency, so at a gap near the margin both could defer, and each would
// wait for the other. When the lease and this machine's own request have both waited longer than
// this, both sides are stuck, and only the names decide: they are asymmetric, so exactly one of the
// two machines defers and the stall ends. A job of this machine that asked recently (a stream of
// new jobs) never counts as stuck, so a stream cannot keep an older lease of the peer waiting.
const leaseTieBound = time.Minute

// deferByRule is the rule on one machine's side: d is the arrival of the lease minus the time its
// own job asked for its worker (positive: the job asked first), leaseAge is how long the lease
// waits, jobAge how long the job's request waits, byName whether this machine's name sorts before
// the holder's.
func deferByRule(byName bool, d, leaseAge, jobAge time.Duration) bool {
	if leaseAge > leaseTieBound && jobAge > leaseTieBound {
		return byName
	}
	return d > leaseTieMargin || byName && d >= -leaseTieMargin
}

func (w *workers) deferLease(ctx context.Context, lease *domain.Job) bool {
	heads := w.r.headJobsInLine(ctx)
	if len(heads) == 0 {
		return false
	}
	byName := w.machinePart() < holderMachine(lease.Spec.Lease.Holder)
	now := time.Now()
	for _, j := range heads {
		wr := w.load(ctx, j.ID)
		asked := now // a job that has not asked yet asks at once
		if wr != nil && wr.Lease != "" && !workerOver(wr) {
			if wr.State == domain.WorkerGranted {
				return true
			}
			// asked for, and the record may not know yet that the peer has the worker up
			c, cancel := context.WithTimeout(ctx, 3*time.Second)
			st, err := w.peers.Lease(c, wr.Peer, wr.Lease)
			cancel()
			if err == nil && st.State != domain.JobPending.String() && !st.Ended() {
				return true
			}
		}
		if wr != nil && wr.RequestedAt != nil && !(wr.Lease != "" && workerOver(wr)) {
			asked = *wr.RequestedAt
		}
		// the request that was made first goes first; at the same moment the name decides
		if deferByRule(byName, lease.SubmittedAt.Sub(asked), now.Sub(lease.SubmittedAt), now.Sub(asked)) {
			return true
		}
	}
	return false
}

// headJobsInLine returns the jobs of this machine that wait for a worker on a peer: pending, or
// paused with the server yielded and asked to resume. The queue being paused or halted means none
// is in line.
func (r *Runner) headJobsInLine(ctx context.Context) []*domain.Job {
	if r.queueHeld(ctx) {
		return nil
	}
	pending, err := r.store.PendingInOrder(ctx, domain.LaneMain, "")
	if err != nil {
		return nil
	}
	if paused, _, err := r.store.ListJobs(ctx, domain.JobFilter{Lane: domain.LaneMain, Limit: 50, States: []domain.JobState{domain.JobPaused}}); err == nil {
		for _, j := range paused {
			if _, want, _ := r.store.GetSetting(ctx, keyJobResume+j.ID); want && yieldedPause(j) && !j.CancelRequested {
				pending = append(pending, j)
			}
		}
	}
	var heads []*domain.Job
	for _, j := range pending {
		if singleWorker(j) && j.Spec.Lease == nil {
			heads = append(heads, j)
		}
	}
	return heads
}

// dropLease ends a pending lease whose head is gone.
func (r *Runner) dropLease(ctx context.Context, job *domain.Job, code string) {
	if err := r.fsm.fire(ctx, job.ID, domain.TriggerCancel); err != nil {
		return // the runner took it, or the head cancelled it
	}
	now := time.Now().UTC()
	if fresh, err := r.store.GetJob(ctx, job.ID); err == nil {
		fresh.FinishedAt, fresh.Error = &now, code
		_ = r.store.UpdateJob(ctx, fresh)
		r.events.finishedLate(ctx, fresh)
	}
	r.beats.forget(job.ID)
	r.log.Info("a lease was dropped before it started: its head stopped renewing it", "job", job.ID, "holder", job.Spec.Lease.Holder)
	r.changes.bump()
}

// leaseRelease is the key that marks a lease as released by its head (as opposed to
// cancelled by a person on this machine).
const keyLeaseReleased = "lease_released:"

// runLease runs a lease: the worker is installed and health-checked, and the lane is held
// until the lease ends. It follows runJobBody's rules for the parts they share.
func (r *Runner) runLease(ctx, work context.Context, job *domain.Job, resumed bool) error {
	defer r.setCurrent("", "", "")
	defer r.beats.forget(job.ID)
	r.resv.jobStarted(work, job)
	if !resumed {
		now := r.now().UTC()
		job.StartedAt, job.Error, job.FinishedAt = &now, "", nil
		job.Run = domain.RunRecord{Results: r.jobDir(job.ID)}
		if err := r.fsm.fire(work, job.ID, domain.TriggerStart); err != nil {
			return nil // cancelled between the query and the start
		}
		_ = r.store.DeleteSetting(work, keyStateWanted)
		if err := r.store.UpdateJob(work, job); err != nil {
			return err
		}
	}
	r.setCurrent(job.ID, domain.JobInstalling.String(), "")
	r.ledJob(job, domain.UsageWorker, -1)
	// a worker is installed, serves its head and is taken down: there is no command to tell apart
	r.execs.begin(job, r.admitted(job))
	r.execs.enter(job, domain.PhaseMixed, -1)
	r.log.Info("lease started", "job", job.ID, "holder", job.Spec.Lease.Holder, "resumed", resumed)
	began := r.now()
	set := r.policy().Engine(job.Spec.Server.Engine)

	final, code, detail := domain.JobState(-1), "", ""
	var err error
	if job.Spec.Server.Stopped {
		err = r.stopForJob(work, job) // a cluster job's hold without a worker: the model server is stopped while it holds
	} else {
		err = r.installEngine(ctx, work, job)
	}
	if err == nil && isHold(job) && !resumed {
		r.evictForHold(work, job) // the cluster job needs the memory the kept workspaces hold
	}
	job.Run.RanSeconds += r.now().Sub(began).Seconds()
	var failure *domain.JobFailure
	switch {
	case err == nil:
	case ctx.Err() != nil && errors.Is(err, ctx.Err()):
		return r.store.UpdateJob(work, job) // stays active; the next start resumes it
	case errors.As(err, &failure) && failure.Code == domain.CodeCancelled:
		final, code = r.leaseEnd(work, job)
	case errors.As(err, &failure):
		final, code = domain.JobFailed, failure.Code
	default:
		var f *domain.FatalError
		if errors.As(err, &f) {
			return err
		}
		r.log.Error("test machine error", "job", job.ID, "cause", errText(err))
		return fatal(domain.CodeRemoteError)
	}
	if final < 0 {
		if err := r.fsm.fire(work, job.ID, domain.TriggerInstalled); err != nil {
			return err
		}
		_ = r.store.UpdateJob(work, job)
		r.setCurrent(job.ID, domain.JobRunning.String(), "worker")
		r.beats.setUp(job.ID, true)
		r.changes.bump()
		final, code, detail = r.holdLease(ctx, work, job, set)
		if final < 0 {
			r.execs.letGo(job)
			return r.store.UpdateJob(work, job) // the daemon stops: the lease goes on with the next one
		}
	}
	if detail != "" {
		job.Run.ErrorDetail = detail
	}
	if err := r.fsm.fire(work, job.ID, domain.TriggerCollect); err == nil {
		r.setCurrent(job.ID, domain.JobCollecting.String(), "")
		r.execs.enter(job, domain.PhaseCollect, -1)
	}
	r.captureServerJournal(work, job)
	return r.finish(work, job, final, code, true)
}

// leaseEnd says how a lease that stops on a cancel ends: a release by its head is a normal end
// (done), anything else is a cancel.
func (r *Runner) leaseEnd(work context.Context, job *domain.Job) (domain.JobState, string) {
	if _, released, _ := r.store.GetSetting(work, keyLeaseReleased+job.ID); released {
		_ = r.store.DeleteSetting(work, keyLeaseReleased+job.ID)
		return domain.JobDone, ""
	}
	return domain.JobCancelled, domain.CodeCancelled
}

// holdLease holds the lane while the lease lasts and says how it ended; the state is -1 when
// the daemon stopped first. The worker is looked at every health poll; a worker that is gone
// ends the lease, as does a head that has not been heard of for the ttl.
func (r *Runner) holdLease(ctx, work context.Context, job *domain.Job, set *domain.EngineSettings) (domain.JobState, string, string) {
	ttl := r.leaseTTL(job)
	since := time.Now() // a lease that is taken over after a restart gets a full ttl to hear from its head again
	misses := 0
	for {
		if fresh, err := r.store.GetJob(work, job.ID); err == nil && fresh.CancelRequested {
			final, code := r.leaseEnd(work, job)
			return final, code, ""
		}
		if seen := r.leaseSeen(job, since); time.Since(seen) > ttl {
			r.log.Warn("a lease was not renewed in time; ending it", "job", job.ID, "holder", job.Spec.Lease.Holder, "silence", time.Since(seen).Round(time.Second).String())
			return domain.JobFailed, domain.CodeLeaseExpired, "no heartbeat from " + job.Spec.Lease.Holder + " for " + ttl.String()
		}
		// a hold without a worker has nothing to look at but its head's heartbeat
		if set != nil {
			if active, err := r.mach.EngineActive(work, set.UnitName()); err == nil && !active {
				return domain.JobFailed, domain.CodeWorkerExited, "the worker's unit stopped"
			}
			if r.engineUp(work, set) {
				misses = 0
				r.beats.setUp(job.ID, true)
			} else {
				misses++
				r.beats.setUp(job.ID, false)
				if misses >= 3 {
					return domain.JobFailed, domain.CodeWorkerExited, "the worker stopped answering"
				}
			}
		}
		t := time.NewTimer(r.cfg.HealthPoll)
		select {
		case <-t.C:
		case <-r.cancelCh:
			t.Stop() // the persisted flag is read at the next turn
		case <-ctx.Done():
			t.Stop()
			return -1, "", ""
		}
	}
}

// workerValidate refuses a job with a worker on a daemon that has no line to its peer.
func (s *Service) workerValidate(spec *domain.JobSpec) error {
	if spec.Server.Worker == nil || spec.ClusterJob {
		return nil // a cluster job's workers run on the members it holds
	}
	set := s.policy().Engine(spec.Server.Engine)
	if set == nil || set.Worker == nil {
		return nil // the engine's own check has said it
	}
	if set.Worker.PeerSelector != "" {
		if s.runner.wk == nil {
			return &domain.ValidationError{Problems: []string{"server.worker: this daemon has no peers (peers.list)"}}
		}
		return nil // the peer is picked when the lease is asked for
	}
	if s.runner.wk == nil || !s.runner.wk.peers.Known(set.Worker.Peer) {
		return &domain.ValidationError{Problems: []string{"server.worker: this daemon has no peer called " + set.Worker.Peer + " (peers.list)"}}
	}
	if s.cfg.Workers.Links[set.Worker.Peer] == "" {
		return &domain.ValidationError{Problems: []string{"server.worker: peers.list " + set.Worker.Peer + " has no link address"}}
	}
	return nil
}

// unmanagedValidate refuses a job that would change the baseline server on a daemon that does
// not manage it (baseline.manage false): only a job with an engine, or one that leaves the
// baseline as it is, can run.
func (s *Service) unmanagedValidate(spec *domain.JobSpec) error {
	if !s.cfg.BaselineUnmanaged {
		return nil
	}
	sv := spec.Server
	if sv.Stopped {
		return nil // nothing runs to be stopped
	}
	if sv.Engine == "" && !sv.Baseline && !sv.Any {
		return &domain.ValidationError{Problems: []string{"server: this daemon does not manage the baseline server (baseline.manage is false): a job names an engine, or leaves the server as it is"}}
	}
	return nil
}

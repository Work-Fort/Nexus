package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// The calls a peer's daemon makes to take this machine's lane for its worker (see lease.go).
// The address check is the API's; these only look at the document.

// SubmitLease queues a lease. A request that is sent again (a lost answer) finds the lease
// it made: the same id and holder, still going, is not an error. The lease starts out with a
// heartbeat, so that it is not dropped before its head has a chance to renew it.
func (s *Service) SubmitLease(ctx context.Context, raw []byte) (*domain.LeaseStatus, error) {
	if err := s.requireAllJobs(ctx, "ask for a lease"); err != nil {
		return nil, err
	}
	spec, err := s.parse(ctx, raw)
	if err != nil {
		return nil, err
	}
	switch {
	case spec.Lease == nil:
		return nil, &domain.ValidationError{Problems: []string{"lease: a lease request has a lease block (holder, ttl_s)"}}
	case spec.ID == "":
		return nil, &domain.ValidationError{Problems: []string{"id: a lease names its id (the head's job id and a suffix)"}}
	}
	if w := s.runner.wk; w != nil && holderMachine(spec.Lease.Holder) == w.machinePart() {
		// the lease would hold this machine's lane for a job of this machine: it could never start
		return nil, &domain.ValidationError{Problems: []string{"lease: the holder " + spec.Lease.Holder + " is this machine: a daemon does not take a worker from itself (check peers.list)"}}
	}
	if old, err := s.store.GetJob(ctx, spec.ID); err == nil {
		if old.Spec.Lease != nil && old.Spec.Lease.Holder == spec.Lease.Holder && !old.State.Terminal() {
			return s.leaseStatus(ctx, old), nil
		}
		return nil, &domain.ValidationError{Problems: []string{"id: a job of that id exists here already"}}
	}
	job := &domain.Job{ID: spec.ID, Owner: spec.Owner, Priority: spec.Priority, Attempt: 1, State: domain.JobPending,
		ServerKey: spec.Server.Key(), Spec: *spec}
	s.markRun(ctx)
	if err := s.store.CreateJob(ctx, job); err != nil {
		return nil, err
	}
	s.runner.beats.set(job.ID, time.Now())
	s.log.Info("lease requested", "job", job.ID, "holder", spec.Lease.Holder, "owner", job.Owner)
	if isHold(job) {
		s.preemptFor(ctx, job)
		s.runner.clusterHoldOf(ctx) // the listings say it at once
		if s.runner.bl != nil {
			s.runner.bl.wakeLoop()
		}
	}
	s.runner.wake()
	return s.leaseStatus(ctx, job), nil
}

// leaseJob reads a job that is a lease.
func (s *Service) leaseJob(ctx context.Context, id string) (*domain.Job, error) {
	job, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if job.Spec.Lease == nil {
		return nil, domain.ErrNotFound // no other job is the peer's to look at
	}
	return job, nil
}

// Lease reads a lease's status.
func (s *Service) Lease(ctx context.Context, id string) (*domain.LeaseStatus, error) {
	job, err := s.leaseJob(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.leaseStatus(ctx, job), nil
}

// LeaseHeartbeat renews a lease that is going and answers its status. A lease that is over
// answers its status too, with its end.
func (s *Service) LeaseHeartbeat(ctx context.Context, id string) (*domain.LeaseStatus, error) {
	job, err := s.leaseJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if !job.State.Terminal() {
		s.runner.beats.set(id, time.Now())
	}
	return s.leaseStatus(ctx, job), nil
}

// LeaseRelease ends a lease: a pending one is withdrawn, a running one has its worker taken
// down (verified, swept) and the baseline restored. A lease that is over is not an error.
func (s *Service) LeaseRelease(ctx context.Context, id string) (*domain.LeaseStatus, error) {
	job, err := s.leaseJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if job.State.Terminal() {
		return s.leaseStatus(ctx, job), nil
	}
	if err := s.store.SetSetting(ctx, keyLeaseReleased+id, "1"); err != nil {
		return nil, err
	}
	if _, err := s.Cancel(ctx, id); err != nil && !errors.Is(err, domain.ErrAlreadyFinished) {
		return nil, err
	}
	s.log.Info("lease released", "job", id, "holder", job.Spec.Lease.Holder)
	fresh, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.leaseStatus(ctx, fresh), nil
}

// LeaseJournal is the worker's journal: of a lease that runs, the end of the worker's log as it is
// now (the head's attach check reads it); of a lease that ended, the journal the machine saved
// for it (up to a megabyte). Text; ErrNotFound when there is none. It is read from the job's results
// directory whether or not outputs.serve is on: the peer's daemon is the only reader, and the
// address check is the API's.
func (s *Service) LeaseJournal(ctx context.Context, id string) (string, error) {
	job, err := s.leaseJob(ctx, id)
	if err != nil {
		return "", err
	}
	if !job.State.Terminal() {
		return s.liveWorkerLog(ctx, job)
	}
	j := job.Run.ServerJournal
	if j == nil || j.Path == "" || j.Error != "" || s.outputs == nil {
		return "", domain.ErrNotFound
	}
	res, err := s.outputs.Read(ctx, id, j.Path, domain.OutputQuery{Decompress: true, MaxBytes: 1 << 20})
	if err != nil {
		return "", err
	}
	return string(res.Data), nil
}

// leaseStatus describes a lease job.
func (s *Service) leaseStatus(ctx context.Context, job *domain.Job) *domain.LeaseStatus {
	st := &domain.LeaseStatus{ID: job.ID, State: job.State.String(), Holder: job.Spec.Lease.Holder, Error: job.Error, Detail: job.Run.ErrorDetail,
		DurationS: int(s.runner.leaseTTL(job) / time.Second), Transitions: job.Spec.Lease.Transitions, Evicted: job.Run.Evicted}
	if job.State != domain.JobPending {
		st.AcquiredAt = job.StartedAt
	}
	if t := s.runner.beats.last(job.ID); !t.IsZero() {
		t = t.UTC()
		st.RenewedAt = &t
	}
	switch {
	case job.State.Terminal():
		st.Final = s.leaseFinal(ctx, job)
	case job.State == domain.JobPending:
		st.Waiting = s.leaseWaiting(ctx, job)
	default:
		st.WorkerUp = job.State == domain.JobRunning && s.runner.beats.isUp(job.ID)
	}
	return st
}

// leaseWaiting says what a pending lease waits for.
func (s *Service) leaseWaiting(ctx context.Context, job *domain.Job) string {
	if rv, err := s.resv.current(ctx); err == nil && rv != nil {
		return "a reservation of this machine's main lane"
	}
	if _, paused, _ := s.store.GetSetting(ctx, keyPaused); paused {
		return "the queue is paused"
	}
	if _, halted, _ := s.store.GetSetting(ctx, keyHalted); halted {
		return "the queue is halted"
	}
	if s.runner.leaseWasDeferred(job) {
		return "its own two-machine job"
	}
	if isHold(job) {
		if w := s.holdWaiting(ctx, job); w != "" {
			return w
		}
	}
	if q := s.runner.snapshot(); q.CurrentJob != "" {
		return "its current job"
	}
	return ""
}

// leaseFinal is the account of a lease that ended: how the worker stopped, whether its
// journal was saved, how long the lane was held and the energy the machine's counter
// counted over that time.
func (s *Service) leaseFinal(ctx context.Context, job *domain.Job) *domain.WorkerFinal {
	f := &domain.WorkerFinal{State: job.State.String(), Error: job.Error, EngineStop: job.Run.EngineStop, Container: job.Run.EngineContainer}
	if j := job.Run.ServerJournal; j != nil {
		f.JournalSaved = j.Path != "" && j.Error == ""
	}
	if job.StartedAt != nil && job.FinishedAt != nil {
		f.HeldSeconds = job.FinishedAt.Sub(*job.StartedAt).Seconds()
	}
	ivs, err := s.store.UsageList(ctx, domain.UsageFilter{JobID: job.ID, Slot: -1})
	if err != nil || len(ivs) == 0 {
		return f
	}
	series, _, err := s.energySeries(ctx, ivs)
	if err != nil {
		return f
	}
	var uj uint64
	known := false
	for _, iv := range ivs {
		if iv.Lane != domain.UsageMainLane || iv.EndMS == nil {
			continue
		}
		res := series[iv.Machine].Interval(iv.StartMS, *iv.EndMS)
		if res.Known {
			known, uj = true, uj+res.UJ
			if res.Partial {
				f.EnergyNote = "partial"
			}
		}
	}
	if known {
		wh := domain.WattHours(float64(uj))
		f.EnergyWh = &wh
	} else {
		f.EnergyNote = "no energy readings"
	}
	return f
}

// liveWorkerLog reads the end of the log of the worker a running lease has up. It is the lease's own
// worker: the engine the machine's state names for that lease job, nothing else.
func (s *Service) liveWorkerLog(ctx context.Context, job *domain.Job) (string, error) {
	ms, err := loadMachineState(ctx, s.store)
	if err != nil {
		return "", err
	}
	set := s.cfg.Policy.Engine(job.Spec.Server.Engine)
	if ms.EngineJob != job.ID || ms.EngineUnit == "" || set == nil {
		return "", domain.ErrNotFound
	}
	raw, err := s.runner.mach.EngineLog(ctx, ms.EngineUnit, set.ContainerName(job.ID), 5000, 1<<20)
	if err != nil {
		return "", err
	}
	return strings.ToValidUTF8(strings.ReplaceAll(string(raw), "\x00", ""), "\uFFFD"), nil
}

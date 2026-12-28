package service

import (
	"context"
	"errors"
	"sync"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// A member's side of a cluster (README, "Cluster: a head and members"): its admission takes a
// head's job only when it can start it now, and holds the job's claim until it starts, so
// that its own scheduler and a second admission see the room as taken.

// placedClaims are the claims of placed jobs that were admitted and have not started yet.
type placedClaims struct {
	mu  sync.Mutex
	ids map[string]domain.JobClaim
}

type placedClaim struct {
	id    string
	claim domain.JobClaim
}

func (p *placedClaims) add(id string, c domain.JobClaim) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ids == nil {
		p.ids = map[string]domain.JobClaim{}
	}
	p.ids[id] = c
}

// pending lists the admitted jobs that still hold their claim here (not the job but): those
// that no lane runs yet. A job that runs, ended or is gone drops out.
func (p *placedClaims) pending(ctx context.Context, r *Runner, but string) []placedClaim {
	p.mu.Lock()
	ids := make(map[string]domain.JobClaim, len(p.ids))
	for id, c := range p.ids {
		ids[id] = c
	}
	p.mu.Unlock()
	var out []placedClaim
	for id, c := range ids {
		j, err := r.store.GetJob(ctx, id)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			continue // cannot tell now: neither count nor drop it
		}
		// once it runs, its own claim counts (the lane's run, the main lane's job)
		running := err == nil && j.State != domain.JobPending && (r.bl.has(id) || r.snapshot().CurrentJob == id)
		if err != nil || j.State.Terminal() || j.State == domain.JobPaused || running {
			p.mu.Lock()
			delete(p.ids, id)
			p.mu.Unlock()
			continue
		}
		if id != but {
			out = append(out, placedClaim{id: id, claim: c})
		}
	}
	return out
}

// AdmitPlacement is a member's admission of a head's job (POST /v1/cluster/placements): the
// job is checked as any submit is, and taken only when this machine can start it now (see
// domain.RankPlacement with PlaceNow) under the lock the scheduler decides under; it is then
// queued as an ordinary job with placed_by, and its claim is held until it starts. A head job
// this member holds a live job for already (whatever its member job id) is answered with that
// job (the head did not see the first answer). An *domain.AdmitRefusal says why the machine
// cannot start it now.
func (s *Service) AdmitPlacement(ctx context.Context, req domain.AdmitRequest) (*domain.Admitted, error) {
	if err := s.requireAllJobs(ctx, "place jobs as a cluster head"); err != nil {
		return nil, err
	}
	if s.policy().Cluster == nil {
		return nil, &domain.ValidationError{Problems: []string{"cluster: this machine is not in a cluster (it has no cluster block)"}}
	}
	if domain.RawJobHasIsolation(req.Job) {
		return nil, &domain.ValidationError{Problems: []string{domain.ErrIsolatedLegacyRoute.Error()}}
	}
	if !domain.ValidID(req.HeadJob) || req.Head == "" || len(req.Head) > 63 {
		return nil, &domain.ValidationError{Problems: []string{"head and head_job: the head's machine name and its job's id"}}
	}
	r := s.runner
	r.admitMu.Lock()
	defer r.admitMu.Unlock()
	spec, err := s.parseHere(ctx, req.Job)
	if err != nil {
		return nil, err
	}
	if spec.Lease != nil {
		return nil, &domain.ValidationError{Problems: []string{"lease: not a job to place"}}
	}
	if spec.ID == "" {
		return nil, &domain.ValidationError{Problems: []string{"id: a placed job has the id its head gives it"}}
	}
	// the same head job admitted again (the head did not get the first answer) is answered with
	// the member job it has, never a second copy
	placed, err := s.store.ListPlacedBy(ctx, req.Head)
	if err != nil {
		return nil, err
	}
	for _, old := range placed {
		if old.Spec.PlacedBy.Job == req.HeadJob && !old.State.Terminal() {
			s.log.Info("placement admitted already", "head", req.Head, "head_job", req.HeadJob, "job", old.ID)
			return &domain.Admitted{Machine: s.cfg.MachineName, Job: old.ID, Reason: "already admitted"}, nil
		}
	}
	if old, err := s.store.GetJob(ctx, spec.ID); err == nil {
		if pb := old.Spec.PlacedBy; pb != nil && pb.Head == req.Head && pb.Job == req.HeadJob {
			return &domain.Admitted{Machine: s.cfg.MachineName, Job: old.ID, Reason: "already admitted"}, nil
		}
		return nil, &domain.AdmitRefusal{Reason: "a job " + spec.ID + " exists here already"}
	} else if !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	v := s.claimsView(ctx, spec)
	mode := domain.PlaceNow
	if req.Aged {
		mode = domain.PlaceAged
	}
	ranked, _ := domain.RankPlacement([]domain.PlaceCandidate{{Name: s.cfg.MachineName, View: v}}, mode)
	if len(ranked) == 0 || !ranked[0].FitsNow {
		reason := "it cannot start it now"
		if len(ranked) > 0 {
			reason = ranked[0].Reason
		}
		s.log.Info("placement refused", "head", req.Head, "head_job", req.HeadJob, "job", spec.ID, "why", reason)
		return nil, &domain.AdmitRefusal{Reason: reason}
	}
	spec.PlacedBy = &domain.PlacedBy{Head: req.Head, Job: req.HeadJob}
	job := &domain.Job{ID: spec.ID, Owner: spec.Owner, Priority: spec.Priority, Attempt: 1, State: domain.JobPending,
		ServerKey: spec.Server.Key(), Spec: *spec}
	s.markRun(ctx)
	if err := s.store.CreateJob(ctx, job); err != nil {
		return nil, err
	}
	r.placed.add(job.ID, *v.Job)
	s.log.Info("placement admitted", "head", req.Head, "head_job", req.HeadJob, "job", job.ID, "lane", spec.LaneName(), "claim_gib", v.Job.GiB)
	r.wake()
	if r.bl != nil {
		r.bl.wakeLoop()
	}
	return &domain.Admitted{Machine: s.cfg.MachineName, Job: job.ID, Reason: ranked[0].Reason}, nil
}

// PlacedJobs lists the jobs the head of that name placed here (GET /v1/cluster/placed), for
// the head to find its placements again after a restart.
func (s *Service) PlacedJobs(ctx context.Context, head string) ([]domain.PlacedJob, error) {
	jobs, err := s.store.ListPlacedBy(ctx, head)
	if err != nil {
		return nil, err
	}
	out := make([]domain.PlacedJob, 0, len(jobs))
	for _, j := range jobs {
		out = append(out, domain.PlacedJob{ID: j.ID, PlacedBy: *j.Spec.PlacedBy, State: j.State.String(), Error: j.Error})
	}
	return out, nil
}

// CancelPlaced cancels a job the head of that name placed here, on its request.
func (s *Service) CancelPlaced(ctx context.Context, head, id string) (*domain.Job, error) {
	j, err := s.store.GetJob(ctx, id)
	if err != nil {
		return nil, err
	}
	if j.Spec.PlacedBy == nil || j.Spec.PlacedBy.Head != head {
		return nil, domain.ErrNotFound
	}
	return s.Cancel(ctx, id)
}

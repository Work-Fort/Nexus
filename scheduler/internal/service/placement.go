package service

import (
	"context"
	"strings"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// Claims is the answer to GET /v1/claims (and, with a job document, POST /v1/claims): the room
// this machine has for one more job in each pool and what holds its lanes, for a client or a
// cluster head that places a job on the machine with the most room. It reads the same numbers
// as the queue's memory block. With raw, the job is checked as a submit would check it (a
// machine that would refuse it says why) and its claim here is added.
func (s *Service) Claims(ctx context.Context, raw []byte) (*domain.ClaimsView, error) {
	if raw == nil {
		return s.claimsView(ctx, nil), nil
	}
	spec, err := s.parseHere(ctx, raw)
	if err != nil {
		return nil, err
	}
	return s.claimsView(ctx, spec), nil
}

// claimsView is the claims answer, with spec's claim when spec is not nil.
func (s *Service) claimsView(ctx context.Context, spec *domain.JobSpec) *domain.ClaimsView {
	r := s.runner
	v := &domain.ClaimsView{Machine: s.cfg.MachineName, Labels: s.effectiveMachineLabels(ctx), Pending: map[string]int{}}
	if s.nodeCtrl != nil {
		s.nodeCtrl.mu.RLock()
		sched := s.nodeCtrl.scheduleStateLocked()
		s.nodeCtrl.mu.RUnlock()
		v.Schedule = &sched
	}
	if hold := r.clusterHoldOf(ctx); hold != nil {
		v.Held = holdWords(hold)
	}
	var kept []domain.Workspace
	if r.policy().Memory != nil {
		c, k := r.claimsNow(ctx)
		kept = k
		models, builds := c.ModelsRoom(), c.BuildsRoom()
		v.Memory, v.Models, v.EvictableGiB = &c, &models, c.KeptGiB
		if r.bl != nil {
			v.Builds = &builds
		}
	}
	if spec != nil {
		v.Job = r.jobClaim(spec)
		if spec.IsBuild() && r.builds != nil {
			if kept == nil && r.builds.ws != nil {
				list, _ := r.builds.ws.List()
				used := r.builds.used()
				for _, w := range list {
					if used[w.Name] == "" {
						kept = append(kept, w)
					}
				}
			}
			v.Job.KeptWorkspace = r.builds.reusable(&domain.Job{Spec: *spec}, kept) != ""
			if p := r.buildProfile(&domain.Job{Spec: *spec}); p != nil {
				v.Job.Retries = p.Retries
			}
		}
	}
	for _, lane := range []string{domain.LaneMain, domain.LaneBackground, domain.LaneBuild} {
		if counts, err := s.store.CountJobsIn(ctx, lane); err == nil {
			v.Pending[lane] = counts[domain.JobPending]
		}
	}
	placed := r.placed.pending(ctx, r, "")
	for _, p := range placed {
		// an admitted job holds its room and slot and starts next: it keeps no one waiting
		if j, err := s.store.GetJob(ctx, p.id); err == nil && j.State == domain.JobPending && v.Pending[p.claim.Lane] > 0 {
			v.Pending[p.claim.Lane]--
		}
	}
	if r.bl != nil {
		v.BuildSlots, v.BuildsRunning = r.buildSlots(), r.bl.count()
		for _, p := range placed {
			if p.claim.Pool == "builds" {
				v.BuildsRunning++ // admitted: its slot is taken
			}
		}
		r.holds.mu.Lock()
		v.BuildsHeld = r.holds.builds
		r.holds.mu.Unlock()
		v.QuietHold = strings.HasPrefix(v.BuildsHeld, "quiet job ")
	}
	switch q := r.snapshot(); {
	case q.CurrentJob != "":
		v.MainBusy = "job " + q.CurrentJob + " runs"
	default:
		if paused, _, err := s.store.ListJobs(ctx, domain.JobFilter{States: []domain.JobState{domain.JobPaused}, Lane: domain.LaneMain, Limit: 20}); err == nil {
			for _, j := range paused {
				if j.Run.Pause == nil || j.Run.Pause.Server != domain.ServerYield {
					v.MainBusy = "paused job " + j.ID + " holds it"
					break
				}
			}
		}
		for _, p := range placed {
			if p.claim.Pool == "models" && v.MainBusy == "" {
				v.MainBusy = "placed job " + p.id + " starts"
			}
		}
	}
	_, v.Paused, _ = s.store.GetSetting(ctx, keyPaused)
	v.Halted, _, _ = s.store.GetSetting(ctx, keyHalted)
	return v
}

// jobClaim is what a job of spec would claim here: a build its profile's claim in the builds
// pool, a main-lane job its server's in the models pool, a background job nothing.
func (r *Runner) jobClaim(spec *domain.JobSpec) *domain.JobClaim {
	c := &domain.JobClaim{
		Lane:        spec.LaneName(),
		Tolerations: append([]domain.Toleration(nil), spec.Tolerations...),
	}
	switch {
	case spec.IsBuild():
		c.Pool = "builds"
		if r.policy().Memory != nil {
			c.GiB = float64(spec.Build.MemoryGiB)
		}
	case c.Lane == domain.LaneMain:
		c.Pool, c.GiB = "models", r.specClaim(spec)
	}
	c.HostNetwork = r.brokerRefused(spec) != nil
	// a job is cloud only when nothing in it runs locally: a server engine it starts runs
	// on the machine whatever its build profile
	if p := r.buildProfile(&domain.Job{Spec: *spec}); p != nil && !runsLocalEngine(spec) {
		c.Cloud = rootdomain.RuntimeKind(p.Runtime).IsCloud()
	}
	return c
}

// runsLocalEngine reports whether a job of spec starts a server engine on the machine
// it is placed on.
func runsLocalEngine(spec *domain.JobSpec) bool {
	return spec != nil && spec.Server.Engine != "" && !spec.Server.Stopped
}

// brokerRefused returns why a job of spec must never be placed on, nor started on, a
// cloud broker, or nil: its engine is one EngineSettings.CloudBrokerRefusal refuses, or
// its build profile uses network: host.
func (r *Runner) brokerRefused(spec *domain.JobSpec) error {
	if spec == nil {
		return nil
	}
	if spec.Server.Engine != "" && !spec.Server.Stopped {
		if err := r.policy().Engine(spec.Server.Engine).CloudBrokerRefusal(spec.Server.Engine); err != nil {
			return err
		}
	}
	if p := r.buildProfile(&domain.Job{Spec: *spec}); p != nil {
		if err := rootdomain.CheckHostNetworkAllowed(true, strings.EqualFold(strings.TrimSpace(p.Network), "host"), "build profile", spec.Build.Profile); err != nil {
			return err
		}
	}
	return nil
}

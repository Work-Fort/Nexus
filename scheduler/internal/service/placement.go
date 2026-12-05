package service

import (
	"context"
	"strings"

	"nexus/internal/domain"
)

// Claims is the answer to GET /v1/claims (and, with a job document, POST /v1/claims): the room
// this machine has for one more job in each pool and what holds its lanes, for a client that
// places a job on the machine with the most room. It reads the same numbers as the queue's
// memory block. With raw, the job is checked as a submit would check it (a machine that
// would refuse it says why) and its claim here is added.
func (s *Service) Claims(ctx context.Context, raw []byte) (*domain.ClaimsView, error) {
	v := &domain.ClaimsView{Machine: s.cfg.MachineName, Pending: map[string]int{}}
	if raw != nil {
		spec, err := s.parse(ctx, raw)
		if err != nil {
			return nil, err
		}
		v.Job = s.runner.jobClaim(spec)
	}
	if c := s.runner.memoryClaims(ctx); c != nil {
		models, builds := c.ModelsRoom(), c.BuildsRoom()
		v.Memory, v.Models, v.EvictableGiB = c, &models, c.KeptGiB
		if s.runner.bl != nil {
			v.Builds = &builds
		}
	}
	for _, lane := range []string{domain.LaneMain, domain.LaneBackground, domain.LaneBuild} {
		if counts, err := s.store.CountJobsIn(ctx, lane); err == nil {
			v.Pending[lane] = counts[domain.JobPending]
		}
	}
	if s.runner.bl != nil {
		v.BuildSlots, v.BuildsRunning = s.runner.buildSlots(), s.runner.bl.count()
		s.runner.holds.mu.Lock()
		v.BuildsHeld = s.runner.holds.builds
		s.runner.holds.mu.Unlock()
		v.QuietHold = strings.HasPrefix(v.BuildsHeld, "quiet job ")
	}
	_, v.Paused, _ = s.store.GetSetting(ctx, keyPaused)
	v.Halted, _, _ = s.store.GetSetting(ctx, keyHalted)
	return v, nil
}

// jobClaim is what a job of spec would claim here: a build its profile's claim in the builds
// pool, a main-lane job its server's in the models pool, a background job nothing.
func (r *Runner) jobClaim(spec *domain.JobSpec) *domain.JobClaim {
	c := &domain.JobClaim{Lane: spec.LaneName()}
	switch {
	case spec.IsBuild():
		c.Pool = "builds"
		if r.cfg.Policy.Memory != nil {
			c.GiB = float64(spec.Build.MemoryGiB)
		}
	case c.Lane == domain.LaneMain:
		c.Pool, c.GiB = "models", r.specClaim(spec)
	}
	return c
}

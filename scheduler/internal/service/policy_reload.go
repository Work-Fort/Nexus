package service

import "github.com/Work-Fort/Nexus/scheduler/internal/domain"

// policy is the live policy. It is read once per use, so a reload applies to jobs and steps
// that start after it, while a step already running keeps what it resolved.
func (r *Runner) policy() *domain.Policy {
	if r.pol == nil { // a Runner built by hand (tests)
		return r.cfg.Policy
	}
	return r.pol.Load()
}

func (s *Service) policy() *domain.Policy {
	if s.runner == nil || s.runner.pol == nil {
		return s.cfg.Policy
	}
	return s.runner.pol.Load()
}

// ReloadPolicy swaps in a validated policy (engines, tools, companions and so on). Running
// jobs and started engine containers are not touched; new submissions, engine states and
// later steps see p. Settings that are built once at start (disk, tiering, builds slots,
// cluster) need a restart. A nil p is ignored.
func (s *Service) ReloadPolicy(p *domain.Policy) {
	if p == nil {
		return
	}
	s.runner.pol.Store(p)
	if s.changes != nil {
		s.changes.bump()
	}
	s.runner.wake()
}

// Policy returns the live policy snapshot (read-only: do not mutate it).
func (s *Service) Policy() *domain.Policy { return s.policy() }

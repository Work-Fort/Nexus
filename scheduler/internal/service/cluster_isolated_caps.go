package service

import (
	"context"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// IsolatedCapabilities answers a head's capability discovery: this machine's name and its
// verified isolated capabilities. The peer must be authenticated and the head static
// (cluster.role auto fails closed). No isolated runtime is wired yet, so the verified list is
// empty: a head never places an isolated job here.
func (s *Service) IsolatedCapabilities(ctx context.Context, peer string) (string, []domain.IsolatedCapability, error) {
	if err := s.requireAllJobs(ctx, "answer isolated capability discovery"); err != nil {
		return "", nil, err
	}
	cl := s.policy().Cluster
	if cl == nil {
		return "", nil, &domain.ValidationError{Problems: []string{"cluster: this machine is not in a cluster (it has no cluster block)"}}
	}
	if cl.Role == "auto" {
		return "", nil, domain.ErrIsolatedAutoHead
	}
	if peer == "" {
		return "", nil, domain.ErrIsolatedHeadMismatch
	}
	return s.cfg.MachineName, []domain.IsolatedCapability{}, nil
}

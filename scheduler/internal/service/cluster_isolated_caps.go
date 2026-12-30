package service

import (
	"context"

	"github.com/Work-Fort/Nexus/scheduler/internal/domain"
)

// IsolatedCapabilities answers a head's capability discovery: this machine's name and its
// verified isolated capabilities. The peer must be authenticated and the head static
// (cluster.role auto fails closed). Without an advertiser (no isolated runtime wired) the list
// is empty: a head never places an isolated job here.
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
	caps := []domain.IsolatedCapability{}
	if h := s.isoHarness; h != nil && !h.DiscoveryPeerAllowed(peer) {
		return s.cfg.MachineName, caps, nil // unlisted peers never observe isolated capabilities
	}
	if s.isoAdvertise != nil && !s.isolatedQuarantined(ctx) {
		caps = append(caps, s.isoAdvertise(ctx)...)
	}
	return s.cfg.MachineName, caps, nil
}

// IsolatedCapabilityAdvertiser lists this machine's verified isolated capabilities for
// discovery. Nil (the default, no isolated runtime wired): none are advertised.
type IsolatedCapabilityAdvertiser func(ctx context.Context) []domain.IsolatedCapability

// SetIsolatedCapabilityAdvertiser wires capability discovery (composition root, tests).
func (s *Service) SetIsolatedCapabilityAdvertiser(a IsolatedCapabilityAdvertiser) { s.isoAdvertise = a }

// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// SetAdvertisedAddress sets the host:port other machines reach this node at,
// such as the target a Prometheus server scrapes. The operator configures it
// (advertise_address with the listener's port); Nexus never guesses it. Empty
// unsets it.
func (s *VMService) SetAdvertisedAddress(hostPort string) {
	hostPort = strings.TrimSpace(hostPort)
	s.advertised.Store(&hostPort)
}

// AdvertisedAddress returns the address SetAdvertisedAddress set, or "".
func (s *VMService) AdvertisedAddress() string {
	if p := s.advertised.Load(); p != nil {
		return *p
	}
	return ""
}

// MetricsAccess returns the VMs whose metrics endpoints the caller may
// discover and scrape: those its vm:metrics rules cover (node:admin covers
// every VM).
func (s *VMService) MetricsAccess(ctx context.Context) domain.VMAccess {
	return s.actionAccess(ctx, domain.CapVMMetrics)
}

// CheckMetrics reports whether the caller may scrape vm's metrics endpoints.
func (s *VMService) CheckMetrics(ctx context.Context, vm *domain.VM) error {
	if !s.MetricsAccess(ctx).Allows(vm.Owner, vm.Tags) {
		return errOutOfScope([]string{domain.CapVMMetrics})
	}
	return nil
}

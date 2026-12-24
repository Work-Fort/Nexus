// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"strings"

	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/internal/infra/auth"
)

// VMEndpointsProto returns eps as workfort.nexus.v1.VmEndpoint messages, nil
// for none. Address is the published "<advertised address>:<host port>", empty
// while the endpoint is not published (a "metrics"-only endpoint is reached
// through Nexus).
func VMEndpointsProto(eps []domain.VMEndpoint) []*nexusv1.VmEndpoint {
	if len(eps) == 0 {
		return nil
	}
	out := make([]*nexusv1.VmEndpoint, 0, len(eps))
	for _, e := range eps {
		out = append(out, &nexusv1.VmEndpoint{
			Name:     e.Name,
			Port:     uint32(e.Port), //nolint:gosec // validated 1..65535
			Protocol: e.Protocol,
			Roles:    append([]string(nil), e.Roles...),
			Path:     e.Path,
			Address:  e.Address,
		})
	}
	return out
}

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
func (s *VMService) MetricsAccess(ctx context.Context) auth.VMAccess {
	return s.actionAccess(ctx, auth.CapVMMetrics)
}

// CheckMetrics reports whether the caller may scrape vm's metrics endpoints.
func (s *VMService) CheckMetrics(ctx context.Context, vm *domain.VM) error {
	if !s.MetricsAccess(ctx).Allows(vm.Owner, vm.Tags) {
		return errOutOfScope([]string{auth.CapVMMetrics})
	}
	return nil
}

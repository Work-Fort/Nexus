// SPDX-License-Identifier: Apache-2.0

package app

import (
	nexusv1 "github.com/Work-Fort/Proto/gen/go/workfort/nexus/v1"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// VMEndpointsProto returns eps as workfort.nexus.v1.VmEndpoint messages, nil
// for none. Address stays empty: these endpoints are not published on a host
// port; a "metrics" endpoint is reached through Nexus.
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
		})
	}
	return out
}

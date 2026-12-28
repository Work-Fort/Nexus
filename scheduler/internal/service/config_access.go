// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"

	rootdomain "github.com/Work-Fort/Nexus/internal/domain"
)

const (
	capNodeAdmin    = "node:admin"
	capBuildProfile = "build:profile"
)

// requireCapability refuses the caller unless the policy grants it one of caps. A call without
// a caller is the daemon's own or comes from a daemon without authentication: it is trusted.
// The HTTP routes check the same capabilities before the handler runs; this applies them to
// every interface (MCP tools included) that reaches the service.
func (s *Service) requireCapability(ctx context.Context, what string, caps ...string) error {
	p, ok := rootdomain.PrincipalFromContext(ctx)
	if !ok || s.authPolicy == nil {
		return nil
	}
	if s.authPolicy().GrantsAnyCapability(p, caps...) {
		return nil
	}
	if len(caps) == 1 {
		return forbidden("%s needs %s", what, caps[0])
	}
	return forbidden("%s needs %s or %s", what, caps[0], caps[1])
}

// requireConfigAccess guards the operator configuration (the aggregate, its sections, tools
// and engines): node:admin only.
func (s *Service) requireConfigAccess(ctx context.Context) error {
	return s.requireCapability(ctx, "operator configuration", capNodeAdmin)
}

// requireProfileAccess guards the per-profile build configuration: build:profile (the
// delegated profile right) or node:admin.
func (s *Service) requireProfileAccess(ctx context.Context) error {
	return s.requireCapability(ctx, "build profile configuration", capBuildProfile, capNodeAdmin)
}

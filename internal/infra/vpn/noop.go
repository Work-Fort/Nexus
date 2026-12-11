// SPDX-License-Identifier: Apache-2.0

// Package vpn implements domain.VPNProvider for external VPN plugins (e.g., Tailscale/Headscale).
package vpn

import (
	"context"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// NoopProvider implements domain.VPNProvider when no VPN provider is configured.
type NoopProvider struct{}

func (NoopProvider) Name() string { return "none" }

func (NoopProvider) Status(_ context.Context) (*domain.VPNStatus, error) {
	return &domain.VPNStatus{
		Provider:  "none",
		Connected: false,
		Detail:    "vpn provider disabled",
	}, nil
}

func (NoopProvider) AdvertiseRoutes(_ context.Context, _ []string) error { return nil }

func (NoopProvider) WithdrawRoutes(_ context.Context, _ []string) error { return nil }

func (NoopProvider) Interfaces(_ context.Context) ([]string, error) { return nil, nil }

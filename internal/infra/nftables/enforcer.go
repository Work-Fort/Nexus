// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// HelperEnforcer implements domain.FirewallEnforcer by invoking the privileged nexus-nft helper binary.
type HelperEnforcer struct {
	helperBin string
}

// NewHelperEnforcer returns a FirewallEnforcer backed by helperBin.
func NewHelperEnforcer(helperBin string) *HelperEnforcer {
	return &HelperEnforcer{helperBin: helperBin}
}

// SyncNetworks converts networks and vpnIfaces into a PolicySpec and executes `<helperBin> apply`.
func (e *HelperEnforcer) SyncNetworks(ctx context.Context, networks []*domain.VirtualNetwork, _ []*domain.VM, vpnIfaces []string) error {
	if e.helperBin == "" {
		return nil
	}
	spec := PolicySpec{
		Networks:      make([]NetworkPolicy, 0, len(networks)),
		VPNInterfaces: append([]string(nil), vpnIfaces...),
	}
	for _, n := range networks {
		if n == nil {
			continue
		}
		spec.Networks = append(spec.Networks, NetworkPolicy{
			ID:            n.ID,
			Name:          n.Name,
			CIDR:          n.CIDR,
			BridgeName:    n.BridgeName,
			Isolation:     n.Isolation,
			VPNExpose:     n.VPNExpose,
			FirewallRules: n.FirewallRules,
		})
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		return fmt.Errorf("marshal firewall spec: %w", err)
	}
	cmd := exec.CommandContext(ctx, e.helperBin, "apply")
	cmd.Stdin = bytes.NewReader(payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nexus-nft apply: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// Teardown executes `<helperBin> teardown` to remove the `inet nexus` table.
func (e *HelperEnforcer) Teardown(ctx context.Context) error {
	if e.helperBin == "" {
		return nil
	}
	cmd := exec.CommandContext(ctx, e.helperBin, "teardown")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nexus-nft teardown: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// NoopEnforcer implements domain.FirewallEnforcer as a no-op when nexus-nft is absent or disabled.
type NoopEnforcer struct{}

func (NoopEnforcer) SyncNetworks(context.Context, []*domain.VirtualNetwork, []*domain.VM, []string) error {
	return nil
}

func (NoopEnforcer) Teardown(context.Context) error { return nil }

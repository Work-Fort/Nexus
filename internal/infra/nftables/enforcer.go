// SPDX-License-Identifier: Apache-2.0

package nftables

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"sync"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// HelperEnforcer implements domain.FirewallEnforcer by invoking the privileged nexus-nft helper binary.
// It also implements domain.RemoteDeviceFirewall: the helper replaces the whole
// table on every apply, so the enforcer remembers the last network sync and the
// live device forwards and applies them together.
type HelperEnforcer struct {
	helperBin string
	run       func(ctx context.Context, payload []byte) error

	mu       sync.Mutex
	networks []NetworkPolicy
	vpn      []string
	forwards map[string]domain.RemoteDeviceForward
	metadata []string
}

var _ domain.RemoteDeviceFirewall = (*HelperEnforcer)(nil)

// NewHelperEnforcer returns a FirewallEnforcer backed by helperBin.
func NewHelperEnforcer(helperBin string) *HelperEnforcer {
	e := &HelperEnforcer{helperBin: helperBin, forwards: make(map[string]domain.RemoteDeviceForward)}
	e.run = e.runHelper
	return e
}

func (e *HelperEnforcer) runHelper(ctx context.Context, payload []byte) error {
	cmd := exec.CommandContext(ctx, e.helperBin, "apply")
	cmd.Stdin = bytes.NewReader(payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nexus-nft apply: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// applyLocked applies the remembered networks and forwards; e.mu is held.
func (e *HelperEnforcer) applyLocked(ctx context.Context) error {
	spec := PolicySpec{
		Networks:      append([]NetworkPolicy{}, e.networks...),
		VPNInterfaces: append([]string(nil), e.vpn...),
		MetadataBlock: append([]string(nil), e.metadata...),
	}
	for _, f := range e.forwards {
		spec.DeviceForwards = append(spec.DeviceForwards, f)
	}
	payload, err := json.Marshal(spec)
	if err != nil {
		return fmt.Errorf("marshal firewall spec: %w", err)
	}
	return e.run(ctx, payload)
}

// SetMetadataBlock sets the instance metadata addresses dropped from every
// workload network and applies the table at once, so the block is live before
// any workload starts. Every later apply (network sync, device forward) keeps it.
// An empty list removes the block. The caller calls it on a node with a cloud
// account before starting workloads; with no helper it returns an error, because
// the block cannot be guaranteed.
func (e *HelperEnforcer) SetMetadataBlock(ctx context.Context, addrs []string) error {
	if e.helperBin == "" {
		return fmt.Errorf("metadata block needs the nexus-nft helper: %w", domain.ErrValidation)
	}
	norm, err := domain.NormalizeMetadataAddresses(addrs)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.metadata
	e.metadata = norm
	if err := e.applyLocked(ctx); err != nil {
		e.metadata = prev
		return err
	}
	return nil
}

// MetadataBlock returns the metadata addresses the last successful apply blocked.
func (e *HelperEnforcer) MetadataBlock() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.metadata...)
}

// AllowRemoteDeviceForward implements domain.RemoteDeviceFirewall.
func (e *HelperEnforcer) AllowRemoteDeviceForward(ctx context.Context, f domain.RemoteDeviceForward) error {
	if e.helperBin == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prev, had := e.forwards[f.LeaseID]
	e.forwards[f.LeaseID] = f
	if err := e.applyLocked(ctx); err != nil {
		if had {
			e.forwards[f.LeaseID] = prev
		} else {
			delete(e.forwards, f.LeaseID)
		}
		return err
	}
	return nil
}

// RevokeRemoteDeviceForward implements domain.RemoteDeviceFirewall.
func (e *HelperEnforcer) RevokeRemoteDeviceForward(ctx context.Context, f domain.RemoteDeviceForward) error {
	if e.helperBin == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.forwards[f.LeaseID]; !ok {
		return nil
	}
	delete(e.forwards, f.LeaseID)
	return e.applyLocked(ctx)
}

// SyncNetworks converts networks and vpnIfaces into a PolicySpec and executes `<helperBin> apply`.
func (e *HelperEnforcer) SyncNetworks(ctx context.Context, networks []*domain.VirtualNetwork, _ []*domain.VM, vpnIfaces []string) error {
	if e.helperBin == "" {
		return nil
	}
	nets := make([]NetworkPolicy, 0, len(networks))
	for _, n := range networks {
		if n == nil {
			continue
		}
		nets = append(nets, NetworkPolicy{
			ID:            n.ID,
			Name:          n.Name,
			CIDR:          n.CIDR,
			BridgeName:    n.BridgeName,
			Isolation:     n.Isolation,
			VPNExpose:     n.VPNExpose,
			FirewallRules: n.FirewallRules,
		})
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.networks, e.vpn = nets, append([]string(nil), vpnIfaces...)
	return e.applyLocked(ctx)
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

// AllowRemoteDeviceForward implements domain.RemoteDeviceFirewall as a no-op.
func (NoopEnforcer) AllowRemoteDeviceForward(context.Context, domain.RemoteDeviceForward) error {
	return nil
}

// RevokeRemoteDeviceForward implements domain.RemoteDeviceFirewall as a no-op.
func (NoopEnforcer) RevokeRemoteDeviceForward(context.Context, domain.RemoteDeviceForward) error {
	return nil
}

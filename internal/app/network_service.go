// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
	"github.com/Work-Fort/Nexus/pkg/nxid"
)

func (s *VMService) syncNetwork(ctx context.Context, n *domain.VirtualNetwork) {
	s.syncMu.RLock()
	cs := s.clusterSync
	nid := s.config.NodeID
	s.syncMu.RUnlock()
	if cs == nil || n == nil {
		return
	}
	if s.enqueueOutbox(ctx, outboxNetKey+n.ID) {
		return
	}
	cp := *n
	if cp.NodeID == "" {
		cp.NodeID = nid
	}
	if err := cs.SyncNetwork(ctx, &cp); err != nil {
		log.Warn("cluster network sync failed", "network", cp.ID, "err", err)
	}
}

func (s *VMService) syncNetworkDeleted(ctx context.Context, id string) {
	s.syncMu.RLock()
	cs := s.clusterSync
	s.syncMu.RUnlock()
	if cs == nil {
		return
	}
	if s.enqueueOutbox(ctx, outboxNetKey+id) {
		return
	}
	if err := cs.DeleteNetwork(ctx, id); err != nil {
		log.Warn("cluster network delete sync failed", "network", id, "err", err)
	}
}

// CreateNetwork creates a new isolated VirtualNetwork/VPC, reconciles nftables, and optionally
// advertises its CIDR via the configured VPN provider.
func (s *VMService) CreateNetwork(ctx context.Context, params domain.CreateNetworkParams) (*domain.VirtualNetwork, error) {
	if s.netStore == nil {
		return nil, fmt.Errorf("virtual networks not enabled: %w", domain.ErrValidation)
	}
	name := strings.TrimSpace(params.Name)
	if name == "" {
		return nil, fmt.Errorf("network name is required: %w", domain.ErrValidation)
	}
	if err := nxid.ValidateName(name); err != nil {
		return nil, fmt.Errorf("invalid network name: %v: %w", err, domain.ErrValidation)
	}

	gateway, err := domain.DeriveGatewayIP(params.CIDR)
	if err != nil {
		return nil, err
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(params.CIDR))
	if err != nil {
		return nil, fmt.Errorf("invalid cidr: %v: %w", err, domain.ErrValidation)
	}
	canonCIDR := prefix.Masked().String()

	existing, err := s.netStore.ListNetworks(ctx)
	if err != nil {
		return nil, fmt.Errorf("list existing networks: %w", err)
	}
	for _, ex := range existing {
		if ex.Name == name {
			return nil, fmt.Errorf("network %q already exists: %w", name, domain.ErrAlreadyExists)
		}
		overlap, oErr := domain.CIDRsOverlap(ex.CIDR, canonCIDR)
		if oErr == nil && overlap {
			return nil, fmt.Errorf("cidr %s overlaps existing network %q (%s): %w", canonCIDR, ex.Name, ex.CIDR, domain.ErrValidation)
		}
	}

	id := nxid.New()
	bridgeName := strings.TrimSpace(params.BridgeName)
	if bridgeName == "" {
		bridgeName = domain.DeriveBridgeName(id)
	} else if err := domain.ValidateBridgeName(bridgeName); err != nil {
		return nil, err
	}

	isolation := params.Isolation
	if isolation == "" {
		isolation = domain.NetworkIsolationVPC
	}
	if !domain.ValidNetworkIsolationMode(isolation) {
		return nil, fmt.Errorf("invalid isolation %q: %w", isolation, domain.ErrValidation)
	}

	rules, err := normalizeFirewallRules(params.FirewallRules)
	if err != nil {
		return nil, err
	}

	netRec := &domain.VirtualNetwork{
		ID:            id,
		NodeID:        s.nodeID(),
		Name:          name,
		CIDR:          canonCIDR,
		Gateway:       gateway,
		BridgeName:    bridgeName,
		Isolation:     isolation,
		VPNExpose:     params.VPNExpose,
		FirewallRules: rules,
		CreatedAt:     time.Now().UTC(),
	}

	if err := s.netStore.CreateNetwork(ctx, netRec); err != nil {
		return nil, err
	}

	advertised := false
	if netRec.VPNExpose && s.vpn != nil {
		if err := s.vpn.AdvertiseRoutes(ctx, []string{netRec.CIDR}); err != nil {
			log.Warn("vpn advertise route failed", "network", netRec.ID, "cidr", netRec.CIDR, "err", err)
		} else {
			advertised = true
		}
	}
	if err := s.reconcileNetworking(ctx); err != nil {
		// Roll back so a failed firewall apply leaves no half-created network.
		if rbErr := s.netStore.DeleteNetwork(ctx, netRec.ID); rbErr != nil {
			log.Error("rollback network create failed", "network", netRec.ID, "err", rbErr)
		}
		if advertised {
			if rbErr := s.vpn.WithdrawRoutes(ctx, []string{netRec.CIDR}); rbErr != nil {
				log.Error("rollback vpn advertise failed", "network", netRec.ID, "cidr", netRec.CIDR, "err", rbErr)
			}
		}
		return nil, fmt.Errorf("%w: reconcile firewall: %w", domain.ErrRuntimeFailed, err)
	}

	s.syncNetwork(ctx, netRec)
	log.Info("network created", "id", netRec.ID, "name", netRec.Name, "cidr", netRec.CIDR, "bridge", netRec.BridgeName)
	return netRec, nil
}

// GetNetwork resolves a virtual network by ID or name.
func (s *VMService) GetNetwork(ctx context.Context, ref string) (*domain.VirtualNetwork, error) {
	if s.netStore == nil {
		return nil, fmt.Errorf("virtual networks not enabled: %w", domain.ErrValidation)
	}
	return s.netStore.ResolveNetwork(ctx, ref)
}

// ListNetworks lists all configured virtual networks.
func (s *VMService) ListNetworks(ctx context.Context) ([]*domain.VirtualNetwork, error) {
	if s.netStore == nil {
		return []*domain.VirtualNetwork{}, nil
	}
	return s.netStore.ListNetworks(ctx)
}

// UpdateNetworkPolicy updates isolation mode, VPN exposure, and firewall rules for a network.
func (s *VMService) UpdateNetworkPolicy(ctx context.Context, ref string, params domain.UpdateNetworkPolicyParams) (*domain.VirtualNetwork, error) {
	if s.netStore == nil {
		return nil, fmt.Errorf("virtual networks not enabled: %w", domain.ErrValidation)
	}
	if err := s.authorizeShared(ctx, "network policy"); err != nil {
		return nil, err
	}
	netRec, err := s.netStore.ResolveNetwork(ctx, ref)
	if err != nil {
		return nil, err
	}

	isolation := params.Isolation
	if isolation == "" {
		isolation = netRec.Isolation
	}
	if !domain.ValidNetworkIsolationMode(isolation) {
		return nil, fmt.Errorf("invalid isolation %q: %w", isolation, domain.ErrValidation)
	}
	rules, err := normalizeFirewallRules(params.FirewallRules)
	if err != nil {
		return nil, err
	}

	prevIsolation := netRec.Isolation
	prevVPNExpose := netRec.VPNExpose
	prevRules := slices.Clone(netRec.FirewallRules)

	if err := s.netStore.UpdateNetworkPolicy(ctx, netRec.ID, isolation, params.VPNExpose, rules); err != nil {
		return nil, err
	}
	netRec.Isolation = isolation
	netRec.VPNExpose = params.VPNExpose
	netRec.FirewallRules = rules

	var advertised, withdrawn bool
	if s.vpn != nil {
		if !prevVPNExpose && netRec.VPNExpose {
			if err := s.vpn.AdvertiseRoutes(ctx, []string{netRec.CIDR}); err != nil {
				log.Warn("vpn advertise route failed", "network", netRec.ID, "cidr", netRec.CIDR, "err", err)
			} else {
				advertised = true
			}
		} else if prevVPNExpose && !netRec.VPNExpose {
			if err := s.vpn.WithdrawRoutes(ctx, []string{netRec.CIDR}); err != nil {
				log.Warn("vpn withdraw route failed", "network", netRec.ID, "cidr", netRec.CIDR, "err", err)
			} else {
				withdrawn = true
			}
		}
	}

	if err := s.reconcileNetworking(ctx); err != nil {
		// Restore the prior policy so the stored state matches the firewall
		// that is still live.
		if rbErr := s.netStore.UpdateNetworkPolicy(ctx, netRec.ID, prevIsolation, prevVPNExpose, prevRules); rbErr != nil {
			log.Error("rollback network policy failed", "network", netRec.ID, "err", rbErr)
		}
		switch {
		case advertised:
			if rbErr := s.vpn.WithdrawRoutes(ctx, []string{netRec.CIDR}); rbErr != nil {
				log.Error("rollback vpn advertise failed", "network", netRec.ID, "cidr", netRec.CIDR, "err", rbErr)
			}
		case withdrawn:
			if rbErr := s.vpn.AdvertiseRoutes(ctx, []string{netRec.CIDR}); rbErr != nil {
				log.Error("rollback vpn withdraw failed", "network", netRec.ID, "cidr", netRec.CIDR, "err", rbErr)
			}
		}
		return nil, fmt.Errorf("%w: reconcile firewall: %w", domain.ErrRuntimeFailed, err)
	}

	s.syncNetwork(ctx, netRec)
	log.Info("network policy updated", "id", netRec.ID, "isolation", netRec.Isolation, "vpn_expose", netRec.VPNExpose)
	return netRec, nil
}

// DeleteNetwork removes a virtual network if no VMs are attached to it.
func (s *VMService) DeleteNetwork(ctx context.Context, ref string) error {
	if s.netStore == nil {
		return fmt.Errorf("virtual networks not enabled: %w", domain.ErrValidation)
	}
	netRec, err := s.netStore.ResolveNetwork(ctx, ref)
	if err != nil {
		return err
	}
	count, err := s.netStore.CountVMsInNetwork(ctx, netRec.ID)
	if err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("%d VM(s) attached to network %q: %w", count, netRec.Name, domain.ErrNetworkInUse)
	}
	if s.network != nil && netRec.BridgeName != "" {
		if err := s.network.DeleteBridge(ctx, netRec.BridgeName, netRec.CIDR); err != nil {
			return fmt.Errorf("delete network bridge %s: %w", netRec.BridgeName, err)
		}
	}
	if err := s.netStore.DeleteNetwork(ctx, netRec.ID); err != nil {
		return err
	}

	if s.dns != nil && netRec.Gateway != "" {
		if err := s.dns.RemoveGateway(ctx, netRec.Gateway); err != nil {
			log.Warn("dns remove gateway after network delete failed", "network", netRec.ID, "gateway", netRec.Gateway, "err", err)
		}
	}
	if netRec.VPNExpose && s.vpn != nil {
		if err := s.vpn.WithdrawRoutes(ctx, []string{netRec.CIDR}); err != nil {
			log.Warn("vpn withdraw route failed", "network", netRec.ID, "cidr", netRec.CIDR, "err", err)
		}
	}
	if err := s.reconcileNetworking(ctx); err != nil {
		log.Warn("firewall reconcile after network delete failed", "network", netRec.ID, "err", err)
	}
	s.syncNetworkDeleted(ctx, netRec.ID)
	log.Info("network deleted", "id", netRec.ID, "name", netRec.Name)
	return nil
}

// VPNStatus returns the health and advertised routes of the configured VPN provider.
func (s *VMService) VPNStatus(ctx context.Context) (*domain.VPNStatus, error) {
	if s.vpn == nil {
		return &domain.VPNStatus{
			Provider:  "none",
			Connected: false,
			Detail:    "vpn provider disabled",
		}, nil
	}
	return s.vpn.Status(ctx)
}

func (s *VMService) reconcileNetworking(ctx context.Context) error {
	if s.netStore == nil || s.firewall == nil {
		return nil
	}
	nets, err := s.netStore.ListNetworks(ctx)
	if err != nil {
		return err
	}
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		return err
	}
	var vpnIfaces []string
	if s.vpn != nil {
		if ifaces, err := s.vpn.Interfaces(ctx); err == nil {
			vpnIfaces = ifaces
		} else {
			log.Warn("vpn interfaces lookup failed", "err", err)
		}
	}
	return s.firewall.SyncNetworks(ctx, nets, vms, vpnIfaces)
}

func normalizeFirewallRules(rules []domain.FirewallRule) ([]domain.FirewallRule, error) {
	out := make([]domain.FirewallRule, 0, len(rules))
	for _, r := range rules {
		if strings.TrimSpace(r.ID) == "" {
			r.ID = nxid.New()
		}
		r.Protocol = domain.NormalizeFirewallProtocol(r.Protocol)
		if err := domain.ValidateFirewallRule(r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

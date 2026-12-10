// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
)

// VIPAnnouncer assigns and advertises a floating virtual IP on a LAN interface via gratuitous ARP.
type VIPAnnouncer interface {
	Assign(ctx context.Context, iface, cidr string) error
	SendGARP(ctx context.Context, iface, ip string) error
	Release(ctx context.Context, iface, cidr string) error
}

// LinuxVIPAnnouncer uses `ip addr` and `arping` for floating VIP management.
type LinuxVIPAnnouncer struct{}

func (LinuxVIPAnnouncer) Assign(ctx context.Context, iface, cidr string) error {
	if out, err := exec.CommandContext(ctx, "ip", "addr", "replace", cidr, "dev", iface).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr replace %s on %s: %w: %s", cidr, iface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (LinuxVIPAnnouncer) SendGARP(ctx context.Context, iface, ip string) error {
	if out, err := exec.CommandContext(ctx, "arping", "-U", "-c", "3", "-w", "2", "-I", iface, ip).CombinedOutput(); err != nil {
		return fmt.Errorf("arping %s on %s: %w: %s", ip, iface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (LinuxVIPAnnouncer) Release(ctx context.Context, iface, cidr string) error {
	if out, err := exec.CommandContext(ctx, "ip", "addr", "del", cidr, "dev", iface).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr del %s on %s: %w: %s", cidr, iface, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// VIPManager binds or releases the cluster's floating VIP in lockstep with Raft leadership,
// strictly refusing VIP ownership on witness or non-voter/ephemeral nodes.
type VIPManager struct {
	mu        sync.Mutex
	Role      NodeRole
	Interface string
	CIDR      string
	Announcer VIPAnnouncer
	held      bool
}

// Holding reports whether this node currently holds the floating VIP.
func (m *VIPManager) Holding() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.held
}

// OnLeadershipChange acquires + announces the VIP when isLeader is true (for RoleVoter only),
// and releases it when leadership is lost or the role is ineligible.
func (m *VIPManager) OnLeadershipChange(ctx context.Context, isLeader bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.Role.CanLead() {
		if m.held && m.Announcer != nil {
			_ = m.Announcer.Release(ctx, m.Interface, m.CIDR)
			m.held = false
		}
		if isLeader {
			return fmt.Errorf("%w: role %s cannot hold floating VIP", ErrIneligibleLeader, m.Role)
		}
		return nil
	}

	if m.Announcer == nil {
		m.Announcer = LinuxVIPAnnouncer{}
	}

	ip, _, err := net.ParseCIDR(m.CIDR)
	if err != nil {
		ip = net.ParseIP(strings.TrimSpace(m.CIDR))
		if ip == nil {
			return fmt.Errorf("invalid VIP CIDR %q", m.CIDR)
		}
	}

	if isLeader {
		if err := m.Announcer.Assign(ctx, m.Interface, m.CIDR); err != nil {
			return err
		}
		if err := m.Announcer.SendGARP(ctx, m.Interface, ip.String()); err != nil {
			_ = m.Announcer.Release(context.WithoutCancel(ctx), m.Interface, m.CIDR)
			return err
		}
		m.held = true
		return nil
	}

	if !m.held {
		return nil
	}
	m.held = false
	return m.Announcer.Release(ctx, m.Interface, m.CIDR)
}

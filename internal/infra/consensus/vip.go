// SPDX-License-Identifier: Apache-2.0
package consensus

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/mdlayher/arp"
	"github.com/mdlayher/ethernet"
	"github.com/vishvananda/netlink"
)

// VIPAnnouncer assigns and advertises a floating virtual IP on a LAN interface via gratuitous ARP.
type VIPAnnouncer interface {
	Assign(ctx context.Context, iface, cidr string) error
	SendGARP(ctx context.Context, iface, ip string) error
	Release(ctx context.Context, iface, cidr string) error
}

// LinuxVIPAnnouncer uses vishvananda/netlink for interface address assignment and mdlayher/arp
// for pure-Go gratuitous ARP announcements without external iproute2 or arping subprocesses.
type LinuxVIPAnnouncer struct{}

func (LinuxVIPAnnouncer) Assign(_ context.Context, iface, cidr string) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("lookup link %s: %w", iface, err)
	}
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		return fmt.Errorf("parse VIP %q: %w", cidr, err)
	}
	if err := netlink.AddrReplace(link, addr); err != nil {
		return fmt.Errorf("netlink AddrReplace %s on %s: %w", cidr, iface, err)
	}
	return nil
}

func (LinuxVIPAnnouncer) SendGARP(_ context.Context, iface, ip string) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("lookup interface %s: %w", iface, err)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return fmt.Errorf("parse IPv4 %q: %w", ip, err)
	}
	client, err := arp.Dial(ifi)
	if err != nil {
		return fmt.Errorf("arp dial %s: %w", iface, err)
	}
	defer func() { _ = client.Close() }()

	pkt, err := arp.NewPacket(arp.OperationReply, ifi.HardwareAddr, addr, ethernet.Broadcast, addr)
	if err != nil {
		return fmt.Errorf("build GARP packet: %w", err)
	}
	for range 3 {
		if err := client.WriteTo(pkt, ethernet.Broadcast); err != nil {
			return fmt.Errorf("send GARP on %s: %w", iface, err)
		}
	}
	return nil
}

func (LinuxVIPAnnouncer) Release(_ context.Context, iface, cidr string) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("lookup link %s: %w", iface, err)
	}
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		return fmt.Errorf("parse VIP %q: %w", cidr, err)
	}
	if err := netlink.AddrDel(link, addr); err != nil {
		return fmt.Errorf("netlink AddrDel %s on %s: %w", cidr, iface, err)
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

// VirtualCIDR is the address the manager moves.
func (m *VIPManager) VirtualCIDR() string { return m.CIDR }

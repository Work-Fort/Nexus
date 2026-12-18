// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// NetworkIsolationMode controls how traffic to and from a virtual network is filtered.
type NetworkIsolationMode string

const (
	// NetworkIsolationNone permits unrestricted forwarding for the network bridge.
	NetworkIsolationNone NetworkIsolationMode = "none"
	// NetworkIsolationVPC isolates the network from other managed VPCs while permitting
	// intra-VPC traffic, explicit FirewallRules, and outbound internet NAT.
	NetworkIsolationVPC NetworkIsolationMode = "vpc"
	// NetworkIsolationStrict blocks all forwarded ingress and egress and all traffic from
	// the network to the host itself (host INPUT, including host DNS and DHCP), except
	// intra-VPC traffic and explicitly allowed FirewallRules (non-wildcard IPv4 egress
	// rules also apply to host INPUT).
	NetworkIsolationStrict NetworkIsolationMode = "strict"
	// NetworkIsolationSandbox allows DNS/DHCP to the host and outbound public internet NAT
	// while dropping host service access, VPN interfaces, RFC1918/CGNAT/link-local CIDRs, and unsolicited ingress.
	NetworkIsolationSandbox NetworkIsolationMode = "sandbox"
)

// ValidNetworkIsolationMode reports whether m is a recognized network isolation mode.
func ValidNetworkIsolationMode(m NetworkIsolationMode) bool {
	return m == NetworkIsolationNone || m == NetworkIsolationVPC || m == NetworkIsolationStrict || m == NetworkIsolationSandbox
}

// FirewallDirection specifies traffic direction relative to a managed virtual network.
type FirewallDirection string

const (
	FirewallDirectionIngress FirewallDirection = "ingress"
	FirewallDirectionEgress  FirewallDirection = "egress"
)

// FirewallAction specifies the verdict applied by a firewall rule.
type FirewallAction string

const (
	FirewallActionAllow FirewallAction = "allow"
	FirewallActionDeny  FirewallAction = "deny"
)

// FirewallProtocol specifies the L3/L4 protocol matched by a firewall rule.
type FirewallProtocol string

const (
	FirewallProtocolAny  FirewallProtocol = "any"
	FirewallProtocolTCP  FirewallProtocol = "tcp"
	FirewallProtocolUDP  FirewallProtocol = "udp"
	FirewallProtocolICMP FirewallProtocol = "icmp"
)

// NormalizeFirewallProtocol canonicalises a protocol value: it trims and lower-cases it,
// and maps "" and "all" to FirewallProtocolAny. Unknown values are returned (trimmed and
// lower-cased) for ValidateFirewallRule to reject.
func NormalizeFirewallProtocol(p FirewallProtocol) FirewallProtocol {
	v := FirewallProtocol(strings.ToLower(strings.TrimSpace(string(p))))
	if v == "" || v == "all" {
		return FirewallProtocolAny
	}
	return v
}

// FirewallRule defines a single allow/deny policy rule attached to a VirtualNetwork.
type FirewallRule struct {
	ID          string            `json:"id,omitempty"`
	Direction   FirewallDirection `json:"direction"`
	Action      FirewallAction    `json:"action"`
	Protocol    FirewallProtocol  `json:"protocol"`
	Port        int               `json:"port,omitempty"`
	PortEnd     int               `json:"port_end,omitempty"`
	CIDR        string            `json:"cidr,omitempty"`
	TargetNetID string            `json:"target_net_id,omitempty"`
	Priority    int               `json:"priority,omitempty"`
	Description string            `json:"description,omitempty"`
}

// VirtualNetwork represents an isolated virtual private network / bridge domain for VMs.
type VirtualNetwork struct {
	ID            string               `json:"id"`
	NodeID        string               `json:"node_id"`
	Name          string               `json:"name"`
	CIDR          string               `json:"cidr"`
	Gateway       string               `json:"gateway"`
	BridgeName    string               `json:"bridge_name"`
	Isolation     NetworkIsolationMode `json:"isolation"`
	VPNExpose     bool                 `json:"vpn_expose"`
	FirewallRules []FirewallRule       `json:"firewall_rules"`
	CreatedAt     time.Time            `json:"created_at"`
}

// CreateNetworkParams holds parameters for creating a VirtualNetwork.
type CreateNetworkParams struct {
	Name          string
	CIDR          string
	BridgeName    string
	Isolation     NetworkIsolationMode
	VPNExpose     bool
	FirewallRules []FirewallRule
}

// UpdateNetworkPolicyParams holds mutable isolation/firewall/VPN settings for a VirtualNetwork.
type UpdateNetworkPolicyParams struct {
	Isolation     NetworkIsolationMode
	VPNExpose     bool
	FirewallRules []FirewallRule
}

// VPNStatus describes the health and advertised routes of the configured VPN provider.
type VPNStatus struct {
	Provider         string   `json:"provider"`
	Connected        bool     `json:"connected"`
	Interface        string   `json:"interface,omitempty"`
	NodeIP           string   `json:"node_ip,omitempty"`
	AdvertisedRoutes []string `json:"advertised_routes,omitempty"`
	Detail           string   `json:"detail,omitempty"`
}

// VirtualNetworkStore persists VirtualNetwork records.
type VirtualNetworkStore interface {
	CreateNetwork(ctx context.Context, n *VirtualNetwork) error
	GetNetwork(ctx context.Context, id string) (*VirtualNetwork, error)
	GetNetworkByName(ctx context.Context, name string) (*VirtualNetwork, error)
	ResolveNetwork(ctx context.Context, ref string) (*VirtualNetwork, error)
	ListNetworks(ctx context.Context) ([]*VirtualNetwork, error)
	UpdateNetworkPolicy(ctx context.Context, id string, isolation NetworkIsolationMode, vpnExpose bool, rules []FirewallRule) error
	DeleteNetwork(ctx context.Context, id string) error
	CountVMsInNetwork(ctx context.Context, networkID string) (int, error)
}

// FirewallEnforcer applies or removes host-level firewall isolation and NAT policy.
type FirewallEnforcer interface {
	SyncNetworks(ctx context.Context, networks []*VirtualNetwork, vms []*VM, vpnIfaces []string) error
	Teardown(ctx context.Context) error
}

// VPNProvider abstracts VPN route advertisement and interface discovery (e.g., Tailscale/Headscale).
type VPNProvider interface {
	Name() string
	Status(ctx context.Context) (*VPNStatus, error)
	AdvertiseRoutes(ctx context.Context, cidrs []string) error
	WithdrawRoutes(ctx context.Context, cidrs []string) error
	Interfaces(ctx context.Context) ([]string, error)
}

// ValidateFirewallRule validates a FirewallRule's fields.
func ValidateFirewallRule(r FirewallRule) error {
	if r.Direction != FirewallDirectionIngress && r.Direction != FirewallDirectionEgress {
		return fmt.Errorf("invalid firewall direction %q: %w", r.Direction, ErrValidation)
	}
	if r.Action != FirewallActionAllow && r.Action != FirewallActionDeny {
		return fmt.Errorf("invalid firewall action %q: %w", r.Action, ErrValidation)
	}
	switch r.Protocol {
	case FirewallProtocolAny, FirewallProtocolTCP, FirewallProtocolUDP, FirewallProtocolICMP:
	default:
		return fmt.Errorf("invalid firewall protocol %q (must be any, tcp, udp, or icmp): %w", r.Protocol, ErrValidation)
	}
	if r.Port < 0 || r.Port > 65535 || r.PortEnd < 0 || r.PortEnd > 65535 {
		return fmt.Errorf("firewall port must be between 0 and 65535: %w", ErrValidation)
	}
	if (r.Port > 0 || r.PortEnd > 0) && r.Protocol != FirewallProtocolTCP && r.Protocol != FirewallProtocolUDP {
		return fmt.Errorf("firewall ports are only supported with tcp or udp protocol: %w", ErrValidation)
	}
	if r.PortEnd > 0 {
		if r.Port == 0 || r.PortEnd < r.Port {
			return fmt.Errorf("invalid firewall port range %d-%d: %w", r.Port, r.PortEnd, ErrValidation)
		}
	}
	if strings.TrimSpace(r.CIDR) != "" {
		p, err := netip.ParsePrefix(strings.TrimSpace(r.CIDR))
		if err != nil {
			return fmt.Errorf("invalid firewall cidr %q: %v: %w", r.CIDR, err, ErrValidation)
		}
		if !p.Addr().Is4() {
			return fmt.Errorf("firewall cidr %q must be IPv4: %w", r.CIDR, ErrValidation)
		}
	}
	return nil
}

// ValidateBridgeName validates a Linux network bridge name (IFNAMSIZ <= 15).
func ValidateBridgeName(name string) error {
	if len(name) == 0 || len(name) > 15 {
		return fmt.Errorf("bridge_name must be 1-15 characters: %w", ErrValidation)
	}
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return fmt.Errorf("bridge_name %q contains invalid character %q: %w", name, c, ErrValidation)
		}
	}
	return nil
}

// DeriveBridgeName deterministically builds a valid Linux interface name <= 15 chars from id.
func DeriveBridgeName(id string) string {
	var b strings.Builder
	for _, c := range id {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
			if b.Len() == 11 {
				break
			}
		}
	}
	if b.Len() == 0 {
		return "nxv-default"
	}
	return "nxv-" + b.String()
}

// DeriveGatewayIP validates an IPv4 CIDR (prefix <= 30) and returns its first usable gateway IP.
func DeriveGatewayIP(cidr string) (string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return "", fmt.Errorf("invalid cidr %q: %v: %w", cidr, err, ErrValidation)
	}
	if !p.Addr().Is4() {
		return "", fmt.Errorf("cidr %q must be IPv4: %w", cidr, ErrValidation)
	}
	if p.Bits() > 30 {
		return "", fmt.Errorf("cidr %q prefix length must be <= 30: %w", cidr, ErrValidation)
	}
	netAddr := p.Masked().Addr().As4()
	val := binary.BigEndian.Uint32(netAddr[:]) + 1
	var gw [4]byte
	binary.BigEndian.PutUint32(gw[:], val)
	return netip.AddrFrom4(gw).String(), nil
}

// CIDRsOverlap reports whether two IPv4 CIDR prefixes overlap.
func CIDRsOverlap(a, b string) (bool, error) {
	pa, err := netip.ParsePrefix(strings.TrimSpace(a))
	if err != nil {
		return false, fmt.Errorf("invalid cidr %q: %v: %w", a, err, ErrValidation)
	}
	pb, err := netip.ParsePrefix(strings.TrimSpace(b))
	if err != nil {
		return false, fmt.Errorf("invalid cidr %q: %v: %w", b, err, ErrValidation)
	}
	return pa.Overlaps(pb), nil
}

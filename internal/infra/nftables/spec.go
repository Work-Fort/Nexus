// SPDX-License-Identifier: Apache-2.0

// Package nftables compiles VirtualNetwork isolation policies into an isolated
// `inet nexus` nftables rule plan and applies them via netlink (or the privileged
// nexus-nft helper binary).
package nftables

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Work-Fort/Nexus/internal/domain"
)

// Verdict specifies the rule action in the compiled nftables plan.
type Verdict string

const (
	VerdictAccept     Verdict = "accept"
	VerdictDrop       Verdict = "drop"
	VerdictMasquerade Verdict = "masquerade"
	VerdictDNAT       Verdict = "dnat"
)

// PolicySpec is the JSON payload passed between nexus and nexus-nft.
type PolicySpec struct {
	Networks      []NetworkPolicy `json:"networks"`
	VPNInterfaces []string        `json:"vpn_interfaces,omitempty"`
	// DeviceForwards are the per-lease openings of remote device listeners:
	// each lets one VM reach one host address and TCP port, and nobody else.
	DeviceForwards []domain.RemoteDeviceForward `json:"device_forwards,omitempty"`
	// MetadataBlock lists instance metadata addresses (IPv4 or IPv6) dropped in the
	// forward hook from any interface, so no workload network reaches them. It is
	// set on every node with a cloud account and compiled before every other
	// forward rule, also when no network is managed yet.
	MetadataBlock []string `json:"metadata_block,omitempty"`
	// MetadataBlockCgroups are the workload cgroups whose sockets are dropped
	// from the MetadataBlock addresses in the output hook, which covers
	// host-netns workloads the forward hook never sees. Never the daemon's own.
	MetadataBlockCgroups []CgroupMatch `json:"metadata_block_cgroups,omitempty"`
	// PublishRules are VM endpoints published on host ports: traffic to
	// BindAddr:HostPort from an allowed source is DNATed to VMIP:VMPort;
	// every other source is dropped there (deny by default).
	PublishRules []domain.PublishRule `json:"publish_rules,omitempty"`
	// PublishAllowedSources are the source addresses or CIDRs that may reach a
	// published port. A family with no entry reaches none.
	PublishAllowedSources []string `json:"publish_allowed_sources,omitempty"`
}

// CgroupMatch is a resolved cgroup v2 match: Path below the cgroup root, Level
// (its number of path components) and ID (the inode of its directory).
type CgroupMatch struct {
	Path  string `json:"path"`
	Level uint32 `json:"level"`
	ID    uint64 `json:"id"`
}

// MetadataBlockCommentPrefix prefixes the comment of every metadata-block rule.
const MetadataBlockCommentPrefix = "metadata-block:"

// metadataBlockRules compiles the forward drop rules for the metadata addresses.
func metadataBlockRules(addrs []string) ([]CompiledRule, error) {
	norm, err := domain.NormalizeMetadataAddresses(addrs)
	if err != nil {
		return nil, err
	}
	out := make([]CompiledRule, 0, len(norm))
	for _, a := range norm {
		bits := 32
		if netip.MustParseAddr(a).Is6() {
			bits = 128
		}
		out = append(out, CompiledRule{
			Chain:   "forward",
			Comment: MetadataBlockCommentPrefix + a,
			DstCIDR: fmt.Sprintf("%s/%d", a, bits),
			Verdict: VerdictDrop,
		})
	}
	return out, nil
}

// metadataCgroupRules compiles the output drop rules: one per cgroup and address.
func metadataCgroupRules(addrs []string, cgroups []CgroupMatch) ([]CompiledRule, error) {
	if len(cgroups) == 0 {
		return nil, nil
	}
	fwd, err := metadataBlockRules(addrs)
	if err != nil {
		return nil, err
	}
	ms := append([]CgroupMatch(nil), cgroups...)
	for i, m := range ms {
		p, err := domain.NormalizeCgroupPath(m.Path)
		if err != nil {
			return nil, err
		}
		if m.ID == 0 || m.Level != uint32(strings.Count(p, "/")+1) {
			return nil, fmt.Errorf("invalid cgroup match %+v: %w", m, domain.ErrValidation)
		}
		ms[i].Path = p
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].Path < ms[j].Path })
	var out []CompiledRule
	for _, m := range ms {
		for _, r := range fwd {
			r.Chain = "output"
			r.Comment += fmt.Sprintf("@%s#%d", m.Path, m.ID)
			r.CgroupLevel, r.CgroupID = m.Level, m.ID
			out = append(out, r)
		}
	}
	return out, nil
}

// MetadataAddressesFromComments returns the metadata addresses named by forward
// metadata-block rule comments (output-hook comments carry "@<cgroup>" and are
// skipped), sorted and unique.
func MetadataAddressesFromComments(comments []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, c := range comments {
		a, ok := strings.CutPrefix(c, MetadataBlockCommentPrefix)
		if !ok || a == "" || strings.Contains(a, "@") {
			continue
		}
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// LiveCgroupRule is one live output-hook metadata-block rule: the address it
// drops and the cgroup (path and ID) it matches, read from its comment.
type LiveCgroupRule struct {
	Address string `json:"address"`
	Path    string `json:"path"`
	ID      uint64 `json:"id"`
}

// LiveMetadataStatus is the live metadata block: the addresses the forward
// chain drops and the output-hook rules per workload cgroup.
type LiveMetadataStatus struct {
	Forward []string         `json:"forward"`
	Output  []LiveCgroupRule `json:"output"`
}

// LiveCgroupRulesFromComments parses output-hook metadata-block rule comments
// ("metadata-block:<addr>@<cgroup>#<id>"); other comments are skipped.
func LiveCgroupRulesFromComments(comments []string) []LiveCgroupRule {
	var out []LiveCgroupRule
	for _, c := range comments {
		rest, ok := strings.CutPrefix(c, MetadataBlockCommentPrefix)
		if !ok {
			continue
		}
		addr, cg, ok := strings.Cut(rest, "@")
		if !ok || addr == "" {
			continue
		}
		i := strings.LastIndexByte(cg, '#')
		if i <= 0 {
			continue
		}
		id, err := strconv.ParseUint(cg[i+1:], 10, 64)
		if err != nil || id == 0 {
			continue
		}
		out = append(out, LiveCgroupRule{Address: addr, Path: cg[:i], ID: id})
	}
	return out
}

// MetadataBlockAddresses returns the addresses the plan's metadata-block rules drop.
func (p *RulePlan) MetadataBlockAddresses() []string {
	if p == nil {
		return nil
	}
	var out []string
	for _, r := range p.ForwardRules {
		if a, ok := strings.CutPrefix(r.Comment, MetadataBlockCommentPrefix); ok && r.Verdict == VerdictDrop {
			out = append(out, a)
		}
	}
	return out
}

// NetworkPolicy describes one managed VirtualNetwork's desired firewall state.
type NetworkPolicy struct {
	ID            string                      `json:"id"`
	Name          string                      `json:"name"`
	CIDR          string                      `json:"cidr"`
	BridgeName    string                      `json:"bridge_name"`
	Isolation     domain.NetworkIsolationMode `json:"isolation"`
	VPNExpose     bool                        `json:"vpn_expose,omitempty"`
	FirewallRules []domain.FirewallRule       `json:"firewall_rules,omitempty"`
}

// CompiledRule represents a single ordered rule within an inet nexus chain.
type CompiledRule struct {
	Chain       string  `json:"chain"` // "input", "forward", "output", "prerouting" or "postrouting"
	Comment     string  `json:"comment,omitempty"`
	Established bool    `json:"established,omitempty"`
	InIface     string  `json:"in_iface,omitempty"`
	OutIface    string  `json:"out_iface,omitempty"`
	SrcCIDR     string  `json:"src_cidr,omitempty"`
	DstCIDR     string  `json:"dst_cidr,omitempty"`
	NotOutIface string  `json:"not_out_iface,omitempty"`
	Protocol    string  `json:"protocol,omitempty"` // "", "tcp", "udp", "icmp"
	Port        int     `json:"port,omitempty"`
	PortEnd     int     `json:"port_end,omitempty"`
	Verdict     Verdict `json:"verdict"`
	// CgroupID, when set, matches the sending socket's cgroup v2 at CgroupLevel.
	CgroupLevel uint32 `json:"cgroup_level,omitempty"`
	CgroupID    uint64 `json:"cgroup_id,omitempty"`
	// CtDNAT matches connections whose destination was DNATed.
	CtDNAT bool `json:"ct_dnat,omitempty"`
	// ToAddr and ToPort are the destination of a VerdictDNAT rule.
	ToAddr string `json:"to_addr,omitempty"`
	ToPort int    `json:"to_port,omitempty"`
}

// RulePlan is the deterministic, validated set of nftables rules for `inet nexus`.
type RulePlan struct {
	InputRules       []CompiledRule `json:"input_rules,omitempty"`
	ForwardRules     []CompiledRule `json:"forward_rules"`
	OutputRules      []CompiledRule `json:"output_rules,omitempty"`
	PostroutingRules []CompiledRule `json:"postrouting_rules"`
	PreroutingRules  []CompiledRule `json:"prerouting_rules,omitempty"`
}

var sandboxBlockedCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10",
	"169.254.0.0/16",
	"127.0.0.0/8",
}

// BuildPlan validates spec and compiles deterministic `inet nexus` input, forward and NAT
// rules. Host traffic on unmanaged interfaces is left untouched because the chains use
// an accept base policy; strict and sandbox networks add a default drop on input for
// their own bridge, and vpc networks project explicit host-targeted deny rules there.
func BuildPlan(spec PolicySpec) (*RulePlan, error) {
	byID := make(map[string]NetworkPolicy, len(spec.Networks))
	byName := make(map[string]NetworkPolicy, len(spec.Networks))

	nets := make([]NetworkPolicy, len(spec.Networks))
	copy(nets, spec.Networks)
	sort.Slice(nets, func(i, j int) bool {
		if nets[i].ID != nets[j].ID {
			return nets[i].ID < nets[j].ID
		}
		return nets[i].Name < nets[j].Name
	})

	for _, np := range nets {
		if np.ID == "" {
			return nil, fmt.Errorf("network id is required")
		}
		if err := domain.ValidateBridgeName(np.BridgeName); err != nil {
			return nil, err
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(np.CIDR))
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("invalid IPv4 cidr %q for network %s", np.CIDR, np.ID)
		}
		mode := np.Isolation
		if mode == "" {
			mode = domain.NetworkIsolationVPC
		}
		if !domain.ValidNetworkIsolationMode(mode) {
			return nil, fmt.Errorf("invalid isolation mode %q for network %s", np.Isolation, np.ID)
		}
		byID[np.ID] = np
		if np.Name != "" {
			byName[np.Name] = np
		}
	}

	vpnIfaces := make([]string, 0, len(spec.VPNInterfaces))
	seenVPN := make(map[string]struct{}, len(spec.VPNInterfaces))
	for _, iface := range spec.VPNInterfaces {
		iface = strings.TrimSpace(iface)
		if iface == "" {
			continue
		}
		if err := domain.ValidateBridgeName(iface); err != nil {
			return nil, fmt.Errorf("invalid vpn interface %q: %w", iface, err)
		}
		if _, ok := seenVPN[iface]; !ok {
			seenVPN[iface] = struct{}{}
			vpnIfaces = append(vpnIfaces, iface)
		}
	}
	sort.Strings(vpnIfaces)

	plan := &RulePlan{}
	metaRules, err := metadataBlockRules(spec.MetadataBlock)
	if err != nil {
		return nil, err
	}
	plan.ForwardRules = append(plan.ForwardRules, metaRules...)
	if plan.OutputRules, err = metadataCgroupRules(spec.MetadataBlock, spec.MetadataBlockCgroups); err != nil {
		return nil, err
	}
	deviceRules, err := deviceForwardRules(spec.DeviceForwards)
	if err != nil {
		return nil, err
	}
	plan.InputRules = append(plan.InputRules, deviceRules...)
	pub, err := publishRules(spec.PublishRules, spec.PublishAllowedSources)
	if err != nil {
		return nil, err
	}
	plan.InputRules = append(pub.input, plan.InputRules...)
	plan.ForwardRules = append(plan.ForwardRules, pub.forward...)
	plan.PreroutingRules = pub.prerouting
	if len(nets) == 0 {
		return plan, nil
	}
	addedInputEstab := false
	// addInputEstab emits the input-chain established/related accept once, before any
	// host-input rule, so replies to host-initiated connections are never dropped.
	addInputEstab := func() {
		if addedInputEstab {
			return
		}
		addedInputEstab = true
		plan.InputRules = append(plan.InputRules, CompiledRule{
			Chain:       "input",
			Comment:     "allow-input-established-related",
			Established: true,
			Verdict:     VerdictAccept,
		})
	}

	// Always allow established/related conntrack state first in forward.
	plan.ForwardRules = append(plan.ForwardRules, CompiledRule{
		Chain:       "forward",
		Comment:     "allow-established-related",
		Established: true,
		Verdict:     VerdictAccept,
	})

	for _, np := range nets {
		mode := np.Isolation
		if mode == "" {
			mode = domain.NetworkIsolationVPC
		}

		if mode == domain.NetworkIsolationNone {
			plan.ForwardRules = append(plan.ForwardRules,
				CompiledRule{Chain: "forward", Comment: "none-in:" + np.BridgeName, InIface: np.BridgeName, Verdict: VerdictAccept},
				CompiledRule{Chain: "forward", Comment: "none-out:" + np.BridgeName, OutIface: np.BridgeName, Verdict: VerdictAccept},
			)
		} else {
			// Intra-VPC traffic within the same bridge is always allowed.
			plan.ForwardRules = append(plan.ForwardRules, CompiledRule{
				Chain:    "forward",
				Comment:  "intra-vpc:" + np.ID,
				InIface:  np.BridgeName,
				OutIface: np.BridgeName,
				Verdict:  VerdictAccept,
			})

			// Explicit firewall rules evaluated in priority order before isolation defaults.
			rules := append([]domain.FirewallRule(nil), np.FirewallRules...)
			sort.Slice(rules, func(i, j int) bool {
				if rules[i].Priority != rules[j].Priority {
					return rules[i].Priority < rules[j].Priority
				}
				return rules[i].ID < rules[j].ID
			})
			compiledRules := make([]CompiledRule, len(rules))
			for i, r := range rules {
				compiled, err := compileFirewallRule(np, r, byID, byName)
				if err != nil {
					return nil, err
				}
				compiledRules[i] = compiled
				plan.ForwardRules = append(plan.ForwardRules, compiled)
			}

			// Optional VPN reachability for Tailscale/Headscale or other overlay interfaces (not permitted for sandbox).
			if np.VPNExpose && mode != domain.NetworkIsolationSandbox {
				for _, vpnIf := range vpnIfaces {
					plan.ForwardRules = append(plan.ForwardRules,
						CompiledRule{
							Chain:    "forward",
							Comment:  "vpn-ingress:" + np.ID + ":" + vpnIf,
							InIface:  vpnIf,
							OutIface: np.BridgeName,
							Verdict:  VerdictAccept,
						},
						CompiledRule{
							Chain:    "forward",
							Comment:  "vpn-egress:" + np.ID + ":" + vpnIf,
							InIface:  np.BridgeName,
							OutIface: vpnIf,
							Verdict:  VerdictAccept,
						},
					)
				}
			}

			switch mode {
			case domain.NetworkIsolationSandbox:
				addInputEstab()
				plan.InputRules = append(plan.InputRules,
					CompiledRule{Chain: "input", Comment: "sandbox-dns-udp:" + np.ID, InIface: np.BridgeName, Protocol: "udp", Port: 53, Verdict: VerdictAccept},
					CompiledRule{Chain: "input", Comment: "sandbox-dns-tcp:" + np.ID, InIface: np.BridgeName, Protocol: "tcp", Port: 53, Verdict: VerdictAccept},
					CompiledRule{Chain: "input", Comment: "sandbox-dhcp:" + np.ID, InIface: np.BridgeName, Protocol: "udp", Port: 67, Verdict: VerdictAccept},
				)
				// Project explicit non-wildcard IPv4 egress rules onto the host input chain so
				// sandboxed VMs can reach explicitly allowlisted same-host endpoints (e.g. inference).
				plan.InputRules = append(plan.InputRules, hostInputRules(np, rules, compiledRules, "sandbox-host-rule")...)
				plan.InputRules = append(plan.InputRules,
					CompiledRule{Chain: "input", Comment: "sandbox-deny-host-input:" + np.ID, InIface: np.BridgeName, Verdict: VerdictDrop},
				)

				blockedSeen := make(map[string]struct{}, len(sandboxBlockedCIDRs)+len(nets))
				for _, cidr := range sandboxBlockedCIDRs {
					blockedSeen[cidr] = struct{}{}
					plan.ForwardRules = append(plan.ForwardRules, CompiledRule{
						Chain:   "forward",
						Comment: "sandbox-deny-private:" + np.ID + ":" + cidr,
						InIface: np.BridgeName,
						DstCIDR: cidr,
						Verdict: VerdictDrop,
					})
				}
				for _, other := range nets {
					if other.ID == np.ID {
						continue
					}
					if _, dup := blockedSeen[other.CIDR]; dup {
						continue
					}
					blockedSeen[other.CIDR] = struct{}{}
					plan.ForwardRules = append(plan.ForwardRules, CompiledRule{
						Chain:   "forward",
						Comment: "sandbox-deny-vpc:" + np.ID + "->" + other.ID,
						InIface: np.BridgeName,
						DstCIDR: other.CIDR,
						Verdict: VerdictDrop,
					})
				}
				plan.ForwardRules = append(plan.ForwardRules,
					CompiledRule{Chain: "forward", Comment: "sandbox-allow-internet:" + np.ID, InIface: np.BridgeName, Verdict: VerdictAccept},
					CompiledRule{Chain: "forward", Comment: "sandbox-deny-ingress:" + np.ID, OutIface: np.BridgeName, Verdict: VerdictDrop},
				)

			case domain.NetworkIsolationVPC:
				// Block implicit cross-VPC traffic to/from every other managed network CIDR.
				for _, other := range nets {
					if other.ID == np.ID {
						continue
					}
					plan.ForwardRules = append(plan.ForwardRules,
						CompiledRule{
							Chain:   "forward",
							Comment: "vpc-isolate-egress:" + np.ID + "->" + other.ID,
							InIface: np.BridgeName,
							DstCIDR: other.CIDR,
							Verdict: VerdictDrop,
						},
						CompiledRule{
							Chain:    "forward",
							Comment:  "vpc-isolate-ingress:" + other.ID + "->" + np.ID,
							SrcCIDR:  other.CIDR,
							OutIface: np.BridgeName,
							Verdict:  VerdictDrop,
						},
					)
				}
				// Non-managed outbound destinations remain reachable for VPC workloads.
				plan.ForwardRules = append(plan.ForwardRules, CompiledRule{
					Chain:   "forward",
					Comment: "vpc-default-egress:" + np.ID,
					InIface: np.BridgeName,
					Verdict: VerdictAccept,
				})
				// Host input stays open by default for VPC networks, but explicit host-targeted
				// egress deny rules must also take effect on traffic addressed to the host itself
				// (which never traverses forward). Higher-priority allows are projected alongside
				// so the configured ordering is preserved.
				if hasHostDenyRule(rules) {
					addInputEstab()
					plan.InputRules = append(plan.InputRules, hostInputRules(np, rules, compiledRules, "vpc-host-rule")...)
				}
			default:
				// Strict isolation: default-deny all remaining forwarded ingress/egress.
				plan.ForwardRules = append(plan.ForwardRules,
					CompiledRule{Chain: "forward", Comment: "strict-deny-egress:" + np.ID, InIface: np.BridgeName, Verdict: VerdictDrop},
					CompiledRule{Chain: "forward", Comment: "strict-deny-ingress:" + np.ID, OutIface: np.BridgeName, Verdict: VerdictDrop},
				)
				// Strict isolation also default-denies traffic from the VMs to the host itself
				// (gateway and every other host address), including host DNS and DHCP: CNI uses
				// static host-local IPAM, and offline networks must not reach host resolvers.
				// Only explicit non-wildcard IPv4 egress rules are honoured on input.
				addInputEstab()
				plan.InputRules = append(plan.InputRules, hostInputRules(np, rules, compiledRules, "strict-host-rule")...)
				plan.InputRules = append(plan.InputRules,
					CompiledRule{Chain: "input", Comment: "strict-deny-host-input:" + np.ID, InIface: np.BridgeName, Verdict: VerdictDrop},
				)
			}
		}

		// NAT postrouting: avoid masquerading traffic exiting over VPN interfaces or
		// staying between managed VPC CIDRs (so source IPs remain preserved across tailnets/VPCs).
		if mode == domain.NetworkIsolationSandbox {
			plan.PostroutingRules = append(plan.PostroutingRules, CompiledRule{
				Chain:   "postrouting",
				Comment: "nat-masquerade:" + np.ID,
				SrcCIDR: np.CIDR,
				Verdict: VerdictMasquerade,
			})
		} else if mode != domain.NetworkIsolationStrict {
			for _, other := range nets {
				plan.PostroutingRules = append(plan.PostroutingRules, CompiledRule{
					Chain:   "postrouting",
					Comment: "no-nat-vpc:" + np.ID + "->" + other.ID,
					SrcCIDR: np.CIDR,
					DstCIDR: other.CIDR,
					Verdict: VerdictAccept,
				})
			}
			for _, vpnIf := range vpnIfaces {
				plan.PostroutingRules = append(plan.PostroutingRules, CompiledRule{
					Chain:    "postrouting",
					Comment:  "no-nat-vpn:" + np.ID + ":" + vpnIf,
					SrcCIDR:  np.CIDR,
					OutIface: vpnIf,
					Verdict:  VerdictAccept,
				})
			}
			plan.PostroutingRules = append(plan.PostroutingRules, CompiledRule{
				Chain:   "postrouting",
				Comment: "nat-masquerade:" + np.ID,
				SrcCIDR: np.CIDR,
				Verdict: VerdictMasquerade,
			})
		}
	}

	return plan, nil
}

// deviceForwardRules compiles remote device forwards into input rules that
// come before every other: the leased VM's address may reach the listener,
// and every other source is dropped there, whatever the network's isolation.
func deviceForwardRules(fwds []domain.RemoteDeviceForward) ([]CompiledRule, error) {
	sorted := append([]domain.RemoteDeviceForward(nil), fwds...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].LeaseID < sorted[j].LeaseID })
	var out []CompiledRule
	for _, f := range sorted {
		src, err := netip.ParseAddr(strings.TrimSpace(f.SrcIP))
		if err != nil || !src.Is4() {
			return nil, fmt.Errorf("device forward %s: invalid IPv4 source %q", f.LeaseID, f.SrcIP)
		}
		dst, err := netip.ParseAddr(strings.TrimSpace(f.DstIP))
		if err != nil || !dst.Is4() {
			return nil, fmt.Errorf("device forward %s: invalid IPv4 destination %q", f.LeaseID, f.DstIP)
		}
		if f.DstPort < 1 || f.DstPort > 65535 {
			return nil, fmt.Errorf("device forward %s: invalid port %d", f.LeaseID, f.DstPort)
		}
		out = append(out,
			CompiledRule{Chain: "input", Comment: "device-forward:" + f.LeaseID, SrcCIDR: src.String() + "/32", DstCIDR: dst.String() + "/32",
				Protocol: "tcp", Port: f.DstPort, Verdict: VerdictAccept},
			CompiledRule{Chain: "input", Comment: "device-forward-deny:" + f.LeaseID, DstCIDR: dst.String() + "/32",
				Protocol: "tcp", Port: f.DstPort, Verdict: VerdictDrop},
		)
	}
	return out, nil
}

// hostProjectable reports whether r is an explicit egress rule with a non-wildcard IPv4
// CIDR, i.e. one that may target host addresses and is therefore projected onto input.
// Rules with no CIDR, a /0 CIDR, or a target network are forward-only.
func hostProjectable(r domain.FirewallRule) bool {
	if r.Direction != domain.FirewallDirectionEgress || strings.TrimSpace(r.TargetNetID) != "" {
		return false
	}
	rawCIDR := strings.TrimSpace(r.CIDR)
	if rawCIDR == "" {
		return false
	}
	p, err := netip.ParsePrefix(rawCIDR)
	return err == nil && p.Addr().Is4() && p.Bits() > 0
}

// hasHostDenyRule reports whether rules contain at least one host-projectable deny rule.
func hasHostDenyRule(rules []domain.FirewallRule) bool {
	for _, r := range rules {
		if r.Action == domain.FirewallActionDeny && hostProjectable(r) {
			return true
		}
	}
	return false
}

// hostInputRules projects the host-projectable rules (already sorted by priority, with
// their compiled forward counterparts in compiled) onto the input chain for np's bridge.
func hostInputRules(np NetworkPolicy, rules []domain.FirewallRule, compiled []CompiledRule, commentPrefix string) []CompiledRule {
	var out []CompiledRule
	for i, r := range rules {
		if !hostProjectable(r) {
			continue
		}
		c := compiled[i]
		out = append(out, CompiledRule{
			Chain:    "input",
			Comment:  fmt.Sprintf("%s:%s:%s", commentPrefix, np.ID, r.ID),
			InIface:  np.BridgeName,
			DstCIDR:  c.DstCIDR,
			Protocol: c.Protocol,
			Port:     c.Port,
			PortEnd:  c.PortEnd,
			Verdict:  c.Verdict,
		})
	}
	return out
}

func compileFirewallRule(np NetworkPolicy, r domain.FirewallRule, byID, byName map[string]NetworkPolicy) (CompiledRule, error) {
	r.Protocol = domain.NormalizeFirewallProtocol(r.Protocol)
	if err := domain.ValidateFirewallRule(r); err != nil {
		return CompiledRule{}, err
	}
	cidr := strings.TrimSpace(r.CIDR)
	if cidr == "" && strings.TrimSpace(r.TargetNetID) != "" {
		targetRef := strings.TrimSpace(r.TargetNetID)
		if target, ok := byID[targetRef]; ok {
			cidr = target.CIDR
		} else if target, ok := byName[targetRef]; ok {
			cidr = target.CIDR
		} else {
			return CompiledRule{}, fmt.Errorf("firewall rule %q references unknown target network %q", r.ID, r.TargetNetID)
		}
	}

	verdict := VerdictAccept
	if r.Action == domain.FirewallActionDeny {
		verdict = VerdictDrop
	}
	proto := string(r.Protocol)
	if proto == string(domain.FirewallProtocolAny) {
		proto = ""
	}

	cr := CompiledRule{
		Chain:    "forward",
		Comment:  fmt.Sprintf("rule:%s:%s", np.ID, r.ID),
		Protocol: proto,
		Port:     r.Port,
		PortEnd:  r.PortEnd,
		Verdict:  verdict,
	}
	if r.Direction == domain.FirewallDirectionIngress {
		cr.OutIface = np.BridgeName
		cr.SrcCIDR = cidr
	} else {
		cr.InIface = np.BridgeName
		cr.DstCIDR = cidr
	}
	return cr, nil
}
